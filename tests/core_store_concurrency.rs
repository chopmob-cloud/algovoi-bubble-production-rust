// SPDX-License-Identifier: Apache-2.0
mod common;

use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

use algovoi_bubble_production::core::epoch_store::{
    with_store_lock, EpochStore, StoreError, EPOCH_LOCK_NAME,
};

#[test]
fn with_store_lock_excludes_concurrent_threads() {
    let temp = common::temp_dir();
    let root = temp.to_string_lossy().into_owned();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (first_done_tx, first_done_rx) = mpsc::channel();
    let root_first = root.clone();
    let first = thread::spawn(move || {
        with_store_lock(&root_first, || -> Result<(), StoreError> {
            entered_tx.send(()).expect("signal entered");
            release_rx.recv().expect("wait release");
            Ok(())
        })
        .expect("first lock");
        first_done_tx.send(()).expect("signal done");
    });
    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("first entered");

    let (second_entered_tx, second_entered_rx) = mpsc::channel();
    let (second_done_tx, second_done_rx) = mpsc::channel();
    let root_second = root.clone();
    let second = thread::spawn(move || {
        with_store_lock(&root_second, || -> Result<(), StoreError> {
            second_entered_tx.send(()).expect("signal second entered");
            Ok(())
        })
        .expect("second lock");
        second_done_tx.send(()).expect("signal second done");
    });
    let admitted = second_entered_rx.recv_timeout(Duration::from_millis(150));
    if admitted.is_ok() {
        let _ = release_tx.send(());
        first.join().expect("first join");
        second.join().expect("second join");
        panic!("with_store_lock admitted a concurrent thread on the same store root");
    }
    release_tx.send(()).expect("release first");
    first_done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("first finished");
    second_entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("second entered after release");
    second_done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("second finished");
    first.join().expect("first join");
    second.join().expect("second join");
}

#[test]
fn epoch_store_concurrent_separate_objects() {
    let temp = common::temp_dir();
    let root = temp.to_string_lossy().into_owned();
    let vault = [7u8; 32];
    const WORKERS: usize = 8;
    const PER_WORKER: usize = 10;
    let (error_tx, error_rx) = mpsc::channel::<String>();
    let mut handles = Vec::new();
    for worker in 0..WORKERS {
        let root = root.clone();
        let tx = error_tx.clone();
        handles.push(thread::spawn(move || {
            let mut store = match EpochStore::new(&root, 64) {
                Ok(store) => store,
                Err(error) => {
                    let _ = tx.send(format!("open: {}", error.message));
                    return;
                }
            };
            for iter in 0..PER_WORKER {
                let era = 1 + worker * PER_WORKER + iter;
                let key = vec![era as u8; 32];
                if let Err(error) = store.put(era as i64, &key, &vault) {
                    let _ = tx.send(format!("put {era}: {}", error.message));
                }
                match store.get(era as i64, &vault, None) {
                    Ok(got) if got == key => {}
                    Ok(_) => {
                        let _ = tx.send(format!("get {era} returned wrong key"));
                    }
                    Err(error) => {
                        let _ = tx.send(format!("get {era}: {}", error.message));
                    }
                }
                if let Err(error) = store.eras() {
                    let _ = tx.send(format!("eras {era}: {}", error.message));
                }
            }
        }));
    }
    drop(error_tx);
    for handle in handles {
        handle.join().expect("worker join");
    }
    let errors: Vec<String> = error_rx.try_iter().collect();
    assert!(errors.is_empty(), "concurrent errors: {errors:?}");
    let mut final_store = EpochStore::new(&root, 64).expect("final store");
    let eras = final_store.eras().expect("final eras");
    assert_eq!(eras.len(), WORKERS * PER_WORKER);
}

#[test]
fn with_store_lock_reclaims_stale_locks_with_ownership_checks() {
    let temp = common::temp_dir();
    let root = temp.to_string_lossy().into_owned();
    let lock_path = temp.join(EPOCH_LOCK_NAME);

    // Our own pid is treated as stale by the reference rule.
    fs::write(&lock_path, format!("{} 1 stale\n", std::process::id())).expect("write stale lock");
    let called = Arc::new(AtomicUsize::new(0));
    let called_clone = called.clone();
    with_store_lock(&root, || -> Result<(), StoreError> {
        called_clone.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
    .expect("reclaim own stale lock");
    assert_eq!(called.load(Ordering::SeqCst), 1);
    assert!(!lock_path.exists());

    // Malformed payload is stale.
    fs::write(&lock_path, "not-a-pid\n").expect("write malformed lock");
    with_store_lock(&root, || -> Result<(), StoreError> { Ok(()) })
        .expect("reclaim malformed lock");
    assert!(!lock_path.exists());

    // A stale reclaim marker is cleaned up before the lock is reclaimed.
    fs::write(&lock_path, format!("{} 1 stale\n", std::process::id())).expect("write stale lock");
    let reclaim_path = temp.join(format!("{EPOCH_LOCK_NAME}.reclaim"));
    fs::write(&reclaim_path, format!("{} 1 stale\n", std::process::id()))
        .expect("write stale reclaim marker");
    with_store_lock(&root, || -> Result<(), StoreError> { Ok(()) }).expect("reclaim stale marker");
    assert!(!lock_path.exists());
    assert!(!reclaim_path.exists());

    // A dead pid is reclaimed.
    #[cfg(windows)]
    let mut child = std::process::Command::new("cmd")
        .args(["/C", "exit", "0"])
        .spawn()
        .expect("spawn child");
    #[cfg(unix)]
    let mut child = std::process::Command::new("true")
        .spawn()
        .expect("spawn child");
    let dead_pid = child.id();
    let _ = child.wait();
    fs::write(&lock_path, format!("{dead_pid} 1 dead\n")).expect("write dead lock");
    let called_clone = called.clone();
    with_store_lock(&root, || -> Result<(), StoreError> {
        called_clone.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
    .expect("reclaim dead pid lock");
    assert_eq!(called.load(Ordering::SeqCst), 2);
    assert!(!lock_path.exists());

    // Foreign lock content is preserved on release (ownership check).
    let lock_for_closure = lock_path.clone();
    with_store_lock(&root, || {
        fs::write(&lock_for_closure, "999999 1 foreign\n")
            .map_err(|e| StoreError::new(e.to_string()))
    })
    .expect("foreign lock release");
    assert_eq!(
        fs::read_to_string(&lock_path).expect("foreign lock kept"),
        "999999 1 foreign\n"
    );
}
