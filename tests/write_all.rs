// SPDX-License-Identifier: Apache-2.0
mod common;

use std::io::Write;

use algovoi_bubble_production::write_all::{write_all_sync, write_all_sync_with, WriteAllError};

#[test]
fn write_all_sync_retries_short_writes() {
    let source = b"abcdefgh";
    let mut target = vec![0u8; source.len()];
    let mut position = 0usize;
    write_all_sync_with(source, |buffer| {
        let count = 3.min(buffer.len());
        target[position..position + count].copy_from_slice(&buffer[..count]);
        position += count;
        Ok(count)
    })
    .expect("write_all_sync_with");
    assert_eq!(position, source.len());
    assert_eq!(target, source);
}

#[test]
fn write_all_sync_refuses_zero_progress() {
    let error = write_all_sync_with(b"abcdefgh", |_| Ok(0)).expect_err("zero progress");
    assert_eq!(error.message(), "short write to file descriptor");
    assert!(matches!(error, WriteAllError::ShortWrite));
    assert!(error.to_string().contains("short write"));
}

#[test]
fn write_all_sync_refuses_oversized_progress() {
    let error = write_all_sync_with(b"abc", |_| Ok(4)).expect_err("oversized progress");
    assert_eq!(error.message(), "short write to file descriptor");
    assert!(matches!(error, WriteAllError::ShortWrite));
}

#[test]
fn write_all_sync_propagates_io_errors() {
    let error = write_all_sync_with(b"abc", |_| Err(std::io::Error::other("disk on fire")))
        .expect_err("io error");
    assert!(matches!(error, WriteAllError::Io(_)));
    assert_eq!(error.to_string(), "disk on fire");
}

#[test]
fn write_all_sync_writes_to_writer() {
    let mut buffer: Vec<u8> = Vec::new();
    write_all_sync(&mut buffer, "hello world").expect("write to Vec");
    assert_eq!(buffer, b"hello world");
    let mut sink = Vec::new();
    write_all_sync(&mut sink, [1u8, 2, 3]).expect("write bytes");
    assert_eq!(sink, vec![1, 2, 3]);
    // A failing writer surfaces the underlying error.
    struct Failing;
    impl Write for Failing {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "closed",
            ))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut writer = Failing;
    let err = write_all_sync(&mut writer, "x").expect_err("broken pipe");
    assert!(matches!(err, WriteAllError::Io(_)));
    assert_eq!(err.to_string(), "closed");
}
