// SPDX-License-Identifier: Apache-2.0
//! Full-write helpers ported from `write_all.go` and the TypeScript
//! `write_all.ts`.
//!
//! The Go reference writes to a raw file descriptor through platform-specific
//! `syscall.Write` shims. Safe Rust cannot build a borrowed descriptor from a
//! raw integer without `unsafe`, so the default writer is any
//! [`std::io::Write`] handle (a `File`, `TcpStream`, `StdoutLock`, ...), which
//! already abstracts the platform descriptor. The injected-writer form mirrors
//! the Go callback and is used to exercise short-write handling.

use std::io::{ErrorKind, Write};

use thiserror::Error;

/// Refusal from [`write_all_sync`] or [`write_all_sync_with`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WriteAllError {
    /// The writer made zero progress (or claimed to write more than offered).
    #[error("short write to file descriptor")]
    ShortWrite,
    /// The underlying writer failed.
    #[error("{0}")]
    Io(String),
}

impl WriteAllError {
    /// Returns the refusal message.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::ShortWrite => "short write to file descriptor",
            Self::Io(message) => message,
        }
    }
}

fn finish(
    data: &[u8],
    mut write: impl FnMut(&[u8]) -> Result<usize, std::io::Error>,
) -> Result<(), WriteAllError> {
    let mut offset = 0usize;
    while offset < data.len() {
        let remaining = &data[offset..];
        match write(remaining) {
            Err(error) => return Err(WriteAllError::Io(error.to_string())),
            Ok(0) => return Err(WriteAllError::ShortWrite),
            // A callback that claims more progress than it was handed would
            // move `offset` past the buffer; treat it as a corrupt writer.
            Ok(written) if written > remaining.len() => return Err(WriteAllError::ShortWrite),
            Ok(written) => offset += written,
        }
    }
    Ok(())
}

/// Writes every byte to `writer`, retrying short writes and rejecting zero
/// progress.
pub fn write_all_sync<W, D>(writer: &mut W, data: D) -> Result<(), WriteAllError>
where
    W: Write + ?Sized,
    D: AsRef<[u8]>,
{
    let data = data.as_ref();
    finish(data, |buffer| writer.write(buffer))
}

/// Writes every byte through a caller-supplied write callback.
///
/// This mirrors the injectable `WriteBytesFunc` of the Go and TypeScript
/// references. Errors from the callback are preserved as [`WriteAllError::Io`];
/// interrupted writes are not retried, matching the Go loop.
pub fn write_all_sync_with<D, F>(data: D, write: F) -> Result<(), WriteAllError>
where
    D: AsRef<[u8]>,
    F: FnMut(&[u8]) -> Result<usize, std::io::Error>,
{
    finish(data.as_ref(), write)
}

/// Convenience wrapper that preserves the Go-style "retry interrupted" hint on
/// platforms where a signal can interrupt a write syscall.
pub fn write_all_retry_interrupted<W, D>(writer: &mut W, data: D) -> Result<(), WriteAllError>
where
    W: Write + ?Sized,
    D: AsRef<[u8]>,
{
    write_all_sync_with(data, |buffer| loop {
        match writer.write(buffer) {
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            other => return other,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finish_rejects_oversized_progress() {
        let mut calls = 0;
        let err = write_all_sync_with(b"abc", |buffer| {
            calls += 1;
            let _ = buffer;
            Ok(9)
        })
        .unwrap_err();
        assert_eq!(calls, 1);
        assert!(matches!(err, WriteAllError::ShortWrite));
    }
}
