// Copyright (c) 2019-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! Owned kernel handles.
//!
//! The standard library's [`OwnedHandle`] closes its handle on drop, so this
//! crate uses it directly instead of defining another type. This module adds
//! the one step it leaves out: turning a raw handle returned by a Win32 call
//! into a `Result`.

pub use std::os::windows::io::{
    AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, IntoRawHandle, OwnedHandle, RawHandle,
};

use winerror_rs::{Error, Result};

/// Takes ownership of a handle returned by a Win32 function, or returns the
/// thread's last error if the function failed.
///
/// Both failure values Win32 uses are recognized: null (most functions) and
/// `INVALID_HANDLE_VALUE` (`CreateFileW` and a few others). Call this
/// immediately after the function, before anything else can change the last
/// error.
///
/// # Safety
///
/// `raw` must be null, `INVALID_HANDLE_VALUE`, or an open handle that nothing
/// else owns or will close.
pub unsafe fn from_raw_checked(raw: RawHandle) -> Result<OwnedHandle> {
    if raw.is_null() || raw == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        Err(Error::from_last_error())
    } else {
        // SAFETY: the caller guarantees `raw` is an open, unowned handle.
        Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::{ERROR_INVALID_HANDLE, SetLastError};

    #[test]
    fn null_and_invalid_are_errors() {
        for raw in [
            core::ptr::null_mut(),
            windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE,
        ] {
            // SAFETY: plain thread-local state.
            unsafe { SetLastError(ERROR_INVALID_HANDLE) };
            // SAFETY: both values are failure markers, never owned handles.
            let err = unsafe { from_raw_checked(raw) }.unwrap_err();
            assert_eq!(
                err.code(),
                winerror_rs::HResult::from_win32(ERROR_INVALID_HANDLE)
            );
        }
    }
}
