// Copyright (c) 2019-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! Conversion between Rust strings and the NUL-terminated UTF-16 strings that
//! Win32 APIs take and return.
//!
//! ```
//! use winutils_rs::wide;
//!
//! let w = wide::to_wide("C:\\temp");
//! assert_eq!(w.last(), Some(&0));
//! assert_eq!(wide::from_wide_lossy(&w), "C:\\temp");
//! ```

/// Encodes `text` as UTF-16 with a trailing NUL.
///
/// A NUL inside `text` is kept. A function that takes only a pointer ends the
/// string there, so check texts that come from elsewhere, such as names and
/// paths, before you pass them on.
pub fn to_wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(core::iter::once(0)).collect()
}

/// Decodes UTF-16 up to the first NUL, or the whole slice if there is none,
/// replacing invalid sequences with U+FFFD.
pub fn from_wide_lossy(wide: &[u16]) -> String {
    let len = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    String::from_utf16_lossy(&wide[..len])
}

/// Returns the UTF-16 units of a NUL-terminated string, without the NUL.
/// A null pointer gives an empty slice.
///
/// # Safety
///
/// `ptr` must be null or point to a NUL-terminated UTF-16 string that stays
/// valid and unchanged for `'a`.
pub unsafe fn wide_slice<'a>(ptr: *const u16) -> &'a [u16] {
    if ptr.is_null() {
        return &[];
    }
    let mut len = 0;
    // SAFETY: the caller guarantees a NUL terminator, so every read up to and
    // including it is in bounds.
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: the `len` units before the terminator are valid for `'a`.
    unsafe { core::slice::from_raw_parts(ptr, len) }
}

/// Decodes a NUL-terminated UTF-16 string, replacing invalid sequences with
/// U+FFFD. A null pointer gives an empty string.
///
/// # Safety
///
/// Same as [`wide_slice`].
pub unsafe fn from_wide_ptr_lossy(ptr: *const u16) -> String {
    // SAFETY: forwarded to the caller.
    String::from_utf16_lossy(unsafe { wide_slice(ptr) })
}

/// Encodes an OS string, such as a path, as UTF-16 with a trailing NUL.
/// Unlike [`to_wide`] this keeps unpaired surrogates intact. A NUL inside
/// `text` is kept, as [`to_wide`] does.
#[cfg(windows)]
pub fn os_to_wide(text: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    text.encode_wide().chain(core::iter::once(0)).collect()
}

/// Decodes UTF-16 up to the first NUL into an OS string, keeping unpaired
/// surrogates intact.
#[cfg(windows)]
pub fn os_from_wide(wide: &[u16]) -> std::ffi::OsString {
    use std::os::windows::ffi::OsStringExt;
    let len = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    std::ffi::OsString::from_wide(&wide[..len])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_non_ascii() {
        let text = "Ünïcødé \u{1F600} path";
        let w = to_wide(text);
        assert_eq!(*w.last().unwrap(), 0);
        assert_eq!(w.iter().filter(|&&c| c == 0).count(), 1);
        assert_eq!(from_wide_lossy(&w), text);
    }

    #[test]
    fn stops_at_first_nul_and_tolerates_none() {
        assert_eq!(from_wide_lossy(&[b'a' as u16, 0, b'b' as u16]), "a");
        assert_eq!(from_wide_lossy(&[b'a' as u16, b'b' as u16]), "ab");
        assert_eq!(from_wide_lossy(&[]), "");
    }

    #[test]
    fn invalid_utf16_is_replaced() {
        assert_eq!(from_wide_lossy(&[0xD800, b'x' as u16, 0]), "\u{FFFD}x");
    }

    #[test]
    fn pointer_forms() {
        let w = to_wide("abc");
        // SAFETY: `w` is NUL-terminated and outlives the calls.
        unsafe {
            assert_eq!(wide_slice(w.as_ptr()).len(), 3);
            assert_eq!(from_wide_ptr_lossy(w.as_ptr()), "abc");
            assert_eq!(from_wide_ptr_lossy(core::ptr::null()), "");
        }
    }
}
