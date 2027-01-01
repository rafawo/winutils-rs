// Copyright (c) 2019-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! Internal helpers shared by the Windows modules.

use std::time::Duration;
use windows_sys::Win32::System::Threading::INFINITE;
use windows_sys::core::BOOL;
use winerror_rs::{Error, Result, codes};

/// Turns a Win32 `BOOL` result into `Ok(())` or the thread's last error.
pub(crate) fn check(result: BOOL) -> Result<()> {
    if result != 0 {
        Ok(())
    } else {
        Err(Error::from_last_error())
    }
}

/// The milliseconds that Win32 waits take for `timeout`, where `None` waits
/// forever. Parts of a millisecond count as a whole one, so that a wait is
/// never shorter than asked.
pub(crate) fn timeout_ms(timeout: Option<Duration>) -> u32 {
    match timeout {
        None => INFINITE,
        Some(timeout) => u32::try_from(timeout.as_nanos().div_ceil(1_000_000))
            .unwrap_or(INFINITE - 1)
            .min(INFINITE - 1),
    }
}

/// `text` as UTF-16 for a function that takes a pointer to it. Such a function
/// only sees what comes before the first NUL, so a text with one is refused.
pub(crate) fn wide_argument(text: &str) -> Result<Vec<u16>> {
    if text.contains('\0') {
        return Err(Error::with_detail(
            codes::E_INVALIDARG,
            format!("{text:?} contains a NUL"),
        ));
    }
    Ok(crate::wide::to_wide(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeouts_are_never_shorter_than_asked() {
        assert_eq!(timeout_ms(None), INFINITE);
        for (timeout, expected) in [
            (Duration::ZERO, 0),
            (Duration::from_nanos(1), 1),
            (Duration::from_micros(1500), 2),
            (Duration::from_millis(7), 7),
            // The largest value would wait forever.
            (Duration::from_millis(u32::MAX.into()), INFINITE - 1),
            (Duration::MAX, INFINITE - 1),
        ] {
            assert_eq!(timeout_ms(Some(timeout)), expected, "{timeout:?}");
        }
    }

    #[test]
    fn texts_with_a_nul_are_refused() {
        assert_eq!(wide_argument("ab").unwrap(), [97, 98, 0]);
        let error = wide_argument("a\0b").unwrap_err();
        assert_eq!(error.code(), codes::E_INVALIDARG);
    }
}
