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
use winerror_rs::{Error, Result};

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
/// never shorter than asked. What doesn't fit, which is 49.7 days or more,
/// waits forever too.
pub(crate) fn timeout_ms(timeout: Option<Duration>) -> u32 {
    timeout.map_or(INFINITE, |timeout| {
        u32::try_from(timeout.as_nanos().div_ceil(1_000_000)).unwrap_or(INFINITE)
    })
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
            (Duration::from_millis(u64::from(INFINITE) - 1), INFINITE - 1),
            (Duration::from_millis(u64::from(INFINITE) + 1), INFINITE),
            (Duration::MAX, INFINITE),
        ] {
            assert_eq!(timeout_ms(Some(timeout)), expected, "{timeout:?}");
        }
    }
}
