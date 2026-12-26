// Copyright (c) 2019-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! Internal helpers shared by the Windows modules.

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

/// Clamps an optional timeout to the milliseconds Win32 waits take, where
/// `None` waits forever.
pub(crate) fn timeout_ms(timeout: Option<std::time::Duration>) -> u32 {
    use windows_sys::Win32::System::Threading::INFINITE;
    match timeout {
        None => INFINITE,
        Some(d) => u32::try_from(d.as_millis())
            .unwrap_or(INFINITE - 1)
            .min(INFINITE - 1),
    }
}
