// Copyright (c) 2019-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! COM initialization for the current thread.

use windows_sys::Win32::Foundation::S_FALSE;
use windows_sys::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize,
};
use winerror_rs::{HResult, Result};

/// The COM threading model to join.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Apartment {
    /// The process-wide multithreaded apartment.
    MultiThreaded,
    /// A single-threaded apartment owned by this thread.
    SingleThreaded,
}

/// Keeps COM initialized on the current thread until dropped.
///
/// Initialization is reference-counted by COM, so nesting guards on one thread
/// is fine as long as they use the same apartment. Joining a different
/// apartment than the thread already has fails with `RPC_E_CHANGED_MODE`.
///
/// ```
/// use winutils_rs::com::{Apartment, ComRuntime};
///
/// let _com = ComRuntime::new(Apartment::MultiThreaded)?;
/// # Ok::<(), winerror_rs::Error>(())
/// ```
#[derive(Debug)]
pub struct ComRuntime {
    // COM initialization is per thread, so the guard must stay on its thread.
    _not_send: core::marker::PhantomData<*const ()>,
}

impl ComRuntime {
    /// Initializes COM on this thread in the given apartment.
    pub fn new(apartment: Apartment) -> Result<Self> {
        let mode = match apartment {
            Apartment::MultiThreaded => COINIT_MULTITHREADED,
            Apartment::SingleThreaded => COINIT_APARTMENTTHREADED,
        };
        // SAFETY: the reserved pointer must be null.
        let hr = HResult(unsafe { CoInitializeEx(core::ptr::null(), mode as u32) });
        // S_FALSE means COM was already initialized; it still needs a matching
        // CoUninitialize.
        if hr.is_ok() || hr.0 == S_FALSE {
            Ok(ComRuntime {
                _not_send: core::marker::PhantomData,
            })
        } else {
            Err(hr.into())
        }
    }
}

impl Drop for ComRuntime {
    fn drop(&mut self) {
        // SAFETY: balances the successful CoInitializeEx in `new`, on the
        // same thread (the guard is not Send).
        unsafe { CoUninitialize() };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::RPC_E_CHANGED_MODE;

    #[test]
    fn nests_and_rejects_a_different_apartment() {
        std::thread::spawn(|| {
            let _outer = ComRuntime::new(Apartment::MultiThreaded).unwrap();
            let _inner = ComRuntime::new(Apartment::MultiThreaded).unwrap();
            let err = ComRuntime::new(Apartment::SingleThreaded).unwrap_err();
            assert_eq!(err.code(), HResult(RPC_E_CHANGED_MODE));
        })
        .join()
        .unwrap();
    }
}
