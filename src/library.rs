// Copyright (c) 2019-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! Loading DLLs and looking up their exports.

use crate::sys::{check, wide_argument};
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use winerror_rs::{Error, Result, codes};

/// A loaded DLL, unloaded on drop.
///
/// ```
/// use winutils_rs::library::Library;
///
/// let kernel32 = Library::load_system("kernel32.dll")?;
/// // SAFETY: GetTickCount64 takes nothing and returns a u64.
/// let tick: unsafe extern "system" fn() -> u64 = unsafe { kernel32.symbol("GetTickCount64")? };
/// assert!(unsafe { tick() } > 0);
/// # Ok::<(), winerror_rs::Error>(())
/// ```
#[derive(Debug)]
pub struct Library(HMODULE);

// SAFETY: a module handle is a process-wide value; loading, lookups and
// unloading are thread-safe.
unsafe impl Send for Library {}
// SAFETY: as above; `&Library` only allows lookups.
unsafe impl Sync for Library {}

impl Library {
    /// Loads a DLL by name or path with the default search order.
    pub fn load(name: &str) -> Result<Self> {
        Self::load_with(name, 0)
    }

    /// Loads a DLL from the System32 folder only, which avoids picking up a
    /// planted copy from the current or application folder.
    pub fn load_system(name: &str) -> Result<Self> {
        Self::load_with(name, LOAD_LIBRARY_SEARCH_SYSTEM32)
    }

    fn load_with(name: &str, flags: u32) -> Result<Self> {
        let wide = wide_argument(name)?;
        // SAFETY: `wide` is NUL-terminated and lives across the call.
        let module = unsafe { LoadLibraryExW(wide.as_ptr(), core::ptr::null_mut(), flags) };
        if module.is_null() {
            Err(Error::from_last_error().set_detail(format!("loading {name}")))
        } else {
            Ok(Library(module))
        }
    }

    /// Looks up an exported function and returns it as the function pointer
    /// type `F`.
    ///
    /// # Safety
    ///
    /// `F` must be an `unsafe extern "system" fn` (or `extern "C"` where the
    /// export uses it) whose signature matches the export exactly. The pointer
    /// must not be called after this `Library` is dropped.
    pub unsafe fn symbol<F: Copy>(&self, name: &str) -> Result<F> {
        const {
            assert!(
                size_of::<F>() == size_of::<usize>(),
                "F must be a function pointer type"
            )
        };
        let c_name = std::ffi::CString::new(name)
            .map_err(|_| Error::with_detail(codes::E_INVALIDARG, "symbol name contains NUL"))?;
        // SAFETY: the module is loaded and `c_name` is NUL-terminated.
        match unsafe { GetProcAddress(self.0, c_name.as_ptr().cast()) } {
            // SAFETY: `F` is a function pointer of the same size (checked
            // above) and the caller guarantees the signature matches.
            Some(f) => Ok(unsafe { core::mem::transmute_copy::<_, F>(&f) }),
            None => Err(Error::from_last_error().set_detail(format!("looking up {name}"))),
        }
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: the module was loaded by `load_with` and is unloaded once.
        let _ = check(unsafe { FreeLibrary(self.0) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::{ERROR_MOD_NOT_FOUND, ERROR_PROC_NOT_FOUND};
    use winerror_rs::HResult;

    #[test]
    fn calls_an_export() {
        let lib = Library::load("kernel32.dll").unwrap();
        // SAFETY: GetCurrentProcessId takes nothing and returns a u32.
        let f: unsafe extern "system" fn() -> u32 =
            unsafe { lib.symbol("GetCurrentProcessId") }.unwrap();
        // SAFETY: matches the export; `lib` outlives the call.
        assert_eq!(unsafe { f() }, std::process::id());
    }

    #[test]
    fn reports_missing_modules_and_symbols() {
        let err = Library::load_system("winutils-rs-no-such.dll").unwrap_err();
        assert_eq!(err.code(), HResult::from_win32(ERROR_MOD_NOT_FOUND));
        assert!(err.detail().unwrap().contains("winutils-rs-no-such.dll"));

        let lib = Library::load_system("kernel32.dll").unwrap();
        // SAFETY: the lookup fails, so nothing is ever called.
        let err = unsafe { lib.symbol::<unsafe extern "system" fn()>("NoSuchExport") }.unwrap_err();
        assert_eq!(err.code(), HResult::from_win32(ERROR_PROC_NOT_FOUND));
    }
}
