// Copyright (c) 2019-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! Loading DLLs and looking up their exports.

use crate::sys::check;
use crate::wide;
use std::ffi::OsStr;
use std::path::Path;
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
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
    /// Loads a DLL by name or path.
    ///
    /// Windows looks for a name in its usual places, such as the program's
    /// folder and `PATH`. With an absolute path, it finds other DLLs that this
    /// one needs in the same folder, the program's folder and System32.
    ///
    /// # Safety
    ///
    /// The DLL runs code of its own when it's loaded, and again when the last
    /// `Library` of it is dropped. Both must be sound. Nothing may use the DLL
    /// any more when it is dropped, not even a thread that the DLL started.
    pub unsafe fn load(name: impl AsRef<OsStr>) -> Result<Self> {
        let name = name.as_ref();
        let flags = match Path::new(name).is_absolute() {
            true => LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
            false => 0,
        };
        Self::load_with(name, flags)
    }

    /// Loads one of Windows' own DLLs by its name. It only looks in the
    /// System32 folder, which avoids picking up a planted copy from the
    /// current or the program's folder.
    pub fn load_system(name: &str) -> Result<Self> {
        // Windows would load a path from where it leads.
        if name.contains(['\\', '/', ':']) {
            return Err(Error::with_detail(
                codes::E_INVALIDARG,
                format!("{name:?} isn't the name of a DLL"),
            ));
        }
        Self::load_with(name.as_ref(), LOAD_LIBRARY_SEARCH_SYSTEM32)
    }

    fn load_with(name: &OsStr, flags: u32) -> Result<Self> {
        let wide = wide::argument(name)?;
        // SAFETY: `wide` is NUL-terminated and lives across the call. That the
        // DLL's own code is sound is up to the caller of `load`, and to
        // Windows for its own DLLs.
        let module = unsafe { LoadLibraryExW(wide.as_ptr(), core::ptr::null_mut(), flags) };
        if module.is_null() {
            Err(Error::from_last_error()
                .context(format_args!("loading {}", Path::new(name).display())))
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
            None => Err(Error::from_last_error().context(format_args!("looking up {name}"))),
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
    use std::path::PathBuf;

    fn system32() -> PathBuf {
        PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32")
    }

    #[test]
    fn calls_an_export() {
        let path = system32().join("kernel32.dll");
        for name in ["kernel32.dll".as_ref(), path.as_os_str()] {
            // SAFETY: every program has this DLL loaded, until it ends.
            let lib = unsafe { Library::load(name) }.unwrap();
            // SAFETY: GetCurrentProcessId takes nothing and returns a u32.
            let f: unsafe extern "system" fn() -> u32 =
                unsafe { lib.symbol("GetCurrentProcessId") }.unwrap();
            // SAFETY: matches the export; `lib` outlives the call.
            assert_eq!(unsafe { f() }, std::process::id());
        }
    }

    #[test]
    fn reports_missing_modules_and_symbols() {
        let err = Library::load_system("winutils-rs-no-such.dll").unwrap_err();
        assert_eq!(err.code(), codes::ERROR_MOD_NOT_FOUND);
        assert!(err.detail().unwrap().contains("winutils-rs-no-such.dll"));
        let path = system32().join("winutils-rs-no-such.dll");
        // SAFETY: there is no such DLL whose code could run.
        let err = unsafe { Library::load(path) }.unwrap_err();
        assert_eq!(err.code(), codes::ERROR_MOD_NOT_FOUND);

        let lib = Library::load_system("kernel32.dll").unwrap();
        // SAFETY: the lookup fails, so nothing is ever called.
        let err = unsafe { lib.symbol::<unsafe extern "system" fn()>("NoSuchExport") }.unwrap_err();
        assert_eq!(err.code(), codes::ERROR_PROC_NOT_FOUND);
    }

    #[test]
    fn system_dlls_are_only_looked_for_by_name() {
        let path = system32().join("kernel32.dll");
        for name in [path.to_str().unwrap(), r".\kernel32.dll", "C:kernel32.dll"] {
            let err = Library::load_system(name).unwrap_err();
            assert_eq!(err.code(), codes::E_INVALIDARG, "{name}");
        }
    }
}
