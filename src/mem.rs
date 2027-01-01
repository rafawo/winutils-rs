// Copyright (c) 2019-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! Memory that Win32 allocates for the caller and that frees itself.
//!
//! Many functions return a buffer the caller must release with `LocalFree`
//! (for example `FormatMessageW`, the SDDL conversions and the Host Compute
//! Service) or with `CoTaskMemFree` (most COM-style functions, and the Host
//! Compute Network). [`LocalMem`] and [`CoTaskMem`] own such a pointer and free
//! it on drop.
//!
//! ```no_run
//! use winutils_rs::mem::CoTaskMem;
//!
//! # unsafe extern "system" fn GetSomething(out: *mut *mut u16) -> i32 { 0 }
//! let mut text = CoTaskMem::<u16>::null();
//! // SAFETY: the function writes a CoTaskMemAlloc'd, NUL-terminated string.
//! winerror_rs::HResult(unsafe { GetSomething(text.as_out_ptr()) }).ok()?;
//! // SAFETY: the buffer is a NUL-terminated UTF-16 string.
//! println!("{}", unsafe { text.to_string_lossy() });
//! # Ok::<(), winerror_rs::Error>(())
//! ```

use core::fmt;
use core::marker::PhantomData;

macro_rules! owned_allocation {
    ($(#[$doc:meta])* $name:ident, $free:path) => {
        $(#[$doc])*
        pub struct $name<T> {
            ptr: *mut T,
            _owns: PhantomData<T>,
        }

        impl<T> $name<T> {
            /// An empty owner, to pass as an out-parameter with
            #[doc = concat!("[`", stringify!($name), "::as_out_ptr`].")]
            pub const fn null() -> Self {
                Self { ptr: core::ptr::null_mut(), _owns: PhantomData }
            }

            /// Takes ownership of `ptr`.
            ///
            /// # Safety
            ///
            /// `ptr` must be null or an allocation from the allocator this
            /// type frees with, owned by nothing else.
            pub const unsafe fn from_raw(ptr: *mut T) -> Self {
                Self { ptr, _owns: PhantomData }
            }

            /// Frees what this owns, then returns a pointer for a Win32
            /// function to write a new allocation into.
            pub fn as_out_ptr(&mut self) -> *mut *mut T {
                self.free();
                &mut self.ptr
            }

            /// The owned pointer, possibly null. It stays owned.
            pub const fn as_ptr(&self) -> *mut T {
                self.ptr
            }

            /// Returns `true` if nothing is owned.
            pub fn is_null(&self) -> bool {
                self.ptr.is_null()
            }

            /// Gives up ownership without freeing.
            pub fn into_raw(self) -> *mut T {
                let ptr = self.ptr;
                core::mem::forget(self);
                ptr
            }

            fn free(&mut self) {
                if !self.ptr.is_null() {
                    // SAFETY: `ptr` came from the matching allocator (the
                    // `from_raw` and `as_out_ptr` contracts) and is freed once.
                    unsafe { $free(self.ptr.cast()) };
                    self.ptr = core::ptr::null_mut();
                }
            }
        }

        impl $name<u16> {
            /// Decodes the owned NUL-terminated UTF-16 string, replacing
            /// invalid sequences with U+FFFD. Null gives an empty string.
            ///
            /// # Safety
            ///
            /// The allocation must be null or hold a NUL-terminated string.
            pub unsafe fn to_string_lossy(&self) -> String {
                // SAFETY: forwarded to the caller.
                unsafe { crate::wide::from_wide_ptr_lossy(self.ptr) }
            }
        }

        impl<T> Drop for $name<T> {
            fn drop(&mut self) {
                self.free();
            }
        }

        impl<T> Default for $name<T> {
            fn default() -> Self {
                Self::null()
            }
        }

        impl<T> fmt::Debug for $name<T> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($name)).field(&self.ptr).finish()
            }
        }

        // SAFETY: the allocators are process-wide and thread-safe, so the
        // owner can move between threads whenever `T` itself could.
        unsafe impl<T: Send> Send for $name<T> {}
    };
}

/// # Safety
///
/// `p` must be a live `LocalAlloc` allocation.
unsafe fn local_free(p: *mut core::ffi::c_void) {
    // SAFETY: forwarded to the caller.
    unsafe { windows_sys::Win32::Foundation::LocalFree(p) };
}

/// # Safety
///
/// `p` must be a live `CoTaskMemAlloc` allocation.
unsafe fn co_task_mem_free(p: *mut core::ffi::c_void) {
    // SAFETY: forwarded to the caller.
    unsafe { windows_sys::Win32::System::Com::CoTaskMemFree(p) };
}

owned_allocation!(
    /// Memory freed with `LocalFree`.
    LocalMem,
    local_free
);

owned_allocation!(
    /// Memory freed with `CoTaskMemFree`.
    CoTaskMem,
    co_task_mem_free
);

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Com::CoTaskMemAlloc;
    use windows_sys::Win32::System::Memory::{LMEM_FIXED, LocalAlloc};

    fn copy_wide(dst: *mut u16, text: &str) {
        let w = crate::wide::to_wide(text);
        // SAFETY: callers allocate at least `w.len()` units.
        unsafe { core::ptr::copy_nonoverlapping(w.as_ptr(), dst, w.len()) };
    }

    #[test]
    fn local_string_reads_and_frees() {
        // SAFETY: a plain allocation of 16 units, owned by `mem` below.
        let raw = unsafe { LocalAlloc(LMEM_FIXED, 32) } as *mut u16;
        assert!(!raw.is_null());
        copy_wide(raw, "hello");
        // SAFETY: `raw` is a LocalAlloc'd, NUL-terminated string.
        let mem = unsafe { LocalMem::from_raw(raw) };
        // SAFETY: as above.
        assert_eq!(unsafe { mem.to_string_lossy() }, "hello");
    }

    #[test]
    fn cotaskmem_out_ptr_replaces_and_frees() {
        let mut mem = CoTaskMem::<u16>::null();
        assert!(mem.is_null());
        for text in ["one", "two"] {
            // SAFETY: a plain allocation of 16 units.
            let raw = unsafe { CoTaskMemAlloc(32) } as *mut u16;
            copy_wide(raw, text);
            // SAFETY: stands in for a Win32 function writing its out-parameter.
            unsafe { *mem.as_out_ptr() = raw };
            // SAFETY: `raw` is a NUL-terminated string.
            assert_eq!(unsafe { mem.to_string_lossy() }, text);
        }
        let raw = mem.into_raw();
        // SAFETY: ownership was released by `into_raw`, so free it here.
        drop(unsafe { CoTaskMem::from_raw(raw) });
    }
}
