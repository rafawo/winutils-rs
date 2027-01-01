// Copyright (c) 2019-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! Safe, idiomatic building blocks for Windows code.
//!
//! The crate wraps the small pieces of Win32 that most Windows-specific Rust
//! code ends up needing, so that callers don't write `unsafe` for them:
//!
//! - [`guid::Guid`]: a GUID that parses, prints and (with the `serde` feature)
//!   serializes as the usual hyphenated string. Works on every platform.
//! - [`wide`]: conversion to and from NUL-terminated UTF-16. Works on every
//!   platform.
//! - Windows only: [`handle`] (owned kernel handles), [`mem`] (memory that
//!   frees itself with `LocalFree` or `CoTaskMemFree`), [`sync`] (events),
//!   [`library`] (loading DLLs), [`security`] (privileges, tokens and security
//!   descriptors) and [`com`] (COM initialization).
//!
//! Every fallible function returns [`winerror_rs::Result`], which keeps the
//! exact `HRESULT` or Win32 error code. No `windows-sys` type appears in the
//! public API.
//!
//! ```
//! use winutils_rs::guid::Guid;
//!
//! let id: Guid = "{6F8B7E3A-0C1D-4B2A-9E5F-3A2B1C0D9E8F}".parse()?;
//! assert_eq!(id.to_string(), "6f8b7e3a-0c1d-4b2a-9e5f-3a2b1c0d9e8f");
//! # Ok::<(), winerror_rs::Error>(())
//! ```

pub mod guid;
pub mod wide;

#[cfg(windows)]
pub mod com;
#[cfg(windows)]
pub mod handle;
#[cfg(windows)]
pub mod library;
#[cfg(windows)]
pub mod mem;
#[cfg(windows)]
pub mod security;
#[cfg(windows)]
pub mod sync;

#[cfg(windows)]
mod sys;

pub use winerror_rs::{Error, HResult, Result, codes};
