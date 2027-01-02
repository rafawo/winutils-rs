# winutils-rs
Rust abstractions of random Windows API and definitions

## Overview

This project is a collection of Rust abstractions of random Windows API and definitions. This crate will slowly grow as time goes by.

The main reason this crate exists is to have a common crate that [virtdisk-rs](https://github.com/rafawo/virtdisk-rs) and [hcs-rs](https://github.com/rafawo/hcs-rs) crates can use to share windows utilities and definitions.

## Changelog

### 0.2.3 - Unreleased

- Deprecated `errorcodes` (`WinResultCode`, `WinResult`, `error_code_to_winresult_code`, `winresult_code_to_error_code`) and `windefs`. winutils-rs 0.3 removes them in favor of [winerror-rs](https://crates.io/crates/winerror-rs) and your own [windows-sys](https://crates.io/crates/windows-sys) imports; its README has a migration guide.
- Fixed `create_file`, which returned an invalid handle instead of an error if a file can't be opened
- Fixed `TemporaryPrivilege`, which left a privilege turned on in a thread that has a token of its own, or turned it off if it was on before
- Fixed `WinEvent::create`, which passed a pointer to attributes that were gone already, and failed in release builds
- Fixed `LocalSecurityDescriptor::get_dacl`, which read through a null pointer if a descriptor lets everybody in with a null DACL. It returns `None` now

### 0.2.2 - Apr 18, 2020

- Added `LocalMemory`
- Added `hresult_message`, `lasterror_if` and `lasterror_if_win32_bool_false`
- Added `LocalDAcl`
- Added `LocalSecurityDescriptor`
- Added `TokenInformation`
- Added `ComLibraryRuntime`

### 0.2.1 - Dec 10, 2019

- Fixed `CoTaskMemWString` and `LocalWString` to actually use a pointer

### 0.2.0 - Mar 15, 2019

- Cleaned up and fixed documentation
- Renamed error codes enumeration from `ResultCode` to `WinResultCode`
- Fixes [issue 1](https://github.com/rafawo/winutils-rs/issues/1) by preferring a raw pointer cast instead of using a transmute with unnecessary bit copies

### 0.1.6 - Mar 15, 2019

- Contains the oldest stable set of windows utilities
- Error code definitions added from winerror.h in the Windows 10 SDK, no HRESULT definitions

### 0.1.0 to 0.1.5 - Jan 2019

- Yanked. Do not use.
