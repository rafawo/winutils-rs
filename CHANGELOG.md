# Changelog

All notable changes to this crate are documented here. The crate follows
[Semantic Versioning](https://semver.org/). The README carries the same entries.

## 0.3.0 - Unreleased

A rewrite on [windows-sys](https://crates.io/crates/windows-sys) 0.101 with safe, owned types. Breaking: see [Migrating from 0.2](README.md#migrating-from-02).

- Added `guid::Guid` (portable): parses with or without braces, displays lowercase, `from_u128`/`to_u128`, `NIL`, `Guid::new()` on Windows, and optional `serde` support.
- Added `wide` (portable): `to_wide`, `from_wide_lossy`, `wide_slice`, `from_wide_ptr_lossy`, plus `os_to_wide`, `os_from_wide` and `argument`, which refuses texts that Windows would cut off, on Windows.
- Added `handle::from_raw_checked`; handles are the standard library's `OwnedHandle`.
- Replaced `CoTaskMemWString`, `LocalWString` and `LocalMemory` with `mem::CoTaskMem<T>` and `mem::LocalMem<T>`.
- Replaced `WinEvent` with `sync::Event` and `Wait`; `pulse` is gone. `new_named` says whether the event is new.
- Replaced `WinLibrary` with `library::Library`, including `load_system` and a typed `symbol`.
- Replaced `TemporaryPrivilege` with `security::with_privileges`, which gives privileges to the current thread while a closure runs, and `enable_privilege` with `security::Privilege`, a guard for the whole process. Guards for the same privilege can overlap: the last one puts it back.
- Replaced `TokenInformation` with `security::Token`.
- Replaced `LocalSecurityDescriptor` and `LocalDAcl` with `security::SecurityDescriptor`, `AbsoluteSecurityDescriptor`, `Dacl` and `Acl`. `SecurityDescriptor::from_bytes` refuses bytes whose offsets lead outside of them.
- Replaced `ComLibraryRuntime` with `com::ComRuntime` and `Apartment`. Starting it is unsafe, because COM objects must be released before it ends.
- Every error is a `winerror_rs::Error`. Names and SDDL with a NUL in them are errors, since Windows would only see the part before it.
- Removed `errorcodes` (`WinResultCode`, `WinResult`), `windefs`, `diskformat`, `CmNotification`, `create_file`, `PathCchCombine`, `hresult_message` and `lasterror_if*`.
- Edition 2024, MSRV 1.85, licensed MIT OR Apache-2.0 (the manifest previously said MIT only). Builds on Linux, where the portable modules are available.

## 0.2.3 - Unreleased

- Deprecated `errorcodes` (`WinResultCode`, `WinResult`, `error_code_to_winresult_code`, `winresult_code_to_error_code`) and `windefs`. winutils-rs 0.3 removes them in favor of [winerror-rs](https://crates.io/crates/winerror-rs) and your own [windows-sys](https://crates.io/crates/windows-sys) imports; its README has a migration guide.
- Fixed `create_file`, which returned an invalid handle instead of an error if a file can't be opened
- Fixed `TemporaryPrivilege`, which left a privilege turned on in a thread that has a token of its own, or turned it off if it was on before
- Fixed `WinEvent::create`, which passed a pointer to attributes that were gone already, and failed in release builds
- Fixed `LocalSecurityDescriptor::get_dacl`, which read through a null pointer if a descriptor lets everybody in with a null DACL. It returns `None` now

## 0.2.2 - Apr 18, 2020

- Added `LocalMemory`
- Added `hresult_message`, `lasterror_if` and `lasterror_if_win32_bool_false`
- Added `LocalDAcl`
- Added `LocalSecurityDescriptor`
- Added `TokenInformation`
- Added `ComLibraryRuntime`

## 0.2.1 - Dec 10, 2019

- Fixed `CoTaskMemWString` and `LocalWString` to actually use a pointer

## 0.2.0 - Mar 15, 2019

- Cleaned up and fixed documentation
- Renamed error codes enumeration from `ResultCode` to `WinResultCode`
- Fixes [issue 1](https://github.com/rafawo/winutils-rs/issues/1) by preferring a raw pointer cast instead of using a transmute with unnecessary bit copies

## 0.1.6 - Mar 15, 2019

- Contains the oldest stable set of windows utilities
- Error code definitions added from winerror.h in the Windows 10 SDK, no HRESULT definitions

## 0.1.0 to 0.1.5 - Jan 2019

- Yanked. Do not use.
