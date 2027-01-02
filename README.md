# winutils-rs

[![crates.io](https://img.shields.io/crates/v/winutils-rs.svg)](https://crates.io/crates/winutils-rs)
[![docs.rs](https://docs.rs/winutils-rs/badge.svg)](https://docs.rs/winutils-rs)
[![CI](https://github.com/rafawo/winutils-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/rafawo/winutils-rs/actions/workflows/ci.yml)

Safe, idiomatic building blocks for Windows code in Rust: GUIDs, wide strings, owned handles, memory that frees itself, events, DLL loading, privileges, security descriptors and COM initialization.

It is the shared base of [hcs-rs](https://github.com/rafawo/hcs-rs) and [virtdisk-rs](https://github.com/rafawo/virtdisk-rs), and is useful on its own wherever Win32 calls would otherwise mean hand-written `unsafe` code.

```rust
use std::time::Duration;
use winutils_rs::{guid::Guid, security, security::SecurityDescriptor, sync::{Event, Wait}};

let id: Guid = "6F8B7E3A-0C1D-4B2A-9E5F-3A2B1C0D9E8F".parse()?;
println!("{id}");                                    // 6f8b7e3a-0c1d-4b2a-9e5f-3a2b1c0d9e8f

// Only this thread has the privilege, and only until the closure returns.
let size = security::with_privileges(&["SeBackupPrivilege"], || {
    Ok(std::fs::metadata(r"C:\Windows\System32\config\SAM")?.len())
})?;

// Administrators and the system may use the event.
let sd = SecurityDescriptor::from_sddl("D:P(A;;GA;;;SY)(A;;GA;;;BA)")?;
let (ready, _) = Event::new_named("example-ready", true, false, Some(&sd))?;
if ready.wait(Some(Duration::from_secs(5)))? == Wait::TimedOut { /* ... */ }
```

## Modules

| Module | What it gives you | Platforms |
| --- | --- | --- |
| `guid` | `Guid`: parse, display, `u128` conversion, optional `serde` | All |
| `wide` | NUL-terminated UTF-16 to and from Rust strings | All |
| `handle` | `from_raw_checked`, plus the standard `OwnedHandle` family | Windows |
| `mem` | `LocalMem<T>` and `CoTaskMem<T>`, freed on drop | Windows |
| `sync` | `Event` and `Wait` | Windows |
| `library` | `Library`: load a DLL and look up typed exports | Windows |
| `security` | `with_privileges`, `Privilege`, `Token`, `SecurityDescriptor`, `Dacl` | Windows |
| `com` | `ComRuntime`: COM initialized for a scope | Windows |

## Design

- **Errors keep their code.** Every fallible call returns [`winerror_rs::Result`](https://docs.rs/winerror-rs), which carries the exact `HRESULT` or Win32 error plus optional detail, and implements `std::error::Error`.
- **Ownership instead of cleanup calls.** Handles, allocations, privileges and COM initialization undo themselves on drop.
- **No `windows-sys` types in the API**, which CI checks. windows-sys is used privately, so its releases never force a breaking release here. Raw pointers appear only where sibling crates pass them on to other Win32 calls (`as_ptr`, `from_raw`).
- **Portable where it can be.** `guid` and `wide` build and test on every platform, so code that only needs a GUID (such as JSON schema types) can run its tests on Linux.

## Features

- `serde`: `Serialize` and `Deserialize` for `Guid`, as its lowercase hyphenated string.

## Migrating from 0.2

| 0.2 | 0.3 |
| --- | --- |
| `errorcodes::WinResultCode`, `WinResult<T>` | `winerror_rs::Error`, `winerror_rs::Result<T>`; match codes with `winerror_rs::codes` |
| `windefs::*` aliases | your own `windows-sys` imports |
| `utilities::close_handle(&mut h)` | `std::os::windows::io::OwnedHandle`, or `handle::from_raw_checked` |
| `utilities::create_file(...)` | `std::fs::OpenOptions` with `std::os::windows::fs::OpenOptionsExt` |
| `utilities::create_guid()`, `parse_guid(s)`, `guid_are_equal(a, b)` | `Guid::new()`, `s.parse::<Guid>()`, `a == b` |
| `WinEvent::create(manual, initial, None, None)` | `Event::new(manual, initial)` |
| `WinEvent::create(manual, initial, name, attributes)` | `Event::new_named(name, manual, initial, descriptor)`, which also says whether the event is new |
| `WinEvent::open(name, access, inherit)` | `Event::open(name)`, with the access that waiting, setting and resetting need |
| `WinLibrary::load(name, 0)`, `proc_address(name)` | `unsafe { Library::load(name) }`, `unsafe { lib.symbol::<F>(name) }` |
| `WinLibrary::load(name, LOAD_LIBRARY_SEARCH_SYSTEM32)` | `Library::load_system(name)` |
| `TemporaryPrivilege::new(name)` | `with_privileges(&[name], \|\| ..)` for the current thread, as before, or `Privilege::enable(name)` for the whole process |
| `TokenInformation::new(class, token)` | `Token::is_elevated()` for the elevation |
| `CoTaskMemWString`, `LocalWString`, `LocalMemory` | `CoTaskMem<u16>`, `LocalMem<u16>`, `LocalMem<T>` |
| `LocalSecurityDescriptor`, `LocalDAcl` | `SecurityDescriptor`, `Dacl`, `Acl` |
| `ComLibraryRuntime::new(flags)` | `unsafe { ComRuntime::new(Apartment::MultiThreaded) }` |
| `hresult_message(hr)` | `winerror_rs::HResult(hr).message()` |
| `diskformat`, `CmNotification` | moved into virtdisk-rs, their only user |

For these, call `windows-sys` yourself: other flags of `LoadLibraryExW` and `CoInitializeEx`, `CoInitializeSecurity` (`setup_security`, for which `SecurityDescriptor::to_absolute` is useful), `SetEntriesInAclW` (`add_user_dacl`), `LocalAlloc` (`LocalMemory::new`), `PulseEvent`, and `GetTokenInformation` for other classes, other tokens included (`Token` has the handle).

## Changelog

The same entries are kept in [CHANGELOG.md](CHANGELOG.md).

### 0.3.0 - Unreleased

A rewrite on [windows-sys](https://crates.io/crates/windows-sys) 0.101 with safe, owned types. Breaking: see [Migrating from 0.2](#migrating-from-02).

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

## Minimum supported Rust version

1.85.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
