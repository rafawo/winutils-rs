// Copyright (c) 2019-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! Access tokens, privileges and security descriptors.

use crate::handle::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use crate::mem::LocalMem;
use crate::sys::{check, wide_argument};
use core::ffi::c_void;
use std::sync::{Mutex, MutexGuard, PoisonError};
use windows_sys::Wdk::System::SystemServices::RtlValidRelativeSecurityDescriptor;
use windows_sys::Win32::Foundation::{
    ERROR_BAD_LENGTH, ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_ALL_ASSIGNED, GetLastError, LUID,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    ACL, AdjustTokenPrivileges, DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION,
    GetSecurityDescriptorDacl, GetSecurityDescriptorLength, GetTokenInformation,
    LABEL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, MakeAbsoluteSD,
    OWNER_SECURITY_INFORMATION, SACL_SECURITY_INFORMATION, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_PRIVILEGES_ATTRIBUTES,
    TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use winerror_rs::{Error, Result, codes};

// ---------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------

/// The largest buffer [`Token::information`] will allocate. The groups of a
/// token alone can take more than 64 KiB.
const MAX_TOKEN_INFORMATION: usize = 1024 * 1024;

/// An access token, closed on drop.
#[derive(Debug)]
pub struct Token(OwnedHandle);

impl Token {
    /// Opens the current process's token for querying and adjusting
    /// privileges.
    pub fn current_process() -> Result<Self> {
        let mut raw = core::ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no
        // closing; `raw` receives a new handle on success.
        check(unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
                &mut raw,
            )
        })?;
        // SAFETY: a fresh token handle that nothing else owns.
        Ok(Token(unsafe { OwnedHandle::from_raw_handle(raw) }))
    }

    /// Returns `true` if the token is elevated (running as administrator with
    /// UAC consent, or UAC is off).
    pub fn is_elevated(&self) -> Result<bool> {
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned = 0u32;
        // SAFETY: TokenElevation is a fixed-size class; the buffer is exactly
        // one TOKEN_ELEVATION, as the call requires.
        check(unsafe {
            GetTokenInformation(
                self.raw(),
                TokenElevation,
                (&raw mut elevation).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            )
        })?;
        Ok(elevation.TokenIsElevated != 0)
    }

    /// Returns the raw `GetTokenInformation` bytes for an information class
    /// (a `TOKEN_INFORMATION_CLASS` value such as `TokenUser`, 1).
    ///
    /// The pointers in structures such as `TOKEN_USER` lead into the returned
    /// buffer itself. They're wrong in a copy of it, and once it was made
    /// longer or dropped.
    pub fn information(&self, class: i32) -> Result<Vec<u8>> {
        // Variable-size classes answer a short buffer with
        // ERROR_INSUFFICIENT_BUFFER; fixed-size ones answer any wrong length
        // with ERROR_BAD_LENGTH. Both report the size they need, so retry with
        // exactly that size (or double when no size comes back).
        let mut buffer = vec![0u8; 64];
        loop {
            let mut needed = 0u32;
            // SAFETY: `buffer` is writable for its full length.
            let ok = unsafe {
                GetTokenInformation(
                    self.raw(),
                    class,
                    buffer.as_mut_ptr().cast(),
                    buffer.len() as u32,
                    &mut needed,
                )
            };
            if ok != 0 {
                buffer.truncate(needed as usize);
                return Ok(buffer);
            }
            // SAFETY: plain thread-local state.
            let error = unsafe { GetLastError() };
            if (error != ERROR_INSUFFICIENT_BUFFER && error != ERROR_BAD_LENGTH)
                || buffer.len() >= MAX_TOKEN_INFORMATION
            {
                return Err(Error::from_win32(error));
            }
            let next = match needed as usize {
                0 => buffer.len() * 2,
                n if n == buffer.len() => return Err(Error::from_win32(error)),
                n => n,
            };
            buffer.resize(next.min(MAX_TOKEN_INFORMATION), 0);
        }
    }

    fn raw(&self) -> *mut c_void {
        self.0.as_raw_handle()
    }
}

impl AsHandle for Token {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

// ---------------------------------------------------------------------------
// Privileges
// ---------------------------------------------------------------------------

/// Keeps a privilege enabled on the current process's token until dropped,
/// then puts it back the way it was.
///
/// The process has one state for each privilege, which all of its threads
/// share. Guards for the same privilege can overlap: the last one that is
/// dropped puts the privilege back.
///
/// ```
/// use winutils_rs::security::Privilege;
///
/// // Every token holds SeChangeNotifyPrivilege, so this always works.
/// let _guard = Privilege::enable("SeChangeNotifyPrivilege")?;
/// # Ok::<(), winerror_rs::Error>(())
/// ```
#[derive(Debug)]
pub struct Privilege {
    name: String,
    id: u64,
    token: Token,
}

impl Privilege {
    /// Enables `name` (for example `"SeManageVolumePrivilege"`).
    ///
    /// Fails with `ERROR_NOT_ALL_ASSIGNED` if the token doesn't hold the
    /// privilege at all, which usually means the process isn't elevated.
    pub fn enable(name: &str) -> Result<Self> {
        let token = Token::current_process()?;
        let luid = lookup_privilege(name)?;
        let id = privilege_id(luid);
        let mut held = held();
        let previous = adjust_privilege(&token, luid, SE_PRIVILEGE_ENABLED)
            .map_err(|e| e.set_detail(format!("enabling {name}")))?;
        match held.iter_mut().find(|held| held.id == id) {
            Some(held) => {
                held.guards += 1;
                held.previous = held.previous.or(previous);
            }
            None => held.push(Held {
                id,
                guards: 1,
                previous,
            }),
        }
        Ok(Privilege {
            name: name.to_owned(),
            id,
            token,
        })
    }

    /// The privilege's name, as [`Privilege::enable`] was given it.
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl Drop for Privilege {
    fn drop(&mut self) {
        let mut held = held();
        let Some(index) = held.iter().position(|held| held.id == self.id) else {
            return;
        };
        held[index].guards -= 1;
        if held[index].guards > 0 {
            return;
        }
        if let Some(previous) = held.swap_remove(index).previous {
            let _ = adjust_privilege(&self.token, previous.Luid, previous.Attributes);
        }
    }
}

/// A privilege that at least one [`Privilege`] keeps enabled.
struct Held {
    id: u64,
    guards: usize,
    /// What the privilege was before, if the guards changed it.
    previous: Option<LUID_AND_ATTRIBUTES>,
}

/// The privileges that guards keep enabled now, locked: the lock is held while
/// the token changes too, so that this list and the token always agree.
fn held() -> MutexGuard<'static, Vec<Held>> {
    static HELD: Mutex<Vec<Held>> = Mutex::new(Vec::new());
    HELD.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Sets a privilege of `token`, and returns what it was before if that was
/// something else.
fn adjust_privilege(
    token: &Token,
    luid: LUID,
    attributes: TOKEN_PRIVILEGES_ATTRIBUTES,
) -> Result<Option<LUID_AND_ATTRIBUTES>> {
    let new_state = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: attributes,
        }],
    };
    // SAFETY: TOKEN_PRIVILEGES is plain data; all zeros is valid.
    let mut previous: TOKEN_PRIVILEGES = unsafe { core::mem::zeroed() };
    let mut returned = 0u32;
    // SAFETY: both structures are valid for one entry, and the buffer length
    // matches `previous`.
    check(unsafe {
        AdjustTokenPrivileges(
            token.raw(),
            0,
            &new_state,
            size_of::<TOKEN_PRIVILEGES>() as u32,
            &mut previous,
            &mut returned,
        )
    })?;
    // AdjustTokenPrivileges succeeds even when it couldn't assign the
    // privilege; the last error says so.
    // SAFETY: plain thread-local state.
    if unsafe { GetLastError() } == ERROR_NOT_ALL_ASSIGNED {
        return Err(Error::from_win32(ERROR_NOT_ALL_ASSIGNED));
    }
    // It lists only the privileges that it changed.
    Ok((previous.PrivilegeCount != 0).then_some(previous.Privileges[0]))
}

/// A privilege's LUID as one number. Names wouldn't do to tell privileges
/// apart, because Windows ignores their case.
fn privilege_id(luid: LUID) -> u64 {
    u64::from(luid.HighPart as u32) << 32 | u64::from(luid.LowPart)
}

fn lookup_privilege(name: &str) -> Result<LUID> {
    let wide = wide_argument(name)?;
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    // SAFETY: a null system name means the local machine; `wide` is
    // NUL-terminated.
    check(unsafe { LookupPrivilegeValueW(core::ptr::null(), wide.as_ptr(), &mut luid) })
        .map_err(|e| e.set_detail(format!("looking up {name}")))?;
    Ok(luid)
}

// ---------------------------------------------------------------------------
// Security descriptors
// ---------------------------------------------------------------------------

/// A self-relative security descriptor, freed on drop.
///
/// ```
/// use winutils_rs::security::SecurityDescriptor;
///
/// let sd = SecurityDescriptor::from_sddl("D:P(A;;GA;;;SY)(A;;GA;;;BA)")?;
/// assert_eq!(sd.to_sddl()?, "D:P(A;;GA;;;SY)(A;;GA;;;BA)");
/// assert_eq!(sd.dacl()?.unwrap().ace_count(), 2);
/// # Ok::<(), winerror_rs::Error>(())
/// ```
#[derive(Debug)]
pub struct SecurityDescriptor {
    mem: LocalMem<c_void>,
    len: u32,
}

// SAFETY: the descriptor is an owned, immutable buffer.
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    /// Parses a descriptor in Security Descriptor Definition Language.
    pub fn from_sddl(sddl: &str) -> Result<Self> {
        let wide = wide_argument(sddl)?;
        let mut mem = LocalMem::<c_void>::null();
        let mut len = 0u32;
        // SAFETY: `wide` is NUL-terminated; the function writes a LocalAlloc'd
        // descriptor into the out-pointer.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                mem.as_out_ptr(),
                &mut len,
            )
        })
        .map_err(|e| e.set_detail(format!("parsing SDDL {sddl:?}")))?;
        Ok(SecurityDescriptor { mem, len })
    }

    /// Copies a self-relative descriptor from raw bytes, checking that it is
    /// valid and that all of its parts are inside the bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        // Round-trip through SDDL would lose nothing, but copying keeps the
        // exact bytes, so copy into a LocalAlloc'd buffer instead.
        use windows_sys::Win32::System::Memory::{LMEM_FIXED, LocalAlloc};
        let len = u32::try_from(bytes.len()).map_err(|_| Error::new(codes::E_INVALIDARG))?;
        // SAFETY: a plain allocation, owned by `mem` below.
        let raw = unsafe { LocalAlloc(LMEM_FIXED, bytes.len()) };
        if raw.is_null() {
            return Err(Error::from_last_error());
        }
        // SAFETY: `raw` is writable for `bytes.len()` bytes.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), raw.cast::<u8>(), bytes.len()) };
        let sd = SecurityDescriptor {
            // SAFETY: LocalAlloc'd and owned by nothing else.
            mem: unsafe { LocalMem::from_raw(raw) },
            len,
        };
        // IsValidSecurityDescriptor wouldn't do: it follows the offsets in the
        // descriptor without knowing where the buffer ends.
        // SAFETY: the buffer is readable for `len` bytes, and the call stays
        // inside of them.
        if unsafe { RtlValidRelativeSecurityDescriptor(sd.as_ptr(), len, 0) } == 0
            // Parts that overlap would make functions that copy a descriptor
            // read past the end: they add up the lengths of the parts.
            // SAFETY: valid descriptor (checked just above).
            || unsafe { GetSecurityDescriptorLength(sd.as_ptr()) } > len
        {
            return Err(Error::with_detail(
                codes::E_INVALIDARG,
                "not a valid self-relative security descriptor",
            ));
        }
        Ok(sd)
    }

    /// Formats the owner, group, DACL, SACL and label parts that are present
    /// as SDDL.
    pub fn to_sddl(&self) -> Result<String> {
        let mut text = LocalMem::<u16>::null();
        let parts = OWNER_SECURITY_INFORMATION
            | GROUP_SECURITY_INFORMATION
            | DACL_SECURITY_INFORMATION
            | SACL_SECURITY_INFORMATION
            | LABEL_SECURITY_INFORMATION;
        // SAFETY: the descriptor is valid; the function writes a LocalAlloc'd
        // string into the out-pointer.
        check(unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                self.as_ptr(),
                SDDL_REVISION_1,
                parts,
                text.as_out_ptr(),
                core::ptr::null_mut(),
            )
        })?;
        // SAFETY: the function returns a NUL-terminated string.
        Ok(unsafe { text.to_string_lossy() })
    }

    /// The descriptor's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: the allocation holds `len` bytes for the life of `self`.
        unsafe { core::slice::from_raw_parts(self.mem.as_ptr().cast(), self.len as usize) }
    }

    /// A pointer for Win32 functions that take a `PSECURITY_DESCRIPTOR`.
    /// It stays valid while `self` lives.
    pub fn as_ptr(&self) -> *mut c_void {
        self.mem.as_ptr()
    }

    /// The discretionary ACL, if the descriptor has one. `None` means no DACL,
    /// which grants everyone full access; an empty DACL denies everyone.
    pub fn dacl(&self) -> Result<Option<Acl<'_>>> {
        let mut present = 0;
        let mut defaulted = 0;
        let mut acl: *mut ACL = core::ptr::null_mut();
        // SAFETY: valid descriptor; the outputs are plain locals.
        check(unsafe {
            GetSecurityDescriptorDacl(self.as_ptr(), &mut present, &mut acl, &mut defaulted)
        })?;
        Ok((present != 0 && !acl.is_null()).then_some(Acl {
            ptr: acl,
            _sd: core::marker::PhantomData,
        }))
    }

    /// Converts to absolute form, which some APIs (for example
    /// `CoInitializeSecurity`) require.
    pub fn to_absolute(&self) -> Result<AbsoluteSecurityDescriptor> {
        let mut sizes = [0u32; 5];
        let [sd, dacl, sacl, owner, group] = &mut sizes;
        // SAFETY: a size query with null buffers; it fails with
        // ERROR_INSUFFICIENT_BUFFER and fills in the sizes.
        unsafe {
            MakeAbsoluteSD(
                self.as_ptr(),
                core::ptr::null_mut(),
                sd,
                core::ptr::null_mut(),
                dacl,
                core::ptr::null_mut(),
                sacl,
                core::ptr::null_mut(),
                owner,
                core::ptr::null_mut(),
                group,
            )
        };
        let mut out = AbsoluteSecurityDescriptor {
            sd: aligned(sizes[0]),
            dacl: aligned(sizes[1]),
            sacl: aligned(sizes[2]),
            owner: aligned(sizes[3]),
            group: aligned(sizes[4]),
        };
        let [sd, dacl, sacl, owner, group] = &mut sizes;
        // SAFETY: every buffer is at least as large as the size passed with
        // it, and 8-byte aligned.
        check(unsafe {
            MakeAbsoluteSD(
                self.as_ptr(),
                out.sd.as_mut_ptr().cast(),
                sd,
                out.dacl.as_mut_ptr().cast(),
                dacl,
                out.sacl.as_mut_ptr().cast(),
                sacl,
                out.owner.as_mut_ptr().cast(),
                owner,
                out.group.as_mut_ptr().cast(),
                group,
            )
        })?;
        Ok(out)
    }
}

impl Clone for SecurityDescriptor {
    fn clone(&self) -> Self {
        SecurityDescriptor::from_bytes(self.as_bytes())
            .expect("copying a valid security descriptor")
    }
}

impl core::str::FromStr for SecurityDescriptor {
    type Err = Error;

    fn from_str(sddl: &str) -> Result<Self> {
        SecurityDescriptor::from_sddl(sddl)
    }
}

fn aligned(bytes: u32) -> Vec<u64> {
    vec![0u64; (bytes as usize).div_ceil(8)]
}

/// A security descriptor in absolute form, whose owner, group and ACLs live in
/// separate buffers owned by this value.
#[derive(Debug)]
pub struct AbsoluteSecurityDescriptor {
    sd: Vec<u64>,
    dacl: Vec<u64>,
    sacl: Vec<u64>,
    owner: Vec<u64>,
    group: Vec<u64>,
}

impl AbsoluteSecurityDescriptor {
    /// A pointer for Win32 functions that take an absolute
    /// `PSECURITY_DESCRIPTOR`. It stays valid while `self` lives; the buffers
    /// are on the heap, so moving `self` doesn't invalidate it.
    pub fn as_ptr(&self) -> *mut c_void {
        self.sd.as_ptr().cast_mut().cast()
    }
}

/// A borrowed access control list inside a [`SecurityDescriptor`].
#[derive(Debug, Clone, Copy)]
pub struct Acl<'a> {
    ptr: *mut ACL,
    _sd: core::marker::PhantomData<&'a SecurityDescriptor>,
}

impl Acl<'_> {
    /// The number of access control entries.
    pub fn ace_count(&self) -> u16 {
        // SAFETY: the ACL lives inside the borrowed descriptor.
        unsafe { (*self.ptr).AceCount }
    }

    /// The ACL's size in bytes, including its entries.
    pub fn size(&self) -> u16 {
        // SAFETY: as above.
        unsafe { (*self.ptr).AclSize }
    }

    /// A pointer for Win32 functions that take a `PACL`. It stays valid while
    /// the descriptor is borrowed.
    pub fn as_ptr(&self) -> *mut c_void {
        self.ptr.cast()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::{IsValidSecurityDescriptor, TokenPrivileges};

    const SDDL: &str = "O:BAG:SYD:P(A;;GA;;;SY)(A;;GR;;;WD)";

    #[test]
    fn sddl_round_trips() {
        let sd = SecurityDescriptor::from_sddl(SDDL).unwrap();
        assert_eq!(sd.to_sddl().unwrap(), SDDL);
        let dacl = sd.dacl().unwrap().unwrap();
        assert_eq!(dacl.ace_count(), 2);
        assert!(dacl.size() > 8);
    }

    #[test]
    fn invalid_sddl_is_an_error() {
        let err = SecurityDescriptor::from_sddl("not sddl").unwrap_err();
        assert_eq!(err.code(), codes::ERROR_INVALID_PARAMETER);
        assert!(err.detail().unwrap().contains("not sddl"));
    }

    #[test]
    fn no_dacl_versus_empty_dacl() {
        assert!(
            SecurityDescriptor::from_sddl("O:BA")
                .unwrap()
                .dacl()
                .unwrap()
                .is_none()
        );
        let empty = SecurityDescriptor::from_sddl("D:P").unwrap();
        assert_eq!(empty.dacl().unwrap().unwrap().ace_count(), 0);
    }

    #[test]
    fn bytes_and_clone_keep_the_descriptor() {
        let sd = SecurityDescriptor::from_sddl(SDDL).unwrap();
        let copy = SecurityDescriptor::from_bytes(sd.as_bytes()).unwrap();
        assert_eq!(copy.as_bytes(), sd.as_bytes());
        assert_eq!(sd.clone().to_sddl().unwrap(), SDDL);
        assert!(SecurityDescriptor::from_bytes(&[]).is_err());
        assert!(SecurityDescriptor::from_bytes(&[0u8; 4]).is_err());
    }

    #[test]
    fn parts_outside_the_bytes_are_refused() {
        let sd = SecurityDescriptor::from_sddl(SDDL).unwrap();
        let bytes = sd.as_bytes();
        assert!(SecurityDescriptor::from_bytes(&bytes[..bytes.len() - 4]).is_err());
        // Where the offsets of the owner, the group and the DACL are.
        for field in [4, 8, 16] {
            for offset in [bytes.len() as u32, 0x0100_0000, 0xFFFF_FFFC] {
                let mut bytes = bytes.to_vec();
                bytes[field..field + 4].copy_from_slice(&offset.to_le_bytes());
                assert!(
                    SecurityDescriptor::from_bytes(&bytes).is_err(),
                    "field {field}, offset {offset:#x}"
                );
            }
        }
    }

    #[test]
    fn converts_to_absolute() {
        let sd = SecurityDescriptor::from_sddl(SDDL).unwrap();
        let abs = sd.to_absolute().unwrap();
        // SAFETY: the absolute descriptor is valid while `abs` lives.
        assert_ne!(unsafe { IsValidSecurityDescriptor(abs.as_ptr()) }, 0);
    }

    #[test]
    fn change_notify_privilege_is_always_available() {
        let guard = Privilege::enable("SeChangeNotifyPrivilege").unwrap();
        assert_eq!(guard.name(), "SeChangeNotifyPrivilege");
        drop(guard);
        let err = Privilege::enable("SeNoSuchPrivilege").unwrap_err();
        assert!(err.detail().unwrap().contains("SeNoSuchPrivilege"));
    }

    /// Whether the process's token has the privilege enabled now.
    fn is_enabled(name: &str) -> bool {
        let luid = lookup_privilege(name).unwrap();
        let bytes = Token::current_process()
            .unwrap()
            .information(TokenPrivileges)
            .unwrap();
        // A count, then a LUID and the attributes for each privilege.
        let number = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        (0..number(0) as usize)
            .map(|index| 4 + index * 12)
            .find(|&at| (number(at), number(at + 4)) == (luid.LowPart, luid.HighPart as u32))
            .is_some_and(|at| number(at + 8) & SE_PRIVILEGE_ENABLED != 0)
    }

    #[test]
    fn the_last_of_overlapping_guards_puts_a_privilege_back() {
        // Every user's token holds this one, and no other test uses it.
        const NAME: &str = "SeIncreaseWorkingSetPrivilege";
        let token = Token::current_process().unwrap();
        adjust_privilege(&token, lookup_privilege(NAME).unwrap(), 0).unwrap();
        assert!(!is_enabled(NAME));

        let first = Privilege::enable(NAME).unwrap();
        let second = Privilege::enable(&NAME.to_lowercase()).unwrap();
        assert!(is_enabled(NAME));
        drop(first);
        assert!(is_enabled(NAME), "the second guard still needs it");
        drop(second);
        assert!(!is_enabled(NAME));

        // A privilege that was on before stays on.
        let luid = lookup_privilege(NAME).unwrap();
        adjust_privilege(&token, luid, SE_PRIVILEGE_ENABLED).unwrap();
        drop(Privilege::enable(NAME).unwrap());
        assert!(is_enabled(NAME));
    }

    #[test]
    fn token_queries() {
        let token = Token::current_process().unwrap();
        token.is_elevated().unwrap();
        // TokenElevation (20) is a fixed-size class: 4 bytes.
        assert_eq!(token.information(20).unwrap().len(), 4);
        // TokenUser (1) always returns at least a SID.
        assert!(token.information(1).unwrap().len() > 8);
    }
}
