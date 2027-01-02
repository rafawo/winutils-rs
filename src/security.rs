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
use crate::sys::check;
use crate::wide;
use core::ffi::c_void;
use std::sync::{Mutex, MutexGuard, PoisonError};
use windows_sys::Wdk::System::SystemServices::RtlValidRelativeSecurityDescriptor;
use windows_sys::Win32::Foundation::{ERROR_NOT_ALL_ASSIGNED, GetLastError, LUID};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    ACL, AdjustTokenPrivileges, DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION,
    GetSecurityDescriptorControl, GetSecurityDescriptorDacl, GetSecurityDescriptorLength,
    GetTokenInformation, ImpersonateSelf, LABEL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES,
    LookupPrivilegeValueW, MakeAbsoluteSD, OWNER_SECURITY_INFORMATION, SACL_SECURITY_INFORMATION,
    SE_PRIVILEGE_ENABLED, SE_SELF_RELATIVE, SecurityImpersonation, TOKEN_ACCESS_MASK,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION, TOKEN_IMPERSONATE, TOKEN_PRIVILEGES,
    TOKEN_PRIVILEGES_ATTRIBUTES, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Memory::{LMEM_FIXED, LocalAlloc, LocalSize};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken, SetThreadToken,
};
use winerror_rs::{Error, Result, codes};

// ---------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------

/// An access token, closed on drop.
///
/// A token from elsewhere, such as `LogonUserW`, becomes one with
/// [`Token::from`].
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

    /// Opens the token of the current thread. It only has one if it
    /// impersonates someone.
    fn current_thread(access: TOKEN_ACCESS_MASK) -> Result<Option<Self>> {
        let mut raw = core::ptr::null_mut();
        // SAFETY: the pseudo-handle names this thread; `raw` receives a new
        // handle on success. The process's own rights are what counts for
        // opening it, not those of whom the thread impersonates.
        match check(unsafe { OpenThreadToken(GetCurrentThread(), access, 1, &mut raw) }) {
            // SAFETY: a fresh token handle that nothing else owns.
            Ok(()) => Ok(Some(Token(unsafe { OwnedHandle::from_raw_handle(raw) }))),
            Err(error) if error.code() == codes::ERROR_NO_TOKEN => Ok(None),
            Err(error) => Err(error),
        }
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

    fn raw(&self) -> *mut c_void {
        self.0.as_raw_handle()
    }
}

impl AsHandle for Token {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

impl From<OwnedHandle> for Token {
    fn from(handle: OwnedHandle) -> Self {
        Token(handle)
    }
}

impl From<Token> for OwnedHandle {
    fn from(token: Token) -> Self {
        token.0
    }
}

// ---------------------------------------------------------------------------
// Privileges
// ---------------------------------------------------------------------------

/// Keeps a privilege enabled on the current process's token until dropped,
/// then puts it back the way it was.
///
/// The process has one state for each privilege, which all of its threads
/// share, apart from those that impersonate someone. [`with_privileges`] gives
/// privileges to one thread only. Guards for the same privilege can overlap:
/// the last one that is dropped puts the privilege back.
///
/// ```
/// use winutils_rs::security::Privilege;
///
/// // Every token holds SeChangeNotifyPrivilege, so this always works.
/// let _guard = Privilege::enable("SeChangeNotifyPrivilege")?;
/// # Ok::<(), winerror_rs::Error>(())
/// ```
#[derive(Debug)]
#[must_use = "the privilege is only enabled until this is dropped"]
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
            .map_err(|e| e.context(format_args!("enabling {name}")))?;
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

/// Runs `f` with privileges that only the current thread has, and only until
/// `f` returns.
///
/// The thread gets a copy of the process's token, in which they're enabled. So
/// meanwhile it acts as the process does, even if it impersonated someone else
/// before, which it does again afterwards. Threads that `f` starts don't have
/// the privileges.
///
/// Fails with `ERROR_NOT_ALL_ASSIGNED`, without running `f`, if the process's
/// token doesn't hold one of them, which usually means that the process isn't
/// elevated.
///
/// # Panics
///
/// If the thread can't get its own token back: it must not go on with rights that
/// its caller doesn't expect.
///
/// ```
/// use winutils_rs::security::with_privileges;
///
/// // Every token holds SeChangeNotifyPrivilege, so this always works.
/// let windows = with_privileges(&["SeChangeNotifyPrivilege"], || {
///     Ok(std::fs::metadata(r"C:\")?)
/// })?;
/// assert!(windows.is_dir());
/// # Ok::<(), winerror_rs::Error>(())
/// ```
pub fn with_privileges<T>(names: &[&str], f: impl FnOnce() -> Result<T>) -> Result<T> {
    let _restore = RestoreThreadToken(Token::current_thread(TOKEN_IMPERSONATE)?);
    // Whom the thread impersonates may not open the process's token.
    // SAFETY: a null thread is this one, and a null token is none.
    check(unsafe { SetThreadToken(core::ptr::null(), core::ptr::null_mut()) })?;
    // SAFETY: no pointers; it gives this thread an impersonation token.
    check(unsafe { ImpersonateSelf(SecurityImpersonation) })?;
    let token = Token::current_thread(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)?
        .ok_or(Error::new(codes::ERROR_NO_TOKEN))?;
    for name in names {
        adjust_privilege(&token, lookup_privilege(name)?, SE_PRIVILEGE_ENABLED)
            .map_err(|error| error.context(format_args!("enabling {name}")))?;
    }
    f()
}

/// Gives this thread the token back that it had, if any.
struct RestoreThreadToken(Option<Token>);

impl Drop for RestoreThreadToken {
    fn drop(&mut self) {
        let before = self.0.as_ref().map_or(core::ptr::null_mut(), Token::raw);
        // SAFETY: a null thread is this one. The token is open, or null for
        // none.
        let restored = unsafe { SetThreadToken(core::ptr::null(), before) };
        // The thread must not go on with rights that its caller doesn't
        // expect.
        assert!(restored != 0, "the thread can't get its own token back");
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
    let wide = wide::argument(name)?;
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    // SAFETY: a null system name means the local machine; `wide` is
    // NUL-terminated.
    check(unsafe { LookupPrivilegeValueW(core::ptr::null(), wide.as_ptr(), &mut luid) })
        .map_err(|e| e.context(format_args!("looking up {name}")))?;
    Ok(luid)
}

// ---------------------------------------------------------------------------
// Security descriptors
// ---------------------------------------------------------------------------

/// A self-relative security descriptor, freed on drop.
///
/// ```
/// use winutils_rs::security::{Dacl, SecurityDescriptor};
///
/// let sd = SecurityDescriptor::from_sddl("D:P(A;;GA;;;SY)(A;;GA;;;BA)")?;
/// assert_eq!(sd.to_sddl()?, "D:P(A;;GA;;;SY)(A;;GA;;;BA)");
/// assert!(matches!(sd.dacl()?, Dacl::List(acl) if acl.ace_count() == 2));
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
        let wide = wide::argument(sddl)?;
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
        .map_err(|e| e.context(format_args!("parsing SDDL {sddl:?}")))?;
        Ok(SecurityDescriptor { mem, len })
    }

    /// Takes ownership of a self-relative descriptor from a function such as
    /// `GetNamedSecurityInfoW`. One whose parts overlap, or have gaps between
    /// them, is an error, and is freed. Windows makes none like that.
    ///
    /// # Safety
    ///
    /// `descriptor` must be null or a valid descriptor that `LocalFree` frees,
    /// and that nothing else owns.
    pub unsafe fn from_raw(descriptor: *mut c_void) -> Result<Self> {
        if descriptor.is_null() {
            return Err(Error::new(codes::E_POINTER));
        }
        // SAFETY: the caller guarantees both.
        let (mem, len) = unsafe {
            (
                LocalMem::from_raw(descriptor),
                GetSecurityDescriptorLength(descriptor),
            )
        };
        let (mut control, mut revision) = (0, 0);
        // SAFETY: valid descriptor; the outputs are plain locals.
        check(unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) })?;
        if control & SE_SELF_RELATIVE == 0 {
            return Err(Error::with_detail(
                codes::E_INVALIDARG,
                "the security descriptor isn't self-relative",
            ));
        }
        // `len` is the sum of the parts' lengths, and a valid descriptor, such
        // as a file server's, can still have parts that overlap, or gaps
        // between them.
        // SAFETY: the caller guarantees that it is from `LocalAlloc`.
        let size = unsafe { LocalSize(descriptor) };
        if size < len as usize
            // SAFETY: there are `len` bytes, and the call stays inside of them.
            || unsafe { RtlValidRelativeSecurityDescriptor(descriptor, len, 0) } == 0
        {
            return Err(Error::with_detail(
                codes::E_INVALIDARG,
                "the parts of the security descriptor overlap, or have gaps between them",
            ));
        }
        Ok(SecurityDescriptor { mem, len })
    }

    /// Copies a self-relative descriptor from raw bytes, checking that it is
    /// valid and that all of its parts are inside the bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        // Round-trip through SDDL would lose nothing, but copying keeps the
        // exact bytes, so copy into a LocalAlloc'd buffer instead.
        let len = u32::try_from(bytes.len()).map_err(|_| Error::new(codes::E_INVALIDARG))?;
        let mem = local_copy(bytes)?;
        let sd = SecurityDescriptor { mem, len };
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

    /// The discretionary ACL, which says who gets access.
    pub fn dacl(&self) -> Result<Dacl<'_>> {
        let mut present = 0;
        let mut defaulted = 0;
        let mut acl: *mut ACL = core::ptr::null_mut();
        // SAFETY: valid descriptor; the outputs are plain locals.
        check(unsafe {
            GetSecurityDescriptorDacl(self.as_ptr(), &mut present, &mut acl, &mut defaulted)
        })?;
        Ok(match (present != 0, acl.is_null()) {
            (false, _) => Dacl::Absent,
            (true, true) => Dacl::Null,
            (true, false) => Dacl::List(Acl {
                ptr: acl,
                _sd: core::marker::PhantomData,
            }),
        })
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

/// Copies `bytes` to memory from `LocalAlloc`.
fn local_copy(bytes: &[u8]) -> Result<LocalMem<c_void>> {
    // SAFETY: a plain allocation, owned by the returned value.
    let raw = unsafe { LocalAlloc(LMEM_FIXED, bytes.len()) };
    if raw.is_null() {
        return Err(Error::from_last_error());
    }
    // SAFETY: `raw` is writable for `bytes.len()` bytes.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), raw.cast::<u8>(), bytes.len()) };
    // SAFETY: LocalAlloc'd and owned by nothing else.
    Ok(unsafe { LocalMem::from_raw(raw) })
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

/// The discretionary access control list of a [`SecurityDescriptor`].
#[derive(Debug, Clone, Copy)]
pub enum Dacl<'a> {
    /// There is none. An object that is created with the descriptor gets the
    /// default one, or inherits one.
    Absent,
    /// There is a null one, `D:NO_ACCESS_CONTROL` in SDDL. Everyone gets full
    /// access.
    Null,
    /// The list. Who isn't in it gets no access, so an empty one denies
    /// everyone.
    List(Acl<'a>),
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
    use windows_sys::Win32::Security::{
        ImpersonateAnonymousToken, IsValidSecurityDescriptor, RevertToSelf,
        TOKEN_INFORMATION_CLASS, TOKEN_STATISTICS, TokenPrivileges, TokenStatistics,
    };

    const SDDL: &str = "O:BAG:SYD:P(A;;GA;;;SY)(A;;GR;;;WD)";

    #[test]
    fn sddl_round_trips() {
        let sd = SecurityDescriptor::from_sddl(SDDL).unwrap();
        assert_eq!(sd.to_sddl().unwrap(), SDDL);
        let Dacl::List(dacl) = sd.dacl().unwrap() else {
            panic!("no list");
        };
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
    fn no_null_and_empty_dacls_differ() {
        let parse = |sddl| SecurityDescriptor::from_sddl(sddl).unwrap();
        assert!(matches!(parse("O:BA").dacl().unwrap(), Dacl::Absent));
        let null = parse("D:NO_ACCESS_CONTROL");
        assert!(matches!(null.dacl().unwrap(), Dacl::Null));
        let empty = parse("D:P");
        assert!(matches!(empty.dacl().unwrap(), Dacl::List(acl) if acl.ace_count() == 0));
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
    fn takes_over_what_windows_allocated() {
        use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
        let path = wide::argument(std::env::temp_dir()).unwrap();
        let mut raw = core::ptr::null_mut();
        let none: *mut c_void = core::ptr::null_mut();
        // SAFETY: `path` is NUL-terminated, `raw` receives a descriptor, and
        // the pointers into it aren't asked for.
        let sd = unsafe {
            let result = GetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                none.cast(),
                none.cast(),
                none.cast(),
                none.cast(),
                &mut raw,
            );
            assert_eq!(result, 0);
            SecurityDescriptor::from_raw(raw)
        }
        .unwrap();
        assert!(sd.to_sddl().unwrap().starts_with("O:"));
        assert_eq!(sd.clone().as_bytes(), sd.as_bytes());

        // SAFETY: null is refused.
        let error = unsafe { SecurityDescriptor::from_raw(none) }.unwrap_err();
        assert_eq!(error.code(), codes::E_POINTER);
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

    /// Windows takes them, but adds up the lengths of their parts.
    #[test]
    fn parts_that_overlap_are_refused() {
        // The owner is `SY`, and so is the group.
        let sid = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        let [_, self_relative] = SE_SELF_RELATIVE.to_le_bytes();
        for (group, valid) in [(20u8, false), (32, true), (36, false)] {
            let mut bytes = vec![0; usize::from(group) + sid.len()];
            bytes[0] = 1;
            bytes[3] = self_relative;
            bytes[4] = 20;
            bytes[8] = group;
            bytes[20..32].copy_from_slice(&sid);
            bytes[usize::from(group)..].copy_from_slice(&sid);

            let mem = local_copy(&bytes).unwrap();
            // SAFETY: as long as `mem`, and nothing changes it.
            assert_ne!(unsafe { IsValidSecurityDescriptor(mem.as_ptr()) }, 0);
            // SAFETY: valid, and nothing else frees it.
            let sd = unsafe { SecurityDescriptor::from_raw(mem.into_raw()) };
            println!("{group}: {sd:?}");
            assert_eq!(sd.is_ok(), valid, "{group}");
            if let Ok(sd) = sd {
                assert_eq!(sd.to_sddl().unwrap(), "O:SYG:SY");
                assert_eq!(sd.as_bytes(), bytes);
                assert_eq!(sd.clone().as_bytes(), bytes);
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

    /// What `GetTokenInformation` writes for a class, if it's at most 4 KiB.
    fn information(token: &Token, class: TOKEN_INFORMATION_CLASS) -> Vec<u8> {
        let mut bytes = vec![0u8; 4096];
        let mut length = 0u32;
        // SAFETY: `bytes` is writable for its full length.
        check(unsafe {
            GetTokenInformation(
                token.raw(),
                class,
                bytes.as_mut_ptr().cast(),
                bytes.len() as u32,
                &mut length,
            )
        })
        .unwrap();
        bytes.truncate(length as usize);
        bytes
    }

    /// Whether the process's token has the privilege enabled now.
    fn is_enabled(name: &str) -> bool {
        is_enabled_in(&Token::current_process().unwrap(), name)
    }

    fn is_enabled_in(token: &Token, name: &str) -> bool {
        let luid = lookup_privilege(name).unwrap();
        let bytes = information(token, TokenPrivileges);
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

    /// Tells the thread's token from others. `None` if it has none.
    fn thread_token_id() -> Option<(u32, i32)> {
        let token = Token::current_thread(TOKEN_QUERY).unwrap()?;
        let mut statistics = TOKEN_STATISTICS::default();
        let mut length = 0u32;
        // SAFETY: TokenStatistics is a fixed-size class; the buffer is exactly
        // one TOKEN_STATISTICS.
        check(unsafe {
            GetTokenInformation(
                token.raw(),
                TokenStatistics,
                (&raw mut statistics).cast(),
                size_of::<TOKEN_STATISTICS>() as u32,
                &mut length,
            )
        })
        .unwrap();
        Some((statistics.TokenId.LowPart, statistics.TokenId.HighPart))
    }

    #[test]
    fn privileges_of_a_thread_stay_in_it() {
        // Every user's token holds this one, and no other test uses it.
        const NAME: &str = "SeUndockPrivilege";
        let token = Token::current_process().unwrap();
        adjust_privilege(&token, lookup_privilege(NAME).unwrap(), 0).unwrap();
        let value = with_privileges(&[NAME], || {
            let thread = Token::current_thread(TOKEN_QUERY)?.unwrap();
            assert!(is_enabled_in(&thread, NAME));
            assert!(!is_enabled(NAME), "the whole process has it");
            Ok(7)
        });
        assert_eq!(value.unwrap(), 7);
        assert!(!is_enabled(NAME));
    }

    #[test]
    fn a_thread_gets_its_own_token_back() {
        assert_eq!(thread_token_id(), None);
        with_privileges(&[], || {
            let outer = thread_token_id();
            assert_ne!(outer, None);
            with_privileges(&[], || {
                assert_ne!(thread_token_id(), None);
                assert_ne!(thread_token_id(), outer);
                Ok(())
            })?;
            let panic = std::panic::catch_unwind(|| {
                with_privileges(&[], || -> Result<()> { panic!("from the closure") })
            });
            assert!(panic.is_err());
            assert_eq!(thread_token_id(), outer);
            Ok(())
        })
        .unwrap();
        assert_eq!(thread_token_id(), None);

        let error = with_privileges::<()>(&["SeNoSuchPrivilege"], || unreachable!()).unwrap_err();
        assert!(error.detail().unwrap().contains("SeNoSuchPrivilege"));
        assert_eq!(thread_token_id(), None);
    }

    #[test]
    fn a_thread_that_impersonates_gets_privileges_too() {
        // SAFETY: the handle is this thread's.
        check(unsafe { ImpersonateAnonymousToken(GetCurrentThread()) }).unwrap();
        let anonymous = thread_token_id();
        // It may not open the process's token.
        let error = Token::current_process().map(drop);
        let value = with_privileges(&[], || {
            assert_ne!(thread_token_id(), anonymous);
            Token::current_process()
        });
        let after = thread_token_id();
        // SAFETY: no pointers; the thread acts as the process again.
        check(unsafe { RevertToSelf() }).unwrap();
        assert_eq!(error.unwrap_err().code(), codes::ERROR_ACCESS_DENIED);
        value.unwrap();
        assert_ne!(anonymous, None);
        assert_eq!(after, anonymous);
    }

    #[test]
    fn tokens_convert_to_handles_and_back() {
        let token = Token::current_process().unwrap();
        let elevated = token.is_elevated().unwrap();
        let token = Token::from(OwnedHandle::from(token));
        assert_eq!(token.is_elevated().unwrap(), elevated);
    }
}
