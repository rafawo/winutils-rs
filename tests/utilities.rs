// Copyright (c) 2019 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! What was wrong up to 0.2.2. None of it needs an administrator.

#![cfg(windows)]
#![allow(deprecated)]

use std::ptr::null_mut;
use winapi::shared::ntdef::HANDLE;
use winapi::um::{fileapi, handleapi, minwinbase, securitybaseapi, winbase, winnt};
use winutils_rs::errorcodes::{WinResult, WinResultCode};
use winutils_rs::utilities::*;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

#[test]
fn create_file_tells_why_it_failed() {
    let open = |path: &str| -> WinResult<HANDLE> {
        create_file(
            path,
            winnt::GENERIC_READ,
            winnt::FILE_SHARE_READ,
            None,
            fileapi::OPEN_EXISTING,
            winnt::FILE_ATTRIBUTE_NORMAL,
            None,
        )
    };
    let folder = std::env::temp_dir().join(format!("winutils-rs-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let path = |name: &str| folder.join(name).to_str().unwrap().to_string();

    assert_eq!(open(&path("missing")), Err(WinResultCode::ErrorFileNotFound));
    assert_eq!(open(&path("missing\\file")), Err(WinResultCode::ErrorPathNotFound));

    std::fs::write(path("file"), "text").unwrap();
    let mut file = open(&path("file")).unwrap();
    assert_eq!(unsafe { fileapi::GetFileType(file) }, winbase::FILE_TYPE_DISK);
    close_handle(&mut file);
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn an_event_takes_its_attributes() {
    for &inherit in &[false, true] {
        let attributes = minwinbase::SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<minwinbase::SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: inherit as i32,
        };
        let event = WinEvent::create(true, false, None, Some(attributes)).unwrap();
        let mut flags = 0;
        assert_ne!(
            unsafe { handleapi::GetHandleInformation(event.get_handle(), &mut flags) },
            0
        );
        assert_eq!(flags & winbase::HANDLE_FLAG_INHERIT != 0, inherit);
    }
}

#[test]
fn a_temporary_privilege_is_as_before_in_the_end() {
    // Every user has it, and it's turned off at first.
    const NAME: &str = "SeIncreaseWorkingSetPrivilege";

    let mut id = winnt::LUID {
        LowPart: 0,
        HighPart: 0,
    };
    let found = unsafe {
        winbase::LookupPrivilegeValueW(std::ptr::null(), wide(NAME).as_ptr(), &mut id)
    };
    assert_ne!(found, 0);
    let is_enabled = || {
        let information = TokenInformation::new(winnt::TokenPrivileges, null_mut()).unwrap();
        let privileges = unsafe { information.info::<winnt::TOKEN_PRIVILEGES>() };
        let first = privileges.Privileges.as_ptr();
        (0..privileges.PrivilegeCount as usize)
            .map(|index| unsafe { std::ptr::read_unaligned(first.add(index)) })
            .any(|privilege| {
                let luid = privilege.Luid;
                (luid.LowPart, luid.HighPart) == (id.LowPart, id.HighPart)
                    && privilege.Attributes & winnt::SE_PRIVILEGE_ENABLED != 0
            })
    };

    // A thread without a token of its own has none afterwards either.
    assert!(!is_enabled());
    {
        let _privilege = TemporaryPrivilege::new(NAME).unwrap();
        assert!(is_enabled());
    }
    assert!(!is_enabled());

    // A thread with a token keeps it.
    assert_ne!(
        unsafe { securitybaseapi::ImpersonateSelf(winnt::SecurityImpersonation) },
        0
    );
    {
        let _privilege = TemporaryPrivilege::new(NAME).unwrap();
        assert!(is_enabled());
        {
            let _again = TemporaryPrivilege::new(NAME).unwrap();
            assert!(is_enabled());
        }
        // It was on already, so it stays on.
        assert!(is_enabled());
    }
    assert!(!is_enabled());
    assert_ne!(unsafe { securitybaseapi::RevertToSelf() }, 0);
}

#[test]
fn a_descriptor_can_have_no_list() {
    let dacl = |text: &str| {
        let mut descriptor = LocalSecurityDescriptor::new();
        let converted = unsafe {
            winapi::shared::sddl::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(text).as_ptr(),
                1,
                descriptor.ptr_mut(),
                null_mut(),
            )
        };
        assert_ne!(converted, 0);
        descriptor.get_dacl().unwrap()
    };
    assert_eq!(dacl("D:(A;;GA;;;SY)").unwrap().get().AceCount, 1);
    assert!(dacl("O:SY").is_none());
    // The list is there, but it is a null pointer: everybody may do everything.
    assert!(dacl("D:NO_ACCESS_CONTROL").is_none());
}
