// Copyright (c) 2019-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! Event objects.

use crate::handle::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle, from_raw_checked};
use crate::security::SecurityDescriptor;
use crate::sys::{check, timeout_ms};
use crate::wide;
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, GetLastError, SetLastError, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Threading::{
    CreateEventW, EVENT_MODIFY_STATE, OpenEventW, ResetEvent, SYNCHRONIZATION_SYNCHRONIZE,
    SetEvent, WaitForSingleObject,
};
use winerror_rs::{Error, Result, codes};

/// How a wait ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "the timeout may have passed"]
pub enum Wait {
    /// The object was signaled.
    Signaled,
    /// The timeout passed first.
    TimedOut,
}

/// A Win32 event object, closed on drop.
///
/// ```
/// use std::time::Duration;
/// use winutils_rs::sync::{Event, Wait};
///
/// let ready = Event::new(true, false)?;
/// assert_eq!(ready.wait(Some(Duration::ZERO))?, Wait::TimedOut);
/// ready.set()?;
/// assert_eq!(ready.wait(None)?, Wait::Signaled);
/// # Ok::<(), winerror_rs::Error>(())
/// ```
#[derive(Debug)]
pub struct Event(OwnedHandle);

impl Event {
    /// Creates an unnamed event. A manual-reset event stays signaled until
    /// [`Event::reset`]; an auto-reset event releases one waiter and resets
    /// itself.
    pub fn new(manual_reset: bool, initially_set: bool) -> Result<Self> {
        Self::create(None, manual_reset, initially_set, None).map(|(event, _)| event)
    }

    /// Creates a named event, or opens it if it already exists, and returns
    /// whether it was created. An event that exists stays as it is, whatever
    /// the other arguments say.
    ///
    /// `security` says who else may open it. By default, that's whoever the
    /// access token of this process allows: usually the same user,
    /// administrators and the system.
    ///
    /// Opening an event here needs full access to it. [`Event::open`] needs
    /// less.
    pub fn new_named(
        name: &str,
        manual_reset: bool,
        initially_set: bool,
        security: Option<&SecurityDescriptor>,
    ) -> Result<(Self, bool)> {
        Self::create(Some(name), manual_reset, initially_set, security)
    }

    /// Opens a named event that exists, to wait for it, and to set and reset
    /// it.
    pub fn open(name: &str) -> Result<Self> {
        let name = wide::argument(name)?;
        let access = EVENT_MODIFY_STATE | SYNCHRONIZATION_SYNCHRONIZE;
        // SAFETY: `name` is NUL-terminated and lives across the call.
        let raw = unsafe { OpenEventW(access, 0, name.as_ptr()) };
        // SAFETY: a fresh handle from OpenEventW, or a failure marker.
        unsafe { from_raw_checked(raw) }.map(Event)
    }

    /// Creates or opens an event, and returns whether it was created.
    fn create(
        name: Option<&str>,
        manual_reset: bool,
        initially_set: bool,
        security: Option<&SecurityDescriptor>,
    ) -> Result<(Self, bool)> {
        let name = name.map(wide::argument).transpose()?;
        let name = name.as_ref().map_or(core::ptr::null(), |n| n.as_ptr());
        let security = security.map(|descriptor| SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.as_ptr(),
            bInheritHandle: 0,
        });
        let security = security
            .as_ref()
            .map_or(core::ptr::null(), |s| s as *const _);
        // SAFETY: `security` is null or leads to attributes with a valid
        // descriptor, and `name` is null or a NUL-terminated string. Both live
        // across the call. The last error is plain thread-local state.
        let (raw, last) = unsafe {
            SetLastError(0);
            let raw = CreateEventW(security, manual_reset.into(), initially_set.into(), name);
            (raw, GetLastError())
        };
        // SAFETY: a fresh handle from CreateEventW, or null on failure.
        let event = unsafe { from_raw_checked(raw) }?;
        Ok((Event(event), last != ERROR_ALREADY_EXISTS))
    }

    /// Signals the event.
    pub fn set(&self) -> Result<()> {
        // SAFETY: the handle is a valid event for the life of `self`.
        check(unsafe { SetEvent(self.0.as_raw_handle()) })
    }

    /// Returns the event to the unsignaled state.
    pub fn reset(&self) -> Result<()> {
        // SAFETY: the handle is a valid event for the life of `self`.
        check(unsafe { ResetEvent(self.0.as_raw_handle()) })
    }

    /// Waits until the event is signaled or `timeout` passes. `None` waits
    /// forever, and so does a timeout of 50 days or more. Others are rounded
    /// up to milliseconds.
    pub fn wait(&self, timeout: Option<Duration>) -> Result<Wait> {
        // SAFETY: the handle is a valid event for the life of `self`.
        match unsafe { WaitForSingleObject(self.0.as_raw_handle(), timeout_ms(timeout)) } {
            WAIT_OBJECT_0 => Ok(Wait::Signaled),
            WAIT_TIMEOUT => Ok(Wait::TimedOut),
            WAIT_FAILED => Err(Error::from_last_error()),
            other => Err(Error::with_detail(
                codes::E_UNEXPECTED,
                format!("WaitForSingleObject returned {other:#x}"),
            )),
        }
    }
}

impl AsHandle for Event {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

impl From<Event> for OwnedHandle {
    fn from(event: Event) -> Self {
        event.0
    }
}

/// For an event that another function made. With a handle of something else,
/// [`Event::set`] and [`Event::reset`] fail.
impl From<OwnedHandle> for Event {
    fn from(handle: OwnedHandle) -> Self {
        Event(handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_reset_releases_once() {
        let e = Event::new(false, true).unwrap();
        assert_eq!(e.wait(Some(Duration::ZERO)).unwrap(), Wait::Signaled);
        assert_eq!(e.wait(Some(Duration::ZERO)).unwrap(), Wait::TimedOut);
    }

    #[test]
    fn manual_reset_stays_set_until_reset() {
        let e = Event::new(true, false).unwrap();
        e.set().unwrap();
        assert_eq!(e.wait(Some(Duration::ZERO)).unwrap(), Wait::Signaled);
        assert_eq!(e.wait(Some(Duration::ZERO)).unwrap(), Wait::Signaled);
        e.reset().unwrap();
        assert_eq!(
            e.wait(Some(Duration::from_millis(10))).unwrap(),
            Wait::TimedOut
        );
    }

    #[test]
    fn signals_across_threads() {
        let e = std::sync::Arc::new(Event::new(true, false).unwrap());
        let setter = std::thread::spawn({
            let e = e.clone();
            move || e.set().unwrap()
        });
        assert_eq!(
            e.wait(Some(Duration::from_secs(10))).unwrap(),
            Wait::Signaled
        );
        setter.join().unwrap();
    }

    #[test]
    fn named_events_open() {
        let name = format!("winutils-rs-test-{}", std::process::id());
        let (event, created) = Event::new_named(&name, true, false, None).unwrap();
        assert!(created);
        // One that exists stays as it is, here not signaled.
        let (same, created) = Event::new_named(&name, false, true, None).unwrap();
        assert!(!created);
        assert_eq!(same.wait(Some(Duration::ZERO)).unwrap(), Wait::TimedOut);

        let opened = Event::open(&name).unwrap();
        opened.set().unwrap();
        for event in [&event, &same, &opened] {
            assert_eq!(event.wait(Some(Duration::ZERO)).unwrap(), Wait::Signaled);
        }
        opened.reset().unwrap();
        let event = Event::from(OwnedHandle::from(event));
        assert_eq!(event.wait(Some(Duration::ZERO)).unwrap(), Wait::TimedOut);

        let missing = Event::open("winutils-rs-test-no-such-event").unwrap_err();
        assert_eq!(missing.code(), codes::ERROR_FILE_NOT_FOUND);
    }

    #[test]
    fn a_descriptor_says_who_may_open_an_event() {
        let name = format!("winutils-rs-test-{}-access", std::process::id());
        // Everyone may wait for it and set it, which is less than full access.
        let security = SecurityDescriptor::from_sddl("D:P(A;;0x100002;;;WD)").unwrap();
        let (_event, created) = Event::new_named(&name, true, false, Some(&security)).unwrap();
        assert!(created);
        Event::open(&name).unwrap().set().unwrap();
        let error = Event::new_named(&name, true, false, None).unwrap_err();
        assert_eq!(error.code(), codes::ERROR_ACCESS_DENIED);

        // Nobody may.
        let name = format!("{name}-none");
        let security = SecurityDescriptor::from_sddl("D:P").unwrap();
        let _event = Event::new_named(&name, true, false, Some(&security)).unwrap();
        let error = Event::open(&name).unwrap_err();
        assert_eq!(error.code(), codes::ERROR_ACCESS_DENIED);
    }
}
