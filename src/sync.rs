// Copyright (c) 2019-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! Event objects.

use crate::handle::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle, from_raw_checked};
use crate::sys::{check, timeout_ms, wide_argument};
use std::time::Duration;
use windows_sys::Win32::Foundation::{WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::{
    CreateEventW, EVENT_ALL_ACCESS, OpenEventW, ResetEvent, SetEvent, WaitForSingleObject,
};
use winerror_rs::{Error, Result, codes};

/// How a wait ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
        Self::create(manual_reset, initially_set, None)
    }

    /// Creates a named event, or opens it if it already exists. An event that
    /// exists stays as it is, whatever the other arguments say.
    pub fn new_named(name: &str, manual_reset: bool, initially_set: bool) -> Result<Self> {
        Self::create(manual_reset, initially_set, Some(name))
    }

    /// Opens an existing named event with full access.
    pub fn open(name: &str) -> Result<Self> {
        let name = wide_argument(name)?;
        // SAFETY: `name` is NUL-terminated and lives across the call.
        let raw = unsafe { OpenEventW(EVENT_ALL_ACCESS, 0, name.as_ptr()) };
        // SAFETY: a fresh handle from OpenEventW, or a failure marker.
        unsafe { from_raw_checked(raw) }.map(Event)
    }

    fn create(manual_reset: bool, initially_set: bool, name: Option<&str>) -> Result<Self> {
        let name = name.map(wide_argument).transpose()?;
        let name_ptr = name.as_ref().map_or(core::ptr::null(), |n| n.as_ptr());
        // SAFETY: null security attributes are allowed, and `name_ptr` is null
        // or a NUL-terminated string that lives across the call.
        let raw = unsafe {
            CreateEventW(
                core::ptr::null(),
                manual_reset.into(),
                initially_set.into(),
                name_ptr,
            )
        };
        // SAFETY: a fresh handle from CreateEventW, or null on failure.
        unsafe { from_raw_checked(raw) }.map(Event)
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
    /// forever; timeouts are rounded up to milliseconds.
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
        let created = Event::new_named(&name, true, false).unwrap();
        let opened = Event::open(&name).unwrap();
        opened.set().unwrap();
        assert_eq!(created.wait(Some(Duration::ZERO)).unwrap(), Wait::Signaled);
        let missing = Event::open("winutils-rs-test-no-such-event").unwrap_err();
        assert_eq!(missing.code(), codes::ERROR_FILE_NOT_FOUND);
    }
}
