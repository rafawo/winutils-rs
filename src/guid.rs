// Copyright (c) 2019-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! A GUID type that works on every platform.

use core::fmt;
use core::str::FromStr;
use winerror_rs::{Error, codes};

/// A globally unique identifier, laid out exactly like the Windows `GUID`
/// structure.
///
/// It parses from the hyphenated form, with or without braces and in either
/// case, and displays as lowercase hyphenated text without braces, which is
/// the form JSON APIs such as the Host Compute Service use. `{:#}` adds the
/// braces.
///
/// ```
/// use winutils_rs::guid::Guid;
///
/// let id: Guid = "6f8b7e3a-0c1d-4b2a-9e5f-3a2b1c0d9e8f".parse()?;
/// assert_eq!(format!("{id:#}"), "{6f8b7e3a-0c1d-4b2a-9e5f-3a2b1c0d9e8f}");
/// assert_eq!(id.data1, 0x6f8b7e3a);
/// assert!(Guid::NIL.is_nil());
/// # Ok::<(), winerror_rs::Error>(())
/// ```
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Guid {
    /// The first 4 bytes, as a little-endian integer.
    pub data1: u32,
    /// The next 2 bytes, as a little-endian integer.
    pub data2: u16,
    /// The next 2 bytes, as a little-endian integer.
    pub data3: u16,
    /// The last 8 bytes, in order.
    pub data4: [u8; 8],
}

impl Guid {
    /// The all-zero GUID (`GUID_NULL`).
    pub const NIL: Guid = Guid::from_fields(0, 0, 0, [0; 8]);

    /// Builds a GUID from its four fields.
    pub const fn from_fields(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        Guid {
            data1,
            data2,
            data3,
            data4,
        }
    }

    /// Builds a GUID from a 128-bit value written the way the text form reads,
    /// so `Guid::from_u128(0x6f8b7e3a_0c1d_4b2a_9e5f_3a2b1c0d9e8f)` is
    /// `6f8b7e3a-0c1d-4b2a-9e5f-3a2b1c0d9e8f`.
    pub const fn from_u128(value: u128) -> Self {
        let tail = (value as u64).to_be_bytes();
        Guid {
            data1: (value >> 96) as u32,
            data2: (value >> 80) as u16,
            data3: (value >> 64) as u16,
            data4: tail,
        }
    }

    /// Returns the GUID as a 128-bit value in text order; the inverse of
    /// [`Guid::from_u128`].
    pub const fn to_u128(self) -> u128 {
        ((self.data1 as u128) << 96)
            | ((self.data2 as u128) << 80)
            | ((self.data3 as u128) << 64)
            | (u64::from_be_bytes(self.data4) as u128)
    }

    /// Returns `true` for [`Guid::NIL`].
    pub const fn is_nil(&self) -> bool {
        self.to_u128() == 0
    }

    /// Creates a new random GUID with `CoCreateGuid`.
    #[cfg(windows)]
    pub fn new() -> winerror_rs::Result<Self> {
        let mut guid = windows_sys::core::GUID {
            data1: 0,
            data2: 0,
            data3: 0,
            data4: [0; 8],
        };
        // SAFETY: `guid` is a valid, writable GUID.
        winerror_rs::HResult(unsafe { windows_sys::Win32::System::Com::CoCreateGuid(&mut guid) })
            .ok()?;
        Ok(Guid::from_fields(
            guid.data1, guid.data2, guid.data3, guid.data4,
        ))
    }

    fn parse(text: &str) -> Option<Self> {
        let inner = match text.strip_prefix('{') {
            Some(rest) => rest.strip_suffix('}')?,
            None => text,
        };
        let bytes = inner.as_bytes();
        if bytes.len() != 36 {
            return None;
        }
        let mut value: u128 = 0;
        for (i, &b) in bytes.iter().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                if b != b'-' {
                    return None;
                }
                continue;
            }
            let digit = (b as char).to_digit(16)?;
            value = (value << 4) | digit as u128;
        }
        Some(Guid::from_u128(value))
    }
}

impl FromStr for Guid {
    type Err = Error;

    /// Parses `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, optionally in braces.
    /// Fails with `E_INVALIDARG`.
    fn from_str(text: &str) -> winerror_rs::Result<Self> {
        Guid::parse(text)
            .ok_or_else(|| Error::with_detail(codes::E_INVALIDARG, format!("not a GUID: {text:?}")))
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d = &self.data4;
        if f.alternate() {
            f.write_str("{")?;
        }
        write!(
            f,
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            self.data1, self.data2, self.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
        )?;
        if f.alternate() {
            f.write_str("}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Guid({self})")
    }
}

impl From<u128> for Guid {
    fn from(value: u128) -> Self {
        Guid::from_u128(value)
    }
}

impl From<Guid> for u128 {
    fn from(guid: Guid) -> Self {
        guid.to_u128()
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Guid {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Guid {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = Guid;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a GUID string such as 6f8b7e3a-0c1d-4b2a-9e5f-3a2b1c0d9e8f")
            }
            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Guid, E> {
                Guid::parse(text)
                    .ok_or_else(|| E::invalid_value(serde::de::Unexpected::Str(text), &self))
            }
        }
        deserializer.deserialize_str(Visitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "6f8b7e3a-0c1d-4b2a-9e5f-3a2b1c0d9e8f";
    const VALUE: Guid = Guid::from_u128(0x6f8b7e3a_0c1d_4b2a_9e5f_3a2b1c0d9e8f);

    #[test]
    fn fields_follow_text_order() {
        assert_eq!(VALUE.data1, 0x6f8b7e3a);
        assert_eq!(VALUE.data2, 0x0c1d);
        assert_eq!(VALUE.data3, 0x4b2a);
        assert_eq!(
            VALUE.data4,
            [0x9e, 0x5f, 0x3a, 0x2b, 0x1c, 0x0d, 0x9e, 0x8f]
        );
        assert_eq!(VALUE.to_u128(), 0x6f8b7e3a_0c1d_4b2a_9e5f_3a2b1c0d9e8f);
    }

    #[test]
    fn parses_every_accepted_form() {
        for text in [TEXT, &TEXT.to_uppercase(), &format!("{{{TEXT}}}")] {
            assert_eq!(text.parse::<Guid>().unwrap(), VALUE, "{text}");
        }
    }

    #[test]
    fn rejects_malformed_text() {
        for text in [
            "",
            "6f8b7e3a0c1d4b2a9e5f3a2b1c0d9e8f",
            "{6f8b7e3a-0c1d-4b2a-9e5f-3a2b1c0d9e8f",
            "6f8b7e3a-0c1d-4b2a-9e5f-3a2b1c0d9e8g",
            "6f8b7e3a-0c1d-4b2a+9e5f-3a2b1c0d9e8f",
            "6f8b7e3a-0c1d-4b2a-9e5f-3a2b1c0d9e8f0",
            "+f8b7e3a-0c1d-4b2a-9e5f-3a2b1c0d9e8f",
        ] {
            let err = text.parse::<Guid>().unwrap_err();
            assert_eq!(err.code(), codes::E_INVALIDARG, "{text}");
        }
    }

    #[test]
    fn displays_lowercase_with_optional_braces() {
        assert_eq!(VALUE.to_string(), TEXT);
        assert_eq!(format!("{VALUE:#}"), format!("{{{TEXT}}}"));
        assert_eq!(format!("{VALUE:?}"), format!("Guid({TEXT})"));
        assert_eq!(
            Guid::NIL.to_string(),
            "00000000-0000-0000-0000-000000000000"
        );
    }

    #[test]
    fn nil_is_default() {
        assert!(Guid::default().is_nil());
        assert!(!VALUE.is_nil());
    }

    #[cfg(feature = "serde")]
    #[test]
    fn serde_round_trip() {
        let json = serde_json::to_string(&VALUE).unwrap();
        assert_eq!(json, format!("\"{TEXT}\""));
        assert_eq!(serde_json::from_str::<Guid>(&json).unwrap(), VALUE);
        assert!(serde_json::from_str::<Guid>("\"nope\"").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn new_guids_differ() {
        let a = Guid::new().unwrap();
        let b = Guid::new().unwrap();
        assert_ne!(a, b);
        assert!(!a.is_nil());
    }
}
