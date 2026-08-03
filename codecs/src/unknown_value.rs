use crate::{PerCodecError, PerCodecErrorCause};
use serde::de::Error as _;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::ops::Deref;

/// Maximum number of opaque content octets included in generated JSON.
///
/// The decoder always retains the complete value in memory for cursor recovery and lossless
/// re-encoding. Only its diagnostic JSON representation is bounded.
pub const UNKNOWN_VALUE_JSON_PREFIX_LIMIT: usize = 4096;

/// Opaque PER open-type content retained when the compiled ASN.1 schema cannot decode a value.
#[derive(Clone, Eq, PartialEq)]
pub struct UnknownValue {
    bytes: Vec<u8>,
    original_length: usize,
}

impl UnknownValue {
    pub fn new(bytes: Vec<u8>) -> Self {
        let original_length = bytes.len();
        Self {
            bytes,
            original_length,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn original_length(&self) -> usize {
        self.original_length
    }

    pub fn is_complete(&self) -> bool {
        self.bytes.len() == self.original_length
    }
}

impl From<Vec<u8>> for UnknownValue {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

impl AsRef<[u8]> for UnknownValue {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl Deref for UnknownValue {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_bytes()
    }
}

impl fmt::Debug for UnknownValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let prefix_length = self.bytes.len().min(64);
        formatter
            .debug_struct("UnknownValue")
            .field("hex_prefix", &encode_hex(&self.bytes[..prefix_length]))
            .field("original_length", &self.original_length)
            .field("truncated", &(prefix_length < self.original_length))
            .finish()
    }
}

impl Serialize for UnknownValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let prefix_length = self.bytes.len().min(UNKNOWN_VALUE_JSON_PREFIX_LIMIT);
        let mut state = serializer.serialize_struct("UnknownValue", 3)?;
        state.serialize_field("hex", &encode_hex(&self.bytes[..prefix_length]))?;
        state.serialize_field("original_length", &self.original_length)?;
        state.serialize_field("truncated", &(prefix_length < self.original_length))?;
        state.end()
    }
}

#[derive(Deserialize)]
struct UnknownValueJson {
    hex: String,
    original_length: usize,
    truncated: bool,
}

impl<'de> Deserialize<'de> for UnknownValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = UnknownValueJson::deserialize(deserializer)?;
        if value.hex.len() > UNKNOWN_VALUE_JSON_PREFIX_LIMIT * 2 {
            return Err(D::Error::custom(
                "opaque value hex prefix exceeds 4096 octets",
            ));
        }
        let bytes = decode_hex(&value.hex).map_err(D::Error::custom)?;
        if value.original_length < bytes.len() {
            return Err(D::Error::custom(
                "opaque value original_length is shorter than its hex prefix",
            ));
        }
        if value.truncated != (value.original_length > bytes.len()) {
            return Err(D::Error::custom(
                "opaque value truncated flag does not match original_length",
            ));
        }
        Ok(Self {
            bytes,
            original_length: value.original_length,
        })
    }
}

/// Abstraction used by the codec derives so handwritten catch-alls may keep using `Vec<u8>`
/// while compiler-generated values use bounded-JSON [`UnknownValue`].
pub trait OpenTypeValue: Sized {
    fn from_open_type_bytes(bytes: Vec<u8>) -> Self;
    fn complete_open_type_bytes(&self) -> Result<&[u8], PerCodecError>;
}

impl OpenTypeValue for Vec<u8> {
    fn from_open_type_bytes(bytes: Vec<u8>) -> Self {
        bytes
    }

    fn complete_open_type_bytes(&self) -> Result<&[u8], PerCodecError> {
        Ok(self)
    }
}

impl OpenTypeValue for UnknownValue {
    fn from_open_type_bytes(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }

    fn complete_open_type_bytes(&self) -> Result<&[u8], PerCodecError> {
        if self.is_complete() {
            Ok(self.as_bytes())
        } else {
            Err(PerCodecError::new(
                PerCodecErrorCause::EncodeNotSupported,
                format!(
                    "cannot re-encode truncated opaque value (retained {}, original {})",
                    self.bytes.len(),
                    self.original_length
                ),
            ))
        }
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

fn decode_hex(value: &str) -> Result<Vec<u8>, &'static str> {
    if value.len() & 1 != 0 {
        return Err("opaque value hex must contain complete octets");
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = decode_nibble(pair[0])?;
            let low = decode_nibble(pair[1])?;
            Ok((high << 4) | low)
        })
        .collect()
}

fn decode_nibble(value: u8) -> Result<u8, &'static str> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        _ => Err("opaque value hex must be lowercase hexadecimal"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_unknown_value_json_round_trips_losslessly() {
        let original = UnknownValue::new(vec![0xde, 0xad, 0xbe, 0xef]);
        let json = serde_json::to_value(&original).unwrap();
        assert_eq!(json["hex"], "deadbeef");
        assert_eq!(json["original_length"], 4);
        assert_eq!(json["truncated"], false);

        let decoded: UnknownValue = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, original);
        assert!(decoded.is_complete());
    }

    #[test]
    fn large_unknown_value_json_is_bounded_and_marked_truncated() {
        let original = UnknownValue::new((0..20_000).map(|index| (index % 251) as u8).collect());
        let json = serde_json::to_string(&original).unwrap();
        assert!(json.len() < 9_000);

        let diagnostic: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(diagnostic["hex"].as_str().unwrap().len(), 8_192);
        assert_eq!(diagnostic["original_length"], 20_000);
        assert_eq!(diagnostic["truncated"], true);

        let decoded: UnknownValue = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.as_bytes().len(), UNKNOWN_VALUE_JSON_PREFIX_LIMIT);
        assert_eq!(decoded.original_length(), 20_000);
        assert!(!decoded.is_complete());
        assert!(decoded.complete_open_type_bytes().is_err());
    }
}
