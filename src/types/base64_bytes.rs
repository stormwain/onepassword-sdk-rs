//! Base64 byte serialization matching Go's `encoding/json` `[]byte` format.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Deserializer, Serializer};

pub(crate) fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&STANDARD.encode(bytes))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum BytesWire {
    Base64(String),
    Seq(Vec<u8>),
}

pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    match BytesWire::deserialize(deserializer)? {
        BytesWire::Base64(encoded) => STANDARD.decode(encoded).map_err(serde::de::Error::custom),
        BytesWire::Seq(bytes) => Ok(bytes),
    }
}

pub(crate) fn decode_json_bytes(raw: &str) -> crate::errors::Result<Vec<u8>> {
    match serde_json::from_str::<BytesWire>(raw)? {
        BytesWire::Base64(encoded) => {
            STANDARD
                .decode(encoded)
                .map_err(|_| crate::errors::Error::Runtime {
                    kind: crate::errors::RuntimeErrorKind::InvalidResponse,
                })
        }
        BytesWire::Seq(bytes) => Ok(bytes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_binary_bytes_with_nuls() {
        let payload = b"dummy\0key\n".to_vec();
        let encoded = serde_json::to_string(&STANDARD.encode(&payload)).expect("encode");
        let decoded = decode_json_bytes(&encoded).expect("decode base64");
        assert_eq!(decoded, payload);
    }

    #[test]
    fn decodes_json_byte_array() {
        let decoded = decode_json_bytes("[100,0,10]").expect("decode array");
        assert_eq!(decoded, vec![100, 0, 10]);
    }
}
