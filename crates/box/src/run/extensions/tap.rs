//! What the `ingress` and `egress` taps share: how a tap frame is rendered, and how headers and
//! bytes are written into it.

use base64::Engine as _;
use serde::Serialize;
use serde_json::{Map, Value};

/// The most body bytes one `ingress.data` or `egress.data` frame carries; a longer chunk is sent
/// as several frames at consecutive offsets.
pub(crate) const FRAME_BODY_BYTES: usize = 48 * 1024;

/// The bytes a frame adds to what it carries, at most, when it is sized before it is rendered.
pub(crate) const FRAME_OVERHEAD_BYTES: usize = 512;

/// The rendered length of `bytes` in base64.
pub(crate) fn base64_length(bytes: usize) -> usize {
    bytes.div_ceil(3) * 4
}

/// `bytes` in standard base64.
pub(crate) fn base64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Header pairs as one JSON object: names in lowercase, and a repeated name's values joined by
/// `, ` in the order they came.
pub(crate) fn header_object(headers: &[(String, String)]) -> Map<String, Value> {
    let mut object = Map::new();
    for (name, value) in headers {
        let name = name.to_ascii_lowercase();
        match object.get_mut(&name) {
            Some(Value::String(held)) => {
                held.push_str(", ");
                held.push_str(value);
            }
            _ => {
                object.insert(name, Value::String(value.clone()));
            }
        }
    }
    object
}

/// One frame line: `{"type":…,"seq":…,"lost":…,<body's fields>}`.
pub(crate) fn frame(kind: &str, seq: u64, lost: u64, body: &impl Serialize) -> Vec<u8> {
    let mut line = format!("{{\"type\":\"{kind}\",\"seq\":{seq},\"lost\":{lost}").into_bytes();
    let fields = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    // The body is one object; its fields follow the frame's own.
    if fields.len() > 2 {
        line.push(b',');
        line.extend_from_slice(&fields[1..fields.len() - 1]);
    }
    line.extend_from_slice(b"}\n");
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_are_one_object_with_lowercase_names_and_joined_repeats() {
        let object = header_object(&[
            ("Accept".to_string(), "a".to_string()),
            ("x-two".to_string(), "1".to_string()),
            ("X-Two".to_string(), "2".to_string()),
        ]);
        assert_eq!(
            Value::Object(object),
            serde_json::json!({"accept": "a", "x-two": "1, 2"})
        );
    }

    #[test]
    fn a_frame_carries_its_type_number_losses_and_fields() {
        let line = frame(
            "ingress.close",
            3,
            1,
            &serde_json::json!({"invocation": "inv-1"}),
        );
        assert!(line.ends_with(b"}\n"));
        let value: Value = serde_json::from_slice(&line).expect("one JSON object");
        assert_eq!(
            value,
            serde_json::json!({"type": "ingress.close", "seq": 3, "lost": 1, "invocation": "inv-1"})
        );
        let empty: Value = serde_json::from_slice(&frame("x", 1, 0, &serde_json::json!({})))
            .expect("one JSON object");
        assert_eq!(empty, serde_json::json!({"type": "x", "seq": 1, "lost": 0}));
    }

    #[test]
    fn base64_lengths_are_exact() {
        for length in [0, 1, 2, 3, 4, FRAME_BODY_BYTES] {
            assert_eq!(base64(&vec![0; length]).len(), base64_length(length));
        }
    }
}
