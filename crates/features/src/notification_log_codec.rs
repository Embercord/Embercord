//! Source notification-log JSON, including JS body strings with lone UTF-16
//! surrogates. Only the body string requires a separate codec; serde validates
//! the array, record schema, normal strings and numeric timestamp.
//!
//! Unsupported or malformed records fail the complete load. A storage provider
//! must retain the old bytes on failure, never substitute an empty log.

use crate::notifications::{DisplayData, LogEntry, LogIdentity};
use serde::Deserialize;
use serde_json::value::RawValue;
use std::{error::Error, fmt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CodecError;

impl fmt::Display for CodecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A log can contain private text. Never expose parser diagnostics.
        formatter.write_str("notification log has malformed or unsupported data")
    }
}

impl Error for CodecError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredEntry {
    title: String,
    body: Box<RawValue>,
    #[serde(default)]
    icon: Option<String>,
    #[serde(default)]
    image: Option<String>,
    #[serde(default)]
    color: Option<String>,
    timestamp: i64,
    id: String,
}

/// Decode the known source schema. Unknown fields are refused rather than
/// silently removed during the next atomic log update. Optional null strings
/// resolve to None, matching DisplayData; encoding omits these absent values.
pub fn decode(bytes: &[u8]) -> Result<Vec<LogEntry>, CodecError> {
    let records: Vec<StoredEntry> = serde_json::from_slice(bytes).map_err(|_| CodecError)?;
    records
        .into_iter()
        .map(|record| {
            Ok(LogEntry {
                data: DisplayData {
                    title: record.title,
                    body: decode_body(record.body.get())?,
                    icon: record.icon,
                    image: record.image,
                    color: record.color,
                },
                identity: LogIdentity {
                    timestamp_ms: record.timestamp,
                    id: record.id,
                },
            })
        })
        .collect()
}

/// Use the existing source entry encoder. The stored body remains a JSON
/// string (never an array), and no callback, native handle or rich body enters
/// this format.
pub fn encode(entries: &[LogEntry]) -> Vec<u8> {
    let mut json = String::from("[");
    for (index, entry) in entries.iter().enumerate() {
        if index != 0 {
            json.push(',');
        }
        json.push_str(&entry.to_json());
    }
    json.push(']');
    json.into_bytes()
}

/// RawValue already validated JSON syntax and UTF-8. Decode only a string
/// token, retaining every escaped UTF-16 unit instead of requiring a Unicode
/// scalar value as Rust String does. Literal supplementary characters become
/// the same two units that a JS string contains.
fn decode_body(raw: &str) -> Result<Vec<u16>, CodecError> {
    if !raw.starts_with('"') || !raw.ends_with('"') || raw.len() < 2 {
        return Err(CodecError);
    }
    let mut units = Vec::new();
    let mut characters = raw[1..raw.len() - 1].chars();
    while let Some(character) = characters.next() {
        if character == '\\' {
            let unit = match characters.next().ok_or(CodecError)? {
                '"' => b'"' as u16,
                '\\' => b'\\' as u16,
                '/' => b'/' as u16,
                'b' => 0x08,
                'f' => 0x0c,
                'n' => 0x0a,
                'r' => 0x0d,
                't' => 0x09,
                'u' => {
                    let mut unit = 0;
                    for _ in 0..4 {
                        let digit = characters.next().ok_or(CodecError)?;
                        if !digit.is_ascii_hexdigit() {
                            return Err(CodecError);
                        }
                        unit = (unit << 4) | digit.to_digit(16).ok_or(CodecError)? as u16;
                    }
                    unit
                }
                _ => return Err(CodecError),
            };
            units.push(unit);
        } else {
            if character == '"' || character < '\u{20}' {
                return Err(CodecError);
            }
            let mut buffer = [0; 2];
            units.extend_from_slice(character.encode_utf16(&mut buffer));
        }
    }
    Ok(units)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_body_round_trip_preserves_utf16_and_plain_log_fields() {
        let json = r##"[{"title":"Synthetic ü title","body":"é😀\ud83d\ude00\ud83dX\ude00\"\\\/\b\f\n\r\t\u0000","timestamp":-42,"id":"local-id","icon":"icon","image":"image","color":"#ff0000"}]"##;
        let entries = decode(json.as_bytes()).unwrap();
        let mut body: Vec<u16> = "é😀😀".encode_utf16().collect();
        body.extend([
            0xd83d,
            b'X' as u16,
            0xde00,
            0x22,
            0x5c,
            0x2f,
            0x08,
            0x0c,
            0x0a,
            0x0d,
            0x09,
            0,
        ]);
        assert_eq!(entries[0].data.body, body);
        assert_eq!(entries[0].data.title, "Synthetic ü title");
        assert_eq!(entries[0].identity.timestamp_ms, -42);
        assert_eq!(entries[0].identity.id, "local-id");
        assert_eq!(entries[0].data.icon.as_deref(), Some("icon"));
        assert_eq!(entries[0].data.image.as_deref(), Some("image"));
        assert_eq!(entries[0].data.color.as_deref(), Some("#ff0000"));
        let encoded = encode(&entries);
        assert_eq!(decode(&encoded).unwrap(), entries);
        let text = std::str::from_utf8(&encoded).unwrap();
        assert!(text.contains("\"body\":\""));
        assert!(!text.contains("onClick"));
        assert!(!text.contains("onClose"));
        assert!(!text.contains("richBody"));
    }

    #[test]
    fn empty_log_optional_values_and_integer_timestamps_are_supported() {
        assert!(decode(b"[]").unwrap().is_empty());
        assert_eq!(encode(&[]), b"[]");
        let entries = decode(br#"[{"title":"t","body":"\ud800","timestamp":9223372036854775807,"id":"id","icon":null}]"#).unwrap();
        assert_eq!(entries[0].identity.timestamp_ms, i64::MAX);
        assert_eq!(entries[0].data.body, [0xd800]);
        assert_eq!(entries[0].data.icon, None);
        assert_eq!(entries[0].data.image, None);
        assert_eq!(decode(&encode(&entries)).unwrap(), entries);
    }

    #[test]
    fn corrupt_or_unknown_records_refuse_the_complete_load() {
        for bytes in [
            b"null".as_slice(),
            b"{}",
            br#"[{"title":"t","body":[55296],"timestamp":1,"id":"id"}]"#,
            br#"[{"title":"t","body":"\u12xz","timestamp":1,"id":"id"}]"#,
            br#"[{"title":"t","body":"b","timestamp":1.5,"id":"id"}]"#,
            br#"[{"title":"t","body":"b","timestamp":1,"id":1}]"#,
            br#"[{"title":"t","body":"b","timestamp":1,"id":"id","onClick":"callback"}]"#,
            br#"[{"title":"t","body":"b","timestamp":1,"id":"id","futurePayload":null}]"#,
            br#"[{"title":"t","body":"b","timestamp":1,"id":"id"},{"body":"missing fields"}]"#,
        ] {
            assert_eq!(decode(bytes), Err(CodecError));
        }
    }
}
