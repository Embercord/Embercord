//! DraftWorkspace behavior from the local Vencord plugin (2026 Vencord contributors,
//! GPL-3.0-or-later). No persistence, clock, random source or composer access occurs here.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{cmp::Ordering, collections::BTreeMap};

pub const DATA_KEY: &str = "CustomDraftWorkspace_drafts";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DraftImportError {
    InvalidJson,
    ExpectedArray,
    InvalidRecord,
}

/// Parse an explicit JSON export of the Vencord DataStore key. Required source fields are checked,
/// but records remain JSON values so unknown fields and exact values survive the private import.
pub fn parse_vencord_drafts(bytes: &[u8]) -> Result<Vec<Value>, DraftImportError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| DraftImportError::InvalidJson)?;
    let Value::Array(records) = value else {
        return Err(DraftImportError::ExpectedArray);
    };
    if records.iter().any(|record| {
        let Some(fields) = record.as_object() else {
            return true;
        };
        let required_string = |name: &str| fields.get(name).is_some_and(Value::is_string);
        !required_string("id")
            || !required_string("name")
            || !required_string("content")
            || !fields.get("updatedAt").is_some_and(Value::is_number)
            // The source parameter can be undefined; JSON exports omit that property.
            || fields
                .get("channelId")
                .is_some_and(|channel| !channel.is_string())
    }) {
        return Err(DraftImportError::InvalidRecord);
    }
    Ok(records)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Options {
    pub show_chat_button: bool,
    pub max_drafts: f64,
    pub newest_first: bool,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            show_chat_button: true,
            max_drafts: 100.0,
            newest_first: true,
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedDraft {
    pub id: String,
    pub name: String,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    pub updated_at: f64,
    /// Source edit spreads the existing object; retain unfamiliar record fields on round trips.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Native adapters supply the source's generated ID, opening channel, locale-formatted current
/// time and update milliseconds. They must preserve imported IDs and use no account namespace.
pub struct NewDraft<'a> {
    pub id: &'a str,
    pub channel_id: Option<&'a str>,
    pub locale_time: &'a str,
    pub updated_at: f64,
}

fn trim(value: &str) -> &str {
    // ECMAScript WhiteSpace/LineTerminator, including BOM and excluding Rust's extra U+0085.
    value.trim_matches(|c| {
        matches!(c, '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{00a0}' | '\u{1680}'
            | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}'
            | '\u{205f}' | '\u{3000}' | '\u{feff}')
    })
}

/// The source disables the save button, rather than changing or trimming the saved content.
pub fn can_save(content: &str) -> bool {
    !trim(content).is_empty()
}

/// `Math.max(1, Number(value) || 1)` after the input adapter has performed Number conversion.
/// Fractions and positive infinity are deliberately not given an invented upper/integer limit.
pub fn maximum_from_number(value: f64) -> f64 {
    if value.is_nan() || value == 0.0 {
        1.0
    } else {
        value.max(1.0)
    }
}

fn slice_end(maximum: f64, length: usize) -> usize {
    // Imported numeric settings reach Math.max directly. JS propagates NaN, then slice converts
    // it to zero; Rust's f64::max would instead ignore NaN, so handle it explicitly.
    if maximum.is_nan() {
        0
    } else {
        maximum.max(1.0).trunc().min(length as f64) as usize
    }
}

/// Build the optimistic whole-array update. Native UI must persist it before resetting its editor.
/// Editing preserves IDs, channel and array position, and never reapplies the new-draft limit.
pub fn save(
    drafts: &[SavedDraft],
    editing_id: Option<&str>,
    name: &str,
    content: &str,
    new: NewDraft<'_>,
    maximum: f64,
) -> Vec<SavedDraft> {
    let name = trim(name);
    if let Some(editing_id) = editing_id.filter(|id| !id.is_empty()) {
        return drafts
            .iter()
            .map(|draft| {
                let mut next = draft.clone();
                if draft.id == editing_id {
                    if !name.is_empty() {
                        next.name = name.to_owned();
                    }
                    next.content = content.to_owned();
                    next.updated_at = new.updated_at;
                }
                next
            })
            .collect();
    }
    let mut next = Vec::with_capacity(drafts.len().saturating_add(1));
    next.push(SavedDraft {
        id: new.id.to_owned(),
        name: if name.is_empty() {
            format!("Draft {}", new.locale_time)
        } else {
            name.to_owned()
        },
        content: content.to_owned(),
        channel_id: new.channel_id.map(str::to_owned),
        updated_at: new.updated_at,
        extra: BTreeMap::new(),
    });
    next.extend_from_slice(drafts);
    next.truncate(slice_end(maximum, next.len()));
    next
}

/// Source deletion removes all matching IDs immediately, without confirmation or editor resets.
pub fn remove(drafts: &[SavedDraft], id: &str) -> Vec<SavedDraft> {
    drafts
        .iter()
        .filter(|draft| draft.id != id)
        .cloned()
        .collect()
}

/// Search only the name, one separating space and content; then sort stably by updatedAt.
/// The total saved count/empty-state is based on the original array, not this filtered result.
pub fn visible<'a>(
    drafts: &'a [SavedDraft],
    search: &str,
    newest_first: bool,
) -> Vec<&'a SavedDraft> {
    visible_indexed(drafts, search, newest_first)
        .into_iter()
        .map(|(_, draft)| draft)
        .collect()
}

/// Original indices let native callbacks retain one immutable array rather than copying text.
pub fn visible_indexed<'a>(
    drafts: &'a [SavedDraft],
    search: &str,
    newest_first: bool,
) -> Vec<(usize, &'a SavedDraft)> {
    let search = search.to_lowercase();
    let mut visible: Vec<_> = drafts
        .iter()
        .enumerate()
        .filter(|(_, draft)| {
            format!("{} {}", draft.name, draft.content)
                .to_lowercase()
                .contains(&search)
        })
        .collect();
    visible.sort_by(|(_, a), (_, b)| {
        let difference = if newest_first {
            b.updated_at - a.updated_at
        } else {
            a.updated_at - b.updated_at
        };
        difference.partial_cmp(&0.0).unwrap_or(Ordering::Equal)
    });
    visible
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vencord_import_preserves_order_content_and_unknown_values() {
        let source = serde_json::json!([
            {
                "id": "fixture-id-a",
                "name": "  Keep exact name  ",
                "content": "  exact\r\ntext\t",
                "channelId": "fixture-channel",
                "updatedAt": 1700000000.25,
                "futureField": {"nested": [1, true, null, "x"]}
            },
            {
                "id": "fixture-id-a",
                "name": "Second duplicate id stays",
                "content": "line one\nline two",
                "updatedAt": 12,
                "unknownFlag": false
            }
        ]);
        let encoded = serde_json::to_vec(&source).unwrap();
        let imported = parse_vencord_drafts(&encoded).unwrap();
        assert_eq!(serde_json::Value::Array(imported), source);

        let invalid = serde_json::json!([{
            "id": "fixture-id",
            "name": "Name",
            "content": 7,
            "updatedAt": 12
        }]);
        assert_eq!(
            parse_vencord_drafts(&serde_json::to_vec(&invalid).unwrap()),
            Err(DraftImportError::InvalidRecord)
        );
    }

    #[test]
    fn save_edit_search_and_delete_preserve_the_source_draft_lifecycle() {
        let make = |id, channel, stamp| NewDraft {
            id,
            channel_id: Some(channel),
            locale_time: "local date",
            updated_at: stamp,
        };
        let first = save(
            &[],
            None,
            "\u{feff} Note \n",
            " exact\ntext ",
            make("a", "one", 1.0),
            2.9,
        );
        assert_eq!(first[0].name, "Note");
        assert_eq!(first[0].content, " exact\ntext ");
        let second = save(&first, None, "", "Other", make("b", "two", 2.0), 2.9);
        assert_eq!(second[0].name, "Draft local date");
        let third = save(&second, None, "Third", "Text", make("c", "three", 3.0), 2.9);
        assert_eq!(
            third.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
            ["c", "b"]
        );
        let edited = save(
            &third,
            Some("b"),
            " \n",
            "Updated\n",
            make("unused", "elsewhere", 4.0),
            1.0,
        );
        assert_eq!(edited.len(), 2); // Lower limits do not trim edits.
        assert_eq!(
            (&edited[1].id, &edited[1].channel_id, &edited[1].name),
            (&second[0].id, &second[0].channel_id, &second[0].name)
        );
        assert_eq!(visible(&edited, "UPDATED", true)[0].id, "b");
        assert_eq!(visible(&edited, "", false)[0].id, "c");
        assert!(visible(&edited, "elsewhere", true).is_empty());
        assert_eq!(remove(&edited, "b").len(), 1);
        assert!(!can_save("\u{feff} \n"));
        assert!(can_save("\u{85}"));
        let record = serde_json::json!({
            "id": "kept", "name": "Name", "content": " exact\ntext ",
            "channelId": "opening-channel", "updatedAt": 4.0,
            "futureField": {"preserve": true}
        });
        let decoded: SavedDraft = serde_json::from_value(record.clone()).unwrap();
        assert_eq!(serde_json::to_value(&decoded).unwrap(), record);
        let edited = save(
            &[decoded],
            Some("kept"),
            "",
            "Changed",
            make("unused", "unused", 5.0),
            1.0,
        );
        assert_eq!(edited[0].extra["futureField"], record["futureField"]);
        let mut without_channel = record;
        without_channel.as_object_mut().unwrap().remove("channelId");
        let decoded: SavedDraft = serde_json::from_value(without_channel.clone()).unwrap();
        assert!(decoded.channel_id.is_none());
        assert_eq!(serde_json::to_value(decoded).unwrap(), without_channel);
    }
}
