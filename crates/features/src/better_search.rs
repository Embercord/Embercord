//! Behavior port of Vencord BetterSearch (2026, Vendicated and contributors, GPL-3.0-or-later).
//! See docs/BETTER_SEARCH_CONTRACT.md for recovered source provenance and native boundaries.

pub const ID: &str = "BetterSearch";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AnswerKind {
    Boolean,
    Snowflake,
    Word(&'static [&'static str]),
    Slop,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Filter {
    pub filter_type: &'static str,
    pub answer_type: &'static str,
    pub filter_key: &'static str,
    pub plain_text: &'static str,
    pub query_key: &'static str,
    answer: AnswerKind,
}

macro_rules! filter {
    ($name:literal, $key:literal, $query:literal, $answer:expr) => {
        Filter {
            filter_type: concat!("FILTER_", $name),
            answer_type: concat!("ANSWER_", $name),
            filter_key: concat!($key, ":"),
            plain_text: $key,
            query_key: $query,
            answer: $answer,
        }
    };
}

use AnswerKind::{Boolean, Slop, Snowflake, Word};

/// Ordered source rules and always-eligible custom autocomplete entries.
pub const FILTERS: &[Filter] = &[
    filter!("INCLUDE_NSFW", "includeNsfw", "include_nsfw", Boolean),
    filter!(
        "REPLIED_TO_MESSAGE_ID",
        "repliedToMessageId",
        "replied_to_message_id",
        Snowflake
    ),
    filter!(
        "REPLIED_TO_USER_ID",
        "repliedToUserId",
        "replied_to_user_id",
        Snowflake
    ),
    filter!(
        "MENTIONS_ROLE_ID",
        "mentionsRoleId",
        "mentions_role_id",
        Snowflake
    ),
    filter!(
        "MENTION_EVERYONE",
        "mentionEveryone",
        "mention_everyone",
        Boolean
    ),
    filter!(
        "EMBED_TYPE",
        "embedType",
        "embed_type",
        Word(&["image", "video", "gif", "sound", "article"])
    ),
    filter!(
        "EMBED_PROVIDER",
        "embedProvider",
        "embed_provider",
        Word(&[])
    ),
    filter!("COMMAND_ID", "commandId", "command_id", Snowflake),
    filter!("COMMAND_NAME", "commandName", "command_name", Word(&[])),
    filter!("SLOP", "slop", "slop", Slop),
];

/// Match a filter at the current host tokenizer position, leaving the following text to its
/// answer rule. Stock rules remain with the host.
pub fn match_filter(input: &str) -> Option<(&'static Filter, &str)> {
    FILTERS.iter().find_map(|filter| {
        let end = filter.filter_key.len();
        let key = input.get(..end)?;
        key.eq_ignore_ascii_case(filter.filter_key)
            .then(|| (filter, &input[end..]))
    })
}

fn search_space(character: char) -> bool {
    // Match ECMAScript \s and trim(), including the byte-order mark and excluding U+0085.
    matches!(
        character,
        '\u{0009}'..='\u{000D}'
            | '\u{0020}'
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
            | '\u{FEFF}'
    )
}

fn digits_before_boundary(input: &str) -> Option<&str> {
    let count = input.bytes().take_while(u8::is_ascii_digit).count();
    let followed_by_word = input
        .as_bytes()
        .get(count)
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
    (count != 0 && !followed_by_word).then_some(&input[..count])
}

impl Filter {
    /// Match the answer at its current position after its own filter token. The result includes
    /// leading source whitespace and may be only a prefix of the remaining editor text.
    pub fn match_answer<'a>(&self, input: &'a str) -> Option<&'a str> {
        let value = input.trim_start_matches(search_space);
        let leading = input.len() - value.len();
        let length = match self.answer {
            Boolean => ["true", "false"]
                .into_iter()
                .find(|word| {
                    value
                        .get(..word.len())
                        .is_some_and(|found| found.eq_ignore_ascii_case(word))
                })?
                .len(),
            Snowflake => {
                let digits = digits_before_boundary(value)?;
                if !(17..=20).contains(&digits.len()) {
                    return None;
                }
                digits.len()
            }
            Word(_) => {
                if value.is_empty() {
                    return None;
                }
                value.find(search_space).unwrap_or(value.len())
            }
            Slop => {
                let digits = digits_before_boundary(value)?;
                match digits.as_bytes() {
                    [_] | [b'1'..=b'9', _] | b"100" => digits.len(),
                    _ => return None,
                }
            }
        };
        Some(&input[..leading + length])
    }

    pub fn completions(&self, query: &str, max_results: isize) -> Vec<&'static str> {
        match self.answer {
            Boolean => vec!["true", "false"],
            Word(choices) if !choices.is_empty() => {
                let query = query.to_lowercase();
                let mut matches: Vec<_> = choices
                    .iter()
                    .copied()
                    .filter(|value| value.starts_with(&query))
                    .collect();
                // Array.slice(0, maxResults) permits a negative end index.
                let end = if max_results < 0 {
                    matches.len().saturating_sub(max_results.unsigned_abs())
                } else {
                    max_results as usize
                };
                matches.truncate(end);
                matches
            }
            _ => Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueryValue<'a> {
    Text(&'a str),
    Boolean(bool),
    Number(u8),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueryField<'a> {
    pub key: &'static str,
    pub value: QueryValue<'a>,
}

/// Return an override only for a valid custom answer token. Keep the key and value in one
/// operation so a stock token in the same query cannot inherit a custom parser.
pub fn project_custom<'a>(
    active: bool,
    answer_type: &str,
    full_match: &'a str,
) -> Option<QueryField<'a>> {
    if !active {
        return None;
    }
    let filter = FILTERS
        .iter()
        .find(|filter| filter.answer_type == answer_type)?;
    let value = full_match.trim_matches(search_space);
    if filter.match_answer(value) != Some(value) {
        return None;
    }
    let value = match filter.answer {
        Boolean => QueryValue::Boolean(value == "true"),
        Snowflake | Word(_) => QueryValue::Text(value),
        Slop => QueryValue::Number(value.parse().ok()?),
    };
    Some(QueryField {
        key: filter.query_key,
        value,
    })
}

#[cfg(test)]
#[path = "better_search/tests.rs"]
mod tests;
