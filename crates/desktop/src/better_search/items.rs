use super::{EditorOwner, Handoff};

fn search_space(value: char) -> bool {
    // Match the source tokenizer's ECMAScript whitespace.
    value == '\u{feff}' || (value.is_whitespace() && value != '\u{0085}')
}

/// Project static completion labels for the token at a verified UTF-8 caret.
/// The host retains its stock entries and owns the text after the caret.
pub(super) fn candidates(
    rules: &Handoff,
    owner: EditorOwner,
    text: &str,
    caret: usize,
    current: impl Fn() -> Option<EditorOwner>,
) -> Vec<&'static str> {
    let Some(prefix) = text.get(..caret) else {
        return Vec::new();
    };
    let filters = rules.filter_suggestions(owner, &current);
    if filters.is_empty() {
        return Vec::new();
    }

    let token = prefix.rsplit(search_space).next().unwrap_or_default();
    if let Some((filter, answer)) = rules.filter_at(owner, token, &current) {
        return rules.answer_suggestions(filter, answer, isize::MAX, current);
    }
    if token.contains(':') {
        return Vec::new();
    }
    let previous = prefix[..prefix.len() - token.len()]
        .trim_end_matches(search_space)
        .rsplit(search_space)
        .next()
        .unwrap_or_default();
    // A standalone filter key can own an answer after whitespace. Leave
    // unknown keys and their answers entirely with the stock editor.
    if previous.ends_with(':') {
        return rules
            .filter_at(owner, previous, &current)
            .filter(|(_, suffix)| suffix.is_empty())
            .map_or_else(Vec::new, |(filter, _)| {
                rules.answer_suggestions(filter, token, isize::MAX, current)
            });
    }
    filters
        .iter()
        .map(|rule| rule.filter_key)
        .filter(|key| {
            key.get(..token.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(token))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, num::NonZeroU64};

    const OWNER: EditorOwner = EditorOwner {
        window: 4,
        editor: 7,
        map: 8,
        generation: NonZeroU64::MIN,
    };
    const ACTIVE: Handoff = Handoff {
        enabled_at_startup: true,
    };

    fn at_end(text: &str) -> Vec<&'static str> {
        candidates(&ACTIVE, OWNER, text, text.len(), || Some(OWNER))
    }

    #[test]
    fn caret_candidates_offer_custom_prefixes_in_source_order() {
        assert_eq!(
            at_end("has:link ReP"),
            ["repliedToMessageId:", "repliedToUserId:"]
        );
        let keys: Vec<_> = ACTIVE
            .filter_suggestions(OWNER, || Some(OWNER))
            .iter()
            .map(|filter| filter.filter_key)
            .collect();
        assert_eq!(at_end("has:link "), keys);
        assert!(at_end("has:embed").is_empty());
        assert!(at_end("has: embed").is_empty());
        assert!(at_end("embedProvider:value literal").is_empty());
    }

    #[test]
    fn caret_candidates_own_only_the_current_filter_answer() {
        assert_eq!(at_end("has:link embedType:VI"), ["video"]);
        assert_eq!(at_end("has:link EmbedType:\u{feff}\tVI"), ["video"]);
        assert_eq!(
            at_end("embedType:"),
            ["image", "video", "gif", "sound", "article"]
        );
        assert_eq!(at_end("embedType:gif includeNsfw:wrong"), ["true", "false"]);
        assert_eq!(at_end("includeNsfw: \u{2003}wrong"), ["true", "false"]);
        assert!(at_end("embedType:\u{0085}VI").is_empty());
        assert!(at_end("has:link slop:0").is_empty());

        let prefix = "日本語\u{00a0}has:link embedType:VI";
        let text = format!("{prefix}deo slop:0");
        assert_eq!(
            candidates(&ACTIVE, OWNER, &text, prefix.len(), || Some(OWNER)),
            ["video"]
        );
        assert!(candidates(&ACTIVE, OWNER, &text, 1, || Some(OWNER)).is_empty());
        assert!(candidates(&ACTIVE, OWNER, &text, text.len() + 1, || Some(OWNER)).is_empty());
    }

    #[test]
    fn caret_candidates_refuse_disabled_and_replaced_editors() {
        let disabled = Handoff {
            enabled_at_startup: false,
        };
        let text = "embedType:VI";
        assert!(candidates(&disabled, OWNER, text, text.len(), || panic!("disabled")).is_empty());
        assert!(candidates(&ACTIVE, OWNER, text, text.len(), || None).is_empty());
        let checks = Cell::new(0);
        let replaced = EditorOwner {
            generation: NonZeroU64::new(2).unwrap(),
            ..OWNER
        };
        assert!(
            candidates(&ACTIVE, OWNER, text, text.len(), || {
                let check = checks.get();
                checks.set(check + 1);
                Some(if check < 2 { OWNER } else { replaced })
            })
            .is_empty()
        );
    }
}
