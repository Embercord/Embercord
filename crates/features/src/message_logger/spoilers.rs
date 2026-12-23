//! Byte ranges for paired spoiler markers in retained message text.

use std::ops::Range;

/// Return ordered, non-overlapping ranges including the opening and closing `||`.
/// Escaped bars and backtick code stay literal. Empty and unfinished pairs are ignored.
pub fn ranges(text: &str) -> Vec<Range<usize>> {
    let bytes = text.as_bytes();
    let mut ranges = Vec::new();
    let mut opening = None;
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'\\' => at += 2,
            b'`' => {
                let end = backtick_run_end(bytes, at);
                at = code_end(bytes, end, end - at).unwrap_or(end);
            }
            b'|' if bytes.get(at + 1) == Some(&b'|') => {
                if let Some(start) = opening.take() {
                    if start + 2 < at {
                        ranges.push(start..at + 2);
                    }
                } else {
                    opening = Some(at);
                }
                at += 2;
            }
            _ => at += 1,
        }
    }
    ranges
}

fn backtick_run_end(bytes: &[u8], mut at: usize) -> usize {
    while bytes.get(at) == Some(&b'`') {
        at += 1;
    }
    at
}

fn code_end(bytes: &[u8], mut at: usize, width: usize) -> Option<usize> {
    // Inline code uses one or two matched ticks on a line. Fence lookahead stops at the
    // next fence and requires at least the opening width. A shorter fence is ambiguous.
    // Successful probes skip what they searched. Failed probes scan at most once per
    // inline width per line, or once between neighboring fences, so the scan is linear.
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'`' => {
                let start = at;
                at = backtick_run_end(bytes, at);
                let closing = at - start;
                if width >= 3 && closing >= 3 {
                    return (closing >= width).then_some(at);
                }
                if width < 3 && closing == width {
                    return Some(at);
                }
            }
            b'\r' | b'\n' if width < 3 => return None,
            _ => at += 1,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn concealed(text: &str) -> Vec<&str> {
        ranges(text).into_iter().map(|range| &text[range]).collect()
    }

    #[test]
    fn keeps_delimiters_and_counts_utf8_bytes() {
        let text = "é ||🔑秘密|| and ||https://example.test/a?q=b#c||!";
        let spans = ranges(text);
        assert_eq!(spans[0], 3..17);
        assert_eq!(
            concealed(text),
            ["||🔑秘密||", "||https://example.test/a?q=b#c||"]
        );
        assert_eq!(&text[spans[0].end..spans[1].start], " and ");
    }

    #[test]
    fn preserves_multiline_adjacent_and_single_bar_content() {
        let text = "||one\r\nnext||||two|three|||| four || tail";
        assert_eq!(
            concealed(text),
            ["||one\r\nnext||", "||two|three||", "|| four ||"]
        );
    }

    #[test]
    fn only_unescaped_bars_pair() {
        assert_eq!(concealed(r"\|\|literal\|\| \\||hidden||"), ["||hidden||"]);
        assert_eq!(
            concealed(r"||one\||still hidden||"),
            [r"||one\||still hidden||"]
        );
        assert!(concealed(r"\||escaped opening").is_empty());
    }

    #[test]
    fn confirmed_backtick_code_keeps_bars_literal() {
        let text = "`||literal||` ``inline ` ||literal||``\n```rs\n||literal||\n```\n||after||";
        assert_eq!(concealed(text), ["||after||"]);
        assert_eq!(
            concealed("||before `||literal||` after||"),
            ["||before `||literal||` after||"]
        );
        assert_eq!(
            concealed("````\n||literal||\n```` ||after||"),
            ["||after||"]
        );
    }

    #[test]
    fn unfinished_code_does_not_consume_a_spoiler() {
        assert_eq!(concealed("` unfinished ||hidden||"), ["||hidden||"]);
        assert_eq!(concealed("```rs\n||hidden||"), ["||hidden||"]);
        assert_eq!(concealed("````\n||hidden||\n```"), ["||hidden||"]);
    }

    #[test]
    fn plain_empty_and_unbalanced_inputs_keep_an_empty_buffer() {
        for text in [
            "",
            "你好 | plain",
            "||||",
            "unmatched ||text",
            r"\|\|",
            "`||literal||`",
        ] {
            assert_eq!(ranges(text).capacity(), 0, "{text:?}");
        }
        assert_eq!(concealed("|||| ||one|| and ||left open"), ["||one||"]);
    }
}
