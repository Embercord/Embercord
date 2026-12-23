//! Candidate intervals for repeated, long, printable ASCII text lookups.
//! All intervals are relative to one immutable input. No retained text.
use std::ops::Range;

const WIDTH: usize = 8;
const PAD: usize = WIDTH - 1;
const MERGE: usize = 512;
const MIN: usize = WIDTH * 3 - 1;
const HIGH: u64 = 0x8080_8080_8080_8080;
const SPACE: u64 = 0x2020_2020_2020_2020;

pub(super) fn eligible(text: &[u8]) -> bool {
    text.len() >= MIN && text.iter().all(|c| (b' '..=b'~').contains(c))
}

// Every printable string of at least 23 bytes has two consecutive
// aligned eight-byte groups. Expand the first and last such group by seven on
// either side to include any partial groups. DEL may give a false positive.
// The ordinary substring search still checks every candidate exactly.
pub(super) fn ranges(input: &[u8], limit: usize) -> Option<Vec<Range<usize>>> {
    let mut result: Vec<Range<usize>> = Vec::new();
    let mut previous = false;
    for (i, chunk) in input.chunks_exact(WIDTH).enumerate() {
        let v = u64::from_le_bytes(chunk.try_into().unwrap());
        let printable = (v | v.wrapping_sub(SPACE)) & HIGH == 0;
        let pair = printable && previous;
        previous = printable;
        if !pair {
            continue;
        }
        let start = ((i - 1) * WIDTH).saturating_sub(PAD);
        let end = (i * WIDTH + WIDTH + PAD).min(input.len());
        if let Some(last) = result.last_mut()
            && start <= last.end.saturating_add(MERGE)
        {
            last.end = end;
            continue;
        }
        if result.len() >= limit {
            return None;
        }
        result.push(start..end);
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_substrings_on_mixed_input() {
        for size in [23, 24, 25, 29, 30, 31, 32, 63, 131] {
            for prefix in 0..32 {
                for fill in [0x00, 0x1f, 0x20, 0x7e, 0x7f, 0x80, 0xff] {
                    let mut data = vec![fill; prefix];
                    let text = (0..size)
                        .map(|k| b' ' + (k * 37 % 95) as u8)
                        .collect::<Vec<_>>();
                    assert!(eligible(&text));
                    data.extend_from_slice(&text);
                    data.extend_from_slice(&text);
                    data.extend(vec![fill; 1040]);
                    data.extend_from_slice(&text);
                    let expected = memchr::memmem::find_iter(&data, &text).collect::<Vec<_>>();
                    let mut actual = Vec::new();
                    for span in ranges(&data, 64).unwrap() {
                        actual.extend(
                            memchr::memmem::find_iter(&data[span.clone()], &text)
                                .map(|off| span.start + off),
                        );
                    }
                    assert_eq!(expected, actual);
                }
            }
        }
    }
    #[test]
    fn overlapping_text_and_fallbacks() {
        assert!(!eligible(&[b'a'; 22]));
        for b in [0, 31, 127, 255] {
            let mut s = [b' '; 40];
            s[39] = b;
            assert!(!eligible(&s));
        }
        assert!(ranges(&[], 1).unwrap().is_empty());
        assert!(ranges(&[0; 400], 1).unwrap().is_empty());
        let data = [&[b'a'; 86][..], &[0; 1064], &[b'a'; 59]].concat();
        assert_eq!(ranges(&data, 1), None);
        let mut actual = Vec::new();
        for r in ranges(&data, 2).unwrap() {
            actual.extend(
                memchr::memmem::find_iter(&data[r.clone()], &[b'a'; 23]).map(|off| r.start + off),
            );
        }
        assert_eq!(
            actual,
            memchr::memmem::find_iter(&data, &[b'a'; 23]).collect::<Vec<_>>()
        );
    }
}
