//! Bulk lookup for repeated, length-tagged strings in an immutable input.
//!
//! The same string may have hundreds of copies. Look up the common length
//! once, then join on the preceding word. Preserve the original order of
//! string copies, segments and occurrences, including unaligned records.
use phoenix_hook::image::Image;

/// Owned by one read-only preparation pass. Cache only small lists. A
/// full cache changes the cost of the next lookup, never its results.
#[derive(Default)]
pub(crate) struct Cache {
    entries: std::collections::BTreeMap<Vec<u8>, Vec<usize>>,
    positions: usize,
}

impl Cache {
    #[cfg(test)]
    pub(crate) fn get(&mut self, image: &Image<'_>, text: &[u8]) -> Vec<usize> {
        self.get_or_find(text, || records(image, text))
    }

    pub(crate) fn get_or_find(
        &mut self,
        text: &[u8],
        find: impl FnOnce() -> Vec<usize>,
    ) -> Vec<usize> {
        if let Some(matches) = self.entries.get(text) {
            return matches.clone();
        }
        let matches = find();
        if self.entries.len() < 128 && text.len() <= 512 && matches.len() <= 65536 - self.positions
        {
            self.positions += matches.len();
            self.entries.insert(text.to_vec(), matches.clone());
        }
        matches
    }
}

fn overlaps(word: &[u8]) -> bool {
    (1..word.len()).any(|n| word[..n] == word[word.len() - n..])
}

/// Equivalent to a find for every string copy followed by a length check.
/// The caller still validates the entire record.
pub(crate) fn records(image: &Image<'_>, text: &[u8]) -> Vec<usize> {
    from_names(image, text, image.find_bytes(text))
}

pub(super) fn from_names(image: &Image<'_>, text: &[u8], names: Vec<usize>) -> Vec<usize> {
    let single = |key: &usize| {
        image
            .find_bytes(&key.to_le_bytes())
            .into_iter()
            .filter(|&at| {
                at.checked_add(8).and_then(|next| image.read_usize(next)) == Some(text.len())
            })
    };
    let length = text.len().to_le_bytes();
    // find_bytes reports non-overlapping matches within each segment. If
    // either operand can overlap itself, keep its original search semantics.
    if names.len() < 2
        || size_of::<usize>() != 8
        || image.pointer_width != 8
        || overlaps(&length)
        || names.len() > 4096
    {
        return names.iter().flat_map(single).collect();
    }
    let mut ranges = Vec::with_capacity(image.segments.len());
    for segment in &image.segments {
        let Some(end) = segment.addr.checked_add(segment.bytes.len()) else {
            return names.iter().flat_map(single).collect();
        };
        ranges.push(segment.addr..end);
    }
    ranges.sort_unstable_by_key(|range| range.start);
    if ranges.windows(2).any(|s| s[0].end > s[1].start) {
        return names.iter().flat_map(single).collect();
    }

    let mut order: Vec<_> = names
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, key)| !overlaps(&key.to_le_bytes()))
        .map(|(i, key)| (key, i))
        .collect();
    order.sort_unstable();
    let mut groups = vec![Vec::new(); names.len()];
    for (i, key) in names.iter().enumerate() {
        if overlaps(&key.to_le_bytes()) {
            groups[i].extend(single(key));
        }
    }
    // Visit each source segment in the original order. Check the last
    // word too, since its length may occupy a contiguous next segment.
    let finder = memchr::memmem::Finder::new(&length);
    for seg in &image.segments {
        let bytes = seg.bytes.as_ref();
        if bytes.len() < 8 {
            continue;
        }
        let mut visit = |end: usize| {
            let key = u64::from_le_bytes(bytes[end - 8..end].try_into().unwrap()) as usize;
            if let Ok(i) = order.binary_search_by_key(&key, |pair| pair.0) {
                groups[order[i].1].push(seg.addr + end - 8);
            }
        };
        for offset in finder.find_iter(&bytes[8..]) {
            visit(offset + 8);
        }
        if image.read_usize(seg.addr + bytes.len()) == Some(text.len()) {
            visit(bytes.len());
        }
    }
    groups.into_iter().flatten().collect()
}
