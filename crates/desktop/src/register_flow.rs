//! Shared bounded explicit-register definition proof for immutable native adapters.
//! Callers define supported read/write widths and separately prove called-function argument use.
use phoenix_hook::x86::Line;
use std::collections::BTreeMap;

/// Resolve a small native leaf without guessing an unwind extent. Every reachable direct edge
/// stays inside the explicit byte/instruction budget; calls/indirect edges are unsupported.
pub fn bounded_leaf(
    image: &phoenix_hook::image::Image<'_>,
    start: usize,
    byte_limit: usize,
    instruction_limit: usize,
) -> Option<Vec<Line>> {
    let segment = image
        .segments
        .iter()
        .find(|s| s.executable && s.contains(start))?;
    let bytes = segment
        .addr
        .checked_add(segment.bytes.len())?
        .checked_sub(start)?
        .min(byte_limit);
    let code = phoenix_hook::x86::disasm(image.read(start, bytes)?, start, usize::MAX);
    let indexes = code
        .iter()
        .enumerate()
        .map(|(i, l)| (l.addr, i))
        .collect::<BTreeMap<_, _>>();
    let mut seen = std::collections::BTreeSet::new();
    let mut pending = vec![start];
    while let Some(address) = pending.pop() {
        if !seen.insert(address) {
            continue;
        }
        if seen.len() > instruction_limit {
            return None;
        }
        let line = &code[*indexes.get(&address)?];
        if line.len == 0 || line.text.starts_with("call ") || line.text.starts_with("loop") {
            return None;
        }
        if line.text == "ret" {
            continue;
        }
        if line.text.starts_with('j') {
            pending.push(line.target?);
            if line.text.starts_with("jmp ") {
                continue;
            }
        }
        pending.push(line.addr.checked_add(line.len)?);
    }
    Some(
        code.into_iter()
            .filter(|line| seen.contains(&line.addr))
            .collect(),
    )
}

/// Masks describe low8 (1), remaining low32 (2), upper32 (4). Calls clear all local knowledge.
/// An explicitly permitted indirect jump reaches every decoded boundary, only after full definition.
pub fn proves_local_definitions(
    code: &[Line],
    access: impl Fn(&str) -> Option<(u8, u8)>,
    indirect_jump: Option<&str>,
) -> bool {
    fn merge(states: &mut [Option<u8>], pending: &mut Vec<usize>, index: usize, mask: u8) {
        let next = states[index].map_or(mask, |old| old & mask);
        if states[index] != Some(next) {
            states[index] = Some(next);
            pending.push(index);
        }
    }
    if code.is_empty() {
        return false;
    }
    let indexes = code
        .iter()
        .enumerate()
        .map(|(i, l)| (l.addr, i))
        .collect::<BTreeMap<_, _>>();
    if indexes.len() != code.len() {
        return false;
    }
    let mut states = vec![None; code.len()];
    states[0] = Some(0);
    let mut pending = vec![0];
    let mut steps = 0usize;
    while let Some(i) = pending.pop() {
        steps += 1;
        if steps > code.len() * 16 {
            return false;
        }
        let line = &code[i];
        let before = states[i].unwrap();
        let Some((read, write)) = access(&line.text) else {
            return false;
        };
        if (read | write) & !7 != 0 || before & read != read {
            return false;
        }
        let after = if line.text.starts_with("call ") {
            0
        } else {
            before | write
        };
        if matches!(line.text.as_str(), "ret" | "ud2") {
            continue;
        }
        if indirect_jump == Some(line.text.as_str()) {
            if before != 7 {
                return false;
            }
            for target in 0..code.len() {
                merge(&mut states, &mut pending, target, after);
            }
            continue;
        }
        if line.text.starts_with("loop") {
            return false; // No unsupported control-flow edge may be silently omitted.
        }
        if line.text.starts_with('j') {
            let Some(target) = line.target.and_then(|a| indexes.get(&a)).copied() else {
                return false;
            };
            merge(&mut states, &mut pending, target, after);
            if line.text.starts_with("jmp ") {
                continue;
            }
        }
        // A reachable fallthrough must land on the exact next decoded instruction. A truncated
        // body or an omitted reachable instruction cannot establish that the incoming value dies.
        if line.len == 0 || code.get(i + 1).map(|next| next.addr) != line.addr.checked_add(line.len)
        {
            return false;
        }
        merge(&mut states, &mut pending, i + 1, after);
    }
    true
}
