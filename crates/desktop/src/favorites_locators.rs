//! Optional offline Favorites boundary. This is not a selected-channel provider.
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{
    image::Image,
    x86::{self, Line},
};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug)]
pub struct Favorites {
    pub query: usize,
    pub selected_channel: usize,
    pub remembered_channel: usize,
    pub cache_offset: usize,
    pub collection: usize,
    /// Native IntoIter drop, receiving [allocation,current,capacity,end], not a raw Vec.
    pub iterator_drop: usize,
    pub entries: usize,
    pub order_pointer: usize,
    pub order_length: usize,
    pub row_stride: usize,
    pub row_id: usize,
    pub row_position: usize,
    pub row_category: usize,
    pub comparator: usize,
}
fn body(image: &Image<'_>, at: usize) -> Option<Vec<Line>> {
    let (a, b) = image.function_bounds(at)?;
    (a == at && b - a <= 16384).then_some(())?;
    Some(x86::disasm(image.read(a, b - a)?, a, usize::MAX))
}
fn has(c: &[Line], s: &str) -> bool {
    c.iter().any(|l| l.text == s)
}
fn number(s: &str, prefix: &str, suffix: &str) -> Option<usize> {
    let s = s.strip_prefix(prefix)?.strip_suffix(suffix)?;
    if let Some(s) = s.strip_suffix('h') {
        usize::from_str_radix(s, 16).ok()
    } else {
        s.parse().ok()
    }
}
fn calls(c: &[Line]) -> Vec<usize> {
    c.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
}
fn discover(scan: &ReferenceScan<'_, '_>, query: usize) -> Option<Favorites> {
    let q = body(scan, query)?;
    // Original public query branch passes its own StoreArcRef to the wrapper.
    for w in q.windows(2) {
        if w[0].text != "mov rcx,[rax+48h]" || !w[1].text.starts_with("call ") {
            continue;
        }
        let selected_channel = w[1].target?;
        let Some(c) = body(scan, selected_channel) else {
            continue;
        };
        if !has(&c, "mov rsi,rcx")
            || !has(&c, "mov rax,[rcx]")
            || !has(&c, "add rdx,10h")
            || !has(&c, "lock xadd [rbx],rax")
        {
            continue;
        }
        let cache_offset = c
            .iter()
            .find_map(|l| number(&l.text, "mov rdx,[rax+", "]"))?;
        let Some(dispatch) = c.windows(3).find_map(|w| {
            (w[0].text == "lea rcx,[rbx+10h]"
                && w[1].text == "mov rdx,rax"
                && w[2].text.starts_with("call "))
            .then_some(w[2].target)
            .flatten()
        }) else {
            continue;
        };
        let Some(d) = body(scan, dispatch) else {
            continue;
        };
        if !has(&d, "cmp rdx,1") || !has(&d, "cmp rax,1") || !has(&d, "mov rdx,r8") {
            continue;
        }
        let Some(fallback) = d
            .last()
            .filter(|l| l.text.starts_with("jmp "))
            .and_then(|l| l.target)
        else {
            continue;
        };
        let Some(f) = body(scan, fallback) else {
            continue;
        };
        let Some(remembered_channel) = c.windows(2).find_map(|w| {
            (w[0].text == "mov rcx,rsi" && w[1].text.starts_with("call "))
                .then_some(w[1].target)
                .flatten()
        }) else {
            continue;
        };
        let Some(raw) = body(scan, remembered_channel) else {
            continue;
        };
        if !has(&raw, "mov rax,rsi") || !has(&raw, "mov esi,1") || !has(&raw, "xor esi,esi") {
            continue;
        }
        let entries = f
            .iter()
            .find_map(|l| number(&l.text, "lea rdx,[rsi+", "]"))?;
        let order_pointer = f
            .iter()
            .find_map(|l| number(&l.text, "mov r8,[rsi+", "]"))?;
        let order_length = f
            .iter()
            .find_map(|l| number(&l.text, "mov r9,[rsi+", "]"))?;
        if order_length != order_pointer + 8 {
            continue;
        }
        let row_stride = f.iter().find_map(|l| number(&l.text, "imul rdx,", ""))?;
        let fc = calls(&f);
        let [collection, iterator, collection_drop] = fc.as_slice() else {
            continue;
        };
        let Some(i) = body(scan, *iterator) else {
            continue;
        };
        if !has(&i, "movaps [rbp-60h],xmm0") || !has(&i, &format!("add r13,{row_stride:X}h")) {
            continue;
        }
        let Some(drop) = body(scan, *collection_drop) else {
            continue;
        };
        if !has(&drop, &format!("imul rax,rcx,{row_stride:X}h"))
            || !has(&drop, &format!("mov r8d,{row_stride:X}h"))
            || !has(&drop, "mov rdx,[rcx+8]")
            || !has(&drop, "mov rax,[rcx+18h]")
        {
            continue;
        }
        let row_category = i
            .iter()
            .find_map(|l| number(&l.text, "cmp byte ptr [rbp-", "],0"))?;
        // Iterator's copied row begins at rbp-60h; the discriminator is rbp-2Ch.
        let Some(row_category) = 0x60usize.checked_sub(row_category) else {
            continue;
        };
        let Some(collect) = body(scan, *collection) else {
            continue;
        };
        let Some(vtable) = collect
            .iter()
            .find(|l| l.text.starts_with("lea r9,["))
            .and_then(|l| l.target)
        else {
            continue;
        };
        let Some(comparator) = scan.read_usize(vtable + 32) else {
            continue;
        };
        let Some(compare) = body(scan, comparator) else {
            continue;
        };
        let Some(row_id) = compare
            .iter()
            .find_map(|l| number(&l.text, "mov r14,[rdx+", "]"))
        else {
            continue;
        };
        let Some(row_position) = compare
            .iter()
            .find_map(|l| number(&l.text, "mov r9d,[rdx+", "]"))
        else {
            continue;
        };
        if row_id + 8 != row_position
            || row_position + 4 != row_category
            || row_category >= row_stride
            || !has(&compare, "cmp r9d,r8d")
            || !has(&compare, "cmp r14,r12")
        {
            continue;
        }
        return Some(Favorites {
            query,
            selected_channel,
            remembered_channel,
            cache_offset,
            collection: *collection,
            iterator_drop: *collection_drop,
            entries,
            order_pointer,
            order_length,
            row_stride,
            row_id,
            row_position,
            row_category,
            comparator,
        });
    }
    None
}
/// Derive from the current image; unavailable/ambiguous witnesses fail closed. No RVA fallback.
pub fn locate(scan: &ReferenceScan<'_, '_>) -> Result<Favorites, String> {
    if x86::Abi::of(scan) != x86::Abi::Win64 {
        return Err("Favorites requires Win64".into());
    }
    let queries = scan
        .find_bytes(b"channel_for_favorites")
        .into_iter()
        .flat_map(|at| scan.code_refs(at..at + 21).into_iter().map(|r| r.function))
        .collect::<BTreeSet<_>>();
    let mut found = queries
        .into_iter()
        .filter_map(|q| discover(scan, q))
        .collect::<Vec<_>>();
    if found.len() != 1 {
        return Err(format!(
            "Favorites: {} proven public query paths",
            found.len()
        ));
    }
    Ok(found.remove(0))
}
