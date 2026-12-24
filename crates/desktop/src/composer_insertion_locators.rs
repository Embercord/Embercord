//! Strict current RichText selection replacement. Separate from legacy Draft/Store bindings.
//! Preparation invokes no native function. The scoped facade requires a live caller-owned UI lease.
use serde::{Deserialize, Serialize};
use crate::{
    command_runtime::official_locators::{Build, Digest},
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86::{self, Line};
use std::collections::BTreeSet;

/// Exact compact typed clear and its shared once/mut callback, indexed by [`Build`].
const COMPACT_CLEAR: Digest = [
    "e131d025cee9d0a7e6c75d264af943d46224de5310fb26d061780dbe90a6d00a",
    "1389aec65a47115c9308dfc1765b749fae4486b8e5e0c5701fbc831c6106d5b2",
];
const COMPACT_CALLBACK: Digest = [
    "d876021381211204e9707655a66607834d8a0a4964967285cc9191b1a1d8c1d1",
    "3d398cd17fbd51fff0c39023d8b97412cc7d05b1940b0e029c57c4c788f58e91",
];

/// Copy from the independently proved current command clear/read metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seed {
    pub clear: usize,
    pub entity_read: usize,
    pub text_pointer: usize,
    pub text_length: usize,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub seed: Seed,
    pub replace_selection: usize,
    pub update: usize,
    pub weak_clone: usize,
    pub weak_drop: usize,
    pub weak_pointer: usize,
    pub model_type: [u64; 2],
    /// Both native entry guards return before replacement/notification. Do not reduce to one flag.
    pub blocked_fields: [usize; 2],
    pub caret_fields: [usize; 2],
    /// Pointer to Option<Range<usize>>: None tag0, Some tag1 with start/end at8/16.
    pub range_bytes: usize,
    /// Native Context is the sixth input. The fifth stack slot is unused, including on paste.
    pub context_argument: usize,
    pub unused_fifth_argument: bool,
    pub paste: usize,
    pub paste_text_get: usize,
    pub text_drop: usize,
    pub normalize: usize,
    pub clear_callback: usize,
    pub clear_setter: usize,
    pub notify: usize,
    pub typed_callers: [usize; 2],
}
fn fail(label: &str) -> String {
    format!("current composer insertion: {label}")
}
fn body(s: &ReferenceScan<'_, '_>, at: usize, cap: usize) -> Option<Vec<Line>> {
    let (a, b) = s.function_bounds(at)?;
    (a == at && b > a && b - a <= cap).then_some(())?;
    Some(x86::disasm(s.read(a, b - a)?, a, usize::MAX))
}
fn leaf(s: &ReferenceScan<'_, '_>, at: usize, cap: usize) -> Option<Vec<Line>> {
    let mut code = x86::disasm(s.read(at, cap)?, at, usize::MAX);
    let end = code
        .iter()
        .position(|l| l.text == "ret" || l.text.starts_with("jmp "))?;
    code.truncate(end + 1);
    Some(code)
}
fn has(code: &[Line], text: &str) -> bool {
    code.iter().any(|l| l.text == text)
}
fn calls(code: &[Line]) -> Vec<usize> {
    code.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
}
fn refs(s: &ReferenceScan<'_, '_>, at: usize) -> BTreeSet<usize> {
    s.code_refs(at..at + 1)
        .into_iter()
        .map(|r| r.function)
        .collect()
}
fn sequence(code: &[Line], texts: &[&str]) -> Option<usize> {
    code.windows(texts.len()).position(|w| {
        w.iter().zip(texts).all(|(l, t)| match *t {
            "$call" => l.text.starts_with("call ") && l.target.is_some(),
            _ => l.text == *t,
        })
    })
}
fn number(text: &str) -> Option<usize> {
    usize::from_str_radix(text.trim_end_matches('h'), 16).ok()
}
fn hex(value: usize) -> String {
    let text = format!("{value:X}");
    format!(
        "{}{}h",
        if text.as_bytes()[0].is_ascii_alphabetic() {
            "0"
        } else {
            ""
        },
        text
    )
}
fn field(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    number(text.strip_prefix(prefix)?.strip_suffix(suffix)?)
}
fn pair(s: &ReferenceScan<'_, '_>, at: usize) -> Option<[u64; 2]> {
    Some([s.read_usize(at)? as u64, s.read_usize(at + 8)? as u64])
}
fn model_type(s: &ReferenceScan<'_, '_>, code: &[Line]) -> Option<[u64; 2]> {
    let values = code
        .windows(3)
        .filter(|w| {
            w[0].text.starts_with("pcmpeqb xmm0,[")
                && w[1].text == "pmovmskb eax,xmm0"
                && w[2].text == "cmp eax,0FFFFh"
        })
        .filter_map(|w| pair(s, w[0].target?))
        .collect::<BTreeSet<_>>();
    let values = values.into_iter().collect::<Vec<_>>();
    let [value] = values.as_slice() else {
        return None;
    };
    Some(*value)
}
fn only(values: impl IntoIterator<Item = usize>, label: &str) -> Result<usize, String> {
    let v = values
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    match v.as_slice() {
        [at] => Ok(*at),
        _ => Err(fail(label)),
    }
}
#[derive(Clone, Copy)]
struct Base {
    callback: usize,
    setter: usize,
    notify: usize,
    update: usize,
    weak_clone: usize,
    weak_drop: usize,
    model_type: [u64; 2],
    carets: [usize; 2],
}
fn base(s: &ReferenceScan<'_, '_>, seed: Seed) -> Result<Base, String> {
    if s.pointer_width != 8
        || x86::Abi::of(s) != x86::Abi::Win64
        || seed.text_pointer != 0x38
        || seed.text_length != 0x40
    {
        return Err(fail("current text profile"));
    }
    let read = body(s, seed.entity_read, 1024).ok_or_else(|| fail("typed read"))?;
    if !has(&read, "lea rax,[rdx+28h]")
        || !has(&read, "mov edx,[rcx]")
        || !has(&read, "mov r8d,[rcx+4]")
        || !read.iter().any(|l| {
            l.target.is_some_and(|p| {
                s.read(p, 54) == Some(b"mana_gpui::components::rich_text::state::RichTextState")
            })
        })
    {
        return Err(fail("source-named typed read"));
    }
    let ty = model_type(s, &read).ok_or_else(|| fail("complete read TypeId"))?;
    let clear = body(s, seed.clear, 4096).ok_or_else(|| fail("native clear"))?;
    // The compact editor uses a direct shared once/mut callback and passes
    // both literals in registers. Accept this complete family together.
    let compact = has(&clear, "lea rdx,[rdi+1AA8h]");
    // The compact clear body selects the signed build. Its callback must match that build.
    let build = Build::ALL.into_iter().find(|&build| {
        crate::native_layout_read::pinned(s, seed.clear, 0x1d1, COMPACT_CLEAR[build as usize])
            .is_some()
    });
    if !has(&clear, "mov rbx,[rsi]")
        || (compact == has(&clear, "lea rdx,[rdi+1830h]"))
        || (compact && build.is_none())
    {
        return Err(fail("clear owner/Context"));
    }
    let update = clear
        .windows(if compact { 4 } else { 5 })
        .find_map(|w| {
            let last = w.len() - 1;
            (w[0].text.starts_with("lea r8,[")
                && w[0].target.is_some_and(|p| {
                    s.read(p, 54) == Some(b"mana_gpui::components::rich_text::state::RichTextState")
                })
                && (if compact {
                    w[1].text == "mov r9d,36h"
                } else {
                    w[1].text == "push 36h" && w[2].text == "pop r9"
                })
                && w[last - 1].text == "mov rcx,rbx"
                && w[last].text.starts_with("call "))
            .then_some(w[last].target)
            .flatten()
        })
        .ok_or_else(|| fail("typed update forwarding"))?;
    let table = only(
        clear
            .iter()
            .filter(|l| l.text.starts_with("lea rax,["))
            .filter_map(|l| l.target)
            .filter(|&p| {
                s.read_usize(p) == Some(0)
                    && s.read_usize(p + 8) == Some(24)
                    && s.read_usize(p + 16) == Some(8)
            }),
        "clear capture table",
    )?;
    let callback = s
        .read_usize(table + 32)
        .ok_or_else(|| fail("clear callback"))?;
    let once = s.read_usize(table + 24).ok_or_else(|| fail("clear once"))?;
    let same_callback = if compact {
        once == callback
            && build.is_some_and(|build| {
                crate::native_layout_read::pinned(
                    s,
                    callback,
                    0xb1,
                    COMPACT_CALLBACK[build as usize],
                )
                .is_some()
            })
    } else {
        leaf(s, once, 16).is_some_and(|code| code.len() == 1 && code[0].target == Some(callback))
    };
    if !same_callback {
        return Err(fail("clear once/mut identity"));
    }
    let cb = body(s, callback, 1024).ok_or_else(|| fail("typed clear body"))?;
    if model_type(s, &cb) != Some(ty) || !has(&cb, "mov [r14-8],rbx") {
        return Err(fail("clear/read TypeId and borrowed App"));
    }
    let setter = only(
        calls(&cb).into_iter().filter(|&at| {
            body(s, at, 2048).is_some_and(|b| {
                has(&b, "mov rsi,r9") && has(&b, "mov r8,[rdi+40h]") && has(&b, "mov rdx,[rdi+38h]")
            })
        }),
        "source setter",
    )?;
    let at = cb
        .iter()
        .position(|l| l.target == Some(setter) && l.text.starts_with("call "))
        .ok_or_else(|| fail("setter call"))?;
    let args: &[&str] = if compact {
        &[
            "lea r9,[rbp-30h]",
            "mov edx,1",
            "mov rcx,rdi",
            "xor r8d,r8d",
        ]
    } else {
        &[
            "push 1",
            "pop rdx",
            "lea r9,[rbp-30h]",
            "mov rcx,rdi",
            "xor r8d,r8d",
        ]
    };
    if sequence(&cb[..at], args).is_none_or(|i| i + args.len() != at) {
        return Err(fail("empty borrowed UTF8 setter arguments"));
    }
    let weak_clone = cb[..at]
        .iter()
        .rev()
        .find(|l| l.text.starts_with("call ") && l.target.is_some())
        .and_then(|l| l.target)
        .ok_or_else(|| fail("temporary weak clone"))?;
    let weak_drop = cb[at + 1..]
        .iter()
        .find(|l| l.text.starts_with("call "))
        .and_then(|l| l.target)
        .ok_or_else(|| fail("temporary weak drop"))?;
    let clone = leaf(s, weak_clone, 64).ok_or_else(|| fail("weak clone body"))?;
    let drop = leaf(s, weak_drop, 48).ok_or_else(|| fail("weak drop body"))?;
    if !has(&clone, "lock inc qword ptr [rax+8]")
        || !has(&clone, "mov [rcx+8],rax")
        || !has(&clone, "movups xmm0,[rdx+10h]")
        || !has(&clone, "movups [rcx+10h],xmm0")
        || !has(&drop, "mov rcx,[rcx]")
        || !has(&drop, "lock dec qword ptr [rcx+8]")
    {
        return Err(fail("complete native weak ownership"));
    }
    if sequence(
        &cb,
        &[
            "mov rdx,[rsi+8]",
            "lea r14,[rbp-28h]",
            "mov rcx,r14",
            "$call",
            "mov [r14-8],rbx",
        ],
    )
    .is_none_or(|i| cb[i + 3].target != Some(weak_clone))
        || sequence(
            &cb[at + 1..],
            &[
                "nop",
                "lea rcx,[rbp-20h]",
                "$call",
                "mov rax,[rsi+10h]",
                "mov byte ptr [rax],1",
            ],
        )
        .is_none_or(|i| cb[at + 1 + i + 2].target != Some(weak_drop))
    {
        return Err(fail("Context layout/cleanup before success"));
    }
    let setter_code = body(s, setter, 2048).ok_or_else(|| fail("setter body"))?;
    let notify = only(
        setter_code
            .windows(3)
            .filter(|w| {
                w[0].text == "mov rcx,rdi"
                    && w[1].text == "mov rdx,rsi"
                    && w[2].text.starts_with("call ")
            })
            .filter_map(|w| w[2].target),
        "typed notification",
    )?;
    let carets = setter_code
        .windows(3)
        .find_map(|w| {
            (w[0].text == "mov rax,[rdi+40h]")
                .then(|| {
                    Some([
                        field(&w[1].text, "mov [rdi+", "],rax")?,
                        field(&w[2].text, "mov [rdi+", "],rax")?,
                    ])
                })
                .flatten()
        })
        .ok_or_else(|| fail("selection fields from setter"))?;
    Ok(Base {
        callback,
        setter,
        notify,
        update,
        weak_clone,
        weak_drop,
        model_type: ty,
        carets,
    })
}
fn replace(s: &ReferenceScan<'_, '_>, at: usize, b: Base) -> Option<([usize; 2], usize)> {
    let code = body(s, at, 8192)?;
    let pushes = code
        .iter()
        .take_while(|l| l.text.starts_with("push "))
        .count();
    let allocation = number(code.get(pushes)?.text.strip_prefix("sub rsp,")?)?;
    let bias = field(&code.get(pushes + 1)?.text, "lea rbp,[rsp+", "]")?;
    let fifth = allocation
        .checked_add(pushes * 8 + 0x28)?
        .checked_sub(bias)?;
    let sixth = fifth.checked_add(8)?;
    let fifth_rsp = fifth.checked_add(bias)?;
    if allocation % 16 != 8
        || !has(&code, "mov rsi,rcx")
        || !has(&code, "mov rbx,r8")
        || !has(&code, "mov r14,r9")
    {
        return None;
    }
    let guards = code
        .iter()
        .enumerate()
        .take(24)
        .filter_map(|(i, l)| Some((i, field(&l.text, "cmp byte ptr [rcx+", "],0")?)))
        .collect::<Vec<_>>();
    let [(a, one), (c, two)] = guards.as_slice() else {
        return None;
    };
    let end = code.get(*a + 1)?.target?;
    if !code[*a + 1].text.starts_with("jne ")
        || !code[*c + 1].text.starts_with("jne ")
        || code[*c + 1].target != Some(end)
        || one == two
    {
        return None;
    }
    let return_at = code.iter().position(|l| l.addr == end)?;
    if code[return_at].text != format!("add rsp,{}", hex(allocation))
        || code[return_at..]
            .iter()
            .any(|l| l.text.starts_with("call ") || l.text.starts_with("mov "))
        || code.last()?.text != "ret"
    {
        return None;
    }
    // Both inactive optional-range and unused fifth-argument storage remain unread.
    if sequence(&code, &["cmp dword ptr [rdx],1"]).is_none()
        || !has(&code, "mov rax,[rdx+8]")
        || !has(&code, "mov rdi,[rdx+10h]")
        || !has(&code, &format!("mov r15,[rsi+{:X}h]", b.carets[0]))
        || !has(&code, &format!("mov r12,[rsi+{:X}h]", b.carets[1]))
        || code.iter().any(|l| {
            l.text.contains(&format!("[rbp+{}]", hex(fifth)))
                || l.text.contains(&format!("[rsp+{}]", hex(fifth_rsp)))
        })
    {
        return None;
    }
    let range = code
        .iter()
        .position(|l| l.text == "cmp dword ptr [rdx],1")?;
    if !code.get(range + 1)?.text.starts_with("jne ") {
        return None;
    }
    let none = code
        .iter()
        .position(|l| Some(l.addr) == code[range + 1].target)?;
    if code[none].text != "cmp byte ptr [rsi],0" || !code.get(none + 1)?.text.starts_with("je ") {
        return None;
    }
    let current_selection = code
        .iter()
        .position(|l| Some(l.addr) == code[none + 1].target)?;
    if code.get(current_selection)?.text != format!("mov r15,[rsi+{}]", hex(b.carets[0]))
        || code.get(current_selection + 1)?.text != format!("mov r12,[rsi+{}]", hex(b.carets[1]))
    {
        return None;
    }
    if code
        .iter()
        .filter(|l| l.text == format!("mov r13,[rbp+{}]", hex(sixth)))
        .count()
        != 2
        || sequence(
            &code,
            &[
                "mov rcx,rsi",
                &format!("mov rdx,[rbp+{}]", hex(sixth)),
                "$call",
            ],
        )
        .is_none_or(|i| code[i + 2].target != Some(b.notify))
    {
        return None;
    }
    // Preserve native range conversion, current/composition selection, normalization and final
    // owned String cleanup, instead of treating whole-text initialization as replacement.
    if !has(&code, "mov rax,[rsi+38h]")
        || !has(&code, "mov r13,[rsi+40h]")
        || !has(&code, "cmp byte ptr [rax+r15],0BFh")
        || !has(&code, "cmp byte ptr [rax+r12],0BFh")
        || !has(&code, &format!("mov [rsi+{:X}h],rax", b.carets[0]))
        || !has(&code, &format!("mov [rsi+{:X}h],rax", b.carets[1]))
    {
        return None;
    }
    let normalize_at = sequence(
        &code,
        &["lea rcx,[rbp+18h]", "mov rdx,rbx", "mov r8,r14", "$call"],
    )?;
    Some(([*one, *two], code[normalize_at + 3].target?))
}
fn typed(s: &ReferenceScan<'_, '_>, at: usize, target: usize, b: Base) -> bool {
    let Some(code) = body(s, at, 1024) else {
        return false;
    };
    model_type(s, &code) == Some(b.model_type)
        && has(&code, "mov rbx,r9")
        && has(&code, "mov rdi,rdx")
        && sequence(
            &code,
            &[
                "mov rdx,[rsi+8]",
                "lea rcx,[rbp-18h]",
                "$call",
                "mov [rbp-20h],rbx",
                "mov r8,[rbp-38h]",
                "mov r9,[rbp-30h]",
                "mov [rsp+28h],r14",
                "lea rdx,[rbp-50h]",
                "mov rcx,rdi",
                "$call",
            ],
        )
        .is_some_and(|i| {
            code[i + 2].target == Some(b.weak_clone) && code[i + 9].target == Some(target)
        })
        && sequence(
            &code,
            &[
                "lea rcx,[rbp-10h]",
                "$call",
                "mov rax,[rsi+10h]",
                "mov byte ptr [rax],1",
            ],
        )
        .is_some_and(|i| code[i + 1].target == Some(b.weak_drop))
}
fn paste(s: &ReferenceScan<'_, '_>, at: usize, target: usize) -> Option<(usize, usize)> {
    let code = body(s, at, 1024)?;
    let invoke = sequence(
        &code,
        &[
            "mov qword ptr [rbp-50h],0",
            "mov r8,[rbp-18h]",
            "mov [rsp+28h],rdi",
            "lea rdx,[rbp-50h]",
            "mov rcx,rsi",
            "$call",
        ],
    )?;
    if code[invoke + 5].target != Some(target)
        || !has(&code, "mov rdi,r9")
        || !has(&code, "mov rsi,rcx")
        || !has(&code, "mov r9,[rbp-28h]")
        || !has(&code, "mov [rbp],rdx")
        || !has(&code, "cmp qword ptr [rbp-38h],0FFFFFFFFFFFFFFFFh")
    {
        return None;
    }
    let get = code[..invoke].windows(3).find_map(|w| {
        (w[0].text == "lea rcx,[rbp-38h]"
            && w[1].text == "mov [rbp],rdx"
            && w[2].text.starts_with("call "))
        .then_some(w[2].target)
        .flatten()
    })?;
    let after = &code[invoke + 6..];
    let niche = code
        .iter()
        .position(|l| l.text == "cmp qword ptr [rbp-38h],0FFFFFFFFFFFFFFFFh")?;
    let absent = code.get(niche + 1)?;
    if !absent.text.starts_with("je ") || absent.target.is_none_or(|at| at <= code[invoke + 5].addr)
    {
        return None;
    }
    let drop = after.windows(3).find_map(|w| {
        (w[0].text == "nop" && w[1].text == "lea rcx,[rbp-20h]" && w[2].text.starts_with("call "))
            .then_some(w[2].target)
            .flatten()
    })?;
    // The first post-call target is an ownership barrier; the following drop consumes String24.
    let drop = after
        .iter()
        .skip_while(|l| l.target != Some(drop))
        .skip(1)
        .find(|l| l.text.starts_with("call "))
        .and_then(|l| l.target)?;
    let d = leaf(s, drop, 16)?;
    if sequence(&d, &["mov edx,1", "mov r8d,1"]).is_none() || !d.last()?.text.starts_with("jmp ") {
        return None;
    }
    let free = body(s, d.last()?.target?, 256)?;
    if !has(&free, "mov r9,[rcx]") || !has(&free, "mov rcx,[rcx+8]") || !has(&free, "imul r9,r8") {
        return None;
    }
    let owner_cleanup = sequence(
        &code,
        &["mov rcx,[rbp]", "$call", "nop", "mov rcx,[rbp]", "$call"],
    )?;
    if absent.target != Some(code[owner_cleanup].addr) {
        return None;
    }
    let items = body(s, code[owner_cleanup + 1].target?, 512)?;
    let vector_free = leaf(s, code[owner_cleanup + 4].target?, 16)?;
    if !has(&items, "mov rax,[rcx+10h]")
        || !has(&items, "mov rcx,[rcx+8]")
        || !has(&items, "add rcx,50h")
        || sequence(&vector_free, &["mov edx,8", "mov r8d,50h"]).is_none()
        || vector_free.last()?.target != d.last()?.target
    {
        return None;
    }
    let extract = body(s, get, 2048)?;
    if !has(&extract, "mov qword ptr [rbp-18h],0")
        || !has(&extract, "mov qword ptr [rbp-10h],1")
        || !has(&extract, "mov qword ptr [rbp-8],0")
        || !has(&extract, "mov qword ptr [rsi],0FFFFFFFFFFFFFFFFh")
        || !has(&extract, "add rcx,rbx")
        || !has(&extract, "mov [rsi+10h],rax")
    {
        return None;
    }
    Some((get, drop))
}
pub fn locate(s: &ReferenceScan<'_, '_>, seed: Seed) -> Result<Metadata, String> {
    let b = base(s, seed)?;
    let mut candidates = Vec::new();
    for at in refs(s, b.notify) {
        if let Some((blocked, normalize)) = replace(s, at, b) {
            let callers = refs(s, at);
            let typed_callers = callers
                .iter()
                .copied()
                .filter(|&f| typed(s, f, at, b))
                .collect::<Vec<_>>();
            let [first, second] = typed_callers.as_slice() else {
                continue;
            };
            for caller in callers {
                if let Some((text_get, text_drop)) = paste(s, caller, at) {
                    candidates.push(Metadata {
                        seed,
                        replace_selection: at,
                        update: b.update,
                        weak_clone: b.weak_clone,
                        weak_drop: b.weak_drop,
                        weak_pointer: 8,
                        model_type: b.model_type,
                        blocked_fields: blocked,
                        caret_fields: b.carets,
                        range_bytes: 24,
                        context_argument: 6,
                        unused_fifth_argument: true,
                        paste: caller,
                        paste_text_get: text_get,
                        text_drop,
                        normalize,
                        clear_callback: b.callback,
                        clear_setter: b.setter,
                        notify: b.notify,
                        typed_callers: [*first, *second],
                    });
                }
            }
        }
    }
    if candidates.len() != 1 {
        return Err(fail("no unique complete typed paste/replacement family"));
    }
    let found = candidates.pop().unwrap();
    validate(s, &found)?;
    Ok(found)
}
/// Recheck the complete known source bodies before consuming prepared metadata. This performs
/// no global discovery and supports bounded immutable-body refusal fixtures.
pub fn validate(s: &ReferenceScan<'_, '_>, m: &Metadata) -> Result<(), String> {
    let b = base(s, m.seed)?;
    if (
        b.callback,
        b.setter,
        b.notify,
        b.update,
        b.weak_clone,
        b.weak_drop,
        b.model_type,
        b.carets,
    ) != (
        m.clear_callback,
        m.clear_setter,
        m.notify,
        m.update,
        m.weak_clone,
        m.weak_drop,
        m.model_type,
        m.caret_fields,
    ) || m.weak_pointer != 8
        || m.range_bytes != 24
        || m.context_argument != 6
        || !m.unused_fifth_argument
        || replace(s, m.replace_selection, b) != Some((m.blocked_fields, m.normalize))
        || paste(s, m.paste, m.replace_selection) != Some((m.paste_text_get, m.text_drop))
        || m.typed_callers[0] == m.typed_callers[1]
        || !m
            .typed_callers
            .iter()
            .all(|&at| typed(s, at, m.replace_selection, b))
    {
        return Err(fail("prepared source/argument/ownership proof changed"));
    }
    let replace_code =
        body(s, m.replace_selection, 8192).ok_or_else(|| fail("replacement body"))?;
    let cleanup = sequence(
        &replace_code,
        &[
            "nop",
            "lea rcx,[rbp+30h]",
            "$call",
            "nop",
            "mov byte ptr [rbp+6Fh],0",
            "lea rcx,[rbp+30h]",
            "$call",
            "nop",
        ],
    );
    if cleanup.is_none_or(|i| replace_code[i + 6].target != Some(m.text_drop)) {
        return Err(fail("normalized owned text cleanup"));
    }
    let normalized = body(s, m.normalize, 2048).ok_or_else(|| fail("native text normalization"))?;
    if !calls(&normalized).contains(&m.text_drop)
        || !has(&normalized, "mov [rsi+10h],rax")
        || !has(&normalized, "movups [rsi],xmm0")
    {
        return Err(fail("owned normalized String24 source/drop"));
    }
    Ok(())
}

use crate::{
    gpui::RcFnVtbl,
    native_entities::{RawEntity, WeakContext},
};
use std::{ffi::c_void, ptr};
type Update = unsafe extern "C" fn(
    *mut c_void,
    *const RawEntity,
    *const u8,
    usize,
    *mut c_void,
    *const RcFnVtbl,
);
type Replace = unsafe extern "C" fn(
    *mut c_void,
    *const RangeStorage,
    *const u8,
    usize,
    *mut c_void,
    *mut c_void,
);
type NativeType = unsafe extern "C" fn(*mut [u64; 2], *mut c_void) -> *mut [u64; 2];
pub(crate) type NativeFocus = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void);
crate::fn_ptr_addr!(Update, update_addr);
crate::fn_ptr_addr!(Replace, replace_addr);
crate::fn_ptr_opt_addr!(NativeFocus, native_focus_opt_addr);
crate::fn_ptr_addr!(crate::native_entities::Downgrade, weak_clone_addr);
crate::fn_ptr_addr!(crate::native_entities::WeakDrop, weak_drop_addr);
#[repr(C, align(8))]
struct RangeStorage([std::mem::MaybeUninit<usize>; 3]);
impl RangeStorage {
    fn none() -> Self {
        let mut out = Self([std::mem::MaybeUninit::uninit(); 3]);
        out.0[0].write(0);
        out
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Replaced {
    Applied,
    Blocked,
}

#[derive(Clone, Copy)]
enum EditorOperation<'a> {
    Replace(&'a str),
    #[cfg(feature = "native-development-hooks")]
    Timestamp(&'a str, &'a std::cell::Cell<selection_trial::Readback>),
    FocusOnly,
}

#[cfg(feature = "native-development-hooks")]
pub(crate) mod selection_trial;

/// A selection-replacement primitive. It stores function/layout facts only; its caller chooses
/// and owns the actual live RTE Entity. No receiver, Draft, channel, focus or service is published.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prepared {
    metadata: Metadata,
    entity_map_weak: usize,
    #[serde(with = "update_addr")]
    update: Update,
    #[serde(with = "replace_addr")]
    replace: Replace,
    #[serde(with = "weak_clone_addr")]
    weak_clone: crate::native_entities::Downgrade,
    #[serde(with = "weak_drop_addr")]
    weak_drop: crate::native_entities::WeakDrop,
    #[serde(with = "native_focus_opt_addr")]
    focus: Option<NativeFocus>,
}
impl Prepared {
    pub fn metadata(&self) -> Metadata {
        self.metadata
    }
    /// Cross-join the current typed Context and native Entity-map source before any callable cast.
    /// Current native lifecycle discovery supplies these facts independently of receiver/search policy.
    pub(crate) fn prepare(
        scan: &ReferenceScan<'_, '_>,
        seed: Seed,
        life: &crate::composer_lifecycle_locators::Lifecycle,
        context: &crate::message_actions::official_locators::TypedContext,
    ) -> Result<Self, String> {
        let metadata = locate(scan, seed)?;
        if life.subscription_profile
            != crate::composer_lifecycle_locators::SubscriptionProfile::Official
            || life.model_type != metadata.model_type
            || life.weak_clone != metadata.weak_clone
            || life.weak_drop != metadata.weak_drop
            || context.update != metadata.update
            || context.weak_clone != metadata.weak_clone
            || context.weak_drop != metadata.weak_drop
            || context.weak_pointer != metadata.weak_pointer
            || life.entity_map_weak != 0x68
        {
            return Err(fail("typed Context/Entity-map source contracts disagree"));
        }
        // SAFETY: locator source proofs and the independent actual Context/Lifecycle profiles
        // agree. Only pointers/scalars cross these native ABIs; no Rust tuple return is cast.
        Ok(unsafe {
            Self {
                metadata,
                entity_map_weak: life.entity_map_weak,
                update: std::mem::transmute::<usize, Update>(metadata.update),
                replace: std::mem::transmute::<usize, Replace>(metadata.replace_selection),
                weak_clone: std::mem::transmute(metadata.weak_clone),
                weak_drop: std::mem::transmute(metadata.weak_drop),
                focus: None,
            }
        })
    }
    /// The caller obtained this focus method from the independently validated official raw
    /// editor initialization, which proves the concrete RTE type and Model/Window/App ABI.
    pub(crate) fn with_focus(
        mut self,
        (model_type, focus): ([u64; 2], NativeFocus),
    ) -> Result<Self, String> {
        if model_type != self.metadata.model_type {
            return Err(fail("native focus model type disagrees"));
        }
        self.focus = Some(focus);
        Ok(self)
    }
    /// Replace the current native selection/composition with borrowed plain UTF8.
    /// # Safety
    /// UI thread only. Entity is a caller-owned live current RTE identity; Window/App belong to
    /// this synchronous callback. Receiver membership and source selection policy remain with
    /// the caller. Text has independent owned/static backing for the complete call. No Store/model
    /// borrow is held before this entry, and no pointer may escape.
    pub unsafe fn replace(
        &self,
        entity: &RawEntity,
        text: &str,
        window: *mut c_void,
        app: *mut c_void,
    ) -> Result<Replaced, String> {
        unsafe { self.apply(entity, EditorOperation::Replace(text), window, app) }
    }

    /// Focus a verified editor without allocating text or changing its selection.
    /// # Safety
    /// The caller must own the same verified editor, Window and App as for replace.
    pub(crate) unsafe fn focus_only(
        &self,
        entity: &RawEntity,
        window: *mut c_void,
        app: *mut c_void,
    ) -> bool {
        self.focus.is_some()
            && matches!(
                unsafe { self.apply(entity, EditorOperation::FocusOnly, window, app) },
                Ok(Replaced::Applied)
            )
    }

    unsafe fn apply(
        &self,
        entity: &RawEntity,
        operation: EditorOperation<'_>,
        window: *mut c_void,
        app: *mut c_void,
    ) -> Result<Replaced, String> {
        if entity.lo == 0
            || entity.rest[0] == 0
            || entity.rest[0] == u64::MAX
            || entity.rest[1..] != self.metadata.model_type
            || app.is_null()
            || window.is_null()
            || matches!(operation, EditorOperation::Replace(text) if text.len() > 1024 * 1024)
        {
            return Err(fail("current RTE scope unavailable"));
        }
        let map = unsafe {
            app.cast::<u8>()
                .add(self.entity_map_weak)
                .cast::<u64>()
                .read_unaligned()
        };
        if map != entity.rest[0] {
            return Err(fail("RTE/App owner map changed"));
        }
        let mut env = ReplaceEnvironment {
            prepared: self,
            entity,
            operation,
            window,
            result: None,
            consumed: false,
        };
        // SAFETY: the source-validated native update borrows the model and invokes the capture
        // synchronously. All input text, native weak Context and model borrows end before return.
        unsafe {
            (self.update)(
                app,
                entity,
                b"mana_gpui::components::rich_text::state::RichTextState".as_ptr(),
                54,
                (&raw mut env).cast(),
                &REPLACE_CALLBACK,
            )
        };
        env.result
            .ok_or_else(|| fail("native typed RTE update unavailable"))
    }
}
struct ReplaceEnvironment<'a> {
    prepared: &'a Prepared,
    entity: &'a RawEntity,
    operation: EditorOperation<'a>,
    window: *mut c_void,
    result: Option<Replaced>,
    consumed: bool,
}
static REPLACE_CALLBACK: RcFnVtbl = RcFnVtbl {
    drop_in_place: ptr::null(),
    size: size_of::<ReplaceEnvironment<'static>>(),
    align: align_of::<ReplaceEnvironment<'static>>(),
    call_once: apply_replace as *const c_void,
    call_mut: apply_replace as *const c_void,
    call: apply_replace as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn apply_replace(
    env: *mut ReplaceEnvironment<'_>,
    model: *mut c_void,
    metadata: *const u8,
    app: *mut c_void,
) {
    if env.is_null() || model.is_null() || metadata.is_null() || app.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        let env = &mut *env;
        if env.consumed {
            return;
        }
        env.consumed = true;
        let get_type = std::mem::transmute::<usize, NativeType>(
            metadata.add(24).cast::<usize>().read_unaligned(),
        );
        let mut actual = [0; 2];
        get_type(&raw mut actual, model);
        if actual != env.prepared.metadata.model_type {
            return;
        }
        if env
            .prepared
            .metadata
            .blocked_fields
            .iter()
            .any(|&field| model.cast::<u8>().add(field).read() != 0)
        {
            env.result = Some(Replaced::Blocked);
            return;
        }
        let text = match env.operation {
            EditorOperation::Replace(text) => text,
            #[cfg(feature = "native-development-hooks")]
            EditorOperation::Timestamp(text, _) => text,
            EditorOperation::FocusOnly => {
                if let Some(focus) = env.prepared.focus {
                    focus(model, env.window, app);
                    env.result = Some(Replaced::Applied);
                }
                return;
            }
        };
        let Some(mut context) = WeakContext::new(
            env.entity,
            app,
            env.prepared.weak_clone,
            env.prepared.weak_drop,
            env.prepared.metadata.weak_pointer,
        ) else {
            return;
        };
        #[cfg(feature = "native-development-hooks")]
        if matches!(env.operation, EditorOperation::Timestamp(_, _))
            && !crate::composer_lifecycle::typing_isolation::armed_for(app, context.entity())
        {
            env.result = Some(Replaced::Blocked);
            return;
        }
        let range = RangeStorage::none();
        // The fifth slot remains a live borrowed Window value for ABI compatibility; the complete
        // current target body never reads it. Context occupies the independently proved sixth slot.
        let mut replace_selection = |replacement: &str| {
            (env.prepared.replace)(
                model,
                &range,
                replacement.as_ptr(),
                replacement.len(),
                env.window,
                context.as_mut_ptr().cast(),
            );
        };
        #[cfg(feature = "native-development-hooks")]
        if let EditorOperation::Timestamp(_, readback) = env.operation {
            let proof = selection_trial::exercise(
                env.prepared.metadata,
                model.cast(),
                text,
                &mut replace_selection,
            );
            readback.set(proof);
            if !proof.passed() {
                env.result = Some(Replaced::Blocked);
                return;
            }
        } else {
            replace_selection(text);
        }
        #[cfg(not(feature = "native-development-hooks"))]
        replace_selection(text);
        if let Some(focus) = env.prepared.focus {
            focus(model, env.window, app);
        }
        drop(context);
        env.result = Some(Replaced::Applied);
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    #[repr(C, align(16))]
    struct Fixture {
        app: [u8; 0x78],
        model: [u8; 64],
        events: RefCell<Vec<&'static str>>,
        weak: Cell<usize>,
    }
    unsafe extern "C" fn get_type(out: *mut [u64; 2], model: *mut c_void) -> *mut [u64; 2] {
        unsafe { out.write(model.cast::<[u64; 2]>().read_unaligned()) };
        out
    }
    unsafe extern "C" fn update(
        app: *mut c_void,
        _: *const RawEntity,
        name: *const u8,
        len: usize,
        env: *mut c_void,
        table: *const RcFnVtbl,
    ) {
        let fixture = unsafe { &*app.cast::<Fixture>() };
        fixture.events.borrow_mut().push("update");
        assert_eq!(
            unsafe { std::slice::from_raw_parts(name, len) },
            b"mana_gpui::components::rich_text::state::RichTextState"
        );
        let metadata = [0usize, 0, 0, get_type as *const () as usize];
        let callback: unsafe extern "C" fn(*mut c_void, *mut c_void, *const u8, *mut c_void) =
            unsafe { std::mem::transmute((*table).call_mut) };
        unsafe {
            callback(
                env,
                fixture.model.as_ptr().cast_mut().cast(),
                metadata.as_ptr().cast(),
                app,
            )
        };
        // A duplicate invocation cannot repeat insertion or construct another native weak owner.
        unsafe {
            callback(
                env,
                fixture.model.as_ptr().cast_mut().cast(),
                metadata.as_ptr().cast(),
                app,
            )
        };
    }
    unsafe extern "C" fn weak_clone(
        out: *mut RawEntity,
        source: *const RawEntity,
    ) -> *mut RawEntity {
        let source = unsafe { source.read() };
        let f = unsafe { &*(source.rest[0] as *const Fixture) };
        f.events.borrow_mut().push("weak+");
        f.weak.set(f.weak.get() + 1);
        unsafe { out.write(source) };
        out
    }
    unsafe extern "C" fn weak_drop(slot: *mut c_void) {
        let f = unsafe { &*(slot.cast::<u64>().read_unaligned() as *const Fixture) };
        f.events.borrow_mut().push("weak-");
        f.weak.set(f.weak.get().checked_sub(1).unwrap());
    }
    unsafe extern "C" fn replace(
        model: *mut c_void,
        range: *const RangeStorage,
        text: *const u8,
        len: usize,
        window: *mut c_void,
        context: *mut c_void,
    ) {
        let context = unsafe { &*context.cast::<crate::native_entities::RawContext>() };
        let f = unsafe { &*context.app.cast::<Fixture>() };
        assert_eq!(window as usize, 0x55);
        assert_eq!(model, f.model.as_ptr().cast_mut().cast());
        assert_eq!(unsafe { range.cast::<usize>().read_unaligned() }, 0); // no inactive payload reads
        assert_eq!(
            unsafe { std::slice::from_raw_parts(text, len) },
            "plain\n🙂".as_bytes()
        );
        assert_eq!(f.weak.get(), 1);
        assert_eq!(context.weak.rest[0], context.app as u64);
        f.events.borrow_mut().push("replace");
    }
    unsafe extern "C" fn focus(model: *mut c_void, window: *mut c_void, app: *mut c_void) {
        let fixture = unsafe { &*app.cast::<Fixture>() };
        assert_eq!(model, fixture.model.as_ptr().cast_mut().cast());
        assert_eq!(window as usize, 0x55);
        fixture.events.borrow_mut().push("focus");
    }
    pub(super) fn prepared() -> Prepared {
        Prepared {
            metadata: Metadata {
                seed: Seed {
                    clear: 0,
                    entity_read: 0,
                    text_pointer: 0x38,
                    text_length: 0x40,
                },
                replace_selection: replace as *const () as usize,
                update: update as *const () as usize,
                weak_clone: weak_clone as *const () as usize,
                weak_drop: weak_drop as *const () as usize,
                weak_pointer: 8,
                model_type: [7, 9],
                blocked_fields: [32, 33],
                caret_fields: [40, 48],
                range_bytes: 24,
                context_argument: 6,
                unused_fifth_argument: true,
                paste: 0,
                paste_text_get: 0,
                text_drop: 0,
                normalize: 0,
                clear_callback: 0,
                clear_setter: 0,
                notify: 0,
                typed_callers: [0, 0],
            },
            entity_map_weak: 0x68,
            update,
            replace,
            weak_clone,
            weak_drop,
            focus: None,
        }
    }
    #[test]
    fn scoped_replace_checks_map_type_and_both_blocks_and_releases_context_once() {
        let mut f = Box::new(Fixture {
            app: [0; 0x78],
            model: [0; 64],
            events: RefCell::new(Vec::new()),
            weak: Cell::new(0),
        });
        let app = ptr::from_mut(&mut *f).cast::<c_void>();
        let map = app as u64;
        f.app[0x68..0x70].copy_from_slice(&map.to_le_bytes());
        f.model[..8].copy_from_slice(&7u64.to_le_bytes());
        f.model[8..16].copy_from_slice(&9u64.to_le_bytes());
        let entity = RawEntity {
            lo: 1,
            hi: 2,
            rest: [map, 7, 9],
        };
        assert!(prepared().with_focus(([7, 11], focus)).is_err());
        let p = prepared().with_focus(([7, 9], focus)).unwrap();
        assert_eq!(
            unsafe { p.replace(&entity, "plain\n🙂", 0x55usize as *mut c_void, app) },
            Ok(Replaced::Applied)
        );
        assert_eq!(
            &*f.events.borrow(),
            &["update", "weak+", "replace", "focus", "weak-"]
        );
        assert_eq!(f.weak.get(), 0);
        {
            f.events.borrow_mut().clear();
            let window = 0x55usize as *mut c_void;
            assert!(!unsafe { prepared().focus_only(&entity, window, app) });
            assert!(f.events.borrow().is_empty());
            assert!(unsafe { p.focus_only(&entity, window, app) });
            assert_eq!(&*f.events.borrow(), &["update", "focus"]);
            assert_eq!(f.weak.get(), 0);
        }
        for field in [32, 33] {
            f.events.borrow_mut().clear();
            f.model[field] = 1;
            assert_eq!(
                unsafe { p.replace(&entity, "plain\n🙂", 0x55usize as *mut c_void, app) },
                Ok(Replaced::Blocked)
            );
            assert_eq!(&*f.events.borrow(), &["update"]);
            assert_eq!(f.weak.get(), 0);
            {
                f.events.borrow_mut().clear();
                assert!(!unsafe { p.focus_only(&entity, 0x55usize as *mut c_void, app) });
                assert_eq!(&*f.events.borrow(), &["update"]);
            }
            f.model[field] = 0;
        }
        f.events.borrow_mut().clear();
        f.app[0x68..0x70].copy_from_slice(&0u64.to_le_bytes());
        assert!(unsafe { p.replace(&entity, "plain\n🙂", 0x55usize as *mut c_void, app) }.is_err());
        assert!(f.events.borrow().is_empty());
        f.app[0x68..0x70].copy_from_slice(&map.to_le_bytes());
        f.model[..8].copy_from_slice(&11u64.to_le_bytes());
        assert!(unsafe { p.replace(&entity, "plain\n🙂", 0x55usize as *mut c_void, app) }.is_err());
        assert_eq!(&*f.events.borrow(), &["update"]);
    }
}
