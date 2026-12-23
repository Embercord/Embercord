//! Source-only current inline-editor publication/notification ownership. Never invokes native code.
//! This subset is not RawEdit readiness: factory, initialization, focus and receiver proofs must
//! independently join this exact edit_start/editor_type/clone/drop before any consumer is exposed.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{
    image::Image,
    x86::{self, Line},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Metadata {
    pub edit_start: usize,
    pub editor_type: [u64; 2],
    /// Native RefMut: RCX=counter, RDX=borrowed Location; returns RAX=data, RDX=counter.
    /// Counter becomes -1 and must be incremented exactly once before native notifications.
    pub write: usize,
    pub write_location: usize,
    pub shared: usize,
    pub counter_offset: usize,
    /// Relative to returned data: message u64 followed by an owned Some(Entity32).
    pub tuple: usize,
    pub tuple_drop: usize,
    pub editor_clone: usize,
    pub editor_drop: usize,
    /// Native subscription returns an owning RAX/RDX pair, then tag1 + both words replace this
    /// Option field only after its old owner is dropped and before any Editing write lease.
    pub subscribe: usize,
    pub subscription: usize,
    pub subscription_drop: usize,
    pub prewrite_flags: [usize; 2],
    pub status_owner: usize,
    pub status_phase: usize,
    pub status_value: u8,
    pub begin_clear: usize,
    pub begin_clear_field: usize,
    pub begin_reset_field: usize,
    pub focused: usize,
    pub needs_notify: usize,
    pub context_notify: usize,
    pub notify: usize,
    pub refresh: usize,
    pub draft_reset: usize,
    pub limit_warning: usize,
    /// Borrows its retained Entity32; caller drops the clone after this returns.
    /// Native character-limit warning, NOT a caret/selection setter.
    pub followup: usize,
    pub read: usize,
    pub read_location: usize,
    /// Complete-image corruption witnesses; never addresses to patch in a running process.
    pub witnesses: [usize; 4],
}
fn number(s: &str) -> Option<usize> {
    usize::from_str_radix(s.trim_end_matches('h'), 16).ok()
}
fn field(s: &str, prefix: &str, suffix: &str) -> Option<usize> {
    number(s.strip_prefix(prefix)?.strip_suffix(suffix)?)
}
fn hex(n: usize) -> String {
    let n = format!("{n:X}");
    format!(
        "{}{n}h",
        if n.as_bytes()[0].is_ascii_alphabetic() {
            "0"
        } else {
            ""
        }
    )
}
fn body(image: &Image<'_>, at: usize, limit: usize) -> Option<Vec<Line>> {
    let (a, b) = image.function_bounds(at)?;
    if a != at || b.checked_sub(a)? > limit {
        return None;
    }
    Some(x86::disasm(image.read(a, b - a)?, a, usize::MAX))
}
fn has(code: &[Line], s: &str) -> bool {
    code.iter().any(|l| l.text == s)
}
fn seq(code: &[Line], want: &[&str]) -> Option<usize> {
    code.windows(want.len()).position(|w| {
        w.iter().zip(want).all(|(l, s)| match *s {
            "$call" => l.text.starts_with("call ") && l.target.is_some(),
            "$je" => l.text.starts_with("je ") && l.target.is_some(),
            "$any" => true,
            _ => l.text == *s,
        })
    })
}
fn calls(code: &[Line]) -> impl Iterator<Item = usize> + '_ {
    code.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
}
fn last_write<'a>(code: &'a [Line], register: &str) -> Option<&'a str> {
    let aliases: &[&str] = match register {
        "r13" => &["r13", "r13d", "r13w", "r13b"],
        "r14" => &["r14", "r14d", "r14w", "r14b"],
        "rbx" => &["rbx", "ebx", "bx", "bl", "bh"],
        "rsi" => &["rsi", "esi", "si", "sil"],
        _ => return None,
    };
    code.iter().rev().find_map(|line| {
        let (destination, _) = line.text.split_once(',')?;
        let (operation, destination) = destination.split_once(' ')?;
        (!matches!(operation, "cmp" | "test") && aliases.contains(&destination))
            .then_some(line.text.as_str())
    })
}
fn candidate(scan: &ReferenceScan<'_, '_>, owner: usize, name: usize) -> Option<Metadata> {
    let code = body(scan, owner, 16 * 1024)?;
    // Authoritative native typed update initializes this same editor before the publication.
    let named = code
        .iter()
        .position(|l| l.target == Some(name) && l.text.starts_with("lea r8,["))?;
    if seq(
        code.get(named..named + 6)?,
        &[
            "$any",
            "push 36h",
            "pop r9",
            "mov rcx,r13",
            "mov rdx,r14",
            "$call",
        ],
    ) != Some(0)
        || !has(&code, "mov r14,r9")
        || !has(&code, "mov r13,r8")
        || !has(&code, "mov r15,rdx")
    {
        return None;
    }
    let owner_slot = code
        .iter()
        .take(40)
        .find_map(|l| field(&l.text, "mov [rbp+", "],rcx"))?;
    seq(
        &code[..40.min(code.len())],
        &[
            "mov r14,r9",
            "mov r13,r8",
            "mov r15,rdx",
            &format!("mov [rbp+{}],rcx", hex(owner_slot)),
        ],
    )?;
    let initialized = field(&code.get(named + 7)?.text, "cmp byte ptr [rbp+", "],0")?;
    if named < 9 || !code.get(named + 8)?.text.starts_with("je ") {
        return None;
    }
    // The initialized flag being tested must be the same flag passed by address to the
    // typed callback. Its second captured pointer is the exact Entity subsequently published.
    let capture = field(&code[named - 7].text, "mov [rbp+", "],rax")?;
    if code[named - 9].text != format!("lea rcx,[rbp+{}]", hex(initialized))
        || code[named - 8].text != "mov byte ptr [rcx],0"
        || code[named - 6].text != format!("mov [rbp+{}],r14", hex(capture.checked_add(8)?))
        || code[named - 5].text != format!("mov [rbp+{}],rcx", hex(capture.checked_add(16)?))
        || code[named - 1].text != "mov [rsp+20h],rbx"
        || last_write(&code[..named], "rbx")
            != Some(format!("lea rbx,[rbp+{}]", hex(capture)).as_str())
    {
        return None;
    }
    let mut choices = Vec::new();
    for (at, line) in code.iter().enumerate() {
        let Some(write) = line.target.filter(|_| line.text.starts_with("call ")) else {
            continue;
        };
        let Some(w) = body(scan, write, 128) else {
            continue;
        };
        if seq(
            &w,
            &[
                "sub rsp,28h",
                "cmp qword ptr [rcx],0",
                "$any",
                "or qword ptr [rcx],0FFFFFFFFFFFFFFFFh",
                "lea rax,[rcx+8]",
                "mov rdx,rcx",
                "add rsp,28h",
                "ret",
            ],
        ) != Some(0)
        {
            continue;
        }
        if !w[2].text.starts_with("jne ") || at < 8 {
            continue;
        }
        let shared = field(&code[at - 3].text, "mov rcx,[rsi+", "]")?;
        let header = field(&code[at - 2].text, "add rcx,", "")?;
        let location = code[at - 1]
            .target
            .filter(|_| code[at - 1].text.starts_with("lea rdx,["))?;
        if header != 16 {
            continue;
        }
        let after = code.get(at + 1..)?;
        if after.len() < 78 {
            continue;
        }
        if last_write(&code[..at], "rsi")
            != Some(format!("mov rsi,[rbp+{}]", hex(owner_slot)).as_str())
        {
            continue;
        }
        let counter = field(&after[0].text, "mov [rbp+", "],rdx")?;
        let tuple = field(&after[1].text, "add rax,", "")?;
        let destination = field(&after[2].text, "mov [rbp+", "],rax")?;
        let tuple_drop = after[4].target?;
        let tuple_code = x86::disasm(scan.read(tuple_drop, 16)?, tuple_drop, 5);
        if seq(
            &tuple_code,
            &["cmp dword ptr [rcx+8],0", "$je", "add rcx,8", "$any", "ret"],
        ) != Some(0)
            || !tuple_code[3].text.starts_with("jmp ")
            || tuple_code[1].target != Some(tuple_code[4].addr)
        {
            continue;
        }
        let editor_drop = tuple_code[3].target?;
        let temp = field(&after[9].text, "movups xmm0,[rbp+", "]")?;
        let focused = field(&after[15].text, "mov byte ptr [rsi+", "],1")?;
        if seq(
            after,
            &[
                &format!("mov [rbp+{}],rdx", hex(counter)),
                &format!("add rax,{}", hex(tuple)),
                &format!("mov [rbp+{}],rax", hex(destination)),
                "mov rcx,rax",
                "$call",
                "nop",
                &format!("mov rax,[rbp+{}]", hex(temp.checked_add(32)?)),
                &format!("mov rcx,[rbp+{}]", hex(destination)),
                "mov [rcx+20h],rax",
                &format!("movups xmm0,[rbp+{}]", hex(temp)),
                &format!("movups xmm1,[rbp+{}]", hex(temp.checked_add(16)?)),
                "movups [rcx+10h],xmm1",
                "movups [rcx],xmm0",
                &format!("mov rax,[rbp+{}]", hex(counter)),
                "inc qword ptr [rax]",
                &format!("mov byte ptr [rsi+{}],1", hex(focused)),
            ],
        ) != Some(0)
        {
            continue;
        }
        // The tuple source is the just-initialized owned Entity32 plus the original message id.
        let entity_slot = field(&code[at - 8].text, "movups xmm0,[rbp+", "]")?;
        if last_write(&code[..named], "r14")
            != Some(format!("lea r14,[rbp+{}]", hex(entity_slot)).as_str())
        {
            continue;
        }
        if seq(
            &code[at - 8..at],
            &[
                &format!("movups xmm0,[rbp+{}]", hex(entity_slot)),
                &format!("movups xmm1,[rbp+{}]", hex(entity_slot.checked_add(16)?)),
                &format!("movups [rbp+{}],xmm1", hex(temp.checked_add(24)?)),
                &format!("movups [rbp+{}],xmm0", hex(temp.checked_add(8)?)),
                &format!("mov [rbp+{}],r15", hex(temp)),
                &format!("mov rcx,[rsi+{}]", hex(shared)),
                "add rcx,10h",
                "$any",
            ],
        ) != Some(0)
            || named >= at
        {
            continue;
        }
        let finalize = after.get(15..)?;
        let context = field(&finalize[9].text, "mov rcx,[rbp+", "]")?;
        let context_save = code[..named]
            .iter()
            .position(|line| line.text == format!("mov [rbp+{}],r14", hex(context)))?;
        if last_write(&code[..context_save], "r14") != Some("mov r14,r9")
            || last_write(&code[..at], "r14")
                != Some(format!("mov r14,[rbp+{}]", hex(context)).as_str())
        {
            continue;
        }
        let needs_notify = finalize[4].target?;
        let context_notify = finalize[10].target?;
        let notify = finalize[15].target?;
        let draft = field(&finalize[18].text, "and qword ptr [rcx+", "],0")?;
        let warning = field(&finalize[20].text, "mov [rcx+", "],al")?;
        if finalize[2].text != "mov rcx,rsi"
            || finalize[3].text != "mov rdx,r14"
            || finalize[6].text != "test al,al"
            || !finalize[7].text.starts_with("je ")
            || finalize[7].target != Some(finalize[12].addr)
            || finalize[13].text != format!("mov rcx,[rbp+{}]", hex(owner_slot))
            || finalize[14].text != format!("mov rdx,[rbp+{}]", hex(context))
            || finalize[17].text != format!("mov rcx,[rbp+{}]", hex(owner_slot))
            || finalize[19].text != "xor eax,eax"
            || finalize[21].text != format!("mov rcx,[rcx+{}]", hex(shared))
            || finalize[22].text != "add rcx,10h"
        {
            continue;
        }
        let read_location = finalize[24]
            .target
            .filter(|_| finalize[24].text.starts_with("lea rdx,["))?;
        let read = finalize[25].target?;
        let read_code = body(scan, read, 128)?;
        if !has(&read_code, "inc rax")
            || !has(&read_code, "mov [rcx],rax")
            || !has(&read_code, "lea rax,[rcx+8]")
            || !has(&read_code, "mov rdx,rcx")
        {
            continue;
        }
        let entity = tuple.checked_add(8)?;
        let clone = field(&finalize[31].text, "lea rcx,[rbp+", "]")?;
        let editor_clone = finalize[33].target?;
        let window = field(&finalize[41].text, "mov r8,[rbp+", "]")?;
        let window_save = code[..named]
            .iter()
            .position(|line| line.text == format!("mov [rbp+{}],r13", hex(window)))?;
        if last_write(&code[..window_save], "r13") != Some("mov r13,r8") {
            continue;
        }
        let followup = finalize[48].target?;
        let refresh = finalize[60].target?;
        // The native Rust pair cannot be treated as an extern-C returned struct. It is first
        // saved intact, the old Option owner is destroyed, then tag1/lo/hi are moved together.
        let subscription_at = code[..at]
            .iter()
            .position(|line| field(&line.text, "mov qword ptr [rsi+", "],1").is_some())?;
        if subscription_at < 13 || subscription_at.checked_add(10)? > at {
            continue;
        }
        let subscription = field(&code[subscription_at].text, "mov qword ptr [rsi+", "],1")?;
        let subscribe = code[subscription_at - 8].target?;
        let subscription_drop = code[subscription_at - 3].target?;
        let lo = field(&code[subscription_at - 7].text, "mov [rbp+", "],rax")?;
        let hi = field(&code[subscription_at - 6].text, "mov [rbp+", "],rdx")?;
        let flag0 = field(&code[subscription_at + 6].text, "mov [rsi+", "],al")?;
        let flag1 = field(&code[subscription_at + 7].text, "mov [rsi+", "],al")?;
        let status_owner = field(&code[subscription_at + 8].text, "mov rax,[rsi+", "]")?;
        let status_phase = field(&code[subscription_at + 9].text, "mov byte ptr [rax+", "],2")?;
        if seq(
            &code[subscription_at - 13..subscription_at + 10],
            &[
                "mov [rsp+20h],r12",
                &format!("lea rdx,[rbp+{}]", hex(entity_slot)),
                &format!("mov rcx,[rbp+{}]", hex(context)),
                &format!("mov r8,[rbp+{}]", hex(window)),
                "mov r9,rsi",
                "$call",
                &format!("mov [rbp+{}],rax", hex(lo)),
                &format!("mov [rbp+{}],rdx", hex(hi)),
                &format!("mov rax,[rbp+{}]", hex(owner_slot)),
                &format!("lea rcx,[rax+{}]", hex(subscription)),
                "$call",
                "nop",
                &format!("mov rsi,[rbp+{}]", hex(owner_slot)),
                &format!("mov qword ptr [rsi+{}],1", hex(subscription)),
                &format!("mov rax,[rbp+{}]", hex(lo)),
                &format!("mov [rsi+{}],rax", hex(subscription.checked_add(8)?)),
                &format!("mov rax,[rbp+{}]", hex(hi)),
                &format!("mov [rsi+{}],rax", hex(subscription.checked_add(16)?)),
                "xor eax,eax",
                &format!("mov [rsi+{}],al", hex(flag0)),
                &format!("mov [rsi+{}],al", hex(flag1)),
                &format!("mov rax,[rsi+{}]", hex(status_owner)),
                &format!("mov byte ptr [rax+{}],2", hex(status_phase)),
            ],
        ) != Some(0)
            || scan.read(subscription_drop, 3) != Some(&[0x80, 0x39, 0][..])
        {
            continue;
        }
        if finalize[27].text != format!("cmp dword ptr [rax+{}],0", hex(entity))
            || finalize[30].text != format!("add rax,{}", hex(entity))
            || finalize[29].text != format!("mov [rbp+{}],rdx", hex(counter))
            || finalize[32].text != "mov rdx,rax"
            || finalize[35].text != format!("mov r9,[rbp+{}]", hex(context))
            || finalize[36].text != format!("mov eax,[rbp+{}]", hex(clone))
            || finalize[37].text != format!("mov rcx,[rbp+{}]", hex(counter))
            || finalize[38].text != "dec qword ptr [rcx]"
            || finalize[40].text != format!("mov rcx,[rbp+{}]", hex(owner_slot))
            || finalize[43].text != format!("lea rdx,[rbp+{}]", hex(clone))
            || finalize[44].text != "movups xmm0,[rdx]"
            || finalize[45].text != "movups xmm1,[rdx+10h]"
            || finalize[46].text != format!("movaps [rbp+{}],xmm1", hex(temp.checked_add(16)?))
            || finalize[47].text != format!("movaps [rbp+{}],xmm0", hex(temp))
            || finalize[51].text != format!("lea rcx,[rbp+{}]", hex(temp))
            || finalize[52].target != Some(editor_drop)
            || finalize[55].text != "dec qword ptr [rdx]"
            || finalize[59].text != "mov rdx,r9"
            || !finalize[28].text.starts_with("je ")
            || finalize[28].target != Some(finalize[55].addr)
            || !finalize[42].text.starts_with("je ")
            || finalize[42].target != Some(finalize[58].addr)
            || !finalize[54].text.starts_with("jmp ")
            || finalize[54].target != Some(finalize[56].addr)
        {
            continue;
        }
        let follow = body(scan, followup, 1024)?;
        if !has(&follow, "mov r15,r9")
            || !has(&follow, "mov rsi,r8")
            || !has(&follow, "mov r14,rdx")
            || !has(&follow, "mov rbx,rcx")
            || !has(&follow, &format!("mov byte ptr [rbx+{}],0", hex(warning)))
            || !has(&follow, &format!("mov byte ptr [rbx+{}],1", hex(warning)))
            || !follow.iter().any(|l| {
                l.target
                    .is_some_and(|p| scan.read(p, 23) == Some(&b"Character limit reached"[..]))
            })
        {
            continue;
        }
        if seq(
            &follow,
            &["mov rdi,[r15]", "mov rcx,r14", "mov rdx,rdi", "$call"],
        )
        .is_none()
        {
            continue;
        }
        let typed = calls(&follow)
            .filter_map(|p| body(scan, p, 256))
            .find(|c| {
                has(c, "lea rax,[rdx+28h]") && has(c, "mov edx,[rcx]") && has(c, "mov r8d,[rcx+4]")
            })?;
        let ty = typed
            .iter()
            .find(|l| l.text.starts_with("pcmpeqb xmm0,["))?
            .target?;
        let ty = scan.read(ty, 16)?;
        let editor_type = [
            u64::from_le_bytes(ty[..8].try_into().ok()?),
            u64::from_le_bytes(ty[8..].try_into().ok()?),
        ];
        let notifier = body(scan, notify, 4096)?;
        if !calls(&notifier).any(|p| p == write)
            || !has(&notifier, &format!("mov rcx,[r14+{}]", hex(shared)))
            || !has(&notifier, "inc qword ptr [rdx]")
        {
            continue;
        }
        let context_code = x86::disasm(scan.read(context_notify, 18)?, context_notify, 5);
        if seq(
            &context_code,
            &[
                "mov rax,[rcx]",
                "mov edx,[rcx+8]",
                "mov r8d,[rcx+0Ch]",
                "mov rcx,rax",
                "$any",
            ],
        ) != Some(0)
            || !context_code[4].text.starts_with("jmp ")
        {
            continue;
        }
        let refresh_code = body(scan, refresh, 256)?;
        if !refresh_code
            .iter()
            .any(|l| l.text.starts_with("jmp ") && l.target == Some(context_notify))
            || !refresh_code
                .iter()
                .any(|l| l.text.starts_with("jmp ") && l.target == context_code[4].target)
        {
            continue;
        }
        let needs = body(scan, needs_notify, 256)?;
        if !has(&needs, "mov rsi,rdx")
            || !has(&needs, "mov rdi,rcx")
            || !has(&needs, "xor eax,eax")
            || !has(&needs, "mov rdx,[rdx]")
        {
            continue;
        }
        let begin_call = code.iter().position(|l| l.text.starts_with("call "))?;
        let begin_clear = code[begin_call].target?;
        let begin_clear_field = field(&code[begin_call - 1].text, "add rcx,", "")?;
        let begin_reset_field = field(
            &code[begin_call + 3].text,
            "or dword ptr [rbx+",
            "],0FFFFFFFFh",
        )?;
        let begin = x86::disasm(scan.read(begin_clear, 11)?, begin_clear, 3);
        if !begin.first()?.text.starts_with("cmp dword ptr [rcx+")
            || !begin[1].text.starts_with("jne ")
            || begin[2].text != "ret"
            || field(&begin[0].text, "cmp dword ptr [rcx+", "],0FFFFFFFFh")
                .and_then(|tag| begin_clear_field.checked_add(tag))
                != Some(begin_reset_field)
        {
            continue;
        }
        // Every field/address is selected from this source-owned writer/reader/finalizer chain.
        choices.push(Metadata {
            edit_start: owner,
            editor_type,
            write,
            write_location: location,
            shared,
            counter_offset: header,
            tuple,
            tuple_drop,
            editor_clone,
            editor_drop,
            subscribe,
            subscription,
            subscription_drop,
            prewrite_flags: [flag0, flag1],
            status_owner,
            status_phase,
            status_value: 2,
            begin_clear,
            begin_clear_field,
            begin_reset_field,
            focused,
            needs_notify,
            context_notify,
            notify,
            refresh,
            draft_reset: draft,
            limit_warning: warning,
            followup,
            read,
            read_location,
            witnesses: [
                after[14].addr,
                finalize[38].addr,
                finalize[52].addr,
                finalize[9].addr,
            ],
        });
    }
    match choices.as_slice() {
        [one] => Some(*one),
        _ => None,
    }
}
pub fn locate(scan: &ReferenceScan<'_, '_>) -> Result<Metadata, String> {
    if x86::Abi::of(scan) != x86::Abi::Win64 {
        return Err("official editor write requires Win64".into());
    }
    const NAME: &[u8] = b"mana_gpui::components::rich_text::state::RichTextState";
    let mut choices = Vec::new();
    for name in scan.find_bytes(NAME) {
        for reference in scan.code_refs(name..name + 1) {
            if let Some(found) = candidate(scan, reference.function, name) {
                choices.push(found)
            }
        }
    }
    choices.sort_unstable_by_key(|m| m.edit_start);
    choices.dedup();
    match choices.as_slice() {
        [one] => Ok(*one),
        _ => Err(format!(
            "official editor write: expected one joined source graph, found {}",
            choices.len()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phoenix_hook::image::Segment;
    use std::borrow::Cow;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn write_lease_and_retained_followup_drop_must_match_native_source() {
        let path =
            std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit official fixture file");
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = file.image();
        let metadata = locate(&ReferenceScan::new(image)).unwrap();
        assert_eq!(
            image.read(metadata.witnesses[0], 3),
            Some(&[0x48, 0xff, 0x00][..])
        );
        assert_eq!(image.read(metadata.witnesses[2], 1), Some(&[0xe8][..]));
        let source = body(image, metadata.edit_start, 16 * 1024).unwrap();
        let write_at = source
            .iter()
            .position(|line| line.target == Some(metadata.write))
            .unwrap();
        let wrong_entity = source[write_at - 8..write_at - 6]
            .iter()
            .map(|line| {
                let mut decoder = iced_x86::Decoder::with_ip(
                    64,
                    image.read(line.addr, line.len).unwrap(),
                    line.addr as u64,
                    iced_x86::DecoderOptions::NONE,
                );
                let instruction = decoder.decode();
                let displacement = decoder
                    .get_constant_offsets(&instruction)
                    .displacement_offset();
                assert_ne!(displacement, 0);
                (line.addr + displacement, 4)
            })
            .collect::<Vec<_>>();
        for (changes, label) in [
            (
                vec![(metadata.witnesses[0] + 2, 8)],
                "exclusive lease release",
            ),
            (
                vec![(metadata.witnesses[2] + 1, 1)],
                "retained editor drop after followup",
            ),
            (
                wrong_entity,
                "published Entity differs from initialized Entity",
            ),
        ] {
            let changed = Image {
                path: image.path.clone(),
                build_id: None,
                segments: image
                    .segments
                    .iter()
                    .map(|s| Segment {
                        addr: s.addr,
                        bytes: if changes.iter().any(|(at, _)| s.contains(*at)) {
                            let mut b = s.bytes.to_vec();
                            for (at, mask) in &changes {
                                if s.contains(*at) {
                                    b[*at - s.addr] ^= *mask;
                                }
                            }
                            Cow::Owned(b)
                        } else {
                            Cow::Borrowed(s.bytes.as_ref())
                        },
                        executable: s.executable,
                        writable: s.writable,
                    })
                    .collect(),
                eh_frame_hdr: image.eh_frame_hdr,
                arm_exidx: image.arm_exidx,
                pdata: image.pdata,
                pointer_width: image.pointer_width,
            };
            assert!(locate(&ReferenceScan::new(&changed)).is_err(), "{label}");
        }
    }
}
