//! Read-only official Message content profile. Native serializers are evidence,
//! never invoked or cast to the legacy serde_json::Value ABI.
use serde::{Deserialize, Serialize};
use crate::{context_menu_official_locators::SelectedMessage, reference_scan::ReferenceScan};
use phoenix_hook::x86::{self, Line};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub message_id_offset: usize,
    pub content_owner_offset: usize,
    pub content_length_offset: usize,
    pub content_data_offset: usize,
    pub debug_fields: usize,
    pub debug_content_vtable: usize,
    pub debug_redactor: usize,
    pub serialized_fields: usize,
    pub serialized_content: usize,
    pub string_writer: usize,
    pub message_clone: usize,
    pub message_drop: usize,
    /// None when Message::drop itself performs the strong-count release.
    pub content_drop: Option<usize>,
    pub content_free: usize,
    pub content_field_witness: usize,
}
fn fail(label: &str) -> String {
    format!("official Message content: {label}")
}
fn has(b: &[Line], text: &str) -> bool {
    b.iter().any(|l| l.text == text)
}
fn need(b: &[Line], expected: &[&str], label: &str) -> Result<(), String> {
    if expected.iter().all(|text| has(b, text)) {
        Ok(())
    } else {
        Err(fail(label))
    }
}
fn one(mut values: Vec<usize>, label: &str) -> Result<usize, String> {
    values.sort_unstable();
    values.dedup();
    match values.as_slice() {
        [v] => Ok(*v),
        _ => Err(fail(&format!("{label}: {} candidates", values.len()))),
    }
}
fn body(s: &ReferenceScan<'_, '_>, f: usize, cap: usize) -> Result<Vec<Line>, String> {
    let (a, b) = s
        .function_bounds(f)
        .ok_or_else(|| fail("unwind owner missing"))?;
    if a != f || b <= a || b - a > cap || !s.is_code(f) {
        return Err(fail("function ownership/size changed"));
    }
    Ok(x86::disasm(
        s.read(a, b - a).ok_or_else(|| fail("body unmapped"))?,
        a,
        usize::MAX,
    ))
}
fn leaf(
    s: &ReferenceScan<'_, '_>,
    f: usize,
    bytes: usize,
    count: usize,
) -> Result<Vec<Line>, String> {
    if !s.is_code(f) {
        return Err(fail("derived leaf is not code"));
    }
    Ok(x86::disasm(
        s.read(f, bytes).ok_or_else(|| fail("leaf unmapped"))?,
        f,
        count,
    ))
}
fn after(b: &[Line], text: &str, op: &str) -> Result<usize, String> {
    one(
        b.windows(2)
            .filter_map(|w| {
                (w[0].text == text && w[1].text.starts_with(op))
                    .then_some(w[1].target)
                    .flatten()
            })
            .collect(),
        text,
    )
}
fn field<'a>(
    s: &ReferenceScan<'_, '_>,
    b: &'a [Line],
    key: &[u8],
    immediate: &str,
) -> Result<(usize, &'a [Line]), String> {
    let found = b
        .iter()
        .enumerate()
        .filter_map(|(i, l)| {
            (l.text.starts_with("lea rdx,[")
                && l.target.is_some_and(|t| s.read(t, key.len()) == Some(key))
                && b[i..b.len().min(i + 6)]
                    .iter()
                    .any(|l| l.text == format!("mov r8d,{immediate}")))
            .then_some(i)
        })
        .collect::<Vec<_>>();
    let [i] = found.as_slice() else {
        return Err(fail("semantic field key is missing/ambiguous"));
    };
    Ok((*i, &b[i.saturating_sub(8)..b.len().min(i + 7)]))
}
fn identity(
    s: &ReferenceScan<'_, '_>,
    b: &[Line],
    base: &str,
    selected: &SelectedMessage,
) -> Result<(), String> {
    let (_, id) = field(s, b, b"id", "2")?;
    let (_, channel) = field(s, b, b"channel_id", "0Ah")?;
    need(
        id,
        &[&format!(
            "lea r9,[{base}+{:X}h]",
            selected.message_id_offset
        )],
        "Message ID schema disagreement",
    )?;
    need(
        channel,
        &[&format!(
            "lea r9,[{base}+{:X}h]",
            selected.channel_id_offset
        )],
        "Message channel schema disagreement",
    )
}

/// SelectedMessage must come from the independent shared menu Message owner
/// proof. This rechecks both semantic schemas and the same clone/drop pair.
pub fn locate_scanned(
    s: &ReferenceScan<'_, '_>,
    selected: &SelectedMessage,
) -> Result<Metadata, String> {
    if s.pointer_width != 8
        || selected.message_id_offset != 0x1e8
        || selected.channel_id_offset != 0x1f0
        || selected.message_bytes != 0x2b0
    {
        return Err(fail("independent native Message identity/layout changed"));
    }
    let debug = body(s, selected.debug_fields, 0x1000)?;
    need(
        &debug,
        &["mov rdi,[rdi]"],
        "debug serializer owner indirection",
    )?;
    identity(s, &debug, "rdi", selected)?;
    let (_, dc) = field(s, &debug, b"content", "7")?;
    need(
        dc,
        &[
            "lea rax,[rdi+1D8h]",
            "mov [rsp+28h],rax",
            "lea r9,[rsp+28h]",
        ],
        "debug content owner field binding",
    )?;
    let debug_content_vtable = one(
        dc.windows(2)
            .filter_map(|w| {
                (w[0].text.starts_with("lea rax,[") && w[1].text == "mov [rsp+20h],rax")
                    .then_some(w[0].target)
                    .flatten()
            })
            .collect(),
        "debug content vtable",
    )?;
    if s.read_usize(debug_content_vtable) != Some(0)
        || s.read_usize(debug_content_vtable + 8) != Some(8)
        || s.read_usize(debug_content_vtable + 16) != Some(8)
    {
        return Err(fail("borrowed debug field vtable changed"));
    }
    let debug_formatter = s
        .read_usize(debug_content_vtable + 24)
        .ok_or_else(|| fail("debug formatter slot absent"))?;
    let df = leaf(s, debug_formatter, 20, 4)?;
    need(
        &df,
        &["mov rcx,rdx", "mov edx,1"],
        "debug content redaction formatter",
    )?;
    let redaction_vtable = one(
        df.iter()
            .filter(|l| l.text.starts_with("lea r8,["))
            .filter_map(|l| l.target)
            .collect(),
        "debug redaction closure",
    )?;
    if s.read_usize(redaction_vtable) != Some(0)
        || s.read_usize(redaction_vtable + 8) != Some(0)
        || s.read_usize(redaction_vtable + 16) != Some(1)
    {
        return Err(fail("debug redaction closure layout"));
    }
    let debug_redactor = s
        .read_usize(redaction_vtable + 24)
        .ok_or_else(|| fail("debug redactor absent"))?;
    let redactor = leaf(s, debug_redactor, 24, 4)?;
    need(
        &redactor,
        &["mov rcx,rdx", "mov r8d,0Ah"],
        "redacted content formatter",
    )?;
    if !redactor.iter().any(|l| {
        l.text.starts_with("lea rdx,[")
            && l.target
                .is_some_and(|t| s.read(t, 10) == Some(b"[redacted]"))
    }) {
        return Err(fail("debug redaction semantics changed"));
    }
    // Debug deliberately never reads the text. It proves content field identity;
    // the independent JSON reader and native clone/drop establish storage.
    let json = body(s, selected.serialized_fields, 0x1000)?;
    need(&json, &["mov rsi,rcx"], "serialized Message direct payload")?;
    identity(s, &json, "rsi", selected)?;
    let (_, jc) = field(s, &json, b"content", "7")?;
    need(
        jc,
        &["lea r9,[rsi+1D8h]"],
        "serialized content field binding",
    )?;
    let content_field_witness = one(
        jc.iter()
            .filter(|l| l.text == "lea r9,[rsi+1D8h]")
            .map(|l| l.addr)
            .collect(),
        "serialized content field witness",
    )?;
    let serialized_content = after(jc, "mov r8d,7", "call ")?;
    let sc = body(s, serialized_content, 0x200)?;
    need(
        &sc,
        &["mov rdx,[r9]", "mov r8,[r9+8]", "add rdx,10h"],
        "Arc string payload and length",
    )?;
    let string_writer = after(&sc, "add rdx,10h", "call ")?;
    let writer = body(s, string_writer, 0x80)?;
    need(
        &writer,
        &["mov rcx,[rcx]", "add r8,rdx", "xor eax,eax"],
        "serialized string byte range",
    )?;
    let clone = body(s, selected.message_clone, 0x3000)?;
    let drop = body(s, selected.message_drop, 0x300)?;
    let release = after(&drop, "lea rcx,[rax+1D8h]", "call ")?;
    let (content_drop, content_free) = if selected.owner_clone.is_none() {
        if selected.owner_offset != 0x80 || selected.input_id_offset != 0x98 {
            return Err(fail("inline selected Message owner mismatch"));
        }
        // Both arms of the optional member clone retain the same Arc. Its
        // native length is spilled once and restored with the owner on output.
        let retains = clone
            .windows(3)
            .filter(|w| {
                w[0].text == "mov r13,[rdi+1D8h]" && w[1].text == "lock inc qword ptr [r13]"
            })
            .collect::<Vec<_>>();
        let [first, second] = retains.as_slice() else {
            return Err(fail("inline Message Arc retain pair"));
        };
        let stored = |expected: &[&str]| {
            clone
                .windows(expected.len())
                .filter(|w| {
                    w.iter()
                        .zip(expected)
                        .all(|(line, text)| line.text == *text)
                })
                .count()
                == 1
        };
        if !first[2].text.starts_with("jg ")
            || !second[2].text.starts_with("jle ")
            || !first[2].target.is_some_and(|dest| {
                clone.windows(2).any(|w| {
                    w[0].addr == dest
                        && w[0].text == "lea rdx,[rdi+70h]"
                        && w[1].text == "mov rax,[rdi+1E0h]"
                })
            })
            || !stored(&[
                "mov rax,[rdi+1E0h]",
                "mov [rbp+180h],r13",
                "mov [rbp+190h],rax",
            ])
            || !stored(&[
                "mov [rsi+1D8h],r13",
                "mov rax,[rbp+190h]",
                "mov [rsi+1E0h],rax",
            ])
        {
            return Err(fail("inline retained Arc string clone/length"));
        }
        // The last-owner call is now reached directly from Message::drop.
        // The nonzero branch must rejoin immediately after the call and NOP.
        one(
            drop.windows(9)
                .filter(|w| {
                    w[0].text == "mov rax,[rbp-8]"
                        && w[1].text == "mov rax,[rax+1D8h]"
                        && w[2].text == "lock dec qword ptr [rax]"
                        && w[3].text.starts_with("jne ")
                        && w[3].target == Some(w[8].addr)
                        && w[4].text == "mov rax,[rbp-8]"
                        && w[5].text == "lea rcx,[rax+1D8h]"
                        && w[6].text.starts_with("call ")
                        && w[6].target == Some(release)
                        && w[7].text == "nop"
                        && w[8].text == "mov rax,[rbp-8]"
                })
                .map(|w| w[2].addr)
                .collect(),
            "inline Arc strong-count drop and last-owner branch",
        )?;
        (None, release)
    } else {
        need(
            &clone,
            &[
                "mov r13,[rdi+1D8h]",
                "lock inc qword ptr [r13]",
                "mov rax,[rdi+1E0h]",
                "mov [rsi+1D8h],r13",
                "mov [rsi+1E0h],rcx",
            ],
            "retained Arc string clone/length",
        )?;
        let cd = leaf(s, release, 20, 5)?;
        need(
            &cd,
            &["mov rax,[rcx]", "lock dec qword ptr [rax]", "ret"],
            "matching Arc strong-count drop",
        )?;
        let free = one(
            cd.iter()
                .filter(|l| l.text.starts_with("jmp "))
                .filter_map(|l| l.target)
                .collect(),
            "Arc last-owner free",
        )?;
        (Some(release), free)
    };
    let cf = leaf(s, content_free, 48, 14)?;
    if content_drop.is_none() && after(&cf, "mov r8d,8", "jmp ")? != selected.owner_free {
        return Err(fail("inline Arc string deallocator disagreement"));
    }
    need(
        &cf,
        &[
            "mov rcx,[rcx]",
            "mov rdx,[rax+8]",
            "lock dec qword ptr [rcx+8]",
            "add rdx,17h",
            "and rdx,0FFFFFFFFFFFFFFF8h",
            "mov r8d,8",
        ],
        "same Arc str header/length allocation layout",
    )?;
    Ok(Metadata {
        message_id_offset: selected.message_id_offset,
        content_owner_offset: 0x1d8,
        content_length_offset: 0x1e0,
        content_data_offset: 0x10,
        debug_fields: selected.debug_fields,
        debug_content_vtable,
        debug_redactor,
        serialized_fields: selected.serialized_fields,
        serialized_content,
        string_writer,
        message_clone: selected.message_clone,
        message_drop: selected.message_drop,
        content_drop,
        content_free,
        content_field_witness,
    })
}

