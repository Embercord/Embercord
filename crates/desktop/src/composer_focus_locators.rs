//! Optional immutable-image model/Window focus association. No hook or runtime read.
use serde::{Deserialize, Serialize};
use crate::{
    composer_lifecycle_locators::MountedRender, composer_locators::Insertion,
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86::{self, Line};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelFocus {
    /// FocusHandle in a separately typed, currently leased RichTextState.
    /// Its first eight bytes are the two-word native focus key, not an Entity.
    pub handle_offset: usize,
}
fn displacement(text: &str, prefix: &str) -> Option<usize> {
    usize::from_str_radix(text.strip_prefix(prefix)?.strip_suffix("h]")?, 16).ok()
}
fn stack_store(line: &Line) -> bool {
    line.text.starts_with("mov byte ptr [rbp+") && line.text.ends_with("h],1")
}
/// `window_focus` and `clone_focus` come from the existing independent FocusTrap locator.
/// Failure only withholds this optional association; existing services need not require it.
pub fn locate(
    scan: &ReferenceScan<'_, '_>,
    insertion: &Insertion,
    render: MountedRender,
    window_focus: usize,
    clone_focus: usize,
) -> Result<ModelFocus, String> {
    let fail = || String::from("optional RichText focus association changed");
    if x86::Abi::of(scan) != x86::Abi::Win64 || render.model_type != insertion.model_type {
        return Err(fail());
    }
    // The leaf preserves App in R8 and forwards model+handle, Window to the SAME Window focus.
    let leaf = x86::disasm(
        scan.read(insertion.focus, 18).ok_or_else(fail)?,
        insertion.focus,
        5,
    );
    if leaf.len() != 4
        || leaf[0].text != "mov rax,rdx"
        || leaf[2].text != "mov rcx,rax"
        || !leaf[3].text.starts_with("jmp ")
        || leaf[3].target != Some(window_focus)
    {
        return Err(fail());
    }
    let handle_offset = displacement(&leaf[1].text, "lea rdx,[rcx+")
        .filter(|n| (8..32768).contains(n) && n.is_multiple_of(8))
        .ok_or_else(fail)?;
    let (start, end) = scan.function_bounds(render.render).ok_or_else(fail)?;
    if start != render.render || end.checked_sub(start).is_none_or(|n| n > 20 * 1024) {
        return Err(fail());
    }
    let code = x86::disasm(
        scan.read(start, end - start).ok_or_else(fail)?,
        start,
        usize::MAX,
    );
    let props = code
        .iter()
        .take(48)
        .find_map(|line| {
            line.text
                .strip_prefix("mov [rbp+")?
                .strip_suffix("h],rdx")
                .and_then(|n| usize::from_str_radix(n, 16).ok())
        })
        .ok_or_else(fail)?;
    let mut witnesses = 0;
    for (at, line) in code.iter().enumerate() {
        if line.text != format!("lea rdx,[r14+{handle_offset:X}h]") || at < 7 {
            continue;
        }
        let check = &code[at - 7..at];
        if check[0].text != "call r8"
            || check[1].text != "nop"
            || !check[2].text.starts_with("movdqa xmm0,[rbp+")
            || !check[3].text.starts_with("pcmpeqb xmm0,[")
            || check[3]
                .target
                .and_then(|p| scan.read(p, 16))
                .is_none_or(|bytes| {
                    bytes[..8] != insertion.model_type[0].to_le_bytes()
                        || bytes[8..] != insertion.model_type[1].to_le_bytes()
                })
            || check[4].text != "pmovmskb eax,xmm0"
            || check[5].text != "cmp eax,0FFFFh"
            || !check[6].text.starts_with("jne ")
        {
            continue;
        }
        // The model is the map result for this widget's independently proved Entity field.
        let lookup = code[..at - 7]
            .windows(5)
            .enumerate()
            .rev()
            .find_map(|(index, w)| {
                (w[0].text.starts_with("call ")
                    && w[1].text == "nop"
                    && w[2].text == "mov r14,rax"
                    && w[3].text == "test rax,rax"
                    && w[4].text.starts_with("je "))
                .then_some(index)
            });
        let Some(lookup) = lookup.filter(|i| at - i <= 40 && *i >= 3) else {
            continue;
        };
        let keys = code[..lookup]
            .windows(2)
            .enumerate()
            .rev()
            .find_map(|(index, w)| {
                (w[0].text == format!("mov edx,[r11+{:X}h]", render.model_offset)
                    && w[1].text == format!("mov r8d,[r11+{:X}h]", render.model_offset + 4))
                .then_some(index)
            });
        let Some(keys) = keys.filter(|i| (3..=12).contains(&(lookup - i))) else {
            continue;
        };
        let props_read = code[keys.saturating_sub(20)..keys]
            .iter()
            .rposition(|l| l.text == format!("mov r11,[rbp+{props:X}h]"))
            .map(|index| keys.saturating_sub(20) + index);
        let Some(props_read) = props_read else {
            continue;
        };
        let bridge = &code[lookup + 5..at - 7];
        if code[props_read + 1..keys]
            .iter()
            .any(|l| l.text.contains("r11"))
            || code[keys + 2..lookup - 1].iter().any(|l| !stack_store(l))
            || code[lookup - 1].text != "mov rcx,rsi"
            || code[lookup + 4].target != check[6].target
            || bridge.len() < 4
            || bridge[0].text != "mov rax,[rdx+18h]"
            || !bridge[1].text.starts_with("mov r8,[")
            || bridge[bridge.len() - 1].text != "mov rdx,r14"
            || !bridge[bridge.len() - 2].text.starts_with("lea rcx,[rbp+")
            || bridge[2..bridge.len() - 2].iter().any(|l| !stack_store(l))
        {
            continue;
        }
        let type_output = bridge[bridge.len() - 2]
            .text
            .strip_prefix("lea rcx,")
            .unwrap_or("");
        if check[2].text != format!("movdqa xmm0,{type_output}") {
            continue;
        }
        // Only stack flag stores may intervene between the handle argument and its native clone.
        let tail = &code[at + 1..code.len().min(at + 12)];
        let Some(clone) = tail.iter().position(|l| l.text.starts_with("call ")) else {
            continue;
        };
        if clone == 0
            || tail[clone].target != Some(clone_focus)
            || !tail[clone - 1].text.starts_with("lea rcx,[rbp+")
            || tail[..clone - 1].iter().any(|l| !stack_store(l))
        {
            continue;
        }
        witnesses += 1;
    }
    if witnesses != 1 {
        return Err(fail());
    }
    Ok(ModelFocus { handle_offset })
}
