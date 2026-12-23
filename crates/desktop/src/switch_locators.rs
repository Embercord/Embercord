//! Optional native Switch state capability. No hook or write is installed here.
//!
//! A disabled palette is insufficient evidence: validation follows the hosted
//! Switch into its ActionRow and requires the native callback-discard branch.
use phoenix_hook::{image::Image, x86};
use phoenix_sigs::desktop::{Gpui, SwitchLayout};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug)]
pub struct SwitchState {
    pub checked: usize,
    /// Write a native bool (0 or 1) only after this capability resolves.
    pub disabled: usize,
    pub hosted_render: usize,
    pub primitive_render: usize,
    pub action_row_render: usize,
    pub input_builder: usize,
}

/// Optional empty-label/empty-description control layout, independent of SwitchState.
/// This retains the prepared interactive child; Switch's separate indicator-only flag
/// discards on_change and must never be substituted for this ActionRow property.
#[derive(Clone, Copy, Debug)]
pub struct CompactControl {
    /// Native bool: write 1 only for a Switch whose label and description remain None.
    pub no_wrapper: usize,
    pub hosted_render: usize,
    pub action_row_render: usize,
    pub default_initializer: usize,
    pub branch_witness: usize,
    pub default_witness: usize,
}

fn body(image: &Image<'_>, address: usize, max: usize) -> Result<Vec<x86::Line>, String> {
    let (start, end) = image
        .function_bounds(address)
        .ok_or("Switch function unwind missing")?;
    if start != address || end - start > max {
        return Err("Switch function boundary/size changed".into());
    }
    Ok(x86::disasm(
        image
            .read(start, end - start)
            .ok_or("Switch function unmapped")?,
        start,
        usize::MAX,
    ))
}

fn has(lines: &[x86::Line], text: &str) -> bool {
    lines.iter().any(|line| line.text == text)
}
fn all(lines: &[x86::Line], wanted: &[&str]) -> bool {
    wanted.iter().all(|text| has(lines, text))
}

fn need(lines: &[x86::Line], text: &str) -> Result<(), String> {
    has(lines, text)
        .then_some(())
        .ok_or_else(|| format!("Switch proof missing: {text}"))
}

fn unique<T>(mut values: Vec<T>, what: &str) -> Result<T, String> {
    if values.len() != 1 {
        return Err(format!(
            "Switch {what}: expected one match, got {}",
            values.len()
        ));
    }
    Ok(values.remove(0))
}

fn direct_callees(lines: &[x86::Line]) -> BTreeSet<usize> {
    lines
        .iter()
        .filter(|line| line.text.starts_with("call "))
        .filter_map(|line| line.target)
        .collect()
}

fn field(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    usize::from_str_radix(text.strip_prefix(prefix)?.strip_suffix(suffix)?, 16).ok()
}

fn functions_for_bytes(image: &Image<'_>, bytes: &[u8]) -> BTreeSet<usize> {
    image
        .find_bytes(bytes)
        .into_iter()
        .filter_map(|site| image.function_bounds(site).map(|b| b.0))
        .collect()
}

fn callback_gate(lines: &[x86::Line]) -> bool {
    // A taken Option<Rc<dyn Fn>> is retained when enabled and replaced with
    // None when disabled. Validate destinations, not just the comparison.
    lines.windows(20).any(|w| {
        w[0].text == "mov rax,[r13+18h]"
            && w[1].text == "mov rcx,[r13+20h]"
            && w[2].text == "mov qword ptr [r13+18h],0"
            && w[3].text == "test rax,rax"
            && w[4].text.starts_with("je ")
            && w[4].target == Some(w[16].addr)
            && w[5].text == "movzx edx,byte ptr [rsi+1E4h]"
            && w[6].text == "mov [rbp-50h],rax"
            && w[7].text == "mov [rbp-48h],rcx"
            && w[8].text == "cmp dl,1"
            && w[9].text.starts_with("jne ")
            && w[9].target == Some(w[17].addr)
            && w[10].text == "dec qword ptr [rax]"
            && w[11].text.starts_with("jne ")
            && w[11].target == Some(w[16].addr)
            && w[13].text == "lea rcx,[rbp-50h]"
            && w[14].text.starts_with("call ")
            && w[16].text == "xor eax,eax"
            && w[17].text == "mov [rbp+0C8h],rax"
            && w[18].text == "mov [rbp+0D0h],rcx"
    })
}

/// Resolve the actual native disabled bool. Unsupported builds return an error;
/// ordinary Switch construction remains usable without this optional capability.
pub fn state(image: &Image<'_>, gpui: &Gpui, layout: &SwitchLayout) -> Result<SwitchState, String> {
    let constructor = body(image, gpui.switch_new, 0x800)?;
    need(&constructor, "mov sil,r9b")?;
    let checked = unique(
        constructor
            .iter()
            .filter_map(|line| field(&line.text, "mov [rbx+", "h],sil"))
            .collect(),
        "checked field",
    )?;
    let disabled = checked.checked_add(1).ok_or("Switch field overflow")?;
    if checked != layout.on_change + 16 || disabled + 3 > layout.size {
        return Err("Switch layout/state relation changed".into());
    }
    need(&constructor, &format!("and word ptr [rbx+{disabled:X}h],0"))?;
    need(
        &constructor,
        &format!("mov byte ptr [rbx+{:X}h],2", disabled + 2),
    )?;
    need(
        &constructor,
        &format!("and qword ptr [rbx+{:X}h],0", layout.on_change),
    )?;

    // Field reads are adjacent in the native hosted renderer. Addresses are
    // discovered from the installed image; the instruction profile is guarded.
    let mut needle = vec![0x44, 0x8a, 0xa2];
    needle.extend_from_slice(&(checked as u32).to_le_bytes());
    needle.extend_from_slice(&[0x44, 0x8a, 0xaa]);
    needle.extend_from_slice(&(disabled as u32).to_le_bytes());
    let hosted = unique(
        functions_for_bytes(image, &needle)
            .into_iter()
            .filter_map(|start| {
                let lines = body(image, start, 0x4000).ok()?;
                (has(&lines, &format!("mov r12b,[rdx+{checked:X}h]"))
                    && has(&lines, &format!("mov r13b,[rdx+{disabled:X}h]")))
                .then_some((start, lines))
            })
            .collect(),
        "hosted renderer",
    )?;
    let (hosted_render, hosted) = hosted;
    for text in [
        format!("movzx eax,byte ptr [rdx+{checked:X}h]"),
        format!("movzx eax,byte ptr [rdx+{disabled:X}h]"),
        format!("mov rdi,[r15+{:X}h]", layout.on_change),
        format!("mov rbx,[r15+{:X}h]", layout.on_change + 8),
    ] {
        need(&hosted, &text)?;
    }
    for text in [
        "lea rdx,[rbp+5C0h]",
        "mov [rbp+5E9h],al",
        "mov [rbp+5EAh],al",
        "mov byte ptr [rbp+628h],5",
        "mov [rbp+651h],r12b",
        "mov [rbp+652h],r13b",
        "mov r8d,153h",
        "mov [rbp+548h],rdi",
        "mov [rbp+550h],rbx",
        "mov [rbp+558h],r12b",
    ] {
        need(&hosted, text)?;
    }
    if hosted
        .iter()
        .filter(|line| line.text == "mov [rbp+4C3h],r13b")
        .count()
        != 2
    {
        return Err("Switch ActionRow disabled propagation changed".into());
    }
    // 4C3-370=153, 651-628=29, 652-628=2A. Both native render paths agree.
    let mut row_candidates = Vec::new();
    for callee in direct_callees(&hosted) {
        let Ok(wrapper) = body(image, callee, 0x4000) else {
            continue;
        };
        if !has(&wrapper, "mov r8d,1D8h") {
            continue;
        }
        for raw in direct_callees(&wrapper) {
            let Ok(lines) = body(image, raw, 0x5000) else {
                continue;
            };
            if has(&lines, "movzx edx,byte ptr [r12+153h]")
                && has(&lines, "mov [rbp+544h],dl")
                && has(&lines, "lea rcx,[rbp+2B0h]")
                && wrapper.windows(5).any(|w| {
                    w[0].text == "lea r8,[rbp+340h]"
                        && w[2].text == "mov rdx,r14"
                        && w[4].target == Some(raw)
                })
            {
                row_candidates.push((raw, lines));
            }
        }
    }
    row_candidates.sort_by_key(|item| item.0);
    row_candidates.dedup_by_key(|item| item.0);
    let (action_row_render, row) = unique(row_candidates, "ActionRow render chain")?;
    // 544-2B0=294; the native adapter copies the inner block at B0,
    // so the callback builder must read 294-B0=1E4.
    let mut inputs = Vec::new();
    for helper in direct_callees(&row) {
        if !row
            .windows(2)
            .any(|w| w[0].text == "lea rcx,[rbp+2B0h]" && w[1].target == Some(helper))
        {
            continue;
        }
        let Ok(adapter) = body(image, helper, 0x1000) else {
            continue;
        };
        if !has(&adapter, "lea rdx,[rcx+0B0h]")
            || !has(&adapter, "mov r8d,1F0h")
            || !has(&adapter, "lea rcx,[rbp+60h]")
        {
            continue;
        }
        for dispatch in direct_callees(&adapter) {
            if !adapter.windows(5).any(|w| {
                w[0].text == "lea rcx,[rbp+60h]"
                    && w[1].text == "lea r9,[rbp+250h]"
                    && w[4].target == Some(dispatch)
            }) {
                continue;
            }
            let Ok(dispatch_body) = body(image, dispatch, 0x4000) else {
                continue;
            };
            if !has(&dispatch_body, "mov rsi,rcx") || !has(&dispatch_body, "mov rcx,rsi") {
                continue;
            }
            for input in direct_callees(&dispatch_body) {
                if !dispatch_body.windows(5).any(|w| {
                    w[0].text == "mov rcx,rsi"
                        && w[1].text == "mov rdx,rbx"
                        && w[2].text == "xor r8d,r8d"
                        && w[3].text == "xor r9d,r9d"
                        && w[4].target == Some(input)
                }) {
                    continue;
                }
                let Ok(input_body) = body(image, input, 0x4000) else {
                    continue;
                };
                if callback_gate(&input_body) {
                    inputs.push(input);
                }
            }
        }
    }
    inputs.sort_unstable();
    inputs.dedup();
    let input_builder = unique(inputs, "disabled callback-discard chain")?;

    let mut primitives = Vec::new();
    for candidate in functions_for_bytes(image, &[0x41, 0x0f, 0xb6, 0x43, 0x2a]) {
        let Ok(lines) = body(image, candidate, 0x10000) else {
            continue;
        };
        if !has(&lines, "mov r14b,[r11+29h]") || !has(&lines, "mov [rbp+361h],al") {
            continue;
        }
        if lines.windows(4).any(|w| {
            w[0].text == "movzx ecx,byte ptr [rbp+361h]"
                && w[1].text == "xor cl,1"
                && w[2].text == "and al,cl"
                && w[3].text == "and cl,[rbp+158h]"
        }) {
            primitives.push(candidate);
        }
    }
    let primitive_render = unique(primitives, "disabled primitive hover gate")?;
    Ok(SwitchState {
        checked,
        disabled,
        hosted_render,
        primitive_render,
        action_row_render,
        input_builder,
    })
}

/// Verify the current hosted Switch's existing ActionRow no-wrapper property. This
/// installs nothing and does not relax the independent legacy disabled-state proof.
pub fn compact_control(
    image: &Image<'_>,
    gpui: &Gpui,
    layout: &SwitchLayout,
) -> Result<CompactControl, String> {
    // iced prefixes hexadecimal operands beginning A-F with 0.
    let hex = |value: usize| {
        let digits = format!("{value:X}");
        if digits.as_bytes()[0].is_ascii_alphabetic() {
            format!("0{digits}")
        } else {
            digits
        }
    };
    let constructor = body(image, gpui.switch_new, 0x800)?;
    let checked = unique(
        constructor
            .iter()
            .filter_map(|line| field(&line.text, "mov [rbx+", "h],sil"))
            .collect(),
        "compact checked field",
    )?;
    if checked != layout.on_change + 16 || checked + 4 > layout.size {
        return Err("Switch compact constructor/storage disagree".into());
    }
    need(&constructor, "mov sil,r9b")?;
    need(
        &constructor,
        &format!("and word ptr [rbx+{:X}h],0", checked + 1),
    )?;
    let constructor_calls = constructor
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect::<Vec<_>>();
    let [default_initializer, materializer] = constructor_calls.as_slice() else {
        return Err("Switch compact ActionRow constructor edges changed".into());
    };
    let prefix = unique(
        constructor
            .iter()
            .filter_map(|l| field(&l.text, "mov ecx,", "h"))
            .collect(),
        "compact ActionRow prefix",
    )?;
    if prefix >= layout.on_change || prefix <= layout.label.max(layout.description) + 24 {
        return Err("Switch compact ActionRow prefix exceeds storage".into());
    }
    need(&constructor, "mov rdi,rbx")?;
    need(&constructor, "rep movsb [rdi],[rsi]")?;
    let defaults = body(image, *default_initializer, 0x800)?;
    need(&defaults, "mov rsi,rcx")?;
    need(&defaults, "xor eax,eax")?;
    need(&defaults, &format!("mov [rsi+{}h],bl", hex(layout.label)))?;
    need(
        &defaults,
        &format!("mov [rsi+{}h],bl", hex(layout.description)),
    )?;
    need(&defaults, "mov bl,0FFh")?;
    let materializer = body(image, *materializer, 0x800)?;
    need(&materializer, &format!("mov r8d,{prefix:X}h"))?;
    need(&materializer, "mov rsi,rcx")?;
    need(&materializer, "lea rdx,[rbp+190h]")?;

    let mut needle = vec![0x44, 0x8a, 0xa2];
    needle.extend_from_slice(&(checked as u32).to_le_bytes());
    needle.extend_from_slice(&[0x44, 0x8a, 0xaa]);
    needle.extend_from_slice(&((checked + 1) as u32).to_le_bytes());
    let mut found = Vec::new();
    for hosted_render in functions_for_bytes(image, &needle) {
        let Ok(hosted) = body(image, hosted_render, 0x4000) else {
            continue;
        };
        if !has(&hosted, &format!("mov rdi,[r15+{:X}h]", layout.on_change))
            || !has(
                &hosted,
                &format!("mov rbx,[r15+{:X}h]", layout.on_change + 8),
            )
            || !has(&hosted, "inc qword ptr [rdi]")
            || !has(&hosted, &format!("mov r8d,{prefix:X}h"))
        {
            continue;
        }
        for adapter in direct_callees(&hosted) {
            let Ok(adapter_body) = body(image, adapter, 0x2000) else {
                continue;
            };
            // The on_change Rc is retained in the prepared child's own handler before
            // the ActionRow renderer sees it. Compact layout must not bypass this work.
            if !all(
                &adapter_body,
                &[
                    "mov r14,[rbp-40h]",
                    "mov rax,[rbp-38h]",
                    "mov [rbp+80h],r14",
                    "mov [rbp+88h],rax",
                    "mov ecx,20h",
                    "mov edx,8",
                    "movups [rax],xmm0",
                    "movups [rax+10h],xmm1",
                    "mov [rbp+328h],rax",
                    "mov [rbp+330h],rax",
                ],
            ) {
                continue;
            }
            let Some(table) = adapter_body.windows(2).find_map(|w| {
                (w[0].text.starts_with("lea rax,[") && w[1].text == "mov [rbp+330h],rax")
                    .then_some(w[0].target)
                    .flatten()
            }) else {
                continue;
            };
            if image.read_usize(table + 8) != Some(16) || image.read_usize(table + 16) != Some(8) {
                continue;
            }
            let Some(callback) = image.read_usize(table + 0x20) else {
                continue;
            };
            let Some(thunk) = image
                .read(callback, 23)
                .map(|bytes| x86::disasm(bytes, callback, 6))
            else {
                continue;
            };
            if !all(
                &thunk,
                &[
                    "mov rax,rdx",
                    "mov r10,rcx",
                    "mov rcx,r8",
                    "mov rdx,r9",
                    "mov r8,r10",
                    "mov r9,rax",
                ],
            ) {
                continue;
            }
            let Some(toggle) = image
                .read(callback + 18, 5)
                .map(|bytes| x86::disasm(bytes, callback + 18, 1))
                .and_then(|l| {
                    l.first()
                        .filter(|l| l.text.starts_with("jmp "))
                        .and_then(|l| l.target)
                })
            else {
                continue;
            };
            let Ok(toggle) = body(image, toggle, 0x800) else {
                continue;
            };
            if !all(
                &toggle,
                &[
                    "mov r15,[r14]",
                    "mov r12,[r14+8]",
                    "mov rax,[r12+28h]",
                    "movzx edx,byte ptr [r14]",
                    "mov r8,rdi",
                    "mov r9,rsi",
                ],
            ) {
                continue;
            }
            for (call_at, call) in adapter_body.iter().enumerate() {
                if !call.text.starts_with("call ") || call_at < 5 {
                    continue;
                }
                let Some(raw) = call.target else { continue };
                let prior = &adapter_body[call_at - 5..call_at];
                if prior[0].text != "mov [rsp+20h],rdi"
                    || prior[1].text != "lea r8,[rbp+350h]"
                    || prior[2].text != "mov rcx,rsi"
                    || prior[3].text != "mov rdx,r14"
                    || prior[4].text != "xor r9d,r9d"
                    || !adapter_body[..call_at].windows(7).any(|w| {
                        w[0].text.starts_with("lea rax,[")
                            && w[0].target == Some(table)
                            && w[1].text == "mov [rsp+20h],rax"
                            && w[2].text == "lea rcx,[rbp+350h]"
                            && w[3].text == "lea rdx,[rbp+70h]"
                            && w[4].text == "mov r8,r14"
                            && w[5].text == "mov r9,[rbp+378h]"
                            && w[6].text.starts_with("call ")
                    })
                {
                    continue;
                }
                let Ok(row) = body(image, raw, 0x4000) else {
                    continue;
                };
                for w in row.windows(14) {
                    let Some(no_wrapper) = field(&w[7].text, "cmp byte ptr [rax+", "h],0") else {
                        continue;
                    };
                    if no_wrapper >= prefix
                        || no_wrapper <= layout.label.max(layout.description) + 24
                        || w[0].text != "mov rax,[rbp+0B58h]"
                        || w[1].text != "cmp qword ptr [rax],0"
                        || !w[2].text.starts_with("je ")
                        || w[3].text != format!("cmp byte ptr [rax+{}h],0FFh", hex(layout.label))
                        || !w[4].text.starts_with("jne ")
                        || w[4].target != w[2].target
                        || w[5].text
                            != format!("cmp byte ptr [rax+{}h],0FFh", hex(layout.description))
                        || !w[6].text.starts_with("jne ")
                        || w[6].target != w[2].target
                        || !w[8].text.starts_with("je ")
                        || w[9].text != "movups xmm0,[rbp+7C8h]"
                        || w[10].text != "movups xmm1,[rbp+7D8h]"
                        || w[11].text != "movups [rsi+10h],xmm1"
                        || w[12].text != "movups [rsi],xmm0"
                        || !w[13].text.starts_with("jmp ")
                    {
                        continue;
                    }
                    // This byte is initialized as bool false in the exact ActionRow default
                    // consumed by Switch::new. Its sole effect here is the child/wrapper choice.
                    let Some(default_witness) = defaults
                        .iter()
                        .find(|l| l.text == format!("mov [rsi+{no_wrapper:X}h],al"))
                        .map(|l| l.addr)
                    else {
                        continue;
                    };
                    if materializer
                        .iter()
                        .any(|l| l.text.contains(&format!("+{no_wrapper:X}h]")))
                    {
                        continue;
                    }
                    let Some(child) = row.iter().position(|l| l.text == "lea rcx,[rbp+7C8h]")
                    else {
                        continue;
                    };
                    if row[child..]
                        .get(4)
                        .is_none_or(|l| !l.text.starts_with("call "))
                        || row[child + 4].addr >= w[0].addr
                        || !has(&row, "mov rsi,rcx")
                    {
                        continue;
                    }
                    let Some(cleanup) = w[13]
                        .target
                        .and_then(|at| row.iter().position(|l| l.addr == at))
                    else {
                        continue;
                    };
                    // There is no child Drop on the return arm: only ID cleanup, then the
                    // same consuming ActionRow drop as the ordinary native render path.
                    if row[cleanup].text != "mov byte ptr [rbp+0B8Ch],0"
                        || row
                            .get(cleanup + 1)
                            .is_none_or(|l| l.text != "lea rcx,[rbp+3D8h]")
                        || row
                            .get(cleanup + 2)
                            .is_none_or(|l| !l.text.starts_with("call "))
                        || row
                            .get(cleanup + 4)
                            .is_none_or(|l| !l.text.starts_with("jmp "))
                    {
                        continue;
                    }
                    let Some(drop_at) = row[cleanup + 4]
                        .target
                        .and_then(|at| row.iter().position(|l| l.addr == at))
                    else {
                        continue;
                    };
                    if row[drop_at].text != "mov rcx,[rbp+0B58h]"
                        || row
                            .get(drop_at + 1)
                            .is_none_or(|l| !l.text.starts_with("call "))
                        || row.get(drop_at + 2).is_none_or(|l| l.text != "mov rax,rsi")
                    {
                        continue;
                    }
                    found.push(CompactControl {
                        no_wrapper,
                        hosted_render,
                        action_row_render: raw,
                        default_initializer: *default_initializer,
                        branch_witness: w[8].addr,
                        default_witness,
                    });
                }
            }
        }
    }
    unique(found, "compact prepared-child return")
}
