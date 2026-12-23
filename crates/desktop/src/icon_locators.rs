//! Optional native IconArt proof. No rendering, allocations, hooks or host writes occur here.
use crate::{button_locators::CompactButton, reference_scan::ReferenceScan};
use phoenix_hook::x86::{self, Line};
use std::collections::BTreeSet;

const NAME: &[u8] = b"mana_gpui::components::icon::IconArt";
pub const PROPS_BYTES: usize = 120;
#[derive(Clone, Copy, Debug)]
pub struct IconArt {
    pub into_any: usize,
    pub renderer: usize,
    pub drop_component: usize,
    pub props_bytes: usize,
    pub palette: [usize; 4],
    pub size: usize,
    pub custom_size: u32,
    pub label: usize,
    pub scale: usize,
    pub rotation: usize,
    pub glyph: usize,
    pub mirror: usize,
}
fn body(scan: &ReferenceScan<'_, '_>, entry: usize, limit: usize) -> Option<Vec<Line>> {
    let (start, end) = scan.function_bounds(entry)?;
    (start == entry && end - start <= limit).then_some(())?;
    Some(x86::disasm(
        scan.read(start, end - start)?,
        start,
        usize::MAX,
    ))
}
fn has(code: &[Line], text: &str) -> bool {
    code.iter().any(|line| line.text == text)
}
fn one<T>(mut values: Vec<T>, what: &str) -> Result<T, String> {
    if values.len() != 1 {
        return Err(format!(
            "native IconArt {what}: {} candidates",
            values.len()
        ));
    }
    Ok(values.remove(0))
}
fn calls(code: &[Line]) -> impl Iterator<Item = usize> + '_ {
    code.iter()
        .filter(|line| line.text.starts_with("call "))
        .filter_map(|line| line.target)
}
fn hex(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    let number = text.strip_prefix(prefix)?.strip_suffix(suffix)?;
    usize::from_str_radix(number.trim_end_matches('h'), 16).ok()
}
fn slot(base: usize, offset: usize) -> String {
    let digits = format!("{:X}", base + offset);
    format!(
        "[rbp+{}{digits}h]",
        if digits.starts_with(|c: char| c.is_ascii_alphabetic()) {
            "0"
        } else {
            ""
        }
    )
}
fn copied_props(code: &[Line]) -> bool {
    has(code, "mov rax,[rdx+70h]")
        && [0x40, 0x50, 0x60]
            .iter()
            .all(|offset| has(code, &format!("movups xmm0,[rdx+{offset:X}h]")))
        && [
            "movups xmm0,[rdx]",
            "movups xmm1,[rdx+10h]",
            "movups xmm2,[rdx+20h]",
            "movups xmm3,[rdx+30h]",
        ]
        .iter()
        .all(|text| has(code, text))
}
fn exact_props_copy(code: &[Line]) -> bool {
    let reads = code
        .iter()
        .filter(|line| line.text.contains("[rdx"))
        .map(|line| line.text.as_str())
        .collect::<Vec<_>>();
    copied_props(code)
        && reads.len() == 8
        && reads.iter().all(|text| {
            [
                "mov rax,[rdx+70h]",
                "movups xmm0,[rdx+60h]",
                "movups xmm0,[rdx+50h]",
                "movups xmm0,[rdx+40h]",
                "movups xmm0,[rdx]",
                "movups xmm1,[rdx+10h]",
                "movups xmm2,[rdx+20h]",
                "movups xmm3,[rdx+30h]",
            ]
            .contains(text)
        })
}
/// Validate every active default we will construct, in a source caller of the same typed converter.
/// Padding, absent art payload, absent palette values and absent label payload stay uninitialized.
fn defaults(scan: &ReferenceScan<'_, '_>, code: &[Line]) -> Vec<usize> {
    code.iter()
        .filter_map(|line| {
            let base = hex(&line.text, "mov qword ptr [rbp+", "],0FFFFFFFFFFFFFFFFh")?;
            let palette = [0x20, 0x28, 0x30, 0x38]
                .iter()
                .all(|offset| has(code, &format!("mov dword ptr {},0", slot(base, *offset))));
            let label = has(code, &format!("mov byte ptr {},0FFh", slot(base, 0x48)));
            let mirror = has(code, &format!("mov byte ptr {},0", slot(base, 0x72)));
            let glyph = code.iter().any(|line| {
                line.text
                    .starts_with(&format!("mov word ptr {},", slot(base, 0x70)))
                    || line.text.starts_with(&format!("mov {},", slot(base, 0x70)))
            });
            let transform = code.windows(2).any(|pair| {
                pair[0].text.starts_with("movss xmm0,[")
                    && pair[0].target.and_then(|address| scan.read_u32(address))
                        == Some(1.0f32.to_bits())
                    && pair[1].text == format!("movlps {},xmm0", slot(base, 0x68))
            });
            (palette && label && mirror && glyph && transform).then_some(base)
        })
        .collect()
}
fn tail(scan: &ReferenceScan<'_, '_>, entry: usize) -> Option<usize> {
    let code = x86::disasm(scan.read(entry, 16)?, entry, 2);
    code.first()
        .filter(|line| line.text.starts_with("jmp "))?
        .target
}

pub fn locate(scan: &ReferenceScan<'_, '_>, button: &CompactButton) -> Result<IconArt, String> {
    let button_code =
        body(scan, button.render, 128 * 1024).ok_or("IconArt Button witness unmapped")?;
    let mut converters = calls(&button_code)
        .filter(|entry| {
            body(scan, *entry, 512).is_some_and(|code| {
                exact_props_copy(&code)
                    && code.iter().any(|line| {
                        line.target
                            .is_some_and(|address| scan.read(address, NAME.len()) == Some(NAME))
                    })
                    && has(&code, "mov qword ptr [rsp+30h],2")
                    && !code
                        .iter()
                        .any(|line| line.text.contains("r8") || line.text.contains("r9"))
            })
        })
        .collect::<Vec<_>>();
    converters.sort_unstable();
    converters.dedup();
    let into_any = one(converters, "typed two-argument converter")?;
    let converter = body(scan, into_any, 512).ok_or("IconArt converter unmapped")?;
    let generic = one(calls(&converter).collect(), "owned element conversion")?;
    let generic_code = body(scan, generic, 1024).ok_or("IconArt element conversion unmapped")?;
    // The only early callee before r8/r9 are locally initialized is a no-argument TLS flag getter.
    let tls = calls(&generic_code)
        .next()
        .ok_or("IconArt ownership flag getter missing")?;
    let tls_code = x86::disasm(
        scan.read(tls, 32).ok_or("IconArt TLS getter unmapped")?,
        tls,
        8,
    );
    let tls_code = tls_code
        .iter()
        .take_while(|line| line.text != "ret")
        .collect::<Vec<_>>();
    if tls_code.is_empty()
        || tls_code.iter().any(|line| {
            line.text.contains("rdx") || line.text.contains("r8") || line.text.contains("r9")
        })
    {
        return Err("IconArt conversion unexpectedly needs extra arguments".into());
    }
    let first_r8 = generic_code.iter().find(|line| line.text.contains("r8"));
    let first_r9 = generic_code.iter().find(|line| line.text.contains("r9"));
    if first_r8.is_none_or(|line| line.text != "mov r8d,330h")
        || first_r9.is_none_or(|line| !line.text.starts_with("lea r9,["))
    {
        return Err("IconArt conversion extra-argument liveness changed".into());
    }
    let vtable = one(
        generic_code
            .windows(3)
            .filter_map(|window| {
                (window[0].text.starts_with("lea rax,[")
                    && window[1].text == "mov [rsi+10h],rax"
                    && window[2].text == "mov qword ptr [rsi+18h],0")
                    .then_some(window[0].target?)
                    .filter(|table| {
                        scan.read_usize(*table + 8) == Some(0x330 + PROPS_BYTES)
                            && scan.read_usize(*table + 16) == Some(8)
                    })
            })
            .collect(),
        "typed element vtable",
    )?;

    let mut caller_entries = scan
        .code_refs(into_any..into_any + 1)
        .into_iter()
        .filter(|reference| reference.line.text.starts_with("call "))
        .map(|reference| reference.function)
        .collect::<BTreeSet<_>>();
    if caller_entries.len() > 64 {
        return Err("IconArt source witness count exceeded bound".into());
    }
    caller_entries.remove(&button.render);
    if defaults(scan, &button_code).is_empty() {
        return Err("IconArt Button active defaults changed".into());
    }
    let witness = one(
        caller_entries
            .into_iter()
            .filter_map(|entry| {
                let code = body(scan, entry, 4096)?;
                let base = defaults(scan, &code).into_iter().find(|base| {
                    has(&code, &format!("mov dword ptr {},6", slot(*base, 0x40)))
                        && has(&code, &format!("movss {},xmm0", slot(*base, 0x44)))
                })?;
                Some((entry, base))
            })
            .collect(),
        "independent inline defaults/custom size witness",
    )?;
    let _ = witness;

    // Follow the actual IconArt AnyElement vtable to its component drop and render wrapper.
    let drop_entry = scan
        .read_usize(vtable)
        .ok_or("IconArt element drop missing")?;
    let drop_code = body(scan, drop_entry, 256).ok_or("IconArt element drop unmapped")?;
    let drop_component = one(
        calls(&drop_code)
            .filter(|entry| {
                body(scan, *entry, 512).is_some_and(|code| {
                    has(&code, "cmp qword ptr [rcx+290h],0FFFFFFFFFFFFFFFEh")
                        && has(&code, "movzx eax,byte ptr [rcx+2D8h]")
                        && has(&code, "cmp al,0FFh")
                        && has(&code, "cmp al,19h")
                        && has(&code, "cmp qword ptr [rcx],0FFFFFFFFFFFFFFFFh")
                        && has(&code, "lea rax,[rcx+290h]")
                })
            })
            .collect(),
        "absent art/label ownership drop",
    )?;
    let mut initializers = Vec::new();
    for offset in [24, 32, 40, 48, 56] {
        let Some(method) = scan.read_usize(vtable + offset) else {
            continue;
        };
        let entry = tail(scan, method).unwrap_or(method);
        let Some(code) = body(scan, entry, 4096) else {
            continue;
        };
        if has(&code, "cmp byte ptr [rcx+330h],0") {
            initializers.extend(calls(&code));
        }
        if has(&code, "mov rax,[rcx+3A0h]") && has(&code, "mov byte ptr [rcx+330h],0") {
            initializers.push(entry);
        }
    }
    initializers.sort_unstable();
    initializers.dedup();
    let mut renderers = Vec::new();
    for initialize in initializers {
        let Some(code) = body(scan, initialize, 4096) else {
            continue;
        };
        for component in calls(&code) {
            let Some(wrapper) = body(scan, component, 1024) else {
                continue;
            };
            if !has(&wrapper, "add rdx,290h")
                || !wrapper.iter().any(|line| {
                    line.target
                        .is_some_and(|address| scan.read(address, NAME.len()) == Some(NAME))
                })
            {
                continue;
            }
            for table in wrapper
                .iter()
                .filter(|line| line.text.starts_with("lea rax,["))
                .filter_map(|line| line.target)
            {
                if scan.read_usize(table) != Some(0)
                    || scan.read_usize(table + 8) != Some(8)
                    || scan.read_usize(table + 16) != Some(8)
                {
                    continue;
                }
                let Some(callback) = scan.read_usize(table + 24) else {
                    continue;
                };
                let Some(callback_code) = body(scan, callback, 512) else {
                    continue;
                };
                for render in calls(&callback_code) {
                    let Some(render_code) = body(scan, render, 512) else {
                        continue;
                    };
                    if !copied_props(&render_code) {
                        continue;
                    }
                    for native in calls(&render_code) {
                        let Some(native_code) = body(scan, native, 16 * 1024) else {
                            continue;
                        };
                        if native_code.windows(5).any(|window| {
                            window[0].text == "mov eax,[r8+40h]"
                                && window[1].text.starts_with("lea rcx,[")
                                && window[2].text == "movsxd rax,[rcx+rax*4]"
                                && window[3].text == "add rax,rcx"
                                && window[4].text == "jmp rax"
                        }) {
                            renderers.push(native);
                        }
                    }
                }
            }
        }
    }
    renderers.sort_unstable();
    renderers.dedup();
    let renderer = one(renderers, "typed native icon renderer")?;
    let code = body(scan, renderer, 16 * 1024).ok_or("IconArt renderer unmapped")?;
    for expected in [
        "movzx ecx,word ptr [rdx+70h]",
        "cmp rdx,rcx",
        "movss xmm11,[r8+68h]",
        "movss xmm6,[r8+6Ch]",
        "cmp qword ptr [r8],0FFFFFFFFFFFFFFFFh",
        "cmp byte ptr [rdx+48h],0FFh",
        "lea rdx,[r8+72h]",
        "cmp byte ptr [rdx],1",
    ] {
        if !has(&code, expected) {
            return Err(format!("IconArt renderer proof missing: {expected}"));
        }
    }
    for offset in [0x20, 0x28, 0x30, 0x38] {
        if !has(&code, &format!("lea rax,[r8+{offset:X}h]")) {
            return Err("IconArt palette layout changed".into());
        }
    }
    let size_table = one(
        code.windows(5)
            .filter_map(|window| {
                (window[0].text == "mov eax,[r8+40h]"
                    && window[2].text == "movsxd rax,[rcx+rax*4]"
                    && window[4].text == "jmp rax")
                    .then_some(window[1].target?)
            })
            .collect(),
        "size enum jump table",
    )?;
    let relative = scan
        .read_u32(size_table + 6 * 4)
        .ok_or("IconArt custom size arm unmapped")? as i32;
    let custom_arm = size_table
        .checked_add_signed(relative as isize)
        .ok_or("IconArt custom size arm overflow")?;
    let arm = x86::disasm(
        scan.read(custom_arm, 16)
            .ok_or("IconArt custom size arm missing")?,
        custom_arm,
        2,
    );
    if arm.len() != 2
        || arm[0].text != "movss xmm8,[r8+44h]"
        || !arm[1].text.starts_with("jmp ")
        || arm[1]
            .target
            .and_then(|entry| code.iter().find(|line| line.addr == entry))
            .is_none_or(|line| line.text != "movss xmm0,[rbx+40h]")
    {
        return Err("IconArt custom pixel sizing changed".into());
    }
    Ok(IconArt {
        into_any,
        renderer,
        drop_component,
        props_bytes: PROPS_BYTES,
        palette: [0x20, 0x28, 0x30, 0x38],
        size: 0x40,
        custom_size: 6,
        label: 0x48,
        scale: 0x68,
        rotation: 0x6c,
        glyph: 0x70,
        mirror: 0x72,
    })
}
