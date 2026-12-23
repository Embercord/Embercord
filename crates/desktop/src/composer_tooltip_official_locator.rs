//! Native identified-Div tooltip for the current official client.
use serde::{Deserialize, Serialize};
use super::{Gpui, GpuiLayout, Line, ReferenceScan, anchored, body, callers, has, one, x86};
#[path = "composer_tooltip_official_locator/compact.rs"]
mod compact;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TooltipDiv {
    pub identify: usize,
    pub with_caption: usize,
    pub drop_metadata: usize,
    pub into_any: usize,
}

pub fn locate_tooltip_div(
    scan: &ReferenceScan<'_, '_>,
    gpui: &Gpui,
    layout: &GpuiLayout,
) -> Result<TooltipDiv, String> {
    if layout.div.interactivity_size == 0x4f8
        && let Some(compact) = compact::locate(scan, gpui, layout)
    {
        return Ok(compact);
    }
    fn call(l: &Line) -> Option<usize> {
        (l.len == 5 && l.text.starts_with("call "))
            .then_some(l.target)
            .flatten()
    }
    fn all(c: &[Line], s: &[&str]) -> bool {
        s.iter().all(|t| has(c, t))
    }
    let thunk = |at: usize| {
        let c = x86::disasm(scan.read(at, 5)?, at, 1);
        c.first()
            .filter(|l| l.text.starts_with("jmp ") && l.len == 5)?
            .target
    };
    if layout.div.size != 0x88
        || layout.div.children != 0x40
        || layout.div.interactivity_size < 0x390 + 40
        || size_of::<usize>() != 8
    {
        return Err("unsupported identified Div layout".into());
    }
    let hover = one(
        anchored(scan, b"mana-tooltip-hover", "lea r8,[")
            .into_iter()
            .filter(|a| {
                body(scan, *a, 0x1400).is_some_and(|c| {
                    c.iter().find_map(call).and_then(thunk) == Some(gpui.div_style_mut)
                        && all(
                            &c,
                            &[
                                "mov r8d,88h",
                                "mov r8d,190h",
                                "movss xmm12,[rdx+118h]",
                                "movups xmm0,[rdx+60h]",
                            ],
                        )
                        && c.iter().any(|l| call(l) == Some(gpui.div_new))
                })
            })
            .collect(),
        "identified Div tooltip trigger",
    )?;
    let c = body(scan, hover, 0x1400).ok_or("tooltip trigger body")?;
    let identify = one(
        c.windows(5)
            .filter_map(|w| {
                (scan.read(w[0].target?, 18) == Some(b"mana-tooltip-hover")
                    && w[3].text == "mov r9d,12h")
                    .then_some(())?;
                let a = call(&w[4])?;
                let id = body(scan, a, 256)?;
                all(
                    &id,
                    &[
                        "mov byte ptr [rbp-40h],2",
                        "mov byte ptr [rbp-38h],18h",
                        "mov [rbp-30h],r8",
                        "mov [rbp-28h],r9",
                        "mov rcx,rdx",
                        "add rax,390h",
                        "cmp byte ptr [rcx+390h],0FFh",
                        "mov r8d,88h",
                        "mov rax,rsi",
                    ],
                )
                .then_some(a)
            })
            .collect(),
        "static tooltip Div ID",
    )?;
    let owner = one(
        callers(scan, hover)
            .into_iter()
            .filter(|a| {
                body(scan, *a, 0x500).is_some_and(|c| {
                    all(
                        &c,
                        &[
                            "mov [rbp+280h],rdx",
                            "mov [rbp+2A0h],r8",
                            "mov r8d,128h",
                            "mov [rsi+40h],rax",
                            "movups [rsi],xmm0",
                        ],
                    ) && c.windows(5).any(|w| {
                        w[0].text == "lea rcx,[rbp+180h]"
                            && w[1].text == "mov rdx,rdi"
                            && w[2].text == "mov r8,rbx"
                            && w[3].text == "xor r9d,r9d"
                            && call(&w[4]) == Some(hover)
                    }) && c.windows(6).any(|w| {
                        w[0].text == "mov rcx,rsi"
                            && w[1].text == "add rcx,48h"
                            && w[2].text == "lea rdx,[rbp+180h]"
                            && w[3].text == "mov r8d,88h"
                            && call(&w[4]).is_some()
                            && w[5].text == "mov rax,rsi"
                    })
                })
            })
            .collect(),
        "tooltip result split",
    )?;
    let with_caption = one(
        callers(scan, owner)
            .into_iter()
            .filter(|a| {
                body(scan, *a, 0x140).is_some_and(|c| {
                    all(
                        &c,
                        &[
                            "movaps xmm6,xmm3",
                            "mov rbx,r8",
                            "mov rsi,rcx",
                            "lea rdi,[rsp+148h]",
                            "mov r8d,88h",
                            "mov rax,[rbx+10h]",
                            "mov [rsp+90h],rax",
                            "movups xmm0,[rbx]",
                            "movups [rsp+80h],xmm0",
                            "mov byte ptr [rsp+98h],0FFh",
                            "mov byte ptr [rsp+0B0h],0FFh",
                            "movss [rsp+138h],xmm6",
                            "mov dword ptr [rsp+13Ch],100h",
                            "mov word ptr [rsp+140h],1",
                        ],
                    ) && c.iter().filter_map(call).count() == 2
                        && c.windows(5).any(|w| {
                            w[0].text == "lea r8,[rsp+20h]"
                                && w[1].text == "mov rcx,rsi"
                                && w[2].text == "mov rdx,rdi"
                                && call(&w[3]) == Some(owner)
                                && w[4].text == "mov rax,rsi"
                        })
                })
            })
            .collect(),
        "native tooltip caption",
    )?;
    // Follow avatar_status.rs's simple caption branch through the ownership join.
    // The identified Div's converter has a distinct arena vtable from the plain Div.
    let descriptor = |code: &[Line]| {
        code.windows(2).find_map(|w| {
            (w[0].text.starts_with("lea rax,[") && w[1].text == "mov [rsi+10h],rax")
                .then_some(())?;
            let at = w[0].target?;
            (scan.read_usize(at + 8) == Some(0x110) && scan.read_usize(at + 16) == Some(8))
                .then_some(at)
        })
    };
    let plain = thunk(gpui.div_into_any)
        .and_then(|a| body(scan, a, 512))
        .and_then(|c| descriptor(&c))
        .ok_or("plain Div arena converter changed")?;
    let mut pairs = Vec::new();
    for a in callers(scan, with_caption) {
        let Some(c) = body(scan, a, 0x500) else {
            continue;
        };
        for w in c.windows(15) {
            if call(&w[4]) != Some(with_caption)
                || w[0].text != "lea rcx,[rbp+0C0h]"
                || w[1].text != "lea rdx,[rbp+38h]"
                || w[2].text != "lea r8,[rbp+190h]"
                || w[3].text != "movaps xmm3,xmm6"
                || w[6].text != "lea rsi,[rbp+108h]"
                || w[7].text != "lea rdi,[rbp+1B8h]"
                || w[8].text != "mov ecx,88h"
                || w[9].text != "rep movsb [rdi],[rsi]"
                || w[11].text != w[0].text
                || !w[14].text.starts_with("jmp ")
            {
                continue;
            }
            let Some(drop_metadata) = call(&w[12]) else {
                continue;
            };
            let Some(d) = body(scan, drop_metadata, 96) else {
                continue;
            };
            if d.len() != 21
                || d[4].text != "cmp byte ptr [rcx],0FFh"
                || d[5].target != Some(d[18].addr)
                || d[10].text != "lea rcx,[rax+18h]"
                || d[14].text != "add rcx,30h"
                || !d[17].text.starts_with("jmp ")
                || call(&d[11]) != d[17].target
                || !d[5].text.starts_with("je ")
                || !call(&d[7]).is_some_and(|s| scan.read(s, 3) == Some(&[0x80, 0x39, 0x19]))
                || !call(&d[11])
                    .and_then(|o| scan.read(o, 10).map(|b| x86::disasm(b, o, 3)))
                    .is_some_and(|v| {
                        v.len() == 3
                            && v[0].text == "cmp byte ptr [rcx],0FFh"
                            && v[1].text.starts_with("jne ")
                            && v[1].target == call(&d[7])
                            && v[2].text == "ret"
                    })
                || call(&d[11]).is_none()
            {
                continue;
            }
            let Some(join) = c.windows(10).find(|j| Some(j[0].addr) == w[14].target) else {
                continue;
            };
            if join[3].text != "lea r8,[rbp+1B8h]" || call(&join[9]) != thunk(gpui.div_into_any) {
                continue;
            }
            if !body(scan, hover, 0x1400).is_some_and(|b| {
                b.iter()
                    .any(|l| call(l).is_some() && call(l) == call(&join[4]))
            }) {
                continue;
            }
            let Some(push) = call(&join[4]).and_then(|a| body(scan, a, 128)) else {
                continue;
            };
            let Some(into_any) = push.iter().find_map(call) else {
                continue;
            };
            let Some(convert) = thunk(into_any).and_then(|a| body(scan, a, 512)) else {
                continue;
            };
            let Some(typed) = descriptor(&convert) else {
                continue;
            };
            if typed == plain
                || scan.read(typed, 24) != scan.read(plain, 24)
                || scan.read(typed + 40, 16) != scan.read(plain + 40, 16)
                || scan.read_usize(typed + 24) == scan.read_usize(plain + 24)
                || thunk(into_any) == thunk(gpui.div_into_any)
                || !all(
                    &push,
                    &[
                        "mov rdx,r8",
                        "movups xmm1,[rbp-40h]",
                        "lea rdx,[rbp-30h]",
                        "mov r8d,88h",
                    ],
                )
                || !all(
                    &convert,
                    &[
                        "mov r8d,88h",
                        "mov [rsi],rcx",
                        "mov [rsi+8],rax",
                        "mov [rsi+10h],rax",
                        "mov qword ptr [rsi+18h],0",
                    ],
                )
            {
                continue;
            }
            let Some(append) = push.iter().filter_map(call).nth(1) else {
                continue;
            };
            if scan.read(append, 4) != Some(&[0x48, 0x83, 0xc1, 0x40])
                || thunk(append + 4) != gpui.div_push_any
                || gpui.div_push_any.is_none()
            {
                continue;
            }
            pairs.push((drop_metadata, into_any));
        }
    }
    let [(drop_metadata, into_any)] = pairs.as_slice() else {
        return Err("tooltip typed ownership path changed".into());
    };
    Ok(TooltipDiv {
        identify,
        with_caption,
        drop_metadata: *drop_metadata,
        into_any: *into_any,
    })
}

