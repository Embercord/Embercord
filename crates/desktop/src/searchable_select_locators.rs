//! Read-only validation of Phoenix's native searchable multi-select and owned value vectors.
use serde::{Deserialize, Serialize};
use crate::native_control_locators::{
    calls, converter_scanned, lines, one, select_scanned, starts,
};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{image::Image, x86};
use std::collections::BTreeSet;
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchableSelect {
    pub new: usize,
    pub into_any: usize,
    pub size: usize,
    pub extend_choices: usize,
    pub choices_offset: usize,
    pub values_offset: usize,
    pub placeholder_offset: usize,
    pub multi_offset: usize,
    pub close_offset: usize,
    pub callback_offset: usize,
    pub drop_values: usize,
}
fn hex(value: &str) -> Option<usize> {
    usize::from_str_radix(value.strip_suffix('h')?, 16).ok()
}
fn source_functions(image: &ReferenceScan<'_, '_>, path: &str) -> BTreeSet<usize> {
    let records: BTreeSet<_> = image.string_records(path.as_bytes()).into_iter().collect();
    let mut result = BTreeSet::new();
    if image.stats().indexed {
        for record in &records {
            result.extend(
                image
                    .code_refs(*record..*record + 1)
                    .into_iter()
                    .map(|reference| reference.function),
            );
        }
        return result;
    }
    let (Some(first), Some(last)) = (records.first(), records.last()) else {
        return result;
    };
    for (field, target) in image.rip_refs(*first..last + 1) {
        if !records.contains(&target) {
            continue;
        }
        let Some((function, end)) = image.function_bounds(field) else {
            continue;
        };
        let Some(bytes) = image.read(function, end - function) else {
            continue;
        };
        if x86::disasm(bytes, function, usize::MAX).iter().any(|line| {
            line.target == Some(target) && (line.addr..line.addr + line.len).contains(&field)
        }) {
            result.insert(function);
        }
    }
    result
}
pub fn locate(image: &Image<'_>) -> Result<SearchableSelect, String> {
    let scan = ReferenceScan::new(image);
    locate_scanned(&scan, None)
}

pub fn locate_scanned(
    image: &ReferenceScan<'_, '_>,
    known_select: Option<crate::native_control_locators::Select>,
) -> Result<SearchableSelect, String> {
    let official = !image
        .find_bytes(b"leyline::hosted::searchable_select::SearchableSelect")
        .is_empty();
    if x86::Abi::of(image) != x86::Abi::Win64 {
        return Err("native searchable select requires Win64".into());
    }
    let (into_any, size) = converter_scanned(
        image,
        if official {
            "leyline::hosted::searchable_select::SearchableSelect"
        } else {
            "mana_html::hosted::searchable_select::SearchableSelect"
        },
    )?;
    let select = match known_select {
        Some(select) => select,
        None => select_scanned(image)?,
    };
    // Current Select invokes the shared extender directly. SearchableSelect
    // must independently prove its own builder uses that same extender.
    let extend_choices = match select.options_offset {
        Some(_) => select.options,
        None => one(
            calls(&lines(image, select.options).ok_or("select options unreadable")?),
            "native choices extender",
        )?,
    };
    let constructors = source_functions(
        image,
        if official {
            "external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/leyline/src\\hosted\\searchable_select.rs"
        } else {
            "external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/mana-html/src\\hosted\\searchable_select.rs"
        },
    );
    let hosts = source_functions(
        image,
        "external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/mana-stories/src\\void\\select.rs",
    );
    let mut matches = Vec::new();
    let mut diagnostics = vec![format!(
        "{} constructors, {} hosts",
        constructors.len(),
        hosts.len()
    )];
    for host in hosts {
        let Some(host_lines) = lines(image, host) else {
            continue;
        };
        let targets = calls(&host_lines);
        let possible = targets
            .iter()
            .copied()
            .filter(|target| constructors.contains(target))
            .collect::<BTreeSet<_>>();
        for new in possible {
            let Some(code) = lines(image, new) else {
                continue;
            };
            if !starts(&code, &["push rbp", "push rsi", "push rdi", "push rbx"])
                || !code
                    .iter()
                    .take(15)
                    .any(|line| line.text == "mov rax,[rdx+10h]")
                || !code
                    .iter()
                    .take(15)
                    .any(|line| line.text == "movups xmm0,[rdx]")
            {
                continue;
            }
            let mut options = BTreeSet::new();
            let mut values = BTreeSet::new();
            let mut placeholders = BTreeSet::new();
            let mut callbacks = Vec::new();
            let mut callback_sources = std::collections::BTreeMap::new();
            for target in &targets {
                let Some(code) = lines(image, *target) else {
                    continue;
                };
                if code.len() > 150 {
                    continue;
                }
                let direct = calls(&code);
                if code.iter().any(|line| line.text == "imul r8,rbx,138h") {
                    for line in &code {
                        if let Some(offset) = line
                            .text
                            .strip_prefix("mov rax,[rdx+")
                            .and_then(|value| value.strip_suffix(']'))
                            .and_then(hex)
                        {
                            if code.iter().any(|line| {
                                line.text == format!("mov rdx,[rdx+{:X}h]", offset + 16)
                            }) {
                                options.insert(offset);
                            }
                        }
                    }
                }
                if code.iter().any(|line| line.text == "imul r8,[r8+10h],18h")
                    && code
                        .iter()
                        .any(|line| line.text == format!("mov ecx,{size:X}h"))
                {
                    for line in &code {
                        if let Some(offset) = line
                            .text
                            .strip_prefix("lea rcx,[rax+")
                            .and_then(|value| value.strip_suffix(']'))
                            .and_then(hex)
                        {
                            values.insert(offset);
                        }
                    }
                }
                if code
                    .iter()
                    .any(|line| line.text == format!("mov r8d,{size:X}h"))
                    && code.iter().any(|line| line.text == "cmp al,0FFh")
                    && targets
                        .iter()
                        .filter(|candidate| *candidate == target)
                        .count()
                        >= 2
                {
                    for line in &code {
                        if let Some(offset) = line
                            .text
                            .strip_prefix("movzx eax,byte ptr [rdx+")
                            .and_then(|value| value.strip_suffix(']'))
                            .and_then(hex)
                        {
                            placeholders.insert(offset);
                        }
                    }
                }
                if direct.len() == 2 && code.iter().any(|line| line.text == "push 30h") {
                    let offset = code.iter().find_map(|line| {
                        line.text
                            .strip_prefix("lea rcx,[rax+")
                            .and_then(|value| value.strip_suffix(']'))
                            .and_then(hex)
                    });
                    let vtable = code.windows(2).find_map(|pair| {
                        if pair[0].text.starts_with("lea rax,[")
                            && pair[1].text.starts_with("mov [rsi+")
                            && pair[1].text.ends_with("],rax")
                        {
                            pair[0].target
                        } else {
                            None
                        }
                    });
                    if let (Some(offset), Some(vtable)) = (offset, vtable) {
                        let Some(function) = image.read_usize(vtable + 40) else {
                            continue;
                        };
                        let Some(code) = lines(image, function) else {
                            continue;
                        };
                        if code.iter().any(|line| {
                            line.text
                                == if official {
                                    "mov rax,[rdx+10h]"
                                } else {
                                    "mov rcx,[rdx+10h]"
                                }
                        }) && code.iter().any(|line| line.text == "movups xmm0,[rdx]")
                        {
                            let direct = calls(&code);
                            if direct.len() == 3 {
                                let drop = x86::disasm(
                                    image
                                        .read(direct[1], 16)
                                        .ok_or("searchable value drop unreadable")?,
                                    direct[1],
                                    3,
                                );
                                if drop.first().is_some_and(|line| {
                                    line.text == "cmp qword ptr [rcx],0FFFFFFFFFFFFFFFFh"
                                }) {
                                    callbacks.push((offset, direct[1]));
                                    callback_sources.insert(offset, (*target, vtable));
                                }
                            }
                        }
                    }
                }
            }
            diagnostics.push(format!(
                "fields choices={} values={} placeholders={} callbacks={}",
                options.len(),
                values.len(),
                placeholders.len(),
                callbacks.len()
            ));
            let Ok(choices_offset) = one(options.into_iter().collect(), "searchable choices field")
            else {
                continue;
            };
            let Ok(values_offset) = one(values.into_iter().collect(), "searchable selected values")
            else {
                continue;
            };
            let Ok(placeholder_offset) =
                one(placeholders.into_iter().collect(), "searchable placeholder")
            else {
                continue;
            };
            callbacks.sort_unstable();
            callbacks.dedup();
            let Ok((callback_offset, drop_values)) =
                one(callbacks, "searchable many-change callback")
            else {
                continue;
            };
            let mut multi = BTreeSet::new();
            for (index, line) in host_lines.iter().enumerate() {
                if line.target == Some(new) && index >= 3 {
                    let next = &host_lines[index + 1..host_lines.len().min(index + 12)];
                    if next.iter().any(|line| line.text == "mov al,1") {
                        for line in next {
                            if let Some(offset) = line
                                .text
                                .strip_prefix("mov [rsi+")
                                .and_then(|value| value.strip_suffix("],al"))
                                .and_then(hex)
                            {
                                multi.insert(offset);
                            }
                        }
                    }
                }
            }
            diagnostics.push(format!("multi={}", multi.len()));
            let Ok(multi_offset) = one(multi.into_iter().collect(), "searchable multi flag") else {
                continue;
            };
            // Native Option<bool>: constructor None=2; the reference host copies its
            // closeOnSelect prop immediately after clearable into this same byte.
            let close_offsets = code
                .iter()
                .filter_map(|line| {
                    line.text
                        .strip_prefix("mov byte ptr [rbx+")
                        .and_then(|value| value.strip_suffix("],2"))
                        .and_then(hex)
                })
                .filter(|offset| {
                    host_lines.windows(3).any(|window| {
                        window[0].text == "mov cl,[r8+55h]"
                            && window[1].text.starts_with("mov [rdx+")
                            && window[1].text.ends_with("],al")
                            && window[2].text == format!("mov [rdx+{offset:X}h],cl")
                    })
                })
                .collect();
            let Ok(close_offset) = one(close_offsets, "searchable close-on-select flag") else {
                continue;
            };
            if !code
                .iter()
                .any(|line| line.text == format!("and qword ptr [rbx+{choices_offset:X}h],0"))
                || !code
                    .iter()
                    .any(|line| line.text == format!("mov [rbx+{placeholder_offset:X}h],al"))
                || !code
                    .iter()
                    .any(|line| line.text == format!("and qword ptr [rbx+{callback_offset:X}h],0"))
            {
                continue;
            }
            if [
                choices_offset + 24,
                values_offset + 24,
                placeholder_offset + 24,
                callback_offset + 16,
                multi_offset + 1,
                close_offset + 1,
            ]
            .iter()
            .any(|end| *end > size)
            {
                continue;
            }
            let drop = x86::disasm(
                image
                    .read(drop_values, 16)
                    .ok_or("searchable value drop unreadable")?,
                drop_values,
                3,
            );
            if drop
                .first()
                .is_none_or(|line| line.text != "cmp qword ptr [rcx],0FFFFFFFFFFFFFFFFh")
                || drop
                    .get(1)
                    .is_none_or(|line| !line.text.starts_with("jne "))
                || drop.get(2).is_none_or(|line| line.text != "ret")
            {
                continue;
            }
            let metadata = SearchableSelect {
                new,
                into_any,
                size,
                extend_choices,
                choices_offset,
                values_offset,
                placeholder_offset,
                multi_offset,
                close_offset,
                callback_offset,
                drop_values,
            };
            if official {
                let (builder, table) = callback_sources
                    .get(&callback_offset)
                    .copied()
                    .ok_or("official many-change source missing")?;
                validate_official(
                    image,
                    &metadata,
                    &targets,
                    builder,
                    table,
                    select.string_drop,
                )?;
            }
            matches.push(metadata);
        }
    }
    one(matches, "complete searchable select ABI")
        .map_err(|error| format!("{error}: {}", diagnostics.join("; ")))
}

fn evidence(
    code: &[phoenix_hook::x86::Line],
    required: &[String],
    name: &str,
) -> Result<(), String> {
    for text in required {
        if !code.iter().any(|line| line.text == *text) {
            return Err(format!("official searchable {name}: missing {text}"));
        }
    }
    Ok(())
}
fn known(code: &[phoenix_hook::x86::Line], required: &[&str], name: &str) -> Result<(), String> {
    evidence(
        code,
        &required
            .iter()
            .map(|text| text.to_string())
            .collect::<Vec<_>>(),
        name,
    )
}
fn body(image: &Image<'_>, function: usize) -> Result<Vec<phoenix_hook::x86::Line>, String> {
    lines(image, function).ok_or_else(|| "official searchable body unavailable".into())
}
fn leaf(
    image: &Image<'_>,
    function: usize,
    count: usize,
) -> Result<Vec<phoenix_hook::x86::Line>, String> {
    Ok(x86::disasm(
        image
            .read(function, 64)
            .ok_or("official searchable leaf unavailable")?,
        function,
        count,
    ))
}
fn after(image: &[phoenix_hook::x86::Line], text: &str) -> Result<usize, String> {
    one(
        image
            .windows(2)
            .filter_map(|p| {
                (p[0].text == text && p[1].text.starts_with("call "))
                    .then_some(p[1].target)
                    .flatten()
            })
            .collect(),
        "official searchable field call",
    )
}
fn validate_official(
    image: &ReferenceScan<'_, '_>,
    m: &SearchableSelect,
    targets: &[usize],
    callback: usize,
    table: usize,
    string_drop: usize,
) -> Result<(), String> {
    let new = body(image, m.new)?;
    known(
        &new,
        &[
            "mov rax,[rdx+10h]",
            "movups xmm0,[rdx]",
            "movups [rbp+380h],xmm0",
            "mov [rbp+390h],rax",
            "xorps xmm0,xmm0",
            "push 8",
            "pop rcx",
            "mov al,0FFh",
            "xor edx,edx",
        ],
        "borrowed SharedString/default niches",
    )?;
    evidence(
        &new,
        &[
            format!("and qword ptr [rbx+{:X}h],0", m.choices_offset),
            format!("mov [rbx+{:X}h],rcx", m.choices_offset + 8),
            format!("movups [rbx+{:X}h],xmm0", m.choices_offset + 16),
            format!("movups [rbx+{:X}h],xmm0", m.values_offset - 8),
            format!("mov [rbx+{:X}h],rcx", m.values_offset + 8),
            format!("and qword ptr [rbx+{:X}h],0", m.values_offset + 16),
            format!("mov [rbx+{:X}h],al", m.placeholder_offset),
            format!("mov [rbx+{:X}h],dl", m.multi_offset),
            format!("mov byte ptr [rbx+{:X}h],2", m.close_offset),
            format!("and qword ptr [rbx+{:X}h],0", m.callback_offset),
        ],
        "empty owned fields",
    )?;
    let value_builders = targets
        .iter()
        .copied()
        .filter(|target| {
            body(image, *target).is_ok_and(|c| {
                c.iter()
                    .any(|l| l.text == format!("lea rcx,[rax+{:X}h]", m.values_offset))
                    && c.iter().any(|l| l.text == "imul r8,[r8+10h],18h")
            })
        })
        .collect::<BTreeSet<_>>();
    let values = body(
        image,
        one(
            value_builders.into_iter().collect(),
            "official selected-values builder",
        )?,
    )?;
    known(
        &values,
        &[
            "mov rax,[r8]",
            "mov rcx,[r8+8]",
            "imul r8,[r8+10h],18h",
            "add r8,rcx",
            "mov [rdx],rcx",
            "mov [rdx+8],rcx",
            "mov [rdx+10h],rax",
            "mov [rdx+18h],r8",
            "mov [rcx+10h],rax",
            "movups [rcx],xmm0",
            "rep movsb [rdi],[rsi]",
        ],
        "owned24-byte value vector move",
    )?;
    let option = leaf(image, m.drop_values, 3)?;
    known(
        &option,
        &["cmp qword ptr [rcx],0FFFFFFFFFFFFFFFFh", "ret"],
        "owned value-vector Option niche",
    )?;
    let vector_drop = option
        .get(1)
        .filter(|l| l.text.starts_with("jne "))
        .and_then(|l| l.target)
        .ok_or("official value-vector drop absent")?;
    if calls(&values).get(1) != Some(&vector_drop) {
        return Err("official value builder/callback destructors differ".into());
    }
    let vd = body(image, vector_drop)?;
    let element_drop = one(calls(&vd), "official vector element release")?;
    let vector_free = vd
        .iter()
        .find(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .ok_or("official vector allocation release absent")?;
    let elements = body(image, element_drop)?;
    known(
        &elements,
        &[
            "mov rax,[rcx+10h]",
            "mov rcx,[rcx+8]",
            "add rcx,20h",
            "cmp byte ptr [rcx-20h],19h",
            "add rax,18h",
            "lock dec qword ptr [rax]",
        ],
        "native vector SharedString ownership",
    )?;
    let free = leaf(image, vector_free, 3)?;
    known(
        &free,
        &["mov edx,8", "mov r8d,18h"],
        "vector allocation size/alignment",
    )?;
    let string_option = leaf(image, string_drop, 3)?;
    let shared_drop = string_option
        .get(1)
        .and_then(|l| l.target)
        .ok_or("official SharedString drop missing")?;
    let shared = leaf(image, shared_drop, 8)?;
    let arc_slow = shared
        .iter()
        .find(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .ok_or("official SharedString slow release missing")?;
    if !calls(&elements).contains(&arc_slow) {
        return Err("official values do not release native SharedString owners".into());
    }
    let placeholder_builders = targets
        .iter()
        .copied()
        .filter(|target| {
            body(image, *target).is_ok_and(|c| {
                c.iter().any(|l| {
                    l.text == format!("movzx eax,byte ptr [rdx+{:X}h]", m.placeholder_offset)
                }) && c.iter().any(|l| l.text == format!("mov r8d,{:X}h", m.size))
            })
        })
        .collect::<BTreeSet<_>>();
    let placeholder = body(
        image,
        one(
            placeholder_builders.into_iter().collect(),
            "official placeholder builder",
        )?,
    )?;
    known(
        &placeholder,
        &[
            "cmp al,0FFh",
            "cmp al,19h",
            "lock dec qword ptr [rax]",
            "mov rax,[rcx+10h]",
            "mov [rdx+10h],rax",
            "movups xmm0,[rcx]",
            "movups [rdx],xmm0",
        ],
        "owned/static placeholder move",
    )?;
    if !calls(&placeholder).contains(&arc_slow) {
        return Err("official placeholder has different string release".into());
    }
    // Bind all owned field releases to this converter's actual native element vtable.
    let converter = body(image, m.into_any)?;
    let wrapper = body(
        image,
        *calls(&converter)
            .get(1)
            .ok_or("official searchable converter wrapper absent")?,
    )?;
    let native_table = one(
        wrapper
            .windows(2)
            .filter_map(|p| {
                (p[0].text.starts_with("lea rax,[") && p[1].text == "mov [rsi+10h],rax")
                    .then_some(p[0].target)
                    .flatten()
            })
            .collect(),
        "official searchable element vtable",
    )?;
    let outer = body(
        image,
        image
            .read_usize(native_table)
            .ok_or("official searchable element drop missing")?,
    )?;
    let frame = body(
        image,
        *calls(&outer)
            .first()
            .ok_or("official searchable frame drop missing")?,
    )?;
    let widget = body(image, after(&frame, "lea rcx,[rax+10h]")?)?;
    evidence(
        &widget,
        &[
            format!("lea rax,[rcx+{:X}h]", m.choices_offset),
            format!("mov rsi,[rax+{:X}h]", m.choices_offset + 8),
            "add rsi,138h".into(),
            "mov r8d,138h".into(),
            format!("lea rcx,[rax+{:X}h]", m.values_offset),
            format!("movzx eax,byte ptr [rax+{:X}h]", m.placeholder_offset),
            format!("lea rcx,[rax+{:X}h]", m.callback_offset),
        ],
        "converter-owned field lifetime",
    )?;
    if !calls(&widget).contains(&element_drop)
        || !calls(&widget).contains(&vector_free)
        || !calls(&widget).contains(&arc_slow)
    {
        return Err("official widget/vector/placeholder destructor pairing differs".into());
    }
    let owned_choice_drops = calls(&widget)
        .into_iter()
        .filter(|target| {
            body(image, *target).is_ok_and(|code| {
                code.iter()
                    .any(|line| line.text == "cmp byte ptr [rcx+28h],19h")
                    && code
                        .iter()
                        .any(|line| line.text == "cmp byte ptr [rax+40h],19h")
            })
        })
        .collect::<BTreeSet<_>>();
    let owned_choice = body(
        image,
        one(
            owned_choice_drops.into_iter().collect(),
            "official searchable choice release",
        )?,
    )?;
    if calls(&owned_choice)
        .iter()
        .filter(|target| **target == arc_slow)
        .count()
        < 2
    {
        return Err("official searchable choices lack paired SharedString release".into());
    }
    // Existing runtime replaces only constructor-None callback storage with its own native Rc.
    let cb = body(image, callback)?;
    let cb_calls = calls(&cb);
    if cb_calls.len() != 2 {
        return Err("official callback constructor calls unresolved".into());
    }
    known(
        &cb,
        &[
            "push 1",
            "pop rax",
            "mov [rcx-10h],rax",
            "mov [rcx-8],rax",
            "push 8",
            "pop rcx",
            "push 30h",
            "pop rdx",
            "movups [rax],xmm0",
            "movups [rax+10h],xmm1",
            "movups [rax+20h],xmm2",
        ],
        "callback Rc header/capture",
    )?;
    evidence(
        &cb,
        &[
            format!("lea rcx,[rax+{:X}h]", m.callback_offset),
            format!("mov [rsi+{:X}h],rax", m.callback_offset),
            format!("mov [rsi+{:X}h],rax", m.callback_offset + 8),
            format!("mov ecx,{:X}h", m.size),
        ],
        "callback pair/move",
    )?;
    if image.read_usize(table + 8) != Some(32)
        || image.read_usize(table + 16) != Some(8)
        || image.read_usize(table + 32) != image.read_usize(table + 40)
    {
        return Err("official many-change Fn vtable unresolved".into());
    }
    let shared_call = image
        .read_usize(table + 40)
        .ok_or("official many-change call missing")?;
    let callback_code = body(image, shared_call)?;
    let compact = callback_code
        .iter()
        .filter(|l| l.text != "nop")
        .collect::<Vec<_>>();
    let transfer = [
        "mov rax,[rdx+10h]",
        "lea rcx,[rbp-30h]",
        "mov [rcx+10h],rax",
        "movups xmm0,[rdx]",
        "movaps [rcx],xmm0",
    ];
    if !compact
        .windows(transfer.len())
        .any(|w| w.iter().zip(transfer).all(|(l, t)| l.text == t))
    {
        return Err("official owned24-byte callback transfer unresolved".into());
    }
    if calls(&callback_code).get(1) != Some(&m.drop_values) {
        return Err("official many-change owned values drop differs".into());
    }
    known(
        &callback_code,
        &["mov rsi,r9", "lea rcx,[rbp-30h]"],
        "application/owned callback arguments",
    )?;
    let once = body(
        image,
        image
            .read_usize(table + 24)
            .ok_or("official many-change once missing")?,
    )?;
    known(
        &once,
        &[
            "mov r10,[rdx+10h]",
            "movups xmm0,[rdx]",
            "mov [rax+18h],r8",
            "mov [rax+20h],r9",
            "mov rdx,rax",
        ],
        "four-argument callback forwarding",
    )?;
    if calls(&once).first() != Some(&shared_call) {
        return Err("official many-change once dispatch differs".into());
    }
    let optional_rc = leaf(image, cb_calls[1], 3)?;
    known(
        &optional_rc,
        &["cmp qword ptr [rcx],0", "ret"],
        "optional callback Rc",
    )?;
    let some_drop = optional_rc
        .get(1)
        .and_then(|l| l.target)
        .ok_or("official Rc Some release missing")?;
    let some = leaf(image, some_drop, 4)?;
    known(
        &some,
        &["mov rax,[rcx]", "dec qword ptr [rax]", "ret"],
        "callback Rc strong release",
    )?;
    let slow = some
        .iter()
        .find(|l| l.text.starts_with("je "))
        .and_then(|l| l.target)
        .ok_or("official callback Rc slow release missing")?;
    if after(&widget, &format!("lea rcx,[rax+{:X}h]", m.callback_offset))? != slow {
        return Err("official widget callback release differs".into());
    }
    let slow_code = body(image, slow)?;
    known(
        &slow_code,
        &[
            "mov rax,[rcx]",
            "mov rcx,[rcx+8]",
            "mov rax,[rcx]",
            "mov rsi,[rcx+10h]",
            "test rax,rax",
            "add rcx,10h",
            "dec qword ptr [rcx+8]",
            "mov rax,[rax+8]",
        ],
        "callback payload/weak/deallocation lifetime",
    )?;
    Ok(())
}
