//! Independent, fail-closed discovery of native slider state and widget ownership paths.
use serde::{Deserialize, Serialize};
use crate::native_control_locators::{calls, converter_scanned, lines, one, starts};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{image::Image, pattern::Pattern, x86};
use std::collections::BTreeSet;
pub const SET_HEAD: Pattern =
    Pattern::new("56 48 83 EC 20 4C 89 CE C7 01 00 00 00 00 F3 0F 11 49 04");
pub const SET_HEAD_BYTES: usize = 19;
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Slider {
    pub new: usize,
    pub into_any: usize,
    pub size: usize,
    pub new_entity: usize,
    pub state_new: usize,
    pub state_set: usize,
    pub state_size: usize,
    pub value_offset: usize,
    pub step_offset: usize,
    pub stick_offset: usize,
    pub formatter_offset: usize,
    pub state_step_offset: usize,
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
    // Scan native references once for all panic-location records, rather than once per record.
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
pub fn locate(image: &Image<'_>) -> Result<Slider, String> {
    let scan = ReferenceScan::new(image);
    locate_scanned(&scan)
}

pub fn locate_scanned(image: &ReferenceScan<'_, '_>) -> Result<Slider, String> {
    if x86::Abi::of(image) != x86::Abi::Win64 {
        return Err("native slider requires Win64".into());
    }
    let (into_any, size) = converter_scanned(image, "mana_gpui::components::slider::Slider")?;
    let hosts = source_functions(
        image,
        "external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/mana-stories/src\\live\\slider.rs",
    );
    let mut widget_new = BTreeSet::new();
    let mut formatters = BTreeSet::new();
    for host in hosts {
        let Some(host) = lines(image, host) else {
            continue;
        };
        for target in calls(&host) {
            let Some(code) = lines(image, target) else {
                continue;
            };
            if code.len() > 160 || !starts(&code, &["push rbp", "push rsi", "push rdi", "push rbx"])
            {
                continue;
            }
            if code
                .iter()
                .any(|line| line.text == format!("mov ecx,{size:X}h"))
                && code.iter().any(|line| line.text == "push 10h")
                && calls(&code).len() == 2
            {
                for line in &code {
                    if let Some(offset) = line
                        .text
                        .strip_prefix("lea rcx,[rax+")
                        .and_then(|value| value.strip_suffix(']'))
                        .and_then(hex)
                    {
                        if offset + 16 <= size
                            && code
                                .iter()
                                .any(|line| line.text == format!("mov [rsi+{offset:X}h],rax"))
                        {
                            formatters.insert(offset);
                        }
                    }
                }
            }
            if code
                .iter()
                .any(|line| line.text == "mov qword ptr [rbx+8],4")
                && code.iter().any(|line| line.text == "and qword ptr [rbx],0")
                && code
                    .iter()
                    .any(|line| line.text == "and qword ptr [rbx+10h],0")
                && code.iter().any(|line| line.text == "mov rsi,r9")
                && code
                    .iter()
                    .filter(|line| line.text.contains("[rbx+"))
                    .count()
                    > 20
            {
                widget_new.insert(target);
            }
        }
    }
    let new = one(widget_new.into_iter().collect(), "slider constructor")?;
    let formatter_offset = one(
        formatters.into_iter().collect(),
        "slider value formatter field",
    )?;
    let renderers = source_functions(
        image,
        "external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/mana-gpui/src\\components\\slider.rs",
    );
    let render = one(
        renderers
            .into_iter()
            .filter(|function| {
                image
                    .function_bounds(*function)
                    .is_some_and(|(start, end)| end - start > 0x4000)
            })
            .collect(),
        "slider native renderer",
    )?;
    let render_lines = lines(image, render).ok_or("slider renderer unreadable")?;
    let mut sticks = BTreeSet::new();
    let mut steps = BTreeSet::new();
    for (index, line) in render_lines.iter().enumerate() {
        if let Some(offset) = line
            .text
            .strip_prefix("cmp byte ptr [r9+")
            .and_then(|value| value.strip_suffix("],0"))
            .and_then(hex)
        {
            if render_lines
                .get(index + 2)
                .is_some_and(|line| line.text == "movsd xmm1,[r15]")
            {
                sticks.insert(offset);
            }
        }
        if let Some(offset) = line
            .text
            .strip_prefix("mov edi,[r9+")
            .and_then(|value| value.strip_suffix(']'))
            .and_then(hex)
        {
            if render_lines
                .get(index + 1)
                .is_some_and(|line| line.text == format!("movss xmm9,[r9+{:X}h]", offset + 4))
                && render_lines
                    .get(index + 3)
                    .is_some_and(|line| line.text == "test edi,edi")
            {
                steps.insert(offset);
            }
        }
    }
    let stick_offset = one(sticks.into_iter().collect(), "slider marker snapping field")?;
    let step_offset = one(steps.into_iter().collect(), "slider step field")?;
    if stick_offset >= size || step_offset + 8 > size {
        return Err("slider control fields exceed struct".into());
    }
    // Locate the common normalizer from the two native min/max builders (both return 64 bytes).
    let builders = source_functions(
        image,
        "external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/vendor/gpui-base/src\\slider.rs",
    );
    let mut normalizers = BTreeSet::new();
    let mut range_builders = BTreeSet::new();
    for function in builders {
        let Some(code) = lines(image, function) else {
            continue;
        };
        if code.len() < 100
            && code.iter().any(|line| line.text == "movups [rsi+30h],xmm3")
            && code.iter().any(|line| line.text == "movups [rsi],xmm0")
            && code.iter().any(|line| line.text == "mov rsi,rcx")
            && (2..=3).contains(&calls(&code).len())
        {
            normalizers.insert(calls(&code)[0]);
            range_builders.insert(function);
        }
    }
    let normalizer = one(normalizers.into_iter().collect(), "slider state normalizer")?;
    let normalize = lines(image, normalizer).ok_or("slider normalizer unreadable")?;
    if !starts(&normalize, &["push rsi"])
        || !normalize
            .iter()
            .any(|line| line.text == "movss xmm8,[rcx+18h]")
        || !normalize
            .iter()
            .any(|line| line.text == "movss xmm6,[rcx+1Ch]")
    {
        return Err("slider state layout unresolved".into());
    }
    if range_builders.len() != 2 {
        return Err("slider min/max builders unresolved".into());
    }
    let mut state_set = BTreeSet::new();
    let mut value_builders = BTreeSet::new();
    for reference in image.code_refs(normalizer..normalizer + 1) {
        let Some(code) = lines(image, reference.function) else {
            continue;
        };
        if code.iter().any(|line| line.text == "movss [rcx+4],xmm1")
            && image
                .read(reference.function, SET_HEAD_BYTES)
                .is_some_and(|bytes| SET_HEAD.find_in(bytes).first() == Some(&0))
            && code.iter().any(|line| line.text == "mov edx,[rsi+8]")
            && code.iter().any(|line| line.text == "mov r8d,[rsi+0Ch]")
        {
            state_set.insert(reference.function);
        }
        if starts(&code, &["push rsi", "push rdi"])
            && code.iter().any(|line| line.text == "movss [rdx+4],xmm2")
            && code.iter().any(|line| line.text == "movups [rdi+30h],xmm3")
        {
            value_builders.insert(reference.function);
        }
    }
    let state_set = one(state_set.into_iter().collect(), "slider state setter")?;
    let value_builder = one(
        value_builders.into_iter().collect(),
        "slider state value builder",
    )?;
    let mut state_new = BTreeSet::new();
    for reference in image.code_refs(value_builder..value_builder + 1) {
        let Some(code) = lines(image, reference.function) else {
            continue;
        };
        let targets = calls(&code);
        if starts(&code, &["push rsi", "push rdi"])
            && range_builders
                .iter()
                .all(|builder| targets.contains(builder))
            && code.iter().any(|line| line.text == "maxss xmm0,xmm1")
            && code.iter().any(|line| line.text == "minss xmm0,xmm6")
        {
            state_new.insert(reference.function);
        }
    }
    let state_new = one(
        state_new.into_iter().collect(),
        "slider state range/value constructor",
    )?;
    let mut new_entities = BTreeSet::new();
    for reference in image.code_refs(state_new..state_new + 1) {
        let Some(code) = lines(image, reference.function) else {
            continue;
        };
        if !starts(
            &code,
            &[
                "push rbp", "push r15", "push r14", "push rsi", "push rdi", "push rbx",
            ],
        ) {
            continue;
        }
        if code.iter().any(|line| line.text == "mov rbx,r9")
            && code.iter().any(|line| line.text == "mov r14,r8")
            && code.iter().any(|line| line.text == "movss xmm1,[r14]")
            && code.iter().any(|line| line.text == "movss xmm2,[rbx]")
            && code.iter().any(|line| line.text == "movaps xmm3,xmm1")
            && code
                .iter()
                .any(|line| line.text == "mov dword ptr [rbp+40h],3F800000h")
            && code.iter().any(|line| line.text == "lea rcx,[rbp+20h]")
            && code.iter().any(|line| line.text == "movups [rsi+10h],xmm1")
            && code.iter().any(|line| line.text == "movups [rsi],xmm0")
        {
            new_entities.insert(reference.function);
        }
    }
    let new_entity = one(
        new_entities.into_iter().collect(),
        "slider native entity constructor",
    )?;
    // These numeric layout assumptions are accepted only alongside exact decoded accesses above.
    Ok(Slider {
        new,
        into_any,
        size,
        new_entity,
        state_new,
        state_set,
        state_size: 64,
        value_offset: 4,
        step_offset,
        stick_offset,
        formatter_offset,
        state_step_offset: 0x20,
    })
}

// Distinct official profile. Legacy locate_scanned above retains its original ABI.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum Profile {
    Legacy(Slider),
    Leyline(Official),
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Official {
    pub new: usize,
    pub into_any: usize,
    pub size: usize,
    pub entity_map_get: usize,
    pub update_entity_dyn: usize,
    pub app_entities: usize,
    pub new_entity_value: usize,
    pub state_new: usize,
    pub state_insert: usize,
    pub state_type_vtable: usize,
    pub state_size: usize,
    pub update_mut: usize,
    pub update_once: usize,
    pub update_vtable: usize,
    pub widget_drop: usize,
    pub props_drop: usize,
    pub markers_offset: usize,
    pub marker_size: usize,
    pub marker_value: usize,
    pub formatter_offset: usize,
    pub snap_offset: usize,
    pub step_offset: usize,
    pub menu: Option<MenuSliderSlots>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MenuSliderSlots {
    pub value_label: usize,
    pub change: usize,
}
pub const OFFICIAL_UPDATE_HEAD: Pattern =
    Pattern::new("55 41 57 41 56 56 57 53 48 83 EC 78 48 8D 6C 24 70");
pub const OFFICIAL_UPDATE_HEAD_BYTES: usize = 17;
fn all(code: &[x86::Line], expected: &[&str]) -> bool {
    expected
        .iter()
        .all(|text| code.iter().any(|line| line.text == *text))
}
fn official_body(image: &ReferenceScan<'_, '_>, address: usize) -> Result<Vec<x86::Line>, String> {
    lines(image, address).ok_or_else(|| format!("official slider body unreadable {address:x}"))
}
fn targets_with(
    image: &ReferenceScan<'_, '_>,
    targets: impl IntoIterator<Item = usize>,
    predicate: impl Fn(&[x86::Line]) -> bool,
    label: &str,
) -> Result<usize, String> {
    let candidates = targets
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|target| lines(image, *target).is_some_and(|code| predicate(&code)))
        .collect();
    if label == "official slider entity value constructor" {
        equivalent_entity_constructor(image, candidates)
    } else {
        one(candidates, label)
    }
}
pub fn locate_profile(image: &ReferenceScan<'_, '_>) -> Result<Profile, String> {
    let official = !image
        .find_bytes(b"leyline::hosted::slider::Slider")
        .is_empty();
    if official {
        locate_official(image).map(Profile::Leyline)
    } else {
        locate_scanned(image).map(Profile::Legacy)
    }
}

#[path = "native_slider_locators/current.rs"]
mod current;

pub fn locate_official(image: &ReferenceScan<'_, '_>) -> Result<Official, String> {
    if x86::Abi::of(image) != x86::Abi::Win64 {
        return Err("official slider requires Win64".into());
    }
    let (into_any, size) = converter_scanned(image, "leyline::hosted::slider::Slider")?;
    if size == 0x398 {
        return current::locate(image, into_any, size);
    }
    if size != 0x390 {
        return Err("official Slider size changed".into());
    }
    let hosts = source_functions(
        image,
        "external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/mana-stories/src\\live\\slider.rs",
    );
    let mut constructor_targets = BTreeSet::new();
    for host in hosts {
        if let Some(code) = lines(image, host) {
            constructor_targets.extend(calls(&code));
        }
    }
    let new = targets_with(
        image,
        constructor_targets,
        |c| {
            all(
                c,
                &[
                    "mov rdx,r9",
                    "movups [rsi+328h],xmm0",
                    "movups [rsi+338h],xmm1",
                    "mov qword ptr [rsi],0",
                    "mov qword ptr [rsi+20h],0",
                    "mov qword ptr [rsi+28h],8",
                    "mov qword ptr [rsi+30h],0",
                    "mov qword ptr [rsi+348h],0",
                    "mov qword ptr [rsi+358h],0",
                    "mov qword ptr [rsi+368h],0",
                    "mov qword ptr [rsi+378h],0",
                    "mov byte ptr [rsi+0F3h],1",
                    "mov rax,rsi",
                ],
            )
        },
        "official slider constructor",
    )?;
    let hosted = source_functions(
        image,
        "external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/leyline/src\\hosted\\slider.rs",
    );
    let render = targets_with(
        image,
        hosted,
        |c| {
            all(
                c,
                &[
                    "mov rsi,rdx",
                    "mov rdi,r9",
                    "mov rbx,[rbp+7C0h]",
                    "mov eax,[r15]",
                    "and eax,1",
                    "movd xmm0,[r15+rax*4+4]",
                    "movd xmm1,[r15+0Ch]",
                    "movd xmm2,[r15+10h]",
                    "movd xmm3,[r15+14h]",
                    "mov rcx,[rsi+368h]",
                    "mov rax,[rsi+370h]",
                    "movd xmm2,[r13+18h]",
                ],
            )
        },
        "official slider renderer",
    )?;
    let render_code = official_body(image, render)?;
    if !all(
        &render_code,
        &[
            "mov rax,[rax+28h]",
            "mov rdx,[rbp+6F8h]",
            "mov rdx,[rax+8]",
            "mov r8,[rax+10h]",
        ],
    ) {
        return Err("official formatter Box call/drop changed".into());
    }
    // Exact type witnesses identify the typed lease, native POD constructor and entity insertion.
    let mut typed = BTreeSet::new();
    for string in image.find_bytes(b"leyline::slider::value::SliderState") {
        typed.extend(
            image
                .code_refs(string..string + 35)
                .into_iter()
                .map(|reference| reference.function),
        );
    }
    let lease = targets_with(
        image,
        typed.iter().copied(),
        |c| {
            all(
                c,
                &[
                    "mov edi,r9d",
                    "mov ebx,r8d",
                    "mov r14,rdx",
                    "mov r8d,23h",
                    "add r14,20h",
                    "mov byte ptr [rsi+6],0FFh",
                ],
            )
        },
        "official SliderState typed lease",
    )?;
    let entity = targets_with(
        image,
        image
            .code_refs(lease..lease + 1)
            .into_iter()
            .map(|r| r.function),
        |c| {
            all(
                c,
                &[
                    "mov rbx,r8",
                    "inc qword ptr [rdx+5E8h]",
                    "lea rdi,[rdx+28h]",
                    "movss xmm3,[rbx]",
                    "xorps xmm1,xmm1",
                    "mov dword ptr [rbp+7Ch],3DCCCCCDh",
                    "lea r9,[rbp-40h]",
                ],
            )
        },
        "official slider entity value constructor",
    )?;
    let entity_code = official_body(image, entity)?;
    let state_new = targets_with(
        image,
        calls(&entity_code),
        |c| {
            all(
                c,
                &[
                    "mov dword ptr [rcx],0",
                    "movss [rcx+4],xmm0",
                    "movss [rcx+0Ch],xmm2",
                    "movss [rcx+10h],xmm0",
                    "mov dword ptr [rcx+14h],3F800000h",
                    "maxss xmm2,xmm3",
                    "minss xmm0,xmm2",
                ],
            )
        },
        "official POD SliderState constructor",
    )?;
    let state_insert = targets_with(
        image,
        calls(&entity_code),
        |c| {
            all(
                c,
                &[
                    "mov rbx,r9",
                    "mov ecx,18h",
                    "mov edx,4",
                    "mov rcx,[rbx+10h]",
                    "mov [rax+10h],rcx",
                    "movups xmm0,[rbx]",
                    "movups [rax],xmm0",
                ],
            )
        },
        "official SliderState insertion",
    )?;
    let insert_code = official_body(image, state_insert)?;
    let state_type_vtable = one(
        insert_code
            .iter()
            .filter(|l| l.text.starts_with("lea rcx,"))
            .filter_map(|l| l.target)
            .filter(|target| {
                image.read_usize(*target) == Some(0)
                    && image.read_usize(*target + 8) == Some(24)
                    && image.read_usize(*target + 16) == Some(4)
                    && image
                        .read_usize(*target + 24)
                        .is_some_and(|p| image.is_code(p))
            })
            .collect(),
        "official SliderState POD drop vtable",
    )?;
    let core = targets_with(
        image,
        typed.iter().copied(),
        |c| {
            all(
                c,
                &[
                    "mov rsi,r9",
                    "mov rbx,rcx",
                    "mov [rbp+118h],r8",
                    "mov rcx,[rbx+178h]",
                    "mov rax,[rbx+180h]",
                    "mov edx,r13d",
                    "movaps xmm2,xmm6",
                ],
            )
        },
        "official slider native interaction",
    )?;
    let core_code = official_body(image, core)?;
    let getter_index = render_code
        .iter()
        .position(|line| line.text == "lea rcx,[rbx+28h]")
        .ok_or("official entity getter App+28 missing")?;
    let entity_map_get = render_code[getter_index..]
        .iter()
        .take(12)
        .find(|line| line.text.starts_with("call "))
        .and_then(|line| line.target)
        .ok_or("official entity getter call missing")?;

    let (update_vtable, update_mut, update_once) =
        official_update(image, &core_code, render, state_type_vtable)?;
    let other_publisher = targets_with(
        image,
        typed.iter().copied().filter(|candidate| *candidate != core),
        |c| {
            c.iter().any(|l| l.target == Some(update_vtable))
                && all(c, &["mov rsi,rcx", "mov [rsp+28h],rax", "mov r9d,23h"])
        },
        "official shared non-drag update publication",
    )?;
    if other_publisher == core {
        return Err("official shared update publication alias".into());
    }
    official_properties(image)?;

    let update_index = core_code
        .iter()
        .position(|line| line.target == Some(update_vtable))
        .ok_or("official update publication missing")?;
    let update_entity_dyn = core_code[update_index..]
        .iter()
        .take(14)
        .find(|line| line.text.starts_with("call "))
        .and_then(|line| line.target)
        .ok_or("official update App call missing")?;
    official_keyboard_source(
        image,
        &render_code,
        &core_code,
        update_vtable,
        update_entity_dyn,
    )?;
    let fields = phoenix_sigs::desktop::text_fields(image)?;
    if fields.entity_map_get != entity_map_get
        || fields.update_entity_dyn != update_entity_dyn
        || fields.layout.app_entities != 0x28
    {
        return Err("official slider shared EntityMap/App update service mismatch".into());
    }
    let constructor_code = official_body(image, new)?;
    let entity_clone = one(calls(&constructor_code), "official widget Entity clone")?;
    if !calls(&entity_code).contains(&entity_clone) {
        return Err("official slider Entity clone pairing changed".into());
    }
    let wrapper = *calls(&official_body(image, into_any)?)
        .last()
        .ok_or("official slider converter wrapper absent")?;
    let frame_drop = targets_with(
        image,
        calls(&official_body(image, wrapper)?),
        |c| {
            all(
                c,
                &[
                    "cmp dword ptr [rcx+10h],2",
                    "lea rcx,[rax+10h]",
                    "lea rcx,[rax+3A0h]",
                ],
            )
        },
        "official slider owning frame drop",
    )?;

    let wrapper_code = official_body(image, wrapper)?;
    let element_vtable = one(
        wrapper_code
            .iter()
            .filter(|line| line.text.starts_with("lea rax,"))
            .filter_map(|line| line.target)
            .filter(|target| {
                image.read_usize(*target + 8) == Some(0x768)
                    && image.read_usize(*target + 16) == Some(8)
                    && image.read_usize(*target).is_some_and(|entry| {
                        lines(image, entry).is_some_and(|body| {
                            calls(&body).contains(&frame_drop) && all(&body, &["add rcx,6F0h"])
                        })
                    })
            })
            .collect(),
        "official Slider AnyElement drop publication",
    )?;
    if !wrapper_code
        .iter()
        .any(|line| line.target == Some(element_vtable))
    {
        return Err("official Slider element vtable not published".into());
    }
    let widget_drop = targets_with(
        image,
        calls(&official_body(image, frame_drop)?),
        |c| {
            all(
                c,
                &[
                    "add rcx,300h",
                    "lea rcx,[rax+328h]",
                    "lea rcx,[rax+330h]",
                    "mov rax,[rsi+368h]",
                    "mov rax,[rsi+370h]",
                    "mov rdx,[rax+8]",
                    "mov r8,[rax+10h]",
                ],
            )
        },
        "official Slider owned widget drop",
    )?;
    let props_drop = targets_with(
        image,
        calls(&official_body(image, widget_drop)?),
        |c| {
            all(
                c,
                &[
                    "lea rcx,[rax+20h]",
                    "mov rcx,[rax+30h]",
                    "mov rax,[rax+28h]",
                    "add rsi,20h",
                    "movzx eax,byte ptr [rsi-8]",
                    "cmp al,0FFh",
                    "cmp al,19h",
                    "mov edx,8",
                    "mov r8d,20h",
                ],
            )
        },
        "official Slider Marker32 paired drop",
    )?;
    // A changed source stride or record access refuses before exposing the official metadata.
    let props = official_body(image, props_drop)?;
    let native_string_drop = one(
        calls(&props)
            .into_iter()
            .filter(|target| {
                calls(&props)
                    .iter()
                    .filter(|candidate| *candidate == target)
                    .count()
                    >= 4
                    && calls(&render_code).contains(target)
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        "official slider shared string drop pairing",
    )?;
    if !image.is_code(native_string_drop) {
        return Err("official slider native string drop invalid".into());
    }
    Ok(Official {
        new,
        into_any,
        size,
        entity_map_get,
        update_entity_dyn,
        app_entities: 0x28,
        new_entity_value: entity,
        state_new,
        state_insert,
        state_type_vtable,
        state_size: 24,
        update_mut,
        update_once,
        update_vtable,
        widget_drop,
        props_drop,
        markers_offset: 0x20,
        marker_size: 32,
        marker_value: 24,
        formatter_offset: 0x368,
        snap_offset: 0xf1,
        step_offset: 0xe8,
        menu: None,
    })
}

fn official_properties(image: &ReferenceScan<'_, '_>) -> Result<usize, String> {
    let core_source = source_functions(
        image,
        "external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/leyline/src\\slider.rs",
    );
    targets_with(
        image,
        core_source,
        |c| {
            all(
                c,
                &[
                    "movss xmm1,[rcx+0E0h]",
                    "movss xmm2,[rcx+0E4h]",
                    "movzx ebx,byte ptr [rcx+0F3h]",
                    "cmp byte ptr [rcx+0F1h],1",
                    "movss xmm3,[rcx+0E8h]",
                    "mov r8,[rcx+30h]",
                    "mov rdx,[rcx+28h]",
                ],
            )
        },
        "official slider snapping/continuous value properties",
    )
}

fn official_update(
    image: &ReferenceScan<'_, '_>,
    core_code: &[x86::Line],
    render: usize,
    state_type_vtable: usize,
) -> Result<(usize, usize, usize), String> {
    let mut updates = BTreeSet::new();
    for target in core_code.iter().filter_map(|l| l.target) {
        if image.read_usize(target) == Some(0)
            && image.read_usize(target + 8) == Some(24)
            && image.read_usize(target + 16) == Some(8)
        {
            if let Some(callback) = image.read_usize(target + 32) {
                if lines(image, callback).is_some_and(|c| {
                    all(
                        &c,
                        &[
                            "mov rdi,r9",
                            "mov rbx,rdx",
                            "mov rax,[r8+18h]",
                            "mov eax,[rbx]",
                            "and eax,1",
                            "movss xmm0,[rbx+rax*4+4]",
                            "mov dword ptr [rbx],0",
                            "movss [rbx+4],xmm6",
                            "mov rax,[rsi+10h]",
                            "mov byte ptr [rax],1",
                        ],
                    )
                }) {
                    updates.insert((target, callback));
                }
            }
        }
    }
    let (update_vtable, update_mut) = one(
        updates.into_iter().collect(),
        "official typed SliderState update",
    )?;
    let update_once = image
        .read_usize(update_vtable + 24)
        .ok_or("official update once missing")?;
    let once = x86::disasm(
        image
            .read(update_once, 5)
            .ok_or("official update once unreadable")?,
        update_once,
        1,
    );
    if once
        .first()
        .is_none_or(|line| !line.text.starts_with("jmp ") || line.target != Some(update_mut))
    {
        return Err("official SliderState once forwarding changed".into());
    }
    if image
        .read(update_mut, OFFICIAL_UPDATE_HEAD_BYTES)
        .is_none_or(|b| OFFICIAL_UPDATE_HEAD.find_in(b).first() != Some(&0))
    {
        return Err("official SliderState update entry changed".into());
    }
    let state_type = image
        .read_usize(state_type_vtable + 24)
        .ok_or("official state type getter absent")?;
    let type_getter = x86::disasm(
        image
            .read(state_type, 14)
            .ok_or("official state type getter unreadable")?,
        state_type,
        4,
    );
    let type_id = one(
        type_getter
            .iter()
            .filter(|l| l.text.starts_with("movups xmm0,["))
            .filter_map(|l| l.target)
            .collect(),
        "official SliderState type id",
    )?;
    if !all(&type_getter, &["mov rax,rcx", "movups [rcx],xmm0", "ret"]) {
        return Err("official SliderState type getter changed".into());
    }
    for function in [render, update_mut] {
        let body = official_body(image, function)?;
        let matches = body
            .iter()
            .filter(|line| line.text.starts_with("pcmpeqb xmm0,["))
            .filter_map(|line| line.target)
            .filter(|target| image.read(*target, 16) == image.read(type_id, 16))
            .count();
        if matches != 1 {
            return Err("official SliderState typed getter/update identity differs".into());
        }
    }
    Ok((update_vtable, update_mut, update_once))
}

fn keyboard_tables(
    image: &ReferenceScan<'_, '_>,
    full: usize,
    alternate: usize,
) -> Result<(), String> {
    let keys: [(&[u8], usize); 8] = [
        (b"ArrowLeft", 0),
        (b"ArrowDown", 0),
        (b"ArrowRight", 1),
        (b"ArrowUp", 1),
        (b"PageDown", 2),
        (b"PageUp", 3),
        (b"Home", 4),
        (b"End", 5),
    ];
    for (table, rows) in [(full, &keys[..]), (alternate, &[keys[0], keys[2]][..])] {
        for (index, (key, action)) in rows.iter().enumerate() {
            let row = table + index * 24;
            let pointer = image
                .read_usize(row)
                .ok_or("official Slider key row unreadable")?;
            if image.read_usize(row + 8) != Some(key.len())
                || image.read(pointer, key.len()) != Some(*key)
                || image.read_usize(row + 16) != Some(*action)
            {
                return Err("official Slider key/action mapping changed".into());
            }
        }
    }
    Ok(())
}

fn keyboard_type(
    image: &ReferenceScan<'_, '_>,
    message_vtable: usize,
    core: &[x86::Line],
) -> Result<usize, String> {
    if image.read_usize(message_vtable) != Some(0)
        || image.read_usize(message_vtable + 8) != Some(20)
        || image.read_usize(message_vtable + 16) != Some(4)
    {
        return Err("official Slider key message type layout changed".into());
    }
    let getter = image
        .read_usize(message_vtable + 24)
        .ok_or("official Slider key type getter")?;
    let getter = x86::disasm(
        image
            .read(getter, 14)
            .ok_or("official Slider key type body")?,
        getter,
        4,
    );
    if !starts(&getter, &["mov rax,rcx"]) || !all(&getter, &["movups [rcx],xmm0", "ret"]) {
        return Err("official Slider key type getter changed".into());
    }
    let key_type = one(
        getter
            .iter()
            .filter(|l| l.text.starts_with("movups xmm0,["))
            .filter_map(|l| l.target)
            .collect(),
        "official Slider key TypeId",
    )?;
    let core_type = core
        .iter()
        .find(|l| l.text.starts_with("pcmpeqb xmm0,["))
        .and_then(|l| l.target)
        .ok_or("official Slider core message TypeId")?;
    if image.read(key_type, 16).is_none() || image.read(key_type, 16) != image.read(core_type, 16) {
        return Err("official Slider keyboard/core message identity differs".into());
    }
    Ok(key_type)
}

/// Validate the hosted control's own key messages and their reducer-to-observer route. This
/// publishes no callback or alternate setter. Returned addresses are offline refusal witnesses.
pub(crate) fn official_keyboard_source(
    image: &ReferenceScan<'_, '_>,
    render: &[x86::Line],
    core: &[x86::Line],
    update_vtable: usize,
    update_entity_dyn: usize,
) -> Result<[usize; 4], String> {
    let view = targets_with(
        image,
        calls(render),
        |c| {
            all(
                c,
                &[
                    "lea rax,[r12+r12*2]",
                    "mov rbx,[r15+rax*8]",
                    "mov r14,[r15+rax*8+8]",
                    "movzx esi,byte ptr [r15+rax*8+10h]",
                    "mov [r9+11h],sil",
                    "mov edi,2",
                    "mov eax,8",
                    "cmove rdi,rax",
                ],
            )
        },
        "official Slider keyboard view",
    )?;
    let view = official_body(image, view)?;
    let selection = one(
        view.windows(5)
            .filter(|c| {
                c[0].text.starts_with("lea rax,[")
                    && c[1].text.starts_with("lea r15,[")
                    && c[2].text == "mov [rbp+3FEh],cl"
                    && c[3].text == "test cl,cl"
                    && c[4].text == "cmovne r15,rax"
            })
            .collect(),
        "official Slider key table selection",
    )?;
    let full = selection[1]
        .target
        .ok_or("official Slider key table missing")?;
    let alternate = selection[0]
        .target
        .ok_or("official Slider alternate key table missing")?;
    keyboard_tables(image, full, alternate)?;
    let action = view
        .iter()
        .position(|l| l.text == "mov [r9+11h],sil")
        .ok_or("official Slider key action copy missing")?;
    let tag = action
        .checked_sub(1)
        .and_then(|i| view.get(i))
        .filter(|l| l.text == "mov byte ptr [r9+10h],2")
        .ok_or("official Slider key message tag changed")?;
    if action < 3
        || !all(
            &view[action - 3..action],
            &["mov qword ptr [r9],1", "mov qword ptr [r9+8],1"],
        )
        || view
            .get(action + 1)
            .is_none_or(|l| l.text != "mov [rsp+20h],r13")
    {
        return Err("official Slider owned key payload changed".into());
    }
    let message_vtable = one(
        view[..action]
            .iter()
            .rev()
            .take(32)
            .filter(|l| l.text.starts_with("lea r13,["))
            .filter_map(|l| l.target)
            .collect(),
        "official Slider key message type publication",
    )?;
    let key_type = keyboard_type(image, message_vtable, core)?;
    let register = view
        .get(action + 5)
        .filter(|l| l.text.starts_with("call "))
        .and_then(|l| l.target)
        .ok_or("official Slider key registration call changed")?;
    if !all(
        &official_body(image, register)?,
        &[
            "lea rcx,[rdi+rdi*4]",
            "mov [rax+rcx*8+18h],rdx",
            "mov [rax+rcx*8+20h],rsi",
            "mov [rbx+40h],rdi",
        ],
    ) {
        return Err("official Slider typed key registration changed".into());
    }

    let mut reducers = Vec::new();
    for (index, line) in core.iter().enumerate() {
        let Some(table) = line.target.filter(|_| line.text.starts_with("lea rax,[")) else {
            continue;
        };
        if image.read_usize(table) != Some(0)
            || image.read_usize(table + 8) != Some(24)
            || image.read_usize(table + 16) != Some(8)
        {
            continue;
        }
        let Some(callback) = image.read_usize(table + 32) else {
            continue;
        };
        let Some(code) = lines(image, callback) else {
            continue;
        };
        if all(
            &code,
            &[
                "movzx r15d,byte ptr [rsi]",
                "mov [rbp-24h],r15b",
                "mov r14d,eax",
                "movaps xmm6,xmm0",
                "mov [rax],r14d",
                "movss [rax+4],xmm6",
            ],
        ) {
            reducers.push((index, code));
        }
    }
    let (reducer_index, reducer_callback) = one(reducers, "official Slider typed key reducer")?;
    let reducer_call = one(
        reducer_callback
            .windows(6)
            .filter(|c| {
                c[0].text == "lea rdx,[rbp-24h]"
                    && c[1].text == "mov rcx,rdi"
                    && c[2].text == "mov r8,r14"
                    && c[3].text.starts_with("call ")
                    && c[4].text == "nop"
                    && c[5].text == "mov r14d,eax"
            })
            .filter_map(|c| c[3].target)
            .collect(),
        "official Slider key reducer call",
    )?;
    let reducer = official_body(image, reducer_call)?;
    let dispatch = one(
        reducer
            .windows(7)
            .filter(|c| {
                c[0].text == "lea r9d,[rax-1]"
                    && c[1].text == "cmp r9d,4"
                    && c[3].text.starts_with("lea r10,[")
                    && c[4].text == "movsxd r9,[r10+r9*4]"
                    && c[5].text == "add r9,r10"
                    && c[6].text == "jmp r9"
            })
            .filter_map(|c| c[3].target)
            .collect(),
        "official Slider message dispatch",
    )?;
    let jump = |table: usize, index: usize| -> Result<usize, String> {
        let bytes: [u8; 4] = image
            .read(table + index * 4, 4)
            .and_then(|b| b.try_into().ok())
            .ok_or("official Slider key branch unreadable")?;
        table
            .checked_add_signed(i32::from_le_bytes(bytes) as isize)
            .ok_or_else(|| "official Slider key branch overflow".into())
    };
    let key_entry = jump(dispatch, 1)?; // Native message tag2, not a guessed second publisher.
    let at = reducer
        .iter()
        .position(|l| l.addr == key_entry)
        .ok_or("official Slider keyboard dispatch target")?;
    let key_body = reducer
        .get(at..at + 2)
        .ok_or("official Slider keyboard gate")?;
    if key_body[0].text != "cmp byte ptr [r8+0EEh],0" || !key_body[1].text.starts_with("je ") {
        return Err("official Slider keyboard disabled gate changed".into());
    }
    let key_entry = key_body[1]
        .target
        .ok_or("official Slider keyboard branch absent")?;
    let at = reducer
        .iter()
        .position(|l| l.addr == key_entry)
        .ok_or("official Slider keyboard action entry")?;
    if !starts(&reducer[at..], &["test al,al"])
        || reducer
            .get(at + 2)
            .is_none_or(|l| l.text != "movzx esi,byte ptr [rdx+1]")
    {
        return Err("official Slider keyboard action decode changed".into());
    }
    let action_table = one(
        reducer
            .windows(5)
            .filter(|c| {
                c[0].text == "mov eax,esi"
                    && c[1].text.starts_with("lea rcx,[")
                    && c[2].text == "movsxd rax,[rcx+rax*4]"
                    && c[3].text == "add rax,rcx"
                    && c[4].text == "jmp rax"
            })
            .filter_map(|c| c[1].target)
            .collect(),
        "official Slider key action branches",
    )?;
    let branches: [&[&str]; 6] = [
        &["movaps xmm0,xmm9", "subss xmm0,xmm7"],
        &["movaps xmm0,xmm9", "addss xmm0,xmm7"],
        &["movaps xmm1,xmm9", "subss xmm1,xmm0", "movaps xmm0,xmm1"],
        &["addss xmm0,xmm9"],
        &["movaps xmm0,xmm8"],
        &["movaps xmm0,xmm6"],
    ];
    let mut normalized = None;
    for (index, expected) in branches.iter().enumerate() {
        let branch = jump(action_table, index)?;
        let at = reducer
            .iter()
            .position(|l| l.addr == branch)
            .ok_or("official Slider key action target")?;
        if !starts(&reducer[at..], expected) {
            return Err("official Slider key adjustment/min/max changed".into());
        }
        let next = reducer
            .get(at + expected.len())
            .ok_or("official Slider key normalization")?;
        let target = if index == 5 {
            next.addr
        } else {
            next.target
                .filter(|_| next.text.starts_with("jmp "))
                .ok_or("official Slider key normalization branch changed")?
        };
        if normalized.is_some_and(|previous| previous != target) {
            return Err("official Slider keyboard normalization routes differ".into());
        }
        normalized = Some(target);
    }
    let at = reducer
        .iter()
        .position(|l| Some(l.addr) == normalized)
        .ok_or("official Slider key normalization entry")?;
    let normalizer = one(
        core.windows(5)
            .filter(|c| {
                starts(
                    c,
                    &[
                        "movss xmm1,[rbp+90h]",
                        "movss xmm2,[rbp+94h]",
                        "movss xmm3,[rbp+98h]",
                        "movaps xmm0,xmm7",
                    ],
                )
            })
            .filter_map(|c| c[4].target)
            .collect(),
        "official Slider shared key normalizer",
    )?;
    if !starts(
        &reducer[at..],
        &["movaps xmm1,xmm8", "movaps xmm2,xmm6", "movaps xmm3,xmm7"],
    ) || reducer.get(at + 3).and_then(|l| l.target) != Some(normalizer)
        || !reducer
            .windows(4)
            .any(|c| starts(c, &["movzx ecx,sil", "mov eax,2", "sub eax,ecx"]))
    {
        return Err("official Slider keyboard changed/unchanged phase changed".into());
    }
    let publication = core
        .iter()
        .position(|l| l.target == Some(update_vtable))
        .ok_or("official Slider canonical keyboard update publication")?;
    for index in [reducer_index, publication] {
        if core[index..]
            .iter()
            .take(14)
            .find(|l| l.text.starts_with("call "))
            .and_then(|l| l.target)
            != Some(update_entity_dyn)
        {
            return Err("official Slider keyboard reducer/update service differs".into());
        }
    }
    if reducer_index >= publication
        || !all(
            &core[reducer_index..publication],
            &[
                "mov r13d,[rbp+110h]",
                "cmp r13d,2",
                "movss xmm6,[rbp+114h]",
                "movss [rbp+110h],xmm6",
                "mov [rbp+126h],r13b",
            ],
        )
    {
        return Err("official Slider keyboard phase/value does not reach canonical update".into());
    }
    Ok([
        full,
        tag.addr + tag.len - 1,
        key_type,
        core[publication].addr,
    ])
}

// Rust emitted three identical App::new_entity monomorphizations. This is an
// equivalence class only after COMPLETE decoded bodies match: native direct-call
// and RIP data targets remain exact; only internal branch labels are rebased.
// This does not select between different constructors by address or by a short prefix.
fn equivalent_entity_constructor(
    image: &ReferenceScan<'_, '_>,
    candidates: Vec<usize>,
) -> Result<usize, String> {
    fn graph(image: &ReferenceScan<'_, '_>, address: usize) -> Option<Vec<(usize, String)>> {
        let (_, end) = image.function_bounds(address)?;
        let code = lines(image, address)?;
        code.into_iter()
            .map(|line| {
                let text = if line
                    .target
                    .is_some_and(|target| (address..end).contains(&target))
                {
                    format!(
                        "{} internal+{:x}",
                        line.text.split_whitespace().next().unwrap_or(""),
                        line.target.unwrap() - address
                    )
                } else if line.text.starts_with("movups xmm0,[") && line.target.is_some() {
                    format!(
                        "movups xmm0,constant16={:x?}",
                        image.read(line.target.unwrap(), 16)?
                    )
                } else {
                    line.text
                };
                Some((line.len, text))
            })
            .collect()
    }
    let selected = *candidates
        .first()
        .ok_or("official entity constructor absent")?;
    let expected = graph(image, selected).ok_or("official entity constructor graph unavailable")?;
    if candidates
        .iter()
        .any(|candidate| graph(image, *candidate).as_ref() != Some(&expected))
    {
        return Err("official entity constructor candidates differ".into());
    }
    Ok(selected)
}
