//! File-derived official native settings-sidebar metadata. This is a separate profile:
//! it never makes the legacy extension-page adapter eligible on an official image.
//!
//! The official renderer transfers its Vec and final frame through indirect native
//! service slots. Publication is followed independently from the nullable getter
//! through the Once record move to the registered consumer and frame methods.
//! Selected-child geometry is checked through its bounds-checked native lookup.
//! Runtime eligibility additionally requires the independent entity/callback bridge
//! and correct integration of native selected wrappers and inserted row ownership.
#[path = "sidebar_official_locators/wrapped.rs"]
mod wrapped;
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use iced_x86::{Decoder, DecoderOptions, Mnemonic, Register};
use phoenix_hook::{
    image::Image,
    x86::{self, Abi, Line},
};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndirectBoundary {
    pub call: usize,
    pub dispatch_pointer: usize,
    pub method_offset: usize,
}

/// File-proven publication of the methods used by the two indirect boundaries.
/// This does not read or invoke a live native function-pointer table.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServicePublication {
    pub getter: usize,
    pub parent_getter: Option<usize>,
    pub root_getter: usize,
    pub root_record: usize,
    pub record_bytes: usize,
    pub table_offset: usize,
    pub publisher: usize,
    pub registration: usize,
    pub once_copy: usize,
    pub construct: usize,
    pub construct_publication_store: usize,
    pub frame: usize,
    pub frame_publication_store: usize,
    pub convert_vec: usize,
    pub convert_item: usize,
    pub converted_pair_vtable: usize,
    pub converted_pair_drop: usize,
    pub frame_inner: usize,
    pub frame_source_location: usize,
}

/// A borrowed 24-byte selection record reaches native child-rectangle lookup.
/// Rebase native tag/index while preserving the page/mode. A virtual Some record
/// must initialize the native mode explicitly (see NativeComparison).
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionGeometry {
    pub metadata_bytes: usize,
    pub present_offset: usize,
    pub index_offset: usize,
    pub page_offset: usize,
    pub mode_offset: usize,
    pub some_tag: usize,
    pub none_tag: usize,
    pub metadata_argument: usize,
    pub items_vec_argument: usize,
    pub constructor_arguments: usize,
    pub frame_arguments: usize,
    pub row_selected_offset: usize,
    pub row_disabled_offset: usize,
    pub normalize_page_call: usize,
    pub normalize_page: usize,
    pub selected_index_store: usize,
    pub layout_builder: usize,
    pub layout_vtable: usize,
    pub layout_callback: usize,
    pub selected_layout: usize,
    pub rectangle_lookup: usize,
    pub rectangle_index_guard: usize,
}

/// A transient comparison marker, never a native page enum or Self-field value.
/// It reaches only local equality predicates before an independently proven reuse.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeComparison {
    pub call: usize,
    pub result_store: usize,
    pub stack_offset: isize,
    pub comparisons: [usize; 9],
    pub xor_read: Option<usize>,
    pub possible_overwrite: Option<usize>,
    pub definite_overwrite: usize,
    pub marker: u8,
    /// Creating Some virtual selection makes the native None payload relevant:
    /// initialize this mode explicitly rather than preserving uninitialized bytes.
    pub virtual_selection_mode: u8,
}

mod byte_template {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &[u8; 0xa8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 0xa8], D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        bytes
            .try_into()
            .map_err(|_: Vec<u8>| serde::de::Error::custom("template requires 168 bytes"))
    }
}

/// Fully initialized native ordinary-row defaults; mandatory bindings are named
/// separately. The template is not a live Item until ID, label, callback pair and
/// icon are bound. No capture is copied and no runtime allocation/cast occurs here.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrdinaryRow {
    pub bytes: usize,
    pub alignment: usize,
    pub tag: u32,
    #[serde(with = "byte_template")]
    pub template: [u8; 0xa8],
    pub static_string_tag: u8,
    pub id_offset: usize,
    pub label_offset: usize,
    pub optional_string_offset: usize,
    pub optional_string_none: u8,
    pub callback_data_offset: usize,
    pub callback_vtable_offset: usize,
    pub nullable_pair_offsets: [usize; 2],
    pub optional_element_offset: usize,
    pub icon_offset: usize,
    pub selected_offset: usize,
    pub disabled_offset: usize,
    pub string_drop: usize,
    /// When the drop is inlined this is the shared last-owner release, after the tag and count guards.
    pub string_payload_drop: Option<usize>,
    pub optional_string_drop: usize,
    pub optional_element_drop: usize,
    pub callback_drop: usize,
}

/// Native header input takes a localized-label descriptor; the resulting
/// Item owns only a SharedString. Build that payload through `plain_text` and
/// move its 24-byte result into `label_offset`, without fabricating a descriptor.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderDivider {
    #[serde(with = "byte_template")]
    pub header_template: [u8; 0xa8],
    #[serde(with = "byte_template")]
    pub divider_template: [u8; 0xa8],
    pub label_offset: usize,
    pub label_bytes: usize,
    /// Same accepted static string representation/drop as ordinary ID/label fields.
    pub static_string_tag: u8,
    pub header_tag: u32,
    pub alternate_header_tag: u32,
    pub divider_tag: u32,
    pub localized_label_bytes: usize,
    pub localized_label_converter: usize,
    pub plain_text: usize,
    pub string_drop: usize,
    pub header_drop_entry: usize,
    pub divider_convert_entry: usize,
}

/// Official sidebar is a five-argument render: (sret, HostState, auxiliary,
/// Window, Context<HostState>). Auxiliary is SidebarView+32, never Window/App.
/// Context is App followed by a retained WeakEntity32. Service boundaries retain
/// their separate seven/ten-argument ABIs; no legacy sixth render arg is inferred.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenderAbi {
    pub arguments: usize,
    pub return_bytes: usize,
    pub auxiliary_argument: usize,
    pub window_argument: usize,
    pub context_argument: usize,
    pub context_bytes: usize,
    pub context_app_offset: usize,
    pub context_weak_offset: usize,
    pub parent: usize,
    pub call: usize,
    pub context_builder: usize,
    pub parent_vtable: usize,
    pub entity_wrapper: usize,
    pub view_update: usize,
    pub view_entry: usize,
    pub view_factory: usize,
    pub view_invoke: usize,
    pub view_source_location: usize,
    pub view_window_scope: usize,
    pub auxiliary_view_offset: usize,
    pub construct_window_argument: usize,
    pub construct_app_argument: usize,
    pub frame_window_argument: usize,
    pub frame_app_argument: usize,
    pub fifth_argument_load: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sidebar {
    pub render: usize,
    pub source_location: usize,
    pub group_table: usize,
    pub header_call: usize,
    pub header: usize,
    pub row_call: usize,
    pub row: usize,
    /// Only one insertion ABI is available. The inline variant grows a full Vec first.
    pub push: usize,
    pub grow: Option<usize>,
    pub item_size: usize,
    pub item_drop: usize,
    pub vec_drop: usize,
    pub compound_child_offset: usize,
    pub callback_vtable: usize,
    pub callback: usize,
    pub callback_bytes: usize,
    pub callback_page_offset: usize,
    pub callback_weak_entity_offset: usize,
    pub row_navigation: usize,
    pub page_setter: usize,
    pub page_offset: usize,
    pub page_setter_store: usize,
    /// Two owned native Vecs are transferred to this boundary. The Items are the
    /// second Vec (on the caller's stack), not the legacy fourth argument.
    pub construct: IndirectBoundary,
    /// The caller supplies borrowed selection metadata as its eighth argument.
    pub frame: IndirectBoundary,
    pub publication: ServicePublication,
    pub geometry: SelectionGeometry,
    pub native_comparison: NativeComparison,
    pub ordinary_row: OrdinaryRow,
    pub header_divider: HeaderDivider,
    pub render_abi: RenderAbi,
    pub selection_index_offset: usize,
    pub selection_page_offset: usize,
}

impl Sidebar {
    /// `locate_scanned` has validated publication, both service ABIs and selected
    /// child geometry. This is readiness of that capability only: it does not
    /// authorize runtime installation without the independent callback/entity
    /// bridge or prove selected tag-4/tag-5 wrapper integration in the native UI.
    pub fn require_consumer_implementation(&self) -> Result<(), String> {
        Ok(())
    }
}

fn body(image: &Image<'_>, at: usize) -> Result<Vec<Line>, String> {
    let (a, b) = image
        .function_bounds(at)
        .ok_or("official sidebar unwind ownership missing")?;
    Ok(x86::disasm(
        image
            .read(a, b - a)
            .ok_or("official sidebar body unmapped")?,
        a,
        usize::MAX,
    ))
}
fn has(lines: &[Line], text: &str) -> bool {
    lines.iter().any(|l| l.text == text)
}
fn need(lines: &[Line], wanted: &[&str], label: &str) -> Result<(), String> {
    for wanted in wanted {
        if !has(lines, wanted) {
            return Err(format!("official sidebar {label}: {wanted}"));
        }
    }
    Ok(())
}
fn calls(lines: &[Line]) -> Vec<(usize, usize)> {
    lines
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target.map(|t| (l.addr, t)))
        .collect()
}
fn one<T: Copy>(values: &[T], label: &str) -> Result<T, String> {
    match values {
        [v] => Ok(*v),
        _ => Err(format!(
            "official sidebar {label}: {} candidates",
            values.len()
        )),
    }
}
fn hex(text: &str) -> Option<usize> {
    usize::from_str_radix(text.trim_end_matches('h'), 16).ok()
}
fn displacement(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    hex(text.strip_prefix(prefix)?.strip_suffix(suffix)?)
}
fn stack(text: &str) -> Option<isize> {
    let text = text.strip_prefix("[rbp")?.strip_suffix(']')?;
    if text.is_empty() {
        return Some(0);
    }
    if let Some(value) = text.strip_prefix('+') {
        Some(hex(value)? as isize)
    } else {
        Some(-(hex(text.strip_prefix('-')?)? as isize))
    }
}
fn stack_text(slot: isize) -> String {
    let intel_hex = |value: isize| {
        let digits = format!("{value:X}");
        if digits
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic())
        {
            format!("0{digits}")
        } else {
            digits
        }
    };
    if slot == 0 {
        "[rbp]".into()
    } else if slot < 0 {
        format!("[rbp-{}h]", intel_hex(-slot))
    } else {
        format!("[rbp+{}h]", intel_hex(slot))
    }
}
fn source_location(image: &Image<'_>, lines: &[Line]) -> Result<usize, String> {
    source_for(
        image,
        lines,
        "discord-desktop-user-settings/src/nav/settings/user/host/sidebar.rs",
    )
}
fn source_for(image: &Image<'_>, lines: &[Line], suffix: &str) -> Result<usize, String> {
    let mut found = Vec::new();
    for line in lines.iter().filter(|l| l.text.starts_with("lea ")) {
        let Some(location) = line.target else {
            continue;
        };
        let Some((path, len)) = image
            .read_usize(location)
            .zip(image.read_usize(location + 8))
        else {
            continue;
        };
        if !(64..=1024).contains(&len) {
            continue;
        }
        let Some(path) = image
            .read(path, len)
            .and_then(|b| std::str::from_utf8(b).ok())
        else {
            continue;
        };
        if path.replace('\\', "/").ends_with(suffix)
            && image
                .read_u32(location + 16)
                .is_some_and(|v| (1..=10000).contains(&v))
            && image
                .read_u32(location + 20)
                .is_some_and(|v| (1..=1000).contains(&v))
        {
            found.push(location);
        }
    }
    found.sort_unstable();
    found.dedup();
    // One renderer legitimately references several lines of the same source file.
    // Each accepted record independently passed the exact crate/path check above.
    found
        .first()
        .copied()
        .ok_or_else(|| "official sidebar source Location absent".into())
}
fn table(image: &Image<'_>, at: usize) -> bool {
    const KEYS: [&[u8]; 6] = [
        b"USER_SETTINGS_USER_SECTION",
        b"BILLING",
        b"USER_SETTINGS_EXPERIENCE_SECTION",
        b"USER_SETTINGS_GAMES_AND_APPS_SECTION",
        b"USER_SETTINGS_STAFF_ONLY_SECTION",
        b"USER_SETTINGS_UTILITY_SECTION",
    ];
    let mut pages = Vec::new();
    for (group, key) in KEYS.iter().enumerate() {
        let at = at + group * 0x40;
        if !matches!(image.read_usize(at), Some(0 | 1))
            || image.read_usize(at + 16) != Some(key.len())
            || image
                .read_usize(at + 8)
                .and_then(|p| image.read(p, key.len()))
                != Some(*key)
        {
            return false;
        }
        let Some((pointer, count)) = image.read_usize(at + 0x30).zip(image.read_usize(at + 0x38))
        else {
            return false;
        };
        if !(1..=32).contains(&count) {
            return false;
        }
        let Some(group_pages) = image.read(pointer, count) else {
            return false;
        };
        if group_pages.iter().any(|p| *p >= 64 || pages.contains(p)) {
            return false;
        }
        pages.extend_from_slice(group_pages);
    }
    true
}

fn ownership(image: &ReferenceScan<'_, '_>, render: &[Line]) -> Result<(usize, usize), String> {
    let mut found = Vec::new();
    for (_, vec_drop) in calls(render) {
        let Ok(wrapper) = body(image, vec_drop) else {
            continue;
        };
        let children = calls(&wrapper);
        if children.len() != 1 || !has(&wrapper, "mov [rbp-10h],rcx") {
            continue;
        }
        let Ok(loop_body) = body(image, children[0].1) else {
            continue;
        };
        if !has(&loop_body, "lea rsi,[rcx+0A8h]") {
            continue;
        }
        let drop = one(&calls(&loop_body), "Item destructor child")?.1;
        let drop_body = body(image, drop)?;
        need(
            &drop_body,
            &[
                "lea rcx,[rax+20h]",
                "lea rcx,[rax+70h]",
                "lea rcx,[rax+38h]",
                "add rcx,50h",
                "sub ecx,2",
                "cmp eax,4",
            ],
            "Item ownership",
        )?;
        let dispatch = one(
            &drop_body
                .iter()
                .filter_map(|l| {
                    l.text
                        .starts_with("lea rcx,[")
                        .then_some(l.target)
                        .flatten()
                })
                .collect::<Vec<_>>(),
            "Item drop dispatch",
        )?;
        let delta = i32::from_le_bytes(
            image
                .read(dispatch + 12, 4)
                .ok_or("compound dispatch unmapped")?
                .try_into()
                .unwrap(),
        );
        let branch = dispatch.wrapping_add_signed(delta as isize);
        let at = drop_body
            .iter()
            .position(|l| l.addr == branch)
            .ok_or("compound dispatch is not an instruction")?;
        let child_drop = drop_body[at..]
            .windows(2)
            .find_map(|p| {
                (p[0].text == "lea rcx,[rax+50h]" && p[1].text.starts_with("call "))
                    .then_some(p[1].target)
                    .flatten()
            })
            .ok_or("compound child drop absent")?;
        let boxed = body(image, child_drop)?;
        if !has(&boxed, "mov rcx,[rcx]")
            || calls(&boxed).iter().map(|(_, t)| *t).collect::<Vec<_>>() != [drop]
        {
            return Err("official sidebar recursive Item ownership changed".into());
        }
        let free = boxed
            .last()
            .filter(|l| l.text.starts_with("jmp "))
            .and_then(|l| l.target)
            .ok_or("compound deallocator absent")?;
        let free_body = x86::disasm(
            image
                .read(free, 24)
                .ok_or("compound deallocator unmapped")?,
            free,
            4,
        );
        need(
            &free_body,
            &["mov rcx,[rcx]", "mov edx,0A8h", "mov r8d,8"],
            "compound allocation",
        )?;
        found.push((vec_drop, drop));
    }
    found.sort_unstable();
    found.dedup();
    one(&found, "owned Item Vec destructor")
}

fn callback_tables(image: &Image<'_>, function: usize, bytes: usize) -> Vec<usize> {
    let mut found = image
        .find_bytes(&function.to_le_bytes())
        .into_iter()
        .filter_map(|slot| {
            let table = slot.checked_sub(32)?;
            (image.read_usize(table + 8) == Some(bytes) && image.read_usize(table + 16) == Some(8))
                .then_some(table)
        })
        .collect::<Vec<_>>();
    found.sort_unstable();
    found.dedup();
    found
}

fn render_abi(
    image: &ReferenceScan<'_, '_>,
    render: usize,
    host_update: usize,
    publication: &ServicePublication,
) -> Result<RenderAbi, String> {
    let code = body(image, render)?;
    let wrapped = publication.parent_getter.is_none();
    let frame = one(
        &code
            .iter()
            .take(20)
            .filter_map(|l| displacement(&l.text, "mov eax,", ""))
            .collect::<Vec<_>>(),
        "render frame allocation",
    )?;
    let fifth_offset = frame
        .checked_add(8 * 8 + 0x28)
        .and_then(|n| n.checked_sub(0x80))
        .ok_or("render fifth-argument frame overflow")?;
    if wrapped {
        wrapped::render_frame(&code, fifth_offset)?;
    } else {
        need(
            &code,
            &[
                "lea rbp,[rsp+80h]",
                "sub rsp,rax",
                "mov rdi,r9",
                "mov [rbp+1950h],r8",
                "mov [rbp+1958h],rdx",
                "mov [rbp+1838h],rcx",
                &format!("mov r15,{}", stack_text(fifth_offset as isize)),
                "mov rbx,[r15]",
                "mov [rbp+1960h],rdi",
                "mov [rbp+19A0h],rbx",
                "mov rax,[rbp+1838h]",
            ],
            "official five-argument render frame",
        )?;
    }
    let fifth_loads = code
        .iter()
        .filter(|l| {
            l.text
                == format!(
                    "mov {},{}",
                    if wrapped { "r13" } else { "r15" },
                    stack_text(fifth_offset as isize)
                )
        })
        .map(|l| l.addr)
        .collect::<Vec<_>>();
    let fifth_argument_load = *fifth_loads.first().ok_or("fifth Context load absent")?;
    for line in &code {
        let instruction = Decoder::with_ip(
            64,
            image
                .read(line.addr, line.len)
                .ok_or("render instruction unmapped")?,
            line.addr as u64,
            DecoderOptions::NONE,
        )
        .decode();
        if instruction.memory_base() == Register::RBP
            && instruction.memory_displacement64() < i64::MAX as u64
        {
            let start = instruction.memory_displacement64() as usize;
            if start >= fifth_offset
                && (start != fifth_offset
                    || instruction.memory_size().size() != 8
                    || !line
                        .text
                        .strip_prefix("mov ")
                        .and_then(|s| s.split_once(','))
                        .is_some_and(|(_, source)| source == stack_text(fifth_offset as isize)))
            {
                return Err(format!(
                    "official renderer reads an unproved sixth-or-later argument: {}",
                    line.text
                ));
            }
        }
    }
    let callers = image
        .code_refs(render..render + 1)
        .into_iter()
        .filter(|r| r.line.text.starts_with("call "))
        .map(|r| (r.function, r.line.addr))
        .collect::<Vec<_>>();
    let (parent, call) = one(&callers, "sole official render invocation")?;
    let p = body(image, parent)?;
    let type_witness = |lines: &[Line]| -> Result<[u8; 16], String> {
        let pointer = one(
            &lines
                .iter()
                .filter(|l| l.text.starts_with("pcmpeqb xmm0,["))
                .filter_map(|l| l.target)
                .collect::<Vec<_>>(),
            "render HostState type identity",
        )?;
        Ok(image
            .read(pointer, 16)
            .ok_or("render HostState TypeId unmapped")?
            .try_into()
            .unwrap())
    };
    if type_witness(&p)? != type_witness(&body(image, host_update)?)? {
        return Err("render Context does not have the native settings row HostState type".into());
    }
    need(
        &p,
        &[
            "mov rax,[rcx]",
            "mov rbx,[rax]",
            "mov r14,[rax+8]",
            if wrapped {
                "mov qword ptr [rax],0"
            } else {
                "and qword ptr [rax],0"
            },
            "mov r15,r9",
            "mov rdi,rdx",
            "mov rsi,rcx",
            "mov rdx,[rsi+8]",
            "lea r13,[rbp-48h]",
            "mov rcx,r13",
            "mov [r13-8],r15",
            "mov [rsp+20h],r12",
            "lea rcx,[rbp-20h]",
            "mov rdx,rdi",
            "mov r8,rbx",
            "mov r9,r14",
        ],
        "HostState render capture and Context construction",
    )?;
    let call_at = p
        .iter()
        .position(|l| l.addr == call)
        .ok_or("render invocation vanished")?;
    need(
        &p[call_at.saturating_sub(6)..call_at],
        &[
            "mov [rsp+20h],r12",
            "lea rcx,[rbp-20h]",
            "mov rdx,rdi",
            "mov r8,rbx",
            "mov r9,r14",
        ],
        "five render arguments at invocation",
    )?;
    let context_builder = one(
        &p.windows(2)
            .filter_map(|w| {
                (w[0].text == "mov rcx,r13" && w[1].text.starts_with("call "))
                    .then_some(w[1].target)
                    .flatten()
            })
            .collect::<Vec<_>>(),
        "render retained weak Context builder",
    )?;
    need(
        &x86::disasm(
            image
                .read(context_builder, 0x2a)
                .ok_or("Context weak builder unmapped")?,
            context_builder,
            13,
        ),
        &[
            "movsd xmm0,[rdx]",
            "mov rax,[rdx+8]",
            "lock inc qword ptr [rax+8]",
            "movups xmm0,[rdx+10h]",
            "movups [rcx+10h],xmm0",
            "mov [rcx+8],rax",
            "mov rax,rcx",
            "ret",
        ],
        "retained 32-byte weak Context payload",
    )?;
    let parent_vtable = one(
        &callback_tables(image, parent, 0x18),
        "render update closure table",
    )?;
    let mut wrappers = Vec::new();
    for r in image.code_refs(parent_vtable..parent_vtable + 1) {
        let w = body(image, r.function)?;
        if has(&w, "add r15,20h") && has(&w, "mov [rbp+60h],r15") && has(&w, "mov [rbp+68h],rdi") {
            need(
                &w,
                &[
                    "mov r14,r9",
                    "mov rdi,r8",
                    "mov r15,rdx",
                    "mov r14,[r14]",
                    "mov [rsp+28h],rax",
                    "mov [rsp+20h],r12",
                    "mov rcx,r14",
                ],
                "SidebarView auxiliary/Window pair publication",
            )?;
            wrappers.push(r.function);
        }
    }
    let entity_wrapper = one(&wrappers, "SidebarView retained entity wrapper")?;
    let mut updates = Vec::new();
    for r in image.code_refs(entity_wrapper..entity_wrapper + 1) {
        if !r.line.text.starts_with("call ") {
            continue;
        }
        let w = body(image, r.function)?;
        if has(&w, "mov rbx,[rax]") && has(&w, "mov r8,rbx") && has(&w, "lea r9,[rbp-40h]") {
            need(
                &w,
                &[
                    "mov r14,r9",
                    "mov rdi,rdx",
                    "mov [r15-8],r14",
                    "mov rdx,rdi",
                ],
                "SidebarView Window capture and typed Context",
            )?;
            updates.push(r.function);
        }
    }
    let view_update = one(&updates, "native SidebarView render update")?;
    const SIDEBAR_VIEW: &[u8] =
        b"discord_desktop_user_settings::nav::settings::user::host::page_view::SidebarView";
    let mut entries = Vec::new();
    for table in callback_tables(image, view_update, 0x18) {
        for r in image.code_refs(table..table + 1) {
            let entry = body(image, r.function)?;
            if has(&entry, "mov rbx,r8")
                && has(&entry, "mov rsi,r9")
                && has(&entry, "mov [rcx],rbx")
            {
                if !entry
                    .iter()
                    .filter_map(|l| l.target)
                    .any(|p| image.read(p, SIDEBAR_VIEW.len()) == Some(SIDEBAR_VIEW))
                {
                    continue;
                }
                entries.push(r.function);
            }
        }
    }
    entries.sort_unstable();
    entries.dedup();
    let view_entry = one(&entries, "typed SidebarView native render entry")?;
    let mut factories = Vec::new();
    for r in image.code_refs(view_entry..view_entry + 1) {
        let f = body(image, r.function)?;
        if f.len() > 25 {
            continue;
        }
        need(
            &f,
            &[
                "mov rsi,rcx",
                "mov [rsi+20h],rax",
                "mov [rsi+28h],rax",
                "mov qword ptr [rsi+30h],50h",
                "mov rax,rsi",
            ],
            "native AnyView render-function publication",
        )?;
        if f.iter()
            .filter_map(|l| l.target)
            .any(|p| image.read(p, SIDEBAR_VIEW.len()) == Some(SIDEBAR_VIEW))
        {
            factories.push(r.function);
        }
    }
    let view_factory = one(&factories, "SidebarView AnyView factory")?;
    // Independent GPUI view.rs owner: the generic AnyView invocation uses its
    // published +20 render function and preserves Window/App registers R8/R9.
    let mut native_view_invocations = Vec::new();
    for anchor in image.find_bytes(b"gpui::view::AnyView") {
        for r in image.code_refs(anchor..anchor + 1) {
            let dispatcher = body(image, r.function)?;
            if !has(&dispatcher, "add rdi,340h") || !has(&dispatcher, "mov r9,rbx") {
                continue;
            }
            for table in dispatcher
                .iter()
                .filter(|l| l.text.starts_with("lea rax,["))
                .filter_map(|l| l.target)
            {
                if image.read_usize(table + 8) != Some(8) || image.read_usize(table + 16) != Some(8)
                {
                    continue;
                }
                let Some(invoke) = image.read_usize(table + 32) else {
                    continue;
                };
                let Ok(invoker) = body(image, invoke) else {
                    continue;
                };
                if !has(&invoker, "mov rax,[rbp-18h]") || !has(&invoker, "lea rdx,[rbp-38h]") {
                    continue;
                }
                let Ok(source) = source_for(
                    image,
                    &invoker,
                    if wrapped {
                        "vendor/gpui/src/view.rs"
                    } else {
                        "vendor/gpui-pre/src/view.rs"
                    },
                ) else {
                    continue;
                };
                let invoke_at = invoker
                    .iter()
                    .position(|l| l.text.starts_with("call qword ptr ["))
                    .ok_or("native view render dispatch absent")?;
                if invoker[..invoke_at].iter().any(|l| {
                    l.text.starts_with("call ")
                        || ["r8", "r8d", "r9", "r9d"].iter().any(|reg| {
                            l.text.split_once(' ').is_some_and(|(_, operands)| {
                                operands.starts_with(&format!("{reg},"))
                            })
                        })
                }) {
                    return Err("AnyView Window/App registers are not forwarded unchanged".into());
                }
                let scopes = dispatcher
                    .windows(12)
                    .filter_map(|w| {
                        (w[0].text == "add rdi,340h"
                            && w[1].text == "mov [rbp-28h],rdi"
                            && w[2].target == Some(table)
                            && w[3].text == "mov [rsp+30h],rax"
                            && w[6].text == "mov [rsp+20h],rcx"
                            && w[10].text == "mov r9,rbx"
                            && w[11].text.starts_with("call "))
                        .then_some(w[11].target)
                        .flatten()
                    })
                    .collect::<Vec<_>>();
                for scope in scopes {
                    let Ok(scope_body) = body(image, scope) else {
                        continue;
                    };
                    if has(&scope_body, "mov rdi,r9") && has(&scope_body, "mov rax,[r13+20h]") {
                        need(
                            &scope_body,
                            &[
                                "mov r14,[rbp+70h]",
                                "mov r13,[rbp+80h]",
                                "mov r8,rdi",
                                "mov r9,r14",
                            ],
                            "GPUI native Window/App scope invocation",
                        )?;
                        native_view_invocations.push((invoke, source, scope));
                    }
                }
            }
        }
    }
    native_view_invocations.sort_unstable();
    native_view_invocations.dedup();
    let (view_invoke, view_source_location, view_window_scope) = one(
        &native_view_invocations,
        "GPUI Window/App to AnyView render provenance",
    )?;
    // Service thunks have additional erased-state/value arguments. Window/App
    // come from the render's fourth argument and Context firstword respectively.
    if !wrapped {
        need(
            &code,
            &[
                "mov rdi,[rbp+1960h]",
                "mov [rsp+28h],rdi",
                "mov rcx,[rbp+19A0h]",
                "mov [rsp+30h],rcx",
                "mov rcx,[rbp+1960h]",
                "mov [rsp+40h],rcx",
                "mov [rsp+48h],rcx",
            ],
            "service Window/App provenance",
        )?;
    }
    need(
        &body(image, publication.construct)?,
        &["mov r14,[rbp+108h]", "mov r15,[rbp+110h]"],
        "service constructor arguments six/seven",
    )?;
    need(
        &body(image, publication.frame)?,
        if wrapped {
            &["mov r10,[rbp+1F0h]", "mov r9,[rbp+1F8h]"]
        } else {
            &["mov r10,[rbp+1E0h]", "mov r9,[rbp+1E8h]"]
        },
        "service frame arguments nine/ten",
    )?;
    Ok(RenderAbi {
        arguments: 5,
        return_bytes: 32,
        auxiliary_argument: 3,
        window_argument: 4,
        context_argument: 5,
        context_bytes: 40,
        context_app_offset: 0,
        context_weak_offset: 8,
        parent,
        call,
        context_builder,
        parent_vtable,
        entity_wrapper,
        view_update,
        view_entry,
        view_factory,
        view_invoke,
        view_source_location,
        view_window_scope,
        auxiliary_view_offset: 32,
        construct_window_argument: 6,
        construct_app_argument: 7,
        frame_window_argument: 9,
        frame_app_argument: 10,
        fifth_argument_load,
    })
}

fn header_divider(
    image: &Image<'_>,
    header: usize,
    row: usize,
    item_drop: usize,
    converter: usize,
    string_drop: usize,
) -> Result<HeaderDivider, String> {
    let constructor = body(image, header)?;
    need(
        &constructor,
        &[
            "lea rax,[rdx+8]",
            "add rcx,8",
            "cmp dword ptr [rdx],1",
            "mov r8,[rax+20h]",
            "mov [rdx+20h],r8",
            "movups xmm0,[rax]",
            "movups xmm1,[rax+10h]",
            "mov eax,3",
            "mov eax,2",
            "mov [rsi],eax",
            "mov rax,rsi",
        ],
        "native localized header input/output",
    )?;
    let conversions = calls(&constructor);
    if conversions.len() != 2 || conversions[0].1 != conversions[1].1 {
        return Err("header branches do not share one label converter".into());
    }
    let localized_label_converter = conversions[0].1;
    let label = body(image, localized_label_converter)?;
    need(
        &label,
        &[
            "mov rax,[rdx]",
            "mov r8,[rdx+8]",
            "mov r9,[rdx+20h]",
            "movups xmm0,[rdx+10h]",
            "movups [rsp+30h],xmm0",
            "mov qword ptr [rsp+40h],1",
            "mov qword ptr [rsp+48h],0",
            "mov [rsp+20h],rcx",
            "mov rdx,rax",
            "mov rax,rsi",
        ],
        "localized key/fallback/hash conversion",
    )?;
    one(&calls(&label), "localized header translation")?;
    let drop = body(image, item_drop)?;
    let drop_table = one(
        &drop
            .windows(2)
            .filter_map(|p| {
                (p[0].text.starts_with("lea rcx,[") && p[1].text == "movsxd rax,[rcx+rax*4]")
                    .then_some(p[0].target)
                    .flatten()
            })
            .collect::<Vec<_>>(),
        "header Item drop table",
    )?;
    let branch = |table: usize, index: usize| -> Result<usize, String> {
        let relative = image
            .read_u32(table + index * 4)
            .ok_or("Item dispatch entry unmapped")? as i32;
        table
            .checked_add_signed(relative as isize)
            .ok_or_else(|| "Item dispatch entry overflow".into())
    };
    let header_drop = branch(drop_table, 0)?;
    if branch(drop_table, 1)? != header_drop {
        return Err("header variants have different ownership".into());
    }
    let at = drop
        .iter()
        .position(|l| l.addr == header_drop)
        .ok_or("header drop entry leaves native instructions")?;
    let header_cleanup = drop
        .get(at..at + 5)
        .ok_or("header cleanup block too short")?;
    need(
        header_cleanup,
        &["add rdx,8", "mov rcx,rdx"],
        "header string payload ownership",
    )?;
    if !header_cleanup[4].text.starts_with("jmp ") || header_cleanup[4].target != Some(string_drop)
    {
        return Err("header payload is not paired with the ordinary SharedString drop".into());
    }
    // Tags2/3 normalize to drop-table0/1. Tag7 normalizes to5 and must
    // branch beyond the owned-payload cases into the empty native epilogue.
    need(
        &drop,
        &[
            "sub ecx,2",
            "mov ecx,[rcx]",
            "push 4",
            "pop rax",
            "cmovae eax,ecx",
            "cmp eax,4",
        ],
        "divider tag drop normalization",
    )?;
    let empty = one(
        &drop
            .windows(2)
            .filter_map(|p| {
                (p[0].text == "cmp eax,4" && p[1].text.starts_with("ja "))
                    .then_some(p[1].target)
                    .flatten()
            })
            .collect::<Vec<_>>(),
        "empty Item cleanup branch",
    )?;
    let empty_at = drop
        .iter()
        .position(|l| l.addr == empty)
        .ok_or("empty Item cleanup is not an instruction")?;
    let epilogue = drop.get(empty_at..).ok_or("empty cleanup absent")?;
    if epilogue.iter().any(|l| l.text.starts_with("call "))
        || epilogue.last().is_none_or(|l| l.text != "ret")
    {
        return Err("divider empty cleanup acquires owned fields".into());
    }
    let convert = body(image, converter)?;
    need(
        &convert,
        &[
            "mov esi,[rdx]",
            "mov eax,esi",
            "sub eax,2",
            "push 4",
            "pop rdx",
            "cmovae edx,eax",
        ],
        "header/divider conversion discriminants",
    )?;
    let conversion_table = one(
        &convert
            .windows(2)
            .filter_map(|p| {
                (p[0].text.starts_with("lea rax,[") && p[1].text == "movsxd rcx,[rax+rdx*4]")
                    .then_some(p[0].target)
                    .flatten()
            })
            .collect::<Vec<_>>(),
        "header Item conversion table",
    )?;
    for (index, tag) in [(0, 2), (1, 3)] {
        let target = branch(conversion_table, index)?;
        let at = convert
            .iter()
            .position(|l| l.addr == target)
            .ok_or("header conversion leaves native instructions")?;
        need(
            convert.get(at..at + 5).ok_or("header conversion short")?,
            &[
                "mov rax,[r14+18h]",
                "mov [rbx+18h],rax",
                "movups xmm0,[r14+8]",
                "movups [rbx+8],xmm0",
                &format!("mov dword ptr [rbx],{tag}"),
            ],
            "header 24-byte consuming string move",
        )?;
    }
    let divider_convert_entry = conversion_table + 5 * 4;
    let divider = branch(conversion_table, 5)?;
    let at = convert
        .iter()
        .position(|l| l.addr == divider)
        .ok_or("divider conversion leaves native instructions")?;
    if convert
        .get(at)
        .is_none_or(|l| l.text != "mov dword ptr [rbx],8")
        || convert.get(at + 1).is_none_or(|l| l.text != "mov rax,rbx")
    {
        return Err("divider conversion reads an unexpected payload".into());
    }
    // Locate the existing native plain-text string builder through the validated
    // ordinary-row ID conversion. Its three-argument sret ABI owns the result.
    let mut plain_builders = Vec::new();
    for (_, target) in calls(&body(image, row)?) {
        let Ok(id) = body(image, target) else {
            continue;
        };
        if !has(&id, "mov rdx,[rdx+8]") || !has(&id, "mov r8,[rax+10h]") {
            continue;
        }
        let children = calls(&id);
        if children.len() != 2 {
            return Err("native header ID string bridge changed".into());
        }
        let plain_text = children[0].1;
        let plain = body(image, plain_text)?;
        need(
            &plain,
            &[
                "mov rdi,r8",
                "mov rbx,rdx",
                "mov rsi,rcx",
                "mov [rsi+10h],rax",
                "movups [rsi],xmm0",
                "mov [rsi+8],r14",
                "mov [rsi+10h],r15",
                "mov byte ptr [rsi],19h",
                "mov rdx,rbx",
                "mov r8,rdi",
                "mov rax,rsi",
            ],
            "native plain-text to owned SharedString ABI",
        )?;
        plain_builders.push(plain_text);
    }
    let plain_text = one(&plain_builders, "native plain-text header builder")?;
    let mut header_template = [0; 0xa8];
    header_template[..4].copy_from_slice(&2u32.to_le_bytes());
    let mut divider_template = [0; 0xa8];
    divider_template[..4].copy_from_slice(&7u32.to_le_bytes());
    Ok(HeaderDivider {
        header_template,
        divider_template,
        label_offset: 8,
        label_bytes: 24,
        static_string_tag: 0x18,
        header_tag: 2,
        alternate_header_tag: 3,
        divider_tag: 7,
        localized_label_bytes: 40,
        localized_label_converter,
        plain_text,
        string_drop,
        header_drop_entry: drop_table,
        divider_convert_entry,
    })
}

fn native_comparison(
    image: &Image<'_>,
    render: &[Line],
    group_table: usize,
    geometry: &SelectionGeometry,
    construct: IndirectBoundary,
) -> Result<NativeComparison, String> {
    let call_at = render
        .iter()
        .position(|l| l.addr == geometry.normalize_page_call)
        .ok_or("canonical page call vanished")?;
    let store = render
        .get(call_at + 1)
        .ok_or("canonical comparison result store absent")?;
    let slot = store
        .text
        .strip_prefix("mov ")
        .and_then(|s| s.strip_suffix(",al"))
        .and_then(stack)
        .ok_or("canonical comparison result is not local byte storage")?;
    let operand = stack_text(slot);
    let construct_at = render
        .iter()
        .position(|l| l.addr == construct.call)
        .ok_or("constructor vanished")?;
    let definite_at = one(
        &(call_at + 2..construct_at)
            .filter(|at| render[*at].text == format!("mov {operand},esi"))
            .collect::<Vec<_>>(),
        "post-loop comparison-slot reuse",
    )?;
    let possible_at = one(
        &(call_at + 2..definite_at)
            .filter(|at| render[*at].text == format!("mov {operand},r8b"))
            .collect::<Vec<_>>(),
        "branch comparison-slot reuse",
    )?;
    // Validate every direct memory access including wider overlapping reads and
    // LEA address escapes. RSP arguments are far below this RBP local; reject a
    // frame-pointer indexed access whose alias cannot be established statically.
    let mut comparisons = Vec::new();
    let mut xor_reads = Vec::new();
    for (at, line) in render
        .iter()
        .enumerate()
        .take(definite_at + 1)
        .skip(call_at + 1)
    {
        let bytes = image
            .read(line.addr, line.len)
            .ok_or("comparison instruction unmapped")?;
        let instruction =
            Decoder::with_ip(64, bytes, line.addr as u64, DecoderOptions::NONE).decode();
        let base = instruction.memory_base();
        if matches!(base, Register::RBP | Register::RSP)
            && instruction.memory_index() != Register::None
        {
            return Err("indexed stack access obscures comparison local lifetime".into());
        }
        if base == Register::RSP {
            // This renderer has a fixed +80 frame base. All stack arguments in
            // this interval must remain in the ABI shadow/argument region.
            if instruction.memory_displacement64() > 0x80 {
                return Err("non-ABI RSP access obscures local comparison storage".into());
            }
            continue;
        }
        if base != Register::RBP {
            continue;
        }
        let start = instruction.memory_displacement64() as i64;
        let width = instruction.memory_size().size().max(1) as i64;
        if !(start <= slot as i64 && (slot as i64) < start + width) {
            continue;
        }
        if instruction.mnemonic() == Mnemonic::Lea {
            return Err("canonical comparison slot address escapes".into());
        }
        if at == call_at + 1 || at == possible_at || at == definite_at {
            continue;
        }
        if line.text == format!("cmp {operand},r15b") {
            if at >= possible_at {
                return Err("canonical comparison read reaches reused boolean storage".into());
            }
            comparisons.push(line.addr);
            continue;
        }
        if line.text == format!("mov al,{operand}")
            && render.get(at + 1).is_some_and(|l| l.text == "xor al,r15b")
        {
            let tail = &render[at + 2..(at + 16).min(render.len())];
            let end = tail
                .iter()
                .position(|l| l.text == "or cl,al")
                .ok_or("canonical XOR result leaves equality predicate")?;
            if tail[..end].iter().any(|l| {
                l.text.starts_with("call ") || l.text.starts_with('j') || l.text.ends_with(",al")
            }) || tail.get(end + 1).is_none_or(|l| l.text != "sete bl")
            {
                return Err("canonical XOR result escapes its boolean predicate".into());
            }
            xor_reads.push(line.addr);
            continue;
        }
        return Err(format!(
            "canonical comparison local has unknown use: {}",
            line.text
        ));
    }
    let comparisons: [usize; 8] = comparisons
        .try_into()
        .map_err(|_| "canonical comparison predicate count changed")?;
    let xor_read = one(&xor_reads, "canonical comparison XOR predicate")?;
    // The local is recomputed per native row. Later reuse cannot consume the
    // transient marker; all consumers before either overwrite were checked above.
    let mut native_pages = Vec::new();
    for group in 0..6 {
        let descriptor = group_table + group * 0x40;
        let pointer = image
            .read_usize(descriptor + 0x30)
            .ok_or("native page slice absent")?;
        let count = image
            .read_usize(descriptor + 0x38)
            .ok_or("native page count absent")?;
        native_pages.extend_from_slice(
            image
                .read(pointer, count)
                .ok_or("native page slice unmapped")?,
        );
    }
    let marker = (0..=u8::MAX)
        .find(|value| value & 0x1c != 4 && !native_pages.contains(value))
        .ok_or("no comparison-only marker exists outside native rows")?;
    // Source generates mode2 for canonical-group selection without exact subpage
    // equality, and the proved layout consumes that same existing native mode.
    need(
        render,
        &[
            "and eax,1",
            "test bl,bl",
            "push 2",
            "pop rcx",
            "cmove eax,ecx",
        ],
        "virtual selection mode source",
    )?;
    let layout = body(image, geometry.selected_layout)?;
    let mode_at = layout
        .iter()
        .position(|l| l.text == "cmp al,2")
        .ok_or("native layout mode2 discriminator absent")?;
    let mode_branch = layout
        .get(mode_at + 1)
        .filter(|l| l.text.starts_with("je "))
        .and_then(|l| l.target)
        .ok_or("native mode2 branch changed")?;
    let target_at = layout
        .iter()
        .position(|l| l.addr == mode_branch)
        .ok_or("native mode2 target is not an instruction")?;
    if layout[target_at].text != "mov byte ptr [rsi+0A9h],1" {
        return Err("native virtual selection mode2 semantics changed".into());
    }
    Ok(NativeComparison {
        call: geometry.normalize_page_call,
        result_store: store.addr,
        stack_offset: slot,
        comparisons: std::array::from_fn(|i| comparisons.get(i).copied().unwrap_or(xor_read)),
        xor_read: Some(xor_read),
        possible_overwrite: Some(render[possible_at].addr),
        definite_overwrite: render[definite_at].addr,
        marker,
        virtual_selection_mode: 2,
    })
}

fn ordinary_row(
    image: &Image<'_>,
    row: usize,
    item_drop: usize,
    converter: usize,
) -> Result<OrdinaryRow, String> {
    let ctor = body(image, row)?;
    need(
        &ctor,
        &[
            "and dword ptr [rbx],0",
            "and qword ptr [rbx+60h],0",
            "and qword ptr [rbx+90h],0",
            "and qword ptr [rbp],0",
            "mov byte ptr [rbp+40h],0FFh",
            "mov [rbx+18h],rcx",
            "movups [rbx+8],xmm0",
            "mov [rbx+30h],rcx",
            "movups [rbx+20h],xmm0",
            "movups [rbx+70h],xmm0",
            "movups [rbx+80h],xmm1",
            "movups [rbx+38h],xmm0",
            "mov [rbx+48h],rcx",
            "mov [rbx+50h],rax",
            "mov [rbx+58h],rax",
            "mov [rbx+0A0h],r14w",
            "mov [rbx+0A2h],r8b",
            "mov [rbx+0A3h],dl",
        ],
        "complete ordinary Item defaults/field initialization",
    )?;
    let drop = body(image, item_drop)?;
    let adjacent = |lines: &[Line], text: &str| -> Result<usize, String> {
        one(
            &lines
                .windows(2)
                .filter_map(|p| {
                    (p[0].text == text && p[1].text.starts_with("call "))
                        .then_some(p[1].target)
                        .flatten()
                })
                .collect::<Vec<_>>(),
            "ordinary Item owned-field drop",
        )
    };
    let string_drop = adjacent(&drop, "lea rcx,[rax+20h]")?;
    let id_drop = one(
        &drop
            .windows(3)
            .filter_map(|p| {
                (p[0].text == "lea rcx,[rdx+8]"
                    && p[1].text == "mov [rbp-10h],rdx"
                    && p[2].text.starts_with("call "))
                .then_some(p[2].target)
                .flatten()
            })
            .collect::<Vec<_>>(),
        "ordinary ID string drop",
    )?;
    if id_drop != string_drop {
        return Err("ordinary ID and label ownership differ".into());
    }
    let optional_string_drop = adjacent(&drop, "lea rcx,[rax+38h]")?;
    let optional_element_drop = adjacent(&drop, "lea rcx,[rax+70h]")?;
    let callback_drop = one(
        &drop
            .windows(4)
            .filter_map(|p| {
                (p[0].text == "add rcx,50h" && p[3].text.starts_with("jmp "))
                    .then_some(p[3].target)
                    .flatten()
            })
            .collect::<Vec<_>>(),
        "ordinary owned callback drop",
    )?;
    let string_prefix = x86::disasm(
        image
            .read(string_drop, 24)
            .ok_or("native string drop unmapped")?,
        string_drop,
        3,
    );
    need(
        &string_prefix,
        &["cmp byte ptr [rcx],19h", "ret"],
        "static string ownership tag",
    )?;
    if !string_prefix[1].text.starts_with("jae ") {
        return Err("static strings reach owned drop".into());
    }
    let optional_prefix = x86::disasm(
        image
            .read(optional_string_drop, 24)
            .ok_or("optional string drop unmapped")?,
        optional_string_drop,
        3,
    );
    need(
        &optional_prefix,
        &["cmp byte ptr [rcx],0FFh", "ret"],
        "optional string None niche",
    )?;
    if optional_prefix[1].target != Some(string_drop)
        || !optional_prefix[1].text.starts_with("jne ")
    {
        return Err("optional string Some ownership changed".into());
    }
    let element_prefix = x86::disasm(
        image
            .read(optional_element_drop, 24)
            .ok_or("optional element drop unmapped")?,
        optional_element_drop,
        3,
    );
    need(
        &element_prefix,
        &["cmp qword ptr [rcx],0", "ret"],
        "optional native element None niche",
    )?;
    if !element_prefix[1].text.starts_with("jne ") {
        return Err("optional native element None cleanup changed".into());
    }
    let convert = body(image, converter)?;
    need(
        &convert,
        &[
            "lea rdx,[r14+8]",
            "lea r8,[r14+20h]",
            "movups xmm0,[r14+50h]",
            "movups [rsp+30h],xmm0",
            "mov r15,[r14+60h]",
            "mov r12,[r14+68h]",
            "test r15,r15",
            "cmovne r15,[rax+64h]",
            "cmovne r12,[rax+6Ch]",
            "mov r13,[r14+90h]",
            "mov r10,[r14+98h]",
            "mov al,[r14+0A2h]",
            "mov cl,[r14+0A3h]",
        ],
        "ordinary string/callback/null optional conversion",
    )?;
    let mut template = [0; 0xa8];
    template[0x38] = 0xff;
    Ok(OrdinaryRow {
        bytes: 0xa8,
        alignment: 8,
        tag: 0,
        template,
        static_string_tag: 0x18,
        id_offset: 8,
        label_offset: 0x20,
        optional_string_offset: 0x38,
        optional_string_none: 0xff,
        callback_data_offset: 0x50,
        callback_vtable_offset: 0x58,
        nullable_pair_offsets: [0x60, 0x90],
        optional_element_offset: 0x70,
        icon_offset: 0xa0,
        selected_offset: 0xa2,
        disabled_offset: 0xa3,
        string_drop,
        string_payload_drop: None,
        optional_string_drop,
        optional_element_drop,
        callback_drop,
    })
}

fn selection_geometry(
    image: &Image<'_>,
    render: &[Line],
    publication: &ServicePublication,
    construct: IndirectBoundary,
    frame: IndirectBoundary,
    native_page_offset: usize,
) -> Result<SelectionGeometry, String> {
    let frame_at = render
        .iter()
        .position(|l| l.addr == frame.call)
        .ok_or("frame boundary vanished")?;
    let metadata = one(
        &render[frame_at.saturating_sub(35)..frame_at]
            .windows(2)
            .filter_map(|p| {
                (p[1].text == "mov [rsp+38h],rcx")
                    .then(|| p[0].text.strip_prefix("lea rcx,").and_then(stack))
                    .flatten()
            })
            .collect::<Vec<_>>(),
        "frame metadata base",
    )?;
    let read_slot = |offset: isize| -> Result<isize, String> {
        one(
            &render[..frame_at]
                .windows(2)
                .filter_map(|p| {
                    if p[1].text != format!("mov {},rax", stack_text(metadata + offset)) {
                        return None;
                    }
                    p[0].text.strip_prefix("mov rax,").and_then(stack)
                })
                .collect::<Vec<_>>(),
            "selection source slot",
        )
    };
    let present_slot = read_slot(0)?;
    let index_slot = read_slot(8)?;
    let present_destination = format!("mov {},rax", stack_text(present_slot));
    let present_writes = render
        .iter()
        .filter(|l| {
            l.text
                .starts_with(&format!("mov {},", stack_text(present_slot)))
                || l.text
                    .starts_with(&format!("mov qword ptr {},", stack_text(present_slot)))
        })
        .collect::<Vec<_>>();
    if present_writes.len() != 2
        || !has(
            render,
            &format!("mov qword ptr {},0", stack_text(present_slot)),
        )
        || !render.windows(3).any(|p| {
            p[0].text == "push 1" && p[1].text == "pop rax" && p[2].text == present_destination
        })
    {
        return Err("selection Option discriminants changed".into());
    }
    let construct_at = render
        .iter()
        .position(|l| l.addr == construct.call)
        .ok_or("constructor boundary vanished")?;
    let ctor_before = &render[construct_at.saturating_sub(30)..construct_at];
    let items = one(
        &ctor_before
            .windows(2)
            .filter_map(|p| {
                p[1].text
                    .strip_prefix("movaps ")?
                    .strip_suffix(",xmm0")
                    .and_then(stack)?;
                p[0].text.strip_prefix("movups xmm0,").and_then(stack)
            })
            .collect::<Vec<_>>(),
        "second owned Vec source",
    )?;
    let len = items + 16;
    need(
        ctor_before,
        &[&format!("mov rcx,{}", stack_text(len)), "mov [rsp+20h],r14"],
        "second Vec fifth-argument mapping",
    )?;
    // R14 names the temporary receiving this exact Item Vec, not the first Vec in R9.
    let temporary = one(
        &ctor_before
            .iter()
            .filter_map(|l| {
                l.text
                    .strip_prefix("movaps ")
                    .and_then(|s| s.strip_suffix(",xmm0"))
                    .and_then(stack)
            })
            .collect::<Vec<_>>(),
        "second owned Vec temporary",
    )?;
    let last_r14_base = render[..construct_at]
        .iter()
        .rposition(|l| l.text.starts_with("lea r14,"))
        .ok_or("second Vec pointer base absent")?;
    if render[last_r14_base].text != format!("lea r14,{}", stack_text(temporary))
        || render[last_r14_base + 1..construct_at].iter().any(|l| {
            l.text.starts_with("mov r14,")
                || l.text.starts_with("lea r14,")
                || l.text.starts_with("xor r14,")
        })
    {
        return Err("second Vec stack pointer dataflow changed".into());
    }
    let selected_index_store = one(
        &render
            .windows(5)
            .filter_map(|p| {
                (p[0].text == format!("mov rax,{}", stack_text(len))
                    && p[1].text.starts_with("cmp dword ptr [rbp+")
                    && p[1].text.ends_with(",1")
                    && p[4].text == format!("mov {},rax", stack_text(index_slot)))
                .then_some(p[4].addr)
            })
            .collect::<Vec<_>>(),
        "selected pre-push Item Vec length",
    )?;
    let normalization = one(
        &render
            .windows(4)
            .filter_map(|p| {
                if p[0].text != format!("mov cl,[rax+{native_page_offset:X}h]")
                    || !p[1].text.starts_with("mov byte ptr [rbp+")
                    || !p[2].text.starts_with("call ")
                {
                    return None;
                }
                let destination = p[3]
                    .text
                    .strip_prefix("mov ")?
                    .strip_suffix(",al")
                    .and_then(stack)?;
                Some((p[2].addr, p[2].target?, destination))
            })
            .collect::<Vec<_>>(),
        "native selected-page normalization",
    )?;
    let normalizer = x86::disasm(
        image
            .read(normalization.1, 24)
            .ok_or("page normalizer unmapped")?,
        normalization.1,
        6,
    );
    need(
        &normalizer,
        &[
            "movzx edx,cl",
            "and cl,1Ch",
            "cmp cl,4",
            "mov eax,1",
            "cmovne eax,edx",
            "ret",
        ],
        "native canonical sidebar page",
    )?;
    let index_at = render
        .iter()
        .position(|l| l.addr == selected_index_store)
        .ok_or("selection index vanished")?;
    need(
        &render[index_at.saturating_sub(24)..index_at],
        &[&format!("cmp {},r15b", stack_text(normalization.2))],
        "selected native row/index association",
    )?;
    need(
        &render[frame_at.saturating_sub(65)..frame_at],
        &[
            &format!("mov {},al", stack_text(metadata + 16)),
            &format!("mov {},al", stack_text(metadata + 17)),
        ],
        "real native page and mode preservation",
    )?;
    let item_converter = body(image, publication.convert_item)?;
    need(
        &item_converter,
        &[
            "mov al,[r14+0A2h]",
            "mov cl,[r14+0A3h]",
            "mov [rsp+20h],al",
            "mov [rsp+28h],cl",
        ],
        "selected/disabled native row flags",
    )?;
    let frame_inner = body(image, publication.frame_inner)?;
    need(
        &frame_inner,
        &[
            "cmp r8b,[rdx+10h]",
            "mov [r15+10h],r8b",
            "mov [r8],r14",
            "mov [r8+8],rcx",
            "mov [r8+10h],rsi",
            "mov [r8+18h],rdi",
            "mov [r8+20h],al",
        ],
        "page change and selected layout capture",
    )?;
    let mut builders = Vec::new();
    for (_, target) in calls(&frame_inner) {
        let Ok(builder) = body(image, target) else {
            continue;
        };
        if !has(&builder, "push 28h") || !has(&builder, "mov [rsi+10h],rax") {
            continue;
        }
        let vtable = one(
            &builder
                .windows(2)
                .filter_map(|p| {
                    (p[0].text.starts_with("lea rax,[") && p[1].text == "mov [rsi+18h],rax")
                        .then_some(p[0].target)
                        .flatten()
                })
                .collect::<Vec<_>>(),
            "selected layout callback table",
        )?;
        if image.read_usize(vtable + 8) != Some(0x28) || image.read_usize(vtable + 16) != Some(8) {
            return Err("selected layout capture size/alignment changed".into());
        }
        let callback = image
            .read_usize(vtable + 32)
            .ok_or("selected layout callback absent")?;
        if image.read_usize(vtable + 40) != Some(callback) {
            return Err("selected layout call/mut mismatch".into());
        }
        let callback_body = body(image, callback)?;
        need(
            &callback_body,
            &[
                "mov r8,[rbx]",
                "mov r9,[rbx+8]",
                "mov cl,[rbx+20h]",
                "mov [rsp+20h],cl",
                "lea rdx,[rbx+18h]",
            ],
            "selected Option index layout forwarding",
        )?;
        for (_, selected_layout) in calls(&callback_body) {
            let Ok(layout) = body(image, selected_layout) else {
                continue;
            };
            if !has(&layout, "mov r15,r8") || !has(&layout, "cmp r15,1") {
                continue;
            }
            need(
                &layout,
                &[
                    "mov [rsp+40h],r9",
                    "mov r8,[rsp+40h]",
                    "mov al,[rsp+1A0h]",
                    "cmp al,2",
                ],
                "selected payload index and mode",
            )?;
            for (_, rectangle_lookup) in calls(&layout) {
                let Ok(rectangle) = body(image, rectangle_lookup) else {
                    continue;
                };
                if !has(&rectangle, "cmp r8,[rax+28h]")
                    || !has(&rectangle, "shl r8,4")
                    || !has(&rectangle, "movups xmm0,[r9+r8]")
                {
                    continue;
                }
                need(
                    &rectangle,
                    &[
                        "mov r9,[rax+20h]",
                        "movups [rcx+4],xmm0",
                        "mov r9d,1",
                        "mov [rcx],r9d",
                    ],
                    "bounds-checked selected child rectangle",
                )?;
                let rectangle_index_guard = one(
                    &rectangle
                        .windows(2)
                        .filter_map(|p| {
                            (p[0].text == "cmp r8,[rax+28h]" && p[1].text.starts_with("jae "))
                                .then_some(p[0].addr)
                        })
                        .collect::<Vec<_>>(),
                    "rectangle index bounds guard",
                )?;
                let index_read_at = layout
                    .iter()
                    .position(|l| l.target == Some(rectangle_lookup) && l.text.starts_with("call "))
                    .ok_or("rectangle lookup call absent")?;
                if !has(
                    &layout[index_read_at.saturating_sub(12)..index_read_at],
                    "mov r8,[rsp+40h]",
                ) {
                    return Err("selected layout does not use captured child index".into());
                }
                builders.push((
                    target,
                    vtable,
                    callback,
                    selected_layout,
                    rectangle_lookup,
                    rectangle_index_guard,
                ));
            }
        }
    }
    builders.sort_unstable();
    builders.dedup();
    let (
        layout_builder,
        layout_vtable,
        layout_callback,
        selected_layout,
        rectangle_lookup,
        rectangle_index_guard,
    ) = one(&builders, "selected child geometry chain")?;
    Ok(SelectionGeometry {
        metadata_bytes: 24,
        present_offset: 0,
        index_offset: 8,
        page_offset: 16,
        mode_offset: 17,
        some_tag: 1,
        none_tag: 0,
        metadata_argument: 8,
        items_vec_argument: 5,
        constructor_arguments: 7,
        frame_arguments: 10,
        row_selected_offset: 0xa2,
        row_disabled_offset: 0xa3,
        normalize_page_call: normalization.0,
        normalize_page: normalization.1,
        selected_index_store,
        layout_builder,
        layout_vtable,
        layout_callback,
        selected_layout,
        rectangle_lookup,
        rectangle_index_guard,
    })
}

fn getter_step(image: &Image<'_>, at: usize) -> Result<(usize, usize), String> {
    let lines = body(image, at)?;
    let child = one(&calls(&lines), "native service getter child")?.1;
    need(
        &lines,
        &["test rax,rax", "cmovne rax,rcx", "ret"],
        "nullable native service getter",
    )?;
    let offset = one(
        &lines
            .iter()
            .filter_map(|l| displacement(&l.text, "lea rcx,[rax+", "]"))
            .collect::<Vec<_>>(),
        "service record adjustment",
    )?;
    Ok((child, offset))
}

fn service_publication(
    image: &ReferenceScan<'_, '_>,
    render: &[Line],
    construct_boundary: IndirectBoundary,
    frame_boundary: IndirectBoundary,
) -> Result<ServicePublication, String> {
    let getter = calls(render)
        .into_iter()
        .filter(|(site, _)| *site < frame_boundary.call)
        .last()
        .ok_or("frame service getter absent")?
        .1;
    let wrapped =
        construct_boundary.method_offset == 0x118 && frame_boundary.method_offset == 0x130;
    let (parent_getter, table_adjust, root_getter, record_adjust) = if wrapped {
        wrapped::getter(image, getter)?
    } else {
        let (parent_getter, table_adjust) = getter_step(image, getter)?;
        let (root_getter, record_adjust) = getter_step(image, parent_getter)?;
        (
            Some(parent_getter),
            table_adjust,
            root_getter,
            record_adjust,
        )
    };
    let root = body(image, root_getter)?;
    let root_record = one(
        &root
            .iter()
            .filter(|l| l.text.starts_with("lea rax,["))
            .filter_map(|l| l.target)
            .collect::<Vec<_>>(),
        "service root record",
    )?;
    let flag = one(
        &root
            .iter()
            .filter(|l| l.text.starts_with("mov eax,["))
            .filter_map(|l| l.target)
            .collect::<Vec<_>>(),
        "service root Once flag",
    )?;
    need(
        &root,
        &["test al,al", "test eax,eax", "xor eax,eax", "ret"],
        "service root guarded access",
    )?;
    let record_bytes = flag
        .checked_sub(root_record)
        .filter(|n| (0x100..=0x10000).contains(n) && n.is_multiple_of(8))
        .ok_or("service record/Once extent invalid")?;
    let table_offset = record_adjust
        .checked_add(table_adjust)
        .ok_or("service table offset overflow")?;
    let mut publications = Vec::new();
    for r in image.code_refs(root_record..root_record + 1) {
        if r.function == root_getter {
            continue;
        }
        let publisher = body(image, r.function)?;
        if !has(
            &publisher,
            if wrapped {
                "mov rdi,rcx"
            } else {
                "mov r14,rcx"
            },
        ) || !has(
            &publisher,
            &if wrapped {
                format!("mov r8d,{record_bytes:X}h")
            } else {
                format!("mov ecx,{record_bytes:X}h")
            },
        ) || !publisher.iter().any(|l| l.target == Some(flag))
        {
            continue;
        }
        let at = publisher
            .iter()
            .position(|l| l.addr == r.line.addr)
            .ok_or("publication source vanished")?;
        let tail = &publisher[at..];
        let Some((helper_site, helper)) = calls(tail).first().copied() else {
            continue;
        };
        if r.line.text != format!("lea rcx,[{root_record:X}h]") {
            continue;
        }
        let helper_body = body(image, helper)?;
        need(
            &helper_body,
            &[
                &format!("mov eax,[rcx+{record_bytes:X}h]"),
                "mov [rax],rdx",
                "mov [rax+8],rcx",
            ],
            "Once publication capture",
        )?;
        let vtable = one(
            &helper_body
                .iter()
                .filter(|l| l.text.starts_with("lea r9,["))
                .filter_map(|l| l.target)
                .collect::<Vec<_>>(),
            "Once copy callback table",
        )?;
        if image.read_usize(vtable + 8) != Some(8) || image.read_usize(vtable + 16) != Some(8) {
            return Err("service Once callback layout changed".into());
        }
        let once_copy = image
            .read_usize(vtable + 32)
            .ok_or("service Once copy callback unmapped")?;
        let copy = body(image, once_copy)?;
        let remaining = record_bytes.checked_sub(8).ok_or("record too short")?;
        if wrapped {
            wrapped::publication_copy(&publisher, at, &copy, record_bytes)?;
        } else {
            need(
                &copy,
                &[
                    "mov rcx,[rcx]",
                    "mov rsi,[rcx]",
                    "mov rax,[rcx+8]",
                    "and qword ptr [rcx],0",
                    "mov r8,[rsi]",
                    "and qword ptr [rsi],0",
                    "add rsi,8",
                    "mov [rax],r8",
                    "add rax,8",
                    "mov rsi,rdx",
                ],
                "Once record move ownership",
            )?;
            if copy
                .iter()
                .filter(|l| l.text == format!("mov ecx,{remaining:X}h"))
                .count()
                != 2
                || copy
                    .iter()
                    .filter(|l| l.text == "rep movsb [rdi],[rsi]")
                    .count()
                    != 2
            {
                return Err("service Once record copy extent changed".into());
            }
        }
        let slow = calls(&helper_body)
            .last()
            .ok_or("Once slow dispatch absent")?
            .1;
        need(
            &body(image, slow)?,
            &[
                "mov rsi,r9",
                "mov rdi,r8",
                "mov rcx,rdi",
                "call qword ptr [rsi+20h]",
            ],
            "Once typed callback dispatch",
        )?;
        if (!wrapped && !has(&publisher[..at], "mov rsi,r14")) || helper_site <= r.line.addr {
            return Err("service publication source transfer changed".into());
        }
        for owner in image.code_refs(r.function..r.function + 1) {
            let registration = body(image, owner.function)?;
            let call_at = registration
                .iter()
                .position(|l| l.addr == owner.line.addr)
                .ok_or("service registration vanished")?;
            let before = &registration[..call_at];
            let base = before
                .iter()
                .rposition(|l| l.text.starts_with("lea rcx,[rsp+"))
                .ok_or("service input record base absent")?;
            // Only static addresses, disjoint record stores and final RDX=App are
            // allowed here. An arbitrary operation must not invalidate RCX or
            // alias a method slot while leaving its expected store in the block.
            let mut slots = Vec::new();
            for line in &before[base + 1..] {
                if line.text == "mov rdx,rbx" {
                    continue;
                }
                if line.text.starts_with("lea ")
                    && !line.text.starts_with("lea rcx,")
                    && line.target.is_some()
                {
                    continue;
                }
                let operand = line
                    .text
                    .strip_prefix("mov ")
                    .ok_or("non-static service registration instruction")?;
                let operand = operand.strip_prefix("dword ptr ").unwrap_or(operand);
                let (destination, _) = operand
                    .split_once(',')
                    .ok_or("service record store operand absent")?;
                let offset = if destination == "[rcx]" {
                    0
                } else {
                    displacement(destination, "[rcx+", "]")
                        .ok_or("service initialization writes outside its record")?
                };
                if !offset.is_multiple_of(8) || offset >= record_bytes || slots.contains(&offset) {
                    return Err("service initialization has overlapping or invalid slots".into());
                }
                slots.push(offset);
            }
            let assigned = |offset: usize| -> Result<(usize, usize), String> {
                one(
                    &before[base..]
                        .windows(2)
                        .filter_map(|p| {
                            if p[1].text != format!("mov [rcx+{offset:04X}h],r11")
                                || !p[0].text.starts_with("lea r11,[")
                            {
                                return None;
                            }
                            Some((p[0].target?, p[1].addr))
                        })
                        .collect::<Vec<_>>(),
                    "published native service method",
                )
            };
            let (construct, construct_publication_store) =
                assigned(table_offset + construct_boundary.method_offset)?;
            let (frame, frame_publication_store) =
                assigned(table_offset + frame_boundary.method_offset)?;
            publications.push((
                r.function,
                owner.function,
                once_copy,
                construct,
                construct_publication_store,
                frame,
                frame_publication_store,
            ));
        }
    }
    publications.sort_unstable();
    publications.dedup();
    let (
        publisher,
        registration,
        once_copy,
        construct,
        construct_publication_store,
        frame,
        frame_publication_store,
    ) = one(&publications, "service publication")?;
    let ctor = body(image, construct)?;
    need(
        &ctor,
        &[
            "mov rbx,r8",
            "mov rdi,rdx",
            "mov rsi,rcx",
            "mov r15,[rbp+110h]",
            "mov r14,[rbp+108h]",
            "mov rax,[rbp+100h]",
            "mov rcx,[r9+10h]",
            "movups xmm0,[r9]",
            "movdqu xmm0,[rax]",
            "imul rcx,0A8h",
            "imul rcx,[rbp-18h],0A8h",
            "mov [rsi],rax",
            "mov [rsi+8],rax",
            "mov rax,rsi",
        ],
        "published seven-argument Vec consumer",
    )?;
    let (convert_vec, convert_item) = if wrapped {
        wrapped::conversion(image, &ctor)?
    } else {
        let mut converters = Vec::new();
        for (_, target) in calls(&ctor) {
            let Ok(candidate) = body(image, target) else {
                continue;
            };
            if has(&candidate, "movups xmm0,[rdx]")
                && has(&candidate, "movups xmm1,[rdx+10h]")
                && has(&candidate, "movaps [rdx],xmm0")
                && has(&candidate, "mov rax,rsi")
            {
                converters.push(target);
            }
        }
        if converters.len() != 2 || converters[0] != converters[1] {
            return Err("service consumer must move both Vecs through the same converter".into());
        }
        let convert_vec = converters[0];
        let converter = body(image, convert_vec)?;
        let inner = body(image, one(&calls(&converter), "Vec converter child")?.1)?;
        need(
            &inner,
            &[
                "mov ecx,0A8h",
                "div rcx",
                "mov r8d,0B0h",
                "mov [rsi+10h],rax",
                "movups [rsi],xmm0",
            ],
            "owned A8-to-B0 Vec conversion",
        )?;
        let loop_target = calls(&inner).last().ok_or("Vec conversion loop absent")?.1;
        let conversion = body(image, loop_target)?;
        need(
            &conversion,
            &[
                "mov ecx,0A8h",
                "add r12,0A8h",
                "imul rdi,rax,0B0h",
                "mov ecx,0B0h",
                "rep movsb [rdi],[rsi]",
                "mov [rax+10h],rcx",
            ],
            "native consuming item conversion loop",
        )?;
        let convert_item = one(
            &conversion
                .windows(2)
                .filter_map(|p| {
                    (p[0].text == "mov rdx,rbx" && p[1].text.starts_with("call "))
                        .then_some(p[1].target)
                        .flatten()
                })
                .collect::<Vec<_>>(),
            "native Item conversion",
        )?;
        (convert_vec, convert_item)
    };
    let converted_pair_vtable = one(
        &ctor
            .windows(2)
            .filter_map(|p| {
                (p[0].text.starts_with("lea rax,[") && p[1].text == "mov [rsi+8],rax")
                    .then_some(p[0].target)
                    .flatten()
            })
            .collect::<Vec<_>>(),
        "converted Vec pair vtable",
    )?;
    if image.read_usize(converted_pair_vtable + 8) != Some(0x30)
        || image.read_usize(converted_pair_vtable + 16) != Some(8)
    {
        return Err("converted Vec pair allocation changed".into());
    }
    let converted_pair_drop = image
        .read_usize(converted_pair_vtable)
        .ok_or("converted pair drop unmapped")?;
    let pair_drop = body(image, converted_pair_drop)?;
    need(
        &pair_drop,
        &["mov [rbp-10h],rcx", "add rcx,18h"],
        "two converted Vec owners",
    )?;
    let vec_drop = one(&calls(&pair_drop), "converted pair Vec drop")?.1;
    if pair_drop
        .last()
        .filter(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        != Some(vec_drop)
    {
        return Err("converted pair does not drop both Vecs".into());
    }
    let vec_drop_body = body(image, vec_drop)?;
    let child = one(&calls(&vec_drop_body), "converted Vec element cleanup")?.1;
    let child_prefix = x86::disasm(
        image
            .read(child, 32)
            .ok_or("converted Vec drop thunk unmapped")?,
        child,
        4,
    );
    need(
        &child_prefix,
        &["mov rax,[rcx+8]", "mov rdx,[rcx+10h]", "mov rcx,rax"],
        "converted Vec data/length",
    )?;
    let loop_drop = child_prefix
        .last()
        .filter(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .ok_or("converted Vec drop loop absent")?;
    need(
        &body(image, loop_drop)?,
        if wrapped {
            &["mov [rbp-10h],rcx", "add rcx,0B0h", "inc rax", "cmp rax,1"]
        } else {
            &["lea rsi,[rcx+0B0h]"]
        },
        "converted Vec Item stride",
    )?;
    let free = vec_drop_body
        .last()
        .filter(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .ok_or("converted Vec free absent")?;
    need(
        &x86::disasm(
            image
                .read(free, 32)
                .ok_or("converted Vec free thunk unmapped")?,
            free,
            3,
        ),
        &["mov edx,8", "mov r8d,0B0h"],
        "converted Vec allocation release",
    )?;
    let frame_body = body(image, frame)?;
    need(
        &frame_body,
        &[
            "mov r15,r9",
            "mov rdi,rdx",
            "mov rsi,rcx",
            if wrapped {
                "mov rax,[rbp+1E8h]"
            } else {
                "mov rax,[rbp+1D8h]"
            },
            if wrapped {
                "movss xmm6,[rbp+1E0h]"
            } else {
                "movss xmm6,[rbp+1D0h]"
            },
            "movups xmm0,[rax]",
            "mov rax,[rax+10h]",
            "mov [rdx-28h],rax",
            "mov al,[rdx-28h]",
            "mov al,[rdx-27h]",
            "mov [rsp+38h],r13",
            "movss [rsp+30h],xmm6",
        ],
        "published borrowed selection/frame ABI",
    )?;
    let mut frame_inners = Vec::new();
    for (_, target) in calls(&frame_body) {
        let Ok(candidate) = body(image, target) else {
            continue;
        };
        if has(&candidate, "cmp r8b,[rdx+10h]")
            && has(
                &candidate,
                if wrapped {
                    "mov [rbx+10h],r8b"
                } else {
                    "mov [r15+10h],r8b"
                },
            )
        {
            if let Ok(source) = source_for(
                image,
                &candidate,
                "discord-desktop-workspace/src/nav/settings_kit.rs",
            ) {
                frame_inners.push((target, source));
            }
        }
    }
    let (frame_inner, frame_source_location) =
        one(&frame_inners, "source-owned settings kit frame")?;
    Ok(ServicePublication {
        getter,
        parent_getter,
        root_getter,
        root_record,
        record_bytes,
        table_offset,
        publisher,
        registration,
        once_copy,
        construct,
        construct_publication_store,
        frame,
        frame_publication_store,
        convert_vec,
        convert_item,
        converted_pair_vtable,
        converted_pair_drop,
        frame_inner,
        frame_source_location,
    })
}

fn indirect(lines: &[Line], method: usize) -> Result<IndirectBoundary, String> {
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        if line.text != format!("mov rax,[rax+{method:X}h]") {
            continue;
        }
        let Some(call) = lines[at + 1..]
            .iter()
            .take(35)
            .find(|l| l.text.starts_with("call "))
        else {
            continue;
        };
        if !call.text.starts_with("call qword ptr [") {
            continue;
        }
        let Some(dispatch_pointer) = call.target else {
            continue;
        };
        found.push((
            at,
            IndirectBoundary {
                call: call.addr,
                dispatch_pointer,
                method_offset: method,
            },
        ));
    }
    Ok(one(&found, "indirect native boundary")?.1)
}

/// Section page_offset must come from the independent official section locator.
pub fn locate_scanned(
    image: &ReferenceScan<'_, '_>,
    page_offset: usize,
) -> Result<Sidebar, String> {
    if Abi::of(image) != Abi::Win64 || image.pointer_width != 8 {
        return Err("official sidebar requires Win64".into());
    }
    let mut renders = Vec::new();
    for key in image.find_bytes(b"USER_SETTINGS_USER_SECTION") {
        for pointer in image.find_bytes(&key.to_le_bytes()) {
            let Some(group_table) = pointer.checked_sub(8).filter(|at| table(image, *at)) else {
                continue;
            };
            for reference in image.code_refs(group_table..group_table + 1) {
                let Some((start, end)) = image.function_bounds(reference.line.addr) else {
                    continue;
                };
                if !(0x1800..=0x8000).contains(&(end - start)) {
                    continue;
                }
                let lines = body(image, start)?;
                if has(&lines, "cmp rsi,180h")
                    && has(&lines, "mov rax,[rsi+rcx+30h]")
                    && has(&lines, "lea rax,[rsi+40h]")
                {
                    if let Ok(source) = source_location(image, &lines) {
                        renders.push((start, group_table, source));
                    }
                }
            }
        }
    }
    renders.sort_unstable();
    renders.dedup();
    let (render, group_table, source_location) = one(&renders, "source-owned six-group renderer")?;
    let lines = body(image, render)?;
    // The wrapped renderer has two extra caller frames. Never mix individual
    // proofs from that ABI with the directly dispatched renderer below.
    if has(&lines, "mov [rbp+1D40h],sil") && has(&lines, "mov [rbp+1D38h],dil") {
        return wrapped::locate(
            image,
            render,
            group_table,
            source_location,
            page_offset,
            &lines,
        );
    }
    let mut pushes = Vec::new();
    let mut headers = Vec::new();
    let mut rows = Vec::new();
    for (site, target) in calls(&lines) {
        let Ok(callee) = body(image, target) else {
            continue;
        };
        if has(&callee, "imul rdi,r14,0A8h")
            && has(&callee, "mov ecx,0A8h")
            && has(&callee, "mov [rbx+10h],r14")
        {
            pushes.push(target);
        }
        let at = lines
            .iter()
            .position(|l| l.addr == site)
            .ok_or("official row call vanished")?;
        let before = &lines[at.saturating_sub(48)..at];
        if has(&callee, "cmp dword ptr [rdx],1")
            && has(&callee, "mov eax,3")
            && has(&callee, "mov eax,2")
            && before
                .iter()
                .rev()
                .take(8)
                .any(|l| l.target == Some(group_table))
            && has(before, "add rsi,rax")
        {
            headers.push((site, target));
        }
        if !(has(&callee, "mov [rbx+0A0h],r14w")
            && has(&callee, "mov [rbx+0A2h],r8b")
            && has(&callee, "mov [rbx+50h],rax"))
        {
            continue;
        }
        need(
            &callee,
            &[
                "mov [rbp+70h],r8",
                "mov r14w,r9w",
                "mov r15,[rbp+0F0h]",
                "mov dl,[rbp+0E8h]",
                "mov r8b,[rbp+0E0h]",
            ],
            "seven-argument row ABI",
        )?;
        need(
            before,
            &["mov [rsp+30h],r14", "mov [rsp+28h],r13b", "sete [rsp+20h]"],
            "row stack ABI",
        )?;
        if callee.iter().filter(|l| l.text == "push 60h").count() != 2
            || !has(&callee, "rep movsb [rdi],[rsi]")
        {
            return Err("official row capture allocation changed".into());
        }
        let capture = before
            .iter()
            .rev()
            .find_map(|l| l.text.strip_prefix("lea r14,").and_then(stack))
            .ok_or("row capture base absent")?;
        let (page_slot, capture_slot) = one(
            &before
                .windows(2)
                .filter_map(|p| {
                    let from = p[0].text.strip_prefix("mov al,").and_then(stack)?;
                    let to = p[1]
                        .text
                        .strip_prefix("mov ")?
                        .strip_suffix(",al")
                        .and_then(stack)?;
                    Some((from, to))
                })
                .collect::<Vec<_>>(),
            "row page capture dataflow",
        )?;
        if !lines[..at].windows(2).any(|p| {
            p[0].text == "mov al,[rax]" && p[1].text == format!("mov {},al", stack_text(page_slot))
        }) {
            return Err("official row page lacks native group iterator source".into());
        }
        let page = capture_slot
            .checked_sub(capture)
            .filter(|v| (0..0x60).contains(v))
            .ok_or("row page capture out of bounds")? as usize;
        let vtable = one(
            &callee
                .windows(2)
                .filter_map(|p| {
                    (p[0].text.starts_with("lea rax,[") && p[1].text == "mov [rbx+58h],rax")
                        .then_some(p[0].target)
                        .flatten()
                })
                .collect::<Vec<_>>(),
            "row callback vtable",
        )?;
        if image.read_usize(vtable + 8) != Some(0x60) || image.read_usize(vtable + 16) != Some(8) {
            return Err("official row callback size/alignment changed".into());
        }
        let callback = image
            .read_usize(vtable + 32)
            .ok_or("official callback absent")?;
        if image.read_usize(vtable + 40) != Some(callback) {
            return Err("official callback mut/call mismatch".into());
        }
        let click = body(image, callback)?;
        need(
            &click,
            &[
                "mov rsi,r8",
                "mov rdi,rdx",
                "mov rbx,rcx",
                &format!("lea r14,[rbx+{page:X}h]"),
            ],
            "callback ABI/page",
        )?;
        let weak = click
            .iter()
            .take(24)
            .find_map(|l| displacement(&l.text, "lea rdx,[rcx+", "]"))
            .filter(|v| *v == 0x38)
            .ok_or("official callback weak-entity capture changed")?;
        rows.push((site, target, vtable, callback, page, weak));
    }
    pushes.sort_unstable();
    pushes.dedup();
    headers.sort_unstable();
    headers.dedup();
    rows.sort_unstable();
    rows.dedup();
    let push = one(&pushes, "Item Vec push")?;
    let (header_call, header) = one(&headers, "native group header")?;
    let (
        row_call,
        row,
        callback_vtable,
        callback,
        callback_page_offset,
        callback_weak_entity_offset,
    ) = one(&rows, "official native row")?;
    let (vec_drop, item_drop) = ownership(image, &lines)?;
    let click = body(image, callback)?;
    let mut navigation = Vec::new();
    for table in click
        .iter()
        .filter(|l| l.text.starts_with("lea rax,["))
        .filter_map(|l| l.target)
    {
        if image.read_usize(table + 8) != Some(0x18) || image.read_usize(table + 16) != Some(8) {
            continue;
        }
        let Some(update) = image.read_usize(table + 32) else {
            continue;
        };
        let Ok(update_body) = body(image, update) else {
            continue;
        };
        if !has(&update_body, "mov r14b,[r12]") {
            continue;
        }
        for (_, setter) in calls(&update_body) {
            let Ok(setter_body) = body(image, setter) else {
                continue;
            };
            let store = setter_body
                .iter()
                .find(|l| l.text == format!("mov [rcx+{page_offset:X}h],dl"));
            let Some(store) = store else { continue };
            need(
                &setter_body,
                &[
                    "mov rsi,r8",
                    "mov rdi,rcx",
                    &format!(
                        "mov byte ptr [rcx+{:X}h],0",
                        page_offset.checked_sub(1).ok_or("invalid page offset")?
                    ),
                    &format!(
                        "mov byte ptr [rcx+{:X}h],1",
                        page_offset.checked_sub(3).ok_or("invalid page offset")?
                    ),
                    "add rcx,1B8h",
                    "mov byte ptr [rdi+1B8h],0FFh",
                    "mov rdx,rsi",
                ],
                "shared native setter state/ownership",
            )?;
            if !update_body.windows(3).any(|p| {
                p[0].text == "cmp al,2"
                    && p[1].text.starts_with("jne ")
                    && p[2].text.starts_with("lea r8,")
            }) {
                return Err("native row route-attempt fallback changed".into());
            }
            navigation.push((update, setter, store.addr));
        }
    }
    navigation.sort_unstable();
    navigation.dedup();
    let (row_navigation, page_setter, page_setter_store) =
        one(&navigation, "native row shared page setter")?;
    let construct = indirect(&lines, 0x130)?;
    let frame = indirect(&lines, 0x148)?;
    if construct.dispatch_pointer != frame.dispatch_pointer {
        return Err("official native services use different dispatch ABIs".into());
    }
    // Exact current caller contracts. No legacy R9=Items or direct-call callee ABI is inferred.
    let construct_at = lines
        .iter()
        .position(|l| l.addr == construct.call)
        .ok_or("construct vanished")?;
    need(
        &lines[construct_at.saturating_sub(28)..construct_at],
        &[
            "lea r9,[rbp-10h]",
            "mov [r9+10h],rcx",
            "movaps [r9],xmm0",
            "movups xmm0,[rbp+18C8h]",
            "movaps [rbp+0C60h],xmm0",
            "mov [rbp+0C70h],rcx",
            "mov [rsp+30h],rcx",
            "mov [rsp+28h],rdi",
            "mov [rsp+20h],r14",
        ],
        "indirect Vec transfer ABI",
    )?;
    // Missing service path owns and drops BOTH source Vecs before returning no element.
    if !lines[..construct_at]
        .windows(8)
        .any(|w| calls(w).iter().filter(|(_, t)| *t == vec_drop).count() == 2)
    {
        return Err("native missing-service Vec cleanup changed".into());
    }
    let frame_at = lines
        .iter()
        .position(|l| l.addr == frame.call)
        .ok_or("frame vanished")?;
    let before = &lines[frame_at.saturating_sub(65)..frame_at];
    need(
        before,
        &[
            &format!("mov al,[rax+{page_offset:X}h]"),
            "mov [rbp+1660h],al",
            "mov [rbp+1658h],rax",
            "mov [rbp+1650h],rax",
            "lea rcx,[rbp+1650h]",
            "mov [rsp+38h],rcx",
            "movss [rsp+30h],xmm6",
            "mov [rsp+48h],rcx",
            "mov [rsp+40h],rcx",
        ],
        "borrowed final selection/frame ABI",
    )?;
    let publication = service_publication(image, &lines, construct, frame)?;
    let geometry = selection_geometry(image, &lines, &publication, construct, frame, page_offset)?;
    let native_comparison = native_comparison(image, &lines, group_table, &geometry, construct)?;
    let ordinary_row = ordinary_row(image, row, item_drop, publication.convert_item)?;
    let header_divider = header_divider(
        image,
        header,
        row,
        item_drop,
        publication.convert_item,
        ordinary_row.string_drop,
    )?;
    let render_abi = render_abi(image, render, row_navigation, &publication)?;
    Ok(Sidebar {
        render,
        source_location,
        group_table,
        header_call,
        header,
        row_call,
        row,
        push,
        grow: None,
        item_size: 0xa8,
        item_drop,
        vec_drop,
        compound_child_offset: 0x50,
        callback_vtable,
        callback,
        callback_bytes: 0x60,
        callback_page_offset,
        callback_weak_entity_offset,
        row_navigation,
        page_setter,
        page_offset,
        page_setter_store,
        construct,
        frame,
        publication,
        geometry,
        native_comparison,
        ordinary_row,
        header_divider,
        render_abi,
        selection_index_offset: 8,
        selection_page_offset: 16,
    })
}

pub fn locate(image: &Image<'_>, page_offset: usize) -> Result<Sidebar, String> {
    locate_scanned(&ReferenceScan::new(image), page_offset)
}

