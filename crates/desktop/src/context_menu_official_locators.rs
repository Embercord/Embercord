//! Offline evidence for the official chat menu boundary. Never installs a hook.
//!
//! Both builders consume two owned inputs. The older layout uses two flags
//! after scale. The newer layout takes a single settings input there and moves
//! larger items inline. Contribution metadata additionally proves the
//! selected Message, Action2 ownership and native Context callback boundaries.
//! No metadata result enables the legacy runtime adapter.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{
    image::Image,
    x86::{self, Abi, Line},
};

#[path = "context_menu_official_locators/current_builder.rs"]
mod current_builder;
#[path = "context_menu_official_locators/current_group.rs"]
mod current_group;
#[path = "context_menu_official_locators/current_guild.rs"]
mod current_guild;
#[path = "context_menu_official_locators/current_post.rs"]
mod current_post;
#[path = "context_menu_official_locators/current_selected.rs"]
mod current_selected;
#[path = "context_menu_official_locators/current_ui.rs"]
mod current_ui;
#[path = "context_menu_official_locators/current_user.rs"]
mod current_user;

#[path = "context_menu_official_locators/current_action.rs"]
mod current_action;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum ControlStores {
    Flags(usize, usize),
    Settings(usize),
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum Insertion {
    Push(usize),
    Grow(usize),
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Caller {
    pub function: usize,
    pub call: usize,
    pub float_stack_store: usize,
    pub controls: ControlStores,
    pub app_stack_store: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub build: usize,
    pub source_location: usize,
    pub callers: [Caller; 2],
    pub owned_input_drop: usize,
    pub owned_context_drop: usize,
    pub owned_context_clone: Option<usize>,
    pub input_bytes: usize,
    pub context_bytes: usize,
    pub insertion: Insertion,
    pub item_bytes: usize,
    /// The multiplication instruction is also a useful offline negative witness.
    pub item_stride_witness: usize,
    pub flatten_groups: usize,
}

impl Metadata {
    /// Metadata is deliberately insufficient to authorize the legacy hook.
    pub fn require_runtime_implementation(&self) -> Result<(), String> {
        Err("official message menu: the official contribution runtime adapter and real-client acceptance are not implemented".into())
    }
}

fn fail(label: &str) -> String {
    format!("official message menu: {label}")
}
fn one<T: Copy>(values: &[T], label: &str) -> Result<T, String> {
    match values {
        [v] => Ok(*v),
        _ => Err(fail(&format!("{label}: {} candidates", values.len()))),
    }
}
fn body(s: &ReferenceScan<'_, '_>, at: usize, cap: usize) -> Result<Vec<Line>, String> {
    let (a, b) = s
        .function_bounds(at)
        .ok_or_else(|| fail("unwind bounds absent"))?;
    if a != at || b <= a || b - a > cap || !s.is_code(at) {
        return Err(fail("function ownership/size changed"));
    }
    Ok(x86::disasm(
        s.read(a, b - a).ok_or_else(|| fail("body unmapped"))?,
        a,
        usize::MAX,
    ))
}
fn has(lines: &[Line], text: &str) -> bool {
    lines.iter().any(|l| l.text == text)
}
fn need(lines: &[Line], expected: &[&str], label: &str) -> Result<(), String> {
    if expected.iter().all(|text| has(lines, text)) {
        Ok(())
    } else {
        Err(fail(label))
    }
}
fn calls(lines: &[Line]) -> Vec<(usize, usize)> {
    lines
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target.map(|target| (l.addr, target)))
        .collect()
}

fn same_native_copy(s: &ReferenceScan<'_, '_>, left: usize, right: usize) -> Result<bool, String> {
    let a = body(s, left, 0x100)?;
    let b = body(s, right, 0x100)?;
    Ok(a.len() == b.len()
        && a.iter().zip(&b).all(|(x, y)| {
            let (Some(a), Some(b)) = (s.read(x.addr, x.len), s.read(y.addr, y.len)) else {
                return false;
            };
            if a.first() == Some(&0xe8) && a.len() == 5 {
                b.first() == Some(&0xe8)
                    && b.len() == 5
                    && x.target.is_some()
                    && x.target == y.target
            } else {
                a == b
            }
        }))
}

/// Static proof for the user menu family. This does not distinguish an
/// actual sidebar invocation from a user menu opened elsewhere.
pub(crate) fn verify_user_menu(
    s: &ReferenceScan<'_, '_>,
    (menu, contribution): (&Metadata, &ContributionMetadata),
) -> Result<(usize, Vec<usize>), String> {
    if matches!(menu.insertion, Insertion::Grow(_)) {
        let user = current_user::verify_user_menu(s, (menu, contribution))?;
        current_group::verify_style(s, menu, contribution)?;
        return Ok(user);
    }
    let pinned = |start: usize, len: usize, digest: &str| {
        s.function_bounds(start) == Some((start, start + len))
            && s.read(start, len)
                .is_some_and(|bytes| embercord_core::install::sha256(bytes) == digest)
    };
    let mut candidates = Vec::new();
    for anchor in s.find_bytes(b"DMUserContextMenuCopy Channel ID") {
        for reference in s.code_refs(anchor..anchor + 1) {
            // This body checks the first option of the fifth argument before
            // passing its value to Copy Channel ID. Other variants omit it.
            if pinned(
                reference.function,
                17567,
                "6cfb28b1b9f699f53c52c158773f1056ca1348ba565b87c5aff9f7b18fd52600",
            ) {
                candidates.push(reference.function);
            }
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    let builder = one(&candidates, "user menu with channel copy")?;
    let lines = body(s, builder, 0x5000)?;
    need(
        &lines,
        &[
            "mov rdi,[rbp+1650h]",
            "mov rax,[rdi]",
            "mov [rbp+1590h],rax",
            "mov rax,[rdi+8]",
            "mov [rbp+1560h],rax",
            "cmp byte ptr [rbp+1590h],0",
            "mov r8,[rbp+1560h]",
        ],
        "user menu optional channel",
    )?;
    let targets: Vec<_> = calls(&lines).into_iter().map(|(_, f)| f).collect();
    // Phoenix emitted separate copies in the two UI modules. Require every
    // byte to agree except direct call displacements, and resolve those to
    // the same callees (allocator, variant projection and string cleanup).
    let same_copy = |left, right| same_native_copy(s, left, right);
    if !targets.iter().any(
        |&f| matches!(menu.insertion, Insertion::Push(push) if same_copy(push,f).unwrap_or(false)),
    ) {
        return Err(fail("user menu item push differs from chat"));
    }
    let find = |targets: &[usize], len, digest: &str| {
        targets
            .iter()
            .copied()
            .find(|&at| pinned(at, len, digest))
            .ok_or_else(|| fail(&format!("user menu conversion of {len} bytes")))
    };
    find(
        &targets,
        580,
        "ce76b05ffc148bf04dc5f33fb0729681319d2984523bf56d63648b749065335d",
    )?;
    let finish = find(
        &targets,
        163,
        "2851d5307b7b82d93b5f8f7c1ead6d575da0262180dc5e57edcf732faac41743",
    )?;
    let children: Vec<_> = calls(&body(s, finish, 163)?)
        .into_iter()
        .map(|(_, f)| f)
        .collect();
    let convert = find(
        &children,
        851,
        "48baa0ec3f0bd7c6a71f738914aed56e9a7a21ac2403407c56bc28145892db0d",
    )?;
    // Both the builder and its final in-place conversion assign IDs. Their
    // owned-string wrapper and chat's borrowed-string wrapper must converge
    // on exactly the same Item implementation, independent of stride.
    let owned = find(
        &targets,
        144,
        "b4b4ac564470e03a412dcd17d44bc1c9b2f9b89039ad6c1a8ccd61fa843b6e49",
    )?;
    let core = |wrapper| {
        calls(&body(s, wrapper, 0x100)?)
            .last()
            .map(|p| p.1)
            .ok_or_else(|| fail("item ID core"))
    };
    if !calls(&body(s, convert, 851)?)
        .iter()
        .any(|&(_, f)| f == owned)
        || !same_copy(core(owned)?, core(contribution.action.with_id)?)?
    {
        return Err(fail("user menu output item ID ownership differs from chat"));
    }
    // The Mark As Read action receives the literal ID before disabled-state
    // conversion. Verify that inline IDs have the same representation as chat.
    let mark = find(
        &targets,
        147,
        "4ac3c4d701828967de13f0e414b709cd71c66a16ae6b7262ba1c49fba8d538a6",
    )?;
    let with_id = contribution.action.with_id;
    let utf8 = calls(&body(s, mark, 147)?)[0].1;
    if !lines.iter().any(|l| {
        l.target
            .is_some_and(|t| s.read(t, 17) == Some(b"mark-channel-read"))
    }) || !same_copy(core(mark)?, core(with_id)?)?
        || utf8 != calls(&body(s, with_id, 0x100)?)[0].1
        || !pinned(
            utf8,
            113,
            "77d15998227c4d5e01419e8375e71ebbb4bb5b2427618fdf53860b6caa3fec69",
        )
        || !pinned(
            calls(&body(s, utf8, 113)?)[0].1,
            297,
            "0d3455ebec98bc54a1540c2eb47055438ea6ffcfd8f3ec1e3f53a02067f820cd",
        )
    {
        return Err(fail("inline Mark As Read ID changed"));
    }

    // Group DM Leave Group applies danger (2) to this same props variant.
    // Use this only as a style witness, not authorization for a group hook.
    let mut groups = Vec::new();
    for anchor in s.find_bytes(b"Leave GroupLEAVE_GROUP_DMCopy Channel ID") {
        for r in s.code_refs(anchor..anchor + 1) {
            if pinned(
                r.function,
                2982,
                "c93303d218eb28bc12a8bdd1473b20de20f55a11e261f47e9029b8cf67bfaf8f",
            ) {
                groups.push(r.function);
            }
        }
    }
    let group = body(s, unique(groups, "group DM Leave Group")?, 2982)?;
    let style = after(&group, "mov r8b,2")?;
    if !pinned(
        style,
        33,
        "38834f2faebc136bc750cc9ea66e18209cb76a0e7f25ad6597da59bb1775c275",
    ) {
        return Err(fail("Leave Group style wrapper changed"));
    }
    let setter = one(&calls(&body(s, style, 33)?), "style setter")?.1;
    if !pinned(
        setter,
        58,
        "65d9016b7769286d407630f49d32c5631259727388190df808d8d44d093ba409",
    ) {
        return Err(fail("Leave Group style setter changed"));
    }
    let setter = body(s, setter, 58)?;
    need(
        &setter,
        &["mov [rax+1DDh],cl", "mov ecx,210h"],
        "danger field and item move",
    )?;
    if one(&calls(&setter), "style projection")?.1 != calls(&body(s, core(with_id)?, 0x100)?)[0].1
        || contribution.action.props_offset != 0x20
        || contribution.action.action_tag != 2
        || menu.item_bytes != 0x210
    {
        return Err(fail("ID and danger props projection disagreement"));
    }
    // The seven Win64 arguments include the output, user, optional guild
    // pair, owned options, Window and App. Recognize only reviewed callers
    // which can supply a channel. The other wrappers hardcode None.
    let mut sites = Vec::new();
    for r in s.code_refs(builder..builder + 1) {
        if !r.line.text.starts_with("call ") || r.line.target != Some(builder) || r.line.len != 5 {
            continue;
        }
        let Some((a, b)) = s.function_bounds(r.function) else {
            continue;
        };
        let digest = match b - a {
            120 => "91d84bd1a47db7b3da46fa9a086091bfa3e2ff16bede453651bc88d0a9ce1c08",
            137 => "ba331348b7973b32e5434e8eb5c7adb05de85e79e6758f8bbec969e6bba18dbe",
            287 => "6f1f7516c9fd798979a72e2fe8f6ded6d19e9249ad50c779075ab485adb2d017",
            348 => "9ed6a2f2bce5b91669a28f21faa76760dc7f6494c6bce4f3bb32ab417690fa0b",
            164 => "97adac23a571004e9ede2e95846604e3bc8387887fb488a88a06f4b293cdb1ee",
            252 => "a6d622093bf2defea7d2a480f79665626159c2522f9e9dae5d60a21397078953",
            136 => "483706cabd520c865fd44662ec7a6c62ad2d0c36173446941e78fb9b44c72bdc",
            _ => continue,
        };
        if !pinned(a, b - a, digest)
            || !calls(&body(s, a, 0x200)?).contains(&(r.line.addr, builder))
        {
            return Err(fail("user menu caller ABI changed"));
        }
        sites.push(r.line.addr);
    }
    sites.sort_unstable();
    sites.dedup();
    if sites.len() != 7 {
        return Err(fail("user menu optional channel callers"));
    }
    Ok((builder, sites))
}

/// Group DMs invoke the builder indirectly. Attach at its one final Vec
/// conversion, before returning to the popup. At this site R14 still holds
/// the same channel used by the native Copy Channel ID action.
pub(crate) fn verify_group_dm_menu(
    s: &ReferenceScan<'_, '_>,
    menu: &Metadata,
) -> Result<(usize, usize), String> {
    if matches!(menu.insertion, Insertion::Grow(_)) {
        return current_group::verify_group_dm_menu(s, menu);
    }
    let pinned = |at, len, digest: &str| {
        s.read(at, len)
            .is_some_and(|bytes| embercord_core::install::sha256(bytes) == digest)
    };
    let mut groups = Vec::new();
    for anchor in s.find_bytes(b"Leave GroupLEAVE_GROUP_DMCopy Channel ID") {
        for r in s.code_refs(anchor..anchor + 1) {
            if s.function_bounds(r.function) == Some((r.function, r.function + 2982))
                && pinned(
                    r.function,
                    2982,
                    "c93303d218eb28bc12a8bdd1473b20de20f55a11e261f47e9029b8cf67bfaf8f",
                )
            {
                groups.push(r.function);
            }
        }
    }
    let lines = body(s, unique(groups, "Group DM builder")?, 2982)?;
    need(
        &lines,
        &["mov r14,rdx", "mov r8,r14"],
        "Group DM target copy",
    )?;
    let sites: Vec<_> = lines
        .windows(2)
        .filter_map(|p| {
            (p[0].text == "mov rcx,[rbp+1058h]" && p[1].text.starts_with("call ") && p[1].len == 5)
                .then(|| p[1].target.map(|target| (p[1].addr, target)))
                .flatten()
        })
        .collect();
    let (site, wrapper) = one(&sites, "Group DM return Vec conversion")?;
    let jump = leaf(s, wrapper, 5, 1, &[], "Group DM conversion jump")?;
    let inner = jump
        .first()
        .filter(|l| l.len == 5 && l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .ok_or_else(|| fail("Group DM conversion jump"))?;
    if s.function_bounds(inner) != Some((inner, inner + 580))
        || !pinned(
            inner,
            580,
            "54c170c8bab73d3e686bd798b9ad802d90ab5090b782230acdc6970245f828c0",
        )
    {
        return Err(fail("Group DM conversion changed"));
    }
    let convert = body(s, inner, 580)?;
    need(
        &convert,
        &[
            "mov [rbp+5D0h],rcx",
            "mov [rbp+610h],rdx",
            "mov r8d,210h",
            "mov [rax+10h],rcx",
            "movups [rax],xmm0",
        ],
        "Group DM owned Vec output",
    )?;
    if !calls(&convert)
        .iter()
        .any(|&(_, f)| matches!(menu.insertion,Insertion::Push(push) if same_native_copy(s,push,f).unwrap_or(false)))
    {
        return Err(fail("Group DM conversion item allocator differs from chat"));
    }
    Ok((site, wrapper))
}

/// Verify final conversion for direct and indirect guild channel menu callers.
/// The two builders keep the scoped channel in distinct initialized frame slots.
pub(crate) fn verify_guild_channel_menu(
    s: &ReferenceScan<'_, '_>,
    menu: &Metadata,
    group_converter: usize,
) -> Result<[(usize, usize, i32); 3], String> {
    if matches!(menu.insertion, Insertion::Grow(_)) {
        return current_guild::verify_guild_channel_menu(s, menu, group_converter);
    }
    let pinned = |at, len, digest: &str| {
        s.function_bounds(at) == Some((at, at + len))
            && s.read(at, len)
                .is_some_and(|bytes| embercord_core::install::sha256(bytes) == digest)
    };
    let mut candidates = Vec::new();
    for anchor in s.find_bytes(b"Copy Channel IDCOPY_ID_CHANNELEdit Channel") {
        for r in s.code_refs(anchor..anchor + 1) {
            if pinned(
                r.function,
                7837,
                "b4d369ed2647ec3d38c2bd8ce7fdf0378d409d4809be53704e14e67624d7120e",
            ) {
                candidates.push(r.function);
            }
        }
    }
    let builder = unique(candidates, "guild channel builder")?;
    let lines = body(s, builder, 7837)?;
    need(
        &lines,
        &["mov r14,rdx", "mov [rbp+19F0h],r14", "lea rdx,[rbp+19F0h]"],
        "guild builder looks up the targeted channel",
    )?;
    let targets = calls(&lines);
    let final_call = |digest| -> Result<_, String> {
        let matches: Vec<_> = targets
            .iter()
            .copied()
            .filter(|&(_, f)| pinned(f, 692, digest))
            .collect();
        let (site, converter) = one(&matches, "guild aggregate conversion")?;
        let finish = body(s, converter, 692)?;
        if !calls(&finish)
            .iter()
            .any(|&(_, f)| matches!(menu.insertion,Insertion::Push(push) if same_native_copy(s,push,f).unwrap_or(false)))
        {
            return Err(fail("guild aggregate converter does not use native Items"));
        }
        if !lines
            .windows(2)
            .any(|p| p[0].text == "mov rcx,[rbp+1A00h]" && p[1].addr == site)
        {
            return Err(fail("guild conversion does not write the builder output"));
        }
        Ok((site, converter, 0x19f0))
    };
    let inline = final_call("5356d0a4d33bf01b4ee468149154d81d2350dd4d9990d454bd15bd7073ddf1fa")?;
    let grouped = final_call("f0daa77919d39f8f774a8c180dc76f251a50a61e90419d87da0b8a2975b30011")?;

    let fallback: Vec<_> = targets
        .iter()
        .copied()
        .filter(|&(_, f)| {
            pinned(
                f,
                10030,
                "95b1a4e6bfa97f83e3d20e18f5cdcc8a063d7057b5ebccea3df7003aee7b10ff",
            )
        })
        .collect();
    let (_, fallback) = one(&fallback, "guild fallback builder")?;
    let lines = body(s, fallback, 10030)?;
    need(
        &lines,
        &["mov [rbp+16B8h],rdx", "lea rdx,[rbp+16B8h]"],
        "guild fallback looks up the targeted channel",
    )?;
    let returns: Vec<_> = calls(&lines)
        .into_iter()
        .filter(|&(_, f)| f == group_converter)
        .collect();
    let (site, converter) = one(&returns, "guild fallback final conversion")?;
    if !lines
        .windows(2)
        .any(|p| p[0].text == "mov rcx,[rbp+16C0h]" && p[1].addr == site)
    {
        return Err(fail("guild fallback does not write the builder output"));
    }
    Ok([inline, grouped, (site, converter, 0x16b8)])
}

/// Two post menus construct their Copy Thread ID item from the thread value
/// saved in R15. The final conversion on each path returns owned menu items.
pub(crate) fn verify_forum_post_menus(
    s: &ReferenceScan<'_, '_>,
    menu: &Metadata,
) -> Result<[(usize, usize); 2], String> {
    let pinned = |at, len, digest: &str| {
        s.function_bounds(at) == Some((at, at + len))
            && s.read(at, len)
                .is_some_and(|bytes| embercord_core::install::sha256(bytes) == digest)
    };
    if menu.item_bytes == 0x220 {
        return current_post::verify_forum_post_menus(s, menu);
    }
    let mut copies = Vec::new();
    for anchor in s.find_bytes(b"Copy Thread ID") {
        for r in s.code_refs(anchor..anchor + 1) {
            if pinned(
                r.function,
                342,
                "e1b388c7ea6ef5b42ac3ab0fc663b9ef8d7ecb3b5e2a6b868fd96291b637746a",
            ) {
                copies.push(r.function);
            }
        }
    }
    let copy_thread = unique(copies, "Copy Thread ID item")?;
    let mut sites = Vec::new();
    for r in s.code_refs(copy_thread..copy_thread + 1) {
        if !r.line.text.starts_with("call ") || r.line.target != Some(copy_thread) {
            continue;
        }
        let parent = r.function;
        let (len, converter) = if pinned(
            parent,
            1366,
            "d481f296b531991961b33e78851461ada7fb34a6ba210b997155232a05c6526b",
        ) {
            (
                1366,
                "bb810470879b844cec4e7e491d441177d4da99611e990cb3be704b95cf39478f",
            )
        } else if pinned(
            parent,
            1374,
            "ccb3b22160e4f3825d640f2704ba043ab174e247b4718fd5fc500108d30bcedc",
        ) {
            (
                1374,
                "88b0f9895186c63c2bee56543e73b76e91e50df1d5b05a00f7b127a92c971060",
            )
        } else {
            return Err(fail("post menu caller ABI changed"));
        };
        let lines = body(s, parent, len)?;
        need(
            &lines,
            &["mov r15,rdx", "mov rdx,r15"],
            "post menu thread value",
        )?;
        let candidate: Vec<_> = calls(&lines)
            .into_iter()
            .filter(|&(site, target)| site > r.line.addr && pinned(target, 364, converter))
            .collect();
        let (site, converter) = one(&candidate, "post menu final conversion")?;
        let finish = body(s, converter, 364)?;
        // The converter concatenates a Vec of this Item type into the returned
        // Vec. A shared separator push proves the same element size and allocator.
        if !calls(&finish)
            .iter()
            .any(|&(_, f)| matches!(menu.insertion,Insertion::Push(push) if same_native_copy(s,push,f).unwrap_or(false)))
        {
            return Err(fail("post menu output item allocator differs from chat"));
        }
        sites.push((site, converter));
    }
    sites.sort_unstable();
    sites.dedup();
    sites
        .try_into()
        .map_err(|_| fail("expected two post menu conversions"))
}
fn source(s: &ReferenceScan<'_, '_>, lines: &[Line]) -> Result<usize, String> {
    let mut found = Vec::new();
    for location in lines
        .iter()
        .filter(|l| l.text.starts_with("lea "))
        .filter_map(|l| l.target)
    {
        let Some((path, len)) = s.read_usize(location).zip(s.read_usize(location + 8)) else {
            continue;
        };
        if !(64..=1024).contains(&len) {
            continue;
        }
        let Some(path) = s.read(path, len).and_then(|b| std::str::from_utf8(b).ok()) else {
            continue;
        };
        if path
            .replace('\\', "/")
            .ends_with("discord-desktop-chat/src/chat/context_menu.rs")
            && s.read_u32(location + 16)
                .is_some_and(|v| (1..=10000).contains(&v))
            && s.read_u32(location + 20)
                .is_some_and(|v| (1..=1000).contains(&v))
        {
            found.push(location);
        }
    }
    found.sort_unstable();
    found.dedup();
    // The builder legitimately references several lines of this exact source
    // file. Each record passed the path and Rust Location checks independently.
    found
        .first()
        .copied()
        .ok_or_else(|| fail("chat source Location absent"))
}
fn after(lines: &[Line], setup: &str) -> Result<usize, String> {
    let matches = lines
        .windows(2)
        .filter_map(|p| {
            (p[0].text == setup && p[1].text.starts_with("call "))
                .then_some(p[1].target)
                .flatten()
        })
        .collect::<Vec<_>>();
    one(&matches, setup)
}

pub fn locate_scanned(s: &ReferenceScan<'_, '_>) -> Result<Metadata, String> {
    if Abi::of(s) != Abi::Win64 || s.pointer_width != 8 {
        return Err(fail("requires Win64"));
    }
    let mut builders = Vec::new();
    for anchor in s.find_bytes(b"MessageContextMenu") {
        for r in s.code_refs(anchor..anchor + 18) {
            if !r.line.text.starts_with("lea r8,[") {
                continue;
            }
            let Ok(lines) = body(s, r.function, 0x4000) else {
                continue;
            };
            if let Ok(location) = source(s, &lines) {
                builders.push((r.function, location));
            }
        }
    }
    builders.sort_unstable();
    builders.dedup();
    let (build, source_location) = one(&builders, "source-anchored chat builder")?;
    let lines = body(s, build, 0x4000)?;
    if has(&lines, "mov eax,1208h") {
        return current_builder::locate(s, build, source_location);
    }
    need(
        &lines,
        &[
            "mov eax,1138h",
            "sub rsp,rax",
            "lea rbp,[rsp+80h]",
            "mov [rbp+0FD8h],rcx",
            "mov [rbp+1058h],rdx",
            "mov [rbp+1068h],r8",
            "mov rbx,r9",
            "mov al,[rbp+1128h]",
            "mov cl,[rbp+1130h]",
            "mov r8,[rbp+1138h]",
            "movss xmm3,[rbp+1120h]",
            "mov rax,[rbp+0FD8h]",
        ],
        "builder eight-argument ABI",
    )?;

    // Both independent call sites prove the stack types and App pointer. The
    // register arguments retain the hidden result pointer and two owned inputs.
    let mut callers = Vec::new();
    let mut context_clones = Vec::new();
    for r in s.code_refs(build..build + 1) {
        if !r.line.text.starts_with("call ") || r.line.target != Some(build) {
            continue;
        }
        let caller = body(s, r.function, 0x1000)?;
        let at = caller
            .iter()
            .position(|l| l.addr == r.line.addr)
            .ok_or_else(|| fail("caller vanished"))?;
        let before = &caller[at.saturating_sub(12)..at];
        let clones = calls(&caller[..at])
            .into_iter()
            .filter_map(|(_, target)| {
                let clone = body(s, target, 0x100).ok()?;
                [
                    "add rdi,20h",
                    "movups [rsi],xmm0",
                    "movups [rsi+10h],xmm1",
                    "movups [rsi+20h],xmm0",
                    "movups [rsi+30h],xmm1",
                ]
                .iter()
                .all(|text| has(&clone, text))
                .then_some(target)
            })
            .collect::<Vec<_>>();
        context_clones.push(one(&clones, "owned 0x40-byte context clone")?);
        let (flag1, flag2, app) = if has(before, "mov [rsp+38h],rbx") {
            need(
                before,
                &[
                    "mov [rsp+30h],r14b",
                    "mov [rsp+28h],r12b",
                    "movss [rsp+20h],xmm0",
                    "lea rcx,[rbp+0C0h]",
                    "mov rdx,rbp",
                    "lea r8,[rbp-40h]",
                    "mov r9,rdi",
                ],
                "retained caller stack/register ABI",
            )?;
            (
                "mov [rsp+28h],r12b",
                "mov [rsp+30h],r14b",
                "mov [rsp+38h],rbx",
            )
        } else {
            need(
                before,
                &[
                    "mov [rsp+38h],r15",
                    "mov [rsp+30h],r12b",
                    "mov [rsp+28h],r13b",
                    "movss [rsp+20h],xmm0",
                    "lea rcx,[rbp+228h]",
                    "lea rdx,[rbp+168h]",
                    "lea r8,[rbp+0B0h]",
                    "mov r9,r14",
                ],
                "direct caller stack/register ABI",
            )?;
            need(
                &caller[..at],
                &["mov ecx,0C0h", "rep movsb [rdi],[rsi]"],
                "owned input copy size",
            )?;
            (
                "mov [rsp+28h],r13b",
                "mov [rsp+30h],r12b",
                "mov [rsp+38h],r15",
            )
        };
        let witness = |text| {
            before
                .iter()
                .find(|l| l.text == text)
                .map(|l| l.addr)
                .ok_or_else(|| fail("caller witness missing"))
        };
        callers.push(Caller {
            function: r.function,
            call: r.line.addr,
            float_stack_store: witness("movss [rsp+20h],xmm0")?,
            controls: ControlStores::Flags(witness(flag1)?, witness(flag2)?),
            app_stack_store: witness(app)?,
        });
    }
    callers.sort_unstable_by_key(|c| c.call);
    let callers: [Caller; 2] = callers
        .try_into()
        .map_err(|_| fail("expected both independent builder callers"))?;
    if callers[0].function == callers[1].function {
        return Err(fail("caller ownership is not independent"));
    }
    context_clones.sort_unstable();
    context_clones.dedup();
    let owned_context_clone = one(&context_clones, "shared owned context clone")?;
    let teardown = &lines[lines.len().saturating_sub(35)..];
    let owned_input_drop = after(teardown, "mov rcx,[rbp+1058h]")?;
    let input_drop = body(s, owned_input_drop, 0x200)?;
    need(
        &input_drop,
        &[
            "add rcx,70h",
            "lea rcx,[rax+18h]",
            "lea rcx,[rax+30h]",
            "lea rcx,[rax+98h]",
            "lea rcx,[rax+50h]",
            "add rcx,78h",
        ],
        "owned input teardown",
    )?;
    let owned_context_drop = after(teardown, "mov rcx,[rbp+1068h]")?;
    need(
        &body(s, owned_context_drop, 0x100)?,
        &["add rcx,8", "add rcx,28h"],
        "both retained context members dropped",
    )?;

    let mut pushes = Vec::new();
    let mut flatten = Vec::new();
    for (_, target) in calls(&lines) {
        let Ok(callee) = body(s, target, 0x300) else {
            continue;
        };
        if has(&callee, "imul rdi,r14,210h") {
            need(
                &callee,
                &[
                    "mov r14,[rcx+10h]",
                    "cmp r14,[rcx]",
                    "add rdi,[rbx+8]",
                    "mov ecx,210h",
                    "rep movsb [rdi],[rsi]",
                    "mov [rbx+10h],r14",
                ],
                "native item Vec move",
            )?;
            let witness = callee
                .iter()
                .find(|l| l.text == "imul rdi,r14,210h")
                .ok_or_else(|| fail("stride vanished"))?
                .addr;
            pushes.push((target, witness));
        }
        if has(&callee, "imul r12,[rdx+10h],18h") && has(&callee, "add r13,18h") {
            need(
                &callee,
                &["mov [rsi+10h],rax", "movups [rsi],xmm0"],
                "flattened native output Vec",
            )?;
            flatten.push(target);
        }
    }
    pushes.sort_unstable();
    pushes.dedup();
    flatten.sort_unstable();
    flatten.dedup();
    let (push, item_stride_witness) = one(&pushes, "native item push")?;
    let flatten_groups = one(&flatten, "native menu group flatten")?;
    if !calls(&body(s, flatten_groups, 0x300)?)
        .iter()
        .any(|(_, target)| *target == push)
    {
        return Err(fail(
            "flatten output and builder disagree about native item type",
        ));
    }
    Ok(Metadata {
        build,
        source_location,
        callers,
        owned_input_drop,
        owned_context_drop,
        owned_context_clone: Some(owned_context_clone),
        input_bytes: 0xc0,
        context_bytes: 0x40,
        insertion: Insertion::Push(push),
        item_bytes: 0x210,
        item_stride_witness,
        flatten_groups,
    })
}

pub fn locate(image: &Image<'_>) -> Result<Metadata, String> {
    locate_scanned(&ReferenceScan::new(image))
}

/// A pre-original borrow only. The builder consumes the input and both Message
/// owners; contributors must copy IDs/text rather than retain these pointers.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectedMessage {
    pub owner_offset: usize,
    pub input_id_offset: usize,
    pub message_id_offset: usize,
    pub channel_id_offset: usize,
    pub message_bytes: usize,
    pub owner_clone: Option<usize>,
    pub message_clone: usize,
    pub owner_drop: usize,
    pub message_drop: usize,
    pub owner_free: usize,
    pub debug_fields: usize,
    pub serialized_fields: usize,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action2 {
    pub utility: Option<usize>,
    pub utility_wrapper: Option<usize>,
    pub descriptor_converter: Option<usize>,
    pub descriptor_loop: Option<usize>,
    pub core: usize,
    pub props_new: usize,
    pub with_id: usize,
    pub item_drop: usize,
    pub props_drop: usize,
    pub vec_drop: usize,
    pub rc_drop: usize,
    pub rc_drop_last: usize,
    pub rc_free: usize,
    pub native_callback_vtable: usize,
    pub native_callback: usize,
    pub native_capture_drop: usize,
    pub props_offset: usize,
    pub props_bytes: usize,
    pub handler_tag_offset: usize,
    pub handler_offset: usize,
    pub action_tag: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action2Ui {
    pub convert_items: usize,
    pub handler_clone: usize,
    pub rc_clone: Option<usize>,
    pub register_callback: usize,
    pub publish_callbacks: usize,
    pub open_menus: Vec<usize>,
    pub select_callback: usize,
    pub clone_selected: usize,
    pub defer_capture: usize,
    pub defer_vtable: usize,
    pub defer_drop: usize,
    pub defer_once: usize,
    pub window_update: usize,
    pub window_closure_call: usize,
    pub invoke_handler: usize,
    pub update_entity: usize,
    pub update_call: usize,
    pub fn_call_witness: usize,
    pub fn_slot_witness: usize,
    pub fn_slot: usize,
    /// The callback's fourth argument is Context*, whose first word is App*.
    /// Its second argument is the native model, not a mouse event.
    pub context_app_offset: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContributionMetadata {
    pub selected: SelectedMessage,
    pub action: Action2,
    pub ui: Action2Ui,
}
impl ContributionMetadata {
    pub fn require_runtime_implementation(&self) -> Result<(), String> {
        Err("official message menu: native contribution adapter and real-client acceptance remain outstanding".into())
    }
}

fn checked_body(
    s: &ReferenceScan<'_, '_>,
    at: usize,
    cap: usize,
    expected: &[&str],
    label: &str,
) -> Result<Vec<Line>, String> {
    let b = body(s, at, cap)?;
    need(&b, expected, label)?;
    Ok(b)
}
// Some compiler-emitted leaf functions deliberately lack individual unwind
// records. Only a previously decoded direct call/jump target reaches this path.
fn leaf(
    s: &ReferenceScan<'_, '_>,
    at: usize,
    bytes: usize,
    count: usize,
    expected: &[&str],
    label: &str,
) -> Result<Vec<Line>, String> {
    if !s.is_code(at) {
        return Err(fail("leaf target is not code"));
    }
    let b = x86::disasm(
        s.read(at, bytes).ok_or_else(|| fail("leaf unmapped"))?,
        at,
        count,
    );
    need(&b, expected, label)?;
    Ok(b)
}
fn unique(mut values: Vec<usize>, label: &str) -> Result<usize, String> {
    values.sort_unstable();
    values.dedup();
    one(&values, label)
}
fn callee(
    s: &ReferenceScan<'_, '_>,
    b: &[Line],
    cap: usize,
    expected: &[&str],
    label: &str,
) -> Result<usize, String> {
    unique(
        calls(b)
            .into_iter()
            .filter_map(|(_, f)| {
                let b = body(s, f, cap).ok()?;
                expected.iter().all(|text| has(&b, text)).then_some(f)
            })
            .collect(),
        label,
    )
}
fn target_after(b: &[Line], setup: &str, op: &str) -> Result<usize, String> {
    unique(
        b.windows(2)
            .filter_map(|w| {
                (w[0].text == setup && w[1].text.starts_with(op))
                    .then_some(w[1].target)
                    .flatten()
            })
            .collect(),
        setup,
    )
}
fn stored_table(b: &[Line], store: &str) -> Result<usize, String> {
    unique(
        b.windows(2)
            .filter_map(|w| {
                (w[0].text.starts_with("lea ") && w[1].text == store)
                    .then_some(w[0].target)
                    .flatten()
            })
            .collect(),
        store,
    )
}
fn slot(s: &ReferenceScan<'_, '_>, table: usize, offset: usize) -> Result<usize, String> {
    s.read_usize(table + offset)
        .filter(|at| s.is_code(*at))
        .ok_or_else(|| fail("native vtable code slot changed"))
}
fn switch_branch(s: &ReferenceScan<'_, '_>, b: &[Line], index: usize) -> Result<usize, String> {
    let tables = b
        .windows(2)
        .filter_map(|w| {
            (w[0].text.starts_with("lea rcx,[") && w[1].text == "movsxd rax,[rcx+rax*4]")
                .then_some(w[0].target)
                .flatten()
        })
        .collect::<Vec<_>>();
    let table = one(&tables, "native variant switch table")?;
    let relative = s
        .read_u32(table + index * 4)
        .ok_or_else(|| fail("variant table unmapped"))? as i32;
    let branch = table.wrapping_add_signed(relative as isize);
    if !b.iter().any(|l| l.addr == branch) {
        return Err(fail("variant table leaves owner"));
    }
    Ok(branch)
}
fn field_offset(
    s: &ReferenceScan<'_, '_>,
    b: &[Line],
    base: &str,
    key: &[u8],
) -> Result<usize, String> {
    let mut found = Vec::new();
    for (i, l) in b.iter().enumerate() {
        if !l.text.starts_with("lea rdx,[")
            || l.target.is_none_or(|t| s.read(t, key.len()) != Some(key))
        {
            continue;
        }
        let before = &b[i.saturating_sub(6)..i];
        let after = &b[i..b.len().min(i + 8)];
        let immediate = match key.len() {
            2 => "2",
            10 => "0Ah",
            _ => return Err(fail("unsupported semantic field key length")),
        };
        if !has(after, &format!("mov r8d,{immediate}")) {
            continue;
        }
        for l in before {
            let prefix = format!("lea r9,[{base}+");
            if let Some(d) = l
                .text
                .strip_prefix(&prefix)
                .and_then(|v| v.strip_suffix("h]"))
                .and_then(|v| usize::from_str_radix(v, 16).ok())
            {
                found.push(d);
            }
        }
    }
    unique(found, "semantic Message field")
}

pub fn locate_action_scanned(
    s: &ReferenceScan<'_, '_>,
    m: &Metadata,
) -> Result<(SelectedMessage, Action2), String> {
    if matches!(m.insertion, Insertion::Grow(_)) {
        return Ok((
            current_selected::locate(s, m)?,
            current_action::locate(s, m)?,
        ));
    }
    let build = body(s, m.build, 0x4000)?;
    need(
        &build,
        &[
            "lea rcx,[rdx+70h]",
            "mov rax,[rcx+88h]",
            "mov [rbp+0F98h],rax",
            "mov rsi,[rbp+0F98h]",
            "mov [r8+108h],rsi",
        ],
        "selected Message/copy-ID capture",
    )?;
    let owner_clone = after(&build, "lea rcx,[rdx+70h]")?;
    let oc = checked_body(
        s,
        owner_clone,
        0x100,
        &[
            "mov rsi,rcx",
            "mov rdx,[rsi]",
            "mov ecx,2B0h",
            "rep movsb [rdi],[rsi]",
        ],
        "owned Message clone",
    )?;
    let message_clone = after(&oc, "lea rcx,[rbp-60h]")?;
    let mc = checked_body(
        s,
        message_clone,
        0x3000,
        &["movups xmm7,[rdx+1E8h]", "movups [rsi+1E8h],xmm7"],
        "same native Message identity through clone",
    )?;
    if !has(&mc, "movups xmm6,[rdx]") {
        return Err(fail("Message clone input changed"));
    }
    let owner_drop = after(&body(s, m.owned_input_drop, 0x200)?, "add rcx,70h")?;
    let od = checked_body(
        s,
        owner_drop,
        0x100,
        &["mov rcx,[rcx]", "mov rcx,[rbp-10h]"],
        "owned Message drop",
    )?;
    let message_drop = after(&od, "mov rcx,[rcx]")?;
    let owner_free = target_after(&od, "pop rbp", "jmp ")?;
    leaf(
        s,
        owner_free,
        32,
        4,
        &["mov rcx,[rcx]", "mov edx,2B0h", "mov r8d,8"],
        "Message owner deallocation",
    )?;
    if !s.is_code(message_drop) {
        return Err(fail("Message payload destructor is not code"));
    }

    // Both independent serializers label fields; neither is cast to ToValue.
    let mut debug = Vec::new();
    let mut serialized = Vec::new();
    for key in s.find_bytes(b"mention_everyone") {
        for r in s.code_refs(key..key + 16) {
            if !r.line.text.starts_with("lea rdx,[") {
                continue;
            }
            let Ok(b) = body(s, r.function, 0x1000) else {
                continue;
            };
            if has(&b, "mov rdi,[rdi]")
                && b.iter().any(|l| {
                    l.text.starts_with("lea r8,[")
                        && l.target.is_some_and(|t| s.read(t, 7) == Some(b"Message"))
                })
            {
                if field_offset(s, &b, "rdi", b"id") == Ok(0x1e8)
                    && field_offset(s, &b, "rdi", b"channel_id") == Ok(0x1f0)
                {
                    debug.push(r.function);
                }
            }
            if has(&b, "mov rsi,rcx")
                && field_offset(s, &b, "rsi", b"id") == Ok(0x1e8)
                && field_offset(s, &b, "rsi", b"channel_id") == Ok(0x1f0)
            {
                serialized.push(r.function);
            }
        }
    }
    let debug_fields = unique(debug, "Message debug identity fields")?;
    let serialized_fields = unique(serialized, "Message serialized identity fields")?;

    // Last utility group is a distinct variant1 closure, not an Action2.
    let group_core = unique(
        calls(&build)
            .into_iter()
            .filter_map(|(_, f)| {
                let b = body(s, f, 0x100).ok()?;
                if !has(&b, "lea rdi,[rbx+30h]") || !has(&b, "mov qword ptr [rbx],1") {
                    return None;
                }
                let table = stored_table(&b, "mov [rbx+10h],rax").ok()?;
                let callback = slot(s, table, 40).ok()?;
                (s.read_usize(table + 8) == Some(0x110)
                    && body(s, callback, 0x200).is_ok_and(|b| has(&b, "mov r14,[rdx+108h]")))
                .then_some(f)
            })
            .collect(),
        "chat utility group constructor",
    )?;
    let group = body(s, group_core, 0x100)?;
    let group_vtable = stored_table(&group, "mov [rbx+10h],rax")?;
    if s.read_usize(group_vtable + 8) != Some(0x110) || s.read_usize(group_vtable + 16) != Some(8) {
        return Err(fail("utility group capture layout"));
    }
    let utility_wrapper = slot(s, group_vtable, 40)?;
    if slot(s, group_vtable, 32)? != utility_wrapper {
        return Err(fail("utility Fn/FnMut disagree"));
    }
    let wrapper = checked_body(
        s,
        utility_wrapper,
        0x200,
        &[
            "mov r14,[rdx+108h]",
            "mov r8,r14",
            "imul rcx,[r12+10h],50h",
            "add rdi,0C8h",
        ],
        "selected ID reaches utility closure",
    )?;
    let utility = callee(
        s,
        &wrapper,
        0x1000,
        &["mov rbx,rcx", "push 50h", "mov qword ptr [rbx+8],8"],
        "Copy Message ID utility",
    )?;
    let utility_body = body(s, utility, 0x1000)?;
    if !utility_body.iter().any(|l| {
        l.text.starts_with("lea rax,[")
            && l.target
                .is_some_and(|t| s.read(t, 15) == Some(b"Copy Message ID"))
    }) {
        return Err(fail("selected ID utility semantics"));
    }
    need(
        &utility_body,
        &["mov [rbp-38h],r8", "lea rdx,[rbp-38h]"],
        "selected ID utility forwarding",
    )?;
    let descriptor_converter = callee(
        s,
        &wrapper,
        0x100,
        &["push 50h", "div rcx", "mov r8d,210h"],
        "utility native item converter",
    )?;
    let descriptor_loop = callee(
        s,
        &body(s, descriptor_converter, 0x100)?,
        0x300,
        &["add r15,50h", "imul rdi,rax,210h", "mov ecx,210h"],
        "descriptor-to-native Item loop",
    )?;
    let dl = body(s, descriptor_loop, 0x300)?;
    let action_wrapper = after(&dl, "mov r9,r12")?;
    let aw = checked_body(
        s,
        action_wrapper,
        0x100,
        &["mov [rbp+48h],r9", "mov [rbp+50h],r8", "mov rdx,[rbp+50h]"],
        "Action2 capture wrapper",
    )?;
    let inner = calls(&aw)
        .last()
        .map(|(_, f)| *f)
        .ok_or_else(|| fail("Action2 wrapper forwarding"))?;
    let ib = checked_body(
        s,
        inner,
        0x80,
        &["mov [rsp+20h],r8", "xor r8d,r8d"],
        "Action2 default-flag wrapper",
    )?;
    let core = one(&calls(&ib), "Action2 core forwarding")?.1;
    let cb = checked_body(
        s,
        core,
        0x100,
        &[
            "mov rcx,[rbp+1E0h]",
            "lea rdi,[rbx+20h]",
            "mov ecx,1E0h",
            "and qword ptr [rbx+8],0",
            "mov [rbx+10h],rax",
            "mov qword ptr [rbx],2",
        ],
        "Action2 native owned constructor",
    )?;
    let core_calls = calls(&cb);
    if core_calls.len() != 2 {
        return Err(fail("Action2 core calls changed"));
    }
    let props_new = core_calls[0].1;
    leaf(
        s,
        props_new,
        0xd0,
        40,
        &[
            "movups xmm0,[rdx]",
            "movups [rax+90h],xmm0",
            "mov [rax+0A0h],rdx",
            "mov [rax+1D0h],r8b",
            "mov [rax+1D1h],r9b",
            "mov byte ptr [rax+68h],2",
            "mov [rax+158h],cl",
            "ret",
        ],
        "native default props and moved label",
    )?;
    checked_body(
        s,
        core_calls[1].1,
        0x100,
        &[
            "push 60h",
            "push 70h",
            "mov [rdi-10h],rax",
            "mov [rdi-8],rax",
            "rep movsb [rdi],[rsi]",
        ],
        "native Rc header and moved capture",
    )?;
    let native_callback_vtable = stored_table(&cb, "mov [rbx+18h],rax")?;
    if s.read_usize(native_callback_vtable + 8) != Some(0x60)
        || s.read_usize(native_callback_vtable + 16) != Some(8)
    {
        return Err(fail("Action2 native capture size/alignment"));
    }
    let native_capture_drop = slot(s, native_callback_vtable, 0)?;
    let native_callback = slot(s, native_callback_vtable, 40)?;
    if slot(s, native_callback_vtable, 32)? != native_callback {
        return Err(fail("Action2 Fn/FnMut mismatch"));
    }
    let once = body(s, slot(s, native_callback_vtable, 24)?, 0x100)?;
    if one(&calls(&once), "Action2 FnOnce borrowed call")?.1 != native_callback
        || target_after(&once, "pop rbp", "jmp ")? != native_capture_drop
    {
        return Err(fail("Action2 FnOnce capture ownership"));
    }
    need(
        &body(s, native_capture_drop, 0x100)?,
        &["add rcx,20h", "add rcx,8"],
        "native captured Context teardown",
    )?;
    checked_body(
        s,
        native_callback,
        0x80,
        &["mov rdx,r9", "mov r9,r8", "mov r8,rcx", "add rcx,20h"],
        "native Action2 Context callback shape",
    )?;
    let with_id = callee(
        s,
        &build,
        0x100,
        &[
            "mov rdx,r8",
            "mov r8,r9",
            "mov ecx,210h",
            "lea r8,[rbp+1B0h]",
        ],
        "native owned item ID wrapper",
    )?;
    let id_core = calls(&body(s, with_id, 0x100)?)
        .last()
        .map(|(_, f)| *f)
        .ok_or_else(|| fail("owned ID core"))?;
    checked_body(
        s,
        id_core,
        0x100,
        &[
            "lea rcx,[rax+0A8h]",
            "mov [rcx+10h],rax",
            "mov ecx,210h",
            "rep movsb [rdi],[rsi]",
        ],
        "owned item ID move and field replacement",
    )?;

    let flat = body(s, m.flatten_groups, 0x300)?;
    let vec_drop = callee(
        s,
        &flat,
        0x100,
        &["mov [rbp-10h],rcx", "mov rcx,[rbp-10h]"],
        "same native item Vec drop",
    )?;
    let vd = body(s, vec_drop, 0x100)?;
    let slice_wrapper = one(&calls(&vd), "native item Vec slice drop")?.1;
    let sw = leaf(
        s,
        slice_wrapper,
        24,
        4,
        &["mov rax,[rcx+8]", "mov rdx,[rcx+10h]", "mov rcx,rax"],
        "native item slice ownership",
    )?;
    let slice = sw
        .iter()
        .find(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .ok_or_else(|| fail("native slice forwarding"))?;
    let slice_body = checked_body(
        s,
        slice,
        0x100,
        &["lea rsi,[rcx+210h]", "mov rcx,rsi"],
        "same native item destructor stride",
    )?;
    let item_drop = one(&calls(&slice_body), "individual native item drop")?.1;
    let drop_body = checked_body(
        s,
        item_drop,
        0x100,
        &["sub rcx,2", "cmp rax,3"],
        "native union drop tag",
    )?;
    let branch = switch_branch(s, &drop_body, 0)?;
    let branch_at = drop_body
        .iter()
        .position(|l| l.addr == branch)
        .ok_or_else(|| fail("Action2 drop branch"))?;
    let action_drop = &drop_body[branch_at..drop_body.len().min(branch_at + 10)];
    let props_drop = after(action_drop, "mov [rbp-10h],rdx")?;
    need(
        action_drop,
        &["lea rcx,[rdx+20h]", "add rcx,8"],
        "Action2 props/handler ownership",
    )?;
    let handler_drop = target_after(action_drop, "pop rbp", "jmp ")?;
    let hd = leaf(
        s,
        handler_drop,
        24,
        5,
        &["mov rax,rcx", "add rcx,8", "cmp byte ptr [rax],0"],
        "handler tag0 Rc branch",
    )?;
    let rc_drop = hd
        .iter()
        .find(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .ok_or_else(|| fail("tag0 Rc drop absent"))?;
    let rd = leaf(
        s,
        rc_drop,
        20,
        4,
        &["mov rax,[rcx]", "dec qword ptr [rax]", "ret"],
        "native Rc strong decrement",
    )?;
    let rc_drop_last = rd
        .iter()
        .find(|l| l.text.starts_with("je "))
        .and_then(|l| l.target)
        .ok_or_else(|| fail("native Rc last-owner branch"))?;
    let last = checked_body(
        s,
        rc_drop_last,
        0x100,
        &[
            "mov rdx,[rcx]",
            "mov r8,[rcx+8]",
            "mov rax,[r8]",
            "mov rcx,[r8+10h]",
            "and rcx,0FFFFFFFFFFFFFFF0h",
            "add rcx,rdx",
            "add rcx,10h",
        ],
        "vtable-aligned payload destruction",
    )?;
    let rc_free = after(&last, "lea rcx,[rbp-20h]")?;
    leaf(
        s,
        rc_free,
        65,
        24,
        &[
            "dec qword ptr [rcx+8]",
            "mov r8,[rax+10h]",
            "mov rax,[rax+8]",
            "and r8,rax",
        ],
        "vtable-sized Rc allocation free",
    )?;
    checked_body(
        s,
        props_drop,
        0x200,
        &["lea rcx,[rax+90h]", "add rcx,0A8h", "lea rcx,[rax+1B8h]"],
        "native props moved-field destruction",
    )?;

    Ok((
        SelectedMessage {
            owner_offset: 0x70,
            input_id_offset: 0x88,
            message_id_offset: 0x1e8,
            channel_id_offset: 0x1f0,
            message_bytes: 0x2b0,
            owner_clone: Some(owner_clone),
            message_clone,
            owner_drop,
            message_drop,
            owner_free,
            debug_fields,
            serialized_fields,
        },
        Action2 {
            utility: Some(utility),
            utility_wrapper: Some(utility_wrapper),
            descriptor_converter: Some(descriptor_converter),
            descriptor_loop: Some(descriptor_loop),
            core,
            props_new,
            with_id,
            item_drop,
            props_drop,
            vec_drop,
            rc_drop,
            rc_drop_last,
            rc_free,
            native_callback_vtable,
            native_callback,
            native_capture_drop,
            props_offset: 0x20,
            props_bytes: 0x1e0,
            handler_tag_offset: 8,
            handler_offset: 0x10,
            action_tag: 2,
        },
    ))
}

fn workspace_menu_functions(s: &ReferenceScan<'_, '_>) -> Vec<usize> {
    // Rust Source Location records, not all-binary structural matches. Both
    // monomorphized openers legitimately consume the same native Item type.
    const PATH: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-workspace/src\\menu.rs";
    let mut result = Vec::new();
    for record in s.string_records(PATH) {
        if s.read_usize(record + 8) != Some(PATH.len())
            || !s
                .read_u32(record + 16)
                .is_some_and(|v| (1..=10000).contains(&v))
            || !s
                .read_u32(record + 20)
                .is_some_and(|v| (1..=1000).contains(&v))
        {
            continue;
        }
        result.extend(
            s.code_refs(record..record + 1)
                .into_iter()
                .map(|r| r.function),
        );
    }
    result.sort_unstable();
    result.dedup();
    result
}
fn closure_table(
    s: &ReferenceScan<'_, '_>,
    b: &[Line],
    size: usize,
    store: &str,
) -> Result<usize, String> {
    unique(
        b.windows(2)
            .filter_map(|w| {
                let t = w[0].target?;
                (w[0].text.starts_with("lea ")
                    && w[1].text == store
                    && s.read_usize(t) == Some(0)
                    && s.read_usize(t + 8) == Some(size)
                    && s.read_usize(t + 16) == Some(8)
                    && slot(s, t, 32).is_ok())
                .then_some(t)
            })
            .collect(),
        "typed borrowed closure vtable",
    )
}

fn action2_ui(
    s: &ReferenceScan<'_, '_>,
    m: &Metadata,
    action: &Action2,
) -> Result<Action2Ui, String> {
    if matches!(m.insertion, Insertion::Grow(_)) {
        return current_ui::locate(s, m, action);
    }
    let owners = workspace_menu_functions(s);
    let mut opens = Vec::new();
    let mut converters = Vec::new();
    let mut selects = Vec::new();
    for owner in owners {
        let Ok(b) = body(s, owner, 0x1500) else {
            continue;
        };
        if has(&b, "mov rdx,[rsi+8]") && has(&b, "mov r8,[rsi+10h]") && has(&b, "mov ecx,0A8h") {
            if let Ok(convert) = callee(
                s,
                &b,
                0x1000,
                &[
                    "imul r12,rsi,210h",
                    "lea rsi,[r13+20h]",
                    "add r13,8",
                    "mov rdx,r13",
                ],
                "source-owned native menu converter",
            ) {
                opens.push(owner);
                converters.push(convert);
            }
        }
        if has(&b, "imul rdx,38h") && has(&b, "mov [r8+88h],r15b") && has(&b, "mov [r8+89h],sil") {
            selects.push(owner);
        }
    }
    let convert_items = unique(converters, "shared native menu item UI converter")?;
    if opens.is_empty() {
        return Err(fail("native menu opener absent"));
    }
    let convert = checked_body(
        s,
        convert_items,
        0x1000,
        &[
            "lea r15,[r13+210h]",
            "sub rax,2",
            "cmovb rax,rcx",
            "mov ecx,0A8h",
        ],
        "same native Item/UI input representation",
    )?;
    if m.item_bytes != 0x210 || action.props_offset != 0x20 {
        return Err(fail("native Item/UI representation disagreement"));
    }
    let branch = switch_branch(s, &convert, 0)?;
    let branch_at = convert
        .iter()
        .position(|l| l.addr == branch)
        .ok_or_else(|| fail("UI Action2 branch missing"))?;
    let branch_end = (1..=4)
        .filter_map(|i| switch_branch(s, &convert, i).ok())
        .filter(|target| *target > branch)
        .min()
        .ok_or_else(|| fail("UI Action2 branch end"))?;
    let branch_end = convert
        .iter()
        .position(|l| l.addr == branch_end)
        .ok_or_else(|| fail("UI next variant missing"))?;
    let ab = &convert[branch_at..branch_end];
    need(
        ab,
        &[
            "lea rsi,[r13+20h]",
            "add r13,8",
            "mov [rbp-48h],dil",
            "mov [rbp-47h],r12b",
        ],
        "UI Action2 handler and flags",
    )?;
    let handler_clone = after(ab, "mov rdx,r13")?;
    let hc = checked_body(
        s,
        handler_clone,
        0x80,
        &[
            "lea rcx,[rdx+8]",
            "cmp dword ptr [rdx],1",
            "mov [rsi+8],rax",
            "mov [rsi+10h],rdx",
            "mov [rsi],rcx",
        ],
        "native tagged handler clone",
    )?;
    let rc_clone = unique(
        calls(&hc).iter().map(|(_, f)| *f).collect(),
        "handler shared Rc clone",
    )?;
    leaf(
        s,
        rc_clone,
        16,
        5,
        &[
            "mov rax,[rcx]",
            "mov rdx,[rcx+8]",
            "inc qword ptr [rax]",
            "ret",
        ],
        "same fat Rc retained by UI",
    )?;
    let register_callback = after(ab, "mov r9,rbx")?;
    let register = checked_body(
        s,
        register_callback,
        0x200,
        &[
            "mov [rbp-18h],r9",
            "movups xmm0,[rax]",
            "movups xmm1,[rax+10h]",
            "imul rax,rdx,38h",
            "mov qword ptr [rsi],2",
        ],
        "key/owned-handler map entry",
    )?;
    let key_hash = after(&register, "mov rdx,r8")?;
    let visual = after(ab, "lea r8,[rbp+8B0h]")?;
    checked_body(
        s,
        visual,
        0x400,
        &[
            "lea rdx,[rsi+90h]",
            "lea r11,[rsi+0C0h]",
            "mov [rdx+40h],rdi",
            "mov [rdx+48h],al",
        ],
        "UI consumes Action2 native props, not descriptor50",
    )?;

    let mut publications = Vec::new();
    for open in &opens {
        let ob = body(s, *open, 0x1000)?;
        if !calls(&ob).iter().any(|(_, f)| *f == action.vec_drop) {
            return Err(fail("UI opener does not drop original native Vec"));
        }
        need(
            &ob,
            &[
                "movups xmm0,[rbp+70h]",
                "movups xmm1,[rbp+80h]",
                "movups xmm2,[rbp+90h]",
                "mov rcx,rsi",
            ],
            "callback map publication at converted result+18",
        )?;
        for (_, target) in calls(&ob) {
            let Ok(pb) = body(s, target, 0x200) else {
                continue;
            };
            if has(&pb, "mov rsi,rcx")
                && calls(&pb).iter().any(|(_, f)| *f == register_callback)
                && has(&pb, "mov rdx,rsi")
            {
                publications.push(target);
            }
        }
    }
    let publish_callbacks = unique(publications, "same callback map ownership publication")?;
    let select_callback = unique(selects, "source-owned Action2 selection")?;
    let select = body(s, select_callback, 0x500)?;
    need(
        &select,
        &[
            "lea rcx,[rax+20h]",
            "mov rdx,rbx",
            "imul rdx,38h",
            "lea rcx,[rbp+30h]",
            "add rbx,0FFFFFFFFFFFFFFE0h",
        ],
        "published callback map key/value lookup",
    )?;
    if !calls(&select).iter().any(|(_, f)| *f == key_hash) {
        return Err(fail("UI lookup and registration hash disagree"));
    }
    let clone_selected = callee(
        s,
        &select,
        0x100,
        &[
            "mov rdi,rdx",
            "movzx eax,word ptr [rdi+18h]",
            "mov [rbx+18h],ax",
        ],
        "selected handler lookup clone",
    )?;
    let cs = checked_body(
        s,
        clone_selected,
        0x100,
        &[
            "mov rdi,rdx",
            "movzx eax,word ptr [rdi+18h]",
            "mov [rbx+18h],ax",
        ],
        "selected handler and flags retained",
    )?;
    if one(&calls(&cs), "selected handler clone pairing")?.1 != handler_clone {
        return Err(fail(
            "selected handler uses another native Rc representation",
        ));
    }
    let defer_capture = after(&select, "mov rdx,r8")?;
    let defer = checked_body(
        s,
        defer_capture,
        0x100,
        &[
            "mov edx,90h",
            "mov ecx,90h",
            "rep movsb [rdi],[rsi]",
            "mov rdx,rax",
        ],
        "owned selected callback queue capture",
    )?;
    let defer_vtable = target_after(&defer, "rep movsb [rdi],[rsi]", "lea ")?;
    if s.read_usize(defer_vtable + 8) != Some(0x90) || s.read_usize(defer_vtable + 16) != Some(8) {
        return Err(fail("selected callback queue capture vtable"));
    }
    let defer_drop = slot(s, defer_vtable, 0)?;
    let defer_once = slot(s, defer_vtable, 24)?;
    let dd = checked_body(
        s,
        defer_drop,
        0x100,
        &["mov rcx,[rbp-10h]", "add rcx,40h", "lea rcx,[rax+68h]"],
        "queued selected callback ownership",
    )?;
    let tagged_drop = after(&dd, "mov rcx,[rbp-10h]")?;
    let td = leaf(
        s,
        tagged_drop,
        24,
        5,
        &["cmp byte ptr [rax],0", "add rcx,8"],
        "queued native tagged handler drop",
    )?;
    if td
        .iter()
        .find(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        != Some(action.rc_drop)
    {
        return Err(fail("queued callback native Rc destructor mismatch"));
    }
    let queue = defer
        .last()
        .filter(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .ok_or_else(|| fail("selected callback queue publication"))?;
    checked_body(
        s,
        queue,
        0x200,
        &[
            "mov [rbp-50h],rdx",
            "mov [rbp-48h],r8",
            "mov word ptr [rbp-58h],4",
        ],
        "native owned deferred closure queue",
    )?;
    let once = checked_body(
        s,
        defer_once,
        0x100,
        &[
            "lea r14,[rcx+88h]",
            "lea r9,[rcx+89h]",
            "lea r10,[rcx+40h]",
            "lea r11,[rcx+48h]",
            "mov [r8+18h],rcx",
        ],
        "queued callback capture forwarding",
    )?;
    if once
        .last()
        .filter(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        != Some(defer_drop)
    {
        return Err(fail("deferred FnOnce does not destroy its capture"));
    }
    let window_wrapper = callee(
        s,
        &once,
        0x100,
        &[
            "mov eax,[rdx]",
            "mov r10d,[rdx+4]",
            "mov [r9+8],rdx",
            "mov edx,eax",
            "mov r8d,r10d",
        ],
        "selected callback window update wrapper",
    )?;
    let ww = body(s, window_wrapper, 0x100)?;
    let window_vtable = stored_table(&ww, "mov [rsp+20h],rdx")?;
    if s.read_usize(window_vtable) != Some(0)
        || s.read_usize(window_vtable + 8) != Some(16)
        || s.read_usize(window_vtable + 16) != Some(8)
    {
        return Err(fail("borrowed window closure vtable"));
    }
    let window_closure_call = slot(s, window_vtable, 32)?;
    let window_once = body(s, slot(s, window_vtable, 24)?, 0x80)?;
    if one(&calls(&window_once), "window FnOnce forwarding")?.1 != window_closure_call {
        return Err(fail("window closure slots disagree"));
    }
    let window_update = after(&ww, "mov r8d,r10d")?;
    checked_body(
        s,
        window_update,
        0x1000,
        &[
            "cmp [rcx+110h],rdi",
            "cmp [rax+rsi+8],edx",
            "mov r15,[rax]",
            "mov qword ptr [rax],0",
            "mov [rbp+58h],rcx",
            "mov [rbp+60h],r12",
            "mov r14,[r14+20h]",
        ],
        "live Window generation/take and App tuple",
    )?;
    let wc = checked_body(
        s,
        window_closure_call,
        0x300,
        &[
            "mov r9,[rdx+38h]",
            "mov rdi,[rdx+40h]",
            "mov [rbp+28h],r9",
            "mov [rbp+30h],rdi",
            "cmp byte ptr [rax],0",
            "and qword ptr [r11],0",
        ],
        "native Window/App and once-only handler environment",
    )?;
    let invoke_handler = after(&wc, "mov r8d,ebx")?;
    let invoke = checked_body(
        s,
        invoke_handler,
        0x100,
        &[
            "mov rax,[rdx]",
            "mov rdx,[rdx+8]",
            "inc qword ptr [rax]",
            "mov r8,[rbp+30h]",
            "mov [rsp+20h],r10",
            "mov rdx,r9",
        ],
        "borrowed Window/App with retained Action2 Rc",
    )?;
    if !calls(&invoke).iter().any(|(_, f)| *f == action.rc_drop) {
        return Err(fail("invocation does not release its retained native Rc"));
    }
    let update_wrapper = callee(
        s,
        &invoke,
        0x200,
        &[
            "mov rbx,r9",
            "mov rsi,r8",
            "mov rdi,rdx",
            "mov rdx,rcx",
            "lea rax,[rbp+27h]",
        ],
        "Action2 model update wrapper",
    )?;
    let uw = body(s, update_wrapper, 0x200)?;
    let update_vtable = closure_table(s, &uw, 0x18, "mov [rsp+28h],rax")?;
    let update_call = slot(s, update_vtable, 32)?;
    let update_once = leaf(
        s,
        slot(s, update_vtable, 24)?,
        8,
        1,
        &[],
        "entity closure once forwarding",
    )?;
    if update_once[0].target != Some(update_call) || !update_once[0].text.starts_with("jmp ") {
        return Err(fail("entity callback once/shared mismatch"));
    }
    let update_entity = callee(
        s,
        &uw,
        0x300,
        &[
            "inc qword ptr [rcx+5E8h]",
            "mov eax,[rdx+4]",
            "cmp [rcx+58h],rax",
            "cmp [r11+rax*8],r10d",
        ],
        "native exclusive entity update service",
    )?;
    let ue = body(s, update_entity, 0x300)?;
    let dispatch = callee(
        s,
        &ue,
        0x200,
        &[
            "lea rsi,[rcx+28h]",
            "mov edi,[rdx]",
            "mov ebx,[rdx+4]",
            "mov rax,[rax+20h]",
            "mov rdx,r14",
            "mov r8,r15",
            "mov r9,r12",
        ],
        "exclusive typed model callback dispatcher",
    )?;
    let dispatch_body = body(s, dispatch, 0x200)?;
    if !dispatch_body.windows(5).any(|w| {
        w[0].text == "mov rax,[rax+20h]"
            && w[1].text == "mov rdx,r14"
            && w[2].text == "mov r8,r15"
            && w[3].text == "mov r9,r12"
            && w[4].text.starts_with("call qword ptr [")
    }) {
        return Err(fail("typed entity/model/App argument mapping"));
    }
    let final_call = checked_body(
        s,
        update_call,
        0x200,
        &[
            "mov r14,r9",
            "mov rdi,rdx",
            "mov rax,[r8+18h]",
            "mov rbx,[rax+10h]",
            "mov rdx,[rsi+8]",
            "lea r15,[rbp-28h]",
            "mov [r15-8],r14",
            "mov rcx,[r12]",
            "mov rax,[r12+8]",
            "mov rdx,[rax+10h]",
            "mov rax,[rax+28h]",
            "and rdx,0FFFFFFFFFFFFFFF0h",
            "add rcx,rdx",
            "add rcx,10h",
            "lea r9,[rbp-30h]",
            "mov rdx,rdi",
            "mov r8,rbx",
        ],
        "Action2 Fn payload/model/Window/Context ABI",
    )?;
    let weak_clones = calls(&final_call)
        .into_iter()
        .filter_map(|(_, f)| {
            leaf(
                s,
                f,
                44,
                13,
                &[
                    "movsd xmm0,[rdx]",
                    "lock inc qword ptr [rax+8]",
                    "movups [rcx+10h],xmm0",
                    "mov [rcx+8],rax",
                ],
                "typed Context retained weak entity",
            )
            .ok()
            .map(|_| f)
        })
        .collect::<Vec<_>>();
    one(&weak_clones, "native Context retained weak entity")?;
    let weak_drop = after(&final_call, "lea rcx,[rbp-20h]")?;
    if !s.is_code(weak_drop) {
        return Err(fail("temporary Context weak destructor is not code"));
    }
    let fn_slot_witness = one(
        &final_call
            .iter()
            .filter(|l| l.text == "mov rax,[rax+28h]")
            .map(|l| l.addr)
            .collect::<Vec<_>>(),
        "Action2 shared Fn slot",
    )?;
    let fn_call_witness = one(
        &final_call
            .windows(2)
            .filter_map(|w| {
                (w[0].text == "mov r8,rbx" && w[1].text.starts_with("call qword ptr ["))
                    .then_some(w[1].addr)
            })
            .collect::<Vec<_>>(),
        "Action2 shared Fn invocation",
    )?;
    // Independent native Action2 capture callback also unwraps the same Context
    // first word before calling App's updater. Do not treat raw R9 as App*.
    let callback = body(s, action.native_callback, 0x80)?;
    callee(
        s,
        &callback,
        0x200,
        &["mov r14,rdx", "mov r14,[r14]"],
        "native Action2 Context-to-App agreement",
    )?;
    Ok(Action2Ui {
        convert_items,
        handler_clone,
        rc_clone: Some(rc_clone),
        register_callback,
        publish_callbacks,
        open_menus: opens,
        select_callback,
        clone_selected,
        defer_capture,
        defer_vtable,
        defer_drop,
        defer_once,
        window_update,
        window_closure_call,
        invoke_handler,
        update_entity,
        update_call,
        fn_call_witness,
        fn_slot_witness,
        fn_slot: 0x28,
        context_app_offset: 0,
    })
}

/// Separate additive proof. Passing boundary metadata does not authorize the
/// legacy adapter; this validates its own selected fields and UI ownership.
pub fn locate_contribution_scanned(
    s: &ReferenceScan<'_, '_>,
    m: &Metadata,
) -> Result<ContributionMetadata, String> {
    let (selected, action) = locate_action_scanned(s, m)?;
    let ui = action2_ui(s, m, &action)?;
    Ok(ContributionMetadata {
        selected,
        action,
        ui,
    })
}

/// Native owned UTF8 label constructor and its paired active-string drop.
/// `props_new` consumes (moves) the completed24-byte label; it does not retain.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedLabel {
    pub from_utf8: usize,
    pub drop: usize,
    pub bytes: usize,
    pub static_tag: u8,
    pub props_move_witness: usize,
}
pub fn locate_owned_label_scanned(
    s: &ReferenceScan<'_, '_>,
    action: &Action2,
) -> Result<OwnedLabel, String> {
    if action.props_bytes == 0x1f0 {
        return current_action::label(s, action);
    }
    let id = body(s, action.with_id, 0x100)?;
    need(
        &id,
        &["mov rdx,r8", "mov r8,r9", "mov ecx,210h"],
        "label source through owned item ID bridge",
    )?;
    let from_utf8 = calls(&id)
        .first()
        .map(|(_, f)| *f)
        .ok_or_else(|| fail("owned UTF8 string builder absent"))?;
    let new = checked_body(
        s,
        from_utf8,
        0x100,
        &[
            "mov rdi,r8",
            "mov rbx,rdx",
            "mov rsi,rcx",
            "cmp byte ptr [r14],0FFh",
            "mov [rsi+10h],rax",
            "movups [rsi],xmm0",
            "lea rcx,[rax+10h]",
            "mov rdx,rbx",
            "mov r8,rdi",
            "mov [rsi+8],r14",
            "mov [rsi+10h],r15",
            "mov byte ptr [rsi],19h",
            "mov rax,rsi",
        ],
        "native owned UTF8 SharedString result ABI",
    )?;
    let children = calls(&new);
    if children.len() != 3 {
        return Err(fail("owned string builder call ownership changed"));
    }
    let inline = checked_body(
        s,
        children[0].1,
        0x200,
        &[
            "cmp r8,18h",
            "lea r14,[rsp+30h]",
            "movaps [r14],xmm0",
            "mov r8,r14",
            "mov r8,rbx",
            "mov r9,rdi",
            "movaps xmm0,[r14]",
            "movups [rsi+1],xmm0",
            "mov [rsi],dil",
            "mov byte ptr [rsi],18h",
            "mov [rsi+8],rax",
            "mov [rsi+10h],rdi",
            "mov byte ptr [rsi],0FFh",
        ],
        "inline/static label path copies source instead of retaining it",
    )?;
    let inline_calls = calls(&inline);
    if inline_calls.len() != 4 {
        return Err(fail("inline string helper calls changed"));
    }
    checked_body(
        s,
        inline_calls[0].1,
        0x80,
        &[
            "mov r10,rdx",
            "sub r10,rcx",
            "add r8,rcx",
            "mov rax,r8",
            "mov rdx,r10",
            "ret",
        ],
        "inline string bounded stack buffer",
    )?;
    let copy = checked_body(
        s,
        inline_calls[1].1,
        0x80,
        &["cmp rdx,r9", "mov rdx,r8", "mov r8,rax"],
        "bounded inline label copy",
    )?;
    if target_after(&copy, "add rsp,28h", "jmp ")? != children[2].1 {
        return Err(fail("inline/heap label byte-copy implementations disagree"));
    }
    let allocation = checked_body(
        s,
        children[1].1,
        0x80,
        &["mov [rsp+20h],rcx", "mov rdx,rcx", "mov ecx,1"],
        "length-based owned Arc string allocation",
    )?;
    let allocation_inner = after(&allocation, "mov ecx,1")?;
    checked_body(
        s,
        allocation_inner,
        0x80,
        &[
            "mov rdx,[rsi]",
            "mov ecx,1",
            "mov [rax],rcx",
            "mov [rax+8],rcx",
        ],
        "native owned string Arc header",
    )?;
    let props = leaf(
        s,
        action.props_new,
        0xd0,
        40,
        &[
            "movups xmm0,[rdx]",
            "movups [rax+90h],xmm0",
            "mov rdx,[rdx+10h]",
            "mov [rax+0A0h],rdx",
            "ret",
        ],
        "props consumes moved24-byte label",
    )?;
    let end = props
        .iter()
        .position(|l| l.text == "ret")
        .ok_or_else(|| fail("props leaf result"))?;
    if props[..end].iter().any(|l| {
        l.text.starts_with("call ") || l.text.starts_with("lock ") || l.text.starts_with("inc ")
    }) {
        return Err(fail("props label now retains/allocates instead of moving"));
    }
    let drop = after(&body(s, action.props_drop, 0x200)?, "lea rcx,[rax+90h]")?;
    let drop_body = leaf(
        s,
        drop,
        16,
        5,
        &["cmp byte ptr [rcx],19h", "add rcx,8", "ret"],
        "native inline/static/Arc string drop",
    )?;
    let arc_drop = drop_body
        .iter()
        .find(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .ok_or_else(|| fail("owned string Arc destructor"))?;
    let arc = leaf(
        s,
        arc_drop,
        20,
        5,
        &["mov rax,[rcx]", "lock dec qword ptr [rax]", "ret"],
        "owned label Arc decrement",
    )?;
    let free = arc
        .iter()
        .find(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .ok_or_else(|| fail("owned label Arc free"))?;
    leaf(
        s,
        free,
        48,
        14,
        &[
            "mov rdx,[rax+8]",
            "lock dec qword ptr [rcx+8]",
            "add rdx,17h",
            "and rdx,0FFFFFFFFFFFFFFF8h",
            "mov r8d,8",
        ],
        "owned label matching length/header free",
    )?;
    let props_move_witness = one(
        &props
            .iter()
            .filter(|l| l.text == "movups [rax+90h],xmm0")
            .map(|l| l.addr)
            .collect::<Vec<_>>(),
        "props label consuming move witness",
    )?;
    Ok(OwnedLabel {
        from_utf8,
        drop,
        bytes: 24,
        static_tag: 0x18,
        props_move_witness,
    })
}
