//! Registered edit entry and read-only Editing projection for the compact Win64 pane.
use serde::{Deserialize, Serialize};
use super::{EditorSubscriptionFacts, sub_body, sub_id};
use crate::{
    command_runtime::official_locators::{Build, Digest},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{pattern::Pattern, x86};

const MODEL: &[u8] = b"mana_gpui::components::rich_text::state::RichTextState";
const EDIT: Digest = [
    "2b295271e6afe5b015919094be5218629336724451fef67d186d70c99a692abf",
    "645ff4a858662e635f8d189d109b004b24e7e460691015bb34e037f6f6c05499",
];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct CompactEditor {
    pub open: usize,
    pub snapshot: usize,
    pub subscription: EditorSubscriptionFacts,
    pub update: usize,
    pub weak_clone: usize,
    pub weak_drop: usize,
    pub clone_editor: usize,
    pub focus: usize,
    pub focus_handle: usize,
    pub shared: usize,
    pub counter: usize,
    pub message: usize,
}

fn line(code: &[x86::Line], offset: usize) -> Option<&x86::Line> {
    let address = code.first()?.addr.checked_add(offset)?;
    let index = code.binary_search_by_key(&address, |line| line.addr).ok()?;
    code.get(index)
}

fn at(code: &[x86::Line], offset: usize, expected: &str) -> Option<()> {
    (line(code, offset)?.text == expected).then_some(())
}

fn call(code: &[x86::Line], offset: usize) -> Option<usize> {
    let line = line(code, offset)?;
    line.target
        .filter(|_| line.len == 5 && line.text.starts_with("call "))
}

fn pinned(
    scan: &ReferenceScan<'_, '_>,
    build: Build,
    entry: usize,
    size: usize,
    hash: Digest,
) -> Option<()> {
    crate::native_layout_read::pinned(scan, entry, size, hash[build as usize])
}

fn checked(
    scan: &ReferenceScan<'_, '_>,
    build: Build,
    entry: usize,
    size: usize,
    hash: Digest,
) -> Option<Vec<x86::Line>> {
    pinned(scan, build, entry, size, hash)?;
    sub_body(scan, entry, size)
}

fn source(scan: &ReferenceScan<'_, '_>, location: usize, suffix: &[u8], line: u32) -> Option<()> {
    let path = scan.read_usize(location)?;
    let length = scan.read_usize(location + 8)?;
    (length < 512
        && scan.read_u32(location + 16)? == line
        && scan.read(path, length)?.ends_with(suffix))
    .then_some(())
}

fn registered(scan: &ReferenceScan<'_, '_>, build: Build, site: usize) -> Option<usize> {
    let (owner, _) = scan.function_bounds(site)?;
    let registration = checked(
        scan,
        build,
        owner,
        0x164e,
        [
            "b5f8bbbd9401f021ea0536740bbedb49c111d17abc183ee814b2badb2249c5d8",
            "6c867af0a60784768107731e1c0037f2da68481793e50937541f747b7c559ca5",
        ],
    )?;
    let table = line(&registration, 0x806)?;
    if site != table.addr || !table.text.starts_with("lea rdx,[") {
        return None;
    }
    source(
        scan,
        line(&registration, 0x80d)?.target?,
        b"desktop-chat/src/lib.rs",
        322,
    )?;
    let install = checked(
        scan,
        build,
        call(&registration, 0x817)?,
        0x6a,
        [
            "6b609396554623c63178acce1613beb8356590c8c64918eefcbcee3a18eda089",
            "9722e0ba878b133a8b7af014f8e0f0d609c38b9f6ad9d5944e5896087d3bf5fd",
        ],
    )?;
    let retain = checked(
        scan,
        build,
        call(&install, 0x3c)?,
        0x61,
        [
            "0b81c419c9b14eed3a42a168738f4debfaa89861759baa4247749433f127f143",
            "d9c47fb56371d4edacccdda8a18b7ec984e86fe26e4ed09c0357fb8674e386dd",
        ],
    )?;
    at(&retain, 0x38, "mov r8d,0B0h")?;
    let open = scan.read_usize(table.target? + 0x10)?;
    let thunk = x86::disasm(scan.read(open, 5)?, open, 1);
    let jump = thunk.first()?;
    if jump.len != 5 || !jump.text.starts_with("jmp ") {
        return None;
    }
    pinned(scan, build, jump.target?, 0xad4, EDIT)?;
    Some(open)
}

fn prove(scan: &ReferenceScan<'_, '_>, build: Build, open: usize) -> Option<CompactEditor> {
    let entry = x86::disasm(scan.read(open, 5)?, open, 1).first()?.target?;
    let edit = sub_body(scan, entry, 0xad4)?;
    // The registered pane, ID, Window and Context owner re-reads this exact message from
    // the rendered pane. Its native eligibility branch precedes all model allocation.
    at(&edit, 0x4e, "mov rsi,r9")?;
    at(&edit, 0x51, "mov r13,r8")?;
    at(&edit, 0x54, "mov r14,rdx")?;
    at(&edit, 0x9d, "mov r8,r14")?;
    at(&edit, 0xa0, "mov r9,rbx")?;
    let snapshot = call(&edit, 0xa3)?;
    pinned(
        scan,
        build,
        snapshot,
        0xe6,
        [
            "c6737c8282ff084a32f0aafc276565b05cba3941470a6f831a77b3cd4471ecbd",
            "b34126b94b4845caa66f93fe85f8194c7dec9e054ef3b32d09a8194340aea428",
        ],
    )?;
    source(scan, line(&edit, 0xda)?.target?, b"chat\\pane_edit.rs", 149)?;
    pinned(
        scan,
        build,
        call(&edit, 0x100)?,
        0x25,
        [
            "0ef669892861ce3c7736deacbc529bb79682482fb55e0846ec0c5d5df0e34d48",
            "52e8f297a24e898fedadfb933ab93a3bed450f788994800176b953ef309b2852",
        ],
    )?;
    if line(&edit, 0x108)?.target? <= line(&edit, 0x124)?.addr {
        return None;
    }
    let factory = call(&edit, 0x124)?;
    pinned(
        scan,
        build,
        factory,
        0x23f,
        [
            "2461283ed9646d361cba27b199fc779c3ea94012794707bc3a91d06359f8c79b",
            "90797dba502de375ea51b83045acb43c7ec85234711fc5fd0a2773405179ffda",
        ],
    )?;
    let update = call(&edit, 0x322)?;
    pinned(
        scan,
        build,
        update,
        0x1f3,
        [
            "d472da9cc195592741ccf7fa2e954ae4bdf59ea3d6cfd9c45747cb4c236f1ef9",
            "733a50704e7bcd24918ea37d78e742281eca4afc93a70643e8293e76174f4c13",
        ],
    )?;
    let table = line(&edit, 0x2fe)?.target?;
    if scan.read(line(&edit, 0x30f)?.target?, MODEL.len())? != MODEL
        || scan.read_usize(table)? != 0
        || scan.read_usize(table + 8)? != 24
        || scan.read_usize(table + 16)? != 8
    {
        return None;
    }
    let initialize = checked(
        scan,
        build,
        scan.read_usize(table + 32)?,
        0xe1,
        [
            "3e9b116350ae45f65cafba68fa214a99f94a9e107c1b34578701ab16e5ed2fe2",
            "4fe8f9039d852eefed0ec2b9b7c6e8d2b3908eb2a5a721e88e749823e029fa20",
        ],
    )?;
    let editor_type = sub_id(scan, line(&initialize, 0x55)?.target?)?;
    let weak_clone = call(&initialize, 0x73)?;
    let weak_drop = call(&initialize, 0xaf)?;
    let focus = call(&initialize, 0xa5)?;
    let focus_code = x86::disasm(scan.read(focus, 18)?, focus, 4);
    at(&focus_code, 0, "mov rax,rdx")?;
    at(&focus_code, 3, "lea rdx,[rcx+120h]")?;
    at(&focus_code, 0xa, "mov rcx,rax")?;
    let jump = line(&focus_code, 0xd)?;
    if jump.len != 5 || !jump.text.starts_with("jmp ") {
        return None;
    }
    pinned(
        scan,
        build,
        jump.target?,
        0x1d5,
        [
            "d18e3a6a1b2cc3ffdfc6e898f04cb151475fbf8ada16bf434f6517416c7b98e8",
            "21e5b01afe9b67d168f2c696b763f3ac994f6ab2c8c737ca30712824eaffde8e",
        ],
    )?;

    let subscribe = call(&edit, 0x355)?;
    let subscription = checked(
        scan,
        build,
        subscribe,
        0x13b,
        [
            "2266dd64491573fe40f4ff52fad3c3fc139644ea00ff8cf9a952ec005a5fcf28",
            "22060df81cf28dff11eb03f0fde8209b55201bf7647350f70b2ced5d306bf8f2",
        ],
    )?;
    let editor_drop = call(&edit, 0x6e7)?;
    let drop = checked(
        scan,
        build,
        editor_drop,
        0x2e,
        [
            "7f84b17eed2eec03bb01fde81ec6fabd86ff1116e792915b095af8d57446ccde",
            "7f84b17eed2eec03bb01fde81ec6fabd86ff1116e792915b095af8d57446ccde",
        ],
    )?;
    let retained = call(&edit, 0x7ff)?;
    pinned(
        scan,
        build,
        retained,
        0x21f,
        [
            "9f5a57f68c083c0f5980d9483a97ce4b656b4e094df853940aa2fa3eaae41879",
            "6b4d5b6960c490ebc73c53d9a5b9314d3779215aae573e433c81edbf6220f96f",
        ],
    )?;
    let follow = checked(
        scan,
        build,
        call(&edit, 0x845)?,
        0x24e,
        [
            "0555f78e3d7285ce1609a731855f28360ddb5e9fd602365cd6e165ec4f1232d3",
            "3c4c3596d8ce69ac2705613540f24e890c85c2bfdbbc88005b1b6bfa2ed92b39",
        ],
    )?;
    if call(&subscription, 0x2c)? != weak_clone
        || line(&drop, 0x29)?.target? != weak_drop
        || call(&edit, 0x863)? != editor_drop
        || sub_id(scan, line(&follow, 0x7e)?.target?)? != editor_type
    {
        return None;
    }
    // Both live branches operate on the same RefCell and Some(Entity32) niche.
    // The compact adapter calls the registered opener and only projects scalar state.
    at(&edit, 0x6a7, "mov r8,[r15+1AC8h]")?;
    at(&edit, 0x6b9, "mov qword ptr [r8+10h],0FFFFFFFFFFFFFFFFh")?;
    at(&edit, 0x6c1, "lea r9,[r8+1CB0h]")?;
    at(&edit, 0x727, "mov [r8+10h],rax")?;
    at(&edit, 0x7b7, "mov rdx,[rbx+1AC8h]")?;
    at(&edit, 0x7d9, "mov [rdx+10h],rcx")?;
    at(&edit, 0x7dd, "cmp dword ptr [rdx+1CB8h],0")?;
    at(&edit, 0x812, "dec qword ptr [rax+10h]")?;
    Some(CompactEditor {
        open,
        snapshot,
        subscription: EditorSubscriptionFacts {
            factory,
            subscribe,
            editor_type,
            editor_drop,
        },
        update,
        weak_clone,
        weak_drop,
        clone_editor: retained,
        focus,
        focus_handle: 0x120,
        shared: 0x1ac8,
        counter: 0x10,
        message: 0x1cb0,
    })
}

pub(in super::super) fn locate(scan: &ReferenceScan<'_, '_>) -> Option<CompactEditor> {
    if scan.pointer_width != 8 || scan.pdata.is_none() {
        return None;
    }
    // Each signed build is proved on its own; one result never mixes their digests.
    Build::ALL
        .into_iter()
        .find_map(|build| locate_build(scan, build))
}

fn locate_build(scan: &ReferenceScan<'_, '_>, build: Build) -> Option<CompactEditor> {
    let mut editors = scan
        .scan(Pattern::new(
            "48 8D 15 ?? ?? ?? ?? 4C 8D 05 ?? ?? ?? ?? 48 89 F1 E8 64 F5 E4 FF",
        ))
        .into_iter()
        .filter_map(|site| registered(scan, build, site))
        .filter_map(|entry| prove(scan, build, entry));
    let editor = editors.next()?;
    editors.next().is_none().then_some(editor)
}
