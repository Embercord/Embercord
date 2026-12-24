//! Read-only witnesses for the compact current Win64 command and editor UI.
use super::*;

const BUILDER: Digest = [
    "91ec352357423d88890d9086c80604d0fe7c1b6bb056cac818fdba02b2534d45",
    "29d485c67a1e2f3215aeaee39154af92c0ac361c9add163c982f1040f0dc8ad2",
];
const COLLECT: Digest = [
    "7faffde013ec3ad442591d52487822497c0a469c4efcfeed07e4f4bb809cd293",
    "5c124eec7c39a793ca147759e3f70d0e6db04276bb1434ba05720cf6c1976ba6",
];
const APPEND: Digest = [
    "cbf64ba0e8bec1a2f088ef0ed108fc064a112fbeed0a0a159d55b5f52bad8c61",
    "cc593c09cde44c40f91ad8900672c2e660705891a41777559e7b48ba104ba480",
];
const NAME: Digest = [
    "e708fdd9e2430a57024ebce7d051f1b14fee33cbd7ae6bd2cf65935d0cee8140",
    "8e1a317f541e64c5f9f1302b13ec9c7c7e29147794e7f45f2d2b155a3824b80c",
];
const ID: Digest = [
    "7e2104920e2e151b7937e0ba1b646221a2b0b6f6234a76faa4d773addf1e2978",
    "626cc380df6350020ad8987b570e2e2531a0fe1bcfde0e0f4cdc2aaabfc2d7ae",
];
const ACCESS: Digest = [
    "42cfa1fda311c526e78685816893eef4cb3c61c839a92e858c62b03220df35f9",
    "9e039dcb3b15caa9e79c6299ebb27cbfe6ca35feaad23d369817d6d7685c994f",
];
const NAME_SELECTOR: Digest = [
    "1b883f71bff2f77e6e6ec06b16d14ca66ff06b41f6ef0955965e65daafd33ec7",
    "57f4e35276f9c1d381f8a6cc2b2c356394e4a5c528e5a6444890bf3e43aa2361",
];
const DROP_COMMAND: Digest = [
    "22a6c76c8f9879edceb37a4fc0fcfeee602d308788624714c8e050270df65e7a",
    "8b9e8829cfc167e0f10c218d759c1dc279fe1d8547e5b0eb16f84458b8c93de0",
];
const FORMATTER: Digest = [
    "d6722addb9da2e671ce0ebde8bda310169d5f136a8ea3d51c6637945a876d856",
    "cd8fab0f931864b568ca16ff6d85cc202544c98090fdd1df81422a72854b59ae",
];
pub(super) const BUILDER_PREFIX: &str = "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 48 04 00 00";
pub(super) const COLLECT_PREFIX: &str = "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC A8 01 00 00";
pub(super) const NAME_PREFIX: &str = "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC D8 01 00 00";
pub(super) const ID_PREFIX: &str = "41 57 41 56 41 54 56 57 55 53 48 83 EC 40";
const COMPOSER: Digest = [
    "5c8cb093e5601df3a2d6b8337fde300131ad48648077dfde2354f49b9e3a1516",
    "d37905624cd9c735c2365590adbf64a7d334c7075f64c7d04898d7948e109bdb",
];
const EDITOR: Digest = [
    "4467675899c097a63831139ece88424620a8ed2043e803885a8f916ebb3cf9b4",
    "7f48b20a0f5bb1bacc0b7f8f620a3ea58784ed5967775fff7a7353881b40f7df",
];
const BUILDER_OWNER: &str = "48 83 C7 51 48 89 BD A0 03 00 00";
const EDITOR_NAME: &[u8] = b"mana_gpui::components::rich_text::state::RichTextState";

pub(super) struct CommandLayout {
    pub command_bytes: usize,
    pub name_result_bytes: usize,
    pub tail_pointer: usize,
    pub tail_length: usize,
    collect: usize,
    append: usize,
    stock: usize,
    end: usize,
    descriptor_builder: command_locators::DescriptorBuilder,
    builtin_name_query: command_locators::BuiltinNameQuery,
    builtin_id_lookup: command_locators::BuiltinIdLookup,
}

pub(super) struct ComposerLayout {
    pub entity_read: usize,
    pub entity_offset: usize,
    pub text_pointer: usize,
    pub text_length: usize,
    pub selection_mode: usize,
}

fn line(lines: &[x86::Line], offset: usize) -> Option<&x86::Line> {
    let at = lines.first()?.addr.checked_add(offset)?;
    lines
        .binary_search_by_key(&at, |line| line.addr)
        .ok()
        .map(|index| &lines[index])
}

fn call(lines: &[x86::Line], offset: usize) -> Option<usize> {
    let line = line(lines, offset)?;
    line.target
        .filter(|_| line.len == 5 && line.text.starts_with("call "))
}

fn at(lines: &[x86::Line], offset: usize, expected: &str) -> Option<()> {
    (line(lines, offset)?.text == expected).then_some(())
}

fn checked_body(
    s: &ReferenceScan<'_, '_>,
    b: Build,
    entry: usize,
    size: usize,
    hash: Digest,
) -> Option<Lines> {
    pinned(s, b, entry, size, hash)?;
    body(s, entry)
}

fn owner(
    s: &ReferenceScan<'_, '_>,
    b: Build,
    pattern: Pattern,
    size: usize,
    digest: Digest,
) -> Option<usize> {
    unique(
        s.scan(pattern).into_iter().filter_map(|site| {
            let (entry, _) = s.function_bounds(site)?;
            pinned(s, b, entry, size, digest)?;
            Some(entry)
        }),
        "current UI owner",
    )
    .ok()
}

fn caller(
    s: &ReferenceScan<'_, '_>,
    b: Build,
    references: &[x86::CodeRef],
    offset: usize,
    size: usize,
    digest: Digest,
) -> Option<Lines> {
    let entry = unique(
        references.iter().filter_map(|reference| {
            let entry = reference.function;
            (reference.line.len == 5
                && reference.line.text.starts_with("call ")
                && reference.line.addr == entry.checked_add(offset)?)
            .then_some(())?;
            pinned(s, b, entry, size, digest)?;
            Some(entry)
        }),
        "current UI direct caller",
    )
    .ok()?;
    body(s, entry)
}

fn direct_refs(
    s: &ReferenceScan<'_, '_>,
    callee: usize,
    count: usize,
) -> Option<Vec<x86::CodeRef>> {
    let references = s.code_refs(callee..callee.checked_add(1)?);
    (references.len() == count
        && references.iter().all(|reference| {
            reference.line.len == 5
                && reference.line.text.starts_with("call ")
                && reference.line.target == Some(callee)
        }))
    .then_some(references)
}

/// Selects the signed build by the exact descriptor builder body. Every later proof uses
/// only that build's fingerprints, so one image never mixes bodies from two builds.
pub(super) fn build(s: &ReferenceScan<'_, '_>) -> Option<Build> {
    Build::ALL
        .into_iter()
        .find(|&b| owner(s, b, Pattern::new(BUILDER_OWNER), 0x6ee, BUILDER).is_some())
}

pub(super) fn locate(s: &ReferenceScan<'_, '_>) -> Result<Metadata, String> {
    let (b, ui) = build(s)
        .and_then(|b| Some((b, command(s, b)?)))
        .ok_or("compact official command UI ownership or ABI changed")?;
    for (entry, length, prefix) in [
        (ui.descriptor_builder.entry, 19, BUILDER_PREFIX),
        (ui.collect, 19, COLLECT_PREFIX),
        (ui.builtin_name_query.entry, 19, NAME_PREFIX),
        (ui.builtin_id_lookup.entry, 14, ID_PREFIX),
    ] {
        hook(s, entry, length, prefix)?;
    }
    let (composer, preparser, executor) = super::current_editor::locate(
        s,
        b,
        ui.descriptor_builder.entry,
        ui.builtin_name_query.entry,
    )?;
    Ok(Metadata {
        enumeration_layout: EnumerationLayout::Words10,
        builtin_table: ui.stock,
        builtin_table_end: ui.end,
        collect: ui.collect,
        append: ui.append,
        descriptor_builder: ui.descriptor_builder,
        builtin_name_query: ui.builtin_name_query,
        builtin_id_lookup: ui.builtin_id_lookup,
        composer,
        executor,
        preparser,
    })
}

pub(super) fn command(s: &ReferenceScan<'_, '_>, b: Build) -> Option<CommandLayout> {
    let core = owner(
        s,
        b,
        Pattern::new(BUILDER_OWNER),
        0x6ee,
        BUILDER,
    )?;
    let builder = body(s, core)?;
    let ret = line(&builder, 0x689)?;
    let command_bytes =
        usize::from_str_radix(ret.text.strip_prefix("mov r8d,")?.strip_suffix('h')?, 16).ok()?;
    let copy = call(&builder, 0x692)?;
    let format = line(&builder, 0x631)?.target?;
    if command_bytes != 0xa0 || s.read(format, 4)? != [1, b'-', 0xc0, 0] {
        return None;
    }

    // Both native collection paths consume the same successful owned result.
    let constructors = direct_refs(s, core, 4)?;
    let collect = caller(s, b, &constructors, 0xe5, 0x1e5, COLLECT)?;
    let append = caller(s, b, &constructors, 0x13e, 0x1a3, APPEND)?;
    let name = caller(s, b, &constructors, 0x1eb, 0x298, NAME)?;
    let id = caller(s, b, &constructors, 0x1ba, 0x1da, ID)?;
    let access = call(&append, 0x115)?;
    pinned(s, b, access, 0x380, ACCESS)?;
    if call(&collect, 0x17d)? != append.first()?.addr
        || call(&collect, 0x8f)? != access
        || call(&name, 0xb4)? != access
        || call(&name, 0x160)? != access
        || call(&id, 0x193)? != access
        || call(&collect, 0x103)? != copy
        || call(&append, 0x157)? != copy
        || call(&name, 0x22e)? != copy
        || call(&name, 0x25c)? != copy
    {
        return None;
    }
    need(
        &collect,
        &["mov r8d,0A0h"],
        "current command collector stride",
    )
    .ok()?;
    need(
        &append,
        &["mov r8d,0A0h", "mov qword ptr [rsp+20h],0A0h"],
        "current command append stride",
    )
    .ok()?;
    need(
        &name,
        &["mov esi,580h", "add rdi,58h", "mov r8d,0B8h"],
        "current command name range and move",
    )
    .ok()?;

    let stock = line(&name, 0x51)?.target?;
    let end = stock.checked_add(17 * 0x58)?;
    s.read(stock, end - stock)?;
    let collect_entry = collect.first()?.addr;
    enumeration(s, b, collect_entry, stock, end, copy)?;
    let index = line(&id, 0x13b)?.target?;
    for tag in 0..19 {
        if 0x23e7f & (1 << tag) != 0 {
            let ptr = s.read_usize(index + tag * 8)?;
            if !(stock..end).contains(&ptr) || !(ptr - stock).is_multiple_of(0x58) {
                return None;
            }
        }
    }
    // The compact first word holds the owned ID string capacity. Empty
    // results have the same all-ones sentinel in both UI lookup paths.
    for (lines, offset, expected) in [
        (&name, 0x1bb, &[0x48, 0xc7, 0x00, 0xff, 0xff, 0xff, 0xff]),
        (&id, 0x1c1, &[0x48, 0xc7, 0x06, 0xff, 0xff, 0xff, 0xff]),
    ] {
        let store = line(lines, offset)?;
        if store.len != expected.len() || s.read(store.addr, store.len)? != expected {
            return None;
        }
    }
    let template = s.read_usize(index + 4 * 8)?;
    for (record, label, kind) in [
        (stock, b"gif".as_slice(), 0x10),
        (template, b"me".as_slice(), 5),
    ] {
        if s.read_usize(record + 0x18)? != label.len()
            || s.read(s.read_usize(record + 0x10)?, label.len())? != label
            || s.read(record + 0x50, 2)? != [1, kind]
        {
            return None;
        }
    }
    let tail_field = |offset| {
        usize::from_str_radix(
            line(&name, offset)?
                .text
                .strip_prefix("mov [rdi+")?
                .strip_suffix("h],rax")?,
            16,
        )
        .ok()
    };
    let tail_pointer = tail_field(0x26f)?;
    let tail_length = tail_field(0x27d)?;
    if tail_pointer != 0xc0 || tail_length != tail_pointer + 8 {
        return None;
    }
    let name_entry = name.first()?.addr;
    let (drop_command, drop_string) = cleanup(s, b, &builder, name_entry, copy)?;
    prove_name_field(s, b, &builder, copy, drop_command)?;
    let id_entry = id.first()?.addr;
    let id_refs = direct_refs(s, id_entry, 5)?;
    let selected = caller(
        s,
        b,
        &id_refs,
        0x11a,
        0x2db,
        [
            "c08a7fd0fd60c7104bdbe9603a440b3524649e8c76a20511c41b32d7e85cfd98",
            "8ae11a4ff8fb21ca0bab42dc5740bc33e2ad49c2ef3dc8b1e355060f48584851",
        ],
    )?;
    // The selection consumer tries the ordinary application lookup first. It
    // owns and drops a successful builtin result using the same compact layout.
    at(
        &selected,
        0x120,
        "cmp qword ptr [rbp+80h],0FFFFFFFFFFFFFFFFh",
    )?;
    at(&selected, 0x140, "mov r8d,0A0h")?;
    if call(&selected, 0x149)? != copy || call(&selected, 0x180)? != drop_command {
        return None;
    }
    let constructor = call(&builder, 0x646)?;
    pinned(s, b, constructor, 0x16a, FORMATTER)?;
    let trim = call(&name, 0x41)?;
    pinned(
        s,
        b,
        trim,
        0x10f,
        [
            "89273aac5da8623f8c738fd6c04e6e82f07ece79d6183e334afe64400a68f92e",
            "f5286199734e60a45fab0dbc3a9a508168f00b6135a161ba3b3685c3dad46956",
        ],
    )?;
    Some(CommandLayout {
        command_bytes,
        name_result_bytes: tail_length + 8,
        tail_pointer,
        tail_length,
        collect: collect_entry,
        append: append.first()?.addr,
        stock,
        end,
        descriptor_builder: command_locators::DescriptorBuilder {
            entry: core,
            id_offset: 0,
            name_offset: 0x30,
            drop_string,
            id_format_call: line(&builder, 0x646)?.addr,
            id_format_constructor: constructor,
            id_format_template: format,
        },
        builtin_name_query: command_locators::BuiltinNameQuery {
            entry: name_entry,
            trim,
            size: tail_length + 8,
            tail_pointer_offset: tail_pointer,
            tail_length_offset: tail_length,
            drop_command,
            extra_string_offset: command_bytes,
        },
        builtin_id_lookup: command_locators::BuiltinIdLookup {
            entry: id_entry,
            descriptor_table: index,
            access_check: access,
            template_descriptor: template,
        },
    })
}

fn enumeration(
    s: &ReferenceScan<'_, '_>,
    b: Build,
    collect: usize,
    stock: usize,
    end: usize,
    copy: usize,
) -> Option<()> {
    // Every direct caller initializes all ten words before the call. The alternate UI
    // collector at +1e4 stores the last two words together from the borrowed translator.
    // The collector consumes cursor/end and writes cursor back, and the appender reuses
    // the same environment after the initial Vec allocation.
    let references = direct_refs(s, collect, 6)?;
    for (offset, start_ref, end_ref, size, hash) in [
        (
            0xa79,
            0x9ed,
            0x9fb,
            0x11ba,
            [
                "9d44e0af3d4dc99baeaaf24d8bea1a7f6b96a85aaa3dff993e186c07e3ff0bfb",
                "d3a146ee7c998d302e301dae8600fe5851a64109b89305e6280ac8f832dbed54",
            ],
        ),
        (
            0x1e4,
            0x170,
            0x17e,
            0xdca,
            [
                "a172a5848d4c3d77d2b9de8ca67e30ac0dfc7ec78967670e714ef4a580e27306",
                "a2f15fdb75b4cc2d7d37308c7675beb64c12be413da5a5ee31b5a0b7a8b2ccb0",
            ],
        ),
        (
            0x102,
            0xa5,
            0xb1,
            0x132,
            [
                "4c61c8ad5e69bce4958d5c8b5f09ee64070b53fdce2c99163c046259b95f8227",
                "04aa182dd10be81efe379dab438b22abbb401ec5822de4202fa327b785c807f0",
            ],
        ),
        (
            0x139,
            0xef,
            0xfa,
            0x1d0,
            [
                "16d93c7936b8c3484694a4241a6f1deeaaf07c6974fc5b84234577f5a0ca2f13",
                "ebfb644fbf044284d8b9c90ed208bb9c74ef0852e3de2fbfcda9fcb51b3285c0",
            ],
        ),
        (
            0x12d,
            0xb9,
            0xc7,
            0xba2,
            [
                "1deebf204e5a8cf52e90a2f18af1a33413515f3c8a36afa700a3fa7dfe737dd9",
                "3af2c84c3b38315a852e3b6ee9bf2585da58de0755da686c5858b60ac63371f5",
            ],
        ),
        (
            0x3ec,
            0x370,
            0x37b,
            0x12ab,
            [
                "dc74b4f31a006c309d3941c2f4998919e3406aaadebe2807e249510ba71b85aa",
                "6ede83174ab50ccd43aa3b4535c4254632ad9ced82a30a7a79c2437694cf6bfa",
            ],
        ),
    ] {
        let owner = caller(s, b, &references, offset, size, hash)?;
        if line(&owner, start_ref)?.target? != stock || line(&owner, end_ref)?.target? != end {
            return None;
        }
        if offset == 0x1e4 {
            // This consumer walks the owned Vec by its compact stride, then moves
            // accepted records into the UI row list.
            at(&owner, 0x70, "movups xmm6,[rcx+48h]")?;
            at(&owner, 0x1c8, "movups [rbp+2A0h],xmm6")?;
            at(&owner, 0x299, "add r14,0A0h")?;
            at(&owner, 0x26f, "mov r8d,0C0h")?;
            if call(&owner, 0x278)? != copy || call(&owner, 0x35b)? != copy {
                return None;
            }
        }
    }
    Some(())
}

fn cleanup(
    s: &ReferenceScan<'_, '_>,
    b: Build,
    builder: &[x86::Line],
    name: usize,
    copy: usize,
) -> Option<(usize, usize)> {
    // The two native selector routes pass nine arguments. They read the output
    // directly and guard the optional result before releasing command and help.
    let references = direct_refs(s, name, 2)?;
    let select = caller(s, b, &references, 0x249, 0x53c, NAME_SELECTOR)?;
    if call(&select, 0x43c)? != name || call(&select, 0x2ca)? != copy {
        return None;
    }
    at(&select, 0x2c4, "mov r8d,0D0h")?;
    at(
        &select,
        0x2f0,
        "cmp qword ptr [rbp+238h],0FFFFFFFFFFFFFFFFh",
    )?;
    at(&select, 0x2fe, "lea rcx,[rbp+238h]")?;
    at(&select, 0x31f, "lea rcx,[rbp+2D8h]")?;
    let drop_command = call(&select, 0x305)?;
    let drop_string = call(&select, 0x326)?;
    let drop = checked_body(s, b, drop_command, 0xfc, DROP_COMMAND)?;
    if call(&drop, 0x20)? != drop_string
        || call(&drop, 0x7a)? != drop_string
        || call(builder, 0x660)? != drop_string
    {
        return None;
    }
    let string = leaf(s, drop_string, 16)?;
    at(&string, 0, "mov edx,1")?;
    at(&string, 5, "mov r8d,1")?;
    let release = line(&string, 0xb)?.target?;
    if !line(&string, 0xb)?.text.starts_with("jmp ") {
        return None;
    }
    pinned(
        s,
        b,
        release,
        0x4e,
        [
            "cc0a0fd85f8257ecd062548b129268864a1387b3f79154413d468009568b43a7",
            "cc0a0fd85f8257ecd062548b129268864a1387b3f79154413d468009568b43a7",
        ],
    )?;
    Some((drop_command, drop_string))
}

fn prove_name_field(
    s: &ReferenceScan<'_, '_>,
    b: Build,
    builder: &[x86::Line],
    copy: usize,
    drop_command: usize,
) -> Option<()> {
    // The builder copies the descriptor name bytes into the raw command String.
    // The native conversion shares the raw record via Arc and clones its fallback
    // name into compact +0x30. The ID formatter replaces only compact +0x00.
    at(builder, 0x230, "mov r12,[rdi+10h]")?;
    at(builder, 0x234, "mov rbx,[rdi+18h]")?;
    at(builder, 0x3db, "mov [rbp-20h],r14")?;
    at(builder, 0x3df, "mov [rbp-18h],r15")?;
    at(builder, 0x3e3, "mov [rbp-10h],rbx")?;
    at(builder, 0x575, "lea rdx,[rbp-50h]")?;
    at(builder, 0x67b, "movaps [rbp+210h],xmm0")?;
    let converter = checked_body(
        s,
        b,
        call(builder, 0x579)?,
        0x65f,
        [
            "e2b8dca8be53d8b6c6ce530d296e98b232d1b73b029c6b4aa99a6259714cc1eb",
            "f1cb20a052860cf3f03004f5cb3e49d1e0ab6522bc3a3703a58b2badc111e98a",
        ],
    )?;
    at(&converter, 0x79, "add rdx,30h")?;
    at(&converter, 0x2e7, "movups [rax-0E0h],xmm0")?;
    at(&converter, 0x495, "lea rdx,[rbp-50h]")?;
    at(&converter, 0x5d3, "mov r8d,0A0h")?;
    if call(&converter, 0x4a2)? != copy || call(&converter, 0x5d9)? != copy {
        return None;
    }
    let record = checked_body(
        s,
        b,
        call(&converter, 0x59d)?,
        0x7ae,
        [
            "62c819b0d2a5fd1135a3e31c31fcbfe9aebf16e3867d66e5e55f65ed95ccda5f",
            "07996ba7633b7c2fe9c6069bcd6d554c6bf8a9c640e70682a678aa99fff668a8",
        ],
    )?;
    at(&record, 0x6c, "lea rdx,[rsi+48h]")?;
    at(&record, 0x86, "lea r13,[rsi+50h]")?;
    at(&record, 0x6fa, "movups [rdx+30h],xmm0")?;
    at(&record, 0x6f2, "mov [rdx+40h],rcx")?;
    let drop = body(s, drop_command)?;
    at(&drop, 0x68, "lea rcx,[rax+30h]")?;
    Some(())
}

pub(super) fn composer(s: &ReferenceScan<'_, '_>, b: Build) -> Option<ComposerLayout> {
    let owner = owner(
        s,
        b,
        Pattern::new("41 83 BE 80 09 00 00 02 0F 85 ?? ?? ?? ?? 48 8B 13 49 8D 8E A8 1A 00 00"),
        0x2ac8,
        COMPOSER,
    )?;
    let lines = body(s, owner)?;
    let read = call(&lines, 0x2251)?;
    if call(&lines, 0x22ab)? != read {
        return None;
    }
    pinned(s, b, read, 0x82, EDITOR)?;
    let editor = body(s, read)?;
    let kind = line(&editor, 0x39)?.target?;
    if s.read(line(&editor, 0x69)?.target?, EDITOR_NAME.len())? != EDITOR_NAME
        || s.read(kind, 16)? != b"\x3f\xe6\x40\x10\xce\xf3\x06\x35\x7a\x8c\x99\x8c\x5a\xa6\x0c\x96"
    {
        return None;
    }
    for offset in [0x2251, 0x22ab] {
        if [
            (offset - 10, "mov rdx,[rbx]"),
            (offset - 7, "lea rcx,[r14+1AA8h]"),
            (offset + 6, "mov rdx,[rax+38h]"),
            (offset + 10, "mov r8,[rax+40h]"),
        ]
        .into_iter()
        .any(|(at, text)| line(&lines, at).is_none_or(|line| line.text != text))
        {
            return None;
        }
    }
    if line(&lines, 0x2239)?.text != "cmp dword ptr [r14+980h],2" {
        return None;
    }
    Some(ComposerLayout {
        entity_read: read,
        entity_offset: 0x1aa8,
        text_pointer: 0x38,
        text_length: 0x40,
        selection_mode: 0x980,
    })
}
