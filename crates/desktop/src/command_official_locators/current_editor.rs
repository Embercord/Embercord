//! Signed-image proof for the current Win64 command submit and editor ownership graph.
use serde::{Deserialize, Serialize};
use super::{
    Build, Composer, Digest, Lines, body, current, hook, leaf, one, pinned, source_location, table,
    tail, ty, unique,
};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{pattern::Pattern, x86};

pub(crate) const SUBMIT_PREFIX: &str = "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 68 02 00 00";

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(crate) struct Eligibility {
    pub window_store: usize,
    pub store_snapshot: usize,
    pub lookup: usize,
}

fn checked(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    entry: usize,
    size: usize,
    digest: Digest,
) -> Option<Lines> {
    pinned(s, build, entry, size, digest)?;
    body(s, entry)
}

fn at(b: &[x86::Line], offset: usize) -> Option<&x86::Line> {
    let addr = b.first()?.addr.checked_add(offset)?;
    b.binary_search_by_key(&addr, |line| line.addr)
        .ok()
        .map(|i| &b[i])
}

fn target(b: &[x86::Line], offset: usize, op: &str) -> Option<usize> {
    let l = at(b, offset)?;
    l.target.filter(|_| l.text.starts_with(op))
}

fn call(b: &[x86::Line], offset: usize) -> Option<usize> {
    let l = at(b, offset)?;
    l.target
        .filter(|_| l.len == 5 && l.text.starts_with("call "))
}

fn owner_at(s: &ReferenceScan<'_, '_>, target: usize, offset: usize, op: &str) -> Option<usize> {
    unique(
        s.code_refs(target..target + 1).into_iter().filter_map(|r| {
            (r.line.addr == r.function + offset && r.line.text.starts_with(op))
                .then_some(r.function)
        }),
        "current composer source owner",
    )
    .ok()
}

fn any_id(s: &ReferenceScan<'_, '_>, vtable: usize) -> Option<usize> {
    let f = s.read_usize(vtable.checked_add(24)?)?;
    let b = leaf(s, f, 14)?;
    match b.as_slice() {
        [start, id, store, ret]
            if start.text == "mov rax,rcx"
                && id.text.starts_with("movups xmm0,[")
                && store.text == "movups [rcx],xmm0"
                && ret.text == "ret"
                && s.is_code(f) =>
        {
            let at = id.target?;
            s.read(at, 16)?;
            Some(at)
        }
        _ => None,
    }
}

fn action_listener(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    read: usize,
) -> Option<([u64; 2], usize, usize)> {
    // The full Any::type_id result comes from the registered zero-sized native action.
    let action_id = one(
        s.find_bytes(b"chat::ComposerSubmit\0")
            .into_iter()
            .filter_map(|name| {
                let v = name.checked_sub(0x38)?;
                if s.read_usize(v)? != 0 || s.read_usize(v + 8)? != 0 || s.read_usize(v + 16)? != 1
                {
                    return None;
                }
                let constructor = owner_at(s, v, 0xf, "lea rax,[")?;
                pinned(
                    s,
                    build,
                    constructor,
                    0x2b,
                    [
                        "4ea0f0cd4e74a0e4fa2782d30672184aa9b2911d6e486c369d22ae413de61c97",
                        "b0d3719d5aa096b6ab5ca12cd074f51d9ecbafffbef86dced36d819045600043",
                    ],
                )?;
                any_id(s, v)
            })
            .collect(),
        "current named ComposerSubmit",
    )
    .ok()?;
    let id = ty(s, action_id)?;
    let editor = body(s, read)?;
    let editor_kind = target(&editor, 0x39, "pcmpeqb ")?;
    let editor_lookup = call(&editor, 0x13)?;

    one(
        s.find_bytes(s.read(action_id, 16)?)
            .into_iter()
            .filter_map(|witness| {
                let v = witness.checked_sub(48)?;
                if !table(s, v, 32) {
                    return None;
                }
                let invoke = s.read_usize(v + 32)?;
                if s.read_usize(v + 40)? != invoke {
                    return None;
                }
                let listener = checked(
                    s,
                    build,
                    invoke,
                    0x8d,
                    [
                        "db6074538eab35ad349e86c9f322ef9d3f23cbb4f37e0411b1e57ecbc893f815",
                        "7fd84c6b36564daab32b4f72cafb0da710ca3c0242387eec3d0ada429cb1bbfb",
                    ],
                )?;
                if ty(s, target(&listener, 0x29, "pcmpeqb ")?)? != id {
                    return None;
                }
                let registration = checked(
                    s,
                    build,
                    owner_at(s, v, 0xb61, "lea rax,[")?,
                    0x1570,
                    [
                        "0399aa350a8ac61d57ef3a4dc53df8fabf81f4df8d045c706f3d1b3c168eda0d",
                        "7086367668cb8f3b32796b7f056769f88d939984ffa5846ee438de55e9790983",
                    ],
                )?;
                if target(&registration, 0xb52, "movups xmm0,[")? != witness {
                    return None;
                }
                let capture = target(&listener, 0x60, "lea rax,[")?;
                if !table(s, capture, 16) || s.read_usize(capture)? != 0 {
                    return None;
                }
                let bridge = s.read_usize(capture + 24)?;
                if s.read_usize(capture + 32)? != bridge || s.read_usize(capture + 40)? != bridge {
                    return None;
                }
                if s.read(bridge, 9)? != b"\x48\x89\xd1\x4c\x89\xc2\x4d\x89\xc8" {
                    return None;
                }
                let handler = checked(
                    s,
                    build,
                    tail(s, bridge + 9)?,
                    0x186,
                    [
                        "e343efdace11e00ef644bf4a3ea8ad22f2a0862863d9054732da07849b65eea2",
                        "863e148ecb2b11575ba22859a1857108336bc1b2d43d0dc86a8ece52dfcaf98a",
                    ],
                )?;
                if call(&handler, 0x30)? != editor_lookup
                    || target(&handler, 0x5b, "pcmpeqb ")? != editor_kind
                {
                    return None;
                }
                Some((id, witness, call(&handler, 0x129)?))
            })
            .collect(),
        "current registered ComposerSubmit listener",
    )
    .ok()
}

struct Getter {
    key: usize,
    store: usize,
}

fn service_getter(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    get: usize,
    pending: bool,
) -> Option<Getter> {
    let (getter, read, none, extent) = if pending {
        (
            [
                "2cc8ff77f773005048e875bc44994c453e135b4727803feecaea20c24d20beea",
                "2cc8ff77f773005048e875bc44994c453e135b4727803feecaea20c24d20beea",
            ],
            [
                "6d22d8812c961ab1b6f43f5d4ae73dbfac43bf4cd4e211dc74124b197c0dc36b",
                "61f679caf0db6610bcd3803f2b04a3e7ae46dc4384a760e0321549e66435376f",
            ],
            [
                "d8208e2abdc5d26a470abc34b4725dfd66e788a70e25d5c6c823845ce4e91e96",
                "367810608ecb0d77ded5ae38152bac986721776df921976b89e1d4f356823536",
            ],
            0x7f,
        )
    } else {
        (
            [
                "ac696224de8a5a4e7d7a1a7fab78214927f3b3799a0575289c4cf472252b33e9",
                "ac696224de8a5a4e7d7a1a7fab78214927f3b3799a0575289c4cf472252b33e9",
            ],
            [
                "325df4863da3c18245d8b892d52363ac9ce81f4287ae39fd84c2443598d0f1ce",
                "6bd750071673816887389992c316f1e527bcefdbd4c6d355641acf89785b2466",
            ],
            [
                "6785c6537e06cc484acf8e63f6f038e888f7fad895999fa6aa7b83f7c710d73e",
                "6153d502ba6cf41bdb23e0fd972a1a203a0d75c33ecfe49b7cbe30884dce844b",
            ],
            0x79,
        )
    };
    let get = checked(s, build, get, 0x30, getter)?;
    let store = call(&get, 0xb)?;
    pinned(
        s,
        build,
        store,
        0x156,
        [
            "f6bc8324dbdddf88456bdc42fbb51a600212517b3e6b7d70b16be8dadec7aa28",
            "a4401c0d4e5251323ad7726c0b30ad0395e274ffcb9a5cdf750697b19e88e280",
        ],
    )?;
    let reader = call(&get, 0x1b)?;
    let empty = checked(s, build, call(&get, 0x22)?, 0x50, none)?;
    if call(&empty, 0x37)? != reader {
        return None;
    }
    let b = checked(s, build, reader, extent, read)?;
    let key = target(&b, 0xd, "movdqu ")?;
    if ty(s, key)? != ty(s, target(&b, 0x47, "pcmpeqb ")?)? {
        return None;
    }
    // Some writes 13 action words or 20 notification words. None writes only word zero.
    Some(Getter { key, store })
}

fn publication(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    init: &[x86::Line],
    key: usize,
    pending: bool,
) -> Option<usize> {
    let (site, source_line, extent, publisher, owned_len, allocate) = if pending {
        (
            0x619,
            301,
            0xa0,
            [
                "4833e72ba66f041414f975f1bc119f05a1585cfe983acd26c06b9f057691a57c",
                "aaef16f45fe51819f7863deef5bbe122d15f1b73207568b1b17b09814f49353a",
            ],
            0x61,
            [
                "dbdb76592e4b07a62f596b799f5967fcbc07e8438fd07befbad34f05049f2f04",
                "a8d35d585038104014cbc9640a388a25964e7386f072bd18f3b8a3f2c8be640a",
            ],
        )
    } else {
        (
            0x7d5,
            319,
            0x68,
            [
                "58edee1881a4863681f0ae43b7f5c9c2d63168cea8eed30210069554af329efc",
                "ea98454a13872a3e907866131577314914d6c24f98b4c6442da75ca174ce75f5",
            ],
            0x55,
            [
                "392c18b44cefd19616d540c7570db6fb3736e4b275accc0e293d870f76a5e62b",
                "7c88f86f38cc4deddb84422feaa20fa9252569170fe309f625d9c013cf671760",
            ],
        )
    };
    let publish = checked(s, build, call(init, site)?, 0x6a, publisher)?;
    if target(&publish, 0x17, "movups xmm6,[")? != key
        || !source_location(
            s,
            target(init, site - 10, "lea r8,[")?,
            "discord-desktop-chat/src/lib.rs",
            source_line,
        )
    {
        return None;
    }
    pinned(s, build, call(&publish, 0x3c)?, owned_len, allocate)?;
    let v = target(&publish, 0x46, "lea r9,[")?;
    if !table(s, v, extent) || s.read_usize(v)? != 0 || any_id(s, v)? != key {
        return None;
    }
    let callbacks = target(init, site - 17, "lea rdx,[")?;
    (0..extent / 8)
        .all(|slot| {
            s.read_usize(callbacks + slot * 8)
                .is_some_and(|p| s.is_code(p))
        })
        .then_some(callbacks)
}

fn clear_body(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    clear: usize,
    read: usize,
) -> Option<(usize, usize)> {
    let f = tail(s, clear)?;
    let b = checked(
        s,
        build,
        f,
        0x1d1,
        [
            "e131d025cee9d0a7e6c75d264af943d46224de5310fb26d061780dbe90a6d00a",
            "1389aec65a47115c9308dfc1765b749fae4486b8e5e0c5701fbc831c6106d5b2",
        ],
    )?;
    let reader = body(s, read)?;
    if target(&b, 0x8c, "lea r8,[")? != target(&reader, 0x69, "lea r8,[")? {
        return None;
    }
    let kind = target(&reader, 0x39, "pcmpeqb ")?;
    let capture = target(&b, 0x7b, "lea rax,[")?;
    if !table(s, capture, 24) || s.read_usize(capture)? != 0 {
        return None;
    }
    let callback = s.read_usize(capture + 24)?;
    if s.read_usize(capture + 32)? != callback {
        return None;
    }
    let source = checked(
        s,
        build,
        callback,
        0xb1,
        [
            "d876021381211204e9707655a66607834d8a0a4964967285cc9191b1a1d8c1d1",
            "3d398cd17fbd51fff0c39023d8b97412cc7d05b1940b0e029c57c4c788f58e91",
        ],
    )?;
    if target(&source, 0x43, "pcmpeqb ")? != kind {
        return None;
    }
    pinned(
        s,
        build,
        call(&b, 0x9c)?,
        0x1f3,
        [
            "d472da9cc195592741ccf7fa2e954ae4bdf59ea3d6cfd9c45747cb4c236f1ef9",
            "733a50704e7bcd24918ea37d78e742281eca4afc93a70643e8293e76174f4c13",
        ],
    )?;
    pinned(
        s,
        build,
        call(&source, 0x79)?,
        0x27d,
        [
            "12ba109e952fdb6ecab6f20649ee868bb050ddfb34e0e030dbdefef0007f619a",
            "7cf668c3f1a11301d41dbef22b32ca571d4a87408072f4c0c1cafb75b9cd98c5",
        ],
    )?;
    // The callback consumes its capture once, writes the empty edit and releases
    // the same temporary weak reference used to construct the edit Context.
    let retain = leaf(s, call(&source, 0x61)?, 40)?;
    let release = leaf(s, call(&source, 0x83)?, 33)?;
    if !super::has(&retain, "lock inc qword ptr [rax+8]")
        || !super::has(&retain, "mov [rcx+8],rax")
        || !super::has(&release, "mov rcx,[rcx]")
        || !super::has(&release, "lock dec qword ptr [rcx+8]")
    {
        return None;
    }
    Some((f, call(&b, 0x18a)?))
}

pub(super) fn clear_target(
    s: &ReferenceScan<'_, '_>,
    composer: &Composer,
) -> Result<usize, String> {
    current::build(s)
        .and_then(|build| clear_body(s, build, composer.clear, composer.entity_read))
        .map(|(entry, _)| entry)
        .ok_or_else(|| "current Composer typed clear proof changed".into())
}

fn eligibility(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    submit: &[x86::Line],
) -> Option<Eligibility> {
    let window_store = call(submit, 0x63)?;
    pinned(
        s,
        build,
        window_store,
        0xd4,
        [
            "27278f816e065ac9e6d9da954049f1e2a36140759bfdb71c531be901d847dd24",
            "c6d0673122eba318190747ac194285d2665482c8edc725589c45ecfbffc83af5",
        ],
    )?;
    let store_snapshot = call(submit, 0x6b)?;
    if s.read(store_snapshot, 5)? != b"\x48\x8d\x41\x20\xc3" {
        return None;
    }
    let lookup = call(submit, 0x7d)?;
    let b = checked(
        s,
        build,
        lookup,
        0x161,
        [
            "64d3b9e4c088813cac199dfb4a4d73429767648b44bd16bd6f683708dcbf8740",
            "41983469bb564cac0ba1c389bfe18602ff6a9a76eb2445821e25e933d6ebd034",
        ],
    )?;
    // The ordinary composer uses the native result tag from the current Store snapshot.
    // The stack destination contains plain words and bytes and has no output destructor.
    pinned(
        s,
        build,
        call(&b, 0x47)?,
        0x41d,
        [
            "f39e53811593ec167501b4149969581a3022fdbf3020d3c6b164ad9ae56b8ccb",
            "21776d3f1607f77911a1ce920bbbed781b9868f97d6d9114cac4d5b59368c7e2",
        ],
    )?;
    Some(Eligibility {
        window_store,
        store_snapshot,
        lookup,
    })
}

fn pending_edit(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    pending: usize,
    rich_kind: usize,
) -> Option<()> {
    let edit = checked(
        s,
        build,
        pending,
        0x154,
        [
            "35f6904db2d47a635f90a5fea0ef11d516d5cc73116259296bd7e4f6a91ddd30",
            "c3abb7c1e162b41c2f4530a359b9456bf6348ca4995b9bd9d6ba78b7969259cc",
        ],
    )?;
    let capture = target(&edit, 0xd4, "lea rax,[")?;
    if !table(s, capture, 24) || s.read_usize(capture)? != 0 {
        return None;
    }
    let update = s.read_usize(capture + 32)?;
    if tail(s, s.read_usize(capture + 24)?) != Some(update) {
        return None;
    }
    let f = checked(
        s,
        build,
        update,
        0xe2,
        [
            "ee4bd2573b39d62683d8e28f00ebc81188f9f19536b88daeba9cd53db2295109",
            "229785b1440e2a68b6926c966aa5b1e82966bae1057425d4ee22c9dbfa3be96a",
        ],
    )?;
    (target(&f, 0x54, "pcmpeqb ")? == rich_kind).then_some(())
}

fn parser(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    submit: &[x86::Line],
    core: usize,
    nameq: usize,
) -> Option<(usize, usize)> {
    let name = checked(
        s,
        build,
        nameq,
        0x298,
        [
            "e708fdd9e2430a57024ebce7d051f1b14fee33cbd7ae6bd2cf65935d0cee8140",
            "8e1a317f541e64c5f9f1302b13ec9c7c7e29147794e7f45f2d2b155a3824b80c",
        ],
    )?;
    if call(&name, 0x1eb)? != core {
        return None;
    }
    let source = checked(
        s,
        build,
        call(submit, 0x7e5)?,
        0x624,
        [
            "bcabe287c37020e2c50a774c1ef51708a4d5d491644aea349e375bb4ff495bc1",
            "e43b0d8a8e30c91607ce147a5919e99200532ee84a85cee111fa5fac2a09ee30",
        ],
    )?;
    let operation = checked(
        s,
        build,
        call(&source, 0xc2)?,
        0x44f,
        [
            "f43df808e92b1dfec8d020a3d6b1001daf6df60d595b0da6e766aac58884afd8",
            "fcad2a73eae1c3f99e13173351534040da3e3671be7b2fd3abac037afcbf038d",
        ],
    )?;
    let parse = checked(
        s,
        build,
        call(&operation, 0xb7)?,
        0xbd7,
        [
            "79b69cd3181b12e9628beb63d3c02582830218074752c3d9234603250153fcc9",
            "2ee6d9b3bd4721f0aa668b9a988f6885c1105116cb7189138eef7cca48674e2d",
        ],
    )?;
    let preparser = call(&parse, 0x386)?;
    if call(&parse, 0x51c)? != preparser {
        return None;
    }
    let pre = checked(
        s,
        build,
        preparser,
        0x53c,
        [
            "1b883f71bff2f77e6e6ec06b16d14ca66ff06b41f6ef0955965e65daafd33ec7",
            "57f4e35276f9c1d381f8a6cc2b2c356394e4a5c528e5a6444890bf3e43aa2361",
        ],
    )?;
    if call(&pre, 0x249)? != nameq || call(&pre, 0x43c)? != nameq {
        return None;
    }
    let executor = call(&operation, 0x225)?;
    pinned(
        s,
        build,
        executor,
        0xadc,
        [
            "e2cc1c17204045e2ed550ae4e223dc333a0d95a8592936935f65fac255b3f417",
            "abe573bcd8a95d21bfa0a1d6ea1dbb49fc1d8a777edcf938ad05dfb35c7b815c",
        ],
    )?;
    Some((preparser, executor))
}

fn string_clone(s: &ReferenceScan<'_, '_>, build: Build, core: usize) -> Option<usize> {
    let b = body(s, core)?;
    let clone_record = checked(
        s,
        build,
        call(&b, 0x579)?,
        0x65f,
        [
            "e2b8dca8be53d8b6c6ce530d296e98b232d1b73b029c6b4aa99a6259714cc1eb",
            "f1cb20a052860cf3f03004f5cb3e49d1e0ab6522bc3a3703a58b2badc111e98a",
        ],
    )?;
    let f = call(&clone_record, 0x8b)?;
    pinned(
        s,
        build,
        f,
        0x76,
        [
            "b3056dbfc7bd6490de79281c32510330011e15b991eb04d7f2e03401193b8ce0",
            "82b769b4204122594324d917543875d9317a880bf2ef5c75d45d7a086762afaf",
        ],
    )?;
    Some(f)
}

pub(super) fn locate(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    core: usize,
    nameq: usize,
) -> Result<(Composer, usize, usize), String> {
    let typed = current::composer(s, build).ok_or("current typed composer layout changed")?;
    let (action_type, action_witness, submit_getter) = action_listener(s, build, typed.entity_read)
        .ok_or("current ComposerSubmit listener proof changed")?;
    let service = service_getter(s, build, submit_getter, false)
        .ok_or("current submit service getter changed")?;
    let publish = owner_at(s, service.key, 0x17, "movups xmm6,[")
        .ok_or("current submit service publication changed")?;
    let install = owner_at(s, publish, 0x7d5, "call ")
        .and_then(|f| {
            checked(
                s,
                build,
                f,
                0x164e,
                [
                    "b5f8bbbd9401f021ea0536740bbedb49c111d17abc183ee814b2badb2249c5d8",
                    "6c867af0a60784768107731e1c0037f2da68481793e50937541f747b7c559ca5",
                ],
            )
        })
        .ok_or("current service installer changed")?;
    let table = publication(s, build, &install, service.key, false)
        .ok_or("current submit service type changed")?;
    let service_submit = s.read_usize(table).ok_or("current submit service slot")?;
    if s.read(service_submit, 8) != Some(b"\x4d\x89\xc1\x49\x89\xd0\xb2\x01") {
        return Err("current submit service adapter arguments changed".into());
    }
    let entry = tail(s, service_submit + 8).ok_or("current common composer submit entry")?;
    let b = checked(
        s,
        build,
        entry,
        0xac5,
        [
            "ca50cff3f0ac3cfe1eadec6237f673ecd2f0d6e3d17595dbf9d53036c24554c5",
            "9937e84a0eac37204595c2912361bc1cb7fee28c406a06ef168daf27357419a6",
        ],
    )
    .ok_or("current common composer submit body changed")?;
    // Both the registered service (kind 1) and the typed ordinary callback (kind 0)
    // reach this entry. The latter constructs and releases its own borrowed Context.
    let ordinary =
        owner_at(s, entry, 0x7d, "call ").ok_or("current ordinary submit source changed")?;
    pinned(
        s,
        build,
        ordinary,
        0xb7,
        [
            "247802567d0cdc705de35329bc3664ee675c2154638d519ed6f191bb9c5d8e93",
            "314150336cec06213f9cf041e8701eaa669028ea272c518749740379af01a325",
        ],
    )
    .ok_or("current ordinary submit ownership changed")?;
    hook(s, entry, 19, SUBMIT_PREFIX)?;
    let reader = body(s, typed.entity_read).ok_or("current typed editor reader")?;
    let kind = target(&reader, 0x39, "pcmpeqb ").ok_or("current editor TypeId")?;
    if target(&b, 0x17c, "pcmpeqb ") != Some(kind) || call(&b, 0x153) != call(&reader, 0x13) {
        return Err("current inline submit and borrowed editor lookups differ".into());
    }
    let empty = call(&b, 0xe4).ok_or("current autocomplete selection check")?;
    if s.read(empty, 9) != Some(b"\x48\x83\x79\x48\x00\x0f\x94\xc0\xc3") {
        return Err("current autocomplete selection count changed".into());
    }
    let eligibility = eligibility(s, build, &b).ok_or("current composer eligibility proof changed")?;
    let pending_edits = call(&b, 0x99).ok_or("current pending edit callback")?;
    pending_edit(s, build, pending_edits, kind).ok_or("current pending edit ownership changed")?;
    let getter = call(&b, 0xb0).ok_or("current pending service getter")?;
    let pending =
        service_getter(s, build, getter, true).ok_or("current pending service getter changed")?;
    if pending.store != service.store || call(&b, 0x109) != Some(getter) {
        return Err("current pending and selection notification service differs".into());
    }
    let pending_table = publication(s, build, &install, pending.key, true)
        .ok_or("current pending service type changed")?;
    let pending_notify = s
        .read_usize(pending_table)
        .ok_or("current pending notify slot")?;
    pinned(
        s,
        build,
        tail(s, pending_notify).ok_or("current pending notify adapter")?,
        0x683,
        [
            "4934affcca8050aa610a901784affaf9f29733dd8f3a26beda04b20c9f8ae702",
            "e779e30ff04131812918174560db2a418f958850aa853e2418431e31b49cb7a2",
        ],
    )
    .ok_or("current pending notify body changed")?;

    let clear = s
        .read_usize(table + 24)
        .ok_or("current submit service clear slot")?;
    let (clear_owner, notify) = clear_body(s, build, clear, typed.entity_read)
        .ok_or("current typed composer clear changed")?;
    let clear_code = body(s, clear_owner).ok_or("current composer clear body")?;
    if call(&clear_code, 0x12f) != Some(getter) || call(&b, 0xd3) != Some(notify) {
        return Err("current clear and submit notification sources differ".into());
    }
    let context_notify = unique(
        s.scan(Pattern::new(
            "48 8B 01 8B 51 08 44 8B 41 0C 48 89 C1 E9 ?? ?? ?? ??",
        ))
        .into_iter()
        .filter(|&p| {
            s.is_code(p) && leaf(s, p, 18).is_some_and(|c| target(&c, 13, "jmp ") == Some(notify))
        }),
        "current Context notification thunk",
    )?;
    pinned(
        s,
        build,
        notify,
        0x629,
        [
            "fc31b1577e13b9453585f29fd639b4601952f5ea40f728691ec63845ddda5366",
            "68fd75ea16a24b539a96b3e8b774cd67a87b4bfe2efaaacd4f45ff9470a79f94",
        ],
    )
    .ok_or("current typed Context notification body changed")?;

    let (preparser, executor) = parser(s, build, &b, core, nameq)
        .ok_or("current source submit/parser/executor join changed")?;
    let clone_string = string_clone(s, build, core).ok_or("current owned String clone changed")?;
    Ok((
        Composer {
            entry,
            entity_read: typed.entity_read,
            entity_offset: typed.entity_offset,
            text_pointer_offset: typed.text_pointer,
            text_length_offset: typed.text_length,
            selection_mode_offset: typed.selection_mode,
            selection_count_offset: typed.selection_mode + 0x48,
            selection_confirm_offset: 0xa34,
            pending_edits,
            pending_notify,
            pending_notify_getter: Some(getter),
            context_notify,
            clear,
            clone_string,
            service_getter: submit_getter,
            service_submit,
            action_type,
            action_witness,
            eligibility: Some(eligibility),
        },
        preparser,
        executor,
    ))
}
