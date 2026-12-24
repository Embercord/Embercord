//! Current Win64 persisted Draft and Workspace Store proof for 2.0.101989 and 2.0.102170.
//! All addresses are found through the native owner and its checked direct callers.
use super::{
    Metadata, Seed, Store, WorkspaceOwner, body, fail, getter_output, one, pair, schema, whole_drop,
};
use crate::command_runtime::official_locators::{Build, Digest};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{pattern::Pattern, x86};

pub(super) const EDITOR_OFFSET: usize = 0x1aa8;
const PANE_NAME: &[u8] = b"discord_desktop_chat::chat::pane::ChatPaneView";
const WORKSPACE_NAME: &[u8] = b"discord_desktop_workspace::workspace::Workspace";
const PANE_OWNER: Digest = [
    "855391102d0c92c73d01d8adca1f4621c5a197ead2b4c15c851e84580d210058",
    "855391102d0c92c73d01d8adca1f4621c5a197ead2b4c15c851e84580d210058",
];

fn pinned(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    entry: usize,
    size: usize,
    digest: Digest,
) -> Option<()> {
    crate::native_layout_read::pinned(s, entry, size, digest[build as usize])
}

fn checked(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    entry: usize,
    size: usize,
    digest: Digest,
) -> Option<Vec<x86::Line>> {
    pinned(s, build, entry, size, digest)?;
    body(s, entry, size)
}

fn at(b: &[x86::Line], offset: usize) -> Option<&x86::Line> {
    let a = b.first()?.addr.checked_add(offset)?;
    b.binary_search_by_key(&a, |l| l.addr).ok().map(|i| &b[i])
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

fn caller(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    callee: usize,
    offset: usize,
    size: usize,
    digest: Digest,
) -> Option<Vec<x86::Line>> {
    one(
        s.code_refs(callee..callee + 1)
            .into_iter()
            .filter_map(|r| {
                (r.line.addr == r.function + offset
                    && r.line.len == 5
                    && r.line.text.starts_with("call "))
                .then_some(())?;
                checked(s, build, r.function, size, digest)
            })
            .collect(),
        "typed Draft/Workspace source caller",
    )
    .ok()
}

pub(super) fn is_owner(s: &ReferenceScan<'_, '_>, entry: usize) -> bool {
    Build::ALL
        .into_iter()
        .any(|build| pinned(s, build, entry, 0x25, PANE_OWNER).is_some())
}

struct StoreArc {
    pane: usize,
    slot: usize,
    slow_drop: usize,
}

fn arc(s: &ReferenceScan<'_, '_>, build: Build, pane: usize, drop: usize) -> Option<StoreArc> {
    let owner = checked(s, build, pane, 0x25, PANE_OWNER)?;
    let pane = call(&owner, 8)?;
    let slot = call(&owner, 0x10)?;
    let leaf = s.read(drop, 15)?;
    if s.read(slot, 5)? != b"\x48\x8d\x41\x20\xc3"
        || leaf[..9] != *b"\x48\x8b\x01\xf0\x48\xff\x08\x75\x05"
        || leaf[9] != 0xe9
        || leaf[14] != 0xc3
        || !s.is_code(drop)
    {
        return None;
    }
    let slow_drop = x86::jump_target(s, &leaf[9..], drop + 9)?;
    pinned(
        s,
        build,
        slow_drop,
        0x4f,
        [
            "fa386d6625c5710eff34b6f7f40cdf3ba91a474e374613b878477ac26fbd9bec",
            "ed9bdcd3690faed7e688db8440e478a3b3a4c270d66df0dee5784721620a4366",
        ],
    )?;
    Some(StoreArc {
        pane,
        slot,
        slow_drop,
    })
}

fn model_capture(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    caller: &[x86::Line],
    capture_site: usize,
    callback_size: usize,
    callback_digest: Digest,
    type_site: usize,
    model: [u64; 2],
) -> Option<Vec<x86::Line>> {
    let capture = target(caller, capture_site, "lea rax,[")?;
    if s.read_usize(capture)? != 0
        || s.read_usize(capture + 8)? != 24
        || s.read_usize(capture + 16)? != 8
    {
        return None;
    }
    let callback = checked(
        s,
        build,
        s.read_usize(capture + 32)?,
        callback_size,
        callback_digest,
    )?;
    (pair(s, target(&callback, type_site, "pcmpeqb ")?)? == model).then_some(callback)
}

// Each signed build is proved on its own; one result never mixes their digests.
fn locate_inner(
    s: &ReferenceScan<'_, '_>,
    seed: Seed,
    store: &Store,
) -> Option<(Metadata, Vec<x86::Line>)> {
    Build::ALL
        .into_iter()
        .find_map(|build| locate_build(s, build, seed, store))
}

fn locate_build(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    seed: Seed,
    store: &Store,
) -> Option<(Metadata, Vec<x86::Line>)> {
    let arc = arc(s, build, store.owner_get, store.owner_drop)?;
    let clear = checked(
        s,
        build,
        seed.clear,
        0x1d1,
        [
            "e131d025cee9d0a7e6c75d264af943d46224de5310fb26d061780dbe90a6d00a",
            "1389aec65a47115c9308dfc1765b749fae4486b8e5e0c5701fbc831c6106d5b2",
        ],
    )?;
    if call(&clear, 0x9c)? != seed.update
        || call(&clear, 0xb7)? != arc.pane
        || call(&clear, 0xbf)? != arc.slot
        || call(&clear, 0x11d)? != arc.slow_drop
        || at(&clear, 0x4d)?.text != "lea rdx,[rdi+1AA8h]"
    {
        return None;
    }
    model_capture(
        s,
        build,
        &clear,
        0x7b,
        0xb1,
        [
            "d876021381211204e9707655a66607834d8a0a4964967285cc9191b1a1d8c1d1",
            "3d398cd17fbd51fff0c39023d8b97412cc7d05b1940b0e029c57c4c788f58e91",
        ],
        0x43,
        seed.model_type,
    )?;

    // The clear path checks presence by forwarding its retained Arc-slot and kind zero.
    let presence = checked(
        s,
        build,
        call(&clear, 0xde)?,
        0x98,
        [
            "e8390477605f78636cd39f31d2fab6d277520412662260ca12b9ab1921e6d33c",
            "841795997380dec21be1fa72eb6a23f0f6e2939d7c5beee5ff651243936dda54",
        ],
    )?;
    let get = call(&presence, 0x26)?;
    let getter = checked(
        s,
        build,
        get,
        0x16f,
        [
            "6fe16aba09b53673f63d64de549244ddc05252be8d2271eac384b2185a5fd04e",
            "4064878f135d76d74b0a77a295964e20be93926d468205346d6bd588dd889aef",
        ],
    )?;
    // The Store's persistence handle is independent of the State read lock. The
    // getter accepts a borrowed Arc slot and manages its own persistence guard.
    let persistence = checked(
        s,
        build,
        call(&getter, 0x75)?,
        0x3d6,
        [
            "8edc8d82ffa74332c9a46dfc6b2d891ea356aea665baa0218c50377ab2e1d970",
            "f4fdf9daf19e2c40e886e09d355ffd1f6b73da0bc265cc946b1ccb4536101012",
        ],
    )?;
    if at(&persistence, 0x32)?.text != "mov rax,[rdx]"
        || at(&persistence, 0x39)?.text != "mov rsi,[rax+1040h]"
        || at(&persistence, 0x44)?.text != "lock cmpxchg [rsi+0B0h],cl"
    {
        return None;
    }

    // One ordinary owner moves all 11 result words and releases the whole Draft
    // before decrementing the same Store reference it supplied to the getter.
    let consumed = caller(
        s,
        build,
        get,
        0xfa,
        0x296,
        [
            "66af3da165cf180695f1bbaa6c2fddda1384aa38baec248d76588615105f41d2",
            "7562289f039294dd655acdcc185b00ae96945ec01c7ec0f785d3f8dceddf3108",
        ],
    )?;
    if call(&consumed, 0xc6)? != arc.pane
        || call(&consumed, 0xd6)? != arc.slot
        || call(&consumed, 0x172)? != arc.slow_drop
        || call(&consumed, 0x201)? != seed.update
    {
        return None;
    }
    let drop = call(&consumed, 0x121)?;
    whole_drop(s, drop)?;
    pinned(
        s,
        build,
        drop,
        0x2e,
        [
            "134dfe42d3f80c599f3e477a790117abb53fb7cf11e9633314e11e670964e879",
            "134dfe42d3f80c599f3e477a790117abb53fb7cf11e9633314e11e670964e879",
        ],
    )?;

    // The independent hydration owner transfers the first String to the same typed
    // editor and destroys the remaining owned tail, or constructs an empty String.
    let hydration = caller(
        s,
        build,
        get,
        0x2ce,
        0x1804,
        [
            "185d3f1911a1147a21a18a1fa35ddc084723f8c13a6afe3b30b5b7736212acba",
            "417abe884e2ea6f8a2d1c3ccb1ced80cce9feada1d142f3220859714e91b4a22",
        ],
    )?;
    if call(&hydration, 0x29e)? != arc.pane
        || call(&hydration, 0x2ae)? != arc.slot
        || call(&hydration, 0x43c)? != seed.update
        || target(&body(s, drop, 0x2e)?, 0x29, "jmp ")? != call(&hydration, 0x312)?
    {
        return None;
    }
    let update = model_capture(
        s,
        build,
        &hydration,
        0x418,
        0xeb,
        [
            "80a08e40b5a8343e088f12279665f4f49dedeac5d8db9114b35234508e5cc064",
            "a2d8c9ace849a3d45df3634711562a914f41d615bd93c270de0da61b4f7662b5",
        ],
        0x5d,
        seed.model_type,
    )?;
    pinned(
        s,
        build,
        call(&update, 0xac)?,
        0x263,
        [
            "9070826b5f6151117f46a4b42c4af1c8eb78b1db98b3f06d928cf642b7edd203",
            "a4045fbb2d0ba6e9ff7807fce16d377ed2228807ed320bf3019c356f52f36dff",
        ],
    )?;
    Some((
        Metadata {
            get,
            drop,
            bytes: 0x58,
            alignment: 8,
            none: usize::MAX,
            string_pointer: 8,
            string_length: 16,
            store_owner_get: store.owner_get,
            store_owner_drop: store.owner_drop,
            store_ref: arc.slot,
            hydration: hydration.first()?.addr,
            owned_drop_caller: consumed.first()?.addr,
            field_parser: 0,
        },
        getter,
    ))
}

pub(super) fn locate(
    s: &ReferenceScan<'_, '_>,
    seed: Seed,
    store: &Store,
) -> Result<Metadata, String> {
    let (mut draft, getter) = locate_inner(s, seed, store).ok_or_else(|| {
        fail("101989 retained Store, typed hydration or owned Draft proof changed")
    })?;
    let key = b"\xc0\x01:\xc0\x00\xc0\x06:reply";
    if target(&getter, 0x52, "lea rdx,[").and_then(|p| s.read(p, key.len())) != Some(key) {
        return Err(fail("101989 channel/kind persistence key changed"));
    }
    getter_output(&getter)?;
    draft.field_parser = schema(s, &getter)?;
    Ok(draft)
}

fn validate_context(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    b: &[x86::Line],
    name: &[u8],
) -> Option<(usize, usize)> {
    if s.read(target(b, 0x21, "lea rax,[")?, name.len())? != name {
        return None;
    }
    let lookup = call(b, 0x17)?;
    pinned(
        s,
        build,
        lookup,
        0x24e,
        [
            "9e88907cf7f69d7c58f9db174af2e5417ff545436667bf206d19617f44b8051b",
            "498f54ba4c8a75b06450f42d8b483a2bfb49d5ae194dc75c4100e14d441479f0",
        ],
    )?;
    Some((lookup, call(b, 0x6e)?))
}

fn workspace(s: &ReferenceScan<'_, '_>, draft: &Metadata) -> Option<WorkspaceOwner> {
    Build::ALL
        .into_iter()
        .find_map(|build| workspace_build(s, build, draft))
}

fn workspace_build(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    draft: &Metadata,
) -> Option<WorkspaceOwner> {
    let a = arc(s, build, draft.store_owner_get, draft.store_owner_drop)?;
    if a.slot != draft.store_ref {
        return None;
    }
    let pane = checked(
        s,
        build,
        a.pane,
        0x7c,
        [
            "bb6a53227c70322f300ffe31027f949027242a1dd01100aca53fe0035f1d5e6e",
            "7fe65bcb2a1d6cb0690f5d8b1e2d95a441b6658af8a47e9afea14105c543a800",
        ],
    )?;
    let common = validate_context(s, build, &pane, PANE_NAME)?;
    let get = one(
        s.scan(Pattern::new("48 83 EC 28 E8 ?? ?? ?? ?? 48 89 C1 E8 ?? ?? ?? ?? 48 8B 00 F0 48 FF 00 7E 05 48 83 C4 28 C3 0F 0B"))
            .into_iter().filter_map(|f| {
                let b = checked(s, build, f, 0x21,
                    ["b9b228002d07ee3cfc843c12d26dc90298190d9759b583a28c0c2e3ccf2cdff4",
                     "b9b228002d07ee3cfc843c12d26dc90298190d9759b583a28c0c2e3ccf2cdff4"])?;
                if call(&b, 0xc)? != a.slot {
                    return None;
                }
                let context = checked(s, build, call(&b, 4)?, 0x7c,
                    ["85d83ebdad651b06d6dd622db44d85db42e16fb3e4a23c0076c0350780fe114d",
                     "a1ed1a9a9d1251f87ee268ac242fb63ada460068224a970a2d5cdd3d2033824e"])?;
                (validate_context(s, build, &context, WORKSPACE_NAME)? == common).then_some(f)
            }).collect(),
        "current typed Workspace Store getter",
    ).ok()?;
    // The Workspace caller passes its local retained Arc to the native Store reader,
    // releases the guard, then decrements that same Arc. The last reference takes
    // the paired destructor.
    let source = caller(
        s,
        build,
        get,
        0x81,
        0x152,
        [
            "2dff9bf53c9b361ad65b221b003f5843a5d6a5dbc1999334d1d6e15501c586a0",
            "ff22bd0132f3fa80ca96a513ec724cd706e6e8e7290810ce353f0c885d5503aa",
        ],
    )?;
    if call(&source, 0xbb)? != a.slow_drop {
        return None;
    }
    let projection = checked(
        s,
        build,
        call(&source, 0xa1)?,
        0x9e,
        [
            "8c35d188b0cb57847924671d4b3888ba998b19d513a7e858899087052d829325",
            "3aa11c66416f7eb9e5134d5021de0ba04ba6c9e53c000c2713c4a555f083a7a5",
        ],
    )?;
    pinned(
        s,
        build,
        call(&projection, 0x88)?,
        0x49,
        [
            "8fbc5e3fcf73bdd098f7773ce83670aebb1d444f055070ea5976b0f24dca70f3",
            "06b03f3cddc5416516d2cd0ed3bf43f6bcf7da570c0504d2c562fbe8c734673d",
        ],
    )?;
    let read = call(&projection, 0x31)?;
    if s.read(read, 14)? != b"\x48\x8b\x02\x48\x8b\x90\xe8\x07\x00\x00\x48\x83\xc2\x10" {
        return None;
    }

    let try_context = one(
        s.scan(Pattern::new(
            "8B 41 08 8B 51 0C 4C 8B 01 89 C1 E9 ?? ?? ?? ??",
        ))
        .into_iter()
        .filter(|&p| {
            s.is_code(p)
                && s.read(p + 11, 5)
                    .and_then(|b| x86::jump_target(s, b, p + 11))
                    == Some(common.0)
        })
        .collect(),
        "current non-owning Workspace Context check",
    )
    .ok()?;
    Some(WorkspaceOwner { try_context, get })
}

pub(super) fn workspace_owner(
    s: &ReferenceScan<'_, '_>,
    draft: &Metadata,
) -> Result<WorkspaceOwner, String> {
    workspace(s, draft).ok_or_else(|| fail("101989 typed Workspace Arc ownership changed"))
}
