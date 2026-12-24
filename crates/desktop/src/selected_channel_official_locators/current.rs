//! Current Win64 ownership of the concrete Workspace panes and its selected-channel service.
use super::{Service, body, fail, has, leaf, one, operand, pair, pair_bytes, references};
use crate::{native_layout_read::pinned, reference_scan::ReferenceScan};
use phoenix_hook::x86;

// The query, drop, insert and both reader context bodies carry no relocated
// operand and are identical in 2.0.101989 and 2.0.102170.
const QUERY: &str = "6ecd1ade1dde03939e6465380f6a507471779e2c20088d051692f57e10dec7f1";

/// Phoenix 2.0.102170 keeps every length and offset checked here; only embedded
/// relocated addresses differ. The profile that matched the checked getter is
/// used for every later step.
pub(super) struct Profile {
    checked_getter: &'static str,
    constructor: &'static str,
    installer: &'static str,
    copy: &'static str,
    register: &'static str,
    service_copy: &'static str,
    maker_register: &'static str,
    maker_copy: &'static str,
    select: ReaderProof,
    maker: ReaderProof,
    map: &'static str,
    required: &'static str,
    create: &'static str,
    factory: &'static str,
    pane: &'static str,
    output: &'static str,
    placement: &'static str,
}

const PROFILES: [Profile; 2] = [
    // 2.0.101989
    Profile {
        checked_getter: "c962f41155a02d448a433f0d5dc7454f7cd0c1bebd44a559447ee9e34f784f5b",
        constructor: "b7ef0fe3d608dbcfb743f6d3d7da1e84590a39d3b725bdd65074bcdf218456d6",
        installer: "b5f8bbbd9401f021ea0536740bbedb49c111d17abc183ee814b2badb2249c5d8",
        copy: "1185fe2f8ead72daa0b829b953aabf9c26f84aca75ecd04fc025e48620738b5e",
        register: "c5a3f0a3553c562fddcf85b12e52e6e7a265e5acc0c01b95446c5ed692e3a4c2",
        service_copy: "2fd91b5b594a9a389710827b20cca118e5b6779285a8d927d3bb036a2a06cf88",
        maker_register: "9e9081d8fe39d386df69080380920176069574838bd79317ead197871ced63ea",
        maker_copy: "ee022e4a4e9a2f99acb7a2198676717427d928075a1f18f2b1052a6a50ce945c",
        select: ReaderProof {
            size: 0x7f,
            get: "958379effc85e3ea4a8e672eb3e66fe05b0470b587ea656cb963a1be17e1e87c",
            context: "c9727244f0bb74a6a3c392ac5ba5d7c4435a873de817001bff207811a4b09c42",
            none: "cc19017e988a284801f2cdf844ecd3944f8b82f55b81443a536f7da81efa639a",
        },
        maker: ReaderProof {
            size: 0x8e,
            get: "bbbea822e25d984b7da45d9a60354e80f306a847e7b5bc957732038038cec81e",
            context: "8b6922dc9289fe29edbd9869cdc3e5a71dfaeb6a1ee7ee0a077cd3bd6fde8e1d",
            none: "d1be3e784d9144329ccbd11185c4bb88106c0ec137805fa839a5f0b5d0b591b2",
        },
        map: "f6bc8324dbdddf88456bdc42fbb51a600212517b3e6b7d70b16be8dadec7aa28",
        required: "8c8b623b38fdc783e1f0ecdcef8023d84be3a20a2801bb6d35bb8927a0f66f2d",
        create: "0140c6175641d48e375a1126285342f0c565073d9159d965854451ff5bc786d5",
        factory: "340f4abeabd7825f4dcaa553bffa09ef300bba5448da112d00c33e08762f41a7",
        pane: "e26201e240f5328096c595c5a6072e2107826c2256cd5c748a677e9c6129db6f",
        output: "b7f086a5c844d051954d542a4562815ac03a6775692ee40b87f18ead8ba2f5fe",
        placement: "43c2d1d2af65d8e5cc89fb1f29f142a2302ffc880b3b6eb7b0d0a9aaf124e89c",
    },
    // 2.0.102170
    Profile {
        checked_getter: "82cc4e36e559d52839adeb888c98b27c863581cd602f3c8b9236301f90ffc34f",
        constructor: "29845bffe53e73483b996989c0425f84f16b524743dfda388d3f45a4a8630349",
        installer: "6c867af0a60784768107731e1c0037f2da68481793e50937541f747b7c559ca5",
        copy: "011b487dc8025a83a33919cb16bff22c28473509b28c46f754e5f33dbf6f47f4",
        register: "eb688f3fd9046d24e58a86ac97892b4e753d0e21abcead3ecf63bc78abf0067b",
        service_copy: "bfcd91fa40e48593f74b426c94ed30d2bc963486c1137f96249d3297946affbb",
        maker_register: "40fdf04f3ebfdaf600cbd84061e30790e6fb921cd67e8f36255478fff6a06ca2",
        maker_copy: "e7bd2c129278b88c7192a9e9d4a5afc406af88e83822eb3d7925dbd162c62053",
        select: ReaderProof {
            size: 0x7f,
            get: "5a4af6829c772efdd6e928e8a8fcf319bf2bb5e993a94efd890950d312efa251",
            context: "c9727244f0bb74a6a3c392ac5ba5d7c4435a873de817001bff207811a4b09c42",
            none: "0b39b53ba3d11f234a950bca24be5721c39d0e5603071410faed9a29858e123c",
        },
        maker: ReaderProof {
            size: 0x8e,
            get: "f932b69b1f8e454747ad7842402bee249e4647d707b46cdbfd445054b1c64f31",
            context: "8b6922dc9289fe29edbd9869cdc3e5a71dfaeb6a1ee7ee0a077cd3bd6fde8e1d",
            none: "36a96c1e3176f2737ce4921aa3f297adff7c350b85079e7d5cb5206c8898d182",
        },
        map: "a4401c0d4e5251323ad7726c0b30ad0395e274ffcb9a5cdf750697b19e88e280",
        required: "c0950d23528a9485b0f4a091686d9687445ffbeae20a6657aab609bad948c3b2",
        create: "3eb2cadd0facceed6ca7d520cdefc2e4f2c63f1953eee618dbb06f960691a2d6",
        factory: "b754be74f84ef65496ac8d7ed9a4731d197f7169e673b662b1a800c67386e7c0",
        pane: "0c43c5d6369e06dadf24a634e5a0af94d9da10483a708e560b4bb7f08c7e76d4",
        output: "dd2225db66ee44600e9d14a2e4d0ae02d1371e15f816fdf66d6adb5b5662cfc9",
        placement: "2a8df8193be8f8e521af6934a8694251a24994a912484a8830b3938730e610a7",
    },
];

fn checked(
    s: &ReferenceScan<'_, '_>,
    entry: usize,
    len: usize,
    hash: &str,
) -> Option<Vec<x86::Line>> {
    pinned(s, entry, len, hash)?;
    body(s, entry)
}

fn at(b: &[x86::Line], offset: usize) -> Option<&x86::Line> {
    let addr = b.first()?.addr.checked_add(offset)?;
    b.binary_search_by_key(&addr, |line| line.addr)
        .ok()
        .map(|index| &b[index])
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
    callee: usize,
    offset: usize,
    len: usize,
    hash: &str,
) -> Option<Vec<x86::Line>> {
    one(
        s.code_refs(callee..callee + 1)
            .into_iter()
            .filter_map(|r| {
                (r.line.addr == r.function + offset
                    && r.line.len == 5
                    && r.line.text.starts_with("call "))
                .then_some(())?;
                checked(s, r.function, len, hash)
            })
            .collect(),
        "current panes source caller",
    )
    .ok()
}

pub(super) fn query(
    s: &ReferenceScan<'_, '_>,
    query: usize,
    checked_getter: usize,
) -> Option<&'static Profile> {
    pinned(s, query, 0x24, QUERY)?;
    PROFILES
        .iter()
        .find(|p| pinned(s, checked_getter, 0x74, p.checked_getter).is_some())
}

pub(super) fn constructed(
    s: &ReferenceScan<'_, '_>,
    p: &Profile,
    entry: usize,
    b: &[x86::Line],
    table: usize,
    extent: usize,
    tag: usize,
) -> bool {
    let verify = || {
        pinned(s, entry, 0x247, p.constructor)?;
        if tag != 0xc8 || extent != 0xd0 || target(b, 0x166, "lea rbx,[")? != table {
            return None;
        }
        let drop = s.read_usize(table)?;
        pinned(
            s,
            drop,
            0xcc,
            "ee6806c4bb8d204872cf4949f266a9191f472e54f69ad2d0810c4e03ae3c8b8c",
        )?;
        let copy = call(b, 0xac)?;
        (call(b, 0x124)? == copy && call(b, 0x15a)? == copy).then_some(())
    };
    verify().is_some()
}

fn location(s: &ReferenceScan<'_, '_>, at: usize, line: u32) -> bool {
    s.read_u32(at + 16) == Some(line)
        && s.read_usize(at + 8)
            .filter(|&n| n <= 256)
            .and_then(|n| s.read(s.read_usize(at)?, n))
            .is_some_and(|path| path.ends_with(b"discord-desktop-chat/src/lib.rs"))
}

struct Registration {
    table: usize,
    vtable: usize,
    key: [u64; 2],
    register: usize,
    copy: usize,
}

fn registration(
    s: &ReferenceScan<'_, '_>,
    installer: &[x86::Line],
    offset: usize,
    line: u32,
    bytes: usize,
    hash: &str,
) -> Option<Registration> {
    let table = target(installer, offset, "lea rdx,[")?;
    if !location(s, target(installer, offset + 7, "lea r8,[")?, line)
        || !(0..bytes / 8).all(|i| s.read_usize(table + i * 8).is_some_and(|p| s.is_code(p)))
    {
        return None;
    }
    let register = call(installer, offset + 17)?;
    let b = checked(s, register, 0x6a, hash)?;
    let key = pair(s, target(&b, 0x17, "movups xmm6,[")?)?;
    let vtable = target(&b, 0x46, "lea r9,[")?;
    if s.read_usize(vtable)? != 0
        || s.read_usize(vtable + 8)? != bytes
        || s.read_usize(vtable + 16)? != 8
    {
        return None;
    }
    let type_fn = leaf(s, s.read_usize(vtable + 24)?, 14)?;
    let [ret_out, load_id, store_id, ret] = type_fn.as_slice() else {
        return None;
    };
    if ret_out.text != "mov rax,rcx"
        || !load_id.text.starts_with("movups xmm0,[")
        || store_id.text != "movups [rcx],xmm0"
        || ret.text != "ret"
        || pair(s, load_id.target?)? != key
    {
        return None;
    }
    // Insert retains the same key and the complete function-only owned service.
    pinned(
        s,
        call(&b, 0x26)?,
        0xb6,
        "d98993a03fa4e5843d61015d2fb05bdc866ef4a67d47f09d12a5171056a5d518",
    )?;
    pinned(
        s,
        call(&b, 0x56)?,
        0x54,
        "8652e08b3a87a75de9220d9de746a3e0f432cae0ba7ec68e7463c184df1ea817",
    )?;
    Some(Registration {
        table,
        vtable,
        key,
        register,
        copy: call(&b, 0x3c)?,
    })
}

struct ReaderProof {
    size: usize,
    get: &'static str,
    context: &'static str,
    none: &'static str,
}

struct Reader {
    get: usize,
    map: usize,
    context: usize,
}

fn reader(
    s: &ReferenceScan<'_, '_>,
    key: [u64; 2],
    proof: &ReaderProof,
    map_hash: &str,
) -> Option<Reader> {
    let mut keys = s
        .find_bytes(&pair_bytes(key))
        .into_iter()
        .flat_map(|key| references(s, key))
        .collect::<Vec<_>>();
    keys.sort_unstable();
    keys.dedup();
    let get = one(
        keys.into_iter()
            .filter_map(|f| {
                let b = checked(s, f, proof.size, proof.get)?;
                (pair(s, target(&b, 0xd, "movdqu ")?)? == key
                    && pair(s, target(&b, 0x47, "pcmpeqb ")?)? == key)
                    .then_some(f)
            })
            .collect(),
        "current typed panes service reader",
    )
    .ok()?;
    let context = caller(s, get, 0x1b, 0x30, proof.context)?;
    let empty = checked(s, call(&context, 0x22)?, 0x50, proof.none)?;
    if call(&empty, 0x37)? != get {
        return None;
    }
    let map = call(&context, 0xb)?;
    pinned(s, map, 0x156, map_hash)?;
    Some(Reader {
        get,
        map,
        context: context.first()?.addr,
    })
}

fn workspace_ownership(
    s: &ReferenceScan<'_, '_>,
    p: &Profile,
    installer: &[x86::Line],
    selected: &Reader,
    constructor: usize,
    model_field: usize,
) -> Option<()> {
    // The maker's first slot produces this exact owned panes and vtable pair.
    let maker = registration(s, installer, 0xa12, 345, 0x38, p.maker_register)?;
    if s.read_usize(maker.table)? != constructor {
        return None;
    }
    pinned(s, maker.copy, 0x63, p.maker_copy)?;
    let reader = reader(s, maker.key, &p.maker, p.map)?;
    if reader.map != selected.map {
        return None;
    }
    let required = caller(s, reader.context, 0x11, 0x63, p.required)?;
    let create = caller(s, required.first()?.addr, 0x33, 0x76, p.create)?;
    let factory = caller(s, create.first()?.addr, 0x66f, 0x1eab, p.factory)?;
    // The app moves the first two maker words through the pane initializer and into
    // the typed Workspace. Workspace +0x938 receives the 0x748-byte subobject whose
    // +0x6a0/+0x6a8 are the same Box data and vtable used by the checked scalar reader.
    let pane = checked(s, call(&factory, 0x75c)?, 0x35f, p.pane)?;
    let output = checked(s, call(&pane, 0x334)?, 0x320, p.output)?;
    let placement = checked(s, call(&factory, 0x1cc7)?, 0x287, p.placement)?;
    if model_field != 0x938 + 0x6a0
        || !has(&output, "mov [rsi+6A0h],rax")
        || !has(&output, "mov [rsi+6A8h],rax")
        || !has(&placement, "lea rcx,[rsi+938h]")
    {
        return None;
    }
    let copy = call(&factory, 0x1c3c)?;
    if call(&placement, 0x1b2)? != copy {
        return None;
    }
    pinned(s, copy, 0x66d, p.copy)
}

fn service_inner(
    s: &ReferenceScan<'_, '_>,
    p: &Profile,
    query: usize,
    constructor: usize,
    field: usize,
) -> Option<Service> {
    const BYTES: usize = 0x190;
    const SLOT: usize = 0x60;
    let installer = one(
        s.find_bytes(&query.to_le_bytes())
            .into_iter()
            .filter_map(|slot| {
                let at = slot.checked_sub(SLOT)?;
                one(
                    s.code_refs(at..at + 1)
                        .into_iter()
                        .filter_map(|r| {
                            (r.line.addr == r.function + 0x9e6
                                && r.line.text.starts_with("lea rdx,["))
                            .then_some(())?;
                            checked(s, r.function, 0x164e, p.installer)
                        })
                        .collect(),
                    "current desktop chat initializer",
                )
                .ok()
            })
            .collect(),
        "current registered selected channel slot",
    )
    .ok()?;
    let registered = registration(s, &installer, 0x9e6, 343, BYTES, p.register)?;
    if s.read_usize(registered.table + SLOT)? != query {
        return None;
    }
    let copy = checked(s, registered.copy, 0x61, p.service_copy)?;
    let reader = reader(s, registered.key, &p.select, p.map)?;
    let get = body(s, reader.get)?;
    if call(&copy, 0x41)? != call(&get, 0x66)?
        || !has(&copy, &format!("mov r8d,{}", operand(BYTES)))
        || !has(&get, &format!("mov r8d,{}", operand(BYTES)))
    {
        return None;
    }
    pinned(s, call(&copy, 0x41)?, 0x66d, p.copy)?;
    workspace_ownership(s, p, &installer, &reader, constructor, field)?;
    Some(Service {
        service_table: registered.table,
        service_bytes: BYTES,
        query_slot: SLOT,
        service_register: registered.register,
        service_copy: registered.copy,
        service_vtable: registered.vtable,
        service_type: registered.key,
        service_getter: reader.get,
        context_getter: reader.context,
    })
}

pub(super) fn service(
    s: &ReferenceScan<'_, '_>,
    p: &Profile,
    query: usize,
    constructor: usize,
    field: usize,
) -> Result<Service, String> {
    service_inner(s, p, query, constructor, field)
        .ok_or_else(|| fail("current registered model placement or complete query table changed"))
}
