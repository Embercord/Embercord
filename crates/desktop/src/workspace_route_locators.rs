//! Read-only current-window Workspace discovery. No remembered-channel/default projection.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{
    image::Image,
    x86::{self, Line},
};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    pub window_app: usize,
    pub window_handle: usize,
    pub entity_read: usize,
    pub entity_clone: usize,
    pub entity_drop: usize,
    pub app_map: usize,
    pub map_busy: usize,
    pub type_method: usize,
    pub app_type: [u64; 2],
    pub workspace_type: [u64; 2],
    pub active_tag: usize,
    pub workspace_entity: usize,
    pub workspace_variant: u64,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub owner: Owner,
    pub page_tag: usize,
    pub page_id: usize,
    pub overlay_tag: usize,
    /// Current Workspace Favorites mode; independent of its underlying Home/Guild place.
    pub favorites_flag: usize,
}
impl std::ops::Deref for Route {
    type Target = Owner;
    fn deref(&self) -> &Owner {
        &self.owner
    }
}
fn body(image: &Image<'_>, at: usize) -> Option<Vec<Line>> {
    let (a, b) = image.function_bounds(at)?;
    (a == at && b - a <= 65536).then_some(())?;
    Some(x86::disasm(image.read(a, b - a)?, a, usize::MAX))
}
fn calls(code: &[Line]) -> Vec<usize> {
    code.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
}
fn has(code: &[Line], text: &str) -> bool {
    code.iter().any(|l| l.text == text)
}
fn hex(text: &str) -> Option<usize> {
    if let Some(s) = text.strip_suffix('h') {
        usize::from_str_radix(s, 16).ok()
    } else {
        text.parse().ok()
    }
}
fn number(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    hex(text.strip_prefix(prefix)?.strip_suffix(suffix)?)
}
fn one<T>(mut v: Vec<T>, name: &str) -> Result<T, String> {
    if v.len() == 1 {
        Ok(v.remove(0))
    } else {
        Err(format!("Workspace {name}: {} proven paths", v.len()))
    }
}
fn functions(scan: &ReferenceScan<'_, '_>, name: &[u8]) -> BTreeSet<usize> {
    scan.find_bytes(name)
        .into_iter()
        .flat_map(|a| {
            scan.code_refs(a..a + name.len())
                .into_iter()
                .map(|r| r.function)
        })
        .collect()
}
#[derive(Clone, Copy)]
struct Reader {
    at: usize,
    map: usize,
    map_offset: usize,
    method: usize,
    id: [u64; 2],
}
fn readers(scan: &ReferenceScan<'_, '_>, name: &[u8]) -> Vec<Reader> {
    functions(scan, name)
        .into_iter()
        .filter_map(|at| {
            let c = body(scan, at)?;
            if c.len() > 75
                || !has(&c, "mov edx,[rcx]")
                || !has(&c, "mov r8d,[rcx+4]")
                || !has(&c, "mov rax,rsi")
            {
                return None;
            }
            let map_offset = c
                .iter()
                .find_map(|l| number(&l.text, "lea rax,[rdx+", "]"))?;
            let method = c
                .iter()
                .find_map(|l| number(&l.text, "mov rax,[rdx+", "]"))?;
            let id_at = c
                .iter()
                .find(|l| l.text.starts_with("pcmpeqb xmm0,["))?
                .target?;
            let id = [
                scan.read_usize(id_at)? as u64,
                scan.read_usize(id_at + 8)? as u64,
            ];
            let map = *calls(&c).first()?;
            Some(Reader {
                at,
                map,
                map_offset,
                method,
                id,
            })
        })
        .collect()
}
// Current official Window helper retains an optional WeakEntity from the per-WindowId map,
// upgrades it, and drops the temporary weak map owner. Its public ABI remains (out, handle, App).
fn official_window_getter(scan: &ReferenceScan<'_, '_>, g: &[Line]) -> bool {
    let required = [
        "mov r9,r8",
        "mov rsi,rcx",
        "mov eax,[rdx]",
        "mov r8d,[rdx+4]",
        "mov rcx,rdi",
        "mov edx,eax",
        "cmp byte ptr [rdi],0",
        "mov eax,[rbp-28h]",
        "movups xmm0,[rbp-24h]",
        "movups xmm0,[rbp-18h]",
        "test eax,eax",
        "movups [rdx+10h],xmm0",
        "movups [rdx+4],xmm0",
        "mov [rdx],eax",
        "mov rcx,rsi",
        "lea rcx,[rbp-28h]",
        "and dword ptr [rsi],0",
        "mov rax,rsi",
    ];
    if g.len() > 70 || !required.iter().all(|t| has(g, t)) {
        return false;
    }
    let gc = calls(g);
    let [query, upgrade, weak_drop] = gc.as_slice() else {
        return false;
    };
    let Some(q) = body(scan, *query) else {
        return false;
    };
    if ![
        "mov ecx,edx",
        "mov edx,r8d",
        "mov r8,r9",
        "test rax,rax",
        "lea rcx,[rsi+8]",
        "mov qword ptr [rsi],1",
        "and qword ptr [rsi],0",
    ]
    .iter()
    .all(|t| has(&q, t))
    {
        return false;
    }
    let Some(u) = body(scan, *upgrade) else {
        return false;
    };
    if ![
        "cmp dword ptr [rdi],0",
        "movups [rsi+10h],xmm1",
        "movups [rsi],xmm0",
        "and dword ptr [rsi],0",
    ]
    .iter()
    .all(|t| has(&u, t))
    {
        return false;
    }
    let Some(inner) = calls(&u).first().and_then(|&a| body(scan, a)) else {
        return false;
    };
    if ![
        "mov r14,[rdx+8]",
        "mov r15d,[rdi+4]",
        "cmp [r14+28h],r15",
        "mov r12d,[rdi]",
        "cmp [rcx+rax+8],r12d",
        "lock cmpxchg [rcx],rdx",
        "lock inc qword ptr [r14+8]",
        "mov [rsi],r12d",
        "mov [rsi+4],r15d",
        "mov [rsi+8],r14",
        "mov dword ptr [rsi],0",
    ]
    .iter()
    .all(|t| has(&inner, t))
    {
        return false;
    }
    let Some(bytes) = scan.read(*weak_drop, 40) else {
        return false;
    };
    let mut drop = x86::disasm(bytes, *weak_drop, 12);
    let Some(end) = drop.iter().position(|l| l.text == "ret") else {
        return false;
    };
    drop.truncate(end + 1);
    [
        "mov rcx,[rcx]",
        "cmp rcx,0FFFFFFFFFFFFFFFFh",
        "lock dec qword ptr [rcx+8]",
    ]
    .iter()
    .all(|t| has(&drop, t))
}
fn official_publication(c: &[Line], factory: usize) -> Option<(usize, usize)> {
    let at = c
        .iter()
        .position(|l| l.text.starts_with("call ") && l.target == Some(factory))?;
    let output = c[at.saturating_sub(5)..at]
        .iter()
        .find_map(|l| number(&l.text, "lea rcx,[rbp+", "]"))?;
    let mut after = c[at + 1..].iter().filter(|l| l.text != "nop");
    if after.next()?.text != format!("movups xmm0,[rbp+{output:X}h]")
        || after.next()?.text != format!("movups xmm1,[rbp+{:X}h]", output + 16)
    {
        return None;
    }
    let (store_at, tag) = c
        .iter()
        .enumerate()
        .find_map(|(at, l)| number(&l.text, "mov qword ptr [rdx+", "],3").map(|tag| (at, tag)))?;
    let entity = tag.checked_add(8)?;
    let stores = c.get(store_at + 1..store_at + 5)?;
    let low = number(&stores[0].text, "movaps xmm0,[rbp+", "]")?;
    let high = number(&stores[1].text, "movaps xmm1,[rbp+", "]")?;
    if high != low + 16
        || stores[2].text != format!("movups [rdx+{:X}h],xmm1", entity + 16)
        || stores[3].text != format!("movups [rdx+{entity:X}h],xmm0")
    {
        return None;
    }
    // The factory's first Entity32 is moved through this exact pair of spill slots into the
    // active state. No native call or alternate value can interpose in the initial spill.
    let spill = c.get(at + 1..at + 10)?;
    if spill.iter().any(|l| l.text.starts_with("call "))
        || !has(spill, &format!("movaps [rbp+{low:X}h],xmm0"))
        || !has(spill, &format!("movaps [rbp+{high:X}h],xmm1"))
    {
        return None;
    }
    Some((tag, entity))
}

const DISCORD_APP_SOURCE: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop/src\\app.rs";

fn unique_pinned_owner(
    scan: &ReferenceScan<'_, '_>,
    functions: BTreeSet<usize>,
    len: usize,
    digest: &str,
) -> Option<usize> {
    let mut matched = functions
        .into_iter()
        .filter(|&at| crate::native_layout_read::pinned(scan, at, len, digest).is_some());
    let owner = matched.next()?;
    matched.next().is_none().then_some(owner)
}

fn official_app_source(
    scan: &ReferenceScan<'_, '_>,
    row: u32,
    column: u32,
    len: usize,
    digest: &str,
) -> Option<usize> {
    let functions = scan
        .source_code_refs(DISCORD_APP_SOURCE, row, column)
        .into_iter()
        .map(|r| r.function)
        .collect();
    unique_pinned_owner(scan, functions, len, digest)
}

fn official_owner_type(scan: &ReferenceScan<'_, '_>, site: usize) -> Option<[u64; 2]> {
    let line = x86::disasm(scan.read(site, 8)?, site, 1).pop()?;
    if line.len != 8 || !line.text.starts_with("pcmpeqb xmm0,[") {
        return None;
    }
    let bytes = scan.read(line.target?, 16)?;
    Some([
        u64::from_le_bytes(bytes[..8].try_into().ok()?),
        u64::from_le_bytes(bytes[8..].try_into().ok()?),
    ])
}

/// Exact function bodies of one Phoenix build's inlined owner path. Every
/// call offset, size, struct offset and TypeId site is shared between builds.
struct OwnerDigests {
    drop_files: &'static str,
    window_app: &'static str,
    caller: &'static str,
    query: &'static str,
    query_map: &'static str,
    upgrade: &'static str,
    weak_drop: &'static str,
    entity_read: &'static str,
    entity_track: &'static str,
    publish: &'static str,
    factory: &'static str,
    active: &'static str,
    entity_clone: &'static str,
    entity_drop: &'static str,
    entity_release: &'static str,
}

const OWNER_101989: OwnerDigests = OwnerDigests {
    drop_files: "08307f35adb7726d3452f431b0dcdf77bb3a3ab3093a542d9972a31818684db9",
    window_app: "a1ce108cfbed7fe89ed14ed02d222fa77607ebe0b741f0f75ea5087f643b07ed",
    caller: "8bf02c2fe930c30897f7d3d2029fb86fd53a92936fc210696c91747bec459056",
    query: "3d0d92f65829bb5240ce1a8620a461ecf621b5e36785f0bd354b965c7741940a",
    query_map: "86434e28a7ee87472e9231349e2095aa19524fbc7e8a0a8d82b10f2f0feb26aa",
    upgrade: "f06d9adc5d6954b42eb4454e931e3187d04bea2b79aa2bc114a07abbbdfd62db",
    weak_drop: "ecc209288c0ddb1d653edffe8c0ebe33bd2cd73741fcdb00e2dcca8d80d9ef91",
    entity_read: "9e9a7364b0460d96faf9457f08e3d3aef7c1fd11b8ff1d24047c9d08908dcc1f",
    entity_track: "e6df72ffc5de21100e0b2210521e530c5b1331de6a99db08580430318f19b598",
    publish: "e25b92545cc3edb1cb4b997af8ce8eda2df055c48eb4fea5fb91c3d999630a89",
    factory: "7db5427ce79d5035fb0f47a90d0f9dad9e86742075fa548972881afbb2977b75",
    active: "e05c9289de0c33399e53fcf9daebff322bbc6776c100b543a5fe073df4e64d46",
    entity_clone: "9f5a57f68c083c0f5980d9483a97ce4b656b4e094df853940aa2fa3eaae41879",
    entity_drop: "7f84b17eed2eec03bb01fde81ec6fabd86ff1116e792915b095af8d57446ccde",
    entity_release: "4fb63eb5366c79f8215225a2f559e7778c8810274d7db3d0cd2eb31d2ffd03e9",
};

// Phoenix 2.0.102170 keeps every size, call site and field of 101989. Only
// relocated call and data displacements change the pinned bodies.
const OWNER_102170: OwnerDigests = OwnerDigests {
    drop_files: "b21537f31ea63a4a1b5daf402bc179d0849ad52a51d5360cbba38d2c6f58ac7b",
    window_app: "a1ce108cfbed7fe89ed14ed02d222fa77607ebe0b741f0f75ea5087f643b07ed",
    caller: "949eff098c2b67ab54a8026f99d7d60d37ac229cd96ceba5cb087389e04e5bb2",
    query: "7b9c50fb8c5350b1b040b91f03ee037f5f2cb497ce15525c85512e7a7466547e",
    query_map: "0729c5d53235cc762b2bd956376c60f7f23d5cc203025cd8ab1b98db27e7a09f",
    upgrade: "617f553b62e00c70002c532d946b17554deda3ff777c745ebc5ce1ad764ca8e1",
    weak_drop: "ecc209288c0ddb1d653edffe8c0ebe33bd2cd73741fcdb00e2dcca8d80d9ef91",
    entity_read: "1f8e3d95ef568417af41fdd20a35984d7212f5c5bf11f4ecb51b60433e26ac9e",
    entity_track: "c74a8510d7370c81564a28e03897531e5d27cdfa8b56906ca197c58114e6dea2",
    publish: "b5e7b1fe1a8690c2b626db997faee56378a941d37cc7ad29f9730c27ed6e1ea6",
    factory: "20957a3d3263d6bbe0da3fc2d83be2f04c909ada50c07e0bb96ee4d08f210ec9",
    active: "e820d939d856fdfd4f0c3c779b69cc1eb4ae744876edd8d0567447e5bfc6d5c7",
    entity_clone: "6b4d5b6960c490ebc73c53d9a5b9314d3779215aae573e433c81edbf6220f96f",
    entity_drop: "7f84b17eed2eec03bb01fde81ec6fabd86ff1116e792915b095af8d57446ccde",
    entity_release: "b517c24742584991c33efb66524e1d3a105f55207d8cbbc088f79c8d11a22343",
};

// Phoenix 2.0.101989 and 2.0.102170 inline the DiscordApp and Workspace type checks.
fn official_owner(scan: &ReferenceScan<'_, '_>) -> Option<Owner> {
    official_owner_pinned(scan, &OWNER_101989)
        .or_else(|| official_owner_pinned(scan, &OWNER_102170))
}

fn official_owner_pinned(scan: &ReferenceScan<'_, '_>, pins: &OwnerDigests) -> Option<Owner> {
    use crate::native_layout_read::{call, pinned_call};

    // The native drop-files handler's current-window fallback gets the
    // retained DiscordApp entity before its checked App-map and TypeId read.
    let drop_files = unique_pinned_owner(
        scan,
        functions(scan, b"/drop_files: the window closed during the drop"),
        0x227,
        pins.drop_files,
    )?;
    let window_app = pinned_call(scan, drop_files, 0xab, 0xac, pins.window_app)?;
    // An independent caller copies all 40 bytes of this live Window handle
    // at +0x3958 and passes that copy as the getter's second argument.
    let caller = unique_pinned_owner(
        scan,
        scan.code_refs(window_app..window_app.checked_add(1)?)
            .into_iter()
            .filter(|r| r.line.text.starts_with("call "))
            .map(|r| r.function)
            .collect(),
        0x1b6,
        pins.caller,
    )?;
    if call(scan, caller, 0xc3)? != window_app {
        return None;
    }
    let query = pinned_call(scan, window_app, 0x2f, 0xc2, pins.query)?;
    // The query reads the weak value keyed by both words of the WindowId.
    pinned_call(scan, query, 0x1e, 0x209, pins.query_map)?;
    pinned_call(scan, window_app, 0x6a, 0x198, pins.upgrade)?;
    let weak_drop = call(scan, window_app, 0x99)?;
    // This leaf has no unwind record. Bound it through the first return.
    if embercord_core::install::sha256(scan.read(weak_drop, 0x21)?) != pins.weak_drop {
        return None;
    }

    let entity_read = pinned_call(scan, drop_files, 0xdc, 0xa6, pins.entity_read)?;
    pinned_call(scan, entity_read, 0x52, 0x19d, pins.entity_track)?;
    let app_type = official_owner_type(scan, drop_files.checked_add(0x105)?)?;

    // The native publisher copies the Workspace factory's first Entity32
    // from its return slot into the active arm, published as variant 3.
    let publish = official_app_source(scan, 1191, 31, 0xb6d, pins.publish)?;
    pinned_call(scan, publish, 0x110, 0x147, pins.factory)?;
    // The active-arm reader independently uses the same slot and verifies
    // the same Workspace TypeId through the same map and vtable method.
    let active = official_app_source(scan, 1591, 12, 0xbca, pins.active)?;
    let workspace_type = official_owner_type(scan, active.checked_add(0x36d)?)?;
    if call(scan, active, 0x33f)? != entity_read
        || call(scan, publish, 0x1e3)? != entity_read
        || official_owner_type(scan, publish.checked_add(0x220)?)? != workspace_type
    {
        return None;
    }
    let entity_clone = pinned_call(scan, publish, 0x1a0, 0x21f, pins.entity_clone)?;
    let entity_drop = pinned_call(scan, publish, 0x485, 0x2e, pins.entity_drop)?;
    pinned_call(scan, entity_drop, 0x16, 0x25d, pins.entity_release)?;
    let tail = entity_drop.checked_add(0x29)?;
    if x86::jump_target(scan, scan.read(tail, 5)?, tail)? != weak_drop {
        return None;
    }

    Some(Owner {
        window_app,
        window_handle: 0x3958,
        entity_read,
        entity_clone,
        entity_drop,
        app_map: 0x28,
        map_busy: 0x48,
        type_method: 0x18,
        app_type,
        workspace_type,
        active_tag: 0x158,
        workspace_entity: 0x160,
        workspace_variant: 3,
    })
}

fn favorites_flag(
    scan: &ReferenceScan<'_, '_>,
    workspace_type: [u64; 2],
    overlay_tag: usize,
) -> Result<usize, String> {
    let type_bytes = workspace_type
        .into_iter()
        .flat_map(u64::to_le_bytes)
        .collect::<Vec<_>>();
    let type_constants = scan
        .find_bytes(&type_bytes)
        .into_iter()
        .collect::<BTreeSet<_>>();
    let typed = type_constants
        .iter()
        .flat_map(|&at| scan.code_refs(at..at + 16))
        .map(|r| r.function)
        .collect::<BTreeSet<_>>();
    let typed_body = |at| {
        body(scan, at).filter(|c| {
            c.iter().any(|l| {
                l.text.starts_with("pcmpeqb xmm0,[")
                    && l.target.is_some_and(|t| type_constants.contains(&t))
            })
        })
    };
    let mut found = Vec::new();
    for query in functions(scan, b"channel_for_favorites") {
        let Some(q) = body(scan, query) else { continue };
        for branch in q.windows(2) {
            if branch[0].text != "mov rcx,[rax+48h]" || !branch[1].text.starts_with("call ") {
                continue;
            }
            let Some(getter) = branch[1].target else {
                continue;
            };
            let Some(g) = body(scan, getter) else {
                continue;
            };
            if !has(&g, "mov rsi,rcx")
                || !has(&g, "mov rax,[rcx]")
                || !has(&g, "add rdx,10h")
                || !has(&g, "lock xadd [rbx],rax")
            {
                continue;
            }
            for opener in scan
                .code_refs(getter..getter + 1)
                .into_iter()
                .filter(|r| r.line.text.starts_with("call "))
                .map(|r| r.function)
                .collect::<BTreeSet<_>>()
            {
                let Some(c) = body(scan, opener) else {
                    continue;
                };
                if !has(&c, "mov rdi,rcx") || !has(&c, "mov rsi,r9") || !has(&c, "cmp rax,1") {
                    continue;
                }
                let stores = c
                    .iter()
                    .filter_map(|l| number(&l.text, "mov byte ptr [rdi+", "],1"))
                    .collect::<Vec<_>>();
                let [flag, again] = stores[..] else { continue };
                if flag != again {
                    continue;
                }
                // The rail click's update thunk checks the existing Workspace TypeId and
                // forwards that same mutable RDX object as RCX to this opener.
                if !typed.iter().any(|&at| {
                    typed_body(at).is_some_and(|t| {
                        has(&t, "mov rdi,rdx")
                            && has(&t, "mov rcx,rdi")
                            && calls(&t).into_iter().any(|at| {
                                // The leaf convenience thunk has no unwind record. Bound
                                // its four instructions and prove its exact tail target.
                                scan.read(at, 32).is_some_and(|bytes| {
                                    let thunk = x86::disasm(bytes, at, 4);
                                    thunk.len() == 4
                                        && thunk[0].text == "mov r9,r8"
                                        && thunk[1].text == "mov r8,rdx"
                                        && thunk[2].text == "xor edx,edx"
                                        && thunk[3].text.starts_with("jmp ")
                                        && thunk[3].target == Some(opener)
                                })
                            })
                    })
                }) {
                    continue;
                }
                // Independent current-state consumer: Favorites is tested before the
                // ordinary primary Place/guild path, on a separately type-checked Workspace.
                if !typed.iter().any(|&at| {
                    typed_body(at).is_some_and(|t| {
                        has(&t, "mov rbx,rdx")
                            && has(&t, &format!("cmp byte ptr [rbx+{flag:X}h],0"))
                            && has(&t, "cmp byte ptr [rbx],0")
                            && has(&t, "mov rbx,[rbx+8]")
                    })
                }) {
                    continue;
                }
                // The opener's no-channel path uses the normal Place setter first. That
                // setter writes both Place words and clears this exact current-mode byte.
                let normal = calls(&c)
                    .into_iter()
                    .filter_map(|a| body(scan, a))
                    .any(|bridge| {
                        has(
                            &bridge,
                            &format!("cmp dword ptr [rcx+{overlay_tag:X}h],0FFFFFFFFh"),
                        ) && calls(&bridge)
                            .into_iter()
                            .filter_map(|a| body(scan, a))
                            .any(|setter| {
                                has(&setter, "mov [r14],r12")
                                    && has(&setter, "mov [r14+8],r15")
                                    && has(&setter, &format!("mov byte ptr [r14+{flag:X}h],0"))
                            })
                    });
                if normal {
                    found.push(flag);
                }
            }
        }
    }
    found.sort_unstable();
    found.dedup();
    one(found, "current Favorites mode")
}
/// Every address is derived from this immutable image; drop the scan before any hook writes.
pub fn owner_scanned(scan: &ReferenceScan<'_, '_>) -> Result<Owner, String> {
    if x86::Abi::of(scan) != x86::Abi::Win64 {
        return Err("Workspace route needs validated Win64 ABI".into());
    }
    let apps = readers(scan, b"discord_desktop::app::DiscordApp");
    let mut getter_matches = Vec::new();
    for app in &apps {
        for caller in scan
            .code_refs(app.at..app.at + 1)
            .into_iter()
            .filter(|r| r.line.text.starts_with("call "))
            .map(|r| r.function)
            .collect::<BTreeSet<_>>()
        {
            let Some(c) = body(scan, caller) else {
                continue;
            };
            // The original window helper copies its live WindowHandle, looks it up in the
            // native window->DiscordApp weak map, then reads the returned typed Entity.
            if !has(&c, "mov rdi,r8") || !has(&c, "mov rdx,rdi") || !has(&c, "mov rbx,rax") {
                continue;
            }
            let Some(handle) = c
                .iter()
                .find_map(|l| number(&l.text, "movups xmm0,[rdx+", "]"))
            else {
                continue;
            };
            if !has(&c, &format!("movups xmm1,[rdx+{:X}h]", handle + 16))
                || !has(&c, &format!("mov rcx,[rdx+{:X}h]", handle + 32))
            {
                continue;
            }
            let cc = calls(&c);
            let Some(index) = cc.iter().position(|v| *v == app.at) else {
                continue;
            };
            if index != 1 {
                continue;
            }
            let getter = cc[0];
            let Some(g) = body(scan, getter) else {
                continue;
            };
            if official_window_getter(scan, &g) {
                getter_matches.push((getter, handle, *app));
                continue;
            }
            if !has(&g, "mov rax,[rdi]")
                || !has(&g, "and dword ptr [rsi],0")
                || !has(&g, "mov rcx,r8")
                || !has(&g, "mov rdi,rdx")
            {
                continue;
            }
            let gc = calls(&g);
            let Some(&upgrade) = gc.last() else { continue };
            let Some(u) = body(scan, upgrade) else {
                continue;
            };
            if !has(&u, "cmp dword ptr [rdi],0")
                || !has(&u, "movups [rsi],xmm0")
                || !has(&u, "and dword ptr [rsi],0")
            {
                continue;
            }
            let Some(inner) = calls(&u).first().and_then(|&a| body(scan, a)) else {
                continue;
            };
            if !has(&inner, "lock inc qword ptr [r14+8]")
                || !has(&inner, "mov [rsi],r12d")
                || !has(&inner, "mov dword ptr [rsi],0")
            {
                continue;
            }
            getter_matches.push((getter, handle, *app));
        }
    }
    getter_matches.sort_unstable_by_key(|m| (m.0, m.1, m.2.at));
    getter_matches.dedup_by_key(|m| (m.0, m.1, m.2.at));
    if getter_matches.is_empty()
        && let Some(owner) = official_owner(scan)
    {
        return Ok(owner);
    }
    let (window_app, window_handle, app) = one(getter_matches, "current Window owner")?;

    // Typed Workspace factory returns (Entity32, AnyView56). Its sole attaching owner
    // moves the same Entity into DiscordApp's active-state payload before notifying.
    let mut attach = Vec::new();
    let mut factories = functions(scan, b"discord_desktop::workspace::Workspace");
    factories.extend(functions(
        scan,
        b"discord_desktop_workspace::workspace::Workspace",
    ));
    for factory in factories {
        let Some(f) = body(scan, factory) else {
            continue;
        };
        if !has(&f, "movups [rsi+30h],xmm1")
            || !has(&f, "movups [rsi+20h],xmm0")
            || !has(&f, "movups [rsi],xmm0")
            || !(has(&f, "mov qword ptr [rsi+50h],25h") || has(&f, "mov qword ptr [rsi+50h],2Fh"))
        {
            continue;
        }
        for caller in scan
            .code_refs(factory..factory + 1)
            .into_iter()
            .filter(|r| r.line.text.starts_with("call "))
            .map(|r| r.function)
            .collect::<BTreeSet<_>>()
        {
            let Some(c) = body(scan, caller) else {
                continue;
            };
            let legacy_tag = c
                .iter()
                .find_map(|l| number(&l.text, "mov qword ptr [r13+", "],3"));
            let fields = if let Some(tag) = legacy_tag {
                c.iter()
                    .find_map(|l| number(&l.text, "movups [r13+", "],xmm0"))
                    .filter(|&entity| {
                        entity == tag + 8
                            && has(&c, "movaps xmm0,[rbp+270h]")
                            && has(&c, "movaps xmm1,[rbp+280h]")
                            && has(&c, &format!("movups [r13+{:X}h],xmm1", entity + 16))
                    })
                    .map(|entity| (tag, entity))
            } else {
                official_publication(&c, factory)
            };
            let Some((tag, entity)) = fields else {
                continue;
            };
            let clones = calls(&f)
                .into_iter()
                .filter(|&a| {
                    body(scan, a).is_some_and(|b| {
                        has(&b, "lock inc qword ptr [rbx+8]")
                            && has(&b, "mov [rsi+8],rbx")
                            && has(&b, "lock xadd [rcx],rax")
                    })
                })
                .collect::<BTreeSet<_>>();
            let [clone] = clones.into_iter().collect::<Vec<_>>()[..] else {
                continue;
            };
            // Existing caller explicitly releases a temporary Entity, using the same drop
            // paired with the map getter's weak upgrade and the returned factory owner.
            let mut drops = calls(&c)
                .into_iter()
                .filter(|&a| {
                    body(scan, a).is_some_and(|b| {
                        has(&b, "mov [rbp-10h],rcx")
                            && has(&b, "add rcx,8")
                            && calls(&b).len() == 1
                            && calls(&b)
                                .first()
                                .and_then(|&p| body(scan, p))
                                .is_some_and(|d| {
                                    has(&d, "mov rcx,0FFFFFFFFFFFFFFFFh")
                                        && has(&d, "lock xadd [rax],rcx")
                                })
                    })
                })
                .collect::<Vec<_>>();
            drops.sort_unstable();
            drops.dedup();
            if drops.len() != 1 {
                continue;
            }
            attach.push((tag, entity, clone, drops[0]));
        }
    }
    attach.sort_unstable();
    attach.dedup();
    let (active_tag, workspace_entity, entity_clone, entity_drop) =
        one(attach, "active Workspace publication")?;
    let mut workspaces = readers(scan, b"discord_desktop::workspace::Workspace");
    workspaces.extend(readers(
        scan,
        b"discord_desktop_workspace::workspace::Workspace",
    ));
    let matching = workspaces
        .iter()
        .filter(|w| w.map == app.map && w.map_offset == app.map_offset && w.method == app.method)
        .collect::<Vec<_>>();
    if matching.is_empty() {
        return Err("Workspace and DiscordApp typed reads differ".into());
    }
    let workspace_type = matching[0].id;
    if !matching.iter().all(|w| w.id == workspace_type) {
        return Err("Workspace TypeId witnesses disagree".into());
    }
    let map = body(scan, app.map).ok_or("Workspace Entity-map read missing")?;
    let map_busy = one(
        map.iter()
            .filter_map(|l| number(&l.text, "cmp qword ptr [rcx+", "],0"))
            .collect(),
        "Entity-map borrow flag",
    )?;
    if !has(&map, "mov rax,[rcx+8]") || !has(&map, "mov rdx,[rcx+10h]") || !has(&map, "xor eax,eax")
    {
        return Err("Workspace checked Entity read changed".into());
    }
    Ok(Owner {
        window_app,
        window_handle,
        entity_read: app.map,
        entity_clone,
        entity_drop,
        app_map: app.map_offset,
        map_busy,
        type_method: app.method,
        app_type: app.id,
        workspace_type,
        active_tag,
        workspace_entity,
        workspace_variant: 3,
    })
}

/// Route facts require an additional independent projection proof. Owner readiness alone never
/// supplies guessed Place/page/Favorites fields on profiles with a different native pane model.
pub fn locate_scanned(scan: &ReferenceScan<'_, '_>) -> Result<Route, String> {
    let owner = owner_scanned(scan)?;
    // Native channel navigation compares the primary page tag and ID before selecting;
    // its separate overlay discriminator is retained, never mistaken for primary route.
    let mut pages = Vec::new();
    for at in scan.find_bytes(b"nav-overlay-popout-layer") {
        for r in scan.code_refs(at..at + 24) {
            let Some(overlay) = body(scan, r.function) else {
                continue;
            };
            if !has(&overlay, "mov rdi,rdx") {
                continue;
            }
            // The typed main renderer is found through Workspace's distinctive route reader.
            // Bound exact structural witness below; no RVA/pointer constant fallback.
            for position in scan.find_bytes(&[0x41, 0x83, 0x7e, 0x10, 0x01]) {
                let Some((owner, _)) = scan.function_bounds(position) else {
                    continue;
                };
                let Some(c) = body(scan, owner) else { continue };
                if !has(&c, "cmp dword ptr [r14+10h],1")
                    || !has(&c, "cmp [r14+18h],rdi")
                    || !has(&c, "cmp r13w,0FFFEh")
                {
                    continue;
                }
                let Some(overlay_tag) = c
                    .iter()
                    .find_map(|l| number(&l.text, "mov rax,[r14+", "]").filter(|&n| n > 32))
                else {
                    continue;
                };
                if !has(&c, "cmp dword ptr [r14+10h],1") {
                    continue;
                }
                pages.push((16, 24, overlay_tag));
            }
        }
    }
    pages.sort_unstable();
    pages.dedup();
    let (page_tag, page_id, overlay_tag) = one(pages, "primary page versus overlay")?;
    let favorites_flag = favorites_flag(scan, owner.workspace_type, overlay_tag)?;
    Ok(Route {
        owner,
        page_tag,
        page_id,
        overlay_tag,
        favorites_flag,
    })
}

