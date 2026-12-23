//! Strict official Reply discovery and synchronous owned Message projection.
//! File-only discovery; no hooks, native calls, Store publication or account actions.
use serde::{Deserialize, Serialize};
use crate::{
    context_menu_official_locators::{ContributionMetadata, Metadata as MenuMetadata},
    message_action_locators::OrdinaryReply,
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86::{self, Line};
use std::{ffi::c_void, marker::PhantomData, mem::MaybeUninit, rc::Rc};

#[path = "message_actions_official_locators/current_delete.rs"]
mod current_delete;
#[path = "message_actions_official_locators/current_ui.rs"]
mod current_ui;

pub const MESSAGE_BYTES: usize = 0x2b0;
/// Opaque native enum storage. Inactive payload and padding remain uninitialized.
#[repr(C, align(16))]
pub struct MessageStorage([MaybeUninit<u8>; MESSAGE_BYTES], PhantomData<Rc<()>>);
impl MessageStorage {
    pub fn uninit() -> Self {
        Self([MaybeUninit::uninit(); MESSAGE_BYTES], PhantomData)
    }
    pub fn as_mut_ptr(&mut self) -> *mut Self {
        self
    }
    pub fn as_ptr(&self) -> *const u8 {
        self.0.as_ptr().cast()
    }
    /// Copy only initialized scalar fields from a native Some(Message).
    /// # Safety
    /// The getter in the matching Metadata must have initialized this storage.
    /// Its native owned author allocation must remain live for this synchronous
    /// call. No reference or pointer escapes; the caller must pair Some with the
    /// matching native drop, and must never drop None(tag2) as a Message.
    pub unsafe fn project(&self, layout: &FactsLayout, expected: u64) -> Option<Facts> {
        let raw = self.as_ptr();
        // SAFETY: getter initializes the discriminant in both variants.
        if unsafe { raw.cast::<u32>().read_unaligned() } == 2 {
            return None;
        }
        // SAFETY: the Some variant initializes these independently proved fields.
        let id = unsafe { raw.add(layout.message_id).cast::<u64>().read_unaligned() };
        let channel = unsafe { raw.add(layout.channel_id).cast::<u64>().read_unaligned() };
        if id != expected || id == 0 || channel == 0 {
            return None;
        }
        // SAFETY: the retained Arc<User> belongs to this live owned Message.
        let owner = unsafe {
            raw.add(layout.author_owner)
                .cast::<*const u8>()
                .read_unaligned()
        };
        if owner.is_null() {
            return None;
        }
        let author = unsafe { owner.add(layout.author_id).cast::<u64>().read_unaligned() };
        (author != 0).then_some(Facts {
            message_id: id,
            channel_id: channel,
            author_id: author,
        })
    }
}
/// Exact native tuple input: borrowed leased View, Window, typed Context.
pub type SnapshotGetter =
    unsafe extern "C" fn(*mut MessageStorage, *const [*mut c_void; 3], u64) -> *mut MessageStorage;
/// The current getter takes the leased View and its typed Context's App separately.
pub type ViewAppSnapshotGetter =
    unsafe extern "C" fn(*mut MessageStorage, *mut c_void, u64, *mut c_void) -> *mut MessageStorage;
pub type SnapshotDrop = unsafe extern "C" fn(*mut MessageStorage);
pub type TupleReply = unsafe extern "C" fn(*const [*mut c_void; 3], u64, bool, bool);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts {
    pub message_id: u64,
    pub channel_id: u64,
    pub author_id: u64,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactsLayout {
    pub message_id: usize,
    pub channel_id: usize,
    pub author_owner: usize,
    /// Offset from retained Arc allocation, including its 0x10-byte header.
    pub author_id: usize,
    pub debug_user: usize,
    pub serialized_user: usize,
    pub author_field_witness: usize,
    pub author_id_witness: usize,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub abi: SnapshotAbi,
    pub getter: usize,
    pub entry: usize,
    pub clone: usize,
    pub drop: usize,
    pub bytes: usize,
    pub align: usize,
    pub none_tag: u32,
    pub id_match_witness: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SnapshotAbi {
    Tuple,
    ViewApp,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypedContext {
    /// WeakEntity32 -> native Option<Entity32>; None initializes only its zero low-key niche.
    pub upgrade: usize,
    /// Complete owned Entity32 destructor, including its retained map weak reference.
    pub strong_drop: usize,
    pub weak_clone: usize,
    pub weak_drop: usize,
    pub update: usize,
    /// Map owner slot relative to Entity32, also the argument expected by weak_drop.
    pub weak_pointer: usize,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub abi: ReplyAbi,
    pub ordinary_reply: OrdinaryReply,
    pub callback: usize,
    pub callback_vtable: usize,
    pub action_dispatcher: usize,
    pub update_helper: usize,
    pub update_closure: usize,
    pub chat_pane_type: [u64; 2],
    pub context: TypedContext,
    pub modifier: usize,
    pub dispatcher: usize,
    pub explicit_service_getter: usize,
    pub snapshot: Snapshot,
    pub facts: FactsLayout,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplyAbi {
    Explicit,
    Tuple,
}
fn fail(s: &str) -> String {
    format!("official Reply: {s}")
}
fn has(b: &[Line], s: &str) -> bool {
    b.iter().any(|l| l.text == s)
}
fn need(b: &[Line], xs: &[&str], why: &str) -> Result<(), String> {
    if xs.iter().all(|s| has(b, s)) {
        Ok(())
    } else {
        Err(fail(why))
    }
}
fn one(mut xs: Vec<usize>, why: &str) -> Result<usize, String> {
    xs.sort_unstable();
    xs.dedup();
    match xs.as_slice() {
        [x] => Ok(*x),
        _ => Err(fail(&format!("{why}: {} candidates", xs.len()))),
    }
}
fn body(s: &ReferenceScan<'_, '_>, f: usize, cap: usize) -> Result<Vec<Line>, String> {
    let (a, b) = s
        .function_bounds(f)
        .ok_or_else(|| fail("unwind owner absent"))?;
    if a != f || b <= a || b - a > cap || !s.is_code(f) {
        return Err(fail("function ownership/size changed"));
    }
    Ok(x86::disasm(
        s.read(a, b - a).ok_or_else(|| fail("body absent"))?,
        a,
        usize::MAX,
    ))
}
fn leaf(
    s: &ReferenceScan<'_, '_>,
    f: usize,
    bytes: usize,
    count: usize,
) -> Result<Vec<Line>, String> {
    if !s.is_code(f) {
        return Err(fail("derived leaf is not code"));
    }
    Ok(x86::disasm(
        s.read(f, bytes).ok_or_else(|| fail("leaf absent"))?,
        f,
        count,
    ))
}
fn calls(b: &[Line]) -> Vec<usize> {
    b.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
}

/// Join the ordinary action dispatcher, typed Delete service and exact immediate handler.
pub(super) struct DeleteService {
    pub abi: DeleteAbi,
    pub getter: usize,
    pub wrapper: usize,
    pub entry: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DeleteAbi {
    Explicit,
    Tuple,
}

fn delete_error() -> String {
    fail("canonical Delete service changed")
}

fn delete_mode(s: &ReferenceScan<'_, '_>, dispatcher: &[Line]) -> Result<usize, String> {
    let table = one(
        dispatcher
            .windows(4)
            .filter_map(|w| {
                (w[0].text.starts_with("lea rcx,[")
                    && w[1].text == "movsxd rax,[rcx+rax*4]"
                    && w[2].text == "add rax,rcx"
                    && w[3].text == "jmp rax")
                    .then_some(w[0].target)
                    .flatten()
            })
            .collect(),
        "Delete action table",
    )?;
    let relative = s.read_u32(table + 12 * 4).ok_or_else(delete_error)?;
    let immediate = table
        .checked_add_signed(relative as i32 as isize)
        .ok_or_else(delete_error)?;
    dispatcher
        .iter()
        .position(|line| line.addr == immediate)
        .ok_or_else(delete_error)
}

pub(super) fn locate_delete(
    s: &ReferenceScan<'_, '_>,
    reply: &Metadata,
) -> Result<DeleteService, String> {
    if reply.abi == ReplyAbi::Tuple {
        return current_delete::locate(s, reply);
    }
    let error = delete_error;
    let dispatcher = body(s, reply.dispatcher, 0x1000)?;
    let index = delete_mode(s, &dispatcher)?;
    if dispatcher
        .get(index)
        .is_none_or(|line| line.text != "mov sil,1")
        || dispatcher
            .get(index + 1)
            .is_none_or(|line| line.text != "test r12b,r12b")
    {
        return Err(error());
    }
    let dispatch = dispatcher
        .get(index + 2)
        .filter(|line| line.text.starts_with("jne "))
        .and_then(|line| line.target)
        .and_then(|target| dispatcher.iter().position(|line| line.addr == target))
        .ok_or_else(error)?;
    let forward = dispatcher.get(dispatch..dispatch + 5).ok_or_else(error)?;
    if !forward.iter().take(4).map(|line| line.text.as_str()).eq([
        "mov rcx,rbx",
        "mov rdx,r15",
        "mov r8,r14",
        "mov r9d,esi",
    ]) {
        return Err(error());
    }
    let tuple = forward[4]
        .target
        .filter(|_| forward[4].text.starts_with("call "))
        .ok_or_else(error)?;
    let tuple = body(s, tuple, 0x30)?;
    let tuple_forward = sequence(
        &tuple,
        &[
            "mov rax,[rcx]",
            "mov rcx,[rcx+10h]",
            "mov [rsp+20h],rcx",
            "mov rcx,rax",
        ],
        "Delete View and Context tuple",
    )?;
    let wrapper = tuple
        .get(tuple_forward + 4)
        .filter(|line| line.text.starts_with("call "))
        .and_then(|line| line.target)
        .ok_or_else(error)?;

    fn exact(s: &ReferenceScan<'_, '_>, start: usize, len: usize, digest: &str) -> bool {
        s.function_bounds(start) == Some((start, start + len))
            && s.read(start, len)
                .is_some_and(|bytes| embercord_core::install::sha256(bytes) == digest)
    }
    let call = |at| {
        x86::call_target(s, s.read(at, 5)?, at)
            .filter(|&(len, _)| len == 5)
            .map(|(_, target)| target)
    };
    if !exact(
        s,
        wrapper,
        0x69,
        "e1e5852a7485d2d0c41ab7c1a501a6d37e603835b1abbb13b0f839ee4af3d188",
    ) {
        return Err(error());
    }
    let getter = call(wrapper + 0x30).ok_or_else(error)?;
    let lookup = call(getter + 0x1b).ok_or_else(error)?;
    if !exact(
        s,
        getter,
        0x30,
        "a3f78fc7b81622b6fceab3d88be2614fdd2fcb56d942d010b6f9bc470fb98c5b",
    ) || !exact(
        s,
        lookup,
        0x75,
        "c1688ac2b7fe93d0e059e44bad82675fddb62c26b7ce01517c6149da7f22ab45",
    ) {
        return Err(error());
    }
    let key = leaf(s, lookup + 0xd, 8, 1)?
        .first()
        .and_then(|line| line.target)
        .ok_or_else(error)?;
    // The setter registers this same typed key and publishes the 0xf0-byte service table.
    let mut registrations = s
        .code_refs(key..key + 1)
        .into_iter()
        .filter_map(|reference| {
            let start = reference.function;
            (reference.line.addr == start + 0x10
                && exact(
                    s,
                    start,
                    0x40,
                    "2c84cccc1741f1283811fd85849752195939ae8bd0c3586ff3c2a4dda8d96bdf",
                ))
            .then_some(start)
        });
    let setter = registrations.next().ok_or_else(error)?;
    if registrations.next().is_some() {
        return Err(fail("ambiguous typed Delete service registration"));
    }
    let publish = call(setter + 0x32).ok_or_else(error)?;
    let copy = call(publish + 0x1f).ok_or_else(error)?;
    let descriptor = leaf(s, publish + 0x29, 7, 1)?
        .first()
        .and_then(|line| line.target)
        .ok_or_else(error)?;
    if s.function_bounds(publish) != Some((publish, publish + 0x47))
        || s.function_bounds(copy) != Some((copy, copy + 0x36))
        || s.read(copy + 0x28, 7) != Some(b"\xB9\xF0\x00\x00\x00\xF3\xA4")
        || s.read_usize(descriptor) != Some(0)
        || s.read_usize(descriptor + 8) != Some(0xf0)
        || s.read_usize(descriptor + 16) != Some(8)
    {
        return Err(fail("typed Delete service table size and alignment"));
    }
    let table = published_delete_table(s, setter, 301)?;
    let entry = s.read_usize(table + 0x28).ok_or_else(error)?;
    let target = leaf(s, entry, 5, 1)?
        .first()
        .filter(|line| line.text.starts_with("jmp ") && line.len == 5)
        .and_then(|line| line.target)
        .ok_or_else(error)?;
    if !exact(
        s,
        target,
        0xc6,
        "fd0a809fbe491d3acced78ff5715d3734e24463646ef247ac7d205a0a3f5ddf4",
    ) {
        return Err(error());
    }
    let owner = call(reply.dispatcher + 0x4d).ok_or_else(error)?;
    let app_scope = call(owner + 8).ok_or_else(error)?;
    let retained_store = call(owner + 0x10).ok_or_else(error)?;
    if s.read(owner + 4, 4) != Some(b"\x48\x8B\x49\x10")
        || call(target + 0x25) != Some(app_scope)
        || call(target + 0x2d) != Some(retained_store)
    {
        return Err(error());
    }
    Ok(DeleteService {
        abi: DeleteAbi::Explicit,
        getter,
        wrapper,
        entry,
    })
}

fn published_delete_table(
    s: &ReferenceScan<'_, '_>,
    setter: usize,
    line: u32,
) -> Result<usize, String> {
    const SOURCE: &[u8] =
        b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-chat/src/lib.rs";
    let published = s
        .code_refs(setter..setter + 1)
        .into_iter()
        .filter_map(|reference| {
            let at = reference.line.addr;
            if reference.line.len != 5 || !reference.line.text.starts_with("call ") {
                return None;
            }
            let operands = leaf(s, at.checked_sub(0x11)?, 0x11, 3).ok()?;
            if operands.len() != 3
                || !operands[0].text.starts_with("lea rdx,[")
                || !operands[1].text.starts_with("lea r8,[")
                || operands[2].text != "mov rcx,rsi"
            {
                return None;
            }
            let location = operands[1].target?;
            let path = s.read_usize(location)?;
            (s.read_usize(location + 8) == Some(SOURCE.len())
                && s.read(path, SOURCE.len()) == Some(SOURCE)
                && s.read_u32(location + 16) == Some(line)
                && s.read_u32(location + 20) == Some(7))
            .then_some(operands[0].target?)
        });
    one(published.collect(), "published Delete service table")
}

fn sequence(b: &[Line], expected: &[&str], why: &str) -> Result<usize, String> {
    let matches = b
        .windows(expected.len())
        .enumerate()
        .filter_map(|(i, lines)| {
            lines
                .iter()
                .zip(expected)
                .all(|(line, expected)| match *expected {
                    "@jbe" => line.text.starts_with("jbe ") && line.target.is_some(),
                    "@je" => line.text.starts_with("je ") && line.target.is_some(),
                    "@jne" => line.text.starts_with("jne ") && line.target.is_some(),
                    "@jle" => line.text.starts_with("jle ") && line.target.is_some(),
                    _ => line.text == *expected,
                })
                .then_some(i)
        })
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [i] => Ok(*i),
        _ => Err(fail(why)),
    }
}

fn typed_context(
    s: &ReferenceScan<'_, '_>,
    helper: &[Line],
    closure: &[Line],
    update: usize,
) -> Result<TypedContext, String> {
    let helper_calls = direct(s, helper);
    let closure_calls = direct(s, closure);
    if helper_calls.len() != 5 || closure_calls.len() != 4 || helper_calls[2] != update {
        return Err(fail("typed Context source-owned call pairs changed"));
    }
    let upgrade = helper_calls[0];
    let strong_drop = helper_calls[3];
    let weak_clone = closure_calls[0];
    let weak_drop = closure_calls[2];
    // The same native helper upgrades its captured first WeakEntity, passes that owned
    // Entity to App::update_entity_dyn, then drops that exact initialized Some value.
    sequence(
        helper,
        &["mov rdx,rcx", "lea rsi,[rbp-10h]", "mov rcx,rsi"],
        "typed Context upgrade input/output mapping",
    )?;
    if !helper.windows(2).any(|w| {
        w[0].text == "lea rcx,[rbp-10h]"
            && w[1].text.starts_with("call ")
            && w[1].target == Some(strong_drop)
    }) {
        return Err(fail("typed Context paired strong drop"));
    }
    let u = body(s, upgrade, 0x300)?;
    need(
        &u,
        &["mov rsi,rcx", "mov r14,[rdx+8]", "mov rdi,rdx"],
        "typed Context upgrade owner-map identity",
    )?;
    let index = sequence(
        &u,
        &["mov r15d,[rdi+4]", "cmp [r14+28h],r15", "@jbe"],
        "typed Context upgrade slot bounds",
    )?;
    let generation = sequence(
        &u,
        &[
            "mov r12d,[rdi]",
            "mov rcx,[r14+20h]",
            "mov rax,r15",
            "shl rax,4",
            "cmp [rcx+rax+8],r12d",
            "@jne",
            "add rcx,rax",
            "mov rax,[rcx]",
        ],
        "typed Context upgrade full generation",
    )?;
    let absent = sequence(
        &u,
        &["mov dword ptr [rsi],0", "mov rax,0FFFFFFFFFFFFFFF0h"],
        "typed Context upgrade zero-low-key None",
    )?;
    if u[index + 2].target != Some(u[absent].addr)
        || u[generation + 5].target != Some(u[absent].addr)
    {
        return Err(fail(
            "typed Context expired slot/generation refusal changed",
        ));
    }
    let retained = sequence(
        &u,
        &[
            "test rax,rax",
            "@je",
            "lea rdx,[rax+1]",
            "lock cmpxchg [rcx],rdx",
            "@jne",
            "cmp rax,0FFFFFFFFFFFFFFFFh",
            "@je",
        ],
        "typed Context upgrade retains the exact strong slot",
    )?;
    if u[retained + 1].target != Some(u[absent].addr)
        || u[retained + 4].target != Some(u[retained].addr)
        || u[retained + 6].target != Some(u[absent].addr)
    {
        return Err(fail("typed Context strong retention/None edges changed"));
    }
    sequence(
        &u,
        &[
            "lock inc qword ptr [r14+8]",
            "@jle",
            "movups xmm0,[rdi+10h]",
            "movups [rsi+10h],xmm0",
            "mov [rsi],r12d",
            "mov [rsi+4],r15d",
            "mov [rsi+8],r14",
        ],
        "typed Context upgrade preserves full key/map/type",
    )?;
    let cloned = leaf(s, weak_clone, 48, 13)?;
    if cloned.len() != 13
        || cloned[0].text != "movsd xmm0,[rdx]"
        || cloned[1].text != "mov rax,[rdx+8]"
        || cloned[2].text != "cmp rax,0FFFFFFFFFFFFFFFFh"
        || !cloned[3].text.starts_with("je ")
        || cloned[3].target != Some(cloned[6].addr)
        || cloned[4].text != "lock inc qword ptr [rax+8]"
        || !cloned[5].text.starts_with("jle ")
        || cloned[5].target != Some(cloned[12].addr)
        || cloned[6..].iter().map(|line| line.text.as_str()).ne([
            "movlps [rcx],xmm0",
            "movups xmm0,[rdx+10h]",
            "movups [rcx+10h],xmm0",
            "mov [rcx+8],rax",
            "mov rax,rcx",
            "ret",
            "ud2",
        ])
    {
        return Err(fail("typed Context native weak clone ownership changed"));
    }
    // RawContext40 is stack App* immediately followed by this retained WeakEntity32.
    sequence(
        closure,
        &["mov rdx,[rsi+8]", "lea r12,[rbp-28h]", "mov rcx,r12"],
        "typed Context weak Entity source",
    )?;
    sequence(
        closure,
        &["mov [r12-8],r14", "mov r8,[r13]"],
        "typed Context App0/WeakEntity8 layout",
    )?;
    if !closure.windows(2).any(|w| {
        w[0].text == "lea rcx,[rbp-20h]"
            && w[1].text.starts_with("call ")
            && w[1].target == Some(weak_drop)
    }) {
        return Err(fail("typed Context weak owner-slot destructor changed"));
    }
    let drop = body(s, strong_drop, 0x80)?;
    if drop.len() != 12
        || drop[..5].iter().map(|line| line.text.as_str()).ne([
            "push rbp",
            "sub rsp,30h",
            "lea rbp,[rsp+30h]",
            "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
            "mov [rbp-10h],rcx",
        ])
        || !drop[5].text.starts_with("call ")
        || !drop[5].target.is_some_and(|f| s.is_function(f))
        || drop[6].text != "nop"
        || drop[7].text != "mov rcx,[rbp-10h]"
        || drop[8].text != "add rcx,8"
        || drop[9].text != "add rsp,30h"
        || drop[10].text != "pop rbp"
        || !drop[11].text.starts_with("jmp ")
        || drop[11].target != Some(weak_drop)
    {
        return Err(fail(
            "typed Context complete strong/map-weak destructor changed",
        ));
    }
    let weak = leaf(s, weak_drop, 40, 9)?;
    if weak.len() != 9
        || weak[0].text != "mov rcx,[rcx]"
        || weak[1].text != "cmp rcx,0FFFFFFFFFFFFFFFFh"
        || !weak[2].text.starts_with("je ")
        || weak[2].target != Some(weak[8].addr)
        || weak[3].text != "lock dec qword ptr [rcx+8]"
        || !weak[4].text.starts_with("jne ")
        || weak[4].target != Some(weak[8].addr)
        || weak[5].text != "mov edx,50h"
        || weak[6].text != "mov r8d,8"
        || !weak[7].text.starts_with("jmp ")
        || !weak[7].target.is_some_and(|f| s.is_code(f))
        || weak[8].text != "ret"
    {
        return Err(fail(
            "typed Context retained native map weak release changed",
        ));
    }
    Ok(TypedContext {
        upgrade,
        strong_drop,
        weak_clone,
        weak_drop,
        update,
        weak_pointer: 8,
    })
}
fn direct(s: &ReferenceScan<'_, '_>, b: &[Line]) -> Vec<usize> {
    calls(b).into_iter().filter(|&f| s.is_code(f)).collect()
}
fn after(b: &[Line], setup: &str, op: &str) -> Result<usize, String> {
    one(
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
fn field<'a>(
    s: &ReferenceScan<'_, '_>,
    b: &'a [Line],
    key: &[u8],
    len: &str,
) -> Result<&'a [Line], String> {
    let hits = b
        .iter()
        .enumerate()
        .filter_map(|(i, l)| {
            (l.text.starts_with("lea rdx,[")
                && l.target.is_some_and(|p| s.read(p, key.len()) == Some(key))
                && b[i..b.len().min(i + 6)]
                    .iter()
                    .any(|l| l.text == format!("mov r8d,{len}")))
            .then_some(i)
        })
        .collect::<Vec<_>>();
    let [i] = hits.as_slice() else {
        return Err(fail("semantic field missing/ambiguous"));
    };
    Ok(&b[i.saturating_sub(8)..b.len().min(i + 7)])
}
fn table_field(s: &ReferenceScan<'_, '_>, b: &[Line]) -> Result<usize, String> {
    one(
        b.windows(3)
            .filter_map(|w| {
                (w[0].text.starts_with("lea rax,[")
                    && w[1].text == "mov [rsp+20h],rax"
                    && w[2].text.starts_with("lea rdx,[")
                    && w[2].target.is_some_and(|p| s.read(p, 6) == Some(b"author")))
                .then_some(w[0].target)
                .flatten()
            })
            .collect(),
        "semantic author debug vtable",
    )
}
/// Seeded by the shared strict menu metadata. Legacy APIs are not called or weakened.
pub fn locate_scanned(
    s: &ReferenceScan<'_, '_>,
    menu: &MenuMetadata,
    seed: &ContributionMetadata,
) -> Result<Metadata, String> {
    if menu.item_bytes == 0x220 {
        return current_ui::prove(s, menu, seed);
    }
    if x86::Abi::of(s) != x86::Abi::Win64
        || s.pointer_width != 8
        || menu.item_bytes != 0x210
        || seed.selected.message_bytes != MESSAGE_BYTES
        || seed.selected.message_id_offset != 0x1e8
        || seed.selected.channel_id_offset != 0x1f0
        || seed.ui.context_app_offset != 0
        || seed.ui.fn_slot != 0x28
    {
        return Err(fail("shared official metadata profile changed"));
    }
    let root = body(s, menu.build, 0x4000)?;
    need(
        &root,
        &[
            "mov rax,[rcx+88h]",
            "mov [rbp+0F98h],rax",
            "lea rax,[rbp+0F98h]",
            "mov [r14+38h],rax",
            "mov [rbp+3A0h],r14",
        ],
        "selected Message ID bound to descriptor environment",
    )?;
    let adapter = one(
        direct(s, &root)
            .into_iter()
            .filter(|&f| {
                body(s, f, 0x200).is_ok_and(|b| {
                    has(&b, "mov r8d,210h") && has(&b, "cmp dword ptr [rbp+1B8h],0FFFFFFFFh")
                })
            })
            .collect(),
        "Item descriptor adapter",
    )?;
    let a = body(s, adapter, 0x200)?;
    let iterator = *direct(s, &a)
        .first()
        .ok_or_else(|| fail("descriptor iterator absent"))?;
    let i = body(s, iterator, 0x100)?;
    need(
        &i,
        &[
            "lea rdi,[rdx+20h]",
            "mov rdx,rdi",
            "mov r8b,[r15]",
            "mov r9b,[r15+1]",
            "add r15,2",
            "mov ecx,208h",
            "cmp rax,0FFFFFFFFFFFFFFFFh",
        ],
        "two-byte descriptor to same Item",
    )?;
    let stub = one(direct(s, &i), "descriptor stub")?;
    let st = leaf(s, stub, 16, 2)?;
    if st.len() != 2 || st[0].text != "mov rdx,[rdx]" || !st[1].text.starts_with("jmp ") {
        return Err(fail("descriptor dispatch changed"));
    }
    let action_dispatcher = st[1]
        .target
        .ok_or_else(|| fail("descriptor dispatch target absent"))?;
    let dispatch = body(s, action_dispatcher, 0x2000)?;
    let ctor = one(
        dispatch
            .iter()
            .enumerate()
            .filter_map(|(n, l)| {
                (l.text.starts_with("lea r8,[")
                    && l.target.is_some_and(|p| s.read(p, 5) == Some(b"reply"))
                    && dispatch.get(n + 2).is_some_and(|l| l.text == "push 5")
                    && dispatch.get(n + 3).is_some_and(|l| l.text == "pop r9"))
                .then(|| {
                    dispatch[..n]
                        .iter()
                        .rev()
                        .find(|l| l.text.starts_with("call "))
                        .and_then(|l| l.target)
                })
                .flatten()
            })
            .collect(),
        "exact reply ID constructor",
    )?;
    let reply_at = dispatch
        .iter()
        .position(|l| {
            l.text.starts_with("lea r8,[")
                && l.target.is_some_and(|p| s.read(p, 5) == Some(b"reply"))
        })
        .ok_or_else(|| fail("Reply ID disappeared"))?;
    need(
        &dispatch[reply_at.saturating_sub(15)..reply_at],
        &[
            "mov r14,[rdi]",
            "mov rax,[rdi+38h]",
            "mov rdi,[rax]",
            "mov rdx,r14",
            "mov r9,rdi",
        ],
        "Reply captures the same selected Message ID and Context64",
    )?;
    let ct = body(s, ctor, 0x100)?;
    need(
        &ct,
        &[
            "mov rdi,r9",
            "mov [r8+40h],rdi",
            "movaps [r8+30h],xmm3",
            "mov rdx,[rbp+28h]",
        ],
        "Reply capture selected ID and Context64 move",
    )?;
    let cc = direct(s, &ct);
    if cc.len() != 2 || Some(cc[0]) != menu.owned_context_clone {
        return Err(fail("Reply captured Context64 clone changed"));
    }
    let wrapper = body(s, cc[1], 0x40)?;
    need(
        &wrapper,
        &["mov [rsp+20h],r8", "xor r8d,r8d"],
        "Reply handler tag0",
    )?;
    let core = body(s, one(direct(s, &wrapper), "Reply Action2 core")?, 0x100)?;
    need(
        &core,
        &[
            "lea rdi,[rbx+20h]",
            "mov ecx,1E0h",
            "and qword ptr [rbx+8],0",
            "mov [rbx+10h],rax",
            "mov qword ptr [rbx],2",
        ],
        "shared Action2 representation",
    )?;
    let cs = direct(s, &core);
    if cs.len() != 2 || cs[0] != seed.action.props_new {
        return Err(fail("shared native Action2 props changed"));
    }
    let rc = body(s, cs[1], 0x100)?;
    need(
        &rc,
        &[
            "mov [rdi-10h],rax",
            "mov [rdi-8],rax",
            "push 1",
            "push 48h",
            "push 58h",
            "rep movsb [rdi],[rsi]",
        ],
        "Reply Rc header/capture move",
    )?;
    let callback_vtable = one(
        core.windows(2)
            .filter_map(|w| {
                (w[0].text.starts_with("lea rax,[") && w[1].text == "mov [rbx+18h],rax")
                    .then_some(w[0].target)
                    .flatten()
            })
            .collect(),
        "Reply callback table",
    )?;
    if s.read_usize(callback_vtable + 8) != Some(0x48)
        || s.read_usize(callback_vtable + 16) != Some(8)
        || s.read_usize(callback_vtable + 32) != s.read_usize(callback_vtable + 40)
    {
        return Err(fail("Reply callback capture/Fn pair changed"));
    }
    let capture_drop = s
        .read_usize(callback_vtable)
        .ok_or_else(|| fail("capture drop absent"))?;
    let cd = leaf(s, capture_drop, 8, 1)?;
    if cd[0].target != Some(menu.owned_context_drop) || !cd[0].text.starts_with("jmp ") {
        return Err(fail("Reply capture Context64 destructor changed"));
    }
    let callback = s
        .read_usize(callback_vtable + 40)
        .ok_or_else(|| fail("callback absent"))?;
    let cb = body(s, callback, 0x40)?;
    need(
        &cb,
        &["mov rdx,r9", "mov r9,r8", "lea r8,[rcx+40h]"],
        "Reply callback Context/Window/selected-ID mapping",
    )?;
    let update_helper = one(direct(s, &cb), "Reply typed update helper")?;
    let helper = body(s, update_helper, 0x200)?;
    need(
        &helper,
        &[
            "mov r14,[r14]",
            "mov [rbp-50h],rbx",
            "mov [rbp-48h],rdi",
            "mov [rbp-10h],eax",
        ],
        "Context App/typed update ownership",
    )?;
    let hc = direct(s, &helper);
    if hc.len() != 5 || hc[2] != seed.ui.update_entity {
        return Err(fail("same native App update service changed"));
    }
    let table = one(
        helper
            .iter()
            .filter(|l| l.text.starts_with("lea rax,["))
            .filter_map(|l| l.target)
            .filter(|&t| {
                s.read_usize(t) == Some(0)
                    && s.read_usize(t + 8) == Some(24)
                    && s.read_usize(t + 16) == Some(8)
            })
            .collect(),
        "typed update closure",
    )?;
    let update_closure = s
        .read_usize(table + 32)
        .ok_or_else(|| fail("typed closure absent"))?;
    let closure = body(s, update_closure, 0x100)?;
    need(
        &closure,
        &[
            "mov rax,[r8+18h]",
            "mov [r12-8],r14",
            "mov r8,[r13]",
            "mov [rsp+20h],r15",
            "mov r9,rbx",
            "xor edx,edx",
        ],
        "leased ChatPane/Context and Reply mode0",
    )?;
    let type_at = one(
        closure
            .iter()
            .filter(|l| l.text.starts_with("pcmpeqb xmm0,["))
            .filter_map(|l| l.target)
            .collect(),
        "ChatPane TypeId",
    )?;
    let type_bytes = s.read(type_at, 16).ok_or_else(|| fail("TypeId absent"))?;
    let chat_pane_type = [
        u64::from_le_bytes(type_bytes[..8].try_into().unwrap()),
        u64::from_le_bytes(type_bytes[8..].try_into().unwrap()),
    ];
    let cl = direct(s, &closure);
    if cl.len() != 4 {
        return Err(fail("typed closure calls changed"));
    }
    let context = typed_context(s, &helper, &closure, seed.ui.update_entity)?;
    let modifier = cl[1];
    let shim = body(s, modifier, 0x80)?;
    need(
        &shim,
        &[
            "mov eax,[r9+413Eh]",
            "shr eax,10h",
            "and eax,1",
            "mov r9d,eax",
            "mov [rsp+20h],r9",
            "mov [rsp+28h],r10",
        ],
        "raw Window Shift and tuple forwarding",
    )?;
    let forward = body(s, one(direct(s, &shim), "action tuple forward")?, 0x80)?;
    need(
        &forward,
        &["mov [rax],rcx", "movups [rax+8],xmm0", "mov rcx,rax"],
        "borrowed View/Window/Context tuple",
    )?;
    let dispatcher = one(direct(s, &forward), "ordinary source dispatcher")?;
    let d = body(s, dispatcher, 0x1000)?;
    need(
        &d,
        &["mov rax,[rcx]", "cmp dword ptr [rax],1", "mov r15,[rax+8]"],
        "borrowed ChatPane variant/channel",
    )?;
    let jump = one(
        d.windows(4)
            .filter_map(|w| {
                (w[0].text.starts_with("lea rcx,[")
                    && w[1].text == "movsxd rax,[rcx+rax*4]"
                    && w[2].text == "add rax,rcx"
                    && w[3].text == "jmp rax")
                    .then_some(w[0].target)
                    .flatten()
            })
            .collect(),
        "action table",
    )?;
    let word = s
        .read(jump, 4)
        .ok_or_else(|| fail("Reply mode0 jump absent"))?;
    let entry = jump.wrapping_add_signed(i32::from_le_bytes(word.try_into().unwrap()) as isize);
    if !d.iter().any(|l| l.addr == entry) {
        return Err(fail("Reply jump outside source dispatcher"));
    }
    let reachable = reachable_calls(&d, entry);
    let mut tuples = Vec::new();
    for f in &reachable {
        if let Ok(w) = body(s, *f, 0x40) {
            if w.iter()
                .filter(|l| l.text != "nop")
                .map(|l| l.text.as_str())
                .take(5)
                .eq([
                    "sub rsp,38h",
                    "mov rax,[rcx]",
                    "movups xmm0,[rcx+8]",
                    "movups [rsp+20h],xmm0",
                    "mov rcx,rax",
                ])
            {
                tuples.push(*f)
            }
        }
    }
    let tuple = body(s, one(tuples, "ordinary Reply tuple")?, 0x40)?;
    let clean = tuple.iter().filter(|l| l.text != "nop").collect::<Vec<_>>();
    if clean.len() != 8
        || !clean[5].text.starts_with("call ")
        || clean[5].len != 5
        || clean[6].text != "add rsp,38h"
        || clean[7].text != "ret"
    {
        return Err(fail("ordinary six-argument tuple changed"));
    }
    let target = clean[5]
        .target
        .ok_or_else(|| fail("ordinary target absent"))?;
    let ordinary_reply = OrdinaryReply {
        call: clean[5].addr,
        target,
        window_shift: 0x413e + 2,
    };
    let explicit = body(s, target, 0x100)?;
    need(
        &explicit,
        &[
            "mov ebx,r9d",
            "mov esi,r8d",
            "mov rdi,rdx",
            "mov r14,rcx",
            "mov r12,[rsp+188h]",
            "mov rdx,[r12]",
            "mov rcx,[rsp+180h]",
            "mov [rsp+28h],r12",
            "mov [rsp+20h],rcx",
            "mov rcx,r14",
            "mov rdx,rdi",
            "mov r8d,esi",
            "mov r9d,ebx",
        ],
        "explicit Reply IDs/booleans/Window/Context forwarding",
    )?;
    let explicit_service_getter = one(direct(s, &explicit), "explicit Reply service getter")?;
    let (snapshot, facts) = snapshot_and_facts(s, &d, &reachable, seed)?;
    Ok(Metadata {
        abi: ReplyAbi::Explicit,
        ordinary_reply,
        callback,
        callback_vtable,
        action_dispatcher,
        update_helper,
        update_closure,
        chat_pane_type,
        context,
        modifier,
        dispatcher,
        explicit_service_getter,
        snapshot,
        facts,
    })
}

fn native_drop_target(s: &ReferenceScan<'_, '_>, left: usize, right: usize, field: &str) -> bool {
    // These are the three independently observed Box drops in Message. The snapshot caller
    // outlines part of each payload; selected Message drop inlines it. Normalize ONLY those
    // complete source shapes into ordered payload-drop callees plus their allocator contract.
    // An arbitrary real function (including a different destructor) is never interchangeable.
    const F30: &[&str] = &[
        "push rbp",
        "sub rsp,30h",
        "lea rbp,[rsp+30h]",
        "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
    ];
    const F40: &[&str] = &[
        "push rbp",
        "sub rsp,40h",
        "lea rbp,[rsp+40h]",
        "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
    ];
    fn shape(code: &[Line], pieces: &[&[&str]]) -> bool {
        code.len() == pieces.iter().map(|p| p.len()).sum::<usize>()
            && code
                .iter()
                .zip(pieces.iter().flat_map(|p| p.iter()))
                .all(|(line, expected)| match *expected {
                    "@call" => line.text.starts_with("call ") && line.target.is_some(),
                    "@jmp" => line.text.starts_with("jmp ") && line.target.is_some(),
                    "@je" => line.text.starts_with("je ") && line.target.is_some(),
                    "@jne" => line.text.starts_with("jne ") && line.target.is_some(),
                    text => line.text == text,
                })
    }
    fn tail(code: &[Line]) -> Option<usize> {
        code.iter()
            .find(|line| line.text.starts_with("jmp "))?
            .target
    }
    fn null_epilogue(code: &[Line]) -> bool {
        code.iter()
            .find(|line| line.text.starts_with("je "))
            .and_then(|line| line.target)
            == code.get(code.len().saturating_sub(3)).map(|line| line.addr)
    }
    fn allocation(s: &ReferenceScan<'_, '_>, target: usize, size: &str) -> Option<usize> {
        let code = leaf(s, target, 32, 4).ok()?;
        // This takes the original Box slot, deallocates its pointed-to payload with the exact
        // native size/alignment, and forwards to the SAME allocator. No OS internals required.
        if code.len() != 4
            || code[0].text != "mov rcx,[rcx]"
            || code[1].text != format!("mov edx,{size}")
            || code[2].text != "mov r8d,8"
            || !code[3].text.starts_with("jmp ")
        {
            return None;
        }
        code[3].target
    }
    fn outlined_box(s: &ReferenceScan<'_, '_>, target: usize) -> Option<(usize, usize)> {
        let code = body(s, target, 0x100).ok()?;
        if !shape(
            &code,
            &[
                F30,
                &[
                    "mov rax,rcx",
                    "mov rcx,[rcx]",
                    "test rcx,rcx",
                    "@je",
                    "mov [rbp-10h],rax",
                    "@call",
                    "nop",
                    "mov rcx,[rbp-10h]",
                    "add rsp,30h",
                    "pop rbp",
                    "@jmp",
                    "add rsp,30h",
                    "pop rbp",
                    "ret",
                ],
            ],
        ) || !null_epilogue(&code)
        {
            return None;
        }
        Some((*calls(&code).first()?, tail(&code)?))
    }
    fn contract(s: &ReferenceScan<'_, '_>, target: usize, field: &str) -> Option<Vec<usize>> {
        match field {
            "lea rcx,[rax+220h]" => {
                if let Some((payload, allocator)) = outlined_box(s, target) {
                    let code = body(s, payload, 0x100).ok()?;
                    if !shape(
                        &code,
                        &[
                            F30,
                            &[
                                "mov [rbp-10h],rcx",
                                "@call",
                                "nop",
                                "mov rax,[rbp-10h]",
                                "lea rcx,[rax+80h]",
                                "@call",
                                "nop",
                                "mov rax,[rbp-10h]",
                                "lea rcx,[rax+98h]",
                                "@call",
                                "nop",
                                "mov rcx,[rbp-10h]",
                                "add rcx,0B0h",
                                "add rsp,30h",
                                "pop rbp",
                                "@jmp",
                            ],
                        ],
                    ) {
                        return None;
                    }
                    let drops = calls(&code);
                    let prefix = body(s, drops[0], 0x100).ok()?;
                    if !shape(
                        &prefix,
                        &[
                            F30,
                            &[
                                "mov [rbp-10h],rcx",
                                "add rcx,68h",
                                "@call",
                                "nop",
                                "mov rcx,[rbp-10h]",
                                "@call",
                                "nop",
                                "mov rcx,[rbp-10h]",
                                "add rcx,50h",
                                "add rsp,30h",
                                "pop rbp",
                                "@jmp",
                            ],
                        ],
                    ) {
                        return None;
                    }
                    let mut normalized = calls(&prefix);
                    normalized.push(tail(&prefix)?);
                    normalized.extend_from_slice(&drops[1..]);
                    normalized.push(tail(&code)?);
                    normalized.push(allocation(s, allocator, "0D8h")?);
                    return Some(normalized);
                }
                let code = body(s, target, 0x100).ok()?;
                if !shape(
                    &code,
                    &[
                        F40,
                        &[
                            "mov rax,[rcx]",
                            "mov [rbp-10h],rax",
                            "test rax,rax",
                            "@je",
                            "mov [rbp-18h],rcx",
                            "mov rax,[rbp-10h]",
                            "lea rcx,[rax+68h]",
                            "@call",
                            "nop",
                            "mov rcx,[rbp-10h]",
                            "@call",
                            "nop",
                            "mov rax,[rbp-10h]",
                            "lea rcx,[rax+50h]",
                            "@call",
                            "nop",
                            "mov rax,[rbp-10h]",
                            "lea rcx,[rax+80h]",
                            "@call",
                            "nop",
                            "mov rax,[rbp-10h]",
                            "lea rcx,[rax+98h]",
                            "@call",
                            "nop",
                            "mov rcx,[rbp-10h]",
                            "add rcx,0B0h",
                            "@call",
                            "nop",
                            "mov rcx,[rbp-18h]",
                            "add rsp,40h",
                            "pop rbp",
                            "@jmp",
                            "add rsp,40h",
                            "pop rbp",
                            "ret",
                        ],
                    ],
                ) || !null_epilogue(&code)
                {
                    return None;
                }
                let mut normalized = calls(&code);
                normalized.push(allocation(s, tail(&code)?, "0D8h")?);
                Some(normalized)
            }
            "lea rcx,[rax+280h]" => {
                let code = body(s, target, 0x100).ok()?;
                if shape(
                    &code,
                    &[
                        F40,
                        &[
                            "mov rax,[rcx]",
                            "test rax,rax",
                            "@je",
                            "mov [rbp-18h],rcx",
                            "mov [rbp-10h],rax",
                            "lea rcx,[rax+48h]",
                            "@call",
                            "nop",
                            "mov rcx,[rbp-10h]",
                            "add rcx,0E8h",
                            "@call",
                            "nop",
                            "mov rcx,[rbp-18h]",
                            "add rsp,40h",
                            "pop rbp",
                            "@jmp",
                            "add rsp,40h",
                            "pop rbp",
                            "ret",
                        ],
                    ],
                ) && null_epilogue(&code)
                {
                    let drops = calls(&code);
                    let optional = body(s, drops[0], 0x100).ok()?;
                    if !shape(
                        &optional,
                        &[
                            F30,
                            &[
                                "mov [rbp-10h],rcx",
                                "cmp dword ptr [rcx],2",
                                "@jne",
                                "add rsp,30h",
                                "pop rbp",
                                "ret",
                                "mov rax,[rbp-10h]",
                                "lea rcx,[rax+20h]",
                                "@call",
                                "nop",
                                "mov rax,[rbp-10h]",
                                "lea rcx,[rax+38h]",
                                "@call",
                                "nop",
                                "mov rax,[rbp-10h]",
                                "lea rcx,[rax+50h]",
                                "@call",
                                "nop",
                                "mov rax,[rbp-10h]",
                                "lea rcx,[rax+68h]",
                                "@call",
                                "nop",
                                "mov rcx,[rbp-10h]",
                                "sub rcx,0FFFFFFFFFFFFFF80h",
                                "add rsp,30h",
                                "pop rbp",
                                "@jmp",
                            ],
                        ],
                    ) || optional
                        .iter()
                        .find(|line| line.text.starts_with("jne "))
                        .and_then(|line| line.target)
                        != optional
                            .iter()
                            .find(|line| line.text == "mov rax,[rbp-10h]")
                            .map(|line| line.addr)
                    {
                        return None;
                    }
                    let mut normalized = calls(&optional);
                    normalized.push(tail(&optional)?);
                    normalized.push(drops[1]);
                    normalized.push(allocation(s, tail(&code)?, "130h")?);
                    return Some(normalized);
                }
                if !shape(
                    &code,
                    &[
                        F40,
                        &[
                            "mov rax,[rcx]",
                            "mov [rbp-10h],rax",
                            "test rax,rax",
                            "@je",
                            "mov [rbp-18h],rcx",
                            "mov rax,[rbp-10h]",
                            "cmp dword ptr [rax+48h],2",
                            "@je",
                            "mov rax,[rbp-10h]",
                            "lea rcx,[rax+68h]",
                            "@call",
                            "nop",
                            "mov rax,[rbp-10h]",
                            "lea rcx,[rax+80h]",
                            "@call",
                            "nop",
                            "mov rax,[rbp-10h]",
                            "lea rcx,[rax+98h]",
                            "@call",
                            "nop",
                            "mov rax,[rbp-10h]",
                            "lea rcx,[rax+0B0h]",
                            "@call",
                            "nop",
                            "mov rax,[rbp-10h]",
                            "lea rcx,[rax+0C8h]",
                            "@call",
                            "nop",
                            "mov rcx,[rbp-10h]",
                            "add rcx,0E8h",
                            "@call",
                            "nop",
                            "mov rcx,[rbp-18h]",
                            "add rsp,40h",
                            "pop rbp",
                            "@jmp",
                            "add rsp,40h",
                            "pop rbp",
                            "ret",
                        ],
                    ],
                ) || !null_epilogue(&code)
                {
                    return None;
                }
                let skip = code
                    .iter()
                    .filter(|line| line.text.starts_with("je "))
                    .nth(1)?
                    .target?;
                if Some(skip)
                    != code
                        .iter()
                        .find(|line| line.text == "mov rcx,[rbp-10h]")
                        .map(|line| line.addr)
                {
                    return None;
                }
                let mut normalized = calls(&code);
                normalized.push(allocation(s, tail(&code)?, "130h")?);
                Some(normalized)
            }
            "lea rcx,[rsi+290h]" => {
                let (payload, allocator) = if let Some(pair) = outlined_box(s, target) {
                    pair
                } else {
                    let guard = leaf(s, target, 16, 3).ok()?;
                    if !shape(&guard, &[&["cmp qword ptr [rcx],0", "@jne", "ret"]]) {
                        return None;
                    }
                    let code = body(s, guard[1].target?, 0x100).ok()?;
                    if !shape(
                        &code,
                        &[
                            F30,
                            &[
                                "mov [rbp-10h],rcx",
                                "mov rcx,[rcx]",
                                "@call",
                                "nop",
                                "mov rcx,[rbp-10h]",
                                "add rsp,30h",
                                "pop rbp",
                                "@jmp",
                            ],
                        ],
                    ) {
                        return None;
                    }
                    (*calls(&code).first()?, tail(&code)?)
                };
                Some(vec![payload, allocation(s, allocator, "28h")?])
            }
            _ => None,
        }
    }
    matches!((contract(s, left, field), contract(s, right, field)), (Some(a), Some(b)) if a == b)
}
pub(crate) fn paired_drop(
    s: &ReferenceScan<'_, '_>,
    left: usize,
    right: usize,
) -> Result<(), String> {
    let a = body(s, left, 0x300)?;
    let b = body(s, right, 0x300)?;
    let (_, ae) = s
        .function_bounds(left)
        .ok_or_else(|| fail("snapshot drop bounds"))?;
    let (_, be) = s
        .function_bounds(right)
        .ok_or_else(|| fail("selected drop bounds"))?;
    if a.len() != b.len() {
        return Err(fail("snapshot and selected Message destructors differ"));
    }
    for (x, y) in a.iter().zip(&b) {
        let internal_x = x.target.filter(|t| (*t >= left) && (*t < ae));
        let internal_y = y.target.filter(|t| (*t >= right) && (*t < be));
        let same = match (internal_x, internal_y) {
            (Some(p), Some(q)) => {
                p - left == q - right
                    && x.text.split_whitespace().next() == y.text.split_whitespace().next()
            }
            (None, None) => {
                // The native snapshot caller is the primary clone/drop pairing.
                // Three nested Box destructors have different inlining. Join the complete
                // payload/nullable-branch/allocator contracts, not merely function existence.
                let allowed = [
                    "lea rcx,[rax+220h]",
                    "lea rcx,[rax+280h]",
                    "lea rcx,[rsi+290h]",
                ];
                let previous = a
                    .iter()
                    .position(|l| l.addr == x.addr)
                    .and_then(|i| i.checked_sub(1))
                    .map(|i| a[i].text.as_str());
                x.text == y.text
                    || (x.text.starts_with("call ")
                        && y.text.starts_with("call ")
                        && previous.is_some_and(|p| {
                            allowed.contains(&p)
                                && matches!((x.target, y.target), (Some(a), Some(b)) if native_drop_target(s, a, b, p))
                        }))
            }
            _ => false,
        };
        if x.len != y.len || !same {
            return Err(fail(&format!(
                "snapshot Message drop ownership changed: {} | {}",
                x.text, y.text
            )));
        }
    }
    Ok(())
}
fn snapshot_and_facts(
    s: &ReferenceScan<'_, '_>,
    d: &[Line],
    reachable: &[usize],
    seed: &ContributionMetadata,
) -> Result<(Snapshot, FactsLayout), String> {
    let getter = one(
        reachable
            .iter()
            .copied()
            .filter(|&f| {
                leaf(s, f, 32, 5).is_ok_and(|b| {
                    b.len() == 5
                        && b[0].text == "mov rax,[rdx]"
                        && b[1].text == "mov rdx,[rdx+10h]"
                        && b[2].text == "mov r9,[rdx]"
                        && b[3].text == "mov rdx,rax"
                        && b[4].text.starts_with("jmp ")
                })
            })
            .collect(),
        "ordinary snapshot tuple getter",
    )?;
    let g = leaf(s, getter, 32, 5)?;
    let entry = g[4].target.ok_or_else(|| fail("snapshot entry absent"))?;
    let e = body(s, entry, 0x100)?;
    need(
        &e,
        &[
            "mov rsi,rcx",
            "mov rdi,r8",
            "cmp dword ptr [rdx+2370h],0",
            "add rdx,2370h",
            "mov rdx,r9",
            "mov r8,[rax+rcx]",
            "cmp [r8+7E0h],rdi",
            "mov rdx,[r8+7C8h]",
            "add rdx,10h",
            "mov rcx,rsi",
            "mov qword ptr [rsi],2",
            "mov rax,rsi",
        ],
        "borrowed snapshot lookup/ID/None ABI",
    )?;
    if after(&e, "mov rcx,rsi", "call ")? != seed.selected.message_clone {
        return Err(fail("snapshot uses another Message clone"));
    }
    let at = d
        .iter()
        .position(|l| l.text.starts_with("call ") && l.target == Some(getter))
        .ok_or_else(|| fail("snapshot caller absent"))?;
    let post = &d[at + 1..d.len().min(at + 20)];
    need(
        post,
        &[
            "cmp dword ptr [rbp-58h],2",
            "mov ecx,2B0h",
            "rep movsb [rdi],[rsi]",
            "mov rcx,[rax+1D0h]",
            "mov rdi,[rcx+38h]",
        ],
        "same caller owns Message2b0 and author ID",
    )?;
    let drop = post
        .iter()
        .find(|l| l.text.starts_with("call "))
        .and_then(|l| l.target)
        .ok_or_else(|| fail("snapshot native destructor absent"))?;
    paired_drop(s, drop, seed.selected.message_drop)?;
    let id_match_witness = one(
        e.iter()
            .filter(|l| l.text == "cmp [r8+7E0h],rdi")
            .map(|l| l.addr)
            .collect(),
        "snapshot expected-ID match",
    )?;
    let cloned = body(s, seed.selected.message_clone, 0x3000)?;
    need(
        &cloned,
        &["mov r14,[rdx+1D0h]", "lock inc qword ptr [r14]"],
        "snapshot retains author Arc allocation",
    )?;
    Ok((
        Snapshot {
            abi: SnapshotAbi::Tuple,
            getter,
            entry,
            clone: seed.selected.message_clone,
            drop,
            bytes: MESSAGE_BYTES,
            align: 16,
            none_tag: 2,
            id_match_witness,
        },
        facts_layout(s, seed)?,
    ))
}

fn facts_layout(
    s: &ReferenceScan<'_, '_>,
    seed: &ContributionMetadata,
) -> Result<FactsLayout, String> {
    let debug = body(s, seed.selected.debug_fields, 0x1000)?;
    let json = body(s, seed.selected.serialized_fields, 0x1000)?;
    for (b, base) in [(&debug, "rdi"), (&json, "rsi")] {
        need(
            field(s, b, b"id", "2")?,
            &[&format!("lea r9,[{base}+1E8h]")],
            "semantic Message ID",
        )?;
        need(
            field(s, b, b"channel_id", "0Ah")?,
            &[&format!("lea r9,[{base}+1F0h]")],
            "semantic Message channel",
        )?;
    }
    let da = field(s, &debug, b"author", "6")?;
    need(da, &["lea r9,[rdi+1D0h]"], "debug semantic Message author")?;
    let dt = table_field(s, da)?;
    if s.read_usize(dt + 8) != Some(8) || s.read_usize(dt + 16) != Some(8) {
        return Err(fail("author Arc debug ABI"));
    }
    let fmt = body(
        s,
        s.read_usize(dt + 24)
            .ok_or_else(|| fail("author debug formatter absent"))?,
        0x80,
    )?;
    need(
        &fmt,
        &[
            "mov rcx,[rcx]",
            "add rcx,10h",
            "mov [rsp+20h],rcx",
            "lea rdx,[rsp+20h]",
        ],
        "debug author Arc payload/header",
    )?;
    let ut = one(
        fmt.iter()
            .filter(|l| l.text.starts_with("lea r8,["))
            .filter_map(|l| l.target)
            .collect(),
        "User debug vtable",
    )?;
    if s.read_usize(ut + 8) != Some(8) || s.read_usize(ut + 16) != Some(8) {
        return Err(fail("User debug borrowed pointer ABI"));
    }
    let uw = body(
        s,
        s.read_usize(ut + 24)
            .ok_or_else(|| fail("User formatter absent"))?,
        0x40,
    )?;
    need(
        &uw,
        &["mov rax,[rcx]", "mov [rsp+20h],rax", "lea rcx,[rsp+20h]"],
        "User debug pointer forwarding",
    )?;
    let debug_user = one(direct(s, &uw), "User debug fields")?;
    let du = body(s, debug_user, 0x400)?;
    if !du.iter().any(|l| {
        l.text.starts_with("lea r8,[") && l.target.is_some_and(|p| s.read(p, 4) == Some(b"User"))
    }) {
        return Err(fail("User debug semantic type absent"));
    }
    need(
        field(s, &du, b"id", "2")?,
        &["lea r9,[rdi+28h]"],
        "debug semantic User ID",
    )?;
    let ja = field(s, &json, b"author", "6")?;
    need(
        ja,
        &[
            "lea rax,[rsi+1D0h]",
            "mov [rsp+40h],rax",
            "lea r9,[rsp+40h]",
        ],
        "JSON semantic Message author",
    )?;
    let jf = body(s, after(ja, "mov r8d,6", "call ")?, 0x100)?;
    need(
        &jf,
        &["mov rdi,[rdi]", "mov rcx,[rdi]", "add rcx,10h"],
        "JSON author Arc payload/header",
    )?;
    let jump = one(
        jf.windows(2)
            .filter_map(|w| {
                (w[0].text == "pop r15" && w[1].text.starts_with("jmp "))
                    .then_some(w[1].target)
                    .flatten()
            })
            .filter(|&f| {
                body(s, f, 0x400).is_ok_and(|b| {
                    field(s, &b, b"id", "2").is_ok_and(|id| has(id, "lea r9,[rsi+28h]"))
                })
            })
            .collect(),
        "semantic User JSON fields",
    )?;
    let serialized_user = jump;
    let ju = body(s, serialized_user, 0x400)?;
    let uid = field(s, &ju, b"id", "2")?;
    need(uid, &["lea r9,[rsi+28h]"], "JSON semantic User ID")?;
    // Both schemas use the same initialized Snowflake serializer for Message/User IDs.
    if after(uid, "mov r8d,2", "call ")?
        != after(field(s, &json, b"id", "2")?, "mov r8d,2", "call ")?
    {
        return Err(fail("Message/User ID representation mismatch"));
    }
    let author_field_witness = one(
        ja.iter()
            .filter(|l| l.text == "lea rax,[rsi+1D0h]")
            .map(|l| l.addr)
            .collect(),
        "author field witness",
    )?;
    let author_id_witness = one(
        uid.iter()
            .filter(|l| l.text == "lea r9,[rsi+28h]")
            .map(|l| l.addr)
            .collect(),
        "author ID witness",
    )?;
    Ok(FactsLayout {
        message_id: 0x1e8,
        channel_id: 0x1f0,
        author_owner: 0x1d0,
        author_id: 0x10 + 0x28,
        debug_user,
        serialized_user,
        author_field_witness,
        author_id_witness,
    })
}
fn reachable_calls(lines: &[Line], entry: usize) -> Vec<usize> {
    use std::collections::{BTreeMap, BTreeSet};
    let indices = lines
        .iter()
        .enumerate()
        .map(|(i, l)| (l.addr, i))
        .collect::<BTreeMap<_, _>>();
    let mut pending = vec![entry];
    let mut visited = BTreeSet::new();
    let mut calls = BTreeSet::new();
    while let Some(at) = pending.pop() {
        let Some(&index) = indices.get(&at) else {
            continue;
        };
        if !visited.insert(at) {
            continue;
        }
        let l = &lines[index];
        if l.text.starts_with("call ") {
            if let Some(t) = l.target {
                calls.insert(t);
            }
        } else if l.text.starts_with('j') {
            if let Some(t) = l.target {
                pending.push(t)
            }
            if l.text.starts_with("jmp ") {
                continue;
            }
        } else if l.text.starts_with("ret") || l.text == "ud2" {
            continue;
        }
        if let Some(n) = lines.get(index + 1) {
            pending.push(n.addr)
        }
    }
    calls.into_iter().collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn projection_reads_only_initialized_identity_fields_and_refuses_mismatch() {
        assert_eq!(size_of::<MessageStorage>(), MESSAGE_BYTES);
        assert_eq!(align_of::<MessageStorage>(), 16);
        let mut author = [MaybeUninit::<u8>::uninit(); 0x40];
        let owner = author.as_mut_ptr().cast::<u8>();
        let mut message = MessageStorage::uninit();
        let raw = message.as_mut_ptr().cast::<u8>();
        let layout = FactsLayout {
            message_id: 0x1e8,
            channel_id: 0x1f0,
            author_owner: 0x1d0,
            author_id: 0x38,
            debug_user: 0,
            serialized_user: 0,
            author_field_witness: 0,
            author_id_witness: 0,
        };
        // SAFETY: this fixture initializes only fields read by project; remaining enum
        // payload and padding are deliberately uninitialized and never form a byte slice.
        unsafe {
            raw.cast::<u32>().write_unaligned(0);
            raw.add(0x1e8).cast::<u64>().write_unaligned(17);
            raw.add(0x1f0).cast::<u64>().write_unaligned(19);
            raw.add(0x1d0).cast::<*mut u8>().write_unaligned(owner);
            owner.add(0x38).cast::<u64>().write_unaligned(23);
        }
        assert_eq!(
            unsafe { message.project(&layout, 17) },
            Some(Facts {
                message_id: 17,
                channel_id: 19,
                author_id: 23
            })
        );
        assert_eq!(unsafe { message.project(&layout, 18) }, None);
        unsafe { raw.cast::<u32>().write_unaligned(2) };
        assert_eq!(unsafe { message.project(&layout, 17) }, None);
    }
}
