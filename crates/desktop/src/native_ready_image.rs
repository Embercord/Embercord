//! Verified native ready image construction for bounded in-memory UI artwork.
mod phoenix_101989;
mod phoenix_102170;

use serde::{Deserialize, Serialize};
use crate::{gpui, reference_scan::ReferenceScan};
use embercord_core::install::sha256;
use phoenix_hook::x86;
use std::{mem::MaybeUninit, ptr::NonNull, sync::OnceLock};
const READY_CALLER: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/mana-image/src\\images.rs";
const IMG_CALLER: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/leyline/src\\hosted\\modal.rs";
const DECODER: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/mana-image/src\\media\\img_decode.rs";
const IMG: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/vendor/gpui-pre/src\\elements\\img.rs";
const BUFFER_CALLER: &[u8] =
    b"\x55\x56\x57\x53\x48\x81\xec\x28\x03\x00\x00\x48\x8d\xac\x24\x80\x00\x00\x00\x0f\x29\xb5";
const PUSH_CALLER: &[u8] = b"\x55\x56\x57\x48\x81\xec\xb0\x05\x00\x00\x48\x8d\xac\x24\x80\x00\x00\x00\x48\xc7\x85\x28\x05\x00\x00";
const STILL_TIMING: [u8; 16] = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImageOwner {
    allocate: usize,
    buffer: usize,
    inline: usize,
    arc: usize,
    source_drop: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    image: ImageOwner,
    img_new: usize,
    location: usize,
    img_drop: usize,
    into_any: usize,
    push_any: usize,
    tls_index: usize,
    arena_slot: usize,
}

fn pin(s: &ReferenceScan<'_, '_>, at: usize, len: usize, digest: &str) -> Option<usize> {
    (s.function_bounds(at) == Some((at, at.checked_add(len)?)) && s.is_code(at)).then_some(())?;
    leaf(s, at, len, digest)
}

fn leaf(s: &ReferenceScan<'_, '_>, at: usize, len: usize, digest: &str) -> Option<usize> {
    (s.is_code(at) && sha256(s.read(at, len)?) == digest).then_some(at)
}

// Every offset is inside a separately checked function body. Resolve only the
// witnessed direct branch or RIP operand, with its exact opcode and register.
fn relative(s: &ReferenceScan<'_, '_>, at: usize, offset: usize, opcode: &[u8]) -> Option<usize> {
    let instruction = at.checked_add(offset)?;
    let len = opcode.len() + 4;
    let displacement = s.read(instruction, len)?.strip_prefix(opcode)?;
    let displacement = i32::from_le_bytes(displacement.try_into().ok()?) as isize;
    instruction
        .checked_add(len)?
        .checked_add_signed(displacement)
}

fn call(
    s: &ReferenceScan<'_, '_>,
    at: usize,
    offset: usize,
    len: usize,
    digest: &str,
) -> Option<usize> {
    pin(s, relative(s, at, offset, b"\xe8")?, len, digest)
}

fn unique<T>(mut matches: impl Iterator<Item = T>) -> Option<T> {
    let value = matches.next()?;
    matches.next().is_none().then_some(value)
}

fn source(
    s: &ReferenceScan<'_, '_>,
    path: &[u8],
    line: (u32, u32),
    offset: usize,
    len: usize,
    digest: &str,
) -> Option<(usize, usize)> {
    unique(
        s.source_code_refs(path, line.0, line.1)
            .into_iter()
            .filter_map(|reference| {
                let start = reference.function;
                (reference.line.addr == start.checked_add(offset)?).then_some(())?;
                Some((pin(s, start, len, digest)?, reference.line.target?))
            }),
    )
}

fn image_owner(s: &ReferenceScan<'_, '_>, source_drop: usize) -> Option<ImageOwner> {
    let caller = unique(s.find_bytes_iter(BUFFER_CALLER).filter_map(|at| {
        pin(
            s,
            at,
            0x30d,
            "0d85d87e2cab76c5fa48e3f5f9af45d7a58d6223b489a265e6dbe066e38726e3",
        )
    }))?;
    let buffer = call(
        s,
        caller,
        0x10d,
        0x77,
        "d83cf266b991217baf2ad900796afd79f50f88567f5c6358380c6e12a9299265",
    )?;
    let inline = leaf(
        s,
        relative(s, caller, 0x263, b"\xe8")?,
        0x6b,
        "001c8f15e8ff314c72b347a4a942f85b0f0ca80fc50e038b19b002832d903063",
    )?;
    let allocate = call(
        s,
        caller,
        0x2aa,
        0x44,
        "cc66aa2b9244205a4e0e944c5df6ac14f829b850be47e3de2971cfe0f336d2b9",
    )?;
    let (decoder, _) = source(
        s,
        DECODER,
        (56, 15),
        0x60b,
        0xff1,
        "9159d189c1c9dce62717c517f60377d17380abc3a0acc6e9e0673b5e6b60e22e",
    )?;
    let vec_frames = call(
        s,
        decoder,
        0xfbf,
        0xbf,
        "266161b261aa203c29c29b40674811c2de6ce3a6f83de4233fdde33db7ffc9fa",
    )?;
    let arc = call(
        s,
        decoder,
        0xfcc,
        0x5d,
        "201773e237dfcd923ab61b57eed71bfa19f36519df386fc6ca5d4843002a9a94",
    )?;
    let timing = relative(s, caller, 0x246, b"\xf2\x0f\x10\x05")?;
    if s.read(timing, 8)? != &STILL_TIMING[..8]
        || relative(s, decoder, 0x694, b"\xf2\x0f\x10\x05")? != timing
        || s.read_usize(relative(s, vec_frames, 9, b"\x48\x8b\x05")?)?
            != relative(s, inline, 6, b"\xf0\x4c\x0f\xc1\x05")?
    {
        return None;
    }

    // Both Arc allocation and the raw byte allocation use the same arena as
    // rejection of a Vec, final Arc release and final frame byte release.
    let alloc_or_oom = call(
        s,
        arc,
        0x3e,
        0x35,
        "2fc60b6a7a1d8cab53ed736c07b5fa62ac79070cae6011d80105aa882a02a2c6",
    )?;
    let alloc_wrapper = leaf(
        s,
        relative(s, alloc_or_oom, 0x14, b"\xe8")?,
        0x22,
        "15c0f1fda02846b70e4afcc081da0e5bdc3c47b043b7436407884ed73f13830f",
    )?;
    let reject_vec = leaf(
        s,
        relative(s, buffer, 0x68, b"\xe8")?,
        0x18,
        "ceec54d520b50dea123e3fe249b382c6288a4b5831f765626e1f2b8a7f3c594c",
    )?;
    let free = pin(
        s,
        relative(s, reject_vec, 0x12, b"\xe9")?,
        0x34,
        "6a52d99ae5e289ec06bbdfd459bc6091277a29ba6e0aca43d86c587570133201",
    )?;
    let last_arc = pin(
        s,
        relative(s, source_drop, 0x29, b"\xe9")?,
        0x4f,
        "44585a5b8dc0ee92467fd2741080501519f382824a0977b2436117660d7ec7fa",
    )?;
    let drop_payload = call(
        s,
        last_arc,
        0x1d,
        0x80,
        "b969760fe6766a5bf5e3f07770f17769b5f49df4da0c4a9659c8c19514aa534c",
    )?;
    let drop_frames = call(
        s,
        drop_payload,
        0x1e,
        0xb6,
        "50f82347d935e4a8fe84719d24b99bb178042e7a8ec9d2e5955fec9a8f8675bd",
    )?;
    let drop_bytes = leaf(
        s,
        relative(s, drop_frames, 0xae, b"\xe8")?,
        0x10,
        "9546f6d3caab916444f0a91b60f8982fcfd92f6ffd774d50f2b14f4f840e5b07",
    )?;
    let drop_vec = pin(
        s,
        relative(s, drop_bytes, 0xb, b"\xe9")?,
        0x49,
        "3a958f9fa294ab748d1a74e88866b59bab1456d3b65e6d19ec409215cd10ee16",
    )?;
    let vec_free = leaf(
        s,
        relative(s, drop_vec, 0x3f, b"\xe9")?,
        0x14,
        "5f586aee0614d0acc67084e65646fe15291f37d7d3f2de54054daf2ea7fcc0d2",
    )?;
    if relative(s, alloc_wrapper, 0x1d, b"\xe9")? != allocate
        || relative(s, allocate, 0x15, b"\x48\x8d\x0d")? != relative(s, free, 0xb, b"\x48\x8d\x0d")?
        || relative(s, last_arc, 0x44, b"\xe9")? != free
        || relative(s, vec_free, 0xe, b"\xe9")? != free
    {
        return None;
    }
    Some(ImageOwner {
        allocate,
        buffer,
        inline,
        arc,
        source_drop,
    })
}

fn img_constructor(s: &ReferenceScan<'_, '_>, modal: usize) -> Option<(usize, usize)> {
    let (ready, location) = source(
        s,
        READY_CALLER,
        (672, 32),
        0xb1,
        0x118,
        "f19fdc4064b360fd6e110048a82f0f63135e42f59c7cab91fdd987ac74e76b60",
    )?;
    let img_new = call(
        s,
        ready,
        0xc3,
        0x94,
        "e545203e9ee8b491a82cd7a6b9da3b2355b4d4c4c4f1bcfb09ed9a2524ac82e6",
    )?;
    if relative(s, modal, 0x6f63, b"\xe8")? != img_new {
        return None;
    }
    let defaults = call(
        s,
        img_new,
        0x2a,
        0x16,
        "4e9dcb9699089961a61daf14350a96a15182d99ba80909f48fc281c428712dfe",
    )?;
    call(
        s,
        defaults,
        8,
        0x5a5,
        "fa99785b13c50050392807827fa2cfaf5b1e9008e244f3c77f60e283fb00de72",
    )?;
    Some((img_new, location))
}

fn verify_consumer(s: &ReferenceScan<'_, '_>, into_any: usize) -> Option<usize> {
    let (layout, _) = source(
        s,
        IMG,
        (405, 55),
        0xd0d,
        0x13f4,
        "52c552c73dd12334675da1b5e85db1b3715949bc560c5d9bcb261fb5f98fe2c4",
    )?;
    let (paint, _) = source(
        s,
        IMG,
        (503, 26),
        0x62d,
        0x729,
        "143b4d9c90b8fbe6b4ec1f3fb76c4e6e2566898fcf4ee3394056feac14ec1e7b",
    )?;
    let select = call(
        s,
        layout,
        0x8cf,
        0x190,
        "0d0911e1201f16100664e8ae63abdabf6c14e22e6986dbb3bb3960eae698acc8",
    )?;
    if relative(s, paint, 0x401, b"\xe8")? != select {
        return None;
    }
    let push = unique(s.find_bytes_iter(PUSH_CALLER).filter_map(|at| {
        pin(
            s,
            at,
            0x9a,
            "4f12c860f85c18033397cbe1956c5b246adcb9407499849360c55b4a22bed0a8",
        )
    }))?;
    if relative(s, push, 0x4a, b"\xe8")? != into_any {
        return None;
    }
    let child = leaf(
        s,
        relative(s, push, 0x71, b"\xe8")?,
        9,
        "f3cc8c864cec6f927cb04fba8b7993413294c9151938714b36443b4f57b8fa05",
    )?;
    pin(
        s,
        relative(s, child, 4, b"\xe9")?,
        0x1ed,
        "63a474a9feb367412065f6391bae77a39aba6b2eefab7cf1e20d8d43dd6d885b",
    )
}

fn legacy(s: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    let (modal, _) = source(
        s,
        IMG_CALLER,
        (2816, 13),
        0x6f4e,
        0x73f1,
        "d01d225a87516553502a09e2829184619ebb6ff68d372c5d717e4850fc69dcb9",
    )?;
    let (img_new, location) = img_constructor(s, modal)?;
    let into_any = call(
        s,
        modal,
        0x6fa7,
        0x1d9,
        "8f474267599be486eb65d4ceedea3dc96a3f90c11ebb435e61816a8ae70a6aad",
    )?;
    let selector = leaf(
        s,
        relative(s, into_any, 0x2f, b"\xe8")?,
        0x1b,
        "625b2aa9ee9fe2aff1a4753c9dd85a0ecb30e957ddf3a7b1d8e99bc1dc2b5e48",
    )?;
    let invoke = call(
        s,
        into_any,
        0x92,
        0xef,
        "3d6a926cda079fc1466acbf96c0f9476027ba5abbdf2304b37412dbaf0101106",
    )?;
    let tls_index = relative(s, selector, 0, b"\x8b\x05")?;
    if relative(s, invoke, 0x14, b"\x8b\x05")? != tls_index
        || relative(s, invoke, 0x61, b"\x8b\x15")? != tls_index
        || !tls_index.is_multiple_of(4)
        || s.is_code(tls_index)
    {
        return None;
    }

    let img_drop = call(
        s,
        into_any,
        0xce,
        0x77,
        "a51869428b0bcc86770c59f1ced62a00c46a896769bfc921e21334389caaf7dd",
    )?;
    let source_drop = leaf(
        s,
        relative(s, img_drop, 0x27, b"\xe8")?,
        0x7a,
        "7577ce2a95bd0f9c2c9c958a22bb7f388bde8f137b8e2544445594e69f57e88a",
    )?;
    let capture = relative(s, into_any, 0x84, b"\x48\x8d\x15")?;
    let drawable = relative(s, into_any, 0x112, b"\x48\x8d\x05")?;
    if s.read_usize(capture)? != 0
        || s.read_usize(capture + 8)? != 16
        || s.read_usize(capture + 16)? != 8
        || s.read_usize(drawable + 8)? != 0x5f0
        || s.read_usize(drawable + 16)? != 8
    {
        return None;
    }
    let closure = pin(
        s,
        s.read_usize(capture + 0x20)?,
        0x1bf,
        "2c2806333839cd6f356aac6f7bdc3a12064d02f171207b82fef00b1df108bf1d",
    )?;
    let registered_drop = pin(
        s,
        relative(s, closure, 0x10b, b"\x48\x8d\x15")?,
        0x31,
        "eca595557fb6f973847bbab4bb9eb3fee3e095b1f3d4fba43fd2824e3fddb747",
    )?;
    let registered_img_drop = call(
        s,
        registered_drop,
        0x16,
        0x77,
        "af9317bc1c5da5ed5aff7a9ce95e4352f967f6e152ef94f8fcdede9b6058d197",
    )?;
    let erased_drop = pin(
        s,
        s.read_usize(drawable)?,
        0x31,
        "f6b376eb2df02e82bf44e8a4dfaa3798cbb6763052b26388c6cb27c18252ccab",
    )?;
    if relative(s, registered_img_drop, 0x27, b"\xe8")? != source_drop
        || relative(s, erased_drop, 0x16, b"\xe8")? != img_drop
    {
        return None;
    }
    // Verify the typed paint thunk's source clone and its matching release.
    let paint = pin(
        s,
        s.read_usize(drawable + 0x30)?,
        0x55,
        "cf32b3f173b4501482fb03e8da0c01acf4cae2c56d603d0aeba7d43bd373f897",
    )?;
    let paint = call(
        s,
        paint,
        0x25,
        0x28b,
        "499a597d58a99660d93e8afd0cecd79fb58ca529444d22850c0ece3662ddd388",
    )?;
    let paint = call(
        s,
        paint,
        0x193,
        0x262,
        "a86ece1a0d46f9a70241128d53152ffc66c179ea0289e28bb8bcaec6e2d3e1ed",
    )?;
    if relative(s, paint, 0x226, b"\xe8")? != source_drop {
        return None;
    }
    let push_any = verify_consumer(s, into_any)?;
    Some(Prepared {
        image: image_owner(s, source_drop)?,
        img_new,
        location,
        img_drop,
        into_any,
        push_any,
        tls_index,
        arena_slot: 0x2a70,
    })
}

pub(super) fn prepare(s: &ReferenceScan<'_, '_>) -> Result<Prepared, String> {
    if x86::Abi::of(s) != x86::Abi::Win64 {
        return Err("native still images require Win64".into());
    }
    phoenix_101989::locate(s)
        .or_else(|| phoenix_102170::locate(s))
        .or_else(|| legacy(s))
        .ok_or_else(|| "native still image ownership or arena profile changed".into())
}

#[repr(C, align(8))]
struct Opaque<const N: usize>(MaybeUninit<[u8; N]>);

type Buffer = Opaque<0x28>;
// Native constructors, movers and drops only see pointers into these slots.
// The legacy profile uses their first 0x140 / 0x560 bytes respectively.
type RenderImage = Opaque<0x148>;
type Img = Opaque<0x568>;

#[repr(C)]
struct Bytes {
    capacity: usize,
    data: *mut u8,
    len: usize,
}

#[repr(C)]
struct Still {
    count: usize,
    buffer: Buffer,
    timing: [u8; 16],
}

#[repr(C)]
struct ReadySource {
    tag: usize,
    owner: *mut u8,
    inactive: [usize; 2],
}

const _: () = {
    assert!(size_of::<Bytes>() == 0x18 && size_of::<Still>() == 0x40);
    assert!(size_of::<ReadySource>() == 0x20 && size_of::<gpui::RawAnyElement>() == 0x20);
};

type Allocate = unsafe extern "C" fn(usize, usize) -> *mut u8;
type BuildBuffer = unsafe extern "C" fn(*mut Buffer, u32, u32, *mut Bytes) -> *mut Buffer;
type BuildImage = unsafe extern "C" fn(*mut RenderImage, *mut Still) -> *mut RenderImage;
type BuildArc = unsafe extern "C" fn(*mut RenderImage) -> *mut u8;
type DropSource = unsafe extern "C" fn(*mut ReadySource);
type BuildImg = unsafe extern "C" fn(*mut Img, *mut ReadySource, *const u8) -> *mut Img;
type DropImg = unsafe extern "C" fn(*mut Img);
type IntoAny = unsafe extern "C" fn(*mut gpui::RawAnyElement, *mut Img) -> *mut gpui::RawAnyElement;

struct Symbols {
    allocate: Allocate,
    buffer: BuildBuffer,
    image: BuildImage,
    arc: BuildArc,
    source_drop: DropSource,
    img: BuildImg,
    img_drop: DropImg,
    into_any: IntoAny,
    push_any: usize,
    location: usize,
    tls_index: usize,
    arena_slot: usize,
}

static SYMBOLS: OnceLock<Symbols> = OnceLock::new();

pub(super) fn attach(prepared: Prepared) -> Result<(), String> {
    // SAFETY: private preparation validates the matching signed-image function
    // entries, argument ABI, distinct native movers and native cleanup paths.
    let symbols = unsafe {
        Symbols {
            allocate: std::mem::transmute::<usize, Allocate>(prepared.image.allocate),
            buffer: std::mem::transmute::<usize, BuildBuffer>(prepared.image.buffer),
            image: std::mem::transmute::<usize, BuildImage>(prepared.image.inline),
            arc: std::mem::transmute::<usize, BuildArc>(prepared.image.arc),
            source_drop: std::mem::transmute::<usize, DropSource>(prepared.image.source_drop),
            img: std::mem::transmute::<usize, BuildImg>(prepared.img_new),
            img_drop: std::mem::transmute::<usize, DropImg>(prepared.img_drop),
            into_any: std::mem::transmute::<usize, IntoAny>(prepared.into_any),
            push_any: prepared.push_any,
            location: prepared.location,
            tls_index: prepared.tls_index,
            arena_slot: prepared.arena_slot,
        }
    };
    SYMBOLS
        .set(symbols)
        .map_err(|_| "native still image already attached".into())
}

fn attached() -> Option<&'static Symbols> {
    // The independently prepared Div builder must use this image consumer's
    // exact SmallVec mover. Both sets of symbols are immutable after attach.
    let symbols = SYMBOLS.get()?;
    (gpui::native_builders()?.div_push_any? == symbols.push_any).then_some(symbols)
}

pub(super) fn available() -> bool {
    attached().is_some()
}

fn words<const N: usize>(at: usize) -> Option<[usize; N]> {
    if at == 0 || !at.is_multiple_of(align_of::<usize>()) {
        return None;
    }
    let len = size_of::<[usize; N]>();
    at.checked_add(len)?;
    let bytes = x86::read_memory(at, len).filter(|bytes| bytes.len() == len)?;
    // SAFETY: the checked read copied the full array and every word is a valid usize.
    Some(unsafe { bytes.as_ptr().cast::<[usize; N]>().read_unaligned() })
}

fn active_arena(symbols: &Symbols) -> Option<usize> {
    let index = x86::read_memory(symbols.tls_index, 4)?;
    let index = u32::from_le_bytes(index.try_into().ok()?) as usize;
    let tls_array: usize;
    // SAFETY: the verified Windows x64 selector reads the current TEB's TLS
    // array at the same GS slot. No TLS slot or arena field is mutated here.
    unsafe {
        std::arch::asm!("mov {}, gs:[0x58]", out(reg) tls_array, options(nostack, readonly, preserves_flags))
    };
    let [tls] = words::<1>(tls_array.checked_add(index.checked_mul(size_of::<usize>())?)?)?;
    let [active, arena] = words::<2>(tls.checked_add(symbols.arena_slot)?)?;
    if active != 1 {
        return None;
    }
    let [
        borrow,
        chunks_capacity,
        chunks,
        chunks_len,
        drops_capacity,
        drops,
        drops_len,
        _,
        _,
        _,
        _,
        lease,
        _,
        current,
    ] = words::<14>(arena)?;
    if borrow != 0
        || current >= chunks_len
        || chunks_len > chunks_capacity
        || drops_len > drops_capacity
        || (drops_capacity != 0 && (drops == 0 || !drops.is_multiple_of(8)))
    {
        return None;
    }
    let [start, end, next] =
        words::<3>(chunks.checked_add(current.checked_mul(size_of::<[usize; 3]>())?)?)?;
    let [refs, _, live] = words::<3>(lease)?;
    (start != 0
        && (start..=end).contains(&next)
        && refs != 0
        && refs != usize::MAX
        && live & 0xff == 1)
        .then_some(arena)
}

struct OwnedImg {
    raw: Option<Img>,
    drop: DropImg,
}

impl OwnedImg {
    fn into_raw(mut self) -> Img {
        self.raw.take().expect("constructed Img")
    }
}

impl Drop for OwnedImg {
    fn drop(&mut self) {
        if let Some(raw) = &mut self.raw {
            // SAFETY: this guard was armed only after complete Img construction.
            unsafe { (self.drop)(raw) };
        }
    }
}

pub(super) use crate::input::motion::MOTION;

/// # Safety
/// The UI thread owns a constructed Div in the current native element arena.
/// Only tightly packed BGRA data for one bounded ready image is accepted.
pub(super) unsafe fn append_pixels(parent: &mut gpui::RawDiv, side: usize, pixels: &[u8]) -> bool {
    if !matches!(side, 14 | 20 | 24 | 32 | 40) {
        return false;
    }
    // SAFETY: the same render and parent requirements apply to square icons.
    unsafe { append_image(parent, side, side, pixels) }
}

fn valid_bgra(width: usize, height: usize, len: usize) -> bool {
    (1..=1024).contains(&width) && (1..=1024).contains(&height) && len == width * height * 4
}

/// Append one still at its intrinsic size, in tightly packed, straight-alpha BGRA.
///
/// # Safety
/// The UI thread owns a constructed Div in the current native element arena.
pub(super) unsafe fn append_image(
    parent: &mut gpui::RawDiv,
    width: usize,
    height: usize,
    pixels: &[u8],
) -> bool {
    if !valid_bgra(width, height, pixels.len()) {
        return false;
    }
    let Some(symbols) = attached() else {
        return false;
    };
    let Some(arena) = active_arena(symbols) else {
        return false;
    };
    // SAFETY: this is an unshared, freshly constructed native image.
    let Some(source) = (unsafe { create_source(symbols, width, height, pixels) }) else {
        return false;
    };
    unsafe { append_source(parent, symbols, arena, source) }
}

/// A retained immutable RenderImage, never an arena element. Its matching
/// host destructor runs on the UI thread when the panel releases the frame.
pub(super) struct CachedImage {
    source: ReadySource,
    symbols: &'static Symbols,
}

impl Drop for CachedImage {
    fn drop(&mut self) {
        // SAFETY: the constructor transfers exactly one tag-3 owner to this guard.
        unsafe { (self.symbols.source_drop)(&mut self.source) };
    }
}

impl CachedImage {
    /// # Safety
    /// Call on the same live UI render thread as append_image.
    pub(super) unsafe fn new(width: usize, height: usize, pixels: &[u8]) -> Option<Self> {
        if !valid_bgra(width, height, pixels.len()) {
            return None;
        }
        let symbols = attached()?;
        active_arena(symbols)?;
        let source = unsafe { create_source(symbols, width, height, pixels) }?;
        let image = Self { source, symbols };
        // Require the standard initial strong and weak counts of this just-created
        // native Arc before it can ever be shared or passed to GPUI.
        (words::<2>(image.source.owner.addr()) == Some([1, 1])).then_some(image)
    }

    /// # Safety
    /// Parent belongs to this UI thread's active GPUI arena. Only the image
    /// is shared. Each widget, source transfer and element is fresh.
    pub(super) unsafe fn append(&self, parent: &mut gpui::RawDiv) -> bool {
        let Some(arena) = active_arena(self.symbols) else {
            return false;
        };
        let Some(source) = self.source.retain() else {
            return false;
        };
        unsafe { append_source(parent, self.symbols, arena, source) }
    }
}

impl ReadySource {
    fn retain(&self) -> Option<Self> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        // SAFETY: only tag-3 sources from the pinned Arc<RenderImage> constructor.
        // Our UI-thread guard owns a strong reference throughout. Use the same
        // checked atomic increment as Arc::clone. Only the host decrements it.
        let count = unsafe { &*self.owner.cast::<AtomicUsize>() };
        count
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |strong| {
                (1..isize::MAX as usize)
                    .contains(&strong)
                    .then(|| strong + 1)
            })
            .ok()?;
        Some(Self {
            tag: self.tag,
            owner: self.owner,
            inactive: [0; 2],
        })
    }
}

unsafe fn create_source(
    symbols: &Symbols,
    width: usize,
    height: usize,
    pixels: &[u8],
) -> Option<ReadySource> {
    // SAFETY: the bounded positive byte count and alignment match the host byte Vec.
    let Some(bytes) = NonNull::new(unsafe { (symbols.allocate)(pixels.len(), 1) }) else {
        return None;
    };
    let mut bytes = Bytes {
        capacity: pixels.len(),
        data: bytes.as_ptr(),
        len: pixels.len(),
    };
    let mut still = Still {
        count: 1,
        buffer: Opaque(MaybeUninit::uninit()),
        timing: STILL_TIMING,
    };
    // SAFETY: native allocation is distinct from the borrowed pixel data.
    // The buffer constructor consumes the native allocation on both outcomes.
    unsafe {
        std::ptr::copy_nonoverlapping(pixels.as_ptr(), bytes.data, pixels.len());
        (symbols.buffer)(&mut still.buffer, width as u32, height as u32, &mut bytes);
    }
    // SAFETY: native writes the first word on every normal return.
    if unsafe { still.buffer.0.as_ptr().cast::<usize>().read() } == usize::MAX {
        return None;
    }
    let mut image = Opaque(MaybeUninit::uninit());
    // SAFETY: both native moves consume the previous owner.
    unsafe {
        (symbols.image)(&mut image, &mut still);
        Some(ReadySource {
            tag: 3,
            owner: (symbols.arc)(&mut image),
            inactive: [0; 2],
        })
    }
}

unsafe fn append_source(
    parent: &mut gpui::RawDiv,
    symbols: &Symbols,
    arena: usize,
    mut source: ReadySource,
) -> bool {
    let mut raw = Opaque(MaybeUninit::uninit());
    // SAFETY: drop the complete source on rejection, otherwise transfer it once.
    unsafe {
        if active_arena(symbols) != Some(arena) {
            (symbols.source_drop)(&mut source);
            return false;
        }
        (symbols.img)(&mut raw, &mut source, symbols.location as *const u8);
    }
    let img = OwnedImg {
        raw: Some(raw),
        drop: symbols.img_drop,
    };
    if active_arena(symbols) != Some(arena) || !available() {
        return false;
    }
    let mut raw = img.into_raw();
    let mut any = MaybeUninit::<gpui::RawAnyElement>::uninit();
    // SAFETY: the active arena accepts this exact complete Img and writes all
    // four AnyElement words. The immutable push capability just checked moves
    // the erased owner immediately into the caller's complete Div.
    unsafe {
        (symbols.into_any)(any.as_mut_ptr(), &mut raw);
        gpui::push_any(parent, any.assume_init_mut())
    }
}

#[cfg(test)]
#[test]
fn server_info_retains_only_live_images_and_refuses_overflow() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut counts = [AtomicUsize::new(1), AtomicUsize::new(1)];
    let source = ReadySource {
        tag: 3,
        owner: counts.as_mut_ptr().cast(),
        inactive: [0; 2],
    };
    let widget = source.retain().unwrap();
    assert_eq!(widget.owner, source.owner);
    assert_eq!(counts[0].load(Ordering::Relaxed), 2);
    assert_eq!(counts[1].load(Ordering::Relaxed), 1);
    for value in [0, isize::MAX as usize, usize::MAX] {
        counts[0].store(value, Ordering::Relaxed);
        assert!(source.retain().is_none());
        assert_eq!(counts[0].load(Ordering::Relaxed), value);
    }
}

#[cfg(test)]
#[test]
fn server_info_requires_exact_bounded_bgra_rows() {
    assert!(valid_bgra(1, 1, 4));
    assert!(valid_bgra(1024, 576, 1024 * 576 * 4));
    assert!(valid_bgra(1024, 1024, 4 * 1024 * 1024));
    for (width, height) in [(0, 1), (1025, 1), (1, 0), (1, 1025)] {
        assert!(!valid_bgra(width, height, width * height * 4));
    }
    assert!(!valid_bgra(usize::MAX, usize::MAX, 4));
    assert!(!valid_bgra(5, 3, 59));
    assert!(!valid_bgra(5, 3, 61));
}

#[cfg(test)]
#[test]
#[ignore = "requires the signed Phoenix 2.0.101989 or 2.0.102170 application file"]
fn signed_server_info_image_ownership() {
    let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
    let prepared = prepare(&ReferenceScan::new(file.image())).unwrap();
    let div = phoenix_sigs::desktop::official_gpui::locate_div(file.image()).unwrap();
    assert_eq!(prepared.push_any, div.push);
    assert_eq!(prepared.arena_slot, 0x2cd8);
}
