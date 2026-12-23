//! Phoenix 2.0.101989 Win64. The ready-image branch supplies both the GPUI
//! constructor and its typed conversion. No attachment viewer is required.
use super::{
    DECODER, ImageOwner, Prepared, READY_CALLER, ReferenceScan, STILL_TIMING, call, leaf, pin,
    relative, source, unique,
};

const SVG: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/vendor/gpui/src\\svg_renderer.rs";
const IMG: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/vendor/gpui/src\\elements\\img.rs";

fn image_owner(
    s: &ReferenceScan<'_, '_>,
    source_drop: usize,
    last_arc: usize,
) -> Option<ImageOwner> {
    // The SVG renderer hands a single 0x28-byte buffer to the one-frame
    // constructor after conversion to straight BGRA. We supply those pixels.
    let (svg, _) = source(
        s,
        SVG,
        (292, 90),
        0x2ed,
        0x30d,
        "dda90f483c9ba407b7cc70a1126bcf3060009ec5a424ce266daf83d1b8fba8b3",
    )?;
    let buffer = call(
        s,
        svg,
        0x10d,
        0x77,
        "95544a1c9ff8750198823c072d798bf58fbca4bf108c1025342fdd4df7383857",
    )?;
    let inline = call(
        s,
        svg,
        0x263,
        0xea,
        "ea68d20f29a378354ed28c7a23e74ca23abeeb31eb3b0d16590b819bc4ca2718",
    )?;
    let allocate = call(
        s,
        svg,
        0x2aa,
        0x5d,
        "96dcfd2f9a7206b705eecc507e169138cfdb1451911bed497a27e775ab352fe2",
    )?;

    // The independent media decoder emits the same still timing and uses
    // the same RenderImage ID source, via its Vec<Frame> implementation.
    let (decoder, _) = source(
        s,
        DECODER,
        (71, 15),
        0x14ac,
        0x1978,
        "3b7506ae7fcba149b3de5d26e61175ad1b363e27635e8dc825e2b425dba99ef8",
    )?;
    let vec_frames = call(
        s,
        decoder,
        0xa89,
        0xe7,
        "444ad7091f00043b981aa704cbea207c628a87019d8e2df5f463cb641e3377b2",
    )?;
    let timing = relative(s, svg, 0x246, b"\xf2\x0f\x10\x05")?;
    if s.read(timing, 8)? != &STILL_TIMING[..8]
        || relative(s, decoder, 0x1562, b"\xf2\x0f\x10\x05")? != timing
        || s.read_usize(relative(s, vec_frames, 0x19, b"\x48\x8b\x05")?)?
            != relative(s, inline, 0x20, b"\xf0\x48\x0f\xc1\x1d")?
    {
        return None;
    }

    // Both paths above now inline the Arc allocation. The image loader
    // moves a successful 0x148-byte result into a standalone Arc constructor
    // and also releases RenderImage owners through the tag-3 finalizer.
    let result_move = b"\x48\x8d\x95\x64\x01\x00\x00\xf3\x0f\x6f\x42\xec\x4c\x8d\x75\x04\x66\x41\x0f\x7f\x46\xec\x41\xb8\x34\x01\x00\x00";
    let loader = unique(s.find_bytes_iter(result_move).filter_map(|at| {
        pin(
            s,
            at.checked_sub(0x8c7)?,
            0x98a,
            "0be42820c198a1b59b0ceefa2658bf0c7c0e13c4a924ec1e75d8d710bb286a8f",
        )
    }))?;
    let arc = call(
        s,
        loader,
        0x8f3,
        0x88,
        "cac715bda35413d6d7d96a5ce7316da3ceb4eb6308f62f14ddb1f84bb4518d4d",
    )?;
    if relative(s, loader, 0x3d9, b"\xe8")? != last_arc
        || relative(s, loader, 0x5d4, b"\xe8")? != last_arc
        || relative(s, inline, 0x57, b"\xe8")? != allocate
        || relative(s, decoder, 0xac4, b"\xe8")? != allocate
        || relative(s, arc, 0x4a, b"\xe8")? != allocate
    {
        return None;
    }

    // Rejecting the incoming Vec, dropping the frame and freeing the last
    // weak Arc all return memory to the same allocator used above.
    let reject_vec = leaf(
        s,
        relative(s, buffer, 0x68, b"\xe8")?,
        0x18,
        "d09ae084b8906789767df37bd726c95256853564e81e7347d960fa4ffbb97fea",
    )?;
    let free = pin(
        s,
        relative(s, reject_vec, 0x12, b"\xe9")?,
        0x34,
        "620bb6c8f541832442eb3cdc954c26efb43b20a0354aec38797d3a1fbd2d1f7e",
    )?;
    let payload = call(
        s,
        last_arc,
        0x1d,
        0x93,
        "0fc6568200d3c002abf8c8ee1f1943e1383e5c3c3547c10709287eabbf1ed944",
    )?;
    let frames = call(
        s,
        payload,
        0x1e,
        0xb6,
        "ef6159ea5e0e8933a4dd9969a5927144219f101d379cc9c978a624d1d8318b22",
    )?;
    let bytes = leaf(
        s,
        relative(s, frames, 0xae, b"\xe8")?,
        0x10,
        "38821ba17ab5174abbaae1e780567fcc88ad6e0e3128b643d10db8a64b69fcfa",
    )?;
    let drop_vec = pin(
        s,
        relative(s, bytes, 0xb, b"\xe9")?,
        0x4e,
        "cc0a0fd85f8257ecd062548b129268864a1387b3f79154413d468009568b43a7",
    )?;
    if relative(s, allocate, 0x2b, b"\x48\x8d\x0d")? != relative(s, free, 0xb, b"\x48\x8d\x0d")?
        || relative(s, last_arc, 0x44, b"\xe9")? != free
        || relative(s, drop_vec, 0x44, b"\xe9")? != free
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

fn arena(s: &ReferenceScan<'_, '_>, into_any: usize) -> Option<(usize, usize)> {
    let selector = leaf(
        s,
        relative(s, into_any, 0x2f, b"\xe8")?,
        0x1b,
        "2e721c8ff35229e99749070f826876728615afb5b0d56afc0b6e4324d63eb7ae",
    )?;
    let invoke = call(
        s,
        into_any,
        0x87,
        0xef,
        "2a895d03476b3e5af2a3ed356e58c785f3b0209dc6ce7b0ed8851130d9cb2906",
    )?;
    let tls_index = relative(s, selector, 0, b"\x8b\x05")?;
    let slot = s.read_u32(selector + 0x16)?;
    if relative(s, invoke, 0x14, b"\x8b\x05")? != tls_index
        || relative(s, invoke, 0x61, b"\x8b\x15")? != tls_index
        || !tls_index.is_multiple_of(4)
        || s.is_code(tls_index)
        || s.read_u32(invoke + 0x2a)? != slot
        || s.read_u32(invoke + 0x34)? != slot.checked_add(8)?
    {
        return None;
    }
    Some((tls_index, slot as usize))
}

fn drawable(
    s: &ReferenceScan<'_, '_>,
    into_any: usize,
    img_drop: usize,
    last_arc: usize,
) -> Option<()> {
    let capture = relative(s, into_any, 0x80, b"\x48\x8d\x15")?;
    let drawable = relative(s, into_any, 0x106, b"\x48\x8d\x05")?;
    if s.read_usize(capture)? != 0
        || s.read_usize(capture + 8)? != 16
        || s.read_usize(capture + 16)? != 8
        || s.read_usize(drawable + 8)? != 0x5f8
        || s.read_usize(drawable + 16)? != 8
    {
        return None;
    }
    // The arena closure takes the Img exactly once, appends the 0x90-byte
    // draw state and registers the same destructor used by the vtable.
    let closure = pin(
        s,
        s.read_usize(capture + 0x20)?,
        0x1c2,
        "15ec587c8006e83dcdeff7f3541cac508cf12635f0084aa6fd2556054ca70cd8",
    )?;
    call(
        s,
        closure,
        0x9c,
        0x63,
        "c57a4e6a9917cf9e78370b2b64ec3053d7fcc964cf8130bba33e02d0bbf2e130",
    )?;
    let registered = leaf(
        s,
        relative(s, closure, 0x10e, b"\x48\x8d\x15")?,
        0x5,
        "944b36946b0ff5e5cfde50b6aa98e9321fcb0505753fc4e169532eac65675e65",
    )?;
    let erased = pin(
        s,
        s.read_usize(drawable)?,
        0x31,
        "f9f56785aa65776b12eb4c878e329a9c9d01ae645530194e900c092772e273ca",
    )?;
    if relative(s, registered, 0, b"\xe9")? != erased
        || relative(s, erased, 0x16, b"\xe8")? != img_drop
    {
        return None;
    }

    // Paint clones a tag-3 source and releases that clone through a distinct
    // drop shim. Both shims must identify the same final Arc release.
    let thunk = pin(
        s,
        s.read_usize(drawable + 0x30)?,
        0x38,
        "478021552adaf42c618b0a79492dc812d2d1e635d50bba8932ee251463c4c87f",
    )?;
    let paint = call(
        s,
        thunk,
        0x19,
        0x2a9,
        "fbdaa2209e4c2c8f191a8f536030d0b73e660f04862835e7d91c81d87991196c",
    )?;
    let clone = call(
        s,
        paint,
        0x188,
        0x262,
        "37dd1673489c5e8bd5f56ac90bd4ac0a194c91a8e09dd7c05bd40e374abe87a2",
    )?;
    let release = leaf(
        s,
        relative(s, clone, 0x226, b"\xe8")?,
        0x79,
        "c459c94b1d8a38832adc376fa5d104e5d5cd49992c48d13123b5d929bbfe0d82",
    )?;
    (relative(s, release, 0x29, b"\xe9")? == last_arc).then_some(())
}

fn consumer(s: &ReferenceScan<'_, '_>, into_any: usize, last_arc: usize) -> Option<usize> {
    let (layout, _) = source(
        s,
        IMG,
        (420, 55),
        0xd1d,
        0x1404,
        "f04019c9254ad573e8c67d880aafc35962ec6d57504cd0b47583edec43a46990",
    )?;
    let (paint, _) = source(
        s,
        IMG,
        (518, 26),
        0x64e,
        0x746,
        "5349dee4a4a92f7a76c8c207e767f7b910576caba813d51699b973f04c14c938",
    )?;
    let select = call(
        s,
        layout,
        0x8df,
        0x285,
        "017ca990569d5056f9a1b68df4ff1f53f35d450daa4a1187a2110e6701d42fd7",
    )?;
    if relative(s, paint, 0x414, b"\xe8")? != select
        || relative(s, layout, 0x11a6, b"\xe8")? != last_arc
        || relative(s, paint, 0x4a0, b"\xe8")? != last_arc
    {
        return None;
    }

    // A separate Div::child(Img) confirms both the 0x568-byte move and the
    // AnyElement handoff at the ordinary Div's children field.
    let push = unique(
        s.code_refs(into_any..into_any.checked_add(1)?)
            .into_iter()
            .filter_map(|reference| {
                let start = reference.function;
                (reference.line.addr == start.checked_add(0x4a)?).then_some(())?;
                pin(
                    s,
                    start,
                    0x99,
                    "a7085780d64bbb218a6cb731ed2fcd75006de8c31441b950cd9b78ed9a253264",
                )
            }),
    )?;
    let child = leaf(
        s,
        relative(s, push, 0x70, b"\xe8")?,
        0x9,
        "01bc0f199abdd314dd438beb37028dec90b19d238eb1f985fc8825000ab6adb9",
    )?;
    pin(
        s,
        relative(s, child, 4, b"\xe9")?,
        0x1ed,
        "716bda6cbda11e36329e5ed996db97a975c05d92480c5f5a11f713bca85df86e",
    )
}

pub(super) fn locate(s: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    let (ready, location) = source(
        s,
        READY_CALLER,
        (672, 32),
        0xb6,
        0x11c,
        "35b469fde46941e4ea701025d018405b8a2b890ea05e7fd58dc3c2ded85028e0",
    )?;
    let img_new = call(
        s,
        ready,
        0xc8,
        0x94,
        "4afb009748f0181b65c27f4070d2d32943c121977a0a80b355a1c94d25f8e8f5",
    )?;
    let defaults = call(
        s,
        img_new,
        0x2a,
        0x16,
        "288e8295765c91d394c6a64e67360e30014751ec4926fd6ecab7c3c3c99db4b5",
    )?;
    call(
        s,
        defaults,
        8,
        0x5a1,
        "b7cf7529bcf82ccd59f46284ada2290f81d5796a500f4b73b0c1b800146f4031",
    )?;
    // The intervening setter changes one rendering option and moves the
    // complete Img without wrapping it in another type.
    call(
        s,
        ready,
        0xfa,
        0x23,
        "2fa267e2d68c79dbea652dfd1cfb8ee70c4ad67b07ddd60a29b9cba1a8e22e34",
    )?;
    let into_any = call(
        s,
        ready,
        0x105,
        0x1c6,
        "45f22c97eb54ab9e8f87dfd961958a9d5efc20692ceb5cf6d411694ee6c2233e",
    )?;
    let (tls_index, arena_slot) = arena(s, into_any)?;
    let img_drop = call(
        s,
        into_any,
        0xc2,
        0x66,
        "68d6f3a1f4384ea7109810b259e89b11843e5914ad6c4fec24dd0eef7dd6ce13",
    )?;
    let source_drop = leaf(
        s,
        relative(s, img_drop, 0x27, b"\xe8")?,
        0x43,
        "75f4911bd75f7f0d0001d2efccca06ccfd7f067cc9a5bd503a250e8dbb711321",
    )?;
    let last_arc = pin(
        s,
        relative(s, source_drop, 0x2a, b"\xe9")?,
        0x4f,
        "9f69836d900e47d2346eb5e52976736cb42cfaa5226f35219aac087aacc06fa0",
    )?;
    drawable(s, into_any, img_drop, last_arc)?;
    Some(Prepared {
        image: image_owner(s, source_drop, last_arc)?,
        img_new,
        location,
        img_drop,
        into_any,
        push_any: consumer(s, into_any, last_arc)?,
        tls_index,
        arena_slot,
    })
}
