//! Phoenix 2.0.102170 Win64. Same ready-image layout as 2.0.101989: every
//! body length, call offset, 0x148/0x568/0x5f8 move and arena slot field is
//! unchanged, only relocated call targets differ, so each body is re-pinned.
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
        "3507af27cdb3bca072e6745be5691969a0fc2b88aa13b26ae96d650e75a9200a",
    )?;
    let buffer = call(
        s,
        svg,
        0x10d,
        0x77,
        "ca443b03b882eb3c8af892694325e2d8bf8dd494eaee649c21514e13b5b3ddc4",
    )?;
    let inline = call(
        s,
        svg,
        0x263,
        0xea,
        "96cc89ef095864e9147db32065622f999eb5ebc3373ffd38f19adf7b0cbc5309",
    )?;
    let allocate = call(
        s,
        svg,
        0x2aa,
        0x5d,
        "608b20c3bd1625cc867c2a6aa2784b4ccc4ccc2d4ca877b2c0bf5305ed7fd1fd",
    )?;

    // The independent media decoder emits the same still timing and uses
    // the same RenderImage ID source, via its Vec<Frame> implementation.
    let (decoder, _) = source(
        s,
        DECODER,
        (71, 15),
        0x14ac,
        0x1978,
        "10c071deaf6e61827d573711b4555d019a71274144ca9be1ea6be5b5b4eb9def",
    )?;
    let vec_frames = call(
        s,
        decoder,
        0xa89,
        0xe7,
        "5d9ab82fe0deefa777ece2237b43e8236e9f91080561cd583d5c76a1ed087454",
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
            "80f32254b96903c82620945d3ee774e4c6fe86e2099e8a07a7f92e4a5fcb10d9",
        )
    }))?;
    let arc = call(
        s,
        loader,
        0x8f3,
        0x88,
        "a55e28b8715f5050ee17ae8353326fd5fc2b256627d94df2ac02d2b3cea580b4",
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
        "9b4adef2de7e725984b23f42a8801c9f5222c7d7ede26b7a97d9816cca77aab8",
    )?;
    let payload = call(
        s,
        last_arc,
        0x1d,
        0x93,
        "8a3b396acd8fae9fc27f4026d431ced8e6a9c76f48d84265402191f3aa56f2e2",
    )?;
    let frames = call(
        s,
        payload,
        0x1e,
        0xb6,
        "1da00130aa34db1744adcfa4dd891cce887ce76e125c94bbc9f8d1db01936c99",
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
        "25d1c0e13c0d3c791747e96811e07b4cd2f286beb8aee15c548dbfb7eba3855a",
    )?;
    let invoke = call(
        s,
        into_any,
        0x87,
        0xef,
        "3312afa5ffe1ba471403f9dfe42420bacb6b5a476431c23a017689869635ddaa",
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
        "9fa7c4992228f717229608f4442c65752c8d35720419684067567bfedfc87ab0",
    )?;
    call(
        s,
        closure,
        0x9c,
        0x63,
        "19b240e3e43231da9972dc3db08e0a99d7d7ba0a0b1fc66abf32504e252b7e22",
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
        "7fa5f76eb0ec3151d4a11b3e9fe10c19d29e9e7fa9b00dc12ea9dbb50b7caba1",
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
        "2ca8cc1abb5a03630b8440c327dd4b53d240c7ddce706ef729eaffd629b2d385",
    )?;
    let paint = call(
        s,
        thunk,
        0x19,
        0x2a9,
        "c5add5565b3982b4ef5f833c933f288d34d3a7779c61c36370c5e0c28809d95a",
    )?;
    let clone = call(
        s,
        paint,
        0x188,
        0x262,
        "ac2c228c28a13c0883be64e329bd9de7103de836f4b029996ae1e6c2c9f24359",
    )?;
    let release = leaf(
        s,
        relative(s, clone, 0x226, b"\xe8")?,
        0x79,
        "5afb35f17a03a4943472dd3ff001d8aa35a906c44d2373677fb1f2db664c4a32",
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
        "2e7324671e6da28da36b31b83a9f7eada73f94729b49efe2f2cf996f48a7d2ab",
    )?;
    let (paint, _) = source(
        s,
        IMG,
        (518, 26),
        0x64e,
        0x746,
        "79cb08c98504f8259f23ada6751d2c4dac9f397d54bf1fb9cb83a83adcaa9bae",
    )?;
    let select = call(
        s,
        layout,
        0x8df,
        0x285,
        "90146d39edc69e98cbe8021d5b4a26f4930f45936a31fe5ed3c659cd7c975dd7",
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
                    "e07b2259958a72afb39e47e9cd21d93ef8643f8a07d08e994ddf6e40ae1cd76f",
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
        "7061027928376ea99bf2bc9df9129bd28e8b1c3af05d801e38c6891f6661db38",
    )
}

pub(super) fn locate(s: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    let (ready, location) = source(
        s,
        READY_CALLER,
        (672, 32),
        0xb6,
        0x11c,
        "9b41e2c1c3e4e1aadb1c415f78819050a441f16a953537dcef7da62f9490c2dd",
    )?;
    let img_new = call(
        s,
        ready,
        0xc8,
        0x94,
        "8a2b8e859713fceea641921a56222eb0f17253a73617a7819d8e8bb294d88928",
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
        "81883f93f7678cc9dc59ea172c280643657e8505bc9b138e2c87b9adf92af5dc",
    )?;
    // The intervening setter changes one rendering option and moves the
    // complete Img without wrapping it in another type.
    call(
        s,
        ready,
        0xfa,
        0x23,
        "e6926a22b2237e98950aa62305ae5bc973a067e4286660f113626c9c7627a185",
    )?;
    let into_any = call(
        s,
        ready,
        0x105,
        0x1c6,
        "6af1b43f26ba61c0c0430ad626521f3dd17133fb6944e4fccb5c62c0997c51e8",
    )?;
    let (tls_index, arena_slot) = arena(s, into_any)?;
    let img_drop = call(
        s,
        into_any,
        0xc2,
        0x66,
        "790e469708ffc494f761f7ffc84d6d22f7bb43089ca45ad2931dfe1d84fd1642",
    )?;
    let source_drop = leaf(
        s,
        relative(s, img_drop, 0x27, b"\xe8")?,
        0x43,
        "e41610d00b188b18602f4b04f249e8711a03c8f8f5dc30dc1a2cbbf4586fcc05",
    )?;
    let last_arc = pin(
        s,
        relative(s, source_drop, 0x2a, b"\xe9")?,
        0x4f,
        "bc3e4546fad8cd9e3dd43c5dec4c677dd7906033643a1d201ff31dc8edc4b44a",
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
