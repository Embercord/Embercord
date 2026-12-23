//! Immutable Action2 and SharedString ownership evidence for Phoenix 2.0.101989.

use super::*;
use crate::native_layout_read::{call, pinned, pinned_call};
use embercord_core::install::sha256;

const PANE_MENU: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-chat/src\\chat\\pane_menu.rs";

fn operand(s: &ReferenceScan<'_, '_>, site: usize, len: usize, mnemonic: &str) -> Option<usize> {
    let line = x86::disasm(s.read(site, len)?, site, 1).pop()?;
    line.target
        .filter(|_| line.len == len && line.text.starts_with(mnemonic))
}

fn code_prefix(s: &ReferenceScan<'_, '_>, at: usize, len: usize, digest: &str) -> Option<()> {
    (s.is_code(at) && sha256(s.read(at, len)?) == digest).then_some(())
}

pub(super) fn locate(s: &ReferenceScan<'_, '_>, m: &Metadata) -> Result<Action2, String> {
    let (core, props_new, with_id) =
        constructors(s, m).ok_or_else(|| fail("2.0.101989 Action2 item constructors changed"))?;
    let (native_callback_vtable, native_callback, native_capture_drop) = callback(s, m, core)
        .ok_or_else(|| fail("2.0.101989 Action2 callback ownership changed"))?;
    let (vec_drop, item_drop, props_drop, tagged_drop) =
        destructors(s, m).ok_or_else(|| fail("2.0.101989 Action2 item destruction changed"))?;
    let (rc_drop, rc_drop_last, rc_free) = rc_destructors(s, props_new, tagged_drop)
        .ok_or_else(|| fail("2.0.101989 Action2 Rc destruction changed"))?;

    Ok(Action2 {
        utility: None,
        utility_wrapper: None,
        descriptor_converter: None,
        descriptor_loop: None,
        core,
        props_new,
        with_id,
        item_drop,
        props_drop,
        vec_drop,
        rc_drop,
        rc_drop_last,
        rc_free,
        native_callback_vtable,
        native_callback,
        native_capture_drop,
        props_offset: 0x20,
        props_bytes: 0x1f0,
        handler_tag_offset: 8,
        handler_offset: 0x10,
        action_tag: 2,
    })
}

fn constructors(s: &ReferenceScan<'_, '_>, m: &Metadata) -> Option<(usize, usize, usize)> {
    if m.item_bytes != 0x220 {
        return None;
    }
    pinned(
        s,
        m.build,
        0x3027,
        "6b15e76feb5dbdaeb79206a8a2958f43ca8b6200ef67b44644dee11543ab1d79",
    )?;
    // The ordinary Copy item passes its owned label and retained context to
    // Action2, then assigns its ID with the ordinary owned-item bridge.
    let wrapper = pinned_call(
        s,
        m.build,
        0x2ff,
        0xd9,
        "72b7712d4dbf30d778f158239928782b48347c0a635e575eb3c38239251914ac",
    )?;
    let core = pinned_call(
        s,
        wrapper,
        0xc2,
        0x80,
        "bc01a25561d67b054a5b2585c1e6761341136895f1562e5a586e334bd502ade3",
    )?;
    let props_new = call(s, core, 0x2b)?;
    // This leaf moves a 24-byte label at +0x90 and initializes both flags at
    // +0x1e0/+0x1e1 without retaining the label.
    code_prefix(
        s,
        props_new,
        0xe2,
        "9f5c28bc3dbf1b1da4670c05ed006a867b69d09eed8067932f9e5258d6790537",
    )?;
    let capture = pinned_call(
        s,
        core,
        0x38,
        0x7b,
        "db8c292c95cae553bfd68f1a44dffbb1d520381b453b65094a7c989be25f71a3",
    )?;
    // The owned capture allocates Rc's two word header and moves 0x58 bytes.
    pinned_call(
        s,
        capture,
        0x45,
        0x5d,
        "96dcfd2f9a7206b705eecc507e169138cfdb1451911bed497a27e775ab352fe2",
    )?;
    let with_id = pinned_call(
        s,
        m.build,
        0x327,
        0x98,
        "e554acd89bad81bd1d47dfb1f171b7a5011fbbee2eff494c41f09f2af31e7ae8",
    )?;
    pinned_call(
        s,
        with_id,
        0x84,
        0xc5,
        "f826aaaaed997c59d171c18e28722da4bbadefe5597e37266437b5fc41592703",
    )?;
    Some((core, props_new, with_id))
}

fn callback(s: &ReferenceScan<'_, '_>, m: &Metadata, core: usize) -> Option<(usize, usize, usize)> {
    let table = operand(s, core + 0x60, 7, "lea ")?;
    if s.read_usize(table + 8)? != 0x58 || s.read_usize(table + 16)? != 8 {
        return None;
    }
    let drop = slot(s, table, 0).ok()?;
    pinned(
        s,
        drop,
        0x2e,
        "a324659d8dc3a6a374e9f013b36a0e9993710ed61178733d739216a9ea321761",
    )?;
    if call(s, drop, 0x1a)? != m.owned_context_drop {
        return None;
    }
    let remaining_capture = operand(s, drop + 0x29, 5, "jmp ")?;
    pinned(
        s,
        remaining_capture,
        0x2a,
        "ebcbb17f499655e41695003f4fae4773cabb20ddb08c45e24c29a82cfa490353",
    )?;
    let once = slot(s, table, 24).ok()?;
    let shared = slot(s, table, 40).ok()?;
    if slot(s, table, 32).ok()? != shared {
        return None;
    }
    pinned(
        s,
        once,
        0x4c,
        "df5c48bc8c1d49b312a2c01f0c921d7addecf4a75eea85437c179037f4830264",
    )?;
    pinned(
        s,
        shared,
        0x30,
        "25c6378bd075fbe7dd3f9bc193be7fb75fccce945e2de4ef5374b67af8cdfec2",
    )?;
    // Shared and consuming calls forward the same native Window/Context
    // arguments. Only the consuming call drops its capture before returning.
    let invoke = pinned_call(
        s,
        shared,
        0x11,
        0x137,
        "4821c9422e224fdc85e31d626bcbaaa7a7bf004135cbee63805c3a45e57f8b65",
    )?;
    (call(s, once, 0x23)? == invoke && call(s, once, 0x40)? == drop)
        .then_some((table, shared, drop))
}

fn destructors(s: &ReferenceScan<'_, '_>, m: &Metadata) -> Option<(usize, usize, usize, usize)> {
    pinned(
        s,
        m.flatten_groups,
        0x1a0,
        "769bd1631177007c7aff4b52d72452e225392ca0f527bcef093c493b1551b109",
    )?;
    if call(s, m.build, 0x2dfb)? != m.flatten_groups {
        return None;
    }
    let vec_drop = pinned_call(
        s,
        m.flatten_groups,
        0xb2,
        0x40,
        "f0b7a0f01b6eac07d77fb7db348401de3f8f7c59aebc46d26771f0df973973a8",
    )?;
    let slice = pinned_call(
        s,
        vec_drop,
        0x21,
        0x4d,
        "d502e15ff1bc4468e45a3a08c0e123e3c939353a774de728aceec1790ff180a4",
    )?;
    // The other emitted Vec wrapper drops through a leaf bridge to that same
    // slice loop and frees with the same item stride and alignment.
    let other_vec_drop = pinned_call(
        s,
        m.build,
        0x2e2d,
        0x2a,
        "feb701619132c2bf6233e2e2913968231ab3c0a8e11fe7c9fe46e298fbd324c0",
    )?;
    let bridge = call(s, other_vec_drop, 0x16)?;
    code_prefix(
        s,
        bridge,
        0x10,
        "489645cd5c5cdfe7dc7424f5e92f933786692555f604f03c62512f5aa91e3589",
    )?;
    let vec_free = operand(s, other_vec_drop + 0x25, 5, "jmp ")?;
    code_prefix(
        s,
        vec_free,
        0x10,
        "0f5817dd805ca5ef6ac9e34a7cf479fd2b26c7c0c663228a05fac6670cdfb1c5",
    )?;
    if operand(s, bridge + 0xb, 5, "jmp ")? != slice
        || operand(s, vec_free + 0xb, 5, "jmp ")? != operand(s, vec_drop + 0x3b, 5, "jmp ")?
    {
        return None;
    }
    let item_drop = pinned_call(
        s,
        slice,
        0x28,
        0xc4,
        "a2a487bec780e94ec8c39d4ef5917582530e51cd6e3647abb5f6a98e7b0f3daa",
    )?;
    let item = body(s, item_drop, 0xc4).ok()?;
    if switch_branch(s, &item, 0).ok()? != item_drop + 0x3b {
        return None;
    }
    let props_drop = pinned_call(
        s,
        item_drop,
        0x43,
        0x1da,
        "f559bfaa55f781bd46868852399634d7882df4a9d427547bb2b6750bb465b53d",
    )?;
    let tagged_drop = operand(s, item_drop + 0x7e, 5, "jmp ")?;
    code_prefix(
        s,
        tagged_drop,
        0x26,
        "1a58484a8e31a2d6ece0d0273f49bdb9dc16b41449ea9cfbff54f06250710299",
    )?;
    Some((vec_drop, item_drop, props_drop, tagged_drop))
}

fn rc_destructors(
    s: &ReferenceScan<'_, '_>,
    props: usize,
    tagged: usize,
) -> Option<(usize, usize, usize)> {
    // A native pane menu's separate Action2 constructor carries a bare fat Rc
    // in the callback vtable. Its drop uses the same last-owner path as the
    // ordinary menu's handler-tag-zero branch.
    let pane = unique(
        s.source_code_refs(PANE_MENU, 208, 71)
            .into_iter()
            .filter_map(|r| {
                pinned(
                    s,
                    r.function,
                    0x11de,
                    "e357aa2f517fda8b3084b5b109927d4a334312e06ba7bce689280f66ce92cfbe",
                )
                .map(|()| r.function)
            })
            .collect(),
        "2.0.101989 Action2 bare Rc owner",
    )
    .ok()?;
    let compose = pinned_call(
        s,
        pane,
        0x755,
        0x8bd,
        "286e9838618873e75fbaef1afe149d592e5e84e0ebc4bfc05ad20e53a0266c51",
    )?;
    let action2 = pinned_call(
        s,
        compose,
        0x621,
        0xe9,
        "6f5178449cf5617b5bf56eebee065e93d46b55f45eee778d39c5abb1f098019d",
    )?;
    let table = operand(s, action2 + 0xcf, 7, "lea ")?;
    if call(s, action2, 0x4e)? != props
        || s.read_usize(table + 8)? != 0x10
        || s.read_usize(table + 16)? != 8
    {
        return None;
    }
    let drop = slot(s, table, 0).ok()?;
    code_prefix(
        s,
        drop,
        0xd,
        "fddff5d61b8ce886dc5b21c006d0ce109db4bd255ba6d4fa2990739859c08e0b",
    )?;
    let last = operand(s, drop + 6, 6, "je ")?;
    if operand(s, tagged + 0x21, 5, "jmp ")? != last {
        return None;
    }
    pinned(
        s,
        last,
        0x5a,
        "df0ace3214b0733c9c6a2ad47c30ae9a6eb0a5d396e11c9c7d0ec4fb18b70d04",
    )?;
    let free = call(s, last, 0x4e)?;
    code_prefix(
        s,
        free,
        0x44,
        "e13287ded875444200367b2b410c3abd0aa47a25cdc5f56b075d21db5a2aa1e2",
    )?;
    Some((drop, last, free))
}

pub(super) fn label(s: &ReferenceScan<'_, '_>, action: &Action2) -> Result<OwnedLabel, String> {
    owned_label(s, action).ok_or_else(|| fail("2.0.101989 Action2 owned label changed"))
}

fn owned_label(s: &ReferenceScan<'_, '_>, action: &Action2) -> Option<OwnedLabel> {
    let from_utf8 = pinned_call(
        s,
        action.with_id,
        0x3b,
        0x71,
        "d197221597115919e010ef4521b9eb1b96284ed915b64f15f4e55b453e7d9ac7",
    )?;
    // Short strings copy into bounded inline storage. The special static
    // value uses tag 0x18. Other input is copied into a new Arc allocation.
    let inline = pinned_call(
        s,
        from_utf8,
        0x1c,
        0x113,
        "8d18be17a191912716d1864029cf8b23a86f66656c96a217e060d55c8cc83487",
    )?;
    let copy = pinned_call(
        s,
        inline,
        0x3e,
        0x2d,
        "ee6d3cffe09f84da3b35725d6caf3be832dab4d9565b49a74e334596f4f36435",
    )?;
    if operand(s, copy + 0x16, 5, "jmp ")? != call(s, from_utf8, 0x52)? {
        return None;
    }
    let allocation = pinned_call(
        s,
        from_utf8,
        0x3d,
        0x40,
        "9b64660d3058669742eaf341d782f81521f446c1ed6680eb52885b4c13f614c0",
    )?;
    pinned_call(
        s,
        allocation,
        0x1b,
        0x58,
        "bdaf483a588c6d97e3806d7692f8a8abae13e55c06bd715376f040f099381cfb",
    )?;

    // ID replacement uses the callable SharedString drop. The inlined props
    // label drop calls the same last-owner Arc destructor.
    let id = call(s, action.with_id, 0x84)?;
    let drop = call(s, id, 0x5c)?;
    code_prefix(
        s,
        drop,
        0x1e,
        "8f9c7d12d364744cfb6b6955b3b890ebbb0ade6f96db3c3eca8811e4174dba02",
    )?;
    let arc = operand(s, drop + 0x18, 5, "jmp ")?;
    if call(s, action.props_drop, 0x4f)? != arc {
        return None;
    }
    code_prefix(
        s,
        arc,
        0x2d,
        "7bc34639fd48dc6e0cd9f726e12147980268977e32d39d32575b19dbc359b7a8",
    )?;
    Some(OwnedLabel {
        from_utf8,
        drop,
        bytes: 24,
        static_tag: 0x18,
        props_move_witness: action.props_new + 0xe,
    })
}
