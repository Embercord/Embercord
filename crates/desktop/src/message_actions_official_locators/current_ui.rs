//! File-only proof of the current native Reply tuple and owned snapshot ABI.
use super::*;
use crate::native_layout_read::{call, pinned};
use embercord_core::install::sha256;

const MENU: usize = 0x60f0a8a;
const DESCRIPTOR: usize = 0x6241d72;
const REPLY_TAG: usize = 3;
const CALLBACK_TABLE: usize = 0x14953230;
const CALLBACK: usize = 0x63c85e0;
const UPDATE_CLOSURE: usize = 0x5f9ca30;
const APP_UPDATE: usize = 0xb927da0;
const DISPATCHER: usize = 0x5f29f58;
const ORDINARY_CALL: usize = 0x5f2a42b;
const TUPLE_TARGET: usize = 0x6172b34;
const SERVICE_LOOKUP: usize = 0x5eea07d;
const SERVICE_CALL: usize = 0x6172b89;
const SNAPSHOT_CALL: usize = 0x5f29fd8;
const SNAPSHOT_ENTRY: usize = 0x60707c3;
const MESSAGE_CLONE: usize = 0xc08b440;
const MESSAGE_DROP: usize = 0x5eb1540;
const OWNER_DROP: usize = 0x5e93a80;
const CHAT_PANE_TYPE: [u64; 2] = [0x937a9962871a7551, 0xc3598759dffd884c];

// Review the whole native bodies to pin register flow, branch destinations,
// ownership and cleanup. Leaf entries are exact direct targets without pdata.
#[rustfmt::skip]
const WITNESSES: &[(usize, usize, bool, &str)] = &[
    // The selected message, descriptor variant and owned Reply Action2.
    (0x60f0a8a, 0x3027, true, "6b15e76feb5dbdaeb79206a8a2958f43ca8b6200ef67b44644dee11543ab1d79"), // menu
    (0x6527edd, 0x195, true, "578c09910ad5b8e58951e6e1d11a3776685c9914c1d850766c00e83db1d11160"), // descriptor iter
    (0x6241d72, 0x1415, true, "a3f4d3a456d506f1ce2bf9af61abcf6cdb1c6c9a1131976a087751b6f71e8d5a"), // descriptor dispatch
    (0x6054468, 0x1a7, false, "7bad7a496bb3650c3dcdce876cffb8a0a4a181d5e2942d20d4dd181fef4e0dd8"), // descriptor id
    (0x5f00ded, 0xc6, true, "db03c1175c7be78154da40702a1e8ceefe29d0887a56b64f4ec887ad4d3a6bb9"), // build reply
    (0x6563e70, 0x2f, false, "36204808945167875816c14aadb57f737410203db0b4e986ef92693a801151b5"), // second capture weak
    (0x633e1a0, 0x80, true, "faba8a3b8853213dcb56a3fccfcd342d8107654c6fca57d4eebbff71ed34e404"), // make action2
    (0xa0c6b23, 0xe2, false, "9f5c28bc3dbf1b1da4670c05ed006a867b69d09eed8067932f9e5258d6790537"), // make props
    (0x23928bb, 0x7b, true, "8aeb98474ddd64a3e610ad68457ff048e350479a473b28d50bb7d9153b6c052e"), // reply alloc rc
    (0x8b5f315, 0x98, true, "e554acd89bad81bd1d47dfb1f171b7a5011fbbee2eff494c41f09f2af31e7ae8"), // item id

    // The typed pane update and captured weak/strong owners.
    (0x2d6adb0, 0x5, false, "4fd008b0d2aee1c456cd742c8c3ca3020ebfe6a47fcf7671cbfe94376c932909"), // capture drop bridge
    (0x86b0, 0x32, true, "15787d3e9649df97eef411de4487205541d482122e2eb5b4e3e18b68313db9e9"), // context64 drop
    (0x6435ab0, 0x49, true, "b24a2aa7605b2c310dd6ab3f8569e49d4b488a23cc46078d268461851c9af7f2"), // native fn once
    (0x63c85e0, 0x2d, true, "02413c2853907fd1f9b3b986db565c5821a29433de2f4c3475c06c9e5c0a7df1"), // native fn
    (0x5e4dbd0, 0x137, true, "b9204665c4859903cf51cbbf896241401ce84c87b7dadc5cbd84bf8a0281c920"), // update helper
    (0x6048390, 0x5, false, "e6e570928148f4ce0c3c9837544282d368a60cda84b38767c44420ed813f517f"), // update once
    (0x5f9ca30, 0xe0, true, "4a3f66f997540a619d714c37e4a614b03cee0f4dcd0a4404e6b837e5dabae624"), // update closure
    (0xb927da0, 0x1f3, true, "d472da9cc195592741ccf7fa2e954ae4bdf59ea3d6cfd9c45747cb4c236f1ef9"), // app update
    (0xb92fe40, 0x198, true, "f06d9adc5d6954b42eb4454e931e3187d04bea2b79aa2bc114a07abbbdfd62db"), // weak upgrade
    (0x773b, 0x2e, true, "7f84b17eed2eec03bb01fde81ec6fabd86ff1116e792915b095af8d57446ccde"), // drop strong
    (0xb9c4a70, 0x25d, true, "4fb63eb5366c79f8215225a2f559e7778c8810274d7db3d0cd2eb31d2ffd03e9"), // release strong key
    (0xb8f97a0, 0x2a, false, "e51e35d5360865f03b53e9dd7dd6073546420c7550244574a2ff8fce4fa6c81b"), // weak clone
    (0x1884bd0, 0x21, false, "ecc209288c0ddb1d653edffe8c0ebe33bd2cd73741fcdb00e2dcca8d80d9ef91"), // weak drop

    // Ordinary Reply, indirect service dispatch and the owned rendered Message.
    (0x5f29f58, 0x505, true, "7b7b97ae2a0fd4e22b7754d5d87a73142ba229ecd89fdd47f498e2c3aceba338"), // ordinary dispatcher
    (0x6172b34, 0x6f, true, "2ddd7c85038200a94688175396bcfd284d63e03faf56619815ad3605fd8d8b07"), // ordinary tuple
    (0x5eea07d, 0x30, true, "c29968d9a947d224b95d6ccca96bca2236de2229558c0486f9eee255ccdc0ec0"), // reply service lookup
    (0x6292723, 0x7f, true, "dcfe9a755d0a6a0befc2be1bcbb6a02ebd0df952d268d9d568b4ce2abd37b7a4"), // reply service lookup table
    (0x60707c3, 0xe6, true, "c6737c8282ff084a32f0aafc276565b05cba3941470a6f831a77b3cd4471ecbd"), // snapshot entry
    (0x1fb76a0, 0x9, false, "d2177e5c4ea96e24f9a9d78b6e1a9095243cca452cdf874cd8d67be6b6a51d10"), // native list slice
    (0xc08b440, 0x20a1, true, "a137eb16b642df33faf86efa27743e543964c771d314d17d2a21af66fabb951d"), // message clone
    (0x5eb1540, 0x2b1, true, "fd01e87655099df2109cef455d39c8715624f13bcd2b1e5f6d666a48650940a1"), // message drop
    (0x5e93a80, 0x38, true, "798649a5662ee4f9634f6948bdab48a50ff967b67cd38e0b91c37b3391e68ddc"), // owner drop
    (0x61c1446, 0x84, true, "849696763a0f3a42b6b1cfd79c8b349a8eed53aa4375cc7e2d2e8ef60699800b"), // independent snapshot call
];

pub(super) fn prove(
    s: &ReferenceScan<'_, '_>,
    menu: &MenuMetadata,
    seed: &ContributionMetadata,
) -> Result<Metadata, String> {
    let (base, _, _) = s.pdata.ok_or_else(|| fail("current UI requires PE64"))?;
    base.checked_add(0x15000000)
        .ok_or_else(|| fail("current UI address overflow"))?;
    let at = |rva| base + rva;
    if x86::Abi::of(s) != x86::Abi::Win64
        || s.pointer_width != 8
        || menu.build != at(MENU)
        || menu.item_bytes != 0x220
        || menu.context_bytes != 0x40
        || menu.owned_context_drop != at(0x86b0)
        || seed.action.props_offset != 0x20
        || seed.action.props_bytes != 0x1f0
        || seed.action.action_tag != 2
        || seed.action.handler_tag_offset != 8
        || seed.action.handler_offset != 0x10
        || seed.action.props_new != at(0xa0c6b23)
        || seed.action.with_id != at(0x8b5f315)
        || seed.selected.owner_offset != 0x80
        || seed.selected.input_id_offset != 0x98
        || seed.selected.message_bytes != MESSAGE_BYTES
        || seed.selected.message_id_offset != 0x1e8
        || seed.selected.channel_id_offset != 0x1f0
        || seed.selected.message_clone != at(MESSAGE_CLONE)
        || seed.selected.message_drop != at(MESSAGE_DROP)
        || seed.selected.owner_drop != at(OWNER_DROP)
        || seed.ui.context_app_offset != 0
        || seed.ui.fn_slot != 0x28
        || seed.ui.update_entity != at(APP_UPDATE)
    {
        return Err(fail("current UI menu, Message or entity ABI changed"));
    }

    for &(rva, bytes, unwind, digest) in WITNESSES {
        let start = at(rva);
        let matches = s.is_code(start)
            && if unwind {
                pinned(s, start, bytes, digest).is_some()
            } else {
                s.read(start, bytes)
                    .is_some_and(|body| sha256(body) == digest)
            };
        if !matches {
            return Err(fail(&format!("current UI body changed at RVA {rva:#x}")));
        }
    }

    let branching = [
        (0x1493d704, REPLY_TAG, 0x6242417),
        (0x1493b12c, REPLY_TAG, 0x6054518),
        (0x14939664, 0, 0x5f29fc7),
    ];
    if !branching.into_iter().all(|(table, index, target)| {
        let table = at(table);
        s.read_u32(table + index * 4)
            .and_then(|offset| table.checked_add_signed(offset as i32 as isize))
            == Some(at(target))
    }) || s.read(at(0x14922db9), 5) != Some(b"reply")
    {
        return Err(fail("current UI Reply descriptor or mode changed"));
    }

    // The descriptor reads the selected ID from the builder environment,
    // moves two retained weak entities and that ID into its Rc capture, and
    // returns the same 0x220-byte Item with the native `reply` ID.
    let native_calls = [
        (MENU, 0x60f13ce, 0x6527edd),
        (0x6527edd, 0x6527f49, DESCRIPTOR),
        (DESCRIPTOR, 0x6242447, 0x5f00ded),
        (DESCRIPTOR, 0x6242afb, 0x6054468),
        (DESCRIPTOR, 0x6242b13, 0x8b5f315),
        (0x5f00ded, 0x5f00e4f, 0x6563e70),
        (0x5f00ded, 0x5f00e9c, 0x633e1a0),
        (0x633e1a0, 0x633e1cb, 0xa0c6b23),
        (0x633e1a0, 0x633e1d8, 0x23928bb),
        (CALLBACK, 0x63c85ee, 0x5e4dbd0),
        (0x6435ab0, 0x6435ad0, 0x5e4dbd0),
        (0x6435ab0, 0x6435aed, 0x86b0),
        (0x5e4dbd0, 0x5e4dc04, 0xb92fe40),
        (0x5e4dbd0, 0x5e4dcaa, APP_UPDATE),
        (0x5e4dbd0, 0x5e4dcba, 0x773b),
        (UPDATE_CLOSURE, 0x5f9caa4, 0xb8f97a0),
        (UPDATE_CLOSURE, 0x5f9cad2, DISPATCHER),
        (UPDATE_CLOSURE, 0x5f9cadc, 0x1884bd0),
        (DISPATCHER, ORDINARY_CALL, TUPLE_TARGET),
        (TUPLE_TARGET, 0x6172b66, SERVICE_LOOKUP),
        (DISPATCHER, SNAPSHOT_CALL, SNAPSHOT_ENTRY),
        (DISPATCHER, 0x5f2a00f, MESSAGE_DROP),
        (SNAPSHOT_ENTRY, 0x6070876, MESSAGE_CLONE),
        (OWNER_DROP, 0x5e93a99, MESSAGE_DROP),
        (0x61c1446, 0x61c1495, SNAPSHOT_ENTRY),
        (0x61c1446, 0x61c14a9, MESSAGE_DROP),
    ];
    if native_calls
        .iter()
        .any(|&(caller, site, target)| call(s, at(caller), site - caller) != Some(at(target)))
    {
        return Err(fail("current UI call ownership changed"));
    }

    let tables: [(usize, &[usize]); 2] = [
        (
            CALLBACK_TABLE,
            &[
                at(0x2d6adb0),
                0x48,
                8,
                at(0x6435ab0),
                at(CALLBACK),
                at(CALLBACK),
            ],
        ),
        (0x149109d0, &[0, 0x18, 8, at(0x6048390), at(UPDATE_CLOSURE)]),
    ];
    if !tables.into_iter().all(|(table, expected)| {
        expected
            .iter()
            .enumerate()
            .all(|(i, &v)| s.read_usize(at(table) + i * 8) == Some(v))
    }) {
        return Err(fail("current UI closure ownership changed"));
    }
    let pane = b"discord_desktop_chat::chat::pane::ChatPaneView";
    let list_model = b"discord_desktop_shared::binding::ListModel";
    let type_ids = [
        (0x14368b60, CHAT_PANE_TYPE),
        (0x148f7870, [0x7e4f090f1aff92da, 0x26da34510e178b5a]),
        (0x14942748, [0xa9c6d444a54c4ca2, 0x591882575f8aef45]),
        (0x1493e340, [0xa9c6d444a54c4ca2, 0x591882575f8aef45]),
    ];
    if s.read(at(0x148ff3a8), pane.len()) != Some(pane)
        || s.read(at(0x148fe114), list_model.len()) != Some(list_model)
        || !type_ids.into_iter().all(|(rva, [lo, hi])| {
            s.read_usize(at(rva)) == Some(lo as usize)
                && s.read_usize(at(rva) + 8) == Some(hi as usize)
        })
        || s.read(at(SERVICE_CALL), 2) != Some(b"\xff\x15")
    {
        return Err(fail("current UI pane type or indirect Reply changed"));
    }

    // Publish only the entries reached by the verified menu and action bodies.
    // The tuple wrapper obtains the native Reply service from the typed App at
    // call time, then forwards the six original values through native dispatch.
    let callback_vtable = at(CALLBACK_TABLE);
    let callback = s
        .read_usize(callback_vtable + 40)
        .ok_or_else(|| fail("current Reply callback disappeared"))?;
    let update_helper =
        call(s, callback, 0xe).ok_or_else(|| fail("current Reply update helper disappeared"))?;
    let update_closure = s
        .read_usize(at(0x149109d0) + 32)
        .ok_or_else(|| fail("current Reply update closure disappeared"))?;
    let edge = |from, offset| {
        call(s, from, offset).ok_or_else(|| fail("current Reply call edge disappeared"))
    };
    let dispatcher = edge(update_closure, 0xa2)?;
    let (tuple, snapshot) = reply_calls(s, dispatcher, seed)?;
    let context = TypedContext {
        upgrade: edge(update_helper, 0x34)?,
        strong_drop: edge(update_helper, 0xea)?,
        weak_clone: edge(update_closure, 0x74)?,
        weak_drop: edge(update_closure, 0xac)?,
        update: seed.ui.update_entity,
        weak_pointer: 8,
    };
    Ok(Metadata {
        abi: ReplyAbi::Tuple,
        ordinary_reply: tuple,
        callback,
        callback_vtable,
        action_dispatcher: edge(edge(menu.build, 0x944)?, 0x6c)?,
        update_helper,
        update_closure,
        chat_pane_type: CHAT_PANE_TYPE,
        context,
        modifier: update_closure,
        dispatcher,
        explicit_service_getter: edge(tuple.target, 0x32)?,
        snapshot,
        facts: facts_layout(s, seed)?,
    })
}

fn reply_calls(
    s: &ReferenceScan<'_, '_>,
    dispatcher: usize,
    seed: &ContributionMetadata,
) -> Result<(OrdinaryReply, Snapshot), String> {
    // Reply mode loads App through Context, then passes output, View, ID and
    // App. The two native callers test tag 2 before releasing a present owner.
    let ordinary_call = dispatcher + (ORDINARY_CALL - DISPATCHER);
    let tuple_target = call(s, dispatcher, ORDINARY_CALL - DISPATCHER)
        .ok_or_else(|| fail("current Reply tuple missing"))?;
    let entry = call(s, dispatcher, SNAPSHOT_CALL - DISPATCHER)
        .ok_or_else(|| fail("current Reply snapshot missing"))?;
    let clone = call(s, entry, 0xb3).ok_or_else(|| fail("current Reply clone missing"))?;
    let drop = call(s, dispatcher, 0xb7).ok_or_else(|| fail("current Reply drop missing"))?;
    if clone != seed.selected.message_clone || drop != seed.selected.message_drop {
        return Err(fail("current Reply and menu Message ownership disagree"));
    }
    let cloned = body(s, clone, 0x3000)?;
    sequence(
        &cloned,
        &["mov rax,[rdx+1D0h]", "lock inc qword ptr [rax]", "@jle"],
        "current Reply clone retains author Arc allocation",
    )?;
    need(
        &cloned,
        &["mov [rsi+1D0h],rax"],
        "current Reply clone writes the owned author Arc",
    )?;
    let lines = body(s, entry, 0x100)?;
    let id_match = sequence(
        &lines,
        &["mov r8,[rax+rcx]", "cmp [r8+808h],rdi", "@je"],
        "current Reply rendered Message ID comparison",
    )?;
    Ok((
        OrdinaryReply {
            call: ordinary_call,
            target: tuple_target,
            window_shift: 0x43ca,
        },
        Snapshot {
            abi: SnapshotAbi::ViewApp,
            getter: entry,
            entry,
            clone,
            drop,
            bytes: seed.selected.message_bytes,
            align: 16,
            none_tag: 2,
            id_match_witness: lines[id_match + 1].addr,
        },
    ))
}

#[test]
#[ignore = "requires explicit EMBERCORD_OFFLINE_PHOENIX public 2.0.101989 executable"]
fn current_reply_ui_proves_the_new_types_offline() {
    let path =
        std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit immutable public executable");
    let bytes = std::fs::read(&path).unwrap();
    let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
    let scan = ReferenceScan::new(file.image());
    let menu = crate::context_menu_official_locators::locate_scanned(&scan).unwrap();
    let seed =
        crate::context_menu_official_locators::locate_contribution_scanned(&scan, &menu).unwrap();
    let evidence = super::locate_scanned(&scan, &menu, &seed).unwrap();

    let base = scan.pdata.unwrap().0;
    assert_eq!(evidence.abi, ReplyAbi::Tuple);
    assert_eq!(evidence.snapshot.abi, SnapshotAbi::ViewApp);
    assert_eq!(evidence.callback - base, 0x63c85e0);
    assert_eq!(evidence.update_closure - base, 0x5f9ca30);
    assert_eq!(
        evidence.chat_pane_type,
        [0x937a9962871a7551, 0xc3598759dffd884c]
    );
    assert_eq!(evidence.context.update, seed.ui.update_entity);
    assert_eq!(evidence.context.weak_pointer, 8);
    assert_eq!(evidence.context.upgrade - base, 0xb92fe40);
    assert_eq!(evidence.context.strong_drop - base, 0x773b);
    assert_eq!(evidence.context.weak_clone - base, 0xb8f97a0);
    assert_eq!(evidence.context.weak_drop - base, 0x1884bd0);
    assert_eq!(evidence.ordinary_reply.window_shift, 0x43ca);
    assert_eq!(evidence.ordinary_reply.call - base, 0x5f2a42b);
    assert_eq!(evidence.ordinary_reply.target - base, 0x6172b34);
    assert_eq!(evidence.explicit_service_getter - base, 0x5eea07d);
    assert_eq!(evidence.snapshot.getter, evidence.snapshot.entry);
    assert_eq!(evidence.snapshot.entry - base, 0x60707c3);
    assert_eq!(evidence.snapshot.id_match_witness - base, 0x6070842);
    assert_eq!(evidence.snapshot.clone, seed.selected.message_clone);
    assert_eq!(evidence.snapshot.drop, seed.selected.message_drop);
    assert_eq!(evidence.facts.author_owner, 0x1d0);
    assert_eq!(evidence.facts.author_id, 0x38);
    let delete = super::locate_delete(&scan, &evidence).unwrap();
    assert_eq!(delete.abi, DeleteAbi::Tuple);
    assert_eq!(delete.getter, evidence.explicit_service_getter);
    assert_eq!(delete.wrapper - base, 0x6172bc8);
    assert_eq!(delete.entry - base, 0x6573a80);
    let mut invalid_reply = evidence;
    invalid_reply.explicit_service_getter = evidence.ordinary_reply.target;
    assert!(super::locate_delete(&scan, &invalid_reply).is_err());

    let mut invalid = seed.clone();
    invalid.selected.message_drop = invalid.selected.message_clone;
    assert!(super::locate_scanned(&scan, &menu, &invalid).is_err());
}
