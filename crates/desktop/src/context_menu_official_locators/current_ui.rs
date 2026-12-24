//! Immutable Action2 UI proof for the signed Phoenix 2.0.101989 menu path.
use super::*;

const BUILDER: usize = 0x60f0a8a;
const OPEN_WRAPPED_VEC: usize = 0x63c3f60;
const OPEN_DIRECT_VEC: usize = 0x8c92160;
const SELECT: usize = 0x8c92920;
const CONVERT: usize = 0x8d4bd06;
const HANDLER_CLONE: usize = 0x14f4bbb;
const REGISTER: usize = 0x8d00293;
const PUBLISH: usize = 0x8c1d831;
const CLONE_SELECTED: usize = 0x8d02b6e;
const DEFER_CAPTURE: usize = 0x8b91ef6;
const DEFER_TABLE: usize = 0x17239260;
const DEFER_DROP: usize = 0x8bc55e0;
const DEFER_ONCE: usize = 0x8ce2260;
const WINDOW_UPDATE: usize = 0xb928040;
const WINDOW_CLOSURE: usize = 0x8c875a0;
const INVOKE_HANDLER: usize = 0x8ac9a0c;
const UPDATE_ENTITY: usize = 0xb927da0;
const UPDATE_CALL: usize = 0x894f820;
const NATIVE_TABLE: usize = 0x14953860;
const NATIVE_CALLBACK: usize = 0x63c8c20;
const NATIVE_DROP: usize = 0x62fed80;
const WORKSPACE_MENU: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-workspace/src\\menu.rs";

// Whole instruction bodies pin the reviewed argument flow, branches and
// relative calls. Short leaf entries pin the complete body without pdata.
// The jump tables and absolute vtable entries are validated separately.
#[rustfmt::skip]
const WITNESSES: &[(usize, usize, bool, &str)] = &[
    // Native Item iteration, callback map transfer and destruction of the original Vec.
    (OPEN_WRAPPED_VEC, 0x2ae, true, "8196df084f6a3865e803f87202f6defcf30710e4a9f522ff41f5eb9404eb6a4c"), // opener with a Vec drop wrapper
    (OPEN_DIRECT_VEC, 0x2ae, true, "42e5f22c0a2eb4ba160f94c8b530b1c692726cd0cb694827297a5434848f15c4"), // opener with a direct Vec drop
    (0x8d4bd06, 0xd29, true, "6b969dab65f130a4f0da526c527d8c3329e379a50bd7e634f1c7ad9d667dbcc3"), // converter
    (0x8cc25c5, 0x1c7, true, "219c24abcc73cec0ee744466d38ba0a883a15421fd57a43802e65c675c0e69af"), // visual
    (0x14f4bbb, 0x3b, false, "d1908764019fd69108b9da3f6fd70ed4ec4a5ae4425ccc288067358fc7b7d426"), // handler clone
    (0x8d00293, 0x2a1, true, "a2cb7ee62d76bae5c8f3d8bd8bb23b6bc75f1075302a71c850cb9da7b1e25d53"), // register
    (0x8c1d831, 0x213, true, "84b22477428d117ca7220b2db4abc11515a70d3dbbe59b9e64a2d06a557296d3"), // publish
    (0x8da7303, 0x36, true, "e50117c56b6fb8ad7d08b11ff094c97c9bba308e43be08241c1c1219a3235f81"), // publish map drop
    (0x8d2a8ea, 0x33, true, "c644322c4282000a7bf6f3bca6ac22586f020d2ed108d5474ded16b1a06793c6"), // drop remaining map values
    (0x6866bd4, 0x42, true, "7c936187a14f4c4f46426980846880a4021c4343493a75b46e37f75e67c52b05"), // mapped value drop
    (0x194540, 0x20, false, "a869d006a338ea8193c9c12dfc79ab7ed294718a5e78aaf581736ee42dd50a42"), // map owner drop
    (0x36ce70, 0x2a, true, "feb701619132c2bf6233e2e2913968231ab3c0a8e11fe7c9fe46e298fbd324c0"), // wrapped Vec drop
    (0x88a16a0, 0x40, true, "f0b7a0f01b6eac07d77fb7db348401de3f8f7c59aebc46d26771f0df973973a8"), // direct Vec drop
    (0x8db95a1, 0x10, false, "489645cd5c5cdfe7dc7424f5e92f933786692555f604f03c62512f5aa91e3589"), // slice wrapper
    (0x8bd9ba2, 0x4d, true, "d502e15ff1bc4468e45a3a08c0e123e3c939353a774de728aceec1790ff180a4"), // slice drop
    (0x8bc0ef5, 0xc4, true, "a2a487bec780e94ec8c39d4ef5917582530e51cd6e3647abb5f6a98e7b0f3daa"), // item drop
    (0x8adab00, 0x10, false, "0f5817dd805ca5ef6ac9e34a7cf479fd2b26c7c0c663228a05fac6670cdfb1c5"), // vec free

    // Callback selection, owned queue capture and matching destruction.
    (0x8c92920, 0x2bc, true, "9b527490acd9255f85406365a166833c6d5aaec1c5226171831119a2086c4382"), // select
    (0x8d02b6e, 0x5f, true, "84b1cd9972e5e827c2f5d2d9454a59e97ffe177bcf758b89ec974e38355183e6"), // selection clone
    (0xa094897, 0x1a, true, "763797f0e07a5f1018e57a800399c451786ae0295f5ecc53f2907ceae92f0deb"), // consume selected owner
    (0x8b91ef6, 0x78, true, "e07621ce88eb9991d3f6b4a6a6e35f934eb03b2513228189dd44c3e8a55d7b50"), // capture
    (0xcfcc9c0, 0x117, true, "5f9bc424a56ec9dfee4f6b0e958032e5ce6e5f8a8ecd6f9e9b98a64732b73197"), // queue
    (0xb920e30, 0x102, true, "1b991d3175fc6b85eb5c6a7f9616b64648b74ad25d54cfdcaf9e29c79eba7097"), // commit queue record
    (0x8bc55e0, 0x86, true, "d75b8fdaf05e34a979ef7e7ccce7389dc51754e37a193e7dda28982c44f918f9"), // queue drop
    (0x1efec9, 0x26, false, "1a58484a8e31a2d6ece0d0273f49bdb9dc16b41449ea9cfbff54f06250710299"), // handler tagged drop
    (0xa7226e0, 0x92, true, "328dcf7d02ef0f11080ca7d7dd7e41a97971ca0d5a9edcfe66b4b8809c1b367e"), // other capture owner drop
    (0x8ce2260, 0xbb, true, "a6659ad76245e75ab726eaa3ca1bb59c750244d4e26877783be11856875be9b8"), // queue once

    // Borrowed Window/Context, typed entity update and native Fn dispatch.
    (0x8c2661c, 0x7d, true, "594e18f765d3f7fa20e78974c09e214664410f0ba07518f5acc6c4c1ebde64a6"), // window wrapper
    (0xb928040, 0x8a9, true, "789317ec2365d284141d5160c458bb97ba7e0f609acdb543e9e6a9a9de285680"), // window update
    (0x8cd4c50, 0x1a, true, "758ba63369910d44637e620d7bda8682f33832ab25fe8ed3ebe3d7de5afa40ec"), // window once
    (0x8c875a0, 0x1a3, true, "66a4a9800b378c53fff75aba86973b8d13e022eb318003fabc76a4a84cb31ec4"), // window call
    (0x8ac9a0c, 0x65, true, "58f8f40e4738c47104087b098fba06333a46c2adf407febef41d3296ce189c50"), // invoke
    (0x77fb0, 0xd, false, "fddff5d61b8ce886dc5b21c006d0ce109db4bd255ba6d4fa2990739859c08e0b"), // rc drop
    (0x15076b, 0x5a, true, "df0ace3214b0733c9c6a2ad47c30ae9a6eb0a5d396e11c9c7d0ec4fb18b70d04"), // rc drop last
    (0x8849144, 0xea, true, "12e2865d54499ca2f7856df4e25b1afd7a97278a825d00f0aaa1946d05e04d64"), // update wrapper
    (0xb927da0, 0x1f3, true, "d472da9cc195592741ccf7fa2e954ae4bdf59ea3d6cfd9c45747cb4c236f1ef9"), // update entity
    (0xcfd10d0, 0xdd, true, "1f7c3c628f6e15e089c3162cc751dec246191949d3d05eabc8988b6b5ab998dd"), // dispatch
    (0x89b4760, 0x5, false, "1bdbeb60f9e34a2c94082691edf7f8916a43a297a1af92a4aa0629637db60b1b"), // entity once
    (0x894f820, 0x101, true, "723fdff38deb86193d2714759c2ac6e2dc7505823265ddc7c7d364ee4c2612b2"), // entity call
    (0xb8f97a0, 0x2a, false, "e51e35d5360865f03b53e9dd7dd6073546420c7550244574a2ff8fce4fa6c81b"), // weak clone
    (0x1884bd0, 0x21, false, "ecc209288c0ddb1d653edffe8c0ebe33bd2cd73741fcdb00e2dcca8d80d9ef91"), // weak drop
    (0x63c8c20, 0x30, true, "25c6378bd075fbe7dd3f9bc193be7fb75fccce945e2de4ef5374b67af8cdfec2"), // native callback
    (0x5e50a7a, 0x137, true, "4821c9422e224fdc85e31d626bcbaaa7a7bf004135cbee63805c3a45e57f8b65"), // native context app
    (0x62fed80, 0x2e, true, "a324659d8dc3a6a374e9f013b36a0e9993710ed61178733d739216a9ea321761"), // native drop
    (0x6436920, 0x4c, true, "df5c48bc8c1d49b312a2c01f0c921d7addecf4a75eea85437c179037f4830264"), // native once
];

// Phoenix 2.0.102170 keeps every body size, call offset and jump table of
// 2.0.101989 at the same RVAs. Only relocated bodies differ. The moved queue,
// dispatch, closure vtables and Locations are derived from the pinned code.
#[rustfmt::skip]
const WITNESSES_102170: &[(usize, usize, bool, &str)] = &[
    (OPEN_WRAPPED_VEC, 0x2ae, true, "92bcd8d4a61174585daf02ee3fe31b03aaf460c1a709a812bf11f55a0dee0e8d"), // opener with a Vec drop wrapper
    (OPEN_DIRECT_VEC, 0x2ae, true, "938fda8df530581aeb9ab6efa9f4913ed37f85b8d91677705ddf442861e751ca"), // opener with a direct Vec drop
    (0x8d4bd06, 0xd29, true, "77d8479c9dffd282636abf4ebfd2c1fb30f4f7ab126bcae55454aee27053c05e"), // converter
    (0x8cc25c5, 0x1c7, true, "43b310ee1d046afcf24687e9d25d1a788ff7fb744eb49ab2b3cf05c0f4a3bd62"), // visual
    (0x14f4bbb, 0x3b, false, "d1908764019fd69108b9da3f6fd70ed4ec4a5ae4425ccc288067358fc7b7d426"), // handler clone
    (0x8d00293, 0x2a1, true, "4cfc421c3a19e1a9aa67e07f0df9d1f8da039dfcb310357f7b5c149af19cf698"), // register
    (0x8c1d831, 0x213, true, "5613aa7da4f946c1847a81bfbd33f7dc2947677044389a82651142f2bc63f911"), // publish
    (0x8da7303, 0x36, true, "e50117c56b6fb8ad7d08b11ff094c97c9bba308e43be08241c1c1219a3235f81"), // publish map drop
    (0x8d2a8ea, 0x33, true, "c644322c4282000a7bf6f3bca6ac22586f020d2ed108d5474ded16b1a06793c6"), // drop remaining map values
    (0x6866bd4, 0x42, true, "7c936187a14f4c4f46426980846880a4021c4343493a75b46e37f75e67c52b05"), // mapped value drop
    (0x194540, 0x20, false, "a869d006a338ea8193c9c12dfc79ab7ed294718a5e78aaf581736ee42dd50a42"), // map owner drop
    (0x36ce70, 0x2a, true, "feb701619132c2bf6233e2e2913968231ab3c0a8e11fe7c9fe46e298fbd324c0"), // wrapped Vec drop
    (0x88a16a0, 0x40, true, "f0b7a0f01b6eac07d77fb7db348401de3f8f7c59aebc46d26771f0df973973a8"), // direct Vec drop
    (0x8db95a1, 0x10, false, "489645cd5c5cdfe7dc7424f5e92f933786692555f604f03c62512f5aa91e3589"), // slice wrapper
    (0x8bd9ba2, 0x4d, true, "d502e15ff1bc4468e45a3a08c0e123e3c939353a774de728aceec1790ff180a4"), // slice drop
    (0x8bc0ef5, 0xc4, true, "2ca21a7eebae077afa63fd97873f407cb7eff830252dc87ba0f0cc6a36b403c4"), // item drop
    (0x8adab00, 0x10, false, "0f5817dd805ca5ef6ac9e34a7cf479fd2b26c7c0c663228a05fac6670cdfb1c5"), // vec free
    (0x8c92920, 0x2bc, true, "3d0f22b367fc0482c033e86ac5ecd0f843efd4211bb795f853af79179bcd7478"), // select
    (0x8d02b6e, 0x5f, true, "84b1cd9972e5e827c2f5d2d9454a59e97ffe177bcf758b89ec974e38355183e6"), // selection clone
    (0xa094897, 0x1a, true, "763797f0e07a5f1018e57a800399c451786ae0295f5ecc53f2907ceae92f0deb"), // consume selected owner
    (0x8b91ef6, 0x78, true, "0568dd6a2c0ac76feff6ff110f090fa08b1a8cc7a11227cbcc1edd2b978430d7"), // capture
    (0xb920e30, 0x102, true, "1b991d3175fc6b85eb5c6a7f9616b64648b74ad25d54cfdcaf9e29c79eba7097"), // commit queue record
    (0x8bc55e0, 0x86, true, "d75b8fdaf05e34a979ef7e7ccce7389dc51754e37a193e7dda28982c44f918f9"), // queue drop
    (0x1efec9, 0x26, false, "1a58484a8e31a2d6ece0d0273f49bdb9dc16b41449ea9cfbff54f06250710299"), // handler tagged drop
    (0xa7226e0, 0x92, true, "4ce9c6db0448791e779bdb0187cfb53deb2d425c6dabbbd06352eb296e6e857f"), // other capture owner drop
    (0x8ce2260, 0xbb, true, "73d96387e64e421316c6af499972c99028eaf0afbb2870b97b904e0f62e6ab98"), // queue once
    (0x8c2661c, 0x7d, true, "2280c4eb9b114a29b09e2ec248480b6af64fe502b4bc67937bfd3d6297f26a62"), // window wrapper
    (0xb928040, 0x8a9, true, "d958c03611854cd20959b64d1fe797ccf7d0d15ee5eea8b79852ada38930d439"), // window update
    (0x8cd4c50, 0x1a, true, "758ba63369910d44637e620d7bda8682f33832ab25fe8ed3ebe3d7de5afa40ec"), // window once
    (0x8c875a0, 0x1a3, true, "aab09d2eb6f07b7cc277b588fdfa4b826ef870a2449d7905d959b2b0412d64d0"), // window call
    (0x8ac9a0c, 0x65, true, "58f8f40e4738c47104087b098fba06333a46c2adf407febef41d3296ce189c50"), // invoke
    (0x77fb0, 0xd, false, "fddff5d61b8ce886dc5b21c006d0ce109db4bd255ba6d4fa2990739859c08e0b"), // rc drop
    (0x15076b, 0x5a, true, "af237dd34a564dce2b3dd2feb57d6fa5de17c45290227cd256650f016e420cc7"), // rc drop last
    (0x8849144, 0xea, true, "d430d3a29a041c81ee473b9b83f2c20e3cd46fb5b392c9e6a328234d778a600c"), // update wrapper
    (0xb927da0, 0x1f3, true, "733a50704e7bcd24918ea37d78e742281eca4afc93a70643e8293e76174f4c13"), // update entity
    (0x89b4760, 0x5, false, "1bdbeb60f9e34a2c94082691edf7f8916a43a297a1af92a4aa0629637db60b1b"), // entity once
    (0x894f820, 0x101, true, "506ade6b41a2801ae34dedcaf5dd938676ab63aec492bd9c765f1131102d46c3"), // entity call
    (0xb8f97a0, 0x2a, false, "e51e35d5360865f03b53e9dd7dd6073546420c7550244574a2ff8fce4fa6c81b"), // weak clone
    (0x1884bd0, 0x21, false, "ecc209288c0ddb1d653edffe8c0ebe33bd2cd73741fcdb00e2dcca8d80d9ef91"), // weak drop
    (0x63c8c20, 0x30, true, "50262aedea3f911411b475c233cdbf889b51079ff512bf9aaccd24a33d163c6a"), // native callback
    (0x5e50a7a, 0x137, true, "37d7d98a2492d362bbc57d5787f49de7a2fde88e2e5a7478922727125afae0bb"), // native context app
    (0x62fed80, 0x2e, true, "a324659d8dc3a6a374e9f013b36a0e9993710ed61178733d739216a9ea321761"), // native drop
    (0x6436920, 0x4c, true, "01c148a9f67b3470827069573416225043230e444556fe6b55ec68deffe2d31c"), // native once
];
const BUILDER_102170: &str = "1cbe0a620ba01458520eb2c2b7ded6cfce6379fe6cb8dabd0ec7e02c68c47985";
const QUEUE_102170: &str = "fa718ee9eacd1d8b45adbe9ad89606fc86111d213fec63a65f78a6e19dfc03d5";
const DISPATCH_102170: &str = "2fb9b917eccee552c28f604b73e0740dcaa7f34d5fd99d18931490fd16724d6f";
const WINDOW_WRAPPER: usize = 0x8c2661c;
const UPDATE_WRAPPER: usize = 0x8849144;

/// Closure vtables, native table and Workspace Locations used below.
struct Moved {
    defer_table: usize,
    window_table: usize,
    entity_table: usize,
    native_table: usize,
    locations: [usize; 3],
}

fn operand(s: &ReferenceScan<'_, '_>, site: usize, len: usize, mnemonic: &str) -> Option<usize> {
    let line = x86::disasm(s.read(site, len)?, site, 1).pop()?;
    line.target
        .filter(|_| line.len == len && line.text.starts_with(mnemonic))
}

fn whole(s: &ReferenceScan<'_, '_>, start: usize, bytes: usize, unwind: bool, digest: &str) -> bool {
    s.is_code(start)
        && (!unwind || s.function_bounds(start) == Some((start, start + bytes)))
        && s.read(start, bytes)
            .is_some_and(|body| embercord_core::install::sha256(body) == digest)
}

// Every source instruction sits inside a body pinned by WITNESSES_102170, so
// its relative operand is fixed by that digest. The moved callees are then
// pinned whole, and the caller checks the vtables and Locations as before.
fn moved_102170(
    s: &ReferenceScan<'_, '_>,
    at: impl Fn(usize) -> usize,
    action: &Action2,
) -> Option<(Moved, [(usize, usize, &'static str); 2])> {
    let queue = operand(s, at(DEFER_CAPTURE) + 0x5d, 5, "jmp ")?;
    let dispatch = operand(s, at(UPDATE_ENTITY) + 0x7e, 5, "call ")?;
    let moved = Moved {
        defer_table: operand(s, at(DEFER_CAPTURE) + 0x48, 7, "lea r8,")?,
        window_table: operand(s, at(WINDOW_WRAPPER) + 0x49, 7, "lea rdx,")?,
        entity_table: operand(s, at(UPDATE_WRAPPER) + 0x77, 7, "lea rax,")?,
        native_table: operand(s, action.core + 0x60, 7, "lea ")
            .filter(|&table| table == action.native_callback_vtable)?,
        locations: [
            operand(s, at(OPEN_WRAPPED_VEC) + 0x2a0, 7, "lea rcx,")?,
            operand(s, at(OPEN_DIRECT_VEC) + 0x2a0, 7, "lea rcx,")?,
            operand(s, at(SELECT) + 0x2ae, 7, "lea rcx,")?,
        ],
    };
    Some((moved, [(queue, 0x117, QUEUE_102170), (dispatch, 0xdd, DISPATCH_102170)]))
}

pub(super) fn locate(
    s: &ReferenceScan<'_, '_>,
    m: &Metadata,
    action: &Action2,
) -> Result<Action2Ui, String> {
    let (base, _, _) = s
        .pdata
        .ok_or_else(|| fail("current Action2 requires PE64"))?;
    base.checked_add(0x17300000)
        .ok_or_else(|| fail("current Action2 addresses overflow"))?;
    let at = |rva| base + rva;
    // The builder is already pinned by its owner. Its digest names the build.
    let newer = whole(s, m.build, 0x3027, true, BUILDER_102170);
    let moved = if newer {
        let (moved, pins) = moved_102170(s, at, action)
            .ok_or_else(|| fail("current Action2 moved owners changed"))?;
        if !pins
            .iter()
            .all(|&(start, bytes, digest)| whole(s, start, bytes, true, digest))
        {
            return Err(fail("current Action2 moved queue or dispatch changed"));
        }
        moved
    } else {
        Moved {
            defer_table: at(DEFER_TABLE),
            window_table: at(0x17238318),
            entity_table: at(0x172011b8),
            native_table: at(NATIVE_TABLE),
            locations: [at(0x1495cca8), at(0x17244650), at(0x17244680)],
        }
    };
    if s.pointer_width != 8
        || m.build != at(BUILDER)
        || m.item_bytes != 0x220
        || action.props_offset != 0x20
        || action.props_bytes != 0x1f0
        || action.handler_tag_offset != 8
        || action.handler_offset != 0x10
        || action.action_tag != 2
        || action.vec_drop != at(0x88a16a0)
        || action.item_drop != at(0x8bc0ef5)
        || action.rc_drop != at(0x77fb0)
        || action.rc_drop_last != at(0x15076b)
        || action.native_callback_vtable != moved.native_table
        || action.native_callback != at(NATIVE_CALLBACK)
        || action.native_capture_drop != at(NATIVE_DROP)
    {
        return Err(fail("current Action2 layout or native ownership changed"));
    }

    let witnesses = if newer { WITNESSES_102170 } else { WITNESSES };
    for &(rva, bytes, unwind, digest) in witnesses {
        let start = at(rva);
        if !s.is_code(start)
            || (unwind && s.function_bounds(start) != Some((start, start + bytes)))
            || !s
                .read(start, bytes)
                .is_some_and(|body| embercord_core::install::sha256(body) == digest)
        {
            return Err(fail(&format!(
                "current Action2 body changed at RVA {rva:#x}"
            )));
        }
    }

    // Rust Location targets of the pinned openers and selector above.
    for (record, line, column) in [
        (moved.locations[0], 931, 30),
        (moved.locations[1], 931, 30),
        (moved.locations[2], 984, 27),
    ] {
        if s.read_usize(record)
            .and_then(|path| s.read(path, WORKSPACE_MENU.len()))
            != Some(WORKSPACE_MENU)
            || s.read_usize(record + 8) != Some(WORKSPACE_MENU.len())
            || s.read_u32(record + 16) != Some(line)
            || s.read_u32(record + 20) != Some(column)
        {
            return Err(fail("current Action2 Workspace source owners changed"));
        }
    }

    let convert = body(s, at(CONVERT), 0x1000)?;
    let item_drop = body(s, action.item_drop, 0x100)?;
    if switch_branch(s, &convert, 0)? != at(0x8d4c08a)
        || switch_branch(s, &item_drop, 0)? != at(0x8bc0f30)
    {
        return Err(fail("current Action2 variant ownership branch changed"));
    }

    // The converter owns the selected map value, separately retaining its
    // optional owner. Selection clones it, drops that owner after queuing,
    // and moves the tagged Rc into a 0x90-byte capture with its own destructor.
    let window_table = moved.window_table;
    let entity_table = moved.entity_table;
    let defer_table = moved.defer_table;
    let native_table = moved.native_table;
    let tables: [(usize, &[usize]); 4] = [
        (defer_table, &[at(DEFER_DROP), 0x90, 8, at(DEFER_ONCE)]),
        (
            window_table,
            &[0, 0x10, 8, at(0x8cd4c50), at(WINDOW_CLOSURE)],
        ),
        (entity_table, &[0, 0x18, 8, at(0x89b4760), at(UPDATE_CALL)]),
        (
            native_table,
            &[
                at(NATIVE_DROP),
                0x58,
                8,
                at(0x6436920),
                at(NATIVE_CALLBACK),
                at(NATIVE_CALLBACK),
            ],
        ),
    ];
    for (table, expected) in tables {
        if !expected
            .iter()
            .enumerate()
            .all(|(index, &value)| s.read_usize(table + index * 8) == Some(value))
        {
            return Err(fail("current Action2 closure vtable changed"));
        }
    }

    // The entity closure retains the temporary Context's weak entity.
    // It writes App into the first word, then invokes shared Fn with payload,
    // model, Window, and Context. The stock Fn also reads App at Context+0.
    Ok(Action2Ui {
        convert_items: at(CONVERT),
        handler_clone: at(HANDLER_CLONE),
        rc_clone: None,
        register_callback: at(REGISTER),
        publish_callbacks: at(PUBLISH),
        open_menus: vec![at(OPEN_WRAPPED_VEC), at(OPEN_DIRECT_VEC)],
        select_callback: at(SELECT),
        clone_selected: at(CLONE_SELECTED),
        defer_capture: at(DEFER_CAPTURE),
        defer_vtable: defer_table,
        defer_drop: at(DEFER_DROP),
        defer_once: at(DEFER_ONCE),
        window_update: at(WINDOW_UPDATE),
        window_closure_call: at(WINDOW_CLOSURE),
        invoke_handler: at(INVOKE_HANDLER),
        update_entity: at(UPDATE_ENTITY),
        update_call: at(UPDATE_CALL),
        fn_call_witness: at(0x894f8e2),
        fn_slot_witness: at(0x894f8c6),
        fn_slot: 0x28,
        context_app_offset: 0,
    })
}
