//! Signed Phoenix 2.0.101989 action and argument witnesses.
use super::{Binding, Prepared, Site};
use crate::{
    native_layout_read::{call, pinned},
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86;

type Body = (usize, usize, &'static str);

#[rustfmt::skip]
const RELATIONSHIP: &[Body] = &[
    (0x6c74f31, 0xa5, "05ecacf1110f3d3abb8c5f31d1b77c2c909edc497cbd1e4cfdbd36c0e48e0ab7"), // Friends label
    (0x6c74fd6, 0x23c, "71e779eb30dcd61f9e9e62d819c3fb866f1ad86ce25d63157dccac1cc494b289"), // Friends confirmation
    (0x6c51d80, 0x148, "0047136737a20ab8c6c6f0975edddf2bd60310d9b0fe77881064ddfbab7d9067"), // Friends callback
    (0xa11d1d3, 0x15e, "a284a37f23fa6d6f1356f3da5c41cf66b00623282178c55fdb85e62efac2a958"), // Remove Friend text
    (0x6338e5e, 0xad, "565a6363243410e996d6245adac802b0ea0372e2f7b68c6531760bc531f28654"), // profile menu confirmation
    (0x5ed14a1, 0x147, "ab1c35458093789e2dab8519b3c84edbc731ed0c4be381b039c96fcd77676e7f"), // profile menu handoff
    (0x6484a16, 0x86, "de27d8c1b9ecb1bc2c97d5fe92098c752abacb6630d3df32ce169600c92b88f0"), // profile capture copy
    (0x5f7ca00, 0xfe, "ddbc74a1e3675750f8fc5e5f2011808c9058f1c78afd1fbb1f444e160e0ee022"), // profile menu callback
    (0x8ecbf90, 0x777, "85131201af12809eb392a5a9e0cc469d2f621fff49d42076fb5522de41490a29"), // user menu confirmation
    (0x8ee2d30, 0xcf, "799e54507731b00f293cccb1898492a209c5fc8fffe42246b7a8217131e4cb7b"), // user menu callback
    (0x903f89e, 0x141, "48f9414e71f05f28cd14b8c76822ff7b9cc087dbf5b91463fe758286b010fe74"), // typed action construction
];

#[rustfmt::skip]
const GUILD: &[Body] = &[
    (0x3d13ceb, 0x24d, "8f57a3035eca5bd9938d60dd0f2312685da9da8e6ad62b9d7d2eb7893b118941"), // Leave Server confirmation
    (0x6d79bd8, 0x57e, "12100a845f663876b3f312d848d37c4f1a9934c1a3a3f1df00cd040259756cb4"), // server and hub dialog
    (0x3c73ba9, 0x76, "9fdbb0db6f363831ae096229ab4ee34819c366d1c2e907ffa8622b6ecf699adf"), // server capture copy
    (0x3d03030, 0x68, "929e49b91c678e57d97eb1a1401730447211d9bf5843154634a0fb2c48dd23c6"), // owned confirm callback
    (0x3cf6fc0, 0x4c, "633b9aabfa6c01dd2de1458a5ebc9cc2ec496f54488b1394c3a2407ed9d5f348"), // borrowed confirm callback
    (0x6d7a4ba, 0x291, "1a19015cdb0471e77c6fa0ea4583b427d44b20895f149087351a4ec2050e2a63"), // typed action construction
];

#[rustfmt::skip]
const GROUP: &[Body] = &[
    (0x2b8c900, 0xe5e, "d521dd6e1a9177e6d525bd2c47e5644f70f50dc833838a476b907aa8c77b462a"), // Group DM menu
    (0x29c5150, 0x7c, "9a16115f911673cf0d048c3d2a52030ca39cdf2ae3dd8b8fb57c347ce29bc3cc"), // Leave Group item
    (0x2a0a650, 0x3d, "327f8f12240bea1e459b9ff7f9d0b705575d0ebb788678beeb725cbb4ec6d412"), // item callback
    (0x2b8c740, 0x144, "e391303a46a6967bb76d4a00d851e8947220f227ec6d2315911c896037b306ce"), // channel forwarded to dialog
    (0x7543adb, 0x5bf, "b8555d7addc8a30bad5822ccdb6f0222c61744ac41db69242f21d3a11f2a71da"), // Group DM confirmation
    (0x752e9e0, 0x4ee, "8768437ed6024a4d6208ac1890209ed883ae56add2d47b304f7cc7e69c1204d8"), // confirm and cancel buttons
    (0x7537820, 0x2a, "56792fa14fe5405e80ec56d2b951612e0e6ccc06378931d054a5853da099d48e"), // owned button dispatcher
    (0x752f1b0, 0x2f6, "b68606626a8bff79ed4005ac4130f022777f58e18ce2c3b7e9534416f7ae098c"), // branches on button ID
    (0x11bffe38, 0x14a, "50b168e6e7f383463662d810b6b9220c8577b000a3e333e46fea70151dd9b8bc"), // typed action construction
    (0x63e66f0, 0xd9, "36927953af67e39722b6f54f7fee238279eaa35378e6e20b6d64c2c5591553a7"), // generic Leave Group action
    (0xa11cc92, 0x2e8, "74db64b1c6b5e7851ad766a5ca90015bf15c247b72c565dd92fb8c365f2e6e57"), // generic Leave Group confirmation
    (0xdef17b, 0x4f, "b676118ef3a41b512144929acb4fb20339b2dc6c0c894ba24be5ad1d99b0eef3"), // group ID capture
    (0xa086740, 0x230, "264a7dcd0f2e861072c4fa3158430ca5b5d530b74022d4c28ccced27f3cb1754"), // confirmed group callback
    (0xa1b86ea, 0x141, "67d000620641fc63406c8199ed6067d11c87162c51cd26d9c0b0aaee48039a67"), // typed action construction
];

#[rustfmt::skip]
const PENDING: &[Body] = &[
    (0x2a1cd49, 0x5420, "c634e66fb7eb77e78663e4e203d5a5278d94fc100ef87a2a1b42ffe9f01f3ac5"), // Friends widget Ignore and Cancel labels
    (0x2af6482, 0x10a7, "a1b63e9eeed610eb1a2ea4497459e71cbefac08226620e50f8ca73cbefa2692a"), // pending row callback registration
    (0x2af81b6, 0x30ae, "6b206fb545e8a5c821984e761052686bee4f1001227905def75f456356179a66"), // pending row Ignore registration
    (0x2ae6c89, 0xda, "f6bd6222858e6ceecb514cc50970ae2cff81060ca2aef48d973fb196ecdd04d5"), // pending callback capture
    (0x2ae6de6, 0xda, "f60ee07ea17350ee4a3bba6c6f458c03a6af91449a4bd10d811ea35659da5d93"), // pending callback capture
    (0x29b4860, 0xac, "d618c0b1474315ecdebf8eaa6ebde8213779c8f4e246fc0a8be7a0e1851e6923"), // pending callback
    (0x29b9703, 0xb2, "1047bf0b44f96739eba59ecb0b303faae27a72f9de85900fbefff82306681216"), // pending callback
    (0x2b61cf0, 0x55, "809205ae055904da322c845a92b7f07fa0dc81408019ceecaafec22c21b9d0a2"), // borrowed pending callback
    (0x2b768a0, 0x86, "8d50a58e3b0d94c33d7d0e8e5a9516a969dbd8bd1088e88ee4456a90fd568fc6"), // owned pending callback
    (0xa2cec95, 0xef, "789b6faab92813659dc7dee34345f0395cde47bbd754b7ef0d39de2dfad1108f"), // stock cancel_request entry
    (0xa1b9b03, 0x13b, "c5d8e306edc4b29b57b3c6a715cf122b1e783076d2c43fc887153b596ed36a9b"), // typed action construction
    (0xa30e079, 0xa1, "7c9c37865f7cbffce45e4c7c7b968cc3656f49dce885a95e911c012d8bd0cf6e"), // cancel_request action name
];

#[rustfmt::skip]
const CONFIRMATION: &[Body] = &[
    (0xa0edf56, 0xa8, "63c698ab2adff961abcf76574007718c666de083bad9540661d8ff99ad27fa26"),
    (0xa0ee028, 0x95, "75014edeac066f8244f5622dcd417dc6c3681b6693d52a4fa4eec1553e0cbf1b"),
    (0xa13aece, 0xed, "4896c33d50d698a7f2601c006f6dd395a547cb6581f9fb5701fd8e39f7939149"),
    (0xa13afbb, 0xda3, "694dd7862c7e998e8d2262dff4fdfb292daaa0839ce502ca3add81ff747468a1"),
];

fn binding(
    scan: &ReferenceScan<'_, '_>,
    base: usize,
    target: usize,
    callers: &[(usize, usize, Option<usize>)],
) -> Option<Binding> {
    let target = base + target;
    let sites = callers
        .iter()
        .map(|&(caller, offset, location)| {
            let caller = base + caller;
            let address = caller + offset;
            let bytes = scan.read(address, 5)?;
            (bytes[0] == 0xe8 && call(scan, caller, offset)? == target).then_some(Site {
                address,
                bytes: bytes.try_into().ok()?,
                location: location.map_or(0, |rva| base + rva),
            })
        })
        .collect::<Option<_>>()?;
    Some(Binding { target, sites })
}

pub(super) fn prepare(scan: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    let (base, _, _) = scan.pdata?;
    base.checked_add(0x174f_ab60)?;
    if scan.pointer_width != 8 || x86::Abi::of(scan) != x86::Abi::Win64 {
        return None;
    }

    // RVAs locate candidate bodies. Every body must match its full signed
    // image fingerprint and exact unwind bounds, and the relocated callback
    // tables, text, and original call edges must agree.
    for &(rva, bytes, digest) in [RELATIONSHIP, GUILD, GROUP, PENDING, CONFIRMATION]
        .into_iter()
        .flatten()
    {
        pinned(scan, base + rva, bytes, digest)?;
    }

    for (rva, text) in [
        (0x1701cde2, b"Remove FriendREMOVE_FRIEND".as_slice()),
        (0x174c7f80, b"REMOVE_FRIEND_TITLE"),
        (0x174c7ffd, b"REMOVE_FRIEND_CONFIRMATION"),
        (0x1702dc86, b"LEAVE_SERVER_TITLE"),
        (0x1702dcd0, b"LEAVE_SERVERLeave Server"),
        (0x1441eb40, b"Leave GroupLEAVE_GROUP_DM"),
        (0x170b4f4e, b"leave-group-dm-cancel"),
        (0x170b4f7c, b"leave-group-dm-confirm"),
        (0x170b2050, b"group-dm-confirm"),
        (0x170b2060, b"leave-group-dm-c"),
        (0x170b2070, b"-group-dm-cancel"),
        (0x174c7f08, b"LEAVE_GROUP_DMLeave Group"),
        (
            0x144099ba,
            b"IGNOREignoreCancel Friend RequestCANCEL_FRIEND_REQUEST",
        ),
        (0x1441b18a, b"IgnoreFRIEND_REQUEST_IGNORE"),
        (
            0x174ec548,
            b"discord_desktop_app_api::nav::friends::cancel_request::{{closure}}",
        ),
    ] {
        if scan.read(base + rva, text.len()) != Some(text) {
            return None;
        }
    }

    for (table, size, owned, borrowed) in [
        (0x1701cef8, 0x18, 0x6c53590, 0x6c51d80),
        (0x14908a90, 0x28, 0x6045d10, 0x5f7ca00),
        (0x1726c7c8, 0x18, 0x8ee2d30, 0x8ee2d30),
        (0x14637a88, 0x20, 0x3d03030, 0x3cf6fc0),
        (0x144040f0, 8, 0x2a15f30, 0x2a0a650),
        (0x170b6bf0, 0x20, 0x75377c0, 0x752e9e0),
        (0x170b6c20, 0x50, 0x7537820, 0x752f1b0),
        (0x174c7f50, 0x10, 0xa092980, 0xa086740),
        (0x14412300, 0x20, 0x2b768a0, 0x2b61cf0),
        (0x14412330, 0x20, 0x2b768a0, 0x2b61cf0),
    ] {
        let table = base + table;
        if scan.read_usize(table + 8)? != size
            || scan.read_usize(table + 16)? != 8
            || scan.read_usize(table + 24)? != base + owned
            || scan.read_usize(table + 32)? != base + borrowed
            || scan.read_usize(table + 40)? != base + borrowed
        {
            return None;
        }
    }

    for (caller, offset, callee) in [
        (0x6c74fd6, 0x129, 0x6c74f31),
        (0x6c74fd6, 0x210, 0xa13aece),
        (0x6338e5e, 0x51, 0xa11d1d3),
        (0x6338e5e, 0x9b, 0x5ed14a1),
        (0x5ed14a1, 0xa0, 0x6484a16),
        (0x5ed14a1, 0xdb, 0xa0ee028),
        (0x8ecbf90, 0x66e, 0xa11d1d3),
        (0x8ecbf90, 0x6cc, 0xa0edf56),
        (0x3d13ceb, 0x130, 0x6d79bd8),
        (0x3d13ceb, 0x18f, 0x3c73ba9),
        (0x3d13ceb, 0x1ca, 0xa0edf56),
        (0xa0edf56, 0x89, 0xa13afbb),
        (0xa0ee028, 0x83, 0xa13afbb),
        (0xa13aece, 0xd1, 0xa13afbb),
        (0x2b8c900, 0xb69, 0x29c5150),
        (0x2b8c740, 0x11e, 0x7543adb),
        (0x7537820, 0x16, 0x752f1b0),
        (0x63e66f0, 0x9d, 0xa11cc92),
        (0xa11cc92, 0x1cf, 0xdef17b),
        (0xa11cc92, 0x256, 0xa13afbb),
        (0x2af6482, 0xf29, 0x2ae6c89),
        (0x2af81b6, 0x2a17, 0x2ae6de6),
        (0xa2cec95, 0xbb, 0xa1b9b03),
        (0xa1b9b03, 0x82, 0xa30e079),
    ] {
        if call(scan, base + caller, offset)? != base + callee {
            return None;
        }
    }

    for (location, source_path) in [
        (0x14921728, 0x149216b0),
        (0x1701abc8, 0x1701ab4f),
        (0x172696c8, 0x17269650),
        (0x170b4fa0, 0x170b4a56),
        (0x174b1440, 0x174ab200),
        (0x174fab40, 0x174f39f0),
    ] {
        if scan.read_usize(base + location)? != base + source_path {
            return None;
        }
    }

    // Both confirmation presenter variants and the Friends-specific presenter
    // pass the committed relationship callback through the stock ask helper.
    // The target is copied into the fifth argument packet at +0x18.
    let relationship = binding(
        scan,
        base,
        0x903f89e,
        &[
            (0x5f7ca00, 0xcf, Some(0x14921728)),
            (0x6c51d80, 0x115, Some(0x1701abc8)),
            (0x8ee2d30, 0xa0, Some(0x172696c8)),
        ],
    )?;
    // The confirmed server operation passes the captured guild in R9. The
    // stock App is argument seven in both callback variants.
    let guild = binding(
        scan,
        base,
        0x6d7a4ba,
        &[(0x3cf6fc0, 0x3d, None), (0x3d03030, 0x51, None)],
    )?;
    // Only the exact Confirm button branch creates this packet. Escape, the
    // close action and the Cancel button take the other branch. The captured
    // channel is copied into the fifth argument packet at +0x10.
    let group = binding(
        scan,
        base,
        0x11bffe38,
        &[(0x752f1b0, 0x270, Some(0x170b4fa0))],
    )?;

    // The alternate stock presenter uses the shared native confirmation
    // helper. This affirmative callback copies the captured channel to +0.
    let group_confirmation = binding(
        scan,
        base,
        0xa1b86ea,
        &[(0xa086740, 0xdc, Some(0x174b1440))],
    )?;

    // Ignore and Cancel Friend Request commit directly in the stock row
    // callbacks. Both carry the user's ID in RDX and the App in argument
    // seven into the same cancel_request entry.
    let pending_request = binding(
        scan,
        base,
        0xa2cec95,
        &[
            (0x29b4860, 0x82, None),
            (0x29b9703, 0x90, None),
            (0x2b61cf0, 0x43, None),
            (0x2b768a0, 0x55, None),
        ],
    )?;

    Some(Prepared {
        relationship,
        guild,
        group,
        group_confirmation,
        pending_request,
    })
}
