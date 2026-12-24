//! Signed Phoenix 2.0.101989 and 2.0.102170 action and argument witnesses.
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

/// One signed build. `code` and `data` map a reviewed 2.0.101989 RVA to
/// this build's RVA; `digest` gives the full body digest for that body.
struct Build {
    code: fn(usize) -> usize,
    data: fn(usize) -> usize,
    digest: fn(usize, &'static str) -> &'static str,
}

const PHOENIX_101989: Build = Build {
    code: |rva| rva,
    data: |rva| rva,
    digest: |_, digest| digest,
};

/// Phoenix 2.0.102170 keeps every code body of this file at its 2.0.101989
/// RVA, size, call offset and callback slot, except the Group DM typed
/// action. That body is re-found below through its only stock call edge.
/// The read-only data these bodies reference (texts, callback tables and
/// Locations) moved by one uniform +0x5010; every item is re-checked by
/// content. Relocated displacements alone change the code digests.
const PHOENIX_102170: Build = Build {
    code: |rva| if rva == GROUP_ACTION { GROUP_ACTION_102170 } else { rva },
    data: |rva| rva + 0x5010,
    digest: |rva, digest| {
        DIGESTS_102170
            .iter()
            .find_map(|&(at, new)| (at == rva).then_some(new))
            .unwrap_or(digest)
    },
};

const GROUP_ACTION: usize = 0x11bffe38;
/// Only checked after the pinned Confirm-button branch at 0x752f1b0+0x270
/// calls exactly this address.
const GROUP_ACTION_102170: usize = 0x11c056e8;

/// 2.0.102170 body digests keyed by the reviewed 2.0.101989 RVA.
#[rustfmt::skip]
const DIGESTS_102170: &[(usize, &str)] = &[
    (0x6c74f31, "8c26682c8f95600bf38b1c3f651cc8946a65c0f8b6e27e965d967cc96cf41e7f"),
    (0x6c74fd6, "b64e4b23674878e5813df9a5c98099e31916ce157cf8c5365c5aa9f57da66d39"),
    (0x6c51d80, "9aa43e6428a46c08c49408c10d42f2c5e645d0e77da4d8f4df215fa836c6c227"),
    (0xa11d1d3, "dffee0516d54ea80a24a71c8ff389bf31926952a594a2645b1ad7bf8bfb5b8ab"),
    (0x6338e5e, "565a6363243410e996d6245adac802b0ea0372e2f7b68c6531760bc531f28654"),
    (0x5ed14a1, "0f26fe3d8ce4711b7ebe2592ab8c9bb1b389aa24e4907b0eeda05f5501f75400"),
    (0x6484a16, "21c52489874edaea1e9240861509dda6106833b140bce48d83e7de96874421e1"),
    (0x5f7ca00, "72cadf00aa93c3e339bde9140a49a6db2cdb88320e5b3019637731c18361edf1"),
    (0x8ecbf90, "452cd2c9dafc8a7c14b7a03dcea514be2f665bfc150a80268268ae61a838fc80"),
    (0x8ee2d30, "7c25d73b9ebea0981015c0460082b94c26172ceb67799e510164ef38279e6acf"),
    (0x903f89e, "46ea25a3d06a8108ead52ccbba587165620038d470feb61aa413b4ac00fe4ecd"),
    (0x3d13ceb, "45c489ec4ade2065d026d525eb064a1b521e5c0b7345cc504377f021e44bfd72"),
    (0x6d79bd8, "588c2e9f7cdfbac5f5d6908f05bfd94776315e32ced1eb4d68cc5f4e823052bf"),
    (0x3c73ba9, "24f9b0219ee6f3e5e3aec54d5741dac486d2c06ec3e4f5b4ff5a6fdb22b153bb"),
    (0x3d03030, "929e49b91c678e57d97eb1a1401730447211d9bf5843154634a0fb2c48dd23c6"),
    (0x3cf6fc0, "633b9aabfa6c01dd2de1458a5ebc9cc2ec496f54488b1394c3a2407ed9d5f348"),
    (0x6d7a4ba, "e163c1440bd20159ab1c57e05203debfc5cf5f51f47760bfa78656469452519a"),
    (0x2b8c900, "8cd7e0db81e6c0d300b26be5f876105df75703a2a78945ab09ae264c8f08640e"),
    (0x29c5150, "9d5144ed6eb7b5b13ba3c59c73f434315b3ecfce39868e70bcb8ab189813055f"),
    (0x2a0a650, "327f8f12240bea1e459b9ff7f9d0b705575d0ebb788678beeb725cbb4ec6d412"),
    (0x2b8c740, "79bf8a102975861c91fb35145caf6b6e25580e68d2ada8e62a3153df0aba529d"),
    (0x7543adb, "c5c2fa5174c8447257f6194d9e466f1ba0b2a1230ff02052191ce2c1127130d0"),
    (0x752e9e0, "f17fb698b952a4d074e533fea25a28af2560d24bf2edd0d89be2d010cf9f9970"),
    (0x7537820, "56792fa14fe5405e80ec56d2b951612e0e6ccc06378931d054a5853da099d48e"),
    (0x752f1b0, "8ab9afee990460dcd3d92fbea101360e3a8a4aca03f430e11acceda15962f3a5"),
    (0x11bffe38, "11313b87419235b76b5096b0d01ebc5cb6204f1ce02281c8a9e04f3b90eb9efb"),
    (0x63e66f0, "13d5b98b954634e84827c81b013e3afb8bce2593995d68f7e1d6d252fad9f5a6"),
    (0xa11cc92, "b9079faa3b9224e733e8d8b94713db9a0a7787d18d4cc4ea15353eb22d177582"),
    (0xdef17b, "88cd67ba1152993abd76ca686ff1a359501f94bcf7823a161ed88dafbc539f5c"),
    (0xa086740, "8ec88abf6ee5c479c4128cdb9f9cbb3d19effff5e77c6e79ce33110af764e7a1"),
    (0xa1b86ea, "85156af6c031b1131ebbbb9d3ee5d0dec0f95ebece02439dc8f21198f400d50e"),
    (0x2a1cd49, "4492920a9275556063e2ed638124cfb2522da418deecde034bac358507f9f5a7"),
    (0x2af6482, "b7ec34be45ab84580f2003487e45ff0943bdbe71e1cb3868d3e52c66152c64e9"),
    (0x2af81b6, "3d762f5b0f0856307b6212b9fb677580e35121019365734d49d91c4c08e5a068"),
    (0x2ae6c89, "9f307b37e7b719270cbef730a217bce9a0c9f530775cdd40d14718c83c5ea9cc"),
    (0x2ae6de6, "2f13c7efc7e5e4aef229e742877ad5322fd1d47af481d6993a88ece4ac3bf52f"),
    (0x29b4860, "d618c0b1474315ecdebf8eaa6ebde8213779c8f4e246fc0a8be7a0e1851e6923"),
    (0x29b9703, "68600f7422598f4411d26b98c06c62b8f744a4108e0f915137d874dddda0fdc4"),
    (0x2b61cf0, "809205ae055904da322c845a92b7f07fa0dc81408019ceecaafec22c21b9d0a2"),
    (0x2b768a0, "36d09acd15fff539554d4dffcb6ab2683f85cb28d60dbcf525019319ee63016a"),
    (0xa2cec95, "ac3e1df890bc531675f8ae5f17ec28421eed3a407b78e433e37ec4b5c9934c2a"),
    (0xa1b9b03, "ae472649d001eca7d8180fb44e423ce15bd27454f229e6d1a76602768bdfc601"),
    (0xa30e079, "0bbafd0d9cf6c9b87df8ab2fb3d813db2bfe830b952c30bf9ad212fa3a61814f"),
    (0xa0edf56, "5a94547824bb215204ec104370bf99e4e6bb735c642d7c6640402a2fb3f5e7b2"),
    (0xa0ee028, "080a684b9dfccefe2e811d6cc8c719a6e39df71975134d56cc668d9f8456c915"),
    (0xa13aece, "5b0e23753bc60f00a0eb9638fca5bff5d1a3afae8f77a5d33b1c818acbabdd4f"),
    (0xa13afbb, "6c03eab8fff9839953d2317c29be7583d98b21f6934370423a3b4b29fd93d37f"),
];

fn binding(
    scan: &ReferenceScan<'_, '_>,
    base: usize,
    build: &Build,
    target: usize,
    callers: &[(usize, usize, Option<usize>)],
) -> Option<Binding> {
    let target = base + (build.code)(target);
    let sites = callers
        .iter()
        .map(|&(caller, offset, location)| {
            let caller = base + (build.code)(caller);
            let address = caller + offset;
            let bytes = scan.read(address, 5)?;
            (bytes[0] == 0xe8 && call(scan, caller, offset)? == target).then_some(Site {
                address,
                bytes: bytes.try_into().ok()?,
                location: location.map_or(0, |rva| base + (build.data)(rva)),
            })
        })
        .collect::<Option<_>>()?;
    Some(Binding { target, sites })
}

pub(super) fn prepare(scan: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    // The Friends confirmation body selects the build. Every later check
    // uses only that build's addresses and digests.
    let (base, _, _) = scan.pdata?;
    let (rva, bytes, digest) = RELATIONSHIP[1];
    let build = [PHOENIX_101989, PHOENIX_102170].into_iter().find(|build| {
        base.checked_add((build.code)(rva)).is_some_and(|at| {
            pinned(scan, at, bytes, (build.digest)(rva, digest)).is_some()
        })
    })?;
    prepare_build(scan, &build)
}

fn prepare_build(scan: &ReferenceScan<'_, '_>, build: &Build) -> Option<Prepared> {
    let (base, _, _) = scan.pdata?;
    base.checked_add((build.data)(0x174f_ab60))?;
    let code = |rva| base + (build.code)(rva);
    let data = |rva| base + (build.data)(rva);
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
        pinned(scan, code(rva), bytes, (build.digest)(rva, digest))?;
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
        if scan.read(data(rva), text.len()) != Some(text) {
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
        let table = data(table);
        if scan.read_usize(table + 8)? != size
            || scan.read_usize(table + 16)? != 8
            || scan.read_usize(table + 24)? != code(owned)
            || scan.read_usize(table + 32)? != code(borrowed)
            || scan.read_usize(table + 40)? != code(borrowed)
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
        if call(scan, code(caller), offset)? != code(callee) {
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
        if scan.read_usize(data(location))? != data(source_path) {
            return None;
        }
    }

    // Both confirmation presenter variants and the Friends-specific presenter
    // pass the committed relationship callback through the stock ask helper.
    // The target is copied into the fifth argument packet at +0x18.
    let relationship = binding(
        scan,
        base,
        build,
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
        build,
        0x6d7a4ba,
        &[(0x3cf6fc0, 0x3d, None), (0x3d03030, 0x51, None)],
    )?;
    // Only the exact Confirm button branch creates this packet. Escape, the
    // close action and the Cancel button take the other branch. The captured
    // channel is copied into the fifth argument packet at +0x10.
    let group = binding(
        scan,
        base,
        build,
        0x11bffe38,
        &[(0x752f1b0, 0x270, Some(0x170b4fa0))],
    )?;

    // The alternate stock presenter uses the shared native confirmation
    // helper. This affirmative callback copies the captured channel to +0.
    let group_confirmation = binding(
        scan,
        base,
        build,
        0xa1b86ea,
        &[(0xa086740, 0xdc, Some(0x174b1440))],
    )?;

    // Ignore and Cancel Friend Request commit directly in the stock row
    // callbacks. Both carry the user's ID in RDX and the App in argument
    // seven into the same cancel_request entry.
    let pending_request = binding(
        scan,
        base,
        build,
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
