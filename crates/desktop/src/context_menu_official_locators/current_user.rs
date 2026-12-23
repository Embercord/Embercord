//! Immutable caller and ownership evidence for the 2.0.101989 native user popup.
use super::*;
use crate::native_layout_read::{call, pinned};
use embercord_core::install::sha256;

const CHAT_MENU: usize = 0x60f0a8a;
const USER_POPUP: usize = 0x63dc400;
const POPUP_CALLBACK: usize = 0x5f7c960;
const POPUP_CALLER: usize = 0x8d7763a;
const PRIVATE_CALLBACK: usize = 0x8c95200;
const CHANNEL_CALLER: usize = 0x8d789fe;
const RENDER_VEC: usize = 0x8c18737;
const DISPATCH_TABLE: usize = 0x14260c20;
const USER_BUILDER: usize = 0x1264bc0;
const DM_ITEMS: usize = 0x125d5f9;
const ID_WRAPPER: usize = 0xa00fe22;
const CHAT_ID_WRAPPER: usize = 0x8b5f315;
const GROW: usize = 0x8a33990;
const MARK: &[u8] = b"mark-channel-read";
const CLOSE: &[u8] = b"close-dm";
const PROFILE_SOURCE: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-profile/src/lib.rs";

// Each full body includes the argument setup, control flow and direct edges.
// The table lookup bridge and channel options constructor are complete leaves
// without independent unwind data.
#[rustfmt::skip]
const WITNESSES: &[(usize, usize, bool, &str)] = &[
    // User popup, optional DM channel and four-argument render bridge.
    (0x63dc400, 0x256, true, "c0d2117f2d544c627ba40355e4deaaec436da508ad295b4b213d505d319ae21b"), // popup
    (0x5f7c960, 0x52, true, "9d97b4679e0df2af32ef57212c6c75e05c35590acbb196fe30249c54c0372df9"), // popup callback
    (0xa09fd5d, 0xae, true, "5acaefe9c2d964b2b7b6611e95bc593638f42c3cd9c6bcdd24c14dac6793d5ef"), // options
    (0xf74ff0, 0x5f, true, "9d77ee9028225424e2394e058768ee6da3cafabfe329b08b230e8a166258ff64"), // channel lookup
    (0x8d7763a, 0x131, true, "4a65d0dd71a630a5eb7bc51821f0623bf59ab6eac54fcbfae0d56c7f07a558ae"), // popup caller
    (PRIVATE_CALLBACK, 0x6c, true, "f99f1760fe3a8a94f8a1ce2ca3f4d3af3ff9f3aec570ce21e83c8b62ebb8389e"), // private row branches
    (CHANNEL_CALLER, 0x93, true, "6db212ec1a7e2b46d43c64628c80739237af0585dc2e4b38b6d746c52e12d0d6"), // channel popup caller
    (0xa09fb3d, 0x4a, false, "d4bfa122ccc9e225ef007c80a4c6de5472bdd2950c45825aa59c04a7ccb78f44"), // channel options
    (0x8c18737, 0xf3, true, "e5ce0d848b14f56bb56b4b84ee6de9a8ba1215ee4ac0c639e0ce0dd0eb1e03a2"), // render vec

    // Profile registration, owned settings dispatch and native builders.
    (0xa201109, 0x5, false, "72994de204e11afae422905537911faae8ed87454fb33525e9b1e95aef27d55b"), // table lookup bridge
    (0xa20240e, 0x30, true, "ae5231d50c1be11bdd1df54debb913549d0240e5ce25e715389238c0302771ec"), // table lookup
    (0xa1a8a2c, 0x156, true, "f6bc8324dbdddf88456bdc42fbb51a600212517b3e6b7d70b16be8dadec7aa28"), // registry lookup
    (0xa1a1201, 0x79, true, "7ea13e003d0d565f143e001abc877670aa3cea18e75737307239e2c98fe38f7e"), // table copy
    (0x14052a5, 0x2dd, true, "d1cb9aa2544ab9a8b1b70be6dc7bbb6ba17512eaef48632ed21f1b4a28a64165"), // register panel
    (0x12d2a80, 0x6a, true, "5b8a25f219105df3b49154c90c768a87de2a63b42a308bcee008d894f1483ddf"), // register user
    (0x8b98fe, 0x55, true, "392c18b44cefd19616d540c7570db6fb3736e4b275accc0e293d870f76a5e62b"), // register own table
    (0x1264bc0, 0x212, true, "92b5d3418f7edbac40f31be5ed0cc7e653d8c081c9b81e4683479c11d56de325"), // user builder
    (0x917cd76, 0x4474, true, "cd7f510a72a14154eb9731406ca7015e8904f510e946e53eb3e361877a3615ef"), // fallback builder

    // Move and destruction of 0x220-byte Items, with the shared Vec growth primitive.
    (0x125d5f9, 0x25f2, true, "4d9779c5d19892a0366a9bba301daadf9f1c8d021cca3932a8e5f059ab5b95a5"), // build dm items
    (0x12609d9, 0xa3, true, "21089b7113ce123978450cc964518a886652f00cec024a085b3bb4d85b1a72bc"), // finalize dm
    (0x1363631, 0x362, true, "ad58daad18b9ef7d048f6bc900c5ddb18dea3137a1d360e0cf6b49f5d6928fcb"), // convert dm items
    (0x8c14265, 0x38e, true, "4a95be2df144249f65a215268ee1272c831b4fb55cbc76d8bbd9d36af083a40a"), // convert popup items
    (0x8cfcb40, 0x53, true, "62033f6a6c26022ee891ede758a3579a9f5cadc740f9ed6c1fe092f098c60d2a"), // vec iter drop
    (0x88a16a0, 0x40, true, "f0b7a0f01b6eac07d77fb7db348401de3f8f7c59aebc46d26771f0df973973a8"), // vec drop
    (0x8d4bc09, 0xae, true, "1371f1b3239fc8b4840ee8203f81a3f45ff715ef5dc59cd109d7309effef8bdb"), // postprocess popup
    (0x8a33990, 0x36, true, "d4f837287ed5e2ff92fd12ba05a55b0a28e0e8ddb997eeb32b2c61360ccabbd5"), // item grow

    // Owned SharedString encoding and Action2 ID assignment.
    (0x1375ed9, 0x80, true, "62fdbb8877e6c6506735ca08915f08b5b08cef4c5352735ef3cb906b1770095d"), // Close DM Action2
    (0xa00fe22, 0x98, true, "aac0a10be16c318ece2b9f6694052742ef9f1aab285c177c2348ee4a40fe9b42"), // dm id wrapper
    (0xa00feec, 0xc5, true, "de425dc0c5221555c5c6a7f4c8f306573173a5e5e88b73fec1c3b19f7be5721f"), // dm id core
    (0x8b5f315, 0x98, true, "e554acd89bad81bd1d47dfb1f171b7a5011fbbee2eff494c41f09f2af31e7ae8"), // chat id wrapper
    (0x8b5f3df, 0xc5, true, "f826aaaaed997c59d171c18e28722da4bbadefe5597e37266437b5fc41592703"), // chat id core
    (0xdce5663, 0x71, true, "d197221597115919e010ef4521b9eb1b96284ed915b64f15f4e55b453e7d9ac7"), // shared string
    (0xdce5550, 0x113, true, "8d18be17a191912716d1864029cf8b23a86f66656c96a217e060d55c8cc83487"), // shared string inline
];

pub(super) fn verify_user_menu(
    s: &ReferenceScan<'_, '_>,
    (menu, contribution): (&Metadata, &ContributionMetadata),
) -> Result<(usize, Vec<usize>), String> {
    let (base, _, _) = s
        .pdata
        .ok_or_else(|| fail("current user menu requires PE64"))?;
    base.checked_add(0x17500000)
        .ok_or_else(|| fail("current user menu addresses overflow"))?;
    let at = |rva| base + rva;
    let action = &contribution.action;
    if s.pointer_width != 8
        || menu.build != at(CHAT_MENU)
        || menu.item_bytes != 0x220
        || !matches!(menu.insertion, Insertion::Grow(grow) if grow == at(GROW))
        || action.action_tag != 2
        || action.props_offset != 0x20
        || action.props_bytes != 0x1f0
        || action.with_id != at(CHAT_ID_WRAPPER)
        || action.vec_drop != at(0x88a16a0)
    {
        return Err(fail("current user menu and chat Item layouts disagree"));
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
            return Err(fail(&format!(
                "current user menu body changed at RVA {rva:#x}"
            )));
        }
    }

    let table = at(0x1490a5f0);
    for (index, value) in [
        0,
        0x28,
        8,
        at(POPUP_CALLBACK),
        at(POPUP_CALLBACK),
        at(POPUP_CALLBACK),
    ]
    .into_iter()
    .enumerate()
    {
        if s.read_usize(table + index * 8) != Some(value) {
            return Err(fail("current native user popup callback table changed"));
        }
    }
    let popup = x86::disasm(
        s.read(at(USER_POPUP + 0x10d), 7)
            .ok_or_else(|| fail("current popup closure load"))?,
        at(USER_POPUP + 0x10d),
        1,
    );
    let site = at(POPUP_CALLER + 0x115);
    if popup.first().and_then(|line| line.target) != Some(table)
        || call(s, at(POPUP_CALLBACK), 0x38) != Some(at(POPUP_CALLER))
        || call(s, at(POPUP_CALLER), 0x6f) != Some(at(0xa09fd5d))
        || call(s, at(POPUP_CALLER), 0x115) != Some(at(RENDER_VEC))
    {
        return Err(fail("current user popup caller or options changed"));
    }

    // The private row callback uses a different caller from the generic
    // popup. Its direct branch passes no guild and Some(row.channel). The
    // group branch goes to the group dispatcher instead. The caller is
    // shared, so the runtime must still check guild, channel and action ID.
    let channel_site = at(CHANNEL_CALLER + 0x78);
    if call(s, at(PRIVATE_CALLBACK), 0x3e) != Some(at(CHANNEL_CALLER))
        || call(s, at(PRIVATE_CALLBACK), 0x51) != Some(at(0x8d7bcc8))
        || call(s, at(PRIVATE_CALLBACK), 0x5e) != Some(at(0x8d4bc09))
        || call(s, at(CHANNEL_CALLER), 0x46) != Some(at(0xa09fb3d))
        || call(s, at(CHANNEL_CALLER), 0x78) != Some(at(RENDER_VEC))
    {
        return Err(fail("current private row popup caller or options changed"));
    }

    // Both build {user*, guild pair*, options*}. Each options constructor
    // writes a full tag word at +0 and the optional channel word at +8.
    // The receiving function transfers that options packet to the profile
    // builder. The returned owned Vec carries capacity, data and length.
    let profile = at(0x14260c08);
    let identity = s.read(at(0x1424da68), 16);
    if s.read_usize(profile)
        .and_then(|path| s.read(path, PROFILE_SOURCE.len()))
        != Some(PROFILE_SOURCE)
        || s.read_usize(profile + 8) != Some(PROFILE_SOURCE.len())
        || s.read_u32(profile + 16) != Some(216)
        || s.read_u32(profile + 20) != Some(7)
        || s.read_usize(at(DISPATCH_TABLE)) != Some(at(USER_BUILDER))
        || identity.is_none()
        || s.read(at(0x174e5808), 16) != identity
        || s.read(at(0x174dfad0), 16) != identity
        || call(s, at(RENDER_VEC), 0x2a) != Some(at(0xa201109))
        || call(s, at(RENDER_VEC), 0xc4) != Some(at(0x8c14265))
    {
        return Err(fail(
            "current user menu profile dispatch or Item output changed",
        ));
    }

    // The Action2 arm of the popup's in-place Item conversion moves its
    // props, preserving the inline SharedString at props +0xa8.
    let converter = body(s, at(0x8c14265), 0x400)?;
    if switch_branch(s, &converter, 0)? != at(0x8c1433b)
        || call(s, at(CHAT_MENU), 0xf53) != Some(at(GROW))
        || call(s, at(DM_ITEMS), 0x34e) != Some(at(GROW))
        || call(s, at(DM_ITEMS), 0x18db) != Some(at(GROW))
    {
        return Err(fail("current user menu Vec growth or Action2 move changed"));
    }
    let dm_id = at(ID_WRAPPER);
    let dm_core = at(0xa00feec);
    let chat_core = at(0x8b5f3df);
    if s.read(at(0x14240bd8), MARK.len()) != Some(MARK)
        || s.read(at(0x14240c23), CLOSE.len()) != Some(CLOSE)
        || s.read(at(0x14240c57), 17) != Some(b"DMUserContextMenu")
        || call(s, at(DM_ITEMS), 0x576) != Some(dm_id)
        || call(s, at(DM_ITEMS), 0x8de) != Some(at(0x1375ed9))
        || call(s, at(DM_ITEMS), 0x8fb) != Some(dm_id)
        || call(s, dm_id, 0x84) != Some(dm_core)
        || call(s, action.with_id, 0x84) != Some(chat_core)
        || call(s, dm_id, 0x3b) != Some(at(0xdce5663))
        || call(s, action.with_id, 0x3b) != Some(at(0xdce5663))
        || !same_native_copy(s, dm_core, chat_core)?
    {
        return Err(fail("current inline DM action IDs differ from chat"));
    }

    Ok((at(RENDER_VEC), vec![site, channel_site]))
}
