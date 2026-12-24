//! Completed guild channel row activation shared by text, voice, and stage rows.
//! The primary mouse-down listener warms the channel cache independently.

use serde::{Deserialize, Serialize};
use crate::{
    native_entities::RawContext,
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, x86};
use std::{ffi::c_void, sync::OnceLock};

#[cfg(feature = "native-development-hooks")]
mod observe;

const HOVER_ID: &[u8] = b"vc-row-hovered";
const PREFETCH: &str = "4e7e5909ee95742447bafd796aef46a8173f090489a46b8cd87817c5f38c868d";

/// Phoenix 2.0.102170 keeps every code address, length and offset checked
/// here. Only bodies with relocated data operands differ. The profile is
/// selected by the row renderer and used for every later step.
pub(super) struct Profile {
    render: &'static str,
    register_prefetch: &'static str,
    selected_voice: &'static str,
    mana_actions: &'static str,
    mana_row_handler: &'static str,
    mana_workspace_handler: &'static str,
    register_row_click: &'static str,
    row_click_update: &'static str,
    row_workspace_handler: &'static str,
    channel_tab_from_click: &'static str,
    row_focus: &'static str,
    scoped_reader: &'static str,
    fallback_invoke: &'static str,
    fallback_route: &'static str,
    navigate_row: &'static str,
    select_dispatch: &'static str,
    voice_service: &'static str,
    text_render: &'static str,
    text_body: &'static str,
    text_action: &'static str,
    text_register: &'static str,
    text_relay: &'static str,
}

pub(super) const PROFILES: [Profile; 2] = [
    // 2.0.101989
    Profile {
        render: "8fbbaae4ab07e026a508b083366407a6b9403208f23fba95646cd2c5b4582640",
        register_prefetch: "82405795bdf3cb241b2abff0c539db00d42a55d8b1c979758ca30b20bdd504e4",
        selected_voice: "b8760659e18b720e397a48b89f8678494825bf18d60d0ffe01bd551fd7104fe8",
        mana_actions: "cbad537383a618bc0e9544fc3764ea7be7780490e481e4c2a43bbad2536e987f",
        mana_row_handler: "8ab38161d9aa58aa2c388e351b58b6d011db27574b5f9775025264e889d61c1e",
        mana_workspace_handler: "0fa093d53762ae48c28ee4bd3d3549c9718fc86b6efa146285f346b8b2a6e42a",
        register_row_click: "38db9070fe3ac3686e76b752b755e6b0bd210eda610c17c063dd779f47c997ad",
        row_click_update: "1ba88e1dbb9e4aa78a367aadd81adf4c56cb1c4f0964e4ce4314706ade2056a9",
        row_workspace_handler: "bbf309b4d8406d6fc66b27c596f6faec8aa1b5306e847a6ae4ef6c750c4d91f8",
        channel_tab_from_click: "0b96127a62d487617bb258bada11a2112ed23accdd67248bebeb223b6608e07e",
        row_focus: "ea1b8b013200c4582253891cdc616427c6ee4e017fa28b33242e41303888d96b",
        scoped_reader: "65c0d88bdb81bfede6132e51064dbc1c387eff5e58b8ec39de106388bac3151b",
        fallback_invoke: "b57c4eca190376a567a9e9b210b54327125547046e46ccfdaccc08e74a314336",
        fallback_route: "bcf5987885aafe7bae9b563047f0068a6ae6e46e8d5e3ef49305974bf03da231",
        navigate_row: "2b4a21642c9e2af916000cbfd0918ad587e04a7ee2bd4c35f7049d9ae94016b0",
        select_dispatch: "b13963d20d253879a5dcbb12d7312aab5e33b343cd54060aac2b3d8e0f21ca0b",
        voice_service: "83049498abc57e7916b545e0128193b9ef17b709e60b5612d3872020ed740f1a",
        text_render: "182e41085a0b0cd3e83d6a01fcd804cb80df9460b6085ea32eb30e2efc744195",
        text_body: "fbfa4b67764bd3376613c0436c1d95c9aeb39e8a2068caf3f8a9b194ac6bf342",
        text_action: "aaa5816f0a5ad4bfb7b6a0a5151e7831dc54014da0d332f7d8f80a1b57b94827",
        text_register: "aa0d3bdfdd8b5351bdd65be92d86e65cde375f24bfa12be4144540516954faa6",
        text_relay: "830941a6be946928d904914162ca65f7cfa8433656d82b4a957d763fa18b9eb8",
    },
    // 2.0.102170
    Profile {
        render: "b8d8566da00b9c160e9071ca35093960ca6d5372537c1bfa60f2a1856974c9a0",
        register_prefetch: "c79f58c4123c6f5c07cedc996c0851cde237473b06eade55b70e1cf0efcab6f2",
        selected_voice: "a839750802f247826998ae7855f39ca7e36113a72da47faf23a355d7faaf2abc",
        mana_actions: "7c1b783100edb59d0e6a3658546c46c8b925eeb14323a294ada9858e0c57fe48",
        mana_row_handler: "c99d094c4cba7fe98209f45838ed06604800313d3ad8ff9dcbc71c2f385cadf3",
        mana_workspace_handler: "a3c7c20f1ed28b3cf2d60d7340b3cc3c3a7554f356bed5b0c7456128b46435aa",
        register_row_click: "91e509737817d1b431d3c7a93ae6c4711a40831c1b5e30e29be00027f7139400",
        row_click_update: "b7e230b810bffed8f693cf4e86d9126a80d4d4f2035068e285de9a6647c557f5",
        row_workspace_handler: "3f1553729f2691343cd6ae887b6a4326a02de4893d018df39bfaaf4799c14fe8",
        channel_tab_from_click: "9b0f1c67b0f98d478de6131c9262df6104ad5bf57de83b5d44982a755c81ee6d",
        row_focus: "564bbce9fc326d81436505d6ce1cde8fde4d49578e87edb89b49a916d91df442",
        scoped_reader: "5a60e7c5be1c6a6bda4d665c8ecabf7199680b02382f1ef6129eebf27fc19612",
        fallback_invoke: "e3d2f7b5e3f94f34a6449396ea800b77e809afcd3ad4af7e4016c2f031e5c9fe",
        fallback_route: "a1d33d7c0e957313c189816b78e4e545a2df5f8c82c3971019b243635632b688",
        navigate_row: "8f6f869c6724138291ee50848b69f7c44fa5938c2a59e91b1ec2bf9452468818",
        select_dispatch: "26a6aa4def0f657747dd268a8f9acdd9656279de6dd71d61f0b9954d8a86b751",
        voice_service: "5844b278bf69aed5b90f15617aa7fa38ac2e844002a2960a2b3ae651d6507399",
        text_render: "555f5d91ad7bee328e4517726d1a1f0000a4ca8ab58ee36578ead56b1ec8526e",
        text_body: "50b992a236bb0d58fb96969f7f66a5571f320ad1efdc8f0d8c22ed4b4a10f18a",
        text_action: "858f06959b9b4fa27790c2bb1fada45603f82ae010cb59a1dedccd3cc40ba86f",
        text_register: "3bc28f8610f77dfd3e8c3476c52e19e5e19eb896739862ab87a8577cd1ad0d54",
        text_relay: "1b3860f2d8b0ee7934968531fcf12b56c877ad19f2668d96bee134aa82664349",
    },
];

#[derive(Debug, PartialEq, Eq)]
pub(super) struct RowSource {
    /// Index into `PROFILES` of the build whose renderer matched.
    pub build: usize,
    pub render: usize,
    pub selected_voice_snapshot: usize,
}

// Distinguish the existing primary mouse-down callback from a completed
// click. Only the renderer and the selected voice reader are returned.
pub(super) fn locate_source(scan: &ReferenceScan<'_, '_>) -> Result<RowSource, String> {
    if scan.pointer_width != 8 {
        return Err("unsupported voice row pointer width".into());
    }
    let mut candidates = Vec::new();
    for anchor in scan.find_bytes(HOVER_ID) {
        for reference in scan.code_refs(anchor..anchor + 1) {
            let render = reference.function;
            if reference.line.addr.checked_sub(render) != Some(0x4826)
                || reference.line.target != Some(anchor)
            {
                continue;
            }
            let Some(build) = PROFILES
                .iter()
                .position(|p| pinned(scan, render, 0x6441, p.render).is_some())
            else {
                continue;
            };
            if let Some(selected_voice_snapshot) = verify_source(scan, &PROFILES[build], render) {
                candidates.push(RowSource {
                    build,
                    render,
                    selected_voice_snapshot,
                });
            }
        }
    }
    candidates.sort_unstable_by_key(|row| row.render);
    candidates.dedup();
    if candidates.len() == 1 {
        return Ok(candidates.remove(0));
    }
    Err(format!(
        "expected one validated guild voice row renderer, found {}",
        candidates.len()
    ))
}

fn verify_source(scan: &ReferenceScan<'_, '_>, p: &Profile, render: usize) -> Option<usize> {
    // Voice (2) and stage (13) take the same branch into the hover identity.
    if scan.read(render + 0x474a, 14)?
        != [
            0x66, 0x83, 0xf8, 2, 0x74, 8, 0x0f, 0xb7, 0xc0, 0x83, 0xf8, 13, 0x75, 0x6c,
        ]
    {
        return None;
    }
    // The listener registration receives the local channel ID in R8 and
    // the primary button (2) in DL. The callback's target only prefetches.
    let register = call(scan, render, 0x5119)?;
    pinned(scan, register, 0xaa, p.register_prefetch)?;
    let table_instruction = register + 0x45;
    let table = scan.read(table_instruction, 7).and_then(|code| {
        let line = phoenix_hook::x86::disasm(code, table_instruction, 1)
            .into_iter()
            .next()?;
        line.target
    })?;
    if scan.read_usize(table + 8)? != 16 || scan.read_usize(table + 16)? != 8 {
        return None;
    }
    let callback = scan.read_usize(table + 0x20)?;
    if scan.read_usize(table + 0x28)? != callback {
        return None;
    }
    pinned(scan, callback, 0x7d, PREFETCH)?;

    let snapshot = call(scan, render, 0x33d0)?;
    pinned(scan, snapshot, 0x14a, p.selected_voice)?;
    Some(snapshot)
}

const MANA_REGISTER: &str = "716db8d6cf9da42721c7a0e8d09c5bd6b109f4602cc3ffe59ea59db7fb28f3a7";
const ROW_CLICK_ONCE: &str = "996fc500f79a21ebb446ff0900d5c5c1e9f22fbe03c0f3ea175678965e0fb7fa";
const ROW_CLICK_ROUTE: &str = "788f00dd66d3a0f800b7634627cfcd0161a3068bf8ac7664413e8de9db26e366";
const VOICE_LOOKUP: &str = "d23281ceef787922063e32453c1e63a23495103634396f5f823cafdfafbc1698";
const MANA_REGISTER_PREFIX: &[u8] = &[
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x56, 0x57, 0x53, 0x48, 0x81, 0xec, 0xa8,
    0, 0, 0, 0x48, 0x8d, 0xac, 0x24, 0x80,
];

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Site {
    address: usize,
    bytes: [u8; 5],
    target: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    sites: [Site; 2],
    event: usize,
    #[cfg(feature = "native-development-hooks")]
    observation: Option<observe::Prepared>,
}

pub(super) fn prepare(scan: &ReferenceScan<'_, '_>, downgrade: usize) -> Result<Prepared, String> {
    let source = locate_source(scan)?;
    let p = &PROFILES[source.build];
    let (retained, event) = locate_retained_click(scan, p, source.render, downgrade)
        .ok_or("retained guild channel row activation did not validate")?;
    let candidates = scan
        .find_bytes(MANA_REGISTER_PREFIX)
        .into_iter()
        .filter_map(|register| locate_mana_click(scan, p, register, downgrade))
        .collect::<Vec<_>>();
    let [(mana, mana_event)] = candidates.as_slice() else {
        return Err(format!(
            "expected one validated Mana guild channel row activation, found {}",
            candidates.len()
        ));
    };
    if mana.address == retained.address
        || *mana_event != event
        || !scoped_click_valid(scan, p, event)
    {
        return Err("guild channel row activations disagree on the stock click inputs".into());
    }
    verify_mana_text_renderer(scan, p).ok_or("Mana text channel row did not validate")?;
    #[cfg(feature = "native-development-hooks")]
    let observation = if super::recorder::requested() {
        Some(
            observe::prepare(scan, p, source.render)
                .ok_or("guild voice row render did not validate")?,
        )
    } else {
        None
    };
    Ok(Prepared {
        sites: [*mana, retained],
        event,
        #[cfg(feature = "native-development-hooks")]
        observation,
    })
}

fn rip_lea(scan: &ReferenceScan<'_, '_>, site: usize) -> Option<usize> {
    let code = scan.read(site, 7)?;
    // Workspace type names go into R8 (REX.W|R). The listener tables
    // use RAX (REX.W). Both have a RIP-relative memory operand.
    if !matches!(code[0], 0x48 | 0x4c) || code[1] != 0x8d || code[2] & 0xc7 != 5 {
        return None;
    }
    let displacement = i32::from_le_bytes(code[3..].try_into().ok()?);
    site.checked_add(7)?
        .checked_add_signed(displacement as isize)
}

fn row_listener(
    scan: &ReferenceScan<'_, '_>,
    update: usize,
    type_offset: usize,
    table_offset: usize,
) -> Option<usize> {
    let workspace_type = rip_lea(scan, update + type_offset)?;
    let name = b"discord_desktop_workspace::workspace::Workspace";
    if scan.read(workspace_type, name.len())? != name {
        return None;
    }
    let table = rip_lea(scan, update + table_offset)?;
    if scan.read_usize(table + 8)? != 24 || scan.read_usize(table + 16)? != 8 {
        return None;
    }
    scan.read_usize(table + 0x20)
}

// Both row listeners obtain a temporary copy of the active GPUI click
// before their Workspace updates. Use the same accessor while handling
// a synchronous typed message action which carries no event of its own.
fn scoped_click_valid(scan: &ReferenceScan<'_, '_>, p: &Profile, entry: usize) -> bool {
    let Some(leaf) = scan.read(entry, 12) else {
        return false;
    };
    if leaf[..3] != [0x48, 0x8d, 0x15]
        || leaf[7] != 0xe9
        || !rip_lea(scan, entry).is_some_and(|p| !scan.is_code(p) && scan.read(p, 8).is_some())
    {
        return false;
    }
    let Some(reader) =
        (entry + 12).checked_add_signed(i32::from_le_bytes(leaf[8..].try_into().unwrap()) as isize)
    else {
        return false;
    };
    pinned(
        scan,
        reader,
        0x191,
        p.scoped_reader,
    )
    .is_some()
        && scan.read(reader + 0x158, 6) == Some(&[0x88, 0x5e, 0x2e, 0x48, 0x89, 0xf0][..])
}

fn hook_site(
    scan: &ReferenceScan<'_, '_>,
    listener: usize,
    offset: usize,
    target: usize,
) -> Option<Site> {
    let address = listener + offset;
    let bytes = scan.read(address, 5)?.try_into().ok()?;
    Some(Site {
        address,
        bytes,
        target,
    })
}

fn locate_mana_click(
    scan: &ReferenceScan<'_, '_>,
    p: &Profile,
    register: usize,
    downgrade: usize,
) -> Option<(Site, usize)> {
    // The Mana channel-list renderer supplies this relay directly as a
    // function pointer. Action 1 reconstructs the live completed click.
    pinned(scan, register, 0x1f7, MANA_REGISTER)?;
    let relay = rip_lea(scan, register + 0x19b)?;
    pinned(scan, relay, 0xab8, p.mana_actions)?;
    let action_table = rip_lea(scan, relay + 0x78)?;
    let action_offset = i32::from_le_bytes(scan.read(action_table + 4, 4)?.try_into().ok()?);
    if action_table.checked_add_signed(action_offset as isize)? != relay + 0x685 {
        return None;
    }

    let update = pinned_call(scan, relay, 0x6ca, 0x9c, p.mana_row_handler)?;
    let listener = row_listener(scan, update, 0x4b, 0x3a)?;
    pinned(scan, listener, 0x213, p.mana_workspace_handler)?;
    // The callback builds its Context with the shared retaining downgrade.
    // The tab helper runs only with a scoped ClickEvent. Plain activation
    // can still navigate with the absent sentinel, so gate its direct call.
    if call(scan, listener, 0x8b)? != downgrade {
        return None;
    }
    pinned_call(scan, listener, 0xc6, 0x318, p.row_focus)?;
    let navigate = pinned_call(
        scan,
        listener,
        0x1c2,
        0x4e,
        "ffab0e1ba7e4627854c3ea8c4c4e74f21d65c5f772a6768b678603e0e8234f28",
    )?;
    pinned_call(
        scan,
        navigate,
        0x33,
        0x42,
        "cf3d04d64f6f545b7d581d36e0a4f11ada6e38a3eb6d3d615e0921cd52514129",
    )?;
    let site = hook_site(scan, listener, 0x1c2, navigate)?;
    Some((site, call(scan, relay, 0x69f)?))
}

fn locate_retained_click(
    scan: &ReferenceScan<'_, '_>,
    p: &Profile,
    render: usize,
    downgrade: usize,
) -> Option<(Site, usize)> {
    // The same renderer supplies both the row ID and route kind to the
    // completed activation Rc. Follow both call forms from its vtable.
    let register = pinned_call(scan, render, 0x3e9a, 0xf4, p.register_row_click)?;
    let table = rip_lea(scan, register + 0xb8)?;
    if scan.read_usize(table + 8)? != 0x30 || scan.read_usize(table + 16)? != 8 {
        return None;
    }
    let once = scan.read_usize(table + 0x18)?;
    pinned(scan, once, 0x40, ROW_CLICK_ONCE)?;
    let route = pinned_call(scan, once, 0x28, 0x58, ROW_CLICK_ROUTE)?;
    let forwarder = scan.read_usize(table + 0x20)?;
    if scan.read_usize(table + 0x28)? != forwarder
        || !scan.is_code(forwarder)
        || scan.read(forwarder, 19)?
            != [
                0x48, 0x89, 0xd0, 0x49, 0x89, 0xca, 0x4c, 0x89, 0xc1, 0x4c, 0x89, 0xca, 0x4d, 0x89,
                0xd0, 0x49, 0x89, 0xc1, 0xe9,
            ]
    {
        return None;
    }
    let branch = i32::from_le_bytes(scan.read(forwarder + 19, 4)?.try_into().ok()?);
    if (forwarder + 23).checked_add_signed(branch as isize)? != route {
        return None;
    }

    let update = pinned_call(scan, route, 0x33, 0x179, p.row_click_update)?;
    let fallback = pinned_call(
        scan,
        route,
        0x46,
        0x5b,
        "54c88c221284ecc1360ae4a51861bc0568a5b0ebf78af76f677af7a436678a60",
    )?;
    let invoke = pinned_call(
        scan,
        fallback,
        0x49,
        0x6a,
        p.fallback_invoke,
    )?;
    let fallback_route = pinned_call(
        scan,
        invoke,
        0x52,
        0x49,
        p.fallback_route,
    )?;
    if call(scan, fallback_route, 0x32)? != update {
        return None;
    }
    let listener = row_listener(scan, update, 0x101, 0xf0)?;
    pinned(scan, listener, 0x1fb, p.row_workspace_handler)?;
    if call(scan, listener, 0x87)? != downgrade {
        return None;
    }
    pinned_call(scan, listener, 0xc9, 0x318, p.row_focus)?;
    verify_retained_navigation(scan, p, listener)?;
    let click = pinned_call(scan, listener, 0xe1, 0x60, p.channel_tab_from_click)?;
    let site = hook_site(scan, listener, 0xe1, click)?;
    Some((site, call(scan, update, 0x31)?))
}

fn verify_retained_navigation(
    scan: &ReferenceScan<'_, '_>,
    p: &Profile,
    listener: usize,
) -> Option<()> {
    // The branch after tab handling navigates the clicked channel. Follow
    // it through the retained row wrapper to the stock voice and stage
    // service lookups. The separate forum branch is earlier in the listener.
    let navigate = pinned_call(
        scan,
        listener,
        0x161,
        0x55,
        "66f2d2ee2577f0804c867cc3609c27a81f54014587589e65fb1b735ba50f9e4a",
    )?;
    let navigate = pinned_call(
        scan,
        navigate,
        0x3b,
        0x52,
        "ee3d56b771d6113257bfde451c42b8597455042ece6575e8a8c5d508fa23770a",
    )?;
    let navigate = pinned_call(
        scan,
        navigate,
        0x39,
        0x2e,
        "662aab81230a58288fa2b26d402910594493280ccadb026d6496db33752f103e",
    )?;
    let navigate = pinned_call(
        scan,
        navigate,
        0x1c,
        0x3a0,
        p.navigate_row,
    )?;
    let voice = pinned_call(scan, navigate, 0x382, 0x30, VOICE_LOOKUP)?;
    pinned_call(
        scan,
        navigate,
        0x367,
        0x30,
        "71d98deceac289997ab1d7c03e46caa305658171d4b3b26487254071bd2c6c8f",
    )?;
    let select = pinned_call(
        scan,
        navigate,
        0x2eb,
        0x6a,
        "3dcc469414d83f123ecf55da6e7976ac92beecd0055f03ed79e62a0f4270f099",
    )?;
    let dispatch = pinned_call(
        scan,
        select,
        0x51,
        0xcf,
        p.select_dispatch,
    )?;
    if call(scan, dispatch, 0x8c)? != voice {
        return None;
    }
    pinned_call(
        scan,
        voice,
        0x1b,
        0x86,
        p.voice_service,
    )?;
    Some(())
}

fn verify_mana_text_renderer(scan: &ReferenceScan<'_, '_>, p: &Profile) -> Option<()> {
    let mut matched = None;
    for label in scan.find_bytes(b"sidebar-channelrow-slop") {
        for reference in scan.code_refs(label..label + 1) {
            let render = reference.function;
            if reference.line.addr.checked_sub(render) != Some(0x1195)
                || pinned(
                    scan,
                    render,
                    0x2573,
                    p.text_render,
                )
                .is_none()
            {
                continue;
            }
            if matched.replace(render).is_some() {
                return None;
            }
        }
    }
    let render = matched?;
    // The status child and the row body have separate callbacks. The body
    // registers Mana action 1 with the row ID and route kind. The list's
    // text entry skips voice and stage before invoking this renderer.
    pinned_call(
        scan,
        render,
        0x147a,
        0x60f,
        p.text_body,
    )?;
    let activate = pinned_call(
        scan,
        render,
        0x165b,
        0x50,
        "bdafd50b21a7806b093ae1c97977dc985f737060c4f2288b12cf5c17bc634ec5",
    )?;
    pinned_call(
        scan,
        activate,
        0x45,
        0xf5,
        p.text_action,
    )?;
    let register = pinned_call(
        scan,
        activate,
        0x24,
        0xc9,
        p.text_register,
    )?;
    let table = rip_lea(scan, register + 0x69)?;
    let relay = scan.read_usize(table + 0x20)?;
    pinned(
        scan,
        relay,
        0xbe,
        p.text_relay,
    )
}

type Retained =
    unsafe extern "C" fn(*mut c_void, u64, *const c_void, *mut c_void, *mut RawContext) -> bool;
type Mana = unsafe extern "C" fn(*mut c_void, u8, *mut RawContext, *const u64, *mut c_void);
static ORIGINAL: OnceLock<(Mana, Retained)> = OnceLock::new();

impl Prepared {
    /// # Safety
    /// Call only from the synchronous stock action on the UI thread.
    /// The getter borrows and releases the current thread's input state.
    pub(super) unsafe fn current_detail(&self) -> Option<i32> {
        type Current = unsafe extern "C" fn(*mut u8) -> *mut u8;
        let mut copy = [0u64; 6];
        let out = copy.as_mut_ptr().cast::<u8>();
        // SAFETY: both verified callbacks use this 48-byte output buffer.
        // Its marker distinguishes absent, mouse and keyboard events.
        let current = unsafe { std::mem::transmute::<usize, Current>(self.event) };
        if unsafe { current(out) } != out {
            return None;
        }
        let bytes = unsafe { &*out.cast::<[u8; 48]>() };
        let click = crate::input::scoped_primary_click(bytes)?;
        Some(i32::try_from(click.count).unwrap_or(i32::MAX))
    }

    pub(super) fn verify(&self, image: &Image<'_>) -> Result<(), String> {
        for site in self.sites {
            if image.read(site.address, site.bytes.len()) != Some(site.bytes.as_slice())
                || x86::call_target(image, &site.bytes, site.address) != Some((5, site.target))
            {
                return Err("guild channel row activation changed before attachment".into());
            }
        }
        #[cfg(feature = "native-development-hooks")]
        if let Some(observation) = &self.observation {
            observation.verify(image)?;
        }
        Ok(())
    }

    /// The startup owner suspends native execution and aborts startup on
    /// any attachment error, including an error after the first write.
    pub(super) fn attach(&self, image: &Image<'static>) -> Result<(), String> {
        self.verify(image)?;
        // SAFETY: the two validated callers supply the signatures above.
        let mana = unsafe { std::mem::transmute::<usize, Mana>(self.sites[0].target) };
        let retained = unsafe { std::mem::transmute::<usize, Retained>(self.sites[1].target) };
        ORIGINAL
            .set((mana, retained))
            .map_err(|_| "guild channel row activation already prepared")?;
        let hooks = [
            on_mana_click as *const () as usize,
            on_retained_click as *const () as usize,
        ];
        for (site, hook) in self.sites.into_iter().zip(hooks) {
            // SAFETY: each call belongs to a verified guild row listener.
            let previous = unsafe { image.hook_call(site.address, &[], hook) }
                .map_err(|error| error.to_string())?;
            if previous != site.target {
                return Err("guild channel row activation changed during attachment".into());
            }
        }
        #[cfg(feature = "native-development-hooks")]
        if let Some(observation) = &self.observation {
            observation.attach(image)?;
        }
        Ok(())
    }
}

unsafe fn allow_click<const SITE: usize>(
    channel: u64,
    window: *mut c_void,
    context: *mut RawContext,
) -> bool {
    #[cfg(feature = "native-development-hooks")]
    if super::native::recording() {
        super::recorder::observed_row(SITE);
    }
    #[cfg(test)]
    if let Some(allow) = continuation_test::disconnected(channel) {
        return allow;
    }
    // SAFETY: both verified Workspace callbacks supply the copied channel,
    // live Window, and their freshly initialized Context before navigation.
    unsafe { super::native::row(channel, window, context) }
}

unsafe extern "C" fn on_mana_click(
    workspace: *mut c_void,
    flags: u8,
    context: *mut RawContext,
    channel: *const u64,
    window: *mut c_void,
) {
    if channel.is_null() {
        return;
    }
    // SAFETY: the signed listener passes its borrowed ChannelId slot.
    if unsafe { allow_click::<0>(channel.read(), window, context) }
        && let Some((original, _)) = ORIGINAL.get()
    {
        unsafe { original(workspace, flags, context, channel, window) };
    }
}

unsafe extern "C" fn on_retained_click(
    workspace: *mut c_void,
    channel: u64,
    event: *const c_void,
    window: *mut c_void,
    context: *mut RawContext,
) -> bool {
    if !unsafe { allow_click::<1>(channel, window, context) } {
        return true;
    }
    ORIGINAL.get().is_none_or(|(_, original)| {
        // SAFETY: the policy released its reads and approved this click.
        unsafe { original(workspace, channel, event, window, context) }
    })
}

#[cfg(test)]
mod continuation_test;

#[cfg(test)]
mod tests {
    use super::*;
    use phoenix_hook::image::Segment;
    use std::borrow::Cow;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed 2.0.101989 file"]
    fn both_signed_row_callbacks_require_the_current_activation_and_context() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit immutable fixture");
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = file.image();
        let scan = ReferenceScan::new(image);

        // Independent expected retaining downgrade in this exact PE fixture.
        // Runtime receives this address from its existing entity binding.
        let downgrade = 0x14b8f97a0;
        let prepared = prepare(&scan, downgrade).unwrap();
        #[cfg(feature = "native-development-hooks")]
        {
            let renderer = locate_source(&scan).unwrap().render;
            let p = &PROFILES[locate_source(&scan).unwrap().build];
            let passive = observe::prepare(&scan, p, renderer).unwrap();
            passive.verify(image).unwrap();
            assert!(observe::prepare(&scan, p, renderer + 1).is_none());
        }
        assert_eq!(
            prepared.sites.map(|site| site.address),
            [0x143cf2b42, 0x143c53871]
        );
        assert!(prepared.verify(image).is_ok());

        // On this host a true result from the retained callback must skip
        // the pinned navigation call and rejoin precisely at cleanup.
        let site = prepared.sites[1].address;
        let branch = scan.read(site + 5, 5).unwrap();
        assert_eq!(&branch[..4], &[0x90, 0x84, 0xc0, 0x75]); // nop, test al, al, jne
        let cleanup = (site + 10)
            .checked_add_signed(branch[4] as i8 as isize)
            .unwrap();
        let navigation = site - 0xe1 + 0x161;
        assert_eq!(cleanup, navigation + 6);
        assert_eq!(
            scan.read(cleanup, 5).unwrap(),
            &[0x48, 0x8d, 0x4d, 0xe0, 0xe8]
        );
        let p = &PROFILES[locate_source(&scan).unwrap().build];
        assert!(!scoped_click_valid(&scan, p, prepared.event + 1));
        assert!(prepare(&scan, downgrade + 1).is_err());
        drop(scan);

        for site in prepared.sites {
            let mut changed_call = site.bytes;
            changed_call[1] ^= 1;
            let changed = Image {
                path: image.path.clone(),
                build_id: image.build_id,
                segments: std::iter::once(Segment {
                    addr: site.address,
                    bytes: Cow::Borrowed(&changed_call),
                    executable: true,
                    writable: false,
                })
                .chain(image.segments.iter().map(|segment| Segment {
                    addr: segment.addr,
                    bytes: Cow::Borrowed(segment.bytes.as_ref()),
                    executable: segment.executable,
                    writable: segment.writable,
                }))
                .collect(),
                eh_frame_hdr: image.eh_frame_hdr,
                arm_exidx: image.arm_exidx,
                pdata: image.pdata,
                pointer_width: image.pointer_width,
            };
            assert!(prepared.verify(&changed).is_err());
        }
    }
}
