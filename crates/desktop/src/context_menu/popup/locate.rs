use super::{Prepared, WORKSPACE};
use crate::{
    command_runtime::official_locators::{Build, Digest},
    native_layout_read::{call, pinned},
    reference_scan::ReferenceScan,
};

const GUILD_TITLE: &[u8] = b"GUILD_ACTIONS_MENU_LABEL";
const MENU_VIEW: &[u8] = b"discord_desktop_workspace::nav::menus::MenuView";
/// Exact 2.0.101989 and 2.0.102170 bodies, indexed by [`Build`]. Every size,
/// call offset and data check is shared; the moved code only relocated the
/// embedded addresses. Present, place and the Vec drop are byte-identical.
const TITLE: Digest = [
    "feb4b369e6fbe941bcd0f92fe9ba28b3b08357033e3bef153acaf4a498968485",
    "a93a8b43f3f165558cd7220d05920163c0e9e2a75217417ce698c48ab723904c",
];
const ACTION: Digest = [
    "3a5c4561bf78ebe330233c2d82e55ff414526267528dd7cf3161e06ef96dc804",
    "cdb04db1347dbaf7bd87fc41dca2e26115a2e0286ff38892319140d7ccb62292",
];
const GUILD_POPUP: Digest = [
    "14f297e480e7a05763240f40436bf5f1457fd3bd60e537f2452264b55b69496f",
    "24c519d8615af9d3799330e6e7242e1ca9b6d7ca457976345b2aef8b34cc6c9e",
];
const PRESENT: Digest = [
    "7f53bcf028f5da993ce613ca76124141510a29cbfc37dedf5bcd89daa2b6fe0f",
    "7f53bcf028f5da993ce613ca76124141510a29cbfc37dedf5bcd89daa2b6fe0f",
];
const PLACE: Digest = [
    "7c3c60e2238e89b5e79bee41b8b5e8496c24ed4e07f3764729cf0157059f40b1",
    "7c3c60e2238e89b5e79bee41b8b5e8496c24ed4e07f3764729cf0157059f40b1",
];
const WORKSPACE_MENU: Digest = [
    "ba33842622e410843758afdf8c1c8e31e22fca82e6dca08fc174adaf21ab17f4",
    "01e03f17c7b0cb359231e7d1d1e9b51de210c8c8ed2b6862939b4f991c0aa50e",
];
const MOUNT: Digest = [
    "fe6f9086321d78b8fc13cd245657d477915d1cf7cb5cf4d3ed18402ab1f43ab5",
    "a50744e7385fff1a39d529dab61cce11ee8328dc3d2c8d2e937daef6bae4e955",
];
const DIRECT: Digest = [
    "8deb55afbfe3e358ddb89485b9afbd39e5bca0f35ba6fd2e93ac02fe6be74c38",
    "11adf6465eb47997cc9e513d5e59cb69937bed0da5f5f9b431eda30f5c8359c3",
];
const OWN_VEC: Digest = [
    "416e1949559c95d5d0463a369a3eef33c9f5342bf8126a25828c52ebb489fae4",
    "b59b832317d359aa264d074f696cb3e69305b48f59264655bfeaf72a2a7056e9",
];
const FLATTEN: Digest = [
    "1371f1b3239fc8b4840ee8203f81a3f45ff715ef5dc59cd109d7309effef8bdb",
    "3e65715532bf54043d5f4f820d250644360018a1dcaa1d7f507c5ba4ce7b90ab",
];
const DROP_VEC: Digest = [
    "f0b7a0f01b6eac07d77fb7db348401de3f8f7c59aebc46d26771f0df973973a8",
    "f0b7a0f01b6eac07d77fb7db348401de3f8f7c59aebc46d26771f0df973973a8",
];
const BRIDGE: Digest = [
    "736135578e7f915c578ca1981dae2777e4feb0a4b0396ea9704ce8e5126b49de",
    "56e41be8adfb087fe8db5ded043703d364045c4e119e4fa6c031290cf29f9571",
];
const UPDATE: Digest = [
    "d472da9cc195592741ccf7fa2e954ae4bdf59ea3d6cfd9c45747cb4c236f1ef9",
    "733a50704e7bcd24918ea37d78e742281eca4afc93a70643e8293e76174f4c13",
];
const DISPATCH: Digest = [
    "1f7c3c628f6e15e089c3162cc751dec246191949d3d05eabc8988b6b5ab998dd",
    "2fb9b917eccee552c28f604b73e0740dcaa7f34d5fd99d18931490fd16724d6f",
];

pub(super) fn find(scan: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    let mut found = None;
    for tag in scan.find_bytes_iter(GUILD_TITLE) {
        for r in scan.code_refs(tag..tag.checked_add(1)?) {
            let title = r.function;
            if r.line.addr.checked_sub(title) != Some(0x34) {
                continue;
            }
            // The string-anchored title body names the signed build; every
            // later body must match that same build.
            let Some(build) = Build::ALL
                .into_iter()
                .find(|&build| pinned(scan, title, 0x5c, TITLE[build as usize]).is_some())
            else {
                continue;
            };
            let Some(prepared) = verify(scan, build, title) else {
                continue;
            };
            if found.replace(prepared).is_some() {
                return None;
            }
        }
    }
    found
}

fn verify(scan: &ReferenceScan<'_, '_>, build: Build, title: usize) -> Option<Prepared> {
    let action = caller(
        scan,
        title,
        0xd0,
        0x156,
        ACTION[build as usize],
    )?;
    let type_id = rip(scan, action + 0x71, b"\x66\x0f\x74\x05")?;
    let bytes = scan.read(type_id, 16)?;
    let workspace_type = [
        u64::from_le_bytes(bytes[..8].try_into().ok()?),
        u64::from_le_bytes(bytes[8..].try_into().ok()?),
    ];
    let update = workspace_update(scan, build, action)?;
    let guild_popup = call(scan, action, 0x117)?;
    pinned(
        scan,
        guild_popup,
        0xbe,
        GUILD_POPUP[build as usize],
    )?;
    let present = call(scan, guild_popup, 0xa6)?;
    pinned(
        scan,
        present,
        0x6c,
        PRESENT[build as usize],
    )?;
    let place = call(scan, present, 0x5e)?;
    pinned(
        scan,
        place,
        0xa5,
        PLACE[build as usize],
    )?;
    let workspace_menu = call(scan, place, 0x8e)?;
    pinned(
        scan,
        workspace_menu,
        0x849,
        WORKSPACE_MENU[build as usize],
    )?;
    let menu_type = rip(scan, workspace_menu + 0x6a8, b"\x48\x8d\x05")?;
    if scan.read(menu_type, MENU_VIEW.len())? != MENU_VIEW {
        return None;
    }
    // Under the original Workspace update, this call owns the menu state and
    // the anchor coordinates together with the generated MenuView entity.
    let mount = call(scan, workspace_menu, 0x6dd)?;
    pinned(
        scan,
        mount,
        0x127,
        MOUNT[build as usize],
    )?;

    // A separate stock context menu reaches the same placer with the direct
    // Rc<Vec> variant. Its Vec is the shared complete 0x220-byte Item type.
    let direct = caller(
        scan,
        place,
        0x1be,
        0x1d8,
        DIRECT[build as usize],
    )?;
    let own_vec = call(scan, direct, 0x117)?;
    pinned(
        scan,
        own_vec,
        0x76,
        OWN_VEC[build as usize],
    )?;
    let flatten = call(scan, direct, 0x106)?;
    pinned(
        scan,
        flatten,
        0xae,
        FLATTEN[build as usize],
    )?;
    let drop_vec = call(scan, flatten, 0x8c)?;
    pinned(
        scan,
        drop_vec,
        0x40,
        DROP_VEC[build as usize],
    )?;

    Some(Prepared {
        update,
        drop_vec,
        own_vec,
        present,
        workspace_type,
    })
}

fn workspace_update(scan: &ReferenceScan<'_, '_>, build: Build, action: usize) -> Option<usize> {
    let bytes = action.to_le_bytes();
    let mut result = None;
    for slot in scan.find_bytes_iter(&bytes) {
        let Some(vtable) = slot.checked_sub(0x20) else {
            continue;
        };
        if scan.read_usize(vtable + 8) != Some(0x18) || scan.read_usize(vtable + 0x10) != Some(8) {
            continue;
        }
        for r in scan.code_refs(vtable..vtable.checked_add(1)?) {
            let bridge = r.function;
            if r.line.addr.checked_sub(bridge) != Some(0x8a)
                || pinned(
                    scan,
                    bridge,
                    0x121,
                    BRIDGE[build as usize],
                )
                .is_none()
            {
                continue;
            }
            let workspace = rip(scan, bridge + 0x9b, b"\x4c\x8d\x05")?;
            if scan.read(workspace, WORKSPACE.len())? != WORKSPACE {
                return None;
            }
            let update = call(scan, bridge, 0xab)?;
            pinned(
                scan,
                update,
                0x1f3,
                UPDATE[build as usize],
            )?;
            let dispatch = call(scan, update, 0x7e)?;
            pinned(
                scan,
                dispatch,
                0xdd,
                DISPATCH[build as usize],
            )?;
            if result.replace(update).is_some() {
                return None;
            }
        }
    }
    result
}

fn caller(
    scan: &ReferenceScan<'_, '_>,
    target: usize,
    offset: usize,
    length: usize,
    digest: &str,
) -> Option<usize> {
    let mut candidates = scan
        .code_refs(target..target.checked_add(1)?)
        .into_iter()
        .filter_map(|r| {
            let at = r.function;
            (r.line.addr.checked_sub(at) == Some(offset) && call(scan, at, offset) == Some(target))
                .then_some(at)
        })
        .filter(|&at| pinned(scan, at, length, digest).is_some());
    let candidate = candidates.next()?;
    candidates.next().is_none().then_some(candidate)
}

fn rip(scan: &ReferenceScan<'_, '_>, at: usize, opcode: &[u8]) -> Option<usize> {
    if scan.read(at, opcode.len())? != opcode {
        return None;
    }
    let field = at.checked_add(opcode.len())?;
    let delta = i32::from_le_bytes(scan.read(field, 4)?.try_into().ok()?);
    field.checked_add(4)?.checked_add_signed(delta as isize)
}

#[cfg(test)]
mod tests {
    use crate::reference_scan::ReferenceScan;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed official file"]
    fn signed_workspace_popup_prepares_without_running_phoenix() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        assert!(super::super::prepare(&ReferenceScan::new(file.image())).is_some());
    }
}
