//! Phoenix 2.0.101989 Win64. Follow the Friends row's primary click, then
//! independently verify the one-user Profile menu action and its modal host.
use super::Prepared;
use crate::{
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use embercord_core::install::sha256;

const WORKSPACE: &[u8] = b"discord_desktop_workspace::workspace::Workspace";
const PROFILE_SOURCE: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-workspace/src\\nav\\profile_modal.rs";

pub(super) fn find(scan: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    if scan.pointer_width != 8 || scan.pdata.is_none() {
        return None;
    }

    // The row's final GPUI click listener captures WeakEntity32 and UserId8.
    // Follow only its call into the borrowing helper. The consuming listener
    // itself would drop its capture and must never receive a borrowed owner.
    let row = owner(
        scan,
        b"other-request-menu",
        0x2cc8,
        0x301c,
        "87568dc5d35c3a635b0c397035892c26aec4e9fd7aa7de2f69a08d4f2872f62c",
    )?;
    let listener = callback(scan, row + 0x2dec, 0x28, 0x18)?;
    pinned(
        scan,
        listener,
        0x3b,
        "1f9ce4c2ca39ba9466c5a8ca3aa45281ca3abaae04187d54f5fddf2217e75a36",
    )?;
    let bridge = pinned_call(
        scan,
        listener,
        0x23,
        0xe0,
        "4997a95ca102980f2e130b27e4ecca9d1cb1ad956e3bef8ac9126f7e32cceaeb",
    )?;
    let drop_entity = verify_update(scan, bridge)?;
    let action = callback(scan, bridge + 0x6e, 0x18, 0x20)?;
    pinned(
        scan,
        action,
        0xcf,
        "a6f88e14899fc33ad198dc047d7cc251f23f5a9642738c414464410284e3e38f",
    )?;
    let type_id = rip(scan, action + 0x56, 4)?;
    let workspace_type = [
        scan.read_usize(type_id)? as u64,
        scan.read_usize(type_id + 8)? as u64,
    ];
    // These two leaves retain and release the Context's weak map during the
    // update. There is no unwind entry for either function.
    if sha256(scan.read(call(scan, action, 0x74)?, 0x28)?)
        != "08281b07a2589ef78c2f8dad1f639d544517cfa6fe9b94e6e39c2971a8265457"
        || sha256(scan.read(call(scan, action, 0x9b)?, 0x21)?)
            != "ecc209288c0ddb1d653edffe8c0ebe33bd2cd73741fcdb00e2dcca8d80d9ef91"
    {
        return None;
    }
    let dispatcher = pinned_call(
        scan,
        action,
        0x91,
        0x4d,
        "452699c8d79c7db485bbc0043e25a51feb84d3bdcc643808075c29b1632fe33b",
    )?;
    if profile_menu_dispatcher(scan)? != dispatcher {
        return None;
    }

    // Resolve the registered function through the same App lookup as the
    // dispatcher's optional host branch, before the missing-host diagnostic.
    let host = pinned_call(
        scan,
        dispatcher,
        0x1d,
        0xb5,
        "da9013e70dc065c040eb057b15405a7ccb2b0b30204ab0f8e1d40c1f51906837",
    )?;
    let lookup = pinned_call(
        scan,
        host,
        5,
        0x34,
        "f2010ff0246490520a24717090b2c98d52a0a34339bfe72508718a87d0e28346",
    )?;
    pinned_call(
        scan,
        lookup,
        4,
        0x156,
        "f6bc8324dbdddf88456bdc42fbb51a600212517b3e6b7d70b16be8dadec7aa28",
    )?;
    pinned_call(
        scan,
        lookup,
        0x11,
        0x60,
        "628e7705b49788bb64cbe6019ae8bac4d07db06635196084070c2c520ef9d277",
    )?;

    Some(Prepared {
        bridge,
        workspace_type,
        lookup,
        modal: modal_host(scan, drop_entity)?,
    })
}

fn verify_update(scan: &ReferenceScan<'_, '_>, bridge: usize) -> Option<usize> {
    let name = rip(scan, bridge + 0x7f, 3)?;
    if scan.read(name, WORKSPACE.len())? != WORKSPACE {
        return None;
    }
    // Same native upgrade and strong drop as the current Workspace owner
    // service, and the same synchronous update used by the stock menu.
    let upgrade = pinned_call(
        scan,
        bridge,
        0x30,
        0x3e,
        "046854d44e4d356f37fb582e9549c999f49bd33d3a83751bc92a90fe750ce203",
    )?;
    pinned_call(
        scan,
        upgrade,
        0x11,
        0x198,
        "f06d9adc5d6954b42eb4454e931e3187d04bea2b79aa2bc114a07abbbdfd62db",
    )?;
    let update = pinned_call(
        scan,
        bridge,
        0x8f,
        0x1f3,
        "d472da9cc195592741ccf7fa2e954ae4bdf59ea3d6cfd9c45747cb4c236f1ef9",
    )?;
    pinned_call(
        scan,
        update,
        0x7e,
        0xdd,
        "1f7c3c628f6e15e089c3162cc751dec246191949d3d05eabc8988b6b5ab998dd",
    )?;
    pinned_call(
        scan,
        bridge,
        0x9e,
        0x2e,
        "7f84b17eed2eec03bb01fde81ec6fabd86ff1116e792915b095af8d57446ccde",
    )
}

fn profile_menu_dispatcher(scan: &ReferenceScan<'_, '_>) -> Option<usize> {
    // Favorites DM -> Profile captures exactly the user ID. Its callback
    // forwards that word and None for guild just like the Friends row.
    let menu = owner(
        scan,
        b"ProfilePROFILECopy User IDCOPY_ID_USER",
        0x2b3,
        0x9f8,
        "73e7dc50fb17a1c7a3168dc6cd50cf2b27eca9793c3380f5f8675d49c75d9684",
    )?;
    let item = pinned_call(
        scan,
        menu,
        0x336,
        0x7c,
        "a1e8e318aa166ac95479e0920091f65eb8ccefb0e8eafda69bd750a3238ea9dd",
    )?;
    let profile = callback(scan, item + 0x5c, 8, 0x28)?;
    pinned(
        scan,
        profile,
        0x25,
        "928cc88405133722cd231495829b97d05050b6ea34a83fa5d2c6e6d19dffec48",
    )?;
    call(scan, profile, 0x1a)
}

fn modal_host(scan: &ReferenceScan<'_, '_>, drop_entity: usize) -> Option<usize> {
    // The host builds the stock modal with default options and releases
    // the returned entity. Resolve this separately from the dynamic lookup.
    let prefix =
        b"\x56\x48\x81\xec\x90\0\0\0\x4c\x89\xc0\x49\x89\xd0\x48\x89\xca\x0f\x28\x84\x24\xc0\0\0\0";
    let mut candidates = scan.find_bytes_iter(prefix).filter(|&address| {
        pinned(
            scan,
            address,
            0x5a,
            "dccf8be386e2fc7652ee8d53a9ccf3519bb35c7d363cd07fabdfe497d9702f1b",
        )
        .is_some()
    });
    let host = candidates.next()?;
    if candidates.next().is_some() || call(scan, host, 0x4b)? != drop_entity {
        return None;
    }
    let open = pinned_call(
        scan,
        host,
        0x43,
        0xdb,
        "6e238c02e8bea7cff733d05d0209e6e6bbcc55c95382af85eef732d137247de1",
    )?;
    let modal = pinned_call(
        scan,
        open,
        0xb4,
        0x632,
        "08633534a5039c4863924278e0972f381ab2d78849fd6aa590e75d5a87fb93b4",
    )?;
    let source = rip(scan, modal + 0xcb, 3)?;
    (scan.read(scan.read_usize(source)?, PROFILE_SOURCE.len())? == PROFILE_SOURCE
        && scan.read_usize(source + 8)? == PROFILE_SOURCE.len()
        && scan.read_u32(source + 16)? == 478
        && scan.read_u32(source + 20)? == 37)
        .then_some(host)
}

fn owner(
    scan: &ReferenceScan<'_, '_>,
    label: &[u8],
    offset: usize,
    size: usize,
    digest: &str,
) -> Option<usize> {
    let mut found = None;
    for at in scan.find_bytes_iter(label) {
        for r in scan.code_refs(at..at.checked_add(1)?) {
            if r.line.addr.checked_sub(r.function) == Some(offset)
                && pinned(scan, r.function, size, digest).is_some()
                && found.replace(r.function).is_some()
            {
                return None;
            }
        }
    }
    found
}

// All callers have already pinned the complete function owning the operand.
fn rip(scan: &ReferenceScan<'_, '_>, instruction: usize, prefix: usize) -> Option<usize> {
    let field = instruction.checked_add(prefix)?;
    let delta = i32::from_le_bytes(scan.read(field, 4)?.try_into().ok()?);
    field.checked_add(4)?.checked_add_signed(delta as isize)
}

fn callback(
    scan: &ReferenceScan<'_, '_>,
    instruction: usize,
    size: usize,
    slot: usize,
) -> Option<usize> {
    let table = rip(scan, instruction, 3)?;
    if scan.is_code(table)
        || scan.read_usize(table + 8)? != size
        || scan.read_usize(table + 16)? != 8
    {
        return None;
    }
    scan.read_usize(table + slot)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed 2.0.101989 file"]
    fn signed_friends_click_matches_profile_menu_and_modal() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let data = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &data).unwrap();
        let scan = ReferenceScan::new(file.image());
        let prepared = super::super::prepare(&scan).unwrap();
        assert_ne!(prepared.lookup, prepared.modal);
        assert!(verify_update(&scan, prepared.bridge + 1).is_none());
        assert!(modal_host(&scan, prepared.bridge).is_none());
    }
}
