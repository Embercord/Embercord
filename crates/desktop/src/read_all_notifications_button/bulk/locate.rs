//! Stock channel-bulk action evidence for Phoenix 2.0.101989 and 2.0.102170 Win64.
use crate::{native_layout_read::pinned, reference_scan::ReferenceScan};
use phoenix_hook::x86;

const INBOX_VIEW: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-inbox-view/src\\notification_center.rs";
const CHANNEL_MENU: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-channel-list/src\\channel_menu.rs";
const WORKSPACE: &[u8] = b"discord_desktop_workspace::workspace::Workspace";

/// Exact bodies per Phoenix build. 2.0.102170 keeps every 101989 size, call,
/// jump and operand offset, vtable layout and the same source Locations.
/// Only relocated call and data displacements change these digests.
struct Profile {
    entry: &'static str,
    finish: &'static str,
    count: &'static str,
    start: &'static str,
    task: &'static str,
    schedule: &'static str,
    admit: &'static str,
    inactive: &'static str,
    inactive_error: &'static str,
    boxed: &'static str,
    allocate: &'static str,
    boxed_drop: &'static str,
    inner_drop: &'static str,
    drop_ids: &'static str,
    vec_free: &'static str,
    free: &'static str,
    action: &'static str,
    project: &'static str,
    pairs: &'static str,
    last_message: &'static str,
    apply: &'static str,
    run: &'static str,
    queue: &'static str,
    release: &'static str,
    drop_pairs: &'static str,
    menu: &'static str,
    key: &'static str,
    checked: &'static str,
    workspace: &'static str,
    pair: &'static str,
    active: &'static str,
}

const BUILDS: [Profile; 2] = [
    // 2.0.101989
    Profile {
        entry: "d27b15b4c07dfef2dff19c502ae41d41dbe214f34d8c11d7d70adf50164f1d67",
        finish: "5c9c33a0797cadfbfa28d10146508da14dbbe0e8817bf2339860bb019587dbb1",
        count: "3525ab713eea9b6f8ac4660ae8c141b38245a7cfeedfa6c61f79dee233e3e5da",
        start: "3ed395773c24251868197e9dfa867257535d2a92d74211635239ef413723fc79",
        task: "81bba165ad4951770b7d6af8e497b38d3b052d91838691c66fa3182d2d4c1a17",
        schedule: "f29371b27a40800358c9fbad9844268ea39f2ec53dcaacd3f9fdbe03d7d0604b",
        admit: "d774cfc2f79b619458ba26473ae9c8b25e479c9a643ec342c2b9521a9a49f728",
        inactive: "f23367c47d7e37eb9c16293e2083ca4ec107a7c667156f0ec93718a3141bbb89",
        inactive_error: "59dfe5e9cf91d6a3db5a382f2ea23f962390d6ef110b47788265b79da519e17c",
        boxed: "461ec5541d23fb58adf742054040d049b1e60c6c00bfaee3d416d7ab7910df15",
        allocate: "96dcfd2f9a7206b705eecc507e169138cfdb1451911bed497a27e775ab352fe2",
        boxed_drop: "7abefb41b3a8463589c6cb419e0450ba58ee7e2134f152c7494610101ce1c58f",
        inner_drop: "9ba6c9305fed3f029379774e35bd249b21d7c47a9f48d969a0557ba5c2c52ed7",
        drop_ids: "73989ce41a57dd36445e82ead3390328cf2843a6c68b1c499680ca2aca90ffec",
        vec_free: "cc0a0fd85f8257ecd062548b129268864a1387b3f79154413d468009568b43a7",
        free: "620bb6c8f541832442eb3cdc954c26efb43b20a0354aec38797d3a1fbd2d1f7e",
        action: "7682ce983e8cc5d080d52b8b391baa0cf7e987737e08c716682f08fbf98db0a9",
        project: "49e8e8bbf6689ab837c59075e1469fe58cabab78adf7bc9af584a89828fc1b59",
        pairs: "834ca8d81a02f641a8eca7f16dcc6f4b7add220ce29e0d502e39d76d3ccbd6dc",
        last_message: "9b0f80505d3cc7af37c0ce966ffff646547f702b02b5b29457d8b0b931062955",
        apply: "a3c5e7d5957987aa52859be2c2687af459531ccf0c13914bbef61a001982c902",
        run: "2d55c848e01b86d2ffa6082b139aed38b5f4e610d808e58db45cabf17f41aa74",
        queue: "ff456aeba5e8a2227af9d38c27e6ecfc763c5fa58830fdb1bd4e958524d54e40",
        release: "42b9685e7110a60d314aa678f4872ab3322fa9eec46a9523f5d3345f23aa2a69",
        drop_pairs: "9f59c514c09b6a0f16f0469cb2b3ff6524d9e6e1bbcf2f93787fa13d92639fc7",
        menu: "5b8b2d54ccabcea5280d770416c48942e021a00a1b22efe4bcfc967b5d5d0098",
        key: "14eefd19473418d0ba70ab93ed3497ca36df589171e439a04aaabad667902c22",
        checked: "85d83ebdad651b06d6dd622db44d85db42e16fb3e4a23c0076c0350780fe114d",
        workspace: "9e88907cf7f69d7c58f9db174af2e5417ff545436667bf206d19617f44b8051b",
        pair: "70c4efadf691281304d8b2fa4b630e7ae27f32e7e241d0766b6e8d986e13225c",
        active: "dc32a34e2fd054e0932b474e317a45f8988d10127ab4334feaa95b2842b3ff29",
    },
    // 2.0.102170
    Profile {
        entry: "13e117d2ddd833125889a3831387a0cfe4ab2c5655a63fac2f1f9d5d26637a0e",
        finish: "c9da077bb0ab50e7ce773254f2e8213d5117c21c77ea727f628d787eb3dceaea",
        count: "8b9e973b257a3fd1b8fca390ec626b1bd0c71389e62788079f864047fbce02e7",
        start: "3bc2e713131089cb05898258697e9013b532ccabb0574ce89bd3fb39f1991fdb",
        task: "b0e2b698d42256e0048bc8d6c4ac41a159defc15cfc554f8b87f7c57aa9b01a7",
        schedule: "d04f5fdefcfa5efbfea4d1aa83da0f994c42e545f14fa6b1ed71e27cbf40f934",
        admit: "213f42875e021b53c298b516067dfe6eacec8183dd70fd271a062094f473372f",
        inactive: "04451a6d9676b350b8e93e666b9fc81e63cae697970a8b793850f5795071838a",
        inactive_error: "ea0196935b545bb2f27be7805c7b1955dcb9fcba311be3503a1c2b92ee25c6af",
        boxed: "c568a1650913d264233174eda378323c405bb971f5794a7c9fcefa5c46f7d81d",
        allocate: "608b20c3bd1625cc867c2a6aa2784b4ccc4ccc2d4ca877b2c0bf5305ed7fd1fd",
        boxed_drop: "98983d25dad641e636d43354fd5f851d8c69086e38e3f45f632ad66c4262595e",
        inner_drop: "cfbd136ec57802e66c363181f0d0c819d07c18eb3f3b0305ffd05e4f625c3c92",
        drop_ids: "73989ce41a57dd36445e82ead3390328cf2843a6c68b1c499680ca2aca90ffec",
        vec_free: "cc0a0fd85f8257ecd062548b129268864a1387b3f79154413d468009568b43a7",
        free: "9b4adef2de7e725984b23f42a8801c9f5222c7d7ede26b7a97d9816cca77aab8",
        action: "5f3114436019284cb8809256b08ad4ea2691d13bf1410f7ff361bbfe4f2a50a4",
        project: "b36ca32bd14aab4bbaccbe00863de6fdc8d38c87ea3f768ca93577bf8a775c4d",
        pairs: "1bdd6ed0bfaff112d648a535135fb881b3927618907afb9c197fa2a08cb156aa",
        last_message: "66a124da3965e587426d180f845f065e252dbd0bfa977a4186d69c52143155d4",
        apply: "a04bfe8bece5d6f51d9a280821d00ce43853769b911e54cfd5fca20b95940870",
        run: "b5fe38945d778beb275bdfc1ffb12d0478a26146db84d3224b97d29e7d91208f",
        queue: "5430efa5982c8c39b07f7953434216e1a0800c28e214a9cdf58ba1cb492d0b87",
        release: "f27901147e1ad42882c51a9a307a18254b5067558c44b5375cef094bea032541",
        drop_pairs: "9f59c514c09b6a0f16f0469cb2b3ff6524d9e6e1bbcf2f93787fa13d92639fc7",
        menu: "65d2ff8c8d1e38669bd2b54f67f58c5d57c69d28f2fbe3dcd4ae3ec9ca89fbe1",
        key: "14eefd19473418d0ba70ab93ed3497ca36df589171e439a04aaabad667902c22",
        checked: "a1ed1a9a9d1251f87ee268ac242fb63ada460068224a970a2d5cdd3d2033824e",
        workspace: "498f54ba4c8a75b06450f42d8b483a2bfb49d5ae194dc75c4100e14d441479f0",
        pair: "39d45e648b886895c9accc4ec3c44b52c5e4117f3736e1cd28da2068a4685519",
        active: "5ce1dd0af38de0f55e8fdd0b1cc62172008e26207a443e673bc1560944941010",
    },
];

pub(super) struct Locations {
    pub(super) project: usize,
    pub(super) drop_pairs: usize,
    pub(super) workspace: usize,
    pub(super) identity: usize,
    pub(super) active: usize,
    pub(super) dispatch: usize,
    pub(super) finish: usize,
    pub(super) dispatch_location: usize,
    pub(super) finish_location: usize,
    pub(super) count: usize,
    pub(super) allocate: usize,
    pub(super) drop_ids: usize,
}

fn pinned_call(
    scan: &ReferenceScan<'_, '_>,
    caller: usize,
    offset: usize,
    bytes: usize,
    digest: &str,
) -> Option<usize> {
    let target = crate::native_layout_read::call(scan, caller, offset)?;
    pinned(scan, target, bytes, digest)?;
    Some(target)
}

fn source(
    scan: &ReferenceScan<'_, '_>,
    path: &[u8],
    line: (u32, u32),
    offset: usize,
    bytes: usize,
    digest: &str,
) -> Option<(usize, usize)> {
    let mut entries = scan
        .source_code_refs(path, line.0, line.1)
        .into_iter()
        .filter(|reference| {
            reference.function.checked_add(offset) == Some(reference.line.addr)
                && pinned(scan, reference.function, bytes, digest).is_some()
        });
    let reference = entries.next()?;
    entries
        .next()
        .is_none()
        .then_some((reference.function, reference.line.target?))
}

fn lea(scan: &ReferenceScan<'_, '_>, base: usize, offset: usize) -> Option<usize> {
    rip_operand(scan, base, offset, "lea ")
}

fn rip_operand(
    scan: &ReferenceScan<'_, '_>,
    base: usize,
    offset: usize,
    mnemonic: &str,
) -> Option<usize> {
    let at = base.checked_add(offset)?;
    let line = x86::disasm(scan.read(at, 7)?, at, 1).pop()?;
    (line.len == 7 && line.text.starts_with(mnemonic)).then_some(line.target?)
}

fn jump(scan: &ReferenceScan<'_, '_>, base: usize, offset: usize) -> Option<usize> {
    let at = base.checked_add(offset)?;
    let code = scan.read(at, 5)?;
    let target = x86::jump_target(scan, code, at)?;
    (code[0] == 0xe9 && scan.is_code(target)).then_some(target)
}

pub(super) fn channel_action(scan: &ReferenceScan<'_, '_>) -> Option<Locations> {
    // The NotificationCenterView::update body selects the build; every
    // later body is checked against that same profile only.
    BUILDS
        .iter()
        .find_map(|profile| channel_action_for(scan, profile))
}

fn channel_action_for(scan: &ReferenceScan<'_, '_>, profile: &Profile) -> Option<Locations> {
    // NotificationCenterView::update retains its Store, starts the counted read action,
    // and hands the result to the common GPUI completion wrapper.
    let (entry, dispatch_location) = source(
        scan,
        INBOX_VIEW,
        (2734, 17),
        0x570,
        0x976,
        profile.entry,
    )?;
    let (finish_entry, finish_location) = source(
        scan,
        INBOX_VIEW,
        (2734, 47),
        0x59b,
        0x976,
        profile.entry,
    )?;
    if finish_entry != entry {
        return None;
    }
    let finish = pinned_call(
        scan,
        entry,
        0x5b4,
        0x15d,
        profile.finish,
    )?;
    let count = pinned_call(
        scan,
        entry,
        0x536,
        0x64,
        profile.count,
    )?;
    let start = pinned_call(
        scan,
        entry,
        0x58e,
        0x141,
        profile.start,
    )?;
    // The successful dispatch admits a task and writes tag 0x22. The inactive
    // account branch writes its distinct tag 7 through the native error builder.
    let task = pinned_call(
        scan,
        start,
        0xd3,
        0x17a,
        profile.task,
    )?;
    let schedule = pinned_call(
        scan,
        task,
        0x14d,
        0xa2,
        profile.schedule,
    )?;
    pinned_call(
        scan,
        schedule,
        0x7d,
        0xbc,
        profile.admit,
    )?;
    let inactive = pinned_call(
        scan,
        start,
        0x109,
        0xed,
        profile.inactive,
    )?;
    pinned_call(
        scan,
        inactive,
        0xc9,
        0x104,
        profile.inactive_error,
    )?;
    let boxed = pinned_call(
        scan,
        start,
        0x88,
        0xa6,
        profile.boxed,
    )?;
    let allocate = pinned_call(
        scan,
        boxed,
        0x42,
        0x5d,
        profile.allocate,
    )?;
    let table = lea(scan, boxed, 0x63)?;
    if scan.is_code(table)
        || scan.read_usize(table.checked_add(8)?)? != 0x3b8
        || scan.read_usize(table.checked_add(16)?)? != 8
    {
        return None;
    }
    let boxed_drop = scan.read_usize(table)?;
    pinned(
        scan,
        boxed_drop,
        0x6a,
        profile.boxed_drop,
    )?;
    let inner_drop = pinned_call(
        scan,
        boxed_drop,
        0x2d,
        0x81,
        profile.inner_drop,
    )?;
    let drop_ids = jump(scan, inner_drop, 0x75)?;
    pinned(
        scan,
        drop_ids,
        0x2a,
        profile.drop_ids,
    )?;
    let raw_vec_drop = jump(scan, drop_ids, 0x25)?;
    if scan.read(raw_vec_drop, 11)? != b"\xba\x08\x00\x00\x00\x41\xb8\x08\x00\x00\x00" {
        return None;
    }
    let vec_free = jump(scan, raw_vec_drop, 0xb)?;
    pinned(
        scan,
        vec_free,
        0x4e,
        profile.vec_free,
    )?;
    let free = jump(scan, vec_free, 0x44)?;
    pinned(
        scan,
        free,
        0x34,
        profile.free,
    )?;
    if rip_operand(scan, allocate, 0xc, "mov ")? != rip_operand(scan, free, 0x1a, "mov ")? {
        return None;
    }
    let action = scan.read_usize(table.checked_add(24)?)?;
    pinned(
        scan,
        action,
        0x43f,
        profile.action,
    )?;

    // Read-only cache projection, then transfer its native Vec and the original borrowed
    // channel slice to the stock counted future. The inner route applies native read
    // state, queues the resulting bulk action, and releases the counted future and Vec.
    let project = pinned_call(
        scan,
        action,
        0x1e2,
        0x11b,
        profile.project,
    )?;
    let pairs = pinned_call(
        scan,
        project,
        0x38,
        0x154,
        profile.pairs,
    )?;
    pinned_call(
        scan,
        pairs,
        0xaa,
        0x162,
        profile.last_message,
    )?;
    pinned_call(
        scan,
        action,
        0x24b,
        0xd5,
        profile.apply,
    )?;
    let run = pinned_call(
        scan,
        action,
        0x2a6,
        0x257,
        profile.run,
    )?;
    pinned_call(
        scan,
        run,
        0x161,
        0x13e,
        profile.queue,
    )?;
    pinned_call(
        scan,
        run,
        0x1af,
        0x1e3,
        profile.release,
    )?;
    let drop_pairs = pinned_call(
        scan,
        run,
        0x1d1,
        0x2a,
        profile.drop_pairs,
    )?;
    // Workspace channel-menu actions share the same counted guard and common completion
    // wrapper. They derive its account connection from the live Workspace Context.
    let (menu, _) = source(
        scan,
        CHANNEL_MENU,
        (1603, 17),
        0xb0,
        0x122,
        profile.menu,
    )?;
    let call = crate::native_layout_read::call;
    if call(scan, menu, 0x51)? != count || call(scan, menu, 0x10a)? != finish {
        return None;
    }
    let key = pinned_call(
        scan,
        menu,
        0x88,
        0x15,
        profile.key,
    )?;
    if call(scan, menu, 0xe1)? != key {
        return None;
    }
    let checked = pinned_call(
        scan,
        key,
        4,
        0x7c,
        profile.checked,
    )?;
    if scan.read(lea(scan, checked, 0x21)?, WORKSPACE.len())? != WORKSPACE {
        return None;
    }
    let workspace = pinned_call(
        scan,
        checked,
        0x17,
        0x24e,
        profile.workspace,
    )?;
    let pair = jump(scan, key, 0x10)?;
    pinned(
        scan,
        pair,
        0x1e,
        profile.pair,
    )?;
    let identity = call(scan, pair, 0xd)?;
    const IDENTITY_PREFIX: &[u8] = b"\xb8\xb0\x0e\x00\x00\x48\x03\x01\x48\x89\xc1";
    if scan.read(identity, IDENTITY_PREFIX.len())? != IDENTITY_PREFIX
        || scan.read(jump(scan, identity, 0xb)?, 4)? != b"\x48\x8b\x01\xc3"
    {
        return None;
    }
    let active = pinned_call(
        scan,
        start,
        0x50,
        0x55,
        profile.active,
    )?;
    if call(scan, active, 0x35)? != identity {
        return None;
    }
    Some(Locations {
        project,
        drop_pairs,
        workspace,
        identity,
        active,
        dispatch: start,
        finish,
        dispatch_location,
        finish_location,
        count,
        allocate,
        drop_ids,
    })
}
