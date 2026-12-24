//! Signed Phoenix 2.0.101989 and 2.0.102170 Win64. The stock Settings task needs only the account's
//! shared native runtime and its owned operation, while completion belongs to Settings.

use crate::{
    command_runtime::official_locators::{Build, Digest},
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use embercord_core::install::sha256;
use phoenix_hook::x86;

pub(super) struct Locations {
    pub(super) clone_string: usize,
    pub(super) drop_string: usize,
    pub(super) activity: usize,
    pub(super) workspace: usize,
    pub(super) spawn: usize,
    pub(super) drop_receiver: usize,
}

/// Exact bodies indexed by [`Build`]. Every size, call offset and data check
/// is shared; 2.0.102170 only relocated the embedded addresses.
const DISPATCH: Digest = [
    "482de97299152ed93b072e84a3c4cbaeaaf411f8f4ed828f1165fe4cac371848",
    "b4a9edb4eea9f4470a10dfb6aa6357c3cba5d6638b2217d69a986a6fe8b3d65b",
];
const UPDATE: Digest = [
    "1c0ff2c2991565a05d8578baef1d99bb7559f0975be6040254f585d557bd63a6",
    "a5b51d917c5a13c4bd19549ad37cb0cbc6b239938ab0a0f9732e72818192ff80",
];
const CLONE_STRING: Digest = [
    "b3056dbfc7bd6490de79281c32510330011e15b991eb04d7f2e03401193b8ce0",
    "82b769b4204122594324d917543875d9317a880bf2ef5c75d45d7a086762afaf",
];
const SPAWN: Digest = [
    "20a906d459e9a5bcc31ebe59715b1aebffa5c205b9a32fced52e4bf947571f18",
    "78644476afb5df21c729360efbc677548be20c51e583d88e8bee08fa3acc83b1",
];
const TASK: Digest = [
    "9357b13954620d78c7c56050d9b061d99c40498804710439ea1305009ba44855",
    "a9d33adfc1300bec4407269f68486e3dd68b702e1f626af4e7d2ea10a975e39c",
];
const MAKE: Digest = [
    "6f880182c59807bb8735e5f6fe31ba838dc7dd41a8fb29a52b9c1b0a8849de85",
    "746327c87fc2f1ae4dca1e45e6e9eb3dc09ed84566568d87ea510e99e56e659e",
];
const CANCEL: Digest = [
    "ca0fa01072db734483c76e1944328146f97e7a89affd91c736e640e87ad8b9a3",
    "ca0fa01072db734483c76e1944328146f97e7a89affd91c736e640e87ad8b9a3",
];
const CANCEL_INNER: Digest = [
    "12bf8c3c308178c92f631002ec372cd71172110b0daf17dd6ff2349961ec59f6",
    "84653eabef0d4c7356a718159234adb2e497811e19459ccb10b2acf4a26020de",
];
const POLL: Digest = [
    "29e68947c5623c0d9f3e14ea3501b089db38df2ffd4c754376d25b181adf7c38",
    "3af41cbea7c83698658a6e5a19a34378b468888fcedce3e113e797d849b0ee0b",
];
const POLL_INNER: Digest = [
    "ce9283c3741eb22c861654b3dd5b51535783c7af7ce4f0296617f526efff4b0d",
    "f5df7b52c1ea1e74c08dd2c24cda63975b91d41b2d964eb2b943a92959380ce1",
];
const DROP_STRING: Digest = [
    "2b5f0f8f2e059718fdf0d0865ea5a34a4ac5f66ceb37be76464eb9e76856c0e9",
    "2b5f0f8f2e059718fdf0d0865ea5a34a4ac5f66ceb37be76464eb9e76856c0e9",
];
const POLL_RESULT: Digest = [
    "d8843486e86ac99df4433d679734bcc7504c3e5902856551865862d1f5efd8ac",
    "0c8f5a8ad6b7d57645b3924fdf05ba1b6de60d2ce710d087d40d01c0037d8f0d",
];
const POLL_COMPLETION: Digest = [
    "a8fbb06835144f55801c434f86732d0fc31a4fa5fc8069401da2d2fa66f869cf",
    "5e00df1ba0467d26bceb37d14c2e236bc794ccdb7d9c22520834fc1e78188efb",
];
const DROP_RECEIVER: Digest = [
    "f8aa505d650feb9cb2d8c06fbbc99352ac2fec692f415cce16eac18bbd84798b",
    "3d5a7c8fde4d581ce3c515f65c418b2ef1b841f40f71d272e8e384d5633bb5af",
];
const RECEIVER_INNER: Digest = [
    "7fe8376e138fc45e59e38af92abfc82772d392a842f93a6f00ff6dc4919548ba",
    "316bdee9488418d4107c3af79abdd602839e92832b53cc361d2b0dfd562db74e",
];
const EXECUTOR: Digest = [
    "3cd339bb5842dc157bdbc81a7657af88e801da2a87a076c8c5e0aba7513d4519",
    "b56cc724130a44b7a52a525b84b8d320294b7fb07390fa47baf467a27da53b52",
];
const EXECUTOR_INNER: Digest = [
    "9bebce9851c6aaec772263682912028a67109cc21e66e09334edd07bf9315ecb",
    "13ad47acf1e58e4390487d71b70df7041c9a7be2ba6e66cba6318c35337c7b72",
];
const SETTINGS: Digest = [
    "faeba45ab8201af00b231ee7ea8e4fd9710db6d32c870dc67c9896e8905f1812",
    "131d6befc4b9077cfd5b2c666427bc39afe6ff97c1494052c0dc233fd5788c72",
];
const DEPENDENCIES: Digest = [
    "27278f816e065ac9e6d9da954049f1e2a36140759bfdb71c531be901d847dd24",
    "c6d0673122eba318190747ac194285d2665482c8edc725589c45ecfbffc83af5",
];
const FACTORY: Digest = [
    "340f4abeabd7825f4dcaa553bffa09ef300bba5448da112d00c33e08762f41a7",
    "b754be74f84ef65496ac8d7ed9a4731d197f7169e673b662b1a800c67386e7c0",
];
const PLACEMENT: Digest = [
    "43c2d1d2af65d8e5cc89fb1f29f142a2302ffc880b3b6eb7b0d0a9aaf124e89c",
    "2a8df8193be8f8e521af6934a8694251a24994a912484a8830b3938730e610a7",
];
const OWNER: Digest = [
    "85d83ebdad651b06d6dd622db44d85db42e16fb3e4a23c0076c0350780fe114d",
    "a1ed1a9a9d1251f87ee268ac242fb63ada460068224a970a2d5cdd3d2033824e",
];
const LOOKUP: Digest = [
    "9e88907cf7f69d7c58f9db174af2e5417ff545436667bf206d19617f44b8051b",
    "498f54ba4c8a75b06450f42d8b483a2bfb49d5ae194dc75c4100e14d441479f0",
];

pub(super) fn locate(scan: &ReferenceScan<'_, '_>, stock_card: usize) -> Option<Locations> {
    let activity = rip(scan, stock_card, 0x7a4, b"\x4c\x8d\x05")?;
    if !scan.is_code(activity)
        || scan.read(activity, 12)? != b"\x0f\xb6\xc1\xc1\xe0\x18\x0d\x02\x02\x02\0\xc3"
    {
        return None;
    }

    // The Settings dispatcher calls the activity operation with the two owned strings and
    // the packed stock change. It retains Store once and moves the 0x50-byte input to spawn.
    // The dispatcher body names the signed build for every later body.
    let (dispatch, build) = Build::ALL.into_iter().find_map(|build| {
        super::super::locate::body(
            scan,
            b"\x55\x41\x57\x41\x56\x41\x55\x41\x54\x56\x57\x53\x48\x81\xec\xb8\x05\0\0\x48\x8d\xac\x24\x80\0\0\0\x48\xc7\x85\x30",
            0x157b,
            DISPATCH[build as usize],
        )
        .map(|at| (at, build))
    })?;
    let update = pinned_call(
        scan,
        dispatch,
        0xe41,
        0x33e,
        UPDATE[build as usize],
    )?;
    let clone_string = pinned_call(
        scan,
        update,
        0x44,
        0x76,
        CLONE_STRING[build as usize],
    )?;
    if call(scan, update, 0x5f)? != clone_string {
        return None;
    }
    let spawn = pinned_call(
        scan,
        update,
        0x17e,
        0xaf,
        SPAWN[build as usize],
    )?;

    // The task keeps the original Store and strings independently of its result receiver.
    // The receiver is touched by the spawned task only after the actual operation resolves.
    pinned_call(
        scan,
        spawn,
        0x38,
        0xb8,
        TASK[build as usize],
    )?;
    let make = pinned_call(
        scan,
        spawn,
        0x77,
        0xd1,
        MAKE[build as usize],
    )?;
    let future = rip(scan, make, 0x57, b"\x48\x8d\x05")?;
    let cancel = scan.read_usize(future)?;
    pinned(
        scan,
        cancel,
        0x71,
        CANCEL[build as usize],
    )?;
    pinned_call(
        scan,
        cancel,
        0x2a,
        0x99,
        CANCEL_INNER[build as usize],
    )?;
    let poll = table_method(scan, future, 0xb8)?;
    pinned(
        scan,
        poll,
        0x24a,
        POLL[build as usize],
    )?;
    pinned_call(
        scan,
        poll,
        0xd1,
        0x7d,
        POLL_INNER[build as usize],
    )?;
    let drop_string = pinned_call(
        scan,
        poll,
        0x161,
        0x2a,
        DROP_STRING[build as usize],
    )?;
    if call(scan, poll, 0x172)? != drop_string {
        return None;
    }
    pinned_call(
        scan,
        poll,
        0x1c3,
        0x201,
        POLL_RESULT[build as usize],
    )?;
    let completion = rip(scan, update, 0x2a8, b"\x4c\x8d\x0d")?;
    let poll_completion = table_method(scan, completion, 0x140)?;
    pinned(
        scan,
        poll_completion,
        0x4e2,
        POLL_COMPLETION[build as usize],
    )?;
    let drop_receiver = pinned_call(
        scan,
        poll_completion,
        0x1a8,
        0x3e,
        DROP_RECEIVER[build as usize],
    )?;
    pinned_call(
        scan,
        drop_receiver,
        0x16,
        0xea,
        RECEIVER_INNER[build as usize],
    )?;

    let schedule = call(scan, spawn, 0x8b)?;
    if sha256(scan.read(schedule, 0x15)?)
        != "3633c1fdcd5018c2d2058b9437cd9b18407353edadcbbab240439cae012c94a3"
    {
        return None;
    }
    let branch = schedule.checked_add(5)?;
    let executor = x86::jump_target(scan, scan.read(branch, 5)?, branch)?;
    pinned(
        scan,
        executor,
        0x5c,
        EXECUTOR[build as usize],
    )?;
    pinned_call(
        scan,
        executor,
        0x4a,
        0x3f,
        EXECUTOR_INNER[build as usize],
    )?;

    // Settings and Workspace acquire the same window/account runtime dependency block.
    // The Workspace factory retains its executor at +8 and Store at +0x20, then moves that
    // block to the beginning of the typed Workspace. Only that prefix is used by spawn.
    let settings = super::super::locate::body(
        scan,
        b"\x55\x56\x57\x48\x81\xec\x90\0\0\0\x48\x8d\xac\x24\x80\0\0\0\x48\xc7\x45\x08\xfe\xff\xff\xff\x4c\x89\xce\x48\x89",
        0x113,
        SETTINGS[build as usize],
    )?;
    let dependencies = pinned_call(
        scan,
        settings,
        0x26,
        0xd4,
        DEPENDENCIES[build as usize],
    )?;
    let factory = super::super::locate::body(
        scan,
        b"\x55\x41\x57\x41\x56\x41\x55\x41\x54\x56\x57\x53\xb8\x18\x25\0\0",
        0x1eab,
        FACTORY[build as usize],
    )?;
    if call(scan, factory, 0x18c)? != dependencies {
        return None;
    }
    pinned_call(
        scan,
        factory,
        0x1cc7,
        0x287,
        PLACEMENT[build as usize],
    )?;
    let workspace = workspace_reader(scan, build)?;

    Some(Locations {
        clone_string,
        drop_string,
        activity,
        workspace,
        spawn,
        drop_receiver,
    })
}

fn workspace_reader(scan: &ReferenceScan<'_, '_>, build: Build) -> Option<usize> {
    // Same typed non-owning Workspace Context reader used by the retained Store getter.
    let typename = b"discord_desktop_workspace::workspace::Workspace";
    let owner = unique(scan.find_bytes(typename).into_iter().flat_map(|at| {
        scan.code_refs(at..at + 1)
            .into_iter()
            .filter_map(|reference| {
                let start = reference.function;
                (start.checked_add(0x21)? == reference.line.addr).then_some(())?;
                pinned(
                    scan,
                    start,
                    0x7c,
                    OWNER[build as usize],
                )?;
                Some(start)
            })
    }))?;
    let lookup = pinned_call(
        scan,
        owner,
        0x17,
        0x24e,
        LOOKUP[build as usize],
    )?;
    let branch = b"\x8b\x41\x08\x8b\x51\x0c\x4c\x8b\x01\x89\xc1";
    unique(scan.find_bytes_iter(branch).filter(|&start| {
        if !scan.is_code(start) {
            return false;
        }
        let Some(at) = start.checked_add(branch.len()) else {
            return false;
        };
        scan.read(at, 5).is_some_and(|bytes| {
            bytes[0] == 0xe9 && x86::jump_target(scan, bytes, at) == Some(lookup)
        })
    }))
}

fn unique<T>(mut values: impl Iterator<Item = T>) -> Option<T> {
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

fn table_method(scan: &ReferenceScan<'_, '_>, table: usize, layout: usize) -> Option<usize> {
    if scan.read_usize(table.checked_add(8)?)? != layout
        || scan.read_usize(table.checked_add(16)?)? != 8
    {
        return None;
    }
    scan.read_usize(table.checked_add(24)?)
}

fn rip(scan: &ReferenceScan<'_, '_>, base: usize, offset: usize, opcode: &[u8]) -> Option<usize> {
    let at = base.checked_add(offset)?;
    let len = opcode.len() + 4;
    let displacement = scan.read(at, len)?.strip_prefix(opcode)?;
    at.checked_add(len)?
        .checked_add_signed(i32::from_le_bytes(displacement.try_into().ok()?) as isize)
}
