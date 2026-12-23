//! File-only join from the RichText change producer to the ordinary typing scheduler.
use serde::{Deserialize, Serialize};
use crate::{
    composer_insertion_locators::Metadata,
    composer_lifecycle_locators::{Lifecycle, SubscriptionProfile},
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    pub(super) notify: usize,
    pub(super) main_table: usize,
}

fn target(scan: &ReferenceScan<'_, '_>, entry: usize, offset: usize) -> Option<usize> {
    let at = entry.checked_add(offset)?;
    x86::disasm(scan.read(at, 15)?, at, 1).first()?.target
}

fn one(mut candidates: impl Iterator<Item = usize>) -> Option<usize> {
    let found = candidates.next()?;
    candidates.next().is_none().then_some(found)
}

fn type_id(scan: &ReferenceScan<'_, '_>, at: usize) -> Option<[u64; 2]> {
    Some([
        scan.read_usize(at)? as u64,
        scan.read_usize(at.checked_add(8)?)? as u64,
    ])
}

fn producer(
    scan: &ReferenceScan<'_, '_>,
    life: &Lifecycle,
    replacement: Metadata,
) -> Option<usize> {
    let notify = replacement.notify;
    // Both replace paths and the typed clear setter set their text and caret before entering
    // this notifier. Keep the fixture away from its layout bookkeeping and all observers.
    pinned(
        scan,
        notify,
        0x11d,
        "5fb86694d99335c81e9851e4aa0e23ce84381da1c477a9570dc02a3fa49d11a1",
    )?;
    let emit = pinned_call(
        scan,
        notify,
        0x9b,
        0x175,
        "f9abaf07e8e29277ca1988ce1845cdf910c9789c0d72b37b3a0ffc8a29229eec",
    )?;
    if type_id(scan, target(scan, emit, 0xde)?)? != life.event_type {
        return None;
    }
    let replace = replacement.replace_selection;
    pinned(
        scan,
        replace,
        0x45c,
        "b423076bd327ea9dccdb2914e4242c224ef4a5188be33635630205ff32b40130",
    )?;
    let delegate = pinned_call(
        scan,
        replace,
        0x3a2,
        0x3d5,
        "7a922ec7bf60e1d400a8f073dc70c6f7fd634deda90cb7dbc4e578f200d54e5e",
    )?;
    pinned(
        scan,
        replacement.clear_setter,
        0x27d,
        "12ba109e952fdb6ecab6f20649ee868bb050ddfb34e0e030dbdefef0007f619a",
    )?;
    for (writer, site) in [
        (replace, 0x42a),
        (delegate, 0x376),
        (replacement.clear_setter, 0x233),
    ] {
        if call(scan, writer, site)? != notify {
            return None;
        }
    }
    Some(notify)
}

fn ordinary_change_service(
    scan: &ReferenceScan<'_, '_>,
    life: &Lifecycle,
) -> Option<(usize, usize)> {
    let main = life.callbacks.iter().filter(|callback| {
        callback.owner == "discord_desktop_chat::chat::pane::ChatPaneView"
            && callback.words[1..3] == [64, 8]
            && callback.model_weak == Some(32)
            && pinned(
                scan,
                callback.words[4],
                0x36,
                "993473140ec84710ea96b6cdc7b6cc9d1c7c770afd6a05256e34147b3fdd5141",
            )
            .is_some()
    });
    let main_table = one(main.map(|callback| callback.table))?;
    let callback = life.callbacks.iter().find(|row| row.table == main_table)?;
    let table = target(scan, callback.words[4], 0x12)?;
    if scan.read_usize(table)? != 0
        || scan.read_usize(table.checked_add(8)?)? != 0
        || scan.read_usize(table.checked_add(16)?)? != 1
    {
        return None;
    }
    let handler = scan.read_usize(table.checked_add(32)?)?;
    pinned(
        scan,
        handler,
        0xfa,
        "ee2ee4dde15fed262ae2edb4041c3e21b502a802aab01616a7000d037e4b6979",
    )?;
    let jump_table = target(scan, handler, 0x29)?;
    if jump_table.checked_add_signed(scan.read_u32(jump_table)? as i32 as isize)?
        != handler.checked_add(0x39)?
    {
        return None;
    }
    let getter = pinned_call(
        scan,
        handler,
        0x43,
        0x30,
        "e54d5d7cd0a7ce28111f7d6a7d8c9a6758f18aa16f26c78b0b0a66eb6da17469",
    )?;
    let reader = pinned_call(
        scan,
        getter,
        0x1b,
        0x79,
        "25d8f743e6b1e4e2c63b5ba65d226713e4e063ceca8b31bd8313cbabd438a52c",
    )?;
    let key = target(scan, reader, 0xd)?;
    if type_id(scan, key)? != type_id(scan, target(scan, reader, 0x47)?)? {
        return None;
    }
    // Recover slot 0 from the native publisher for the same service type read by the handler.
    let publish = one(scan
        .code_refs(key..key.checked_add(1)?)
        .into_iter()
        .filter_map(|reference| {
            let function = reference.function;
            (reference.line.addr == function.checked_add(0x17)?
                && pinned(
                    scan,
                    function,
                    0x6a,
                    "e996215ea1a878c062e1a7c7b853b55159b696181ef19f6cf3210147c1201956",
                )
                .is_some())
            .then_some(function)
        }))?;
    let install = one(scan
        .code_refs(publish..publish.checked_add(1)?)
        .into_iter()
        .filter_map(|reference| {
            let function = reference.function;
            (reference.line.addr == function.checked_add(0x801)?
                && pinned(
                    scan,
                    function,
                    0x164e,
                    "b5f8bbbd9401f021ea0536740bbedb49c111d17abc183ee814b2badb2249c5d8",
                )
                .is_some())
            .then_some(function)
        }))?;
    let callbacks = target(scan, install, 0x7f0)?;
    let adapter = scan.read_usize(callbacks)?;
    if scan.read(adapter, 1)? != [0xe9] {
        return None;
    }
    let change = target(scan, adapter, 0)?;
    pinned(
        scan,
        change,
        0xe7a,
        "86710aec8909b1e39708fa8b3bf0ada8b2d0d5282c1a6a68726e847720487588",
    )?;
    Some((main_table, change))
}

fn typing_branch(scan: &ReferenceScan<'_, '_>, change: usize) -> Option<()> {
    // The callback reads the ordinary native editor before it schedules outbound typing.
    let schedule = pinned_call(
        scan,
        change,
        0xbc8,
        0x1a0,
        "c72b906a907d4097c07659727b04711e374a4b3f52d1cbbe786072fa668bfbdf",
    )?;
    let future = pinned_call(
        scan,
        schedule,
        0x145,
        0x46d,
        "5e1c0ee30b924bfa812418c91e8ce08e599733e26fb66a98343298c3bd9cb8b1",
    )?;
    let poll_table = target(scan, future, 0x3e5)?;
    if scan.read_usize(poll_table.checked_add(8)?)? != 0x330
        || scan.read_usize(poll_table.checked_add(16)?)? != 8
    {
        return None;
    }
    let poll = scan.read_usize(poll_table.checked_add(24)?)?;
    pinned(
        scan,
        poll,
        0xbd9,
        "bfb21b1bbe99546e7a09902d54f724a9aafe62f5133aba52202e4e7258764bde",
    )?;
    let witness = b"typing failed";
    (scan.read(target(scan, poll, 0x9e3)?, witness.len())? == witness).then_some(())
}

pub(super) fn locate(
    scan: &ReferenceScan<'_, '_>,
    life: &Lifecycle,
    replacement: Metadata,
) -> Result<Prepared, String> {
    if life.subscription_profile != SubscriptionProfile::Official
        || life.model_type != replacement.model_type
        || replacement.weak_pointer != 8
    {
        return Err("Timestamp editor change event requires the official RichText owner".into());
    }
    let notify =
        producer(scan, life, replacement).ok_or("Timestamp editor change producer changed")?;
    let (main_table, change) = ordinary_change_service(scan, life)
        .ok_or("Timestamp main editor change service changed")?;
    typing_branch(scan, change).ok_or("Timestamp editor typing branch changed")?;
    Ok(Prepared { notify, main_table })
}
