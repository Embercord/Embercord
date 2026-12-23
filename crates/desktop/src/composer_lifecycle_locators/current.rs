//! File-only current editor subscription, owner Window and native event delivery.
use super::*;
use crate::native_layout_read::{call, pinned};

pub(super) const WINDOW_ID: usize = 0x3958;
const WINDOW_MAP: usize = 0x5c0;
const ENTITY_MAP_WEAK: usize = 0x68;
const OWNER: &[u8] = b"discord_desktop_chat::chat::pane::ChatPaneView";

pub(super) fn locate(
    scan: &ReferenceScan<'_, '_>,
    facts: LifecycleFacts,
    edit: &EditorSubscription,
    subscription: SubscriptionEntry,
    event_type: [u64; 2],
    mut callbacks: BTreeMap<usize, Callback>,
) -> Result<Lifecycle, String> {
    let error = || String::from("current composer owner/Window/entity-map join changed");
    let inline = edit.subscribe;
    exact(
        scan,
        inline,
        0x13b,
        "2266dd64491573fe40f4ff52fad3c3fc139644ea00ff8cf9a952ec005a5fcf28",
    )?;
    let direct = target(scan, inline, 0xf7).ok_or_else(error)?;
    let direct = callbacks.get(&direct).ok_or_else(error)?;
    if direct.words[1..3] != [80, 8]
        || direct.owner_weak != Some(16)
        || direct.model_weak != Some(48)
        || call(scan, inline, 0x113) != Some(subscription.entry)
        || call(scan, inline, 0x2c) != Some(facts.downgrade)
    {
        return Err(error());
    }
    // Both FnMut adapters transfer their two borrowed weak captures and borrow
    // the event and App. FnOnce also releases the matching capture owner.
    exact(
        scan,
        direct.words[0],
        0x32,
        "e2929c1a02b824a4f7ca845d1c3c222bbe5b7edbb3c91d2e32e6a321d5fb84e3",
    )?;
    exact(
        scan,
        direct.words[3],
        0x5b,
        "fdae2fe3da680dc5e297490f2a08347fe81ff4624f4ab9f53af340ef98c8663b",
    )?;
    exact(
        scan,
        direct.words[4],
        0x39,
        "52253ce7d83d22556574350832be6303811c34343ee3b2471e5ab7bdbc669600",
    )?;
    let helper = call(scan, direct.words[4], 0x2e).ok_or_else(error)?;
    let paired = one(
        callbacks
            .values()
            .filter_map(|record| {
                (record.table != direct.table
                    && record.words[1..3] == [64, 8]
                    && record.owner_weak == Some(0)
                    && record.model_weak == Some(32)
                    && call(scan, record.words[4], 0x2b) == Some(helper))
                .then_some(record.table)
            })
            .collect(),
        "current ordinary callback pair",
    )?;
    let main = callbacks.get(&paired).ok_or_else(error)?;
    exact(
        scan,
        main.words[0],
        0x32,
        "15787d3e9649df97eef411de4487205541d482122e2eb5b4e3e18b68313db9e9",
    )?;
    exact(
        scan,
        main.words[3],
        0x58,
        "3319255e5a6bcb625ed695102d571cd7cfb1898f4affdd41451694140dc096bc",
    )?;
    exact(
        scan,
        main.words[4],
        0x36,
        "993473140ec84710ea96b6cdc7b6cc9d1c7c770afd6a05256e34147b3fdd5141",
    )?;
    let direct_table = direct.table;

    exact(
        scan,
        helper,
        0x2cd,
        "913dba5af1bc270e767729eb6af8eeee0ad0c6d266993c225a5483cfad5fd4a8",
    )?;
    let model_upgrade = call(scan, helper, 0x7f).ok_or_else(error)?;
    let pair = call(scan, helper, 0x95).ok_or_else(error)?;
    exact(
        scan,
        model_upgrade,
        0x42,
        "02ce3dd47b43b6114286cd2ab738e19bf044ace3fd52b268caded42446b8b360",
    )?;
    exact(
        scan,
        pair,
        0xb3,
        "5122dbebcac58cef5444a4645203a9ecc1b71e40443bfb675b3ffadefe72f065",
    )?;
    exact(
        scan,
        facts.upgrade,
        0x198,
        "f06d9adc5d6954b42eb4454e931e3187d04bea2b79aa2bc114a07abbbdfd62db",
    )?;
    exact(
        scan,
        edit.editor_drop,
        0x2e,
        "7f84b17eed2eec03bb01fde81ec6fabd86ff1116e792915b095af8d57446ccde",
    )?;
    if call(scan, helper, 0x4f) != Some(facts.upgrade)
        || call(scan, model_upgrade, 0xd) != Some(facts.upgrade)
        || call(scan, pair, 0x90) != Some(edit.editor_drop)
        || call(scan, pair, 0xa1) != Some(edit.editor_drop)
        || call(scan, helper, 0x271) != Some(edit.editor_drop)
        || call(scan, helper, 0x27b) != Some(edit.editor_drop)
        || target(scan, edit.editor_drop, 0x29) != Some(facts.weak_drop)
        || !type_matches(scan, target(scan, helper, 0xe5), event_type)
    {
        return Err(error());
    }
    let window_lookup = window_lookup(scan, inline, helper)?;
    window_update(scan, helper, facts)?;

    // The accumulator's current factory reserves an Entity32 from the App's
    // EntityMap and obtains its retained weak map at +0x28+0x40.
    let factory = edit.factory;
    exact(
        scan,
        factory,
        0x23f,
        "2461283ed9646d361cba27b199fc779c3ea94012794707bc3a91d06359f8c79b",
    )?;
    let reserve = call(scan, factory, 0x42).ok_or_else(error)?;
    exact(
        scan,
        reserve,
        0xa8,
        "374173f2f3f3566b8b909ba1df953b28ab25beabbbbb7f03bcfbe20ffbcd9da8",
    )?;
    let retain = call(scan, reserve, 0x62).ok_or_else(error)?;
    exact(
        scan,
        retain,
        0x4d,
        "fd17325e0196eb8772131204e3f340e672d8bdcf7d25724c3fe96f851a2cdc01",
    )?;
    if !type_matches(scan, target(scan, reserve, 0x71), edit.editor_type) {
        return Err(error());
    }

    let (event_dispatch, event_fold, event_invoke) = invocation(scan, factory)?;
    for (table, record) in &mut callbacks {
        if [direct_table, paired].contains(table) {
            record.owner = String::from_utf8_lossy(OWNER).into_owned();
        }
    }
    Ok(Lifecycle {
        subscribe: subscription.entry,
        subscription_profile: subscription.profile,
        event_type,
        model_type: edit.editor_type,
        callbacks: callbacks.into_values().collect(),
        weak_clone: facts.downgrade,
        weak_drop: facts.weak_drop,
        upgrade: facts.upgrade,
        strong_drop: edit.editor_drop,
        window_lookup,
        window_map: WINDOW_MAP,
        window_id: WINDOW_ID,
        entity_map_weak: ENTITY_MAP_WEAK,
        event_dispatch,
        event_fold,
        event_invoke,
    })
}

fn window_lookup(
    scan: &ReferenceScan<'_, '_>,
    inline: usize,
    helper: usize,
) -> Result<usize, String> {
    let error = || String::from("current composer owner-Window lookup changed");
    let register = call(scan, inline, 0x81).ok_or_else(error)?;
    exact(
        scan,
        register,
        0x1fb,
        "9222af8da700e05864597dfa0d581e2d1ef0b15749997cd1ac9aa857a5eafcc4",
    )?;
    let probe = call(scan, helper, 0x124).ok_or_else(error)?;
    let equality = call(scan, helper, 0x1ad).ok_or_else(error)?;
    let equality_body = x86::disasm(scan.read(equality, 28).ok_or_else(error)?, equality, 8);
    invocation_sequence(
        &equality_body,
        &[
            "movq xmm0,[rcx]",
            "movq xmm1,[rdx]",
            "pcmpeqd xmm1,xmm0",
            "pshufd xmm0,xmm1,50h",
            "movmskpd eax,xmm0",
            "cmp eax,3",
            "sete al",
            "ret",
        ],
    )
    .ok_or_else(error)?;
    // The observer inlines the App map lookup. The standalone native accessor
    // uses the same lookup helpers and returns its value only for the full key.
    let lookup = one(
        scan.code_refs(equality..equality + 1)
            .into_iter()
            .filter_map(|reference| {
                let entry = reference.function;
                (reference.line.addr == entry + 0x9a
                    && call(scan, entry, 0x37) == Some(probe)
                    && pinned(
                        scan,
                        entry,
                        0xfe,
                        "57e178269c080fc6e8f044a2fd5d6b13f722e07afc9b6c323e3e2c8d685ee16c",
                    )
                    .is_some())
                .then_some(entry)
            })
            .collect(),
        "current owner-Window accessor",
    )?;
    // An independent native caller supplies App+0x5c0 and the owner generation
    // pair. It tests a null result before reading both value words.
    one(
        scan.code_refs(lookup..lookup + 1)
            .into_iter()
            .filter_map(|reference| {
                let entry = reference.function;
                (reference.line.addr == entry + 0x966
                    && pinned(
                        scan,
                        entry,
                        0xb76,
                        "9aae425533b2b370c124dd5753f489175632aee35cf25ca2f8ee1013b6613065",
                    )
                    .is_some())
                .then_some(entry)
            })
            .collect(),
        "current native owner-Window accessor caller",
    )?;
    Ok(lookup)
}

fn window_update(
    scan: &ReferenceScan<'_, '_>,
    helper: usize,
    facts: LifecycleFacts,
) -> Result<(), String> {
    let error = || String::from("current composer typed Window and ChatPane join changed");
    let enter = call(scan, helper, 0x23e).ok_or_else(error)?;
    // The entry checks Window index/generation and vacancy, lends the exact
    // Window and App to the typed closure, then restores the native scope.
    exact(
        scan,
        enter,
        0x8a9,
        "789317ec2365d284141d5160c458bb97ba7e0f609acdb543e9e6a9a9de285680",
    )?;
    let enter_table = target(scan, helper, 0x22b).ok_or_else(error)?;
    let entered = closure(scan, enter_table, 16).ok_or_else(error)?;
    exact(
        scan,
        entered,
        0x17b,
        "0f690c85659fa339ccbb8cb31f463f9b1e400aa2017ec91ec8a0ac8b51a3069b",
    )?;
    let dispatch_table = target(scan, entered, 0xd6).ok_or_else(error)?;
    let dispatch = closure(scan, dispatch_table, 24).ok_or_else(error)?;
    exact(
        scan,
        dispatch,
        0xf3,
        "c09f12e9fc632dc8b80c3e08477f8a60e254e69640a5d5bbfc15d270e5a494fb",
    )?;
    if target(scan, entered, 0xe7).and_then(|at| scan.read(at, OWNER.len())) != Some(OWNER)
        || call(scan, entered, 0xfa) != Some(facts.update)
        || !type_matches(
            scan,
            target(scan, dispatch, 0x67),
            [0x937a9962871a7551, 0xc3598759dffd884c],
        )
        || call(scan, dispatch, 0x85) != Some(facts.downgrade)
        || call(scan, dispatch, 0xbf) != Some(facts.weak_drop)
    {
        return Err(error());
    }
    Ok(())
}

fn invocation(
    scan: &ReferenceScan<'_, '_>,
    factory: usize,
) -> Result<(usize, usize, usize), String> {
    let error = || String::from("current composer event dispatch ownership changed");
    let finish = call(scan, factory, 0x213).ok_or_else(error)?;
    exact(
        scan,
        finish,
        0x34,
        "eb3f0f72b0aa9195c72bee1aa25a8a7f669c246b372608852567a744042560bf",
    )?;
    let dispatch = call(scan, finish, 0x18).ok_or_else(error)?;
    exact(
        scan,
        dispatch,
        0x25e0,
        "e43ecb37b5b031f862e428a2c2bc22c4e22259fbd72d2b7e5aa68426e081c370",
    )?;
    let table = target(scan, dispatch, 0x1c81).ok_or_else(error)?;
    // Emit dispatch uses the subscribe registry at App+0x410. The queued owner
    // generation and TypeId come through the event packet, with the original App.
    if scan
        .read_u32(table + 4)
        .and_then(|offset| table.checked_add_signed(offset as i32 as isize))
        != Some(dispatch + 0x1f90)
    {
        return Err(error());
    }
    let fold = call(scan, dispatch, 0x2035).ok_or_else(error)?;
    exact(
        scan,
        fold,
        0x5fd,
        "ccb6b1739845c0dd5d5f8adeb096835683904e577dc73adbac50a1df39406df8",
    )?;
    // The fold compares both owner words and pairs each owning Box with its
    // destructor and deallocation after the invoker checks the complete TypeId.
    let invoke = call(scan, fold, 0x239).ok_or_else(error)?;
    exact(
        scan,
        invoke,
        0x248,
        "81cc5e967c12dabef077871c023b5460cfacbe132a31938883034b0242ff3abb",
    )?;
    Ok((dispatch, fold, invoke))
}

pub(super) fn exact(
    scan: &ReferenceScan<'_, '_>,
    at: usize,
    bytes: usize,
    digest: &str,
) -> Result<(), String> {
    pinned(scan, at, bytes, digest)
        .ok_or_else(|| format!("current composer native body of {bytes:#x} bytes changed"))
}

pub(super) fn target(scan: &ReferenceScan<'_, '_>, at: usize, offset: usize) -> Option<usize> {
    let at = at.checked_add(offset)?;
    x86::disasm(scan.read(at, 15)?, at, 1).first()?.target
}

pub(super) fn closure(scan: &ReferenceScan<'_, '_>, table: usize, bytes: usize) -> Option<usize> {
    (scan.read_usize(table) == Some(0)
        && scan.read_usize(table + 8) == Some(bytes)
        && scan.read_usize(table + 16) == Some(8))
    .then(|| scan.read_usize(table + 32))
    .flatten()
}

pub(super) fn type_matches(
    scan: &ReferenceScan<'_, '_>,
    at: Option<usize>,
    [lo, hi]: [u64; 2],
) -> bool {
    at.is_some_and(|at| {
        scan.read_usize(at) == Some(lo as usize) && scan.read_usize(at + 8) == Some(hi as usize)
    })
}

pub(super) fn named_entry(
    scan: &ReferenceScan<'_, '_>,
    name: &[u8],
    bytes: usize,
    digest: &str,
) -> Result<usize, String> {
    let candidates = scan.find_bytes(name).into_iter().flat_map(|at| {
        scan.code_refs(at..at + 1)
            .into_iter()
            .filter_map(|reference| {
                pinned(scan, reference.function, bytes, digest).map(|()| reference.function)
            })
    });
    let label = std::str::from_utf8(name).unwrap_or("native component");
    one(candidates.collect(), label)
}

pub(super) fn friends_render(scan: &ReferenceScan<'_, '_>) -> Result<usize, String> {
    named_entry(
        scan,
        b"friends-search",
        0x260c,
        "d8f337e1f1ae2f34010b76093e6064f1c1e2f7978d5522652cf8b9cdd03f37b0",
    )
}
