//! File-only current editor subscription, owner Window and native event delivery.
use super::*;
use crate::native_layout_read::call;
pub(super) use crate::command_runtime::official_locators::{Build, Digest};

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
    // The inline subscription body selects the signed build for this whole proof.
    let (build, ()) = select(|build| {
        exact(
            scan,
            build,
            inline,
            0x13b,
            [
                "2266dd64491573fe40f4ff52fad3c3fc139644ea00ff8cf9a952ec005a5fcf28",
                "22060df81cf28dff11eb03f0fde8209b55201bf7647350f70b2ced5d306bf8f2",
            ],
        )
    })?;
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
        build,
        direct.words[0],
        0x32,
        [
            "e2929c1a02b824a4f7ca845d1c3c222bbe5b7edbb3c91d2e32e6a321d5fb84e3",
            "e2929c1a02b824a4f7ca845d1c3c222bbe5b7edbb3c91d2e32e6a321d5fb84e3",
        ],
    )?;
    exact(
        scan,
        build,
        direct.words[3],
        0x5b,
        [
            "fdae2fe3da680dc5e297490f2a08347fe81ff4624f4ab9f53af340ef98c8663b",
            "1867e03e7a332200e089b6be9d57e797d3f06e64cd96f098f691f0f4dfe622d1",
        ],
    )?;
    exact(
        scan,
        build,
        direct.words[4],
        0x39,
        [
            "52253ce7d83d22556574350832be6303811c34343ee3b2471e5ab7bdbc669600",
            "a4977a5a08d1046a0ddb668231b58f07e00d05362ba0ca35f0bb72027cc1dbd9",
        ],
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
        build,
        main.words[0],
        0x32,
        [
            "15787d3e9649df97eef411de4487205541d482122e2eb5b4e3e18b68313db9e9",
            "15787d3e9649df97eef411de4487205541d482122e2eb5b4e3e18b68313db9e9",
        ],
    )?;
    exact(
        scan,
        build,
        main.words[3],
        0x58,
        [
            "3319255e5a6bcb625ed695102d571cd7cfb1898f4affdd41451694140dc096bc",
            "677b36cd057ece67988046090cd71f524bad6f2f5adaa3eef290061b6195d641",
        ],
    )?;
    exact(
        scan,
        build,
        main.words[4],
        0x36,
        [
            "993473140ec84710ea96b6cdc7b6cc9d1c7c770afd6a05256e34147b3fdd5141",
            "b1ef5fccd94a6166413d280aac359bf9f5a5f6eab5dced2597834cc8bd982eb6",
        ],
    )?;
    let direct_table = direct.table;

    exact(
        scan,
        build,
        helper,
        0x2cd,
        [
            "913dba5af1bc270e767729eb6af8eeee0ad0c6d266993c225a5483cfad5fd4a8",
            "04431ec294aa63d3f64082c5aa7dc16391e53283ef820a02574f0465feb5b95a",
        ],
    )?;
    let model_upgrade = call(scan, helper, 0x7f).ok_or_else(error)?;
    let pair = call(scan, helper, 0x95).ok_or_else(error)?;
    exact(
        scan,
        build,
        model_upgrade,
        0x42,
        [
            "02ce3dd47b43b6114286cd2ab738e19bf044ace3fd52b268caded42446b8b360",
            "02ce3dd47b43b6114286cd2ab738e19bf044ace3fd52b268caded42446b8b360",
        ],
    )?;
    exact(
        scan,
        build,
        pair,
        0xb3,
        [
            "5122dbebcac58cef5444a4645203a9ecc1b71e40443bfb675b3ffadefe72f065",
            "5122dbebcac58cef5444a4645203a9ecc1b71e40443bfb675b3ffadefe72f065",
        ],
    )?;
    exact(
        scan,
        build,
        facts.upgrade,
        0x198,
        [
            "f06d9adc5d6954b42eb4454e931e3187d04bea2b79aa2bc114a07abbbdfd62db",
            "617f553b62e00c70002c532d946b17554deda3ff777c745ebc5ce1ad764ca8e1",
        ],
    )?;
    exact(
        scan,
        build,
        edit.editor_drop,
        0x2e,
        [
            "7f84b17eed2eec03bb01fde81ec6fabd86ff1116e792915b095af8d57446ccde",
            "7f84b17eed2eec03bb01fde81ec6fabd86ff1116e792915b095af8d57446ccde",
        ],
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
    let window_lookup = window_lookup(scan, build, inline, helper)?;
    window_update(scan, build, helper, facts)?;

    // The accumulator's current factory reserves an Entity32 from the App's
    // EntityMap and obtains its retained weak map at +0x28+0x40.
    let factory = edit.factory;
    exact(
        scan,
        build,
        factory,
        0x23f,
        [
            "2461283ed9646d361cba27b199fc779c3ea94012794707bc3a91d06359f8c79b",
            "90797dba502de375ea51b83045acb43c7ec85234711fc5fd0a2773405179ffda",
        ],
    )?;
    let reserve = call(scan, factory, 0x42).ok_or_else(error)?;
    exact(
        scan,
        build,
        reserve,
        0xa8,
        [
            "374173f2f3f3566b8b909ba1df953b28ab25beabbbbb7f03bcfbe20ffbcd9da8",
            "d815df2842dd2902670938920faa41e1489aa91626a5f535958980bb0054f744",
        ],
    )?;
    let retain = call(scan, reserve, 0x62).ok_or_else(error)?;
    exact(
        scan,
        build,
        retain,
        0x4d,
        [
            "fd17325e0196eb8772131204e3f340e672d8bdcf7d25724c3fe96f851a2cdc01",
            "4b4a28a37f2f7dceebb42cca46419514f386d52bdc3e0667feb93c824be7bbb0",
        ],
    )?;
    if !type_matches(scan, target(scan, reserve, 0x71), edit.editor_type) {
        return Err(error());
    }

    let (event_dispatch, event_fold, event_invoke) = invocation(scan, build, factory)?;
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
    build: Build,
    inline: usize,
    helper: usize,
) -> Result<usize, String> {
    let error = || String::from("current composer owner-Window lookup changed");
    let register = call(scan, inline, 0x81).ok_or_else(error)?;
    exact(
        scan,
        build,
        register,
        0x1fb,
        [
            "9222af8da700e05864597dfa0d581e2d1ef0b15749997cd1ac9aa857a5eafcc4",
            "60431e9d8dff10348cef9cb17f99ba3a944adf357edc0ac13adef6489068bd26",
        ],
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
                        build,
                        entry,
                        0xfe,
                        [
                            "57e178269c080fc6e8f044a2fd5d6b13f722e07afc9b6c323e3e2c8d685ee16c",
                            "cd10b4e239ffd67c25f26c6b51cd0c96d58406ceb61b047d2775446e339b8ba7",
                        ],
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
                        build,
                        entry,
                        0xb76,
                        [
                            "9aae425533b2b370c124dd5753f489175632aee35cf25ca2f8ee1013b6613065",
                            "35790d6566e1f8416351eaadfb376a3124bf037fdda3b989d7491be27d15f408",
                        ],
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
    build: Build,
    helper: usize,
    facts: LifecycleFacts,
) -> Result<(), String> {
    let error = || String::from("current composer typed Window and ChatPane join changed");
    let enter = call(scan, helper, 0x23e).ok_or_else(error)?;
    // The entry checks Window index/generation and vacancy, lends the exact
    // Window and App to the typed closure, then restores the native scope.
    exact(
        scan,
        build,
        enter,
        0x8a9,
        [
            "789317ec2365d284141d5160c458bb97ba7e0f609acdb543e9e6a9a9de285680",
            "d958c03611854cd20959b64d1fe797ccf7d0d15ee5eea8b79852ada38930d439",
        ],
    )?;
    let enter_table = target(scan, helper, 0x22b).ok_or_else(error)?;
    let entered = closure(scan, enter_table, 16).ok_or_else(error)?;
    exact(
        scan,
        build,
        entered,
        0x17b,
        [
            "0f690c85659fa339ccbb8cb31f463f9b1e400aa2017ec91ec8a0ac8b51a3069b",
            "9428acaf9407d2f2d691dd62fc9cf7fb12e37e0a158fbd69d9abb7938b3251ea",
        ],
    )?;
    let dispatch_table = target(scan, entered, 0xd6).ok_or_else(error)?;
    let dispatch = closure(scan, dispatch_table, 24).ok_or_else(error)?;
    exact(
        scan,
        build,
        dispatch,
        0xf3,
        [
            "c09f12e9fc632dc8b80c3e08477f8a60e254e69640a5d5bbfc15d270e5a494fb",
            "70af9955bc2cdfa328834c48fa618abadd1202dc5ada76b06ea14f1d795abdb8",
        ],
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
    build: Build,
    factory: usize,
) -> Result<(usize, usize, usize), String> {
    let error = || String::from("current composer event dispatch ownership changed");
    let finish = call(scan, factory, 0x213).ok_or_else(error)?;
    exact(
        scan,
        build,
        finish,
        0x34,
        [
            "eb3f0f72b0aa9195c72bee1aa25a8a7f669c246b372608852567a744042560bf",
            "eb3f0f72b0aa9195c72bee1aa25a8a7f669c246b372608852567a744042560bf",
        ],
    )?;
    let dispatch = call(scan, finish, 0x18).ok_or_else(error)?;
    exact(
        scan,
        build,
        dispatch,
        0x25e0,
        [
            "e43ecb37b5b031f862e428a2c2bc22c4e22259fbd72d2b7e5aa68426e081c370",
            "9765ef68a289f5bbd5cdb13e36059072b69cdabfd35367e59b818b903f877301",
        ],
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
        build,
        fold,
        0x5fd,
        [
            "ccb6b1739845c0dd5d5f8adeb096835683904e577dc73adbac50a1df39406df8",
            "bbb26016940ed5c23c50e730ad2789a869d1823a8af105b078c6c47ca4c1921a",
        ],
    )?;
    // The fold compares both owner words and pairs each owning Box with its
    // destructor and deallocation after the invoker checks the complete TypeId.
    let invoke = call(scan, fold, 0x239).ok_or_else(error)?;
    exact(
        scan,
        build,
        invoke,
        0x248,
        [
            "81cc5e967c12dabef077871c023b5460cfacbe132a31938883034b0242ff3abb",
            "5d28d5790bd3a2f86d7fea3454ebf4edbd5d78f0173e904b867a5a058e214e84",
        ],
    )?;
    Ok((dispatch, fold, invoke))
}

/// Runs an independent proof for each signed build. Its first exact body selects the
/// build, so every later digest of that proof belongs to the same build.
pub(super) fn select<T>(
    mut proof: impl FnMut(Build) -> Result<T, String>,
) -> Result<(Build, T), String> {
    let mut error = String::new();
    for build in Build::ALL {
        match proof(build) {
            Ok(found) => return Ok((build, found)),
            Err(failed) => error = failed,
        }
    }
    Err(error)
}

pub(super) fn pinned(
    scan: &ReferenceScan<'_, '_>,
    build: Build,
    at: usize,
    bytes: usize,
    digest: Digest,
) -> Option<()> {
    crate::native_layout_read::pinned(scan, at, bytes, digest[build as usize])
}

pub(super) fn pinned_call(
    scan: &ReferenceScan<'_, '_>,
    build: Build,
    caller: usize,
    offset: usize,
    bytes: usize,
    digest: Digest,
) -> Option<usize> {
    crate::native_layout_read::pinned_call(scan, caller, offset, bytes, digest[build as usize])
}

pub(super) fn exact(
    scan: &ReferenceScan<'_, '_>,
    build: Build,
    at: usize,
    bytes: usize,
    digest: Digest,
) -> Result<(), String> {
    pinned(scan, build, at, bytes, digest)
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
    build: Build,
    name: &[u8],
    bytes: usize,
    digest: Digest,
) -> Result<usize, String> {
    let candidates = scan.find_bytes(name).into_iter().flat_map(|at| {
        scan.code_refs(at..at + 1)
            .into_iter()
            .filter_map(|reference| {
                pinned(scan, build, reference.function, bytes, digest).map(|()| reference.function)
            })
    });
    let label = std::str::from_utf8(name).unwrap_or("native component");
    one(candidates.collect(), label)
}

/// The Friends render body also selects the build of the proofs that start from it.
pub(super) fn friends_render(scan: &ReferenceScan<'_, '_>) -> Result<(Build, usize), String> {
    select(|build| {
        named_entry(
            scan,
            build,
            b"friends-search",
            0x260c,
            [
                "d8f337e1f1ae2f34010b76093e6064f1c1e2f7978d5522652cf8b9cdd03f37b0",
                "19bcce6f19f7e0ac74d485b8d8ee5867fed584e429172e40a8ed2d9d6a93c663",
            ],
        )
    })
}
