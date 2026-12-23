//! Search-specific native subscription provenance. No live scanning or address fallbacks.
use serde::{Deserialize, Serialize};
use super::{
    Lifecycle, SubscriptionProfile, body, calls, current, has, invocation_sequence as sequence,
};
use crate::{
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Search {
    pub guild_table: usize,
    #[cfg(feature = "native-development-hooks")]
    pub guild_reader: Option<usize>,
    pub friends_table: usize,
    pub friends_words: [usize; 5],
    pub friends_event: [u64; 2],
    pub field_state_table: usize,
}
fn refs(scan: &ReferenceScan<'_, '_>, at: usize) -> Vec<usize> {
    scan.code_refs(at..at + 1)
        .into_iter()
        .map(|r| r.function)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}
fn named(scan: &ReferenceScan<'_, '_>, code: &[phoenix_hook::x86::Line], name: &[u8]) -> bool {
    code.iter().any(|l| {
        l.target
            .is_some_and(|p| scan.read(p, name.len()) == Some(name))
    })
}
fn words(scan: &ReferenceScan<'_, '_>, table: usize) -> Option<[usize; 5]> {
    let mut w = [0; 5];
    for (i, v) in w.iter_mut().enumerate() {
        *v = scan.read_usize(table + i * 8)?;
    }
    Some(w)
}
pub fn locate(
    scan: &ReferenceScan<'_, '_>,
    life: &Lifecycle,
    field_state_table: usize,
) -> Result<Search, String> {
    match life.subscription_profile {
        SubscriptionProfile::Legacy => locate_legacy(scan, life, field_state_table),
        SubscriptionProfile::Official if life.window_id == current::WINDOW_ID => {
            locate_compact(scan, life, field_state_table)
        }
        SubscriptionProfile::Official => locate_current(scan, life, field_state_table),
    }
}

fn locate_compact(
    scan: &ReferenceScan<'_, '_>,
    life: &Lifecycle,
    field_state_table: usize,
) -> Result<Search, String> {
    let update = typed_update(scan, life, field_state_table)
        .ok_or("Current search requires the proved typed FieldState update")?;
    let guild_table = compact_guild(scan, life, update)?;
    let (friends_table, friends_words, friends_event) = compact_friends(scan, life, update)?;
    Ok(Search {
        guild_table,
        // HeaderSearch inlines its read into the state-changing callback.
        #[cfg(feature = "native-development-hooks")]
        guild_reader: None,
        friends_table,
        friends_words,
        friends_event,
        field_state_table,
    })
}

fn compact_guild(
    scan: &ReferenceScan<'_, '_>,
    life: &Lifecycle,
    update: usize,
) -> Result<usize, String> {
    use current::{closure, exact, target, type_matches};
    const SEARCH: &[u8] = b"discord_desktop_search::nav::search::SearchBar";
    let error = || String::from("Current HeaderSearch owner/Window/subscription changed");
    let renders = current::named_entry(
        scan,
        b"HeaderSearch",
        0x22db,
        "095c0fc74eaacafd5bec3bb9022e6b779af1bac25f020f4314791fd89ebdb61d",
    )?;
    // Both render paths load the complete editor key from the SearchBar and
    // use the same typed operation as its subscription handler.
    let model = pinned_call(
        scan,
        renders,
        0x52b,
        0x36b,
        "b19e731c01ceb003e9389b4e74816e367817c162505c520aedadec5f6f76a263",
    )
    .ok_or_else(error)?;
    if call(scan, renders, 0x597) != Some(model)
        || !type_matches(scan, target(scan, model, 0x6c), life.model_type)
    {
        return Err(error());
    }

    let callbacks = life
        .callbacks
        .iter()
        .filter(|c| {
            c.words[1..3] == [64, 8]
                && c.owner_weak == Some(0)
                && c.model_weak == Some(32)
                && pinned(
                    scan,
                    c.words[4],
                    0x36,
                    "7184586495aede99e7718a6fbcc56a91f6127ddf04437b277755330d1a9d575e",
                )
                .is_some()
        })
        .collect::<Vec<_>>();
    let [callback] = callbacks.as_slice() else {
        return Err(error());
    };
    let table = callback.table;
    let invoke = callback.words[4];
    let handler_table = target(scan, invoke, 0x12).ok_or_else(error)?;
    let handler_words = words(scan, handler_table).ok_or_else(error)?;
    if handler_words[..3] != [0, 0, 1] {
        return Err(error());
    }
    let handler = handler_words[4];
    exact(
        scan,
        handler,
        0x395,
        "1de27b068ed92f6e76fd92c863c566917513a108baf5dfca4ef4e89e9cccfb68",
    )?;
    if call(scan, handler, 0x163) != Some(model)
        || call(scan, handler, 0x326) != Some(model)
        || !type_matches(scan, target(scan, handler, 0x86), life.model_type)
    {
        return Err(error());
    }
    let helper = pinned_call(
        scan,
        invoke,
        0x2b,
        0x2cd,
        "281f52b4652aaa70c2ccc90474ce7a89c1db77395600b02c65073b18cc2767de",
    )
    .ok_or_else(error)?;
    let probe = call(scan, life.window_lookup, 0x37).ok_or_else(error)?;
    let compare = call(scan, life.window_lookup, 0x9a).ok_or_else(error)?;
    let enter_table = target(scan, helper, 0x22b).ok_or_else(error)?;
    pinned_call(
        scan,
        helper,
        0x23e,
        0x8a9,
        "789317ec2365d284141d5160c458bb97ba7e0f609acdb543e9e6a9a9de285680",
    )
    .ok_or_else(error)?;
    let entered = closure(scan, enter_table, 16).ok_or_else(error)?;
    exact(
        scan,
        entered,
        0x17b,
        "13de56bbbe459c56c62b69ff06304c55198a878b6835436defd869c4df861fba",
    )?;
    let owner_name = target(scan, entered, 0xe7).ok_or_else(error)?;
    let owner_type =
        type_pair(scan, owner_name.checked_sub(16).ok_or_else(error)?).ok_or_else(error)?;
    let erased =
        closure(scan, target(scan, entered, 0xd6).ok_or_else(error)?, 24).ok_or_else(error)?;
    exact(
        scan,
        erased,
        0xf3,
        "da8cb182f4ef7d25e63a80840abd1e7f9a4b05560dcdabe48c0847e43d00df25",
    )?;
    if !type_matches(scan, target(scan, helper, 0xe5), life.event_type)
        || call(scan, helper, 0x4f) != Some(life.upgrade)
        || call(scan, helper, 0x124) != Some(probe)
        || call(scan, helper, 0x1ad) != Some(compare)
        || scan.read(owner_name, SEARCH.len()) != Some(SEARCH)
        || call(scan, entered, 0xfa) != Some(update)
        || !type_matches(scan, target(scan, erased, 0x67), owner_type)
    {
        return Err(error());
    }

    // The Window-aware binder captures the same event, and its typed owning
    // constructor immediately retains both returned subscription registers.
    let binding = compact_caller(
        scan,
        table,
        0xf4,
        0x12f,
        "e21c353b13ca0033f39c0bd3d73248f305310e78aba5ea4dc72943a1deba3b59",
    )
    .ok_or_else(error)?;
    let constructor = compact_caller(
        scan,
        binding,
        0x1dc,
        0x826,
        "add1f7ac6a65c8aef9845207ee2f46c8e9fb8712638565863cc4da3bf2cb3ebb",
    )
    .ok_or_else(error)?;
    let factory = compact_caller(
        scan,
        constructor,
        0x15b,
        0x2aa,
        "afb9a60e62656e5e39302a6aed23c98055c93323f98a1a75caa386ca103e8a90",
    )
    .ok_or_else(error)?;
    pinned_call(
        scan,
        binding,
        0x7a,
        0x1fb,
        "9222af8da700e05864597dfa0d581e2d1ef0b15749997cd1ac9aa857a5eafcc4",
    )
    .ok_or_else(error)?;
    if call(scan, binding, 0x25) != Some(life.weak_clone)
        || call(scan, binding, 0x10b) != Some(life.subscribe)
        || !type_matches(scan, target(scan, binding, 0xe5), life.event_type)
        || target(scan, factory, 0x1c9) != owner_name.checked_sub(16)
    {
        return Err(error());
    }
    Ok(table)
}

fn compact_friends(
    scan: &ReferenceScan<'_, '_>,
    life: &Lifecycle,
    update: usize,
) -> Result<(usize, [usize; 5], [u64; 2]), String> {
    use current::{closure, exact, target, type_matches};
    const FRIENDS: &[u8] = b"discord_desktop_friends::nav::friends::FriendsPage";
    let error = || String::from("Current Friends FieldState ownership/subscription changed");
    let renders = current::friends_render(scan)?;
    // Domains proves the FieldState factory used by this same Render body.
    // The wrapper receives that Entity and retains the complete native
    // subscription pair alongside it in the 48-byte owner cache.
    let wrapper = pinned_call(
        scan,
        renders,
        0x1cf5,
        0x45,
        "65b99b635deaf6b80a866d67445cc07b7212adc2344ee74552112802b1d8ecbf",
    )
    .ok_or_else(error)?;
    let binding = pinned_call(
        scan,
        wrapper,
        0x38,
        0xe1,
        "26933b52662d0e8b582b25c7a4e7c2f5dfef19a33c91288ea680cb8d7b6f0107",
    )
    .ok_or_else(error)?;
    pinned_call(
        scan,
        renders,
        0x1d68,
        0x264,
        "cefaf1098b45b7e1242288fb423cbe77244832212f196e5255d364823989e9b4",
    )
    .ok_or_else(error)?;
    pinned_call(
        scan,
        renders,
        0x20e8,
        0x99,
        "67fe43e45ae7666d5f1f34f74c1eae8f573202442fe30b5d23ad911c3e3b6d34",
    )
    .ok_or_else(error)?;
    let event =
        type_pair(scan, target(scan, binding, 0x97).ok_or_else(error)?).ok_or_else(error)?;
    let table = target(scan, binding, 0xa6).ok_or_else(error)?;
    let captures = words(scan, table).ok_or_else(error)?;
    exact(
        scan,
        captures[0],
        0x32,
        "15787d3e9649df97eef411de4487205541d482122e2eb5b4e3e18b68313db9e9",
    )?;
    exact(
        scan,
        captures[3],
        0xdc,
        "d0cc9071962dce4bc0ad753648b5c38ad892ce34777c50fe195760587e37a20c",
    )?;
    let invoke = captures[4];
    exact(
        scan,
        invoke,
        0xc4,
        "f0b848b41d262241efc94933038114d78540f91b2045ac1947ffff56dd693c91",
    )?;
    let helper = pinned_call(
        scan,
        invoke,
        0x94,
        0x143,
        "5cb19528d6e4e5aa9af3089f3201248f9821414d5f6f4f0cee87907a34ae5657",
    )
    .ok_or_else(error)?;
    let dispatch =
        closure(scan, target(scan, helper, 0xaa).ok_or_else(error)?, 24).ok_or_else(error)?;
    exact(
        scan,
        dispatch,
        0x126,
        "b0f97139470342ae5e2fb4c822820f8de0de325b59be9780e72a6364c7468f67",
    )?;
    if captures[1..3] != [64, 8]
        || call(scan, binding, 0x2f) != Some(life.weak_clone)
        || call(scan, binding, 0xbd) != Some(life.subscribe)
        || call(scan, invoke, 0x4a) != Some(life.upgrade)
        || call(scan, helper, 0x35) != Some(life.upgrade)
        || call(scan, helper, 0xcb) != Some(update)
        || target(scan, helper, 0xbb).and_then(|at| scan.read(at, FRIENDS.len())) != Some(FRIENDS)
        || !type_matches(scan, target(scan, invoke, 0x2c), event)
        || !type_matches(scan, target(scan, captures[3], 0x38), event)
        || call(scan, captures[3], 0xaf) != Some(captures[0])
    {
        return Err(error());
    }
    // The FriendsPage Entity constructor's independent type stamp must be
    // the same full TypeId consumed by the borrowed update closure.
    let owners = scan
        .find_bytes(FRIENDS)
        .into_iter()
        .filter_map(|name| {
            let stamp = name.checked_sub(16)?;
            compact_caller(
                scan,
                stamp,
                0x1cc,
                0x2ad,
                "a50f2bfa07fce3cb246174c7c8a578c8008073ab34566a0505de11a6751ce573",
            )?;
            type_pair(scan, stamp)
        })
        .collect::<BTreeSet<_>>();
    if owners.len() != 1
        || !owners
            .iter()
            .any(|&ty| type_matches(scan, target(scan, dispatch, 0x6e), ty))
    {
        return Err(error());
    }
    Ok((table, captures, event))
}

fn type_pair(scan: &ReferenceScan<'_, '_>, at: usize) -> Option<[u64; 2]> {
    Some([scan.read_usize(at)? as u64, scan.read_usize(at + 8)? as u64])
}

fn compact_caller(
    scan: &ReferenceScan<'_, '_>,
    target: usize,
    offset: usize,
    bytes: usize,
    digest: &str,
) -> Option<usize> {
    let mut candidates = scan
        .code_refs(target..target + 1)
        .into_iter()
        .filter_map(|r| {
            (r.function.checked_add(offset) == Some(r.line.addr))
                .then(|| pinned(scan, r.function, bytes, digest).map(|()| r.function))
                .flatten()
        });
    let found = candidates.next()?;
    candidates.next().is_none().then_some(found)
}

fn locate_legacy(
    scan: &ReferenceScan<'_, '_>,
    life: &Lifecycle,
    field_state_table: usize,
) -> Result<Search, String> {
    let fail = || "Native search subscription provenance unavailable".to_string();
    // A real SearchBar typed render has HeaderSearch and consumes its owned RichText +228.
    let headers: BTreeSet<_> = scan
        .find_bytes(b"HeaderSearch")
        .into_iter()
        .flat_map(|s| refs(scan, s))
        .filter(|&f| {
            body(scan, f, 16 * 1024).is_some_and(|b| {
                has(&b, "lea rcx,[r13+228h]")
                    && named(
                        scan,
                        &b,
                        b"mana_gpui::components::rich_text::state::RichTextState",
                    )
            })
        })
        .collect();
    let header_calls: BTreeSet<_> = headers
        .iter()
        .filter_map(|&h| body(scan, h, 16 * 1024))
        .flat_map(|b| calls(&b))
        .collect();
    let mut guild = BTreeSet::new();
    for c in &life.callbacks {
        if c.words[1] != 64 || c.owner_weak != Some(0) || c.model_weak != Some(32) {
            continue;
        }
        for binding in refs(scan, c.table) {
            let Some(b) = body(scan, binding, 1024) else {
                continue;
            };
            if !calls(&b).contains(&life.subscribe) || !calls(&b).contains(&life.weak_clone) {
                continue;
            }
            let parents = refs(scan, binding);
            let [factory] = parents.as_slice() else {
                continue;
            };
            let Some(f) = body(scan, *factory, 8192) else {
                continue;
            };
            // This constructor publishes the exact emitter slot as SearchBar's owned +228,
            // immediately owning both subscription return registers. The typed owner factory
            // and actual HeaderSearch render independently establish its component identity.
            if !has(&f, "movups [rbx+228h],xmm0")
                || !has(&f, "movups [rbx+238h],xmm0")
                || !has(&f, "lea rdx,[rbp+508h]")
                || !has(&f, "movups xmm0,[rbp+508h]")
                || !has(&f, "mov [rcx],rax")
                || !has(&f, "mov [rcx+8],rdx")
            {
                continue;
            }
            let owner_factory = refs(scan, *factory).into_iter().any(|p| {
                body(scan, p, 4096).is_some_and(|p| {
                    named(scan, &p, b"discord_desktop_search::nav::search::SearchBar")
                        || calls(&p).into_iter().any(|f| {
                            body(scan, f, 1024).is_some_and(|b| {
                                named(scan, &b, b"discord_desktop_search::nav::search::SearchBar")
                            })
                        })
                })
            });
            let callback_search = body(scan, c.words[4], 128).is_some_and(|b| {
                b.iter().filter_map(|l| l.target).any(|table| {
                    words(scan, table)
                        .and_then(|w| body(scan, w[4], 4096))
                        .is_some_and(|b| {
                            has(&b, "mov word ptr [rdi+304h],101h")
                                && named(
                                    scan,
                                    &b,
                                    b"mana_gpui::components::rich_text::state::RichTextState",
                                )
                                && calls(&b).iter().any(|f| header_calls.contains(f))
                        })
                })
            });
            // The callback's native Window/typed update dispatch is independently specialized
            // to SearchBar; its generic dispatch helper is not itself eligible.
            if owner_factory && !headers.is_empty() && callback_search {
                guild.insert(c.table);
            }
        }
    }
    let [guild_table] = guild.iter().copied().collect::<Vec<_>>()[..] else {
        return Err(format!(
            "Native SearchBar provenance: headers={}, tables={}",
            headers.len(),
            guild.len()
        ));
    };

    // Friends' exact stable search component ID -> sole shared wrapper -> subscription factory.
    let mut friends = Vec::new();
    for id in scan.find_bytes(b"friends-search") {
        for renderer in refs(scan, id) {
            let Some(r) = body(scan, renderer, 24 * 1024) else {
                continue;
            };
            if !has(&r, "lea rsi,[rax+370h]") || !has(&r, "add rax,5AAh") {
                continue;
            }
            for wrapper in calls(&r) {
                let Some(w) = body(scan, wrapper, 128) else {
                    continue;
                };
                if !has(&w, "movups xmm0,[rcx+18h]") || refs(scan, wrapper) != vec![renderer] {
                    continue;
                }
                for binding in calls(&w) {
                    let Some(b) = body(scan, binding, 512) else {
                        continue;
                    };
                    if !calls(&b).contains(&life.subscribe)
                        || !calls(&b).contains(&life.weak_clone)
                        || refs(scan, binding) != vec![wrapper]
                    {
                        continue;
                    }
                    for table in b.iter().filter_map(|l| l.target) {
                        let Some(t) = words(scan, table) else {
                            continue;
                        };
                        if t[1] != 64 || t[2] != 8 {
                            continue;
                        }
                        let Some(drop) = body(scan, t[0], 128) else {
                            continue;
                        };
                        let Some(invoke) = body(scan, t[4], 256) else {
                            continue;
                        };
                        if !has(&drop, "add rcx,8")
                            || !has(&drop, "add rcx,28h")
                            || !calls(&drop).contains(&life.weak_drop)
                            || !has(&invoke, "lea rcx,[rbx+20h]")
                        {
                            continue;
                        }
                        if !calls(&invoke).into_iter().any(|p| {
                            body(scan, p, 1024).is_some_and(|p| {
                                named(
                                    scan,
                                    &p,
                                    b"discord_desktop_friends::nav::friends::FriendsPage",
                                )
                            })
                        }) {
                            continue;
                        }
                        let event = b.iter().find_map(|l| {
                            if !l.text.starts_with("movups xmm0,[") {
                                return None;
                            }
                            let p = l.target?;
                            Some([scan.read_usize(p)? as u64, scan.read_usize(p + 8)? as u64])
                        });
                        if let Some(event) = event {
                            friends.push((table, t, event));
                        }
                    }
                }
            }
        }
    }
    friends.sort_unstable();
    friends.dedup();
    let [(friends_table, friends_words, friends_event)] = friends.as_slice() else {
        return Err(format!(
            "Native Friends search provenance: {} tables",
            friends.len()
        ));
    };
    let state = life
        .callbacks
        .iter()
        .find(|c| c.table == field_state_table)
        .ok_or_else(fail)?;
    if state.owner_weak != Some(0) || state.model_weak != Some(32) {
        return Err(fail());
    }
    let state_owner = body(scan, state.words[4], 256).is_some_and(|b| {
        has(&b, "lea rcx,[rbx+20h]")
            && calls(&b).into_iter().any(|f| {
                body(scan, f, 1024)
                    .is_some_and(|b| named(scan, &b, b"mana_gpui::field_state::FieldState"))
            })
    });
    if !state_owner {
        return Err("Native FieldState capture owner slot proof unavailable".into());
    }
    Ok(Search {
        guild_table,
        #[cfg(feature = "native-development-hooks")]
        guild_reader: None,
        friends_table: *friends_table,
        friends_words: *friends_words,
        friends_event: *friends_event,
        field_state_table,
    })
}

fn full_type(
    scan: &ReferenceScan<'_, '_>,
    code: &[phoenix_hook::x86::Line],
    value: [u64; 2],
) -> bool {
    code.windows(4).any(|w| {
        w[0].text.starts_with("pcmpeqb xmm0,[")
            && w[0].target.is_some_and(|at| {
                scan.read_usize(at) == Some(value[0] as usize)
                    && scan.read_usize(at + 8) == Some(value[1] as usize)
            })
            && w[1].text == "pmovmskb eax,xmm0"
            && w[2].text == "cmp eax,0FFFFh"
            && w[3].text.starts_with("jne ")
            && w[3].target.is_some()
    })
}

fn named_type(
    scan: &ReferenceScan<'_, '_>,
    code: &[phoenix_hook::x86::Line],
    name: &[u8],
) -> Option<[u64; 2]> {
    let values = code
        .iter()
        .filter_map(|line| {
            let at = line.target?;
            (line.text.starts_with("movups xmm0,[") && scan.read(at + 16, name.len()) == Some(name))
                .then(|| Some([scan.read_usize(at)? as u64, scan.read_usize(at + 8)? as u64]))?
        })
        .collect::<BTreeSet<_>>();
    (values.len() == 1).then(|| *values.first().unwrap())
}

fn typed_update(scan: &ReferenceScan<'_, '_>, life: &Lifecycle, field: usize) -> Option<usize> {
    let field = life
        .callbacks
        .iter()
        .find(|callback| callback.table == field)?;
    if field.owner_weak != Some(0) || field.model_weak != Some(32) {
        return None;
    }
    let invoke = body(scan, field.words[4], 256)?;
    let mut updates = BTreeSet::new();
    for helper in calls(&invoke) {
        let Some(code) = body(scan, helper, 1024) else {
            continue;
        };
        for (i, line) in code.iter().enumerate() {
            if line.text.starts_with("lea r8,[")
                && line.target.is_some_and(|at| {
                    scan.read(at, 34) == Some(b"mana_gpui::field_state::FieldState")
                })
            {
                if let Some(target) = code[i + 1..]
                    .iter()
                    .take(7)
                    .find(|line| line.text.starts_with("call "))
                    .and_then(|line| line.target)
                {
                    updates.insert(target);
                }
            }
        }
    }
    (updates.len() == 1).then(|| *updates.first().unwrap())
}

/// A typed update's erased closure independently checks the complete named owner's TypeId.
fn typed_owner(
    scan: &ReferenceScan<'_, '_>,
    code: &[phoenix_hook::x86::Line],
    name: &[u8],
    update: usize,
) -> Option<[u64; 2]> {
    if !named(scan, code, name) || !calls(code).contains(&update) {
        return None;
    }
    let mut types = BTreeSet::new();
    for line in code {
        if !line.text.starts_with("lea rax,[") {
            continue;
        }
        let Some(table) = line.target else { continue };
        if scan.read_usize(table) != Some(0)
            || scan.read_usize(table + 8) != Some(24)
            || scan.read_usize(table + 16) != Some(8)
        {
            continue;
        }
        let Some(erased) = scan
            .read_usize(table + 32)
            .and_then(|at| body(scan, at, 1024))
        else {
            continue;
        };
        // Some typed-update diagnostic names are packed strings with no TypeId prefix.
        // Only a real native Entity constructor's type stamp authorizes the named owner.
        for source in scan.find_bytes(name) {
            if source < 16 {
                continue;
            }
            let value = [
                scan.read_usize(source - 16)? as u64,
                scan.read_usize(source - 8)? as u64,
            ];
            let stamped = refs(scan, source - 16).into_iter().any(|at| {
                body(scan, at, 2048).is_some_and(|factory| {
                    has(&factory, "movups [rdx+8],xmm0")
                        && has(&factory, "mov word ptr [rdx],5")
                        && factory.iter().any(|line| {
                            line.text.starts_with("movups xmm0,[")
                                && line.target == Some(source - 16)
                        })
                })
            });
            if stamped && full_type(scan, &erased, value) {
                types.insert(value);
            }
        }
    }
    (types.len() == 1).then(|| *types.first().unwrap())
}

fn rte_read(scan: &ReferenceScan<'_, '_>, at: usize, life: &Lifecycle) -> bool {
    body(scan, at, 256).is_some_and(|code| {
        has(&code, "lea rax,[rdx+28h]")
            && has(&code, "mov edx,[rcx]")
            && has(&code, "mov r8d,[rcx+4]")
            && full_type(scan, &code, life.model_type)
            && has(&code, "test rax,rax")
            && has(&code, "mov rax,rsi")
    })
}

fn locate_current(
    scan: &ReferenceScan<'_, '_>,
    life: &Lifecycle,
    field_state_table: usize,
) -> Result<Search, String> {
    const SEARCH: &[u8] = b"discord_desktop_search::nav::search::SearchBar";
    const FRIENDS: &[u8] = b"discord_desktop_friends::nav::friends::FriendsPage";
    const FIELD: &[u8] = b"mana_gpui::field_state::FieldState";
    let update = typed_update(scan, life, field_state_table)
        .ok_or("Current search requires the proved typed FieldState update")?;
    let mut readers = BTreeSet::new();
    for text in scan.find_bytes(b"HeaderSearch") {
        for renderer in refs(scan, text) {
            let Some(code) = body(scan, renderer, 16 * 1024) else {
                continue;
            };
            let Some(read) = sequence(
                &code,
                &[
                    "mov r12,[rbp+12D8h]",
                    "lea rcx,[r12+3C0h]",
                    "mov rax,[rbp+1300h]",
                    "mov rdx,[rax]",
                    "mov [rbp+11A0h],rcx",
                    "$call",
                ],
            ) else {
                continue;
            };
            if let Some(at) = code[read + 5].target.filter(|&at| rte_read(scan, at, life)) {
                readers.insert(at);
            }
        }
    }
    if readers.len() != 1 {
        return Err("Current HeaderSearch typed RTE ownership unavailable".into());
    }
    let reader = *readers.first().unwrap();
    let mut guild = BTreeSet::new();
    for callback in &life.callbacks {
        if callback.words[1..3] != [64, 8]
            || callback.owner_weak != Some(0)
            || callback.model_weak != Some(32)
        {
            continue;
        }
        let Some(invoke) = body(scan, callback.words[4], 128) else {
            continue;
        };
        let handler = invoke
            .iter()
            .filter_map(|line| line.target)
            .filter_map(|table| {
                (scan.read_usize(table) == Some(0) && scan.read_usize(table + 16) == Some(1))
                    .then(|| scan.read_usize(table + 32))
                    .flatten()
            })
            .filter_map(|at| body(scan, at, 1024))
            .any(|code| calls(&code).contains(&reader));
        if !handler {
            continue;
        }
        let mut owners = BTreeSet::new();
        for helper in calls(&invoke) {
            let Some(code) = body(scan, helper, 1024) else {
                continue;
            };
            if !full_type(scan, &code, life.event_type)
                || !calls(&code).contains(&life.window_lookup)
                || sequence(
                    &code,
                    &[
                        "mov r12d,[rbp-40h]",
                        "test r12d,r12d",
                        "$je",
                        "lea r14,[rbp-40h]",
                        "movdqu xmm0,[r14]",
                        "movups xmm1,[r14+10h]",
                        "movups xmm2,[r14+20h]",
                        "movups xmm3,[r14+30h]",
                    ],
                )
                .is_none()
                || !has(
                    &code,
                    &format!("lea rcx,[r15+{}]", super::frame_hex(life.window_map)),
                )
            {
                continue;
            }
            for table in code.iter().filter_map(|line| line.target) {
                if scan.read_usize(table) != Some(0)
                    || scan.read_usize(table + 8) != Some(16)
                    || scan.read_usize(table + 16) != Some(8)
                {
                    continue;
                }
                let Some(entered) = scan
                    .read_usize(table + 32)
                    .and_then(|at| body(scan, at, 1024))
                else {
                    continue;
                };
                if sequence(
                    &entered,
                    &[
                        "cmp dword ptr [rdx],0",
                        "$je",
                        "mov rax,[rdx+30h]",
                        "mov [rbp+20h],rax",
                        "movups xmm0,[rdx]",
                        "movups xmm1,[rdx+10h]",
                        "movups xmm2,[rdx+20h]",
                    ],
                )
                .is_none()
                    || !has(&entered, "mov rax,[rdx+38h]")
                    || !has(&entered, "mov rdi,[rdx+40h]")
                {
                    continue;
                }
                if let Some(owner) = typed_owner(scan, &entered, SEARCH, update) {
                    owners.insert(owner);
                }
            }
        }
        let [owner] = owners.into_iter().collect::<Vec<_>>()[..] else {
            continue;
        };
        for binding in refs(scan, callback.table) {
            let Some(b) = body(scan, binding, 1024) else {
                continue;
            };
            if !calls(&b).contains(&life.subscribe)
                || !calls(&b).contains(&life.weak_clone)
                || !has(&b, "mov rdi,r8")
                || !has(&b, "mov rsi,rcx")
                || !has(
                    &b,
                    &format!("mov r9d,[rdi+{}]", super::frame_hex(life.window_id)),
                )
                || !has(
                    &b,
                    &format!("mov eax,[rdi+{}]", super::frame_hex(life.window_id + 4)),
                )
            {
                continue;
            }
            for constructor in refs(scan, binding) {
                let Some(code) = body(scan, constructor, 4096) else {
                    continue;
                };
                let Some(call) = code.iter().position(|line| line.target == Some(binding)) else {
                    continue;
                };
                if call < 4
                    || sequence(
                        &code[call - 4..],
                        &["lea rdx,[rbp+880h]", "mov rcx,r15", "mov r8,r14", "$call"],
                    )
                    .is_none()
                    || sequence(
                        &code[call + 1..],
                        &["mov rcx,[rbp+8A8h]", "mov [rcx],rax", "mov [rcx+8],rdx"],
                    )
                    .is_none()
                    || !has(&code, "movups [rbx+3C0h],xmm0")
                    || !has(&code, "movups [rbx+3D0h],xmm0")
                    || !has(&code, "movups [rbx+298h],xmm0")
                    || !has(&code, "mov [rbx+2A8h],rcx")
                {
                    continue;
                }
                let typed_factory = refs(scan, constructor).into_iter().any(|at| {
                    body(scan, at, 2048).is_some_and(|factory| {
                        named_type(scan, &factory, SEARCH) == Some(owner)
                            && has(&factory, "mov ecx,488h")
                            && has(&factory, "lea r14,[rdx+28h]")
                            && has(&factory, "movups [rdx+8],xmm0")
                    })
                });
                if typed_factory {
                    guild.insert(callback.table);
                }
            }
        }
    }
    let [guild_table] = guild.into_iter().collect::<Vec<_>>()[..] else {
        return Err(
            "Current SearchBar callback/type/retained subscription join unavailable".into(),
        );
    };

    let field_bindings = refs(scan, field_state_table);
    let mut friends = Vec::new();
    for id in scan.find_bytes(b"friends-search") {
        for renderer in refs(scan, id) {
            let Some(code) = body(scan, renderer, 24 * 1024) else {
                continue;
            };
            if !has(&code, "lea rsi,[rax+4B8h]")
                || !has(&code, "add rax,6A2h")
                || !has(&code, "mov [rbp+1128h],rdi")
                || !has(&code, "mov [rbp+1138h],r13")
                || !has(&code, "mov [rbp+1118h],r12")
            {
                continue;
            }
            let field_factories: BTreeSet<_> = calls(&code)
                .into_iter()
                .filter(|&at| {
                    body(scan, at, 4096).is_some_and(|factory| {
                        named_type(scan, &factory, FIELD).is_some()
                            && has(&factory, "mov ecx,0E8h")
                            && calls(&factory).into_iter().any(|thunk| {
                                body(scan, thunk, 128).is_some_and(|thunk| {
                                    calls(&thunk).into_iter().any(|inner| {
                                        body(scan, inner, 8192).is_some_and(|inner| {
                                            calls(&inner)
                                                .iter()
                                                .any(|at| field_bindings.contains(at))
                                        })
                                    })
                                })
                            })
                    })
                })
                .collect();
            if field_factories.len() != 1 {
                continue;
            }
            for wrapper in calls(&code) {
                let Some(created) = sequence(
                    &code,
                    &[
                        "lea rcx,[rbp+0FF0h]",
                        "mov r8,[rbp+1118h]",
                        "$call",
                        "nop",
                        "lea rdx,[rbp+0FF0h]",
                        "mov rcx,r14",
                        "$call",
                    ],
                ) else {
                    continue;
                };
                if !code[created + 2]
                    .target
                    .is_some_and(|at| field_factories.contains(&at))
                    || code[created + 6].target != Some(wrapper)
                {
                    continue;
                }
                let Some(w) = body(scan, wrapper, 128) else {
                    continue;
                };
                if !has(&w, "movups xmm0,[rcx+18h]") || refs(scan, wrapper) != [renderer] {
                    continue;
                }
                for binding in calls(&w) {
                    let Some(b) = body(scan, binding, 512) else {
                        continue;
                    };
                    if !calls(&b).contains(&life.subscribe)
                        || !calls(&b).contains(&life.weak_clone)
                        || refs(scan, binding) != [wrapper]
                    {
                        continue;
                    }
                    for table in b.iter().filter_map(|line| line.target) {
                        let Some(t) = words(scan, table).filter(|words| words[1..3] == [64, 8])
                        else {
                            continue;
                        };
                        let Some(drop) = body(scan, t[0], 128) else {
                            continue;
                        };
                        let Some(invoke) = body(scan, t[4], 256) else {
                            continue;
                        };
                        if !has(&drop, "add rcx,8")
                            || !has(&drop, "add rcx,28h")
                            || !calls(&drop).contains(&life.weak_drop)
                            || !has(&invoke, "lea rcx,[rbx+20h]")
                            || !calls(&invoke).contains(&life.upgrade)
                            || sequence(
                                &invoke,
                                &[
                                    "cmp dword ptr [r14],0",
                                    "$je",
                                    "movdqu xmm0,[rsp+30h]",
                                    "movups xmm1,[rsp+40h]",
                                    "lea rdx,[rsp+50h]",
                                    "movaps [rdx+10h],xmm1",
                                    "movdqa [rdx],xmm0",
                                    "lea rcx,[rbx+20h]",
                                    "mov [rdx+20h],rdi",
                                    "mov [rdx+28h],rsi",
                                ],
                            )
                            .is_none()
                        {
                            continue;
                        }
                        let Some(event) = b.iter().find_map(|line| {
                            let at = line
                                .target
                                .filter(|_| line.text.starts_with("movups xmm0,["))?;
                            Some([scan.read_usize(at)? as u64, scan.read_usize(at + 8)? as u64])
                        }) else {
                            continue;
                        };
                        if !full_type(scan, &invoke, event)
                            || !calls(&invoke).into_iter().any(|at| {
                                body(scan, at, 1024).is_some_and(|helper| {
                                    typed_owner(scan, &helper, FRIENDS, update).is_some()
                                })
                            })
                        {
                            continue;
                        }
                        // The renderer owns the returned pair in a 48-byte cache value alongside
                        // the complete FieldState Entity. None output is checked before old-value
                        // destruction; no inactive Option/MaybeUninit storage is interpreted.
                        let retained = code
                            .iter()
                            .position(|line| line.target == Some(wrapper))
                            .is_some_and(|at| {
                                sequence(
                                    &code[at + 1..],
                                    &[
                                        "mov rdi,rax",
                                        "mov rbx,rdx",
                                        "mov [rbp+0E80h],rax",
                                        "mov [rbp+0E88h],rdx",
                                    ],
                                )
                                .is_some()
                                    && has(&code, "mov [r9+20h],rdi")
                                    && has(&code, "mov [r9+28h],rbx")
                                    && sequence(
                                        &code,
                                        &[
                                            "cmp dword ptr [rbp-40h],0",
                                            "$je",
                                            "lea rcx,[rbp-40h]",
                                            "$call",
                                            "nop",
                                            "lea rcx,[rbp-20h]",
                                        ],
                                    )
                                    .is_some_and(|at| code[at + 3].target == Some(life.strong_drop))
                            });
                        if retained {
                            friends.push((table, t, event));
                        }
                    }
                }
            }
        }
    }
    friends.sort_unstable();
    friends.dedup();
    let [(friends_table, friends_words, friends_event)] = friends.as_slice() else {
        return Err("Current Friends FieldState ownership/subscription join unavailable".into());
    };
    Ok(Search {
        guild_table,
        #[cfg(feature = "native-development-hooks")]
        guild_reader: Some(reader),
        friends_table: *friends_table,
        friends_words: *friends_words,
        friends_event: *friends_event,
        field_state_table,
    })
}
