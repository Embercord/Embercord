//! Positive source-domain evidence, separate from lifetime and retained-tree membership.
use serde::{Deserialize, Serialize};
use super::{EditorSubscription, Lifecycle, SubscriptionProfile, body, calls, current, has};
use crate::{native_layout_read::call, reference_scan::ReferenceScan};
use std::collections::BTreeSet;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Domains {
    pub ordinary: [usize; 2],
    pub native_fields: Vec<usize>,
    pub field_state_table: usize,
    #[cfg(feature = "native-development-hooks")]
    pub field_state_type: Option<[u64; 2]>,
}
fn references(scan: &ReferenceScan<'_, '_>, at: usize) -> Vec<usize> {
    scan.code_refs(at..at + 1)
        .into_iter()
        .map(|r| r.function)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}
fn reaches(scan: &ReferenceScan<'_, '_>, from: usize, to: usize, depth: usize) -> bool {
    let mut pending = vec![(from, 0)];
    let mut seen = BTreeSet::new();
    while let Some((at, d)) = pending.pop() {
        if at == to {
            return true;
        }
        if !seen.insert(at) {
            continue;
        }
        if seen.len() > 128 {
            return false;
        }
        if d < depth {
            pending.extend(references(scan, at).into_iter().map(|f| (f, d + 1)));
        }
    }
    false
}
pub fn locate(
    scan: &ReferenceScan<'_, '_>,
    life: &Lifecycle,
    edit: &EditorSubscription,
    update: usize,
) -> Result<Domains, String> {
    let fail = || String::from("Native ordinary/generic subscription domain proof unavailable");
    let inline = body(scan, edit.subscribe, 2048).ok_or_else(fail)?;
    let direct: Vec<_> = life
        .callbacks
        .iter()
        .filter(|c| inline.iter().any(|l| l.target == Some(c.table)))
        .collect();
    let [first] = direct.as_slice() else {
        return Err("Native composer inline subscription domain is not unique".into());
    };
    let first_body = body(scan, first.words[4], 128).ok_or_else(fail)?;
    let helpers = calls(&first_body);
    // Lifecycle establishes each profile's independent owner/Window/type join
    // before publishing these names. A current App::subscribe entry must not
    // authorize a legacy owner label (or vice versa).
    let ordinary_owner = match life.subscription_profile {
        SubscriptionProfile::Legacy => "discord_desktop::chat::pane::ChatPaneView",
        SubscriptionProfile::Official => "discord_desktop_chat::chat::pane::ChatPaneView",
    };
    let ordinary: Vec<_> = life
        .callbacks
        .iter()
        .filter(|c| {
            c.owner == ordinary_owner
                && body(scan, c.words[4], 128)
                    .is_some_and(|b| calls(&b).iter().any(|f| helpers.contains(f)))
        })
        .map(|c| c.table)
        .collect();
    let [a, b] = ordinary.as_slice() else {
        return Err("Native composer profile has no unique ordinary callback pair".into());
    };
    // The paired main binding owns its native subscription: its constructor copies both native
    // result registers immediately after the wrapper call. The inline binding is independently
    // proved by RawEdit's subscription assignment/drop path.
    let main = if *a == first.table { *b } else { *a };
    let main_factory_bound = match life.subscription_profile {
        SubscriptionProfile::Legacy => 24 * 1024,
        // The current source-linked main pane constructor is larger. Keep the
        // same immediate RAX/RDX ownership proof within this separately bounded
        // current producer.
        SubscriptionProfile::Official => 32 * 1024,
    };
    if !references(scan, main).iter().any(|&binding| {
        let Some(code) = body(scan, binding, 2048) else {
            return false;
        };
        if !calls(&code).contains(&life.subscribe) {
            return false;
        }
        references(scan, binding).iter().any(|&factory| {
            body(scan, factory, main_factory_bound).is_some_and(|f| {
                f.windows(5).any(|w| {
                    w[0].target == Some(binding)
                        && w[1..].iter().any(|l| l.text.ends_with(",rax"))
                        && w[1..].iter().any(|l| l.text.ends_with(",rdx"))
                })
            })
        })
    }) {
        return Err("Native composer main subscription result ownership unavailable".into());
    }
    if life.subscription_profile == SubscriptionProfile::Official {
        let (state, _field_type) = if life.window_id == current::WINDOW_ID {
            current_field_state(scan, life, update)?
        } else {
            official_field_state(scan, life, update)
                .ok_or("Native official hosted TextInput/FieldState ownership unavailable")?
        };
        return Ok(Domains {
            ordinary: [*a, *b],
            native_fields: vec![state],
            field_state_table: state,
            #[cfg(feature = "native-development-hooks")]
            field_state_type: Some(_field_type),
        });
    }
    const FIELD: &[u8] = b"mana_gpui::components::text_input::FieldCommits";
    let fields = scan.find_bytes(FIELD);
    let updates: BTreeSet<_> = fields
        .iter()
        .flat_map(|&s| references(scan, s))
        .filter(|&f| {
            body(scan, f, 1024)
                .is_some_and(|b| calls(&b).contains(&update) && has(&b, "mov r9d,2Fh"))
        })
        .collect();
    let generic: Vec<_> = life
        .callbacks
        .iter()
        .filter(|c| {
            body(scan, c.words[4], 1024)
                .is_some_and(|b| calls(&b).iter().any(|f| updates.contains(f)))
        })
        .collect();
    let [generic] = generic.as_slice() else {
        return Err("Native FieldCommits typed subscription domain unavailable".into());
    };
    // Positive native TextInput -> FieldCommits factory -> subscribe path, not absence of a
    // ChatPane label. Locate the real TextInput RenderOnce closure from its native Element table.
    let mut renders = BTreeSet::new();
    for text in scan.find_bytes(b"mana_gpui::components::text_input::TextInput") {
        for entry in references(scan, text) {
            let Some(wrapper) = body(scan, entry, 1024) else {
                continue;
            };
            if !has(&wrapper, "lea rax,[rdi+290h]") {
                continue;
            }
            for table in wrapper
                .iter()
                .filter(|l| l.text.starts_with("lea rax,["))
                .filter_map(|l| l.target)
            {
                if scan.read_usize(table) != Some(0) || scan.read_usize(table + 8) != Some(8) {
                    continue;
                }
                let Some(closure) = scan.read_usize(table + 32).and_then(|f| body(scan, f, 256))
                else {
                    continue;
                };
                if !has(&closure, "mov rdx,[rdx]") || !has(&closure, "mov r8d,1C0h") {
                    continue;
                }
                renders.extend(
                    calls(&closure).into_iter().filter(|&f| {
                        body(scan, f, 20 * 1024).is_some_and(|b| has(&b, "mov rdi,r9"))
                    }),
                );
            }
        }
    }
    let binding = references(scan, generic.table);
    if !binding.iter().any(|&binding| {
        renders
            .iter()
            .any(|&render| reaches(scan, binding, render, 4))
    }) {
        return Err("Native TextInput render/subscription domain unavailable".into());
    }
    // FieldCommits is optional. Ordinary native TextInput/Search also uses FieldState's
    // independently owned RichText model. Prove the binding from the typed FieldState factory
    // through the same newly-created RichText Entity passed as App.subscribe's emitter.
    const FIELD_STATE: &[u8] = b"mana_gpui::field_state::FieldState";
    let state_names = scan.find_bytes(FIELD_STATE);
    let state_updates: BTreeSet<_> = state_names
        .iter()
        .flat_map(|&s| references(scan, s))
        .filter(|&f| {
            body(scan, f, 1024)
                .is_some_and(|b| calls(&b).contains(&update) && has(&b, "mov r9d,22h"))
        })
        .collect();
    let states: Vec<_> = life
        .callbacks
        .iter()
        .filter(|c| {
            body(scan, c.words[4], 1024)
                .is_some_and(|b| calls(&b).iter().any(|f| state_updates.contains(f)))
        })
        .collect();
    let [state] = states.as_slice() else {
        return Err("Native FieldState typed callback proof unavailable".into());
    };
    let state_proved = references(scan, state.table).iter().any(|&binding| {
        if !body(scan, binding, 2048).is_some_and(|b| calls(&b).contains(&life.subscribe)) {
            return false;
        }
        references(scan, binding).iter().any(|&factory| {
            let Some(code) = body(scan, factory, 8192) else {
                return false;
            };
            let rich_type = code.iter().any(|line| {
                line.target.is_some_and(|at| {
                    scan.read_usize(at) == Some(life.model_type[0] as usize)
                        && scan.read_usize(at + 8) == Some(life.model_type[1] as usize)
                })
            });
            let emitter_slot = code
                .iter()
                .position(|l| l.target == Some(binding))
                .and_then(|index| {
                    code[index.saturating_sub(6)..index]
                        .iter()
                        .rev()
                        .find_map(|l| {
                            l.text
                                .strip_prefix("lea rdx,[rbp+")
                                .and_then(|s| s.strip_suffix(']'))
                        })
                });
            let same_return = emitter_slot.is_some_and(|slot| {
                code.windows(4).any(|w| {
                    w[0].text == format!("movaps xmm0,[rbp+{slot}]")
                        && w[2].text == "movups [rsi+10h],xmm1"
                        && w[3].text == "movups [rsi],xmm0"
                })
            });
            rich_type
                && same_return
                && references(scan, factory).iter().any(|&owner| {
                    body(scan, owner, 4096).is_some_and(|b| {
                        b.iter()
                            .any(|l| l.target.is_some_and(|at| state_names.contains(&at)))
                            && has(&b, "mov r8d,22h")
                            && calls(&b).contains(&factory)
                    })
                })
        })
    });
    if !state_proved {
        return Err(
            "Native FieldState same-RichText factory/subscription proof unavailable".into(),
        );
    }
    Ok(Domains {
        ordinary: [*a, *b],
        native_fields: vec![generic.table, state.table],
        field_state_table: state.table,
        #[cfg(feature = "native-development-hooks")]
        field_state_type: None,
    })
}

fn current_field_state(
    scan: &ReferenceScan<'_, '_>,
    life: &Lifecycle,
    update: usize,
) -> Result<(usize, [u64; 2]), String> {
    use current::{closure, exact, target, type_matches};
    let error = || String::from("current hosted TextInput/FieldState ownership changed");
    // The current Friends search initializes a complete FieldState and moves
    // its owned RichText and subscription into the same State constructor.
    let (build, friends) = current::friends_render(scan)?;
    let factory = call(scan, friends, 0x1cde).ok_or_else(error)?;
    exact(
        scan,
        build,
        factory,
        0x27f,
        [
            "d579ae55b73dbb065f50deb5f40cf04467a2c6aeab5429d9c09aa48a320a12f3",
            "3ebf2ee012564d171ad0d169262cd25f0ad45f262289f7ab0b3e7f50d63539ba",
        ],
    )?;
    let type_ptr = target(scan, factory, 0x1a4).ok_or_else(error)?;
    if scan.read(type_ptr + 16, 34) != Some(b"mana_gpui::field_state::FieldState") {
        return Err(error());
    }
    let ty = [
        scan.read_usize(type_ptr).ok_or_else(error)? as u64,
        scan.read_usize(type_ptr + 8).ok_or_else(error)? as u64,
    ];
    let thunk = call(scan, factory, 0xfc).ok_or_else(error)?;
    exact(
        scan,
        build,
        thunk,
        0x1e,
        [
            "39ba4166cb414eb1cee388e2cbadada7d39572190ceea296c77f363b27884b09",
            "39ba4166cb414eb1cee388e2cbadada7d39572190ceea296c77f363b27884b09",
        ],
    )?;
    let constructor = call(scan, thunk, 0x10).ok_or_else(error)?;
    exact(
        scan,
        build,
        constructor,
        0x509,
        [
            "fad85081adea324d73d20e185bc3e6a1c1f4ac9bd8d1eb183711ccf1d1d8154f",
            "876cf7eaa591487127a203c5a13eda45141b0170a9b94d53cb1a9d32678a9629",
        ],
    )?;
    let binding = call(scan, constructor, 0x42b).ok_or_else(error)?;
    exact(
        scan,
        build,
        binding,
        0xde,
        [
            "b65cbb6c270af6c62c6439db88a3f7d063a941d28c7a3e8f7094ab269dd4a5fc",
            "9ad5aa8f4445a529e85b95a46bdfc957e9c0a32bb922a4730b4ccd7eb38b93fe",
        ],
    )?;
    let table = target(scan, binding, 0x9f).ok_or_else(error)?;
    let callback = life
        .callbacks
        .iter()
        .find(|c| c.table == table)
        .ok_or_else(error)?;
    if callback.words[1..3] != [64, 8]
        || callback.owner_weak != Some(0)
        || callback.model_weak != Some(32)
        || !type_matches(scan, target(scan, constructor, 0xc6), life.model_type)
        || !type_matches(scan, target(scan, binding, 0x90), life.event_type)
        || call(scan, binding, 0x2f) != Some(life.weak_clone)
        || call(scan, binding, 0xba) != Some(life.subscribe)
    {
        return Err(error());
    }
    let invoke = callback.words[4];
    exact(
        scan,
        build,
        invoke,
        0xc1,
        [
            "0a5c33f48c09b9390518e3e0d7f39de62890870fe541703cf33f7d13028a0877",
            "0c9c6d7a6862d6f05561075599dee8f9bceb17a054766bba17b439178903d780",
        ],
    )?;
    let helper = call(scan, invoke, 0x93).ok_or_else(error)?;
    exact(
        scan,
        build,
        helper,
        0x160,
        [
            "ff037471cb0b97bbc15bb09c98e7aa39f2621e2a070b71744f601f3709f61dd9",
            "eb27cce75fd91b07c776d93b734765d6ae3117c256ddd79dc2cae762954fb2a4",
        ],
    )?;
    let dispatch =
        closure(scan, target(scan, helper, 0xa1).ok_or_else(error)?, 24).ok_or_else(error)?;
    exact(
        scan,
        build,
        dispatch,
        0x124,
        [
            "08cc9e993f9ee5ee3c8400ba12396650f364bb5f9ac1856351c5358683dd6638",
            "04146a0de0eaa3c4277f8c449c060591988c0e195d7297b2c94082372ea74bdf",
        ],
    )?;
    if call(scan, invoke, 0x43) != Some(life.upgrade)
        || call(scan, helper, 0x35) != Some(life.upgrade)
        || call(scan, helper, 0xc6) != Some(update)
        || !type_matches(scan, target(scan, invoke, 0x28), life.event_type)
        || !type_matches(scan, target(scan, dispatch, 0x6e), ty)
    {
        return Err(error());
    }
    // Independently join the hosted TextInput name, RenderOnce table and the
    // erased renderer that reads a full FieldState key and verifies its type.
    let hosted = current::named_entry(
        scan,
        build,
        b"leyline::hosted::text_input::TextInput",
        0x1a6,
        [
            "57438177166078d26cb1b6312dabaa19e07a289e617fbcaa00c23f1a927fe666",
            "bd7ad70f52bd00c83d47b50f605e9a3d6ebd93e3cb4b21b90c790cbbe607c59c",
        ],
    )?;
    let render_table = target(scan, hosted, 0xed).ok_or_else(error)?;
    let once = closure(scan, render_table, 8).ok_or_else(error)?;
    if scan.read_usize(render_table + 24) != Some(once) {
        return Err(error());
    }
    exact(
        scan,
        build,
        once,
        0x82,
        [
            "9e9761b070e15544ddcef5bb5b0ecd153030dff4b0f877ea17fd6d96304c32e7",
            "b0bbc79d4cbaeeaabc31c1f8e65681f090f5312143dd69977804973c097eb7d2",
        ],
    )?;
    let render = call(scan, once, 0x54).ok_or_else(error)?;
    exact(
        scan,
        build,
        render,
        0x2e8c,
        [
            "278b450e5b7ee0be49886dd793cd5aea17379c8204d0ee343d4d6950cbf35020",
            "adb8a5d94f280efb657f717bacddbd4ecaf59de210f52a8a44b8b3ccd693fe22",
        ],
    )?;
    if !type_matches(scan, target(scan, render, 0x1a1), ty) {
        return Err(error());
    }
    Ok((table, ty))
}

fn sequence(code: &[phoenix_hook::x86::Line], expected: &[&str]) -> Option<usize> {
    code.windows(expected.len()).position(|window| {
        window
            .iter()
            .zip(expected)
            .all(|(line, expected)| match *expected {
                "$call" => line.text.starts_with("call ") && line.target.is_some(),
                "$indirect" => line.text.starts_with("call qword ptr ["),
                _ => line.text == *expected,
            })
    })
}
fn same_type(scan: &ReferenceScan<'_, '_>, at: usize, ty: [u64; 2]) -> bool {
    scan.read_usize(at) == Some(ty[0] as usize) && scan.read_usize(at + 8) == Some(ty[1] as usize)
}
fn full_type(code: &[phoenix_hook::x86::Line], scan: &ReferenceScan<'_, '_>, ty: [u64; 2]) -> bool {
    code.windows(3).any(|window| {
        window[0].text.starts_with("pcmpeqb xmm0,[")
            && window[0].target.is_some_and(|at| same_type(scan, at, ty))
            && window[1].text == "pmovmskb eax,xmm0"
            && window[2].text == "cmp eax,0FFFFh"
    })
}

/// Current hosted TextInput retains a FieldState Entity, whose native constructor owns the
/// subscribed RichText Entity. This is one positively identified family; the removed legacy
/// FieldCommits family is neither fabricated nor replaced by general renderer bookkeeping.
fn official_field_state(
    scan: &ReferenceScan<'_, '_>,
    life: &Lifecycle,
    update: usize,
) -> Option<(usize, [u64; 2])> {
    const STATE: &[u8] = b"mana_gpui::field_state::FieldState";
    let names = scan.find_bytes(STATE);
    let typed: BTreeSet<_> = names
        .iter()
        .flat_map(|&at| references(scan, at))
        .filter(|&at| {
            body(scan, at, 1024).is_some_and(|code| {
                has(&code, "mov r9d,22h")
                    && calls(&code).contains(&update)
                    && calls(&code).contains(&life.upgrade)
                    && has(&code, "mov rsi,r9")
                    && has(&code, "mov rcx,rsi")
            })
        })
        .collect();
    let choices: Vec<_> = life
        .callbacks
        .iter()
        .filter(|callback| {
            callback.words[1] == 64
                && callback.words[2] == 8
                && callback.owner_weak == Some(0)
                && callback.model_weak == Some(32)
                && body(scan, callback.words[4], 1024).is_some_and(|code| {
                    full_type(&code, scan, life.event_type)
                        && has(&code, "mov rsi,r9")
                        && has(&code, "mov rdi,rdx")
                        && has(&code, "mov rbx,rcx")
                        && has(&code, "lea rcx,[rbx+20h]")
                        && calls(&code).contains(&life.upgrade)
                        && calls(&code).iter().any(|at| typed.contains(at))
                })
        })
        .collect();
    let [state] = choices.as_slice() else {
        return None;
    };
    let callback_code = body(scan, state.words[4], 1024)?;
    let typed: BTreeSet<_> = calls(&callback_code)
        .into_iter()
        .filter(|at| typed.contains(at))
        .collect();
    let mut field_types = BTreeSet::new();
    for binding in references(scan, state.table) {
        let Some(binding_code) = body(scan, binding, 2048) else {
            continue;
        };
        if !calls(&binding_code).contains(&life.subscribe)
            || !calls(&binding_code).contains(&life.weak_clone)
            || !has(&binding_code, "mov [rbp],r8")
            || sequence(
                &binding_code,
                &[
                    "mov rbx,rcx",
                    "mov esi,[rdx]",
                    "mov edi,[rdx+4]",
                    "mov byte ptr [rbp+0Fh],1",
                    "lea rcx,[rbp-60h]",
                    "$call",
                ],
            )
            .is_none_or(|i| binding_code[i + 5].target != Some(life.weak_clone))
            || sequence(
                &binding_code,
                &[
                    "mov rax,[rbp]",
                    "movups xmm0,[rax]",
                    "movups xmm1,[rax+10h]",
                    "movaps [rbp-20h],xmm0",
                    "movaps [rbp-10h],xmm1",
                ],
            )
            .is_none()
            || sequence(
                &binding_code,
                &[
                    "lea r9,[rbp-40h]",
                    "mov rcx,rbx",
                    "mov edx,esi",
                    "mov r8d,edi",
                    "$call",
                ],
            )
            .is_none_or(|i| binding_code[i + 4].target != Some(life.subscribe))
            || !has(&binding_code, "mov ecx,40h")
            || !has(&binding_code, "movups [rax+30h],xmm3")
            || !has(&binding_code, "movups [rax+20h],xmm2")
        {
            continue;
        }
        for inner in references(scan, binding) {
            let Some(code) = body(scan, inner, 8192) else {
                continue;
            };
            if !has(&code, "mov r14,r9")
                || !has(&code, "mov rdi,r8")
                || !has(&code, "mov rax,[r9]")
                || !has(&code, "mov rsi,rcx")
                || !has(&code, "lea rbx,[rax+28h]")
                || !has(&code, &format!("mov rbx,[rax+{:X}h]", life.entity_map_weak))
                || !code.iter().any(|line| {
                    line.target
                        .is_some_and(|at| same_type(scan, at, life.model_type))
                })
                || !has(&code, "mov byte ptr [rsi+98h],18h")
                || !has(&code, "mov qword ptr [rsi+58h],0")
                || !has(&code, "movsd xmm0,[r14+8]")
                || !has(&code, "mov rax,[r14+10h]")
                || !has(&code, "lock inc qword ptr [rax+8]")
                || sequence(
                    &code,
                    &[
                        "movups xmm1,[r14+18h]",
                        "movups [rbp+590h],xmm1",
                        "movlps [rbp+580h],xmm0",
                        "mov [rbp+588h],rax",
                    ],
                )
                .is_none()
            {
                continue;
            }
            // Same initialized Entity32 -> subscription emitter -> FieldState's owned model.
            let Some(at) = code.iter().position(|line| line.target == Some(binding)) else {
                continue;
            };
            if sequence(
                &code[at.saturating_sub(3)..=at],
                &[
                    "lea rdx,[rbp-50h]",
                    "lea r8,[rbp+580h]",
                    "mov rcx,[rbp+0BF8h]",
                    "$call",
                ],
            ) != Some(0)
                || sequence(
                    &code[at + 1..],
                    &[
                        "nop",
                        "mov rbx,rax",
                        "mov r15,rdx",
                        "mov [rbp+580h],rax",
                        "mov [rbp+588h],rdx",
                    ],
                ) != Some(0)
                || sequence(
                    &code,
                    &[
                        "movups xmm0,[rbp+0B50h]",
                        "movups xmm1,[rbp+0B60h]",
                        "movaps [rbp-40h],xmm1",
                        "movaps [rbp-50h],xmm0",
                    ],
                )
                .is_none()
                || sequence(
                    &code,
                    &[
                        "movaps xmm0,[rbp-50h]",
                        "movaps xmm1,[rbp-40h]",
                        "movups [rsi+0C0h],xmm1",
                        "movups [rsi+0B0h],xmm0",
                    ],
                )
                .is_none()
                || sequence(&code, &["mov [rsi+0D0h],rbx", "mov [rsi+0D8h],r15"]).is_none()
            {
                continue;
            }
            // The outer FieldState Entity is typed independently of the RichText model.
            for thunk in references(scan, inner) {
                let Some(thunk_code) = body(scan, thunk, 128) else {
                    continue;
                };
                if sequence(
                    &thunk_code,
                    &[
                        "mov r9,r8",
                        "mov r8,rdx",
                        "mov rsi,rcx",
                        "xor edx,edx",
                        "$call",
                    ],
                )
                .is_none_or(|i| thunk_code[i + 4].target != Some(inner))
                {
                    continue;
                }
                for outer in references(scan, thunk) {
                    let Some(outer_code) = body(scan, outer, 2048) else {
                        continue;
                    };
                    if !has(&outer_code, "mov rsi,r8")
                        || !has(&outer_code, "lea r14,[rdx+28h]")
                        || !has(&outer_code, "mov rdx,rsi")
                        || !has(&outer_code, "mov ecx,0E8h")
                        || !has(&outer_code, "rep movsb [rdi],[rsi]")
                        || sequence(
                            &outer_code,
                            &["movups [rbx+10h],xmm1", "movups [rbx],xmm0", "mov rax,rbx"],
                        )
                        .is_none()
                    {
                        continue;
                    }
                    for pair in outer_code.windows(2) {
                        let Some(at) = pair[0].target else { continue };
                        if !pair[0].text.starts_with("movups xmm0,[")
                            || pair[1].text != "movups [rdx+8],xmm0"
                            || scan.read(at + 16, STATE.len()) != Some(STATE)
                        {
                            continue;
                        }
                        field_types
                            .insert([scan.read_usize(at)? as u64, scan.read_usize(at + 8)? as u64]);
                    }
                }
            }
        }
    }
    let field_types = field_types.into_iter().collect::<Vec<_>>();
    let [field_type] = field_types.as_slice() else {
        return None;
    };
    let field_type = *field_type;
    // The named typed update's actual erased closure must validate that complete model type.
    if !typed.iter().any(|&at| {
        body(scan, at, 1024).is_some_and(|code| {
            code.iter().any(|line| {
                line.target
                    .and_then(|table| {
                        (scan.read_usize(table) == Some(0)
                            && scan.read_usize(table + 8) == Some(24)
                            && scan.read_usize(table + 16) == Some(8))
                        .then_some(table)
                    })
                    .and_then(|table| scan.read_usize(table + 32))
                    .and_then(|f| body(scan, f, 2048))
                    .is_some_and(|closure| full_type(&closure, scan, field_type))
            })
        })
    }) {
        return None;
    }
    official_hosted_field(scan, field_type).then_some((state.table, field_type))
}

fn official_hosted_field(scan: &ReferenceScan<'_, '_>, field_type: [u64; 2]) -> bool {
    const HOSTED: &[u8] = b"leyline::hosted::text_input::TextInput";
    scan.find_bytes(HOSTED)
        .into_iter()
        .flat_map(|at| references(scan, at))
        .any(|entry| {
            let Some(code) = body(scan, entry, 1024) else {
                return false;
            };
            if !has(&code, "mov rdi,rdx")
                || !has(&code, "mov rsi,rcx")
                || !has(&code, "mov r9,[rbp+90h]")
                || !has(&code, "mov rcx,[rbp+98h]")
                || !has(&code, "lea rax,[rdi+10h]")
                || !has(&code, "mov r8d,26h")
                || !has(&code, "cmp dword ptr [rdi+5A0h],2")
            {
                return false;
            }
            code.iter().enumerate().any(|(i, line)| {
                let Some(table) = line.target.filter(|_| line.text.starts_with("lea rax,[")) else {
                    return false;
                };
                if scan.read_usize(table) != Some(0)
                    || scan.read_usize(table + 8) != Some(8)
                    || scan.read_usize(table + 16) != Some(8)
                {
                    return false;
                }
                let Some(closure) = scan.read_usize(table + 32) else {
                    return false;
                };
                if scan.read_usize(table + 24) != Some(closure) {
                    return false;
                }
                let Some(arguments) = code.get(i..i + 12) else {
                    return false;
                };
                if sequence(
                    arguments,
                    &[
                        &line.text,
                        "mov [rsp+38h],rax",
                        "lea rax,[rbp+8]",
                        "mov [rsp+30h],rax",
                        "mov rax,[rbp+98h]",
                        "mov [rsp+28h],rax",
                        "mov rax,[rbp+90h]",
                        "mov [rsp+20h],rax",
                        "lea rcx,[rbp-20h]",
                        "mov edx,r15d",
                        "mov r8d,ebx",
                        "$call",
                    ],
                ) != Some(0)
                {
                    return false;
                }
                let Some(carrier) = arguments[11].target.and_then(|f| body(scan, f, 4096)) else {
                    return false;
                };
                if !has(&carrier, "mov r14,[rbp+530h]")
                    || !has(&carrier, "mov rdi,[rbp+538h]")
                    || sequence(
                        &carrier,
                        &[
                            "mov rax,[rbp+548h]",
                            "mov rdx,[rbp+540h]",
                            "mov rax,[rax+20h]",
                            "lea rcx,[rbp+228h]",
                            "mov r8,r14",
                            "mov r9,rdi",
                            "$indirect",
                        ],
                    )
                    .is_none()
                {
                    return false;
                }
                let Some(closure) = body(scan, closure, 256) else {
                    return false;
                };
                if sequence(
                    &closure,
                    &[
                        "mov rdx,[rdx]",
                        "mov rax,[rdx]",
                        "mov qword ptr [rdx],2",
                        "cmp rax,2",
                    ],
                )
                .is_none()
                    || !has(&closure, "mov rdi,r9")
                    || !has(&closure, "mov rbx,r8")
                    || sequence(&closure, &["lea rcx,[rsp+50h]", "mov r8d,308h", "$call"]).is_none()
                {
                    return false;
                }
                let Some(at) = sequence(
                    &closure,
                    &[
                        "lea rdx,[rsp+48h]",
                        "mov rcx,r14",
                        "mov r8,rbx",
                        "mov r9,rdi",
                        "$call",
                    ],
                ) else {
                    return false;
                };
                let Some(render) = closure[at + 4]
                    .target
                    .and_then(|f| body(scan, f, 16 * 1024))
                else {
                    return false;
                };
                full_type(&render, scan, field_type)
                    && has(&render, "mov rbx,r9")
                    && has(&render, "lea rcx,[rbx+28h]")
                    && has(&render, "lea rax,[rdx+298h]")
                    && has(&render, "mov edx,[rdx+298h]")
                    && has(&render, "mov r8d,[rax+29Ch]")
                    && has(&render, "mov [rbp+2F98h],rax")
                    && sequence(
                        &render,
                        &["lea rcx,[rbp+2A20h]", "mov rdx,[rbp+2F98h]", "$call"],
                    )
                    .is_some()
                    && render.iter().any(|line| {
                        line.target.is_some_and(|at| {
                            scan.read(at, 34) == Some(b"mana_gpui::field_state::FieldState")
                        })
                    })
            })
        })
}
