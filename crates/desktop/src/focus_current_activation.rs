//! Immutable Window focus activation evidence for Phoenix 2.0.101989 and 2.0.102170.

use super::body;
use crate::{
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86::{Abi, Line};
use std::collections::BTreeSet;

const WINDOW: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/vendor/gpui/src\\window.rs";
const CURRENT_KEY: usize = 0x4348;
const ENABLED: usize = 0x43d1;

/// Exact function bodies of one Phoenix build's Window focus path. Every
/// size, call offset and Window field is shared between builds.
struct Digests {
    focus: &'static str,
    blur: &'static str,
    input_handler: &'static str,
    pending_keys: &'static str,
    notify: &'static str,
    observers: &'static str,
    borrow_panic: &'static str,
    caller: &'static str,
    handle: &'static str,
    registered: &'static str,
    registry: &'static str,
    upgrade: &'static str,
    focused: &'static str,
    retain: &'static str,
    release: &'static str,
}

const PHOENIX_101989: Digests = Digests {
    focus: "d18e3a6a1b2cc3ffdfc6e898f04cb151475fbf8ada16bf434f6517416c7b98e8",
    blur: "bfc6f25ea2fb2cbb4234f6628d8195b290781ac9587c77498f1008b8442d9c80",
    input_handler: "91381773f1e4e81cc59a4c2baa06195ec7e6b48ab432a43bac148a8d6b27fee8",
    pending_keys: "78b2175d84c873fef5021cfabad92859b92e7b02f190d891ccc9e7700de71db0",
    notify: "184dd0b97d762f581fec2e57f91d8ea120738b285934cff1e1ade0f437bd7e87",
    observers: "bbaa0bb612ed8db9d81050be7df5f246f67a819bf35530f20cbe4ef3fa71961c",
    borrow_panic: "bc830f4662daa326dd5ac349672047510f9cc176c328d4a7a8473552b0007b51",
    caller: "900a7caa3aaeab1aaf99d76b03e366e5d95fb004479a56d9de8785700b208371",
    handle: "e86ea581479f5c93f32012c53372a663a7762e348cddb80219e975f569caaa8b",
    registered: "45b6c9e6ac11864e9007b71043a8bfeb72ce223d95cbe14b55a292faae7d1d60",
    registry: "61578f2adf5f61ef3866e97ac24604f5220cdb6442aa6869896a3766b02b2f31",
    upgrade: "8d93d299bb127afcddf6fde18cf5aa2d3fa09d350163f9549fc53f1b78fce3a6",
    focused: "b31a9878ff6d9161d0daf56561b432a0bac48466f88506211fc7558887302303",
    retain: "1f23c7105b32895848dbdb076cb053102a70380287ee5341e4a2a95a993ee51c",
    release: "2909c5927ff45198ffedb44f37afea38bcfbcb1a3fbb90603d931f12e66c61c2",
};

// Phoenix 2.0.102170 keeps the 101989 layout. Only relocated call and data
// displacements change the pinned bodies.
const PHOENIX_102170: Digests = Digests {
    focus: "21e5b01afe9b67d168f2c696b763f3ac994f6ab2c8c737ca30712824eaffde8e",
    blur: "90f3886f82a5ed2270d04d85dd8d3f6c3021618d182f2c5c6073a2d231cb6394",
    input_handler: "9eda2c213215ccf5bef7f5954d807e40e7640c05a4b908c4f7da97fa433bbf79",
    pending_keys: "eb2d1bc2ffeff25ffe66e6f038662c110a113871a801b9a87eea1d00388d3360",
    notify: "2aa224dbe2a9c11f3a629fc1b66744570f60797fe387d260a7c5a6d268186660",
    observers: "dc401a90f96342d85885805ef1e86f830cd0183d23fd71a939a6f73a8c5879d5",
    borrow_panic: "dfa4d230962f45ba9a7ce6a55318753856baf760136205221bca9f1b97bc35fd",
    caller: "25b1019bbea163a4787f9106f49b51843bb6b69a0e8960d6515dcf32645b155d",
    handle: "e86ea581479f5c93f32012c53372a663a7762e348cddb80219e975f569caaa8b",
    registered: "a9daa630cfc3984c41ceb70b9f5a7f52e2977fe6b6683f5065d6bb11bdfb1bc2",
    registry: "45a2bc374614b256e35063293b66fb8d32a7fc02b8702be9826c245a0eb2bc12",
    upgrade: "da4b9a8be7b0cb19c9f360a88b545e729f3d77cf65ba3303394112a57eb73681",
    focused: "b31a9878ff6d9161d0daf56561b432a0bac48466f88506211fc7558887302303",
    retain: "1861f613a984ebee409c7e164f8f2e2ba3f66e6c00e9d23c72f01c104f1aeff5",
    release: "ba8eb1b728ed2264b74f5b3613094fce7b2853c5a0230ee5ed50027e9979ba17",
};

#[cfg(feature = "native-development-hooks")]
pub(super) fn matches_window(window: super::FocusState) -> bool {
    window.current_key == CURRENT_KEY
        && window.generation == CURRENT_KEY + 8
        && window.enabled == ENABLED
}

pub(super) fn focus_candidates(image: &ReferenceScan<'_, '_>) -> Vec<(usize, usize, usize)> {
    if Abi::of(image) != Abi::Win64 {
        return Vec::new();
    }
    current_pair(image, &PHOENIX_101989)
        .or_else(|| current_pair(image, &PHOENIX_102170))
        .map(|focus| (focus, CURRENT_KEY, ENABLED))
        .into_iter()
        .collect()
}

fn unique_pinned(
    scan: &ReferenceScan<'_, '_>,
    owners: &BTreeSet<usize>,
    length: usize,
    digest: &str,
) -> Option<usize> {
    let mut matching = owners
        .iter()
        .copied()
        .filter(|&owner| pinned(scan, owner, length, digest).is_some());
    let owner = matching.next()?;
    matching.next().is_none().then_some(owner)
}

fn current_pair(scan: &ReferenceScan<'_, '_>, pins: &Digests) -> Option<usize> {
    // Both methods identify the same Window-owned borrow failure. The exact
    // focus body checks the enable flag and both borrowed FocusHandle words.
    // A changed key is written before the native generation increment.
    let owners = scan
        .source_code_refs(WINDOW, 382, 20)
        .into_iter()
        .map(|reference| reference.function)
        .collect();
    let focus = unique_pinned(scan, &owners, 0x1d5, pins.focus)?;
    let blur = unique_pinned(scan, &owners, 0x88, pins.blur)?;
    if !is_blur(
        &body(scan, blur)?,
        &body(scan, focus)?,
        CURRENT_KEY,
        ENABLED,
    ) {
        return None;
    }

    // Both methods update Window's native input-handler registration, clear
    // the same owned pending-key state and pass the prior key to its guarded
    // focus observers.
    pinned_call(scan, focus, 0x161, 0x192, pins.input_handler)?;
    pinned_call(scan, focus, 0x173, 0x114, pins.pending_keys)?;
    let notify = pinned_call(scan, focus, 0x19d, 0x2dc, pins.notify)?;
    pinned_call(scan, notify, 0x213, 0x130, pins.observers)?;
    pinned_call(scan, focus, 0x1bd, 0x32, pins.borrow_panic)?;
    registered_caller(scan, focus, blur, pins)?;
    Some(focus)
}

fn registered_caller(
    scan: &ReferenceScan<'_, '_>,
    focus: usize,
    blur: usize,
    pins: &Digests,
) -> Option<()> {
    // The native Window caller resolves the registered focus from the original
    // Window handle and App. It upgrades a weak handle before calling focus,
    // otherwise calls blur, then queries focused on the same live Window/App.
    let callers = scan
        .code_refs(focus..focus.checked_add(1)?)
        .into_iter()
        .filter(|r| r.line.text.starts_with("call "))
        .map(|r| r.function)
        .collect();
    let caller = unique_pinned(scan, &callers, 0x1c2, pins.caller)?;
    if call(scan, caller, 0x197)? != focus || call(scan, caller, 0x96)? != blur {
        return None;
    }
    pinned_call(scan, caller, 0x4c, 0x191, pins.handle)?;
    let registered = pinned_call(scan, caller, 0x5f, 0xf4, pins.registered)?;
    pinned_call(scan, registered, 0x22, 0x213, pins.registry)?;
    let upgrade = pinned_call(scan, registered, 0x76, 0x90, pins.upgrade)?;
    let focused = pinned_call(scan, caller, 0xa5, 0x56, pins.focused)?;
    // The getter resolves the same two-word key through the App's focus
    // registry. Both lookup paths check slot bounds, generation and a live
    // count before retaining the typed FocusHandle.
    let retain = pinned_call(scan, focused, 0x40, 0xf3, pins.retain)?;
    if call(scan, upgrade, 0x59)? != retain {
        return None;
    }
    pinned_call(scan, caller, 0x1a0, 0x1be, pins.release)?;
    Some(())
}

fn line_at(lines: &[Line], offset: usize) -> Option<&Line> {
    let address = lines.first()?.addr.checked_add(offset)?;
    lines.iter().find(|line| line.addr == address)
}

fn target(lines: &[Line], offset: usize, mnemonic: &str) -> Option<usize> {
    let line = line_at(lines, offset)?;
    line.target.filter(|_| line.text.starts_with(mnemonic))
}

pub(super) fn is_blur(lines: &[Line], focus: &[Line], id: usize, enabled: usize) -> bool {
    if id != CURRENT_KEY || enabled != ENABLED {
        return false;
    }
    let Some(start) = lines.first().map(|line| line.addr) else {
        return false;
    };
    // Disabled focus cannot clear the current key. An absent key skips only
    // the generation increment. The low word's zero sentinel clears the key
    // and both prior words feed the same guarded observer path as focus.
    [
        (0x07, "mov rsi,rcx"),
        (0x0f, "cmp byte ptr [rsi+43D1h],1"),
        (0x18, "mov edi,[rsi+4348h]"),
        (0x1e, "test edi,edi"),
        (0x22, "inc qword ptr [rsi+4350h]"),
        (0x29, "mov ebx,[rsi+434Ch]"),
        (0x2f, "mov dword ptr [rsi+4348h],0"),
        (0x39, "mov rcx,rsi"),
        (0x41, "mov rax,[rsi+3980h]"),
        (0x48, "mov rcx,7FFFFFFFFFFFFFFFh"),
        (0x52, "cmp [rax+10h],rcx"),
        (0x58, "cmp byte ptr [rax+70h],0"),
        (0x65, "ret"),
        (0x66, "mov rcx,rsi"),
        (0x69, "mov edx,edi"),
        (0x6b, "mov r8d,ebx"),
        (0x86, "ud2"),
    ]
    .iter()
    .all(|&(at, text)| line_at(lines, at).is_some_and(|line| line.text == text))
        && [
            (0x16, "jne ", 0x5e),
            (0x20, "je ", 0x29),
            (0x56, "jae ", 0x7a),
            (0x5c, "je ", 0x66),
        ]
        .iter()
        .all(|&(at, mnemonic, branch)| {
            target(lines, at, mnemonic)
                .is_some_and(|target| Some(target) == start.checked_add(branch))
        })
        && [
            (0x0a, "call ", 0x173, "call "),
            (0x3c, "call ", 0x161, "call "),
            (0x75, "jmp ", 0x19d, "call "),
            (0x7a, "lea ", 0x1b6, "lea "),
            (0x81, "call ", 0x1bd, "call "),
        ]
        .iter()
        .all(|&(at, mnemonic, owner_at, owner_mnemonic)| {
            target(lines, at, mnemonic)
                .is_some_and(|target_at| target(focus, owner_at, owner_mnemonic) == Some(target_at))
        })
}
