//! Passive observation of committed native relationship and leave actions.
//!
//! Only the stock affirmative callbacks carry a removal into this observer.
//! Opening or dismissing a confirmation never creates an intent.
mod phoenix_101989;

use serde::{Deserialize, Serialize};
use crate::{
    native_call_observer::{self, Arguments},
    native_layout_read::{read, word},
    reference_scan::ReferenceScan,
};
use embercord_features::relationship_notifier::Target;
use phoenix_hook::{image::Image, x86};
use std::{num::NonZeroU64, sync::OnceLock};

type Sink = fn(usize, Target<NonZeroU64>);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Site {
    address: usize,
    bytes: [u8; 5],
    // The Native UI Location travels as the sixth argument where applicable.
    location: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    target: usize,
    sites: Vec<Site>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    relationship: Binding,
    guild: Binding,
    group: Binding,
    group_confirmation: Binding,
    pending_request: Binding,
}

struct Installed {
    prepared: Prepared,
    sink: Sink,
}

static INSTALLED: OnceLock<Installed> = OnceLock::new();

pub(super) fn prepare(scan: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    phoenix_101989::prepare(scan)
}

/// Attach during suspended startup, after the signed host and the session
/// receiver have been verified. A partial installation stays an inert bridge.
///
/// # Safety
/// The caller excludes native execution during publication and keeps the
/// image and shared observer bridges pinned for the process lifetime.
pub(super) unsafe fn install(
    image: &Image<'static>,
    prepared: Prepared,
    sink: Sink,
) -> Result<(), String> {
    if INSTALLED.get().is_some() {
        return Err("relationship intent observer already installed".into());
    }
    let bindings: [(usize, &Binding, native_call_observer::Observer); 5] = [
        (16, &prepared.relationship, observe_relationship),
        (17, &prepared.guild, observe_guild),
        (18, &prepared.group, observe_group),
        (19, &prepared.group_confirmation, observe_group_confirmation),
        (20, &prepared.pending_request, observe_pending_request),
    ];
    let changed = "native relationship intent call changed";
    for (_, binding, _) in &bindings {
        for site in &binding.sites {
            if image.read(site.address, site.bytes.len()) != Some(site.bytes.as_slice())
                || x86::call_target(image, &site.bytes, site.address) != Some((5, binding.target))
            {
                return Err(changed.into());
            }
        }
    }

    for (slot, binding, observer) in bindings {
        // SAFETY: prepare verified the complete caller, its argument flow,
        // and the unmodified original. The shared bridge preserves the ABI.
        let entry = unsafe { native_call_observer::configure(slot, binding.target, observer) }?;
        for site in &binding.sites {
            // SAFETY: the caller excludes execution while the checked call is
            // repointed. An unpublished bridge still tail-jumps to the original.
            let original = unsafe { image.hook_call(site.address, &[], entry) }
                .map_err(|error| error.to_string())?;
            if original != binding.target {
                return Err(changed.into());
            }
        }
    }
    INSTALLED
        .set(Installed { prepared, sink })
        .map_err(|_| "relationship intent observer already installed".into())
}

fn stack_word(args: &Arguments, offset: usize) -> Option<usize> {
    if args.rsp & 0xf != 8 {
        return None;
    }
    Some(usize::from_le_bytes(read(args.rsp, offset)?))
}

fn site<'a>(binding: &'a Binding, args: &Arguments) -> Option<&'a Site> {
    let returning_to = stack_word(args, 0)?;
    binding
        .sites
        .iter()
        .find(|site| site.address.checked_add(site.bytes.len()) == Some(returning_to))
}

fn packet_target(
    binding: &Binding,
    args: &Arguments,
    id_offset: usize,
    state_offset: usize,
) -> Option<NonZeroU64> {
    let origin = site(binding, args)?;
    if stack_word(args, 0x30)? != origin.location {
        return None;
    }
    let packet = stack_word(args, 0x28)?;
    if packet & 7 != 0 || read::<1>(packet, state_offset)? != [0] {
        return None;
    }
    NonZeroU64::new(word(packet, id_offset)?)
}

fn emit(active: &Installed, app: usize, target: Target<NonZeroU64>) {
    if app != 0 && app & 7 == 0 {
        (active.sink)(app, target);
    }
}

unsafe fn observe_relationship(args: &Arguments) {
    if let Some(active) = INSTALLED.get()
        && let Some(id) = packet_target(&active.prepared.relationship, args, 0x18, 0x20)
    {
        emit(active, args.r9, Target::Relationship(id));
    }
}

unsafe fn observe_guild(args: &Arguments) {
    if let Some(active) = INSTALLED.get()
        && site(&active.prepared.guild, args).is_some()
        && let Some(id) = NonZeroU64::new(args.r9 as u64)
        && word(args.rcx, 0x18) == Some(id.get())
        && let Some(app) = stack_word(args, 0x38)
    {
        emit(active, app, Target::Guild(id));
    }
}

unsafe fn observe_group(args: &Arguments) {
    if let Some(active) = INSTALLED.get()
        && let Some(id) = packet_target(&active.prepared.group, args, 0x10, 0x20)
    {
        emit(active, args.r9, Target::Group(id));
    }
}

unsafe fn observe_group_confirmation(args: &Arguments) {
    if let Some(active) = INSTALLED.get()
        && let Some(id) = packet_target(&active.prepared.group_confirmation, args, 0, 0x4b8)
    {
        emit(active, args.r9, Target::Group(id));
    }
}

unsafe fn observe_pending_request(args: &Arguments) {
    if let Some(active) = INSTALLED.get()
        && site(&active.prepared.pending_request, args).is_some()
        && let Some(id) = NonZeroU64::new(args.rdx as u64)
        && word(args.rcx, 8) == Some(id.get())
        && let Some(app) = stack_word(args, 0x38)
    {
        emit(active, app, Target::Relationship(id));
    }
}
