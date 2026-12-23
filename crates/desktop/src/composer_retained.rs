//! Synchronous read of the completed native dispatch tree; no UI pointer survives the call.
use super::{EntityOwnership, NativeWeak};
use crate::composer_lifecycle::{Evidence, ModelEvidence, model_evidence_with_creation};
use crate::{
    composer_lifecycle_locators::retained::Retained,
    native_entities::{Downgrade, RawEntity},
};
use phoenix_hook::x86;
use std::ffi::c_void;

// These are synchronous observation work budgets, not native Vec layout invariants. Native
// reserve/clear grows the node Vec with the actual view tree; 4096 nodes was only our policy.
pub(super) const NODE_BYTES: usize = 4 * 1024 * 1024;
pub(super) const ACTION_BYTES: usize = 2 * 1024 * 1024;
pub(super) const DESCRIPTOR_COUNT_CAP: usize = 1_000_000;
pub(super) const INSERTION_MODEL_CAP: usize = 2;
// Main, inline, a creation title and its body can coexist. Observation must retain the body
// even when it follows two earlier models; insertion still rejects a third candidate below.
pub(super) const OWNED_MODEL_CAP: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum VectorFailure {
    DescriptorUnreadable,
    LengthExceedsCapacity,
    CapacityOverflow,
    ByteBudget,
    DataAlignment,
    AddressOverflow,
    DataUnreadable,
}
impl VectorFailure {
    fn label(self) -> &'static str {
        match self {
            Self::DescriptorUnreadable => "descriptor_unreadable",
            Self::LengthExceedsCapacity => "length_exceeds_capacity",
            Self::CapacityOverflow => "capacity_overflow",
            Self::ByteBudget => "byte_budget",
            Self::DataAlignment => "data_alignment",
            Self::AddressOverflow => "address_overflow",
            Self::DataUnreadable => "data_unreadable",
        }
    }
}

/// Static failure classes only: never include native addresses, identities or payloads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ReadFailure {
    NodeVector(VectorFailure),
    ActionVector(VectorFailure),
    ActionRecord,
    Wrapper,
    Capture,
    ModelIdentity,
    ModelType,
    DomainCapacity,
}
impl ReadFailure {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::NodeVector(_) => "node_vector",
            Self::ActionVector(_) => "action_vector",
            Self::ActionRecord => "action_record",
            Self::Wrapper => "wrapper",
            Self::Capture => "capture",
            Self::ModelIdentity => "model_identity",
            Self::ModelType => "model_type",
            Self::DomainCapacity => "domain_capacity",
        }
    }
    pub(super) fn detail(self) -> Option<&'static str> {
        match self {
            Self::NodeVector(reason) | Self::ActionVector(reason) => Some(reason.label()),
            _ => None,
        }
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct ReadCounts {
    pub scan_micros: u64,
    pub nodes: usize,
    pub actions: usize,
    pub type_matches: usize,
    pub listener_matches: usize,
    pub capture_matches: usize,
    pub ordinary: usize,
    pub field_family: usize,
    pub known_search: usize,
    pub owned_native_field: usize,
    pub creation_title_field: usize,
    pub creation_body: usize,
    pub unknown: usize,
    /// A third distinct source-eligible model was seen after exact known-ineligible exclusions.
    pub over_candidate_cap: bool,
    pub domain_models: [Option<ModelEvidence>; 8],
    pub domain_models_truncated: bool,
    pub node_length: Option<usize>,
    pub node_capacity: Option<usize>,
    pub failed_vector_length: Option<usize>,
    pub failed_vector_capacity: Option<usize>,
}
pub(super) struct Read {
    pub members: Result<Vec<NativeWeak>, ReadFailure>,
    pub counts: ReadCounts,
    #[cfg(feature = "native-development-hooks")]
    pub header: Option<(RawEntity, ModelEvidence)>,
}

fn word(bytes: &[u8], at: usize) -> Option<usize> {
    Some(usize::from_le_bytes(
        bytes.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}
// read_memory may return a readable prefix. Never decode or read_unaligned from a short copy.
fn snapshot(at: usize, length: usize) -> Option<Vec<u8>> {
    if length == 0 {
        return Some(Vec::new());
    }
    let bytes = x86::read_memory(at, length)?;
    (bytes.len() == length).then_some(bytes)
}
#[derive(Clone, Copy)]
struct Vector {
    cap: usize,
    data: usize,
    len: usize,
}
impl Vector {
    fn descriptor(bytes: &[u8], pointer: usize, length: usize) -> Option<Self> {
        Some(Self {
            cap: word(bytes, pointer.checked_sub(8)?)?,
            data: word(bytes, pointer)?,
            len: word(bytes, length)?,
        })
    }
    fn bytes(self, stride: usize, budget: usize) -> Result<usize, VectorFailure> {
        use VectorFailure::*;
        if self.len > self.cap {
            return Err(LengthExceedsCapacity);
        }
        if stride == 0 || self.cap > isize::MAX as usize / stride {
            return Err(CapacityOverflow);
        }
        let bytes = self.len.checked_mul(stride).ok_or(CapacityOverflow)?;
        if bytes > budget {
            return Err(ByteBudget);
        }
        if self.len != 0 && (self.data == 0 || self.data % 8 != 0) {
            return Err(DataAlignment);
        }
        self.data.checked_add(bytes).ok_or(AddressOverflow)?;
        Ok(bytes)
    }
    fn counts(self) -> (Option<usize>, Option<usize>) {
        (
            Some(self.len.min(DESCRIPTOR_COUNT_CAP)),
            Some(self.cap.min(DESCRIPTOR_COUNT_CAP)),
        )
    }
}

/// # Safety
/// Only call inside the completed draw callback with that draw's live Window borrow, before
/// native execution resumes. Metadata must come from the matching installed image's locator.
/// The only native operation is the previously validated WeakEntity retain/drop pair.
pub(super) unsafe fn collect(
    metadata: Retained,
    entities: EntityOwnership,
    model_type: [u64; 2],
    window: *mut c_void,
    creation_title: Option<&RawEntity>,
    creation_body: Option<&RawEntity>,
) -> Read {
    let mut counts = ReadCounts::default();
    #[cfg(feature = "native-development-hooks")]
    let mut header = None;
    let started = std::time::Instant::now();
    let members = unsafe {
        collect_inner(
            metadata,
            entities,
            model_type,
            window,
            creation_title,
            creation_body,
            &mut counts,
            #[cfg(feature = "native-development-hooks")]
            &mut header,
        )
    };
    counts.scan_micros = started.elapsed().as_micros().min(u64::MAX as u128) as u64;
    Read {
        members,
        counts,
        #[cfg(feature = "native-development-hooks")]
        header,
    }
}

unsafe fn collect_inner(
    metadata: Retained,
    entities: EntityOwnership,
    model_type: [u64; 2],
    window: *mut c_void,
    creation_title: Option<&RawEntity>,
    creation_body: Option<&RawEntity>,
    counts: &mut ReadCounts,
    #[cfg(feature = "native-development-hooks")] current_header: &mut Option<(
        RawEntity,
        ModelEvidence,
    )>,
) -> Result<Vec<NativeWeak>, ReadFailure> {
    use ReadFailure::*;
    let tree = (window as usize)
        .checked_add(metadata.completed_tree)
        .ok_or(NodeVector(VectorFailure::AddressOverflow))?;
    if metadata.nodes_length
        != metadata
            .nodes_pointer
            .checked_add(8)
            .ok_or(NodeVector(VectorFailure::AddressOverflow))?
    {
        return Err(NodeVector(VectorFailure::DescriptorUnreadable));
    }
    let descriptor_at = tree
        .checked_add(
            metadata
                .nodes_pointer
                .checked_sub(8)
                .ok_or(NodeVector(VectorFailure::AddressOverflow))?,
        )
        .ok_or(NodeVector(VectorFailure::AddressOverflow))?;
    let descriptor =
        snapshot(descriptor_at, 24).ok_or(NodeVector(VectorFailure::DescriptorUnreadable))?;
    let nodes = Vector::descriptor(&descriptor, 8, 16)
        .ok_or(NodeVector(VectorFailure::DescriptorUnreadable))?;
    (counts.node_length, counts.node_capacity) = nodes.counts();
    let node_bytes = nodes
        .bytes(metadata.node_size, NODE_BYTES)
        .map_err(|failure| {
            (counts.failed_vector_length, counts.failed_vector_capacity) = nodes.counts();
            NodeVector(failure)
        })?;
    let nodes_snapshot = snapshot(nodes.data, node_bytes).ok_or_else(|| {
        (counts.failed_vector_length, counts.failed_vector_capacity) = nodes.counts();
        NodeVector(VectorFailure::DataUnreadable)
    })?;
    let mut remaining = ACTION_BYTES;
    #[cfg(feature = "native-development-hooks")]
    let mut header = None;
    let mut members: Vec<NativeWeak> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for node in nodes_snapshot.chunks_exact(metadata.node_size) {
        counts.nodes += 1;
        let actions = Vector::descriptor(node, metadata.actions_pointer, metadata.actions_length)
            .ok_or(ActionVector(VectorFailure::DescriptorUnreadable))?;
        let action_bytes = actions
            .bytes(metadata.action_size, remaining)
            .map_err(|failure| {
                (counts.failed_vector_length, counts.failed_vector_capacity) = actions.counts();
                ActionVector(failure)
            })?;
        remaining -= action_bytes;
        let actions_snapshot = snapshot(actions.data, action_bytes).ok_or_else(|| {
            (counts.failed_vector_length, counts.failed_vector_capacity) = actions.counts();
            ActionVector(VectorFailure::DataUnreadable)
        })?;
        for action in actions_snapshot.chunks_exact(metadata.action_size) {
            counts.actions += 1;
            if word(action, 16).ok_or(ActionRecord)? as u64 != metadata.action_type[0]
                || word(action, 24).ok_or(ActionRecord)? as u64 != metadata.action_type[1]
            {
                continue;
            }
            counts.type_matches += 1;
            if word(action, 8).ok_or(ActionRecord)? != metadata.listener_table {
                continue;
            }
            counts.listener_matches += 1;
            let wrapper = word(action, 0).ok_or(Wrapper)?;
            if wrapper == 0 || wrapper % 8 != 0 {
                return Err(Wrapper);
            }
            let wrapper_bytes = snapshot(
                wrapper,
                metadata.wrapper_table.checked_add(8).ok_or(Wrapper)?,
            )
            .ok_or(Wrapper)?;
            if word(&wrapper_bytes, 0).ok_or(Wrapper)? == 0 {
                return Err(Wrapper);
            }
            if word(&wrapper_bytes, metadata.wrapper_table).ok_or(Wrapper)? != metadata.action_table
            {
                continue;
            }
            counts.capture_matches += 1;
            let capture = word(&wrapper_bytes, metadata.wrapper_capture).ok_or(Capture)?;
            if capture == 0 || capture % 8 != 0 {
                return Err(Capture);
            }
            let bytes = snapshot(capture, size_of::<RawEntity>()).ok_or(Capture)?;
            let borrowed = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<RawEntity>()) };
            if borrowed.lo == 0 || borrowed.rest[0] == 0 {
                return Err(ModelIdentity);
            }
            if borrowed.rest[1..] != model_type {
                return Err(ModelType);
            }
            let identity = [
                u64::from(borrowed.lo) | (u64::from(borrowed.hi) << 32),
                borrowed.rest[0],
                borrowed.rest[1],
                borrowed.rest[2],
            ];
            if !seen.insert(identity) {
                continue;
            }
            if seen.len() > 256 {
                return Err(DomainCapacity);
            }
            // Classify every retained model before the ownership cap; later unknowns must remain
            // visible. Native field-family evidence alone cannot exclude source ChatInput modes.
            let evidence = model_evidence_with_creation(&borrowed, creation_title, creation_body);
            if let Some(slot) = counts.domain_models.iter_mut().find(|slot| slot.is_none()) {
                *slot = Some(evidence);
            } else {
                counts.domain_models_truncated = true;
            }
            match evidence.class {
                Evidence::ProvedOrdinary => {
                    counts.ordinary = counts.ordinary.saturating_add(1).min(2)
                }
                Evidence::NativeField => {
                    counts.field_family = counts.field_family.saturating_add(1).min(2);
                    counts.unknown = counts.unknown.saturating_add(1).min(2);
                }
                Evidence::KnownSearch => {
                    counts.known_search = counts.known_search.saturating_add(1).min(2);
                    #[cfg(feature = "native-development-hooks")]
                    if evidence.header_search {
                        header = Some((borrowed, evidence));
                    }
                }
                Evidence::OwnedNativeField => {
                    counts.owned_native_field = counts.owned_native_field.saturating_add(1).min(2);
                }
                Evidence::CreationTitleField => {
                    counts.creation_title_field =
                        counts.creation_title_field.saturating_add(1).min(2);
                }
                Evidence::CreationBody => {
                    counts.creation_body = counts.creation_body.saturating_add(1).min(2);
                }
                Evidence::Unknown => counts.unknown = counts.unknown.saturating_add(1).min(2),
            }
            if evidence.class.is_known_ineligible() {
                continue;
            }
            if members.len() >= INSERTION_MODEL_CAP {
                counts.over_candidate_cap = true;
            }
            if members.len() >= OWNED_MODEL_CAP {
                continue;
            }
            let mut raw = RawEntity::default();
            let retain: Downgrade = unsafe { std::mem::transmute(entities.weak_clone) };
            unsafe { retain(&raw mut raw, &borrowed) };
            members.push(NativeWeak {
                raw,
                drop: unsafe { std::mem::transmute(entities.weak_drop) },
            });
        }
    }
    // Only the completed, unambiguous tree can lend this model to its
    // current frame. The search field never joins the draft receivers.
    #[cfg(feature = "native-development-hooks")]
    if counts.known_search == 1 {
        *current_header = header;
    }
    Ok(members)
}
