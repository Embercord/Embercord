//! Supply Phoenix with a temporary owned reply. Never modify a source Message,
//! the channel ring, the delete feed or any nested value lent by the Store.
use serde::{Deserialize, Serialize};
use std::{mem::MaybeUninit, ptr};

use embercord_features::valid_reply::Reference;

use super::cache::{Projection, Quote, QuoteState};
use crate::{
    message_actions::official_store::messages,
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};

const MESSAGE_BYTES: usize = 0x2b0;
const MESSAGE_ID: usize = 0x1e8;
const CHANNEL_ID: usize = 0x1f0;
const REPLY_STATE: usize = 0x60;
const REPLY_PAYLOAD: usize = 0x68;

#[repr(C, align(16))]
struct Shadow([MaybeUninit<u8>; MESSAGE_BYTES]);

type CloneMessage = unsafe extern "C" fn(*mut u8, *const u8) -> *mut u8;
crate::fn_ptr_addr!(CloneMessage, clone_message_addr);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Renderer {
    caller_return: usize,
    #[serde(with = "clone_message_addr")]
    clone_message: CloneMessage,
}

pub(super) struct Render {
    pub output: *mut u8,
    pub original: *const u8,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Key {
    pub base: Reference,
    pub reference: Reference,
}

impl Renderer {
    pub(crate) fn locate(
        scan: &ReferenceScan<'_, '_>,
        messages: &messages::Metadata,
    ) -> Option<Self> {
        if (
            messages.bytes,
            messages.alignment,
            messages.message_id,
            messages.channel_id,
        ) != (MESSAGE_BYTES, 16, MESSAGE_ID, CHANNEL_ID)
        {
            return None;
        }
        let base = scan.pdata?.0;
        let renderer = super::cache::renderer(scan)?;
        pinned(
            scan,
            renderer,
            0x1405,
            "98d4aad148d65db1a952f0defc9046f110c5c3bebb1916a464737e9a2c659d8c",
        )?;
        let fallback = pinned_call(
            scan,
            renderer,
            0x67,
            0x137,
            "91285d0b9f0db18620e96cc98100419b04292503d9a98f20531cb6d581c252b8",
        )?;
        let clone = pinned_call(
            scan,
            fallback,
            0xac,
            0x20a1,
            "a137eb16b642df33faf86efa27743e543964c771d314d17d2a21af66fabb951d",
        )?;
        let drop = pinned_call(
            scan,
            renderer,
            0xf77,
            0x2b1,
            "5327d8cf5cd8eb46085f97b5baab92906e620217589f2626b29dbb9300dcb94c",
        )?;
        let nested_drop = pinned_call(
            scan,
            drop,
            0x101,
            0x35,
            "5b37363db2a79d331db2076d4c4c8db314ccba577d67cac5f38619987ea9f3d4",
        )?;
        // Independent stock consumer clears a recursively loaded Message with tag 0.
        let clears_nested = base.checked_add(0xc918000)?;
        pinned(
            scan,
            clears_nested,
            0x656,
            "6ae8973f8f7e9764c5c48692dc1f23203d0066fb5abc3c9e6b407c0587f927a8",
        )?;
        if clone != messages.clone
            || call(scan, fallback, 0x8e)? != messages.lookup
            || call(scan, clears_nested, 0x165)? != fallback
            || call(scan, clears_nested, 0x2b7)? != nested_drop
        {
            return None;
        }
        Some(Self {
            caller_return: renderer.checked_add(0x6c)?,
            // SAFETY: this is the current native out/input Message clone verified above.
            clone_message: unsafe { std::mem::transmute::<usize, CloneMessage>(clone) },
        })
    }

    pub(super) fn call_site(&self) -> usize {
        self.caller_return - 5
    }

    /// # Safety
    /// The signed quote builder lends a complete original and aligned empty output.
    /// Both sources must be live immutable native Messages for this exact call.
    pub(super) unsafe fn recover(
        &self,
        projection: &Projection,
        render: Render,
        key: Key,
        donor: *const u8,
        donor_base: Reference,
    ) -> Option<*mut u8> {
        if key.base.channel != key.reference.channel
            || key.base.channel != donor_base.channel
            // The same ID is valid only when a new canonical instance
            // has already resolved this still-unloaded rendered copy.
            || donor == render.original
            || unsafe { projection.inspect_original(render.original, key.base) }?
                != (Quote {
                    reference: key.reference,
                    state: QuoteState::Unloaded,
                })
        {
            return None;
        }
        let target = unsafe { loaded_target(projection, donor, donor_base, key.reference) }?;
        unsafe { self.clone_as(render, 1, target) }
    }

    /// # Safety
    /// The caller lends a stale original and its fresh canonical replacement
    /// under one verified read. Only an authoritative Deleted tag on the
    /// same reply authorizes the stock unavailable preview. A cache miss or
    /// a deletion of a different message cannot produce this state.
    pub(super) unsafe fn unavailable(
        &self,
        projection: &Projection,
        render: Render,
        key: Key,
        canonical: *const u8,
    ) -> Option<*mut u8> {
        if key.base.channel != key.reference.channel
            || key.base == key.reference
            || unsafe { projection.inspect_original(render.original, key.base) }?
                != (Quote {
                    reference: key.reference,
                    state: QuoteState::Unloaded,
                })
            || unsafe { projection.inspect_original(canonical, key.base) }?
                != (Quote {
                    reference: key.reference,
                    state: QuoteState::Deleted,
                })
        {
            return None;
        }
        unsafe { self.clone_as(render, 3, ptr::null()) }
    }

    /// # Safety
    /// Only for an admitted, no-send development quote. The source remains loaded.
    #[cfg(feature = "native-development-hooks")]
    pub(super) unsafe fn placeholder(
        &self,
        projection: &Projection,
        render: Render,
        key: Key,
        deleted: bool,
    ) -> Option<*mut u8> {
        unsafe { loaded_target(projection, render.original, key.base, key.reference) }?;
        unsafe { self.clone_as(render, if deleted { 3 } else { 0 }, ptr::null()) }
    }

    /// Use the same verified renderer as a stale unloaded row. Only
    /// the borrowed input is simulated. The refreshed source is real.
    #[cfg(feature = "native-development-hooks")]
    pub(super) unsafe fn reconcile_preview(
        &self,
        projection: &Projection,
        render: Render,
        key: Key,
        source: *const u8,
    ) -> Option<*mut u8> {
        unsafe { loaded_target(projection, render.original, key.base, key.reference) }?;
        let mut shadow = Shadow([MaybeUninit::uninit(); MESSAGE_BYTES]);
        let input = shadow.0.as_mut_ptr();
        unsafe {
            ptr::copy_nonoverlapping(render.original.cast(), input, MESSAGE_BYTES);
            input.add(REPLY_STATE).cast::<u64>().write_unaligned(0);
            input.add(REPLY_PAYLOAD).cast::<u64>().write_unaligned(0);
            self.recover(
                projection,
                Render {
                    original: input.cast(),
                    output: render.output,
                },
                key,
                source,
                key.base,
            )
        }
    }

    /// # Safety
    /// Guarded display only. All three native records remain borrowed. Build
    /// the two test states as non-owning copies of an authorized local source.
    #[cfg(feature = "native-development-hooks")]
    pub(super) unsafe fn reconcile_unavailable(
        &self,
        projection: &Projection,
        render: Render,
        key: Key,
        source: *const u8,
    ) -> Option<*mut u8> {
        unsafe { loaded_target(projection, render.original, key.base, key.reference) }?;
        unsafe { loaded_target(projection, source, key.base, key.reference) }?;
        let mut stale = Shadow([MaybeUninit::uninit(); MESSAGE_BYTES]);
        let mut fresh = Shadow([MaybeUninit::uninit(); MESSAGE_BYTES]);
        unsafe {
            for (record, from, tag) in [
                (&mut stale, render.original, 0_u64),
                (&mut fresh, source, 3_u64),
            ] {
                let ptr = record.0.as_mut_ptr();
                ptr::copy_nonoverlapping(from.cast(), ptr, MESSAGE_BYTES);
                ptr.add(REPLY_STATE).cast::<u64>().write_unaligned(tag);
                ptr.add(REPLY_PAYLOAD).cast::<u64>().write_unaligned(0);
            }
            self.unavailable(
                projection,
                Render {
                    original: stale.0.as_ptr().cast(),
                    output: render.output,
                },
                key,
                fresh.0.as_ptr().cast(),
            )
        }
    }

    unsafe fn clone_as(&self, render: Render, tag: u64, target: *const u8) -> Option<*mut u8> {
        if render.output.is_null()
            || render.output.addr() & 15 != 0
            || render.original.is_null()
            || (tag == 1) == target.is_null()
        {
            return None;
        }
        let mut shadow = Shadow([MaybeUninit::uninit(); MESSAGE_BYTES]);
        let input = shadow.0.as_mut_ptr();
        // This shadow only borrows fields. The verified clone recursively clones tag 1
        // and skips the inactive payload. Only the stock caller drops the owned output.
        unsafe {
            ptr::copy_nonoverlapping(render.original.cast(), input, MESSAGE_BYTES);
            input.add(REPLY_STATE).cast::<u64>().write_unaligned(tag);
            input
                .add(REPLY_PAYLOAD)
                .cast::<*const u8>()
                .write_unaligned(target);
            (self.clone_message)(render.output, input.cast());
            if tag != 1 {
                render
                    .output
                    .add(REPLY_PAYLOAD)
                    .cast::<u64>()
                    .write_unaligned(0);
            }
        }
        Some(render.output)
    }
}

/// # Safety
/// Caller holds this exact source and its nested Message for the entire borrow.
pub(super) unsafe fn loaded_target(
    projection: &Projection,
    source: *const u8,
    base: Reference,
    expected: Reference,
) -> Option<*const u8> {
    if base.channel != expected.channel
        || unsafe { projection.inspect_original(source, base) }?
            != (Quote {
                reference: expected,
                state: QuoteState::Loaded,
            })
    {
        return None;
    }
    let nested = unsafe {
        source
            .add(REPLY_PAYLOAD)
            .cast::<*const u8>()
            .read_unaligned()
    };
    if nested.is_null()
        || unsafe { nested.add(CHANNEL_ID).cast::<u64>().read_unaligned() }
            != expected.channel.get()
        || unsafe { nested.add(MESSAGE_ID).cast::<u64>().read_unaligned() }
            != expected.message.get()
    {
        return None;
    }
    Some(nested)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU64;

    #[repr(C, align(16))]
    struct Record([u8; MESSAGE_BYTES]);

    unsafe extern "C" fn copy_for_inspection(output: *mut u8, input: *const u8) -> *mut u8 {
        unsafe {
            ptr::copy_nonoverlapping(input, output, MESSAGE_BYTES);
        }
        output
    }

    fn set(msg: &mut Record, field: usize, value: u64) {
        msg.0[field..field + 8].copy_from_slice(&value.to_le_bytes());
    }
    fn id(n: u64) -> Reference {
        Reference {
            channel: NonZeroU64::new(4).unwrap(),
            message: NonZeroU64::new(n).unwrap(),
        }
    }
    #[test]
    fn exact_nested_source_supplies_only_a_temporary_quote_and_never_its_neighbor() {
        let renderer = Renderer {
            caller_return: 5,
            clone_message: copy_for_inspection,
        };
        let projection = Projection::synthetic();
        let key = Key {
            base: id(30),
            reference: id(10),
        };
        let mut reference = [0u8; 0x68];
        reference[0] = 1;
        reference[8] = 10;
        let record = |n| {
            let mut r = Record([0; MESSAGE_BYTES]);
            set(&mut r, MESSAGE_ID, n);
            set(&mut r, CHANNEL_ID, 4);
            set(&mut r, 0x218, reference.as_ptr() as u64);
            r.0[0x2ab] = 19;
            r
        };
        let base = record(30);
        let mut donor = record(20);
        let mut target = record(11);
        set(&mut donor, REPLY_STATE, 1);
        set(&mut donor, REPLY_PAYLOAD, target.0.as_ptr() as u64);
        let mut out = Record([0; MESSAGE_BYTES]);
        let attempt = |out: &mut Record, donor: &Record| unsafe {
            renderer.recover(
                &projection,
                Render {
                    original: base.0.as_ptr(),
                    output: out.0.as_mut_ptr(),
                },
                key,
                donor.0.as_ptr(),
                id(20),
            )
        };
        assert!(attempt(&mut out, &donor).is_none());
        assert_eq!(out.0, [0; MESSAGE_BYTES]);
        set(&mut target, MESSAGE_ID, 10);
        set(&mut target, CHANNEL_ID, 5);
        assert!(attempt(&mut out, &donor).is_none());
        set(&mut target, CHANNEL_ID, 4);
        assert!(attempt(&mut out, &donor).is_some());
        assert_eq!(out.0[MESSAGE_ID], 30);
        assert_eq!(out.0[REPLY_STATE], 1);
        assert_eq!(base.0[REPLY_STATE], 0);
        assert_eq!(donor.0[MESSAGE_ID], 20);
        let mut refreshed = record(30);
        set(&mut refreshed, REPLY_STATE, 1);
        set(&mut refreshed, REPLY_PAYLOAD, target.0.as_ptr() as u64);
        let fresh = |r: &Record, out: &mut Record| unsafe {
            renderer.recover(
                &projection,
                Render {
                    original: base.0.as_ptr(),
                    output: out.0.as_mut_ptr(),
                },
                key,
                r.0.as_ptr(),
                key.base,
            )
        };
        assert!(fresh(&base, &mut out).is_none());
        assert!(fresh(&refreshed, &mut out).is_some());
        assert_eq!(base.0[REPLY_STATE], 0);
        #[cfg(feature = "native-development-hooks")]
        {
            assert!(
                unsafe {
                    renderer.reconcile_preview(
                        &projection,
                        Render {
                            original: refreshed.0.as_ptr(),
                            output: out.0.as_mut_ptr(),
                        },
                        key,
                        refreshed.0.as_ptr(),
                    )
                }
                .is_some()
            );
            assert_eq!(out.0[REPLY_STATE], 1);
            assert!(
                unsafe {
                    renderer.reconcile_unavailable(
                        &projection,
                        Render {
                            original: refreshed.0.as_ptr(),
                            output: out.0.as_mut_ptr(),
                        },
                        key,
                        refreshed.0.as_ptr(),
                    )
                }
                .is_some()
            );
            assert_eq!(out.0[REPLY_STATE], 3);
            assert_eq!(refreshed.0[REPLY_STATE], 1);
        }
        let unavailable = |r: &Record, out: &mut Record| unsafe {
            renderer.unavailable(
                &projection,
                Render {
                    original: base.0.as_ptr(),
                    output: out.0.as_mut_ptr(),
                },
                key,
                r.0.as_ptr(),
            )
        };
        assert!(unavailable(&refreshed, &mut out).is_none());
        assert!(unavailable(&base, &mut out).is_none());
        set(&mut refreshed, REPLY_STATE, 3);
        assert!(fresh(&refreshed, &mut out).is_none());
        assert!(unavailable(&refreshed, &mut out).is_some());
        assert_eq!(out.0[REPLY_STATE], 3);
        assert_eq!(&out.0[REPLY_PAYLOAD..REPLY_PAYLOAD + 8], &[0; 8]);
        assert_eq!(base.0[REPLY_STATE], 0);
        set(&mut refreshed, MESSAGE_ID, 31);
        assert!(unavailable(&refreshed, &mut out).is_none());
        set(&mut refreshed, MESSAGE_ID, 30);
        reference[8] = 11;
        assert!(unavailable(&refreshed, &mut out).is_none());
        reference[8] = 10;
        set(&mut donor, REPLY_STATE, 3);
        assert!(attempt(&mut out, &donor).is_none());
    }
}
