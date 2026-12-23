//! Observe the typed cached RowView's by-value style during the same item constructor.
use serde::{Deserialize, Serialize};
use crate::{gpui, native_entities::RawEntity, reference_scan::ReferenceScan};
use phoenix_hook::{image::Image, x86};
use std::{cell::Cell, ffi::c_void, sync::OnceLock};

type Build = unsafe extern "C" fn(*mut u8, *const RawEntity, *const u8, *const c_void) -> *mut u8;
static ORIGINAL: OnceLock<Build> = OnceLock::new();

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    site: usize,
    build: usize,
}

#[derive(Clone, Copy)]
pub(super) struct Expected {
    pub(super) view: RawEntity,
    pub(super) height: f32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Observation {
    Pending,
    Refused,
    Matches,
}

#[derive(Clone, Copy)]
struct Pending {
    expected: Expected,
    observation: Observation,
}

thread_local! {
    static ACTIVE: Cell<Option<Pending>> = const { Cell::new(None) };
}

pub(super) struct Capture(Option<Pending>);

impl Capture {
    pub(super) fn begin(expected: Option<Expected>) -> Self {
        let previous = ACTIVE.take().map(|mut pending| {
            pending.observation = Observation::Refused;
            pending
        });
        if previous.is_none() {
            ACTIVE.set(expected.map(|expected| Pending {
                expected,
                observation: Observation::Pending,
            }));
        }
        Self(previous)
    }

    pub(super) fn finish(self) -> Option<f32> {
        let pending = ACTIVE.get()?;
        (pending.observation == Observation::Matches).then_some(pending.expected.height)
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        ACTIVE.set(self.0);
    }
}

pub(super) fn requested() -> bool {
    // At the newest loaded edge, the cached stock row can already include
    // the height of the appended history. Bound it on ordinary guarded
    // trials too. Keep explicit opt-out for diagnostic comparisons.
    crate::message_logger_window::requested()
        && std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_TAIL_RESERVATION")
            .is_none_or(|value| value == "1")
}

fn unique_owner(
    s: &ReferenceScan<'_, '_>,
    prefix: &[u8],
    length: usize,
    hash: &str,
) -> Option<(usize, Vec<x86::Line>)> {
    let mut candidates = s
        .find_bytes(prefix)
        .into_iter()
        .filter_map(|at| super::checked_body(s, at, length, hash).map(|body| (at, body)));
    let candidate = candidates.next()?;
    candidates.next().is_none().then_some(candidate)
}

fn lea(body: &[x86::Line], addr: usize) -> Option<usize> {
    let line = body.iter().find(|line| line.addr == addr)?;
    if !line.text.starts_with("lea ") {
        return None;
    }
    line.target
}

fn call_at(image: &Image<'_>, site: usize) -> Option<usize> {
    let code = image.read(site, 5)?;
    if code[0] != 0xe8 {
        return None;
    }
    x86::call_target(image, code, site).map(|(_, target)| target)
}

fn word(s: &ReferenceScan<'_, '_>, at: usize) -> Option<usize> {
    Some(usize::from_le_bytes(
        s.read(at, size_of::<usize>())?.try_into().ok()?,
    ))
}

impl Prepared {
    pub(super) fn prepare(
        s: &ReferenceScan<'_, '_>,
        row_continuation: usize,
    ) -> Result<Self, String> {
        let locate = || {
            let (descriptor, descriptor_body) = unique_owner(
                s,
                b"\x55\x56\x57\x53\x48\x81\xec\xf8\x00\x00\x00\x48\x8d\xac\x24\x80\x00\x00\x00\x48\xc7\x45\x70\xfe\xff\xff\xff\x48\x89\xcb\xc6\x45",
                219,
                "d0fcb24f6a79e40ff3e0f9ea8247ae509e7158a98a1b566fb4f1124d07b557c6",
            )?;
            let (callback, _) = unique_owner(
                s,
                b"\x41\x56\x56\x57\x53\x48\x81\xec\x48\x06\x00\x00\x4c\x89\xcb\x49\x89\xce\x48\x8d\x44\x24\x40\xb9\x80\x02\x00\x00\x48\x89\xc7\x4c",
                126,
                "6199f0937d4cf42979bbdd40f696804cd13081ced867075dfabca79f4e12d480",
            )?;
            let owner = lea(&descriptor_body, descriptor + 0xb9)?;
            let type_name = lea(&descriptor_body, descriptor + 0x4b)?;
            let row_type = b"discord_desktop_chat::chat::row_view::RowView";
            let row_renderer = lea(&descriptor_body, descriptor + 0x40)?;
            let renderer = super::checked_body(
                s,
                row_renderer,
                439,
                "63fa51db3598c102b3da01bed7f7af21ed85fbd246443d47cb6f128c2c9849d0",
            )?;
            let continuation = lea(&renderer, row_renderer + 0xe1)?;
            if s.read(type_name, row_type.len())? != row_type
                || word(s, owner + 8)? != 0x20
                || word(s, owner + 0x10)? != 8
                || word(s, owner + 0x18)? != callback
                || word(s, continuation + 8)? != 0x18
                || word(s, continuation + 0x10)? != 8
                || word(s, continuation + 0x20)? != row_continuation
            {
                return None;
            }
            let site = callback + 0x53;
            let build = call_at(s, site)?;
            let builder = super::checked_body(
                s,
                build,
                140,
                "1725e0ce4ba107dcced4a2dfa501b86d46bdebd6c8d66ff789071e52de9d2a64",
            )?;
            let alternate_type_name = lea(&builder, build + 0x54)?;
            let adapter = lea(&builder, build + 0x72)?;
            let adapter_body = super::checked_body(
                s,
                adapter,
                52,
                "5e47ac1e318074aea4a4ade93dc4cebd013bb784ed609463819c8a31dc20e57f",
            )?;
            if s.read(alternate_type_name, row_type.len())? != row_type
                || lea(&adapter_body, adapter + 0xd)? != row_renderer
            {
                return None;
            }
            let refinement = call_at(s, build + 0x6d)?;
            super::checked_body(
                s,
                refinement,
                87,
                "ef457acbfc619d04bc766e324f8b26664d06d520f47ef3b3d91e6a7aa487d7d0",
            )?;
            Some(Self { site, build })
        };
        locate().ok_or_else(|| "MessageLogger cached RowView style changed".into())
    }

    pub(super) fn attach(self, image: &Image<'static>) -> Result<(), String> {
        let refused = "MessageLogger cached RowView observation refused";
        if call_at(image, self.site) != Some(self.build) {
            return Err(refused.into());
        }
        // SAFETY: the signed caller and callee prove four Win64 register inputs
        // and return the same sret pointer. Native code stays pinned.
        let original = unsafe { std::mem::transmute::<usize, Build>(self.build) };
        ORIGINAL.set(original).map_err(|_| refused)?;
        // SAFETY: called during pre-entry attachment, while native execution is suspended.
        if unsafe { image.hook_call(self.site, &[], observe as *const () as usize) }
            .map_err(|e| e.to_string())?
            != self.build
        {
            return Err(refused.into());
        }
        Ok(())
    }
}

pub(super) fn available() -> bool {
    ORIGINAL.get().is_some()
}

unsafe extern "C" fn observe(
    out: *mut u8,
    view: *const RawEntity,
    style: *const u8,
    location: *const c_void,
) -> *mut u8 {
    let original = ORIGINAL
        .get()
        .expect("cached RowView builder already attached");
    let _ = std::panic::catch_unwind(|| {
        let Some(mut pending) = ACTIVE.get() else {
            return;
        };
        let expected = pending.expected;
        // SAFETY: these are the two separately initialized by-value copies at
        // the signed call. Only tag-selected scalar style payloads are read.
        let matches = pending.observation == Observation::Pending
            && !view.is_null()
            && !style.is_null()
            && unsafe {
                view.read_unaligned() == expected.view
                    && style.add(0x1e8).cast::<u32>().read_unaligned() == gpui::W_FULL as u32
                    && style.add(0x1ec).cast::<u32>().read_unaligned() == 1.0_f32.to_bits()
                    && style.add(0x1f0).cast::<u32>().read_unaligned() == 0
                    && style.add(0x1f4).cast::<u32>().read_unaligned() == expected.height.to_bits()
            };
        pending.observation = if matches {
            Observation::Matches
        } else {
            Observation::Refused
        };
        ACTIVE.set(Some(pending));
    });
    unsafe { original(out, view, style, location) }
}
