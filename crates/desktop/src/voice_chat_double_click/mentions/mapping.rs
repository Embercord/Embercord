//! The stock mapper copies ChatMsg into MessagesMsg and drops its erased Rc.

use serde::{Deserialize, Serialize};
use crate::{
    native_layout_read::{pinned, pinned_call, word},
    reference_scan::ReferenceScan,
};
use phoenix_hook::image::Image;
use std::{ffi::c_void, sync::OnceLock};

/// Phoenix 2.0.102170 keeps every length and offset; only relocated data
/// operands differ. Both mappers and both callees must match one profile.
struct Profile {
    bodies: [&'static str; 2],
    downcast: &'static str,
    copy: &'static str,
}

const PROFILES: [Profile; 2] = [
    // 2.0.101989
    Profile {
        bodies: [
            "bc5c43ba1e685fdecfb0ac3be3ce40c1d82aed45482b0386f47c96989cac7462",
            "d135c016d497c39ba012daa117fd4fd328e159612617ac3d60ce2bcab6e83415",
        ],
        downcast: "029c67154b8e0e315853fa1c82f94a96cc68866e23111920860bb56b22f41176",
        copy: "1185fe2f8ead72daa0b829b953aabf9c26f84aca75ecd04fc025e48620738b5e",
    },
    // 2.0.102170
    Profile {
        bodies: [
            "0c151486ffc09cfddf41bf9950f8c4032add818f1c76e5ddec97291ed0d647cd",
            "2032d6f32c9a5c01a255fdcd2894dedefea9d19613a98bc8650392f52104dbab",
        ],
        downcast: "49c18afe51d348b01fc0ec741758bc25f6cbd9626eef9bf71bed467ebb984829",
        copy: "011b487dc8025a83a33919cb16bff22c28473509b28c46f754e5f33dbf6f47f4",
    },
];
const ANCHOR: &[u8] = &[
    0xb9, 0x0d, 0, 0, 0, 0x48, 0x89, 0xc7, 0xf3, 0x48, 0xa5, 0xb9, 1, 0, 0, 0, 0x48, 0x89, 0x48,
    0xe8, 0x48, 0x89, 0x48, 0xf0, 0x48, 0xc7, 0x40, 0xf8, 0xab, 0, 0, 0,
];
const DOWNCAST: usize = 0x58;
const COPY: usize = 0x66d;
const COPY_SITE: usize = 0x9e;
const RC_BYTES: usize = 0x98;
const RC_HEADER: usize = 0x10;
const WRAPPED_CHAT_MSG: u64 = 0xab;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::voice_chat_double_click) struct MappingPrepared {
    mappers: [usize; 2],
    copy: usize,
}

pub(in crate::voice_chat_double_click) fn prepare_mapping(
    scan: &ReferenceScan<'_, '_>,
) -> Result<MappingPrepared, String> {
    let candidates: Vec<_> = scan
        .find_bytes(ANCHOR)
        .into_iter()
        .filter(|&address| scan.is_code(address))
        .filter_map(|address| address.checked_sub(0x55))
        .collect();
    let mut last = Err("markup-to-row message mapper unavailable".into());
    for p in &PROFILES {
        last = prepare_profile(scan, p, &candidates);
        if last.is_ok() {
            break;
        }
    }
    last
}

fn prepare_profile(
    scan: &ReferenceScan<'_, '_>,
    p: &Profile,
    candidates: &[usize],
) -> Result<MappingPrepared, String> {
    let mut mappers = [0; 2];
    for (result, digest) in mappers.iter_mut().zip(p.bodies) {
        let mut matches = candidates
            .iter()
            .copied()
            .filter(|&address| mapper(scan, p, address, digest).is_some());
        *result = matches
            .next()
            .ok_or("markup-to-row message mapper unavailable")?;
        if matches.next().is_some() {
            return Err("multiple matching markup-to-row message mappers".into());
        }
    }
    validate_profile(scan, p, mappers)
        .ok_or_else(|| "markup-to-row mappers changed their copy routine".into())
}

fn mapper(
    scan: &ReferenceScan<'_, '_>,
    p: &Profile,
    address: usize,
    digest: &str,
) -> Option<usize> {
    pinned(scan, address, 0xe5, digest)?;
    // Both mappers save the incoming Rc data and table at rbp+a8/b0,
    // downcast to ChatMsg, write the 0xab tag, and allocate exactly 0x98 bytes.
    // The pinned final copy runs while the incoming table is still live.
    pinned_call(scan, address, 0x31, DOWNCAST, p.downcast)?;
    pinned_call(scan, address, COPY_SITE, COPY, p.copy)
}

fn validate(scan: &ReferenceScan<'_, '_>, mappers: [usize; 2]) -> Option<MappingPrepared> {
    PROFILES
        .iter()
        .find_map(|p| validate_profile(scan, p, mappers))
}

fn validate_profile(
    scan: &ReferenceScan<'_, '_>,
    p: &Profile,
    mappers: [usize; 2],
) -> Option<MappingPrepared> {
    let copy = mapper(scan, p, mappers[0], p.bodies[0])?;
    (mapper(scan, p, mappers[1], p.bodies[1])? == copy).then_some(MappingPrepared { mappers, copy })
}

impl MappingPrepared {
    pub(in crate::voice_chat_double_click) fn verify(
        &self,
        image: &Image<'static>,
    ) -> Result<(), String> {
        if validate(&ReferenceScan::legacy(image), self.mappers) != Some(*self) {
            return Err("markup-to-row message mapper changed after preparation".into());
        }
        Ok(())
    }

    /// Native startup excludes execution until the original copy is published.
    pub(in crate::voice_chat_double_click) fn attach(
        &self,
        image: &Image<'static>,
    ) -> Result<(), String> {
        self.verify(image)?;
        // SAFETY: this is the three-argument copy used by both pinned native mappers.
        let original = unsafe { std::mem::transmute::<usize, CopyMessage>(self.copy) };
        ORIGINAL
            .set(original)
            .map_err(|_| "markup-to-row message mapper already attached")?;
        // The stock copy receives three arguments. Pass the original Rc table
        // from the mapper's frame to the detour in the otherwise unused R9.
        let table = [0x4c, 0x8b, 0x8d, 0xb0, 0, 0, 0];
        for mapper in self.mappers {
            // SAFETY: both pinned call sites have the same proven copy ABI and
            // in-frame original table, and neither can execute during startup.
            let previous = unsafe {
                image.hook_call(
                    mapper + COPY_SITE,
                    &table,
                    copy_and_mark as *const () as usize,
                )
            }
            .map_err(|error| error.to_string())?;
            if previous != self.copy {
                return Err("markup-to-row message copy changed during installation".into());
            }
        }
        Ok(())
    }
}

type CopyMessage = unsafe extern "system" fn(*mut c_void, *const c_void, usize) -> *mut c_void;
static ORIGINAL: OnceLock<CopyMessage> = OnceLock::new();

unsafe extern "system" fn copy_and_mark(
    destination: *mut c_void,
    source: *const c_void,
    bytes: usize,
    input_table: usize,
) -> *mut c_void {
    use super::super::{fallback, native};
    // SAFETY: always perform the original whole allocation copy, with unchanged arguments.
    let copied = unsafe {
        ORIGINAL.get().expect("row copy installed after original")(destination, source, bytes)
    };
    if bytes == RC_BYTES
        && copied == destination
        && !copied.is_null()
        && fallback::marked(input_table)
    {
        let _ = std::panic::catch_unwind(|| {
            let Some(message) = (copied as usize).checked_add(RC_HEADER) else {
                return;
            };
            if word(message, 0) != Some(WRAPPED_CHAT_MSG) {
                return;
            }
            let Some(chat_msg) = message.checked_add(8) else {
                return;
            };
            let channel = fallback::channel(input_table, |offset| word(chat_msg, offset));
            if let Some(channel) = channel.filter(|&channel| channel != 0) {
                // The native scope accepts this receipt only during the enclosing
                // MouseUp dispatch. The value is an equality token for the borrow.
                native::note_mapped_mention(message, channel);
            }
        });
    }
    copied
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed 2.0.101989 file"]
    fn both_signed_mappers_copy_the_wrapped_message_before_dropping_the_input() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::legacy(binary.image());
        let prepared = prepare_mapping(&scan).unwrap();
        assert_ne!(prepared.mappers[0], prepared.mappers[1]);
        assert!(validate(&scan, [prepared.mappers[1], prepared.mappers[0]]).is_none());
    }
}
