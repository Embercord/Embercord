//! Phoenix caches the prepared row independently from the painted Div.
//! Extend the two row reuse predicates with the pending quote publication.
//! The caller releases its own cached Rc and rebuilds on an ordinary miss.
use serde::{Deserialize, Serialize};
use super::{HOST, Key, cache, lane};
use crate::{
    native_layout_read::{call, call_at, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use phoenix_hook::image::Image;
use std::{
    ffi::c_void,
    panic::catch_unwind,
    sync::atomic::{AtomicBool, Ordering},
};

pub(super) static PUBLISHED: AtomicBool = AtomicBool::new(false);

type Reuse = unsafe extern "C" fn(*const c_void, *const c_void, *const u8, *const c_void) -> u8;
crate::fn_ptr_addr!(Reuse, reuse_addr);
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Site {
    at: usize,
    #[serde(with = "reuse_addr")]
    original: Reuse,
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared([Site; 2]);

pub(super) fn prepare(scan: &ReferenceScan<'_, '_>, quote_site: usize) -> Option<Prepared> {
    // The true branch returns the prepared row. False drops the temporary
    // strong reference and returns None. Both callers then invoke the
    // same row builder with the same borrowed Message. Verify the complete
    // chain through to the stock quote preparation site we already own.
    let mut sites = [None; 2];
    for start in scan.find_bytes_iter(
        b"\x55\x41\x57\x41\x56\x41\x55\x41\x54\x56\x57\x53\xb8\xf8\x19\x00\x00\xe8",
    ) {
        let Some((entry, end)) = scan.function_bounds(start) else {
            continue;
        };
        if entry != start {
            continue;
        }
        let (index, cache, offset, build) = match end - start {
            0xcd6 => {
                if pinned(
                    scan,
                    start,
                    0xcd6,
                    "39c665add308b958f838c9b5cde6f2f07fe43a3d3f517c7778e66c148bd07461",
                )
                .is_none()
                {
                    continue;
                }
                let cache = pinned_call(
                    scan,
                    start,
                    0x73,
                    0x969,
                    "cc6a82489262717db4f801768fed3297517e403260ad9819adb91475fabcbe1c",
                )?;
                (0, cache, 0x510, 0x3fb)
            }
            0xd2a => {
                if pinned(
                    scan,
                    start,
                    0xd2a,
                    "86f3bfe6407af5f066b2ae0bf2ae4596d739b92c18ae724cb79e57bb45eae798",
                )
                .is_none()
                {
                    continue;
                }
                let cache = pinned_call(
                    scan,
                    start,
                    0x7f,
                    0x90c,
                    "2d7fb39fa025f79679babd0b3820ad23cf02e48cc8975ad7b9a382cc7f5f72e1",
                )?;
                (1, cache, 0x572, 0x464)
            }
            _ => continue,
        };
        let row = pinned_call(
            scan,
            start,
            build,
            0x3026,
            "5c923c65e12695fc3faf1c904c84c724b4cbe56bb730ded65b70da39b276a6d8",
        )?;
        let preview = pinned_call(
            scan,
            row,
            0x73d,
            0x1c8,
            "0f869cc60ef153a37020f018ff0b04c165154dd0eb47688ffc6ca01378e66654",
        )?;
        if sites[index].is_some()
            || call(scan, preview, 0xe7)?.checked_add(0x67)? != quote_site
            || call(scan, preview, 0x144)?.checked_add(0x67)? != quote_site
        {
            return None;
        }
        let target = if index == 0 {
            pinned_call(
                scan,
                cache,
                offset,
                0x21a,
                "d76f9d8f1d773064ec3bd2687c0ef61510d2b3b22ef2bcaec6fc0b9179768fd9",
            )?
        } else {
            pinned_call(
                scan,
                cache,
                offset,
                0x237,
                "2cf2096edab1af3eb00ed7728ac5bf1b61e47599f7fceee6c4e6d0c0a1b215e7",
            )?
        };
        sites[index] = Some(Site {
            at: cache.checked_add(offset)?,
            // SAFETY: both bodies read only four incoming registers, borrow
            // the Message in R8 and return the reuse decision in AL.
            original: unsafe { std::mem::transmute::<usize, Reuse>(target) },
        });
    }
    Some(Prepared([sites[0]?, sites[1]?]))
}

impl Prepared {
    pub(super) fn matches(self, image: &Image<'_>) -> bool {
        self.0
            .iter()
            .all(|site| call_at(image, site.at) == Some(site.original as usize))
    }
    pub(super) fn attach(self, image: &Image<'static>) -> Result<(), String> {
        if !self.matches(image) {
            return Err("ValidReply cached rows changed".into());
        }
        for (site, handler) in self.0.into_iter().zip([reuse::<0> as Reuse, reuse::<1>]) {
            // SAFETY: checked suspended startup, original already available through HOST.
            if unsafe { image.hook_call(site.at, &[], handler as usize) }
                .map_err(|e| e.to_string())?
                != site.original as usize
            {
                return Err("ValidReply cached rows changed during attachment".into());
            }
        }
        Ok(())
    }
}

unsafe extern "C" fn reuse<const INDEX: usize>(
    store: *const c_void,
    cached: *const c_void,
    message: *const u8,
    location: *const c_void,
) -> u8 {
    let host = HOST.get().expect("prepared before attachment");
    let result = unsafe { (host.model.0[INDEX].original)(store, cached, message, location) };
    if !message.is_null() && result == 1 {
        // The same successful reuse branch lends the native message below.
        // Only the ID can signal a fresh read at the end of the draw.
        let _ =
            catch_unwind(|| super::late::ARRIVAL.observe(|| unsafe { cache::identity(message) }));
    }
    if result != 1 || message.is_null() || !PUBLISHED.load(Ordering::Acquire) {
        return result;
    }
    // SAFETY: after a positive result the caller still owns the live Message.
    // The fresh renderer verifies account, base, reference and source before use.
    let stale = catch_unwind(|| unsafe {
        let base = cache::identity(message)?;
        let quote = host.projection.inspect_original(message, base)?;
        let key = Key {
            base,
            reference: quote.reference,
        };
        lane(|rows| rows.take_rebuild(key, quote.state)).then_some(key)
    })
    .ok()
    .flatten();
    if let Some(_key) = stale {
        #[cfg(feature = "native-development-hooks")]
        if super::FIXTURE.get().is_some_and(|c| c.key == _key) {
            super::receipt(1 << 31);
        }
        return 0;
    }
    result
}
