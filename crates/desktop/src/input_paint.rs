//! Single GPUI painter for native hover listeners. Preserve the original
//! typed arguments for each caller and never retain a hitbox across paint.
use serde::{Deserialize, Serialize};
use crate::input;
use crate::{
    native_layout_read::{call, call_at, pinned},
    reference_scan::ReferenceScan,
};
use phoenix_hook::image::Image;
use std::{ffi::c_void, sync::OnceLock};

static BOUND: OnceLock<Prepared> = OnceLock::new();
pub(crate) fn attached() -> bool {
    BOUND.get().is_some()
}

type Paint = unsafe extern "C" fn(*mut u8, *const u8, *mut u8, *mut c_void, *mut c_void);
crate::fn_ptr_addr!(Paint, paint_addr);

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    sites: [usize; 4],
    #[serde(with = "paint_addr")]
    original: Paint,
}

pub(crate) fn prepare(scan: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    let target = input::motion::prepare(scan).ok()?;
    // The four monomorphizations pass exactly the same Interactivity,
    // Hitbox, optional state, Window and App to the shared painter. The
    // register holding the App differs. Validate each whole caller.
    // 2.0.102170 keeps every offset and length; relocated bodies are re-pinned.
    // All four callers must come from the same build.
    const BUILDS: [[(usize, usize, &str); 4]; 2] = [SIGNATURES, SIGNATURES_102170];
    const SIGNATURES: [(usize, usize, &str); 4] = [
        (
            0x210,
            0x41a,
            "fa7824162136806ce4c185cdd3534620fe0ab752367ec89e513066fe61f75813",
        ),
        (
            0x244,
            0xbbc,
            "fe3494f344989b75e902700ba11eaafbd038cfae99833af75cdf29ebc8a73e21",
        ),
        (
            0x22d,
            0x746,
            "5349dee4a4a92f7a76c8c207e767f7b910576caba813d51699b973f04c14c938",
        ),
        (
            0x186,
            0x28a,
            "dfb7f0b8fe7f7bbe7cee595a602a11f308fbbbb5494a86f0f4bef0f49937eef0",
        ),
    ];
    const SIGNATURES_102170: [(usize, usize, &str); 4] = [
        (
            0x210,
            0x41a,
            "37d66a96e5d194f684a8d84b2ba860d3a30834c08c2f6bb7cd67a6aee84ef313",
        ),
        (
            0x244,
            0xbbc,
            "06b847dfb494de1b200ba6a78bb7ff7867002476d567ec7ade4257879c693c74",
        ),
        (
            0x22d,
            0x746,
            "79cb08c98504f8259f23ada6751d2c4dac9f397d54bf1fb9cb83a83adcaa9bae",
        ),
        (
            0x186,
            0x28a,
            "c560ce5c5585894e9d9b6373ca6d8ba3de2b252b138ba712716af72bdd82fff8",
        ),
    ];
    let mut found = Vec::new();
    for at in scan.find_bytes_iter(b"\x45\x31\xc0\x80\x78\x68\xff\x4c\x0f\x45\xc0") {
        let Some(start) = scan.function_containing(at) else {
            continue;
        };
        let site = at.checked_add(25)?;
        let Some(offset) = site.checked_sub(start) else {
            continue;
        };
        if call(scan, start, offset) != Some(target) {
            continue;
        }
        found.push((start, offset, site));
    }
    let sites = unique(BUILDS.iter().filter_map(|signatures| {
        let mut sites = [0; 4];
        for &(start, offset, site) in &found {
            let (index, &(_, size, digest)) =
                signatures.iter().enumerate().find(|(_, s)| s.0 == offset)?;
            pinned(scan, start, size, digest)?;
            if sites[index] != 0 {
                return None;
            }
            sites[index] = site;
        }
        (!sites.contains(&0)).then_some(sites)
    }))?;
    Some(Prepared {
        sites,
        original: unsafe { std::mem::transmute::<usize, Paint>(target) },
    })
}

fn unique<T>(mut found: impl Iterator<Item = T>) -> Option<T> {
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

impl Prepared {
    #[cfg(feature = "native-development-hooks")]
    pub(crate) fn retained_target(self) -> usize {
        self.original as usize
    }

    pub(crate) fn matches(self, image: &Image<'_>) -> bool {
        if let Some(bound) = BOUND.get() {
            return bound.sites == self.sites && bound.original as usize == self.original as usize;
        }
        self.sites
            .iter()
            .all(|&site| call_at(image, site) == Some(self.original as usize))
    }

    pub(crate) fn attach(self, image: &Image<'static>) -> Result<(), String> {
        // SAFETY: startup is suspended and the owner contains the checked original.
        if !self.matches(image) {
            return Err("Native hover tracking changed".into());
        }
        if BOUND.get().is_some() {
            return Ok(());
        }
        BOUND
            .set(self)
            .map_err(|_| "Native hover already attached")?;
        for (site, handler) in
            self.sites
                .into_iter()
                .zip([paint::<0> as Paint, paint::<1>, paint::<2>, paint::<3>])
        {
            if unsafe { image.hook_call(site, &[], handler as usize) }.map_err(|e| e.to_string())?
                != self.original as usize
            {
                return Err("Native hover tracking changed during attachment".into());
            }
        }
        Ok(())
    }
}

unsafe extern "C" fn paint<const SITE: u32>(
    owner: *mut u8,
    hitbox: *const u8,
    state: *mut u8,
    window: *mut c_void,
    app: *mut c_void,
) {
    let original = BOUND.get().expect("verified before attachment").original;
    if !owner.is_null() && !hitbox.is_null() {
        // SAFETY: pre-drain, no stored pointers. Each consumer inspects only its own marker.
        unsafe {
            #[cfg(feature = "native-development-hooks")]
            if SITE == 0 {
                crate::message_logger_rows::observe_paint(owner, hitbox, window, app);
            }
            crate::valid_reply::native::observe_paint::<SITE>(owner, hitbox, window, app);
            if crate::modal::alert_active() {
                let _ = std::panic::catch_unwind(|| {
                    crate::modal::paint_alert(owner, hitbox, window, app)
                });
            }
        }
    }
    unsafe { original(owner, hitbox, state, window, app) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed current file"]
    fn signed_hover_painter_has_four_whole_callers() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        let prepared = prepare(&scan).expect("native hover painter callers changed");
        assert!(prepared.matches(&scan));
        let mut sites = prepared.sites;
        sites.sort_unstable();
        assert!(sites.windows(2).all(|pair| pair[0] != pair[1]));
    }
}
