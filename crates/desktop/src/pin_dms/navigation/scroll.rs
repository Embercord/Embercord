use serde::{Deserialize, Serialize};
use crate::{native_layout_read as native, reference_scan::ReferenceScan};
use phoenix_hook::{image::Image, x86};
use std::{
    cell::Cell, collections::BTreeSet, num::NonZeroU64, panic::catch_unwind, sync::OnceLock,
};

const DM_ORDER: &[u8] = b"discord_desktop_shared::selectors::Model<libdiscord::selector_router::Of<libdiscord_channels::selectors::DmListOrder>>";
const DM_PLACE: usize = 7;
const CALCULATE: usize = 0x17a;
const ENSURE_VISIBLE: usize = 0xadb;
const REVEAL_PADDING: f32 = 8.0;

#[derive(Clone, Copy)]
pub(crate) struct ScrollRequest {
    pub(crate) view: usize,
    pub(crate) scroller: usize,
    pub(crate) channel: NonZeroU64,
    pub(crate) top_count: usize,
}

#[derive(Clone, Copy)]
pub(crate) struct ScrollRow {
    /// Original conversation ordinal, excluding the rows above the conversation list.
    pub(crate) stock_ordinal: usize,
    /// Projected row bounds in logical pixels relative to the scroll content.
    pub(crate) top: f32,
    pub(crate) height: f32,
}

type Lookup = fn(ScrollRequest) -> Option<ScrollRow>;
type EnsureVisible = unsafe extern "C" fn(usize, usize, usize, u64, usize, usize, usize, usize);
type Calculate = unsafe extern "C" fn(f64, f64, usize, usize, usize) -> f64;
type Scale = unsafe extern "C" fn(usize) -> f32;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scroll {
    ensure: (usize, usize),
    calculate: (usize, usize),
    scale: usize,
    scale_source: usize,
}

fn owners(scan: &ReferenceScan<'_, '_>, anchor: &[u8]) -> BTreeSet<usize> {
    scan.find_bytes_iter(anchor)
        .flat_map(|at| scan.code_refs(at..at + 1))
        .map(|r| r.function)
        .collect()
}

fn one(values: BTreeSet<usize>) -> Option<usize> {
    (values.len() == 1).then(|| *values.first().unwrap())
}

/// Exact (update, ensure, calculate, scale) bodies per Phoenix build.
/// 2.0.102170 keeps every 101989 size and call offset. Only relocated call
/// and data displacements change these digests.
const BUILDS: [[&str; 4]; 2] = [
    // 2.0.101989
    [
        "09cd99f87f58fc3a66cf7a6e0f6fb489739e3767c61f1c4ed710e85d82595276",
        "ade45ef856713167239f861b0af553ae517f92cad8cee4b0ab4f189c334ff694",
        "ad0f3f93d361af93be0a3034a6e1e6506ad8fcc6dd72e86afdd63222166a6683",
        "6c5cdefd6e9cff9e0b4b00144e78b3f383a62e4fe716abe4bed5b636bcdd1982",
    ],
    // 2.0.102170
    [
        "9c8ed4c227406fb26c1df3701c3a2a50bc72f50ad34935d45404aaf3140daebf",
        "7f14b02941446c85501cb257ee3c492594a3b8fb871bf6f238323c57c1e814c3",
        "a02b4cf679e71a26f7dbe93156b7aaaa24bf665e35285d3ce2afeecae23eff7e",
        "8c25ab955979d9e02d1ab28d6dd2b002a42da60c8b8250f552446909c57b2bbd",
    ],
];

impl Scroll {
    pub(crate) fn prepare(scan: &ReferenceScan<'_, '_>) -> Option<Self> {
        let container = one(owners(scan, b"dm-list-box"))?;
        let row = one(owners(scan, b"dm-item"))?;
        if one(owners(scan, b"dm-jump-section"))? != container || row == container {
            return None;
        }
        let shortcuts = native::call(scan, container, 0xff)?;
        let order = native::call(scan, row, 0x14c)?;
        if native::call(scan, row, 0xc6) != Some(shortcuts)
            || !owners(scan, DM_ORDER).contains(&order)
        {
            return None;
        }
        // The layout updater consumes the same shortcut builder and typed private ID slice.
        let update = one(scan
            .code_refs(shortcuts..shortcuts + 1)
            .into_iter()
            .map(|r| r.function)
            .filter(|&start| {
                [0x113, 0x12b]
                    .into_iter()
                    .all(|off| native::call(scan, start, off) == Some(shortcuts))
                    && [0x374, 0x3b4, 0x5bd]
                        .into_iter()
                        .all(|off| native::call(scan, start, off) == Some(order))
            })
            .collect())?;
        // The update body selects the build. Later bodies use the same profile.
        let [_, ensure_digest, calculate_digest, scale_digest] = BUILDS
            .into_iter()
            .find(|digests| native::pinned(scan, update, 3013, digests[0]).is_some())?;
        let ensure = native::pinned_call(scan, update, ENSURE_VISIBLE, 455, ensure_digest)?;
        if native::call(scan, ensure, 0xbb) != Some(order) {
            return None;
        }
        let calculate = native::pinned_call(scan, ensure, CALCULATE, 318, calculate_digest)?;
        let scale = native::pinned_call(scan, calculate, 0x58, 43, scale_digest)?;
        if [0x95, 0xb9]
            .into_iter()
            .any(|off| native::call(scan, calculate, off) != Some(scale))
        {
            return None;
        }
        let scale_source = x86::disasm(scan.read(calculate + 0x4e, 7)?, calculate + 0x4e, 1)
            .first()?
            .target?;
        scan.read(scale_source, 8)?;
        Some(Self {
            ensure: (update + ENSURE_VISIBLE, ensure),
            calculate: (ensure + CALCULATE, calculate),
            scale,
            scale_source,
        })
    }

    /// SAFETY: Attach only during suspended startup with this exact live UI image.
    pub(crate) unsafe fn attach(
        self,
        image: &Image<'static>,
        lookup: Lookup,
    ) -> Result<(), String> {
        let error = "PinDMs selection scroll mapping changed";
        for (site, target) in [self.ensure, self.calculate] {
            let current = image
                .read(site, 5)
                .and_then(|code| x86::call_target(image, code, site));
            if current != Some((5, target)) {
                return Err(error.into());
            }
        }
        // SAFETY: The pinned callers and callees establish these Win64 argument and result layouts.
        let (ensure, calculate, scale) = unsafe {
            (
                std::mem::transmute::<usize, EnsureVisible>(self.ensure.1),
                std::mem::transmute::<usize, Calculate>(self.calculate.1),
                std::mem::transmute::<usize, Scale>(self.scale),
            )
        };
        SCROLL
            .set(Bindings {
                ensure,
                calculate,
                scale,
                scale_source: self.scale_source,
                lookup,
            })
            .map_err(|_| error)?;
        // Install the consumer first. Without a producer it can only invoke the stock calculation.
        // SAFETY: The caller holds the suspended startup lease for both validated calls.
        unsafe {
            image
                .hook_call(
                    self.calculate.0,
                    &[],
                    calculate_scroll as *const () as usize,
                )
                .map_err(|err| err.to_string())?;
            image
                .hook_call(self.ensure.0, &[], ensure_visible as *const () as usize)
                .map_err(|err| err.to_string())?;
        }
        Ok(())
    }
}

struct Bindings {
    ensure: EnsureVisible,
    calculate: Calculate,
    scale: Scale,
    scale_source: usize,
    lookup: Lookup,
}

static SCROLL: OnceLock<Bindings> = OnceLock::new();

#[derive(Clone, Copy)]
struct Projection {
    row: ScrollRow,
    top_count: usize,
}

thread_local! {
    static PROJECTED: Cell<Option<Projection>> = const { Cell::new(None) };
}

struct RestoreProjection(Option<Projection>);

impl Drop for RestoreProjection {
    fn drop(&mut self) {
        let _ = PROJECTED.try_with(|current| current.set(self.0));
    }
}

unsafe extern "C" fn ensure_visible(
    workspace: usize,
    view: usize,
    place: usize,
    channel: u64,
    top_count: usize,
    scroller: usize,
    context: usize,
    app: usize,
) {
    let bindings = SCROLL
        .get()
        .expect("PinDMs scroll published before attachment");
    let projected = catch_unwind(|| {
        if place != DM_PLACE || view == 0 {
            return None;
        }
        let channel = NonZeroU64::new(channel)?;
        let scroller = usize::try_from(native::word(scroller, 0)?).ok()?;
        if scroller == 0 {
            return None;
        }
        let row = (bindings.lookup)(ScrollRequest {
            view,
            scroller,
            channel,
            top_count,
        })?;
        Some(Projection { row, top_count })
    })
    .ok()
    .flatten();
    let _scope = PROJECTED
        .try_with(|current| RestoreProjection(current.replace(projected)))
        .ok();
    // SAFETY: The original receives the borrowed values from its validated caller unchanged.
    unsafe {
        (bindings.ensure)(
            workspace, view, place, channel, top_count, scroller, context, app,
        )
    };
}

unsafe extern "C" fn calculate_scroll(
    current: f64,
    viewport: f64,
    in_private: usize,
    stock_ordinal: usize,
    top_count: usize,
) -> f64 {
    let bindings = SCROLL
        .get()
        .expect("PinDMs scroll published before attachment");
    if let Some(projected) = PROJECTED.try_with(Cell::get).ok().flatten()
        && in_private == 1
        && projected.row.stock_ordinal == stock_ordinal
        && projected.top_count == top_count
    {
        // SAFETY: The stock calculation uses this same native scale source on this UI call.
        let scale = unsafe { (bindings.scale)(bindings.scale_source) };
        if let Some(offset) = reveal(current, viewport, projected.row, scale) {
            return offset;
        }
    }
    // SAFETY: All inputs and the native result use the checked stock ABI.
    unsafe { (bindings.calculate)(current, viewport, in_private, stock_ordinal, top_count) }
}

fn reveal(current: f64, viewport: f64, row: ScrollRow, scale: f32) -> Option<f64> {
    if !current.is_finite()
        || current < 0.0
        || !viewport.is_finite()
        || viewport <= 0.0
        || !row.top.is_finite()
        || row.top < 0.0
        || !row.height.is_finite()
        || row.height <= 0.0
        || !scale.is_finite()
        || scale <= 0.0
    {
        return None;
    }
    let scale = f64::from(scale);
    let padding = f64::from(REVEAL_PADDING) * scale;
    let top = (f64::from(row.top) * scale - padding).max(0.0);
    let bottom = (f64::from(row.top) + f64::from(row.height)) * scale + padding;
    Some(if current > top {
        top
    } else if current + viewport < bottom {
        bottom - viewport
    } else {
        current
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projected_scroll_preserves_visible_row_and_reveals_from_either_edge() {
        let row = ScrollRow {
            stock_ordinal: 0,
            top: 100.0,
            height: 44.0,
        };
        assert_eq!(reveal(180.0, 120.0, row, 2.0), Some(184.0));
        assert_eq!(reveal(190.0, 120.0, row, 2.0), Some(184.0));
        assert_eq!(reveal(85.0, 80.0, row, 1.0), Some(85.0));
        assert_eq!(reveal(60.0, 80.0, row, 1.0), Some(72.0));
        assert_eq!(reveal(75.0, f64::NAN, row, 1.0), None);
        assert_eq!(reveal(75.0, 80.0, row, 0.0), None);
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn pin_dms_selected_scroll_mapping_offline() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        assert!(Scroll::prepare(&scan).is_some());
    }
}

