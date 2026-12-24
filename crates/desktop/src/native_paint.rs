//! Read-only geometry and named element identity for validated GPUI Window borrows.
use serde::{Deserialize, Serialize};
use crate::{
    native_call_observer::{self, Arguments, Observer},
    native_layout_read::pinned_call,
    reference_scan::ReferenceScan,
};
use embercord_core::install::sha256;
use phoenix_hook::{image::Image, x86};
use std::sync::OnceLock;

const IMAGE: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/vendor/gpui-pre/src\\elements\\img.rs";
const CURRENT_IMAGE: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/vendor/gpui/src\\elements\\img.rs";

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Layout {
    Legacy,
    Current,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ImageCall {
    site: usize,
    target: usize,
    pub(crate) layout: Layout,
}

pub(crate) fn image_call(scan: &ReferenceScan<'_, '_>) -> Option<ImageCall> {
    let refs = scan.source_code_refs(IMAGE, 503, 26);
    let [reference] = refs.as_slice() else {
        return None;
    };
    let image = reference.function;
    let site = image + 0x605;
    let (5, target) = x86::call_target(scan, scan.read(site, 5)?, site)? else {
        return None;
    };
    if reference.line.addr != image + 0x62d
        || scan.function_bounds(image) != Some((image, image + 0x729))
        || sha256(scan.read(image, 0x729)?)
            != "143b4d9c90b8fbe6b4ec1f3fb76c4e6e2566898fcf4ee3394056feac14ec1e7b"
        || scan.function_bounds(target) != Some((target, target + 0x1b66))
        || sha256(scan.read(target, 0x1b66)?)
            != "8f00ce5f095f5311fd033e9873e4471aab381c77310d7aaa8f3c7c91125f865b"
    {
        return None;
    }
    Some(ImageCall {
        site,
        target,
        layout: Layout::Legacy,
    })
}

pub(crate) fn current_image_call(scan: &ReferenceScan<'_, '_>) -> Option<ImageCall> {
    let refs = scan.source_code_refs(CURRENT_IMAGE, 518, 26);
    let [reference] = refs.as_slice() else {
        return None;
    };
    let image = reference.function;
    // Official 2.0.101989 and 2.0.102170: the same Img paint layout, with the
    // relocated renderer call re-pinned. The image body selects the build.
    const BUILDS: [(&str, &str); 2] = [
        (
            "5349dee4a4a92f7a76c8c207e767f7b910576caba813d51699b973f04c14c938",
            "41659a4ad4680b438616c04a8b689a0a3272280d9a7c34d06d81ecb7cc4d381f",
        ),
        (
            "79cb08c98504f8259f23ada6751d2c4dac9f397d54bf1fb9cb83a83adcaa9bae",
            "4c310f14f30c5cc0dbff005eb984618ebb64bb342e91b69a2b2991a857eb5075",
        ),
    ];
    if reference.line.addr != image.checked_add(0x64e)?
        || scan.function_bounds(image) != Some((image, image.checked_add(0x746)?))
    {
        return None;
    }
    let body = sha256(scan.read(image, 0x746)?);
    let &(_, renderer) = BUILDS.iter().find(|(digest, _)| *digest == body)?;
    // Img forwards the two live logical rectangles and its ready image to
    // Window. The renderer intersects the rectangles and reads the content
    // mask, or uses the logical viewport when the mask stack is empty.
    let target = pinned_call(
        scan,
        image,
        0x626,
        0x1f03,
        renderer,
    )?;
    Some(ImageCall {
        site: image + 0x626,
        target,
        layout: Layout::Current,
    })
}

#[derive(Clone, Copy)]
pub(crate) enum ImageConsumer {
    AttachmentHistory,
    Viewer,
}

static IMAGE_CALL: OnceLock<ImageCall> = OnceLock::new();
static IMAGE_OBSERVERS: [OnceLock<Observer>; 2] = [const { OnceLock::new() }; 2];

pub(crate) fn observe_image(
    image: &Image<'static>,
    call: ImageCall,
    consumer: ImageConsumer,
    observer: Observer,
) -> Result<(), String> {
    let error = "shared native image paint observation refused";
    if matches!(consumer, ImageConsumer::AttachmentHistory) && call.layout != Layout::Legacy {
        return Err(error.into());
    }
    if let Some(installed) = IMAGE_CALL.get() {
        if *installed != call {
            return Err(error.into());
        }
    } else {
        let ImageCall { site, target, .. } = call;
        if image
            .read(site, 5)
            .and_then(|bytes| x86::call_target(image, bytes, site))
            != Some((5, target))
        {
            return Err(error.into());
        }
        IMAGE_CALL.set(call).map_err(|_| error)?;
        // SAFETY: all registrations occur in the same suspended startup.
        // The signed Img caller lends the same stack/Window to both observers.
        let entry = unsafe { native_call_observer::configure(11, target, dispatch_image) }?;
        if unsafe { image.hook_call(site, &[], entry) }.map_err(|_| error)? != target {
            return Err(error.into());
        }
    }
    IMAGE_OBSERVERS[consumer as usize]
        .set(observer)
        .map_err(|_| error.into())
}

unsafe fn dispatch_image(args: &Arguments) {
    for observer in IMAGE_OBSERVERS.iter().filter_map(OnceLock::get) {
        // SAFETY: each observer was registered for this exact signed caller.
        unsafe { observer(args) }
    }
}

pub(crate) struct ReadyImage {
    pub owner: usize,
    pub index: u64,
    layout: Layout,
}

impl ReadyImage {
    /// Only a live, selected Img can lend this borrow. An animation advances
    /// inside the same RenderImage. Its frame number is not image identity.
    pub(crate) fn valid_viewer_frame(&self) -> bool {
        if self.is_single_frame() {
            return self.index == 0;
        }
        self.layout == Layout::Current
            && read::<4>(self.owner, 0x20) == Some([0; 4])
            && word(self.owner, 0x110).is_some_and(|encoded| encoded >= 2)
            && word(self.owner, 0x120).is_some_and(|count| count >= 2 && self.index < count)
    }

    pub(crate) fn is_single_frame(&self) -> bool {
        let (kind, frames, heap_count) = match self.layout {
            Layout::Legacy => (0x18, 0x108, 0x118),
            Layout::Current => (0x20, 0x110, 0x120),
        };
        let Some(kind) = read::<4>(self.owner, kind) else {
            return false;
        };
        if kind != [0; 4] {
            return true;
        }
        match word(self.owner, frames) {
            Some(1) => true,
            Some(encoded) if encoded >= 2 => word(self.owner, heap_count) == Some(1),
            _ => false,
        }
    }
}

#[test]
fn viewer_frames_stay_within_the_decoded_raster() {
    let mut storage = [0u64; 0x128 / 8];
    let mut frame = ReadyImage {
        owner: storage.as_ptr() as usize,
        layout: Layout::Current,
        index: 0,
    };
    assert!(!frame.valid_viewer_frame());
    storage[0x110 / 8] = 1;
    assert!(frame.valid_viewer_frame());
    frame.index = 1;
    assert!(!frame.valid_viewer_frame());
    storage[0x110 / 8] = 8;
    storage[0x120 / 8] = 3;
    assert!(frame.valid_viewer_frame());
    frame.index = 2;
    assert!(frame.valid_viewer_frame());
    frame.index = 3;
    assert!(!frame.valid_viewer_frame());
    frame.index = 1;
    storage[0x20 / 8] = 1;
    assert!(!frame.valid_viewer_frame());
    std::hint::black_box(&storage);
}

pub(crate) fn ready_image(args: &Arguments) -> Option<ReadyImage> {
    let call = IMAGE_CALL.get()?;
    if word(args.rsp, 0)? != (call.site + 5) as u64
        || args.rsp.checked_add(0x58) != Some(args.rdx)
        || args.rsp.checked_add(0x48) != Some(args.r8)
        || args.rsp.checked_add(0x68) != Some(args.r9)
        || word(args.rsp, 0xe8)? != u64::MAX
    {
        return None;
    }
    let owner = word(args.rsp, 0x28)?;
    if owner == 0
        || !owner.is_multiple_of(8)
        || word(args.rsp, 0xf0)? != owner
        || word(args.rsp, 0x130)? != owner
    {
        return None;
    }
    Some(ReadyImage {
        owner: owner as usize,
        index: word(args.rsp, 0x30)?,
        layout: call.layout,
    })
}

pub(crate) use crate::native_layout_read::{read, word};

pub(crate) fn element_depth(window: usize) -> Option<usize> {
    Layout::Legacy.element_depth(window)
}

pub(crate) fn element_at(window: usize, index: usize) -> Option<usize> {
    Layout::Legacy.element_at(window, index)
}

impl Layout {
    pub(crate) fn image_id(self, owner: usize) -> Option<u64> {
        let offset = match self {
            Self::Legacy => 0x100,
            Self::Current => 0x108,
        };
        word(owner, offset)
    }

    fn element_stack(self) -> usize {
        match self {
            Self::Legacy => 0x39d0,
            Self::Current => 0x3c60,
        }
    }

    pub(crate) fn element_depth(self, window: usize) -> Option<usize> {
        let stack = self.element_stack();
        let count = usize::try_from(word(window, stack + 0x500)?).ok()?;
        // Both the element and cumulative hash stacks must use the inline form.
        ((1..=0x20).contains(&count) && word(window, stack + 0x608)? == count as u64)
            .then_some(count)
    }

    pub(crate) fn element_at(self, window: usize, index: usize) -> Option<usize> {
        if index >= 0x20 {
            return None;
        }
        window.checked_add(self.element_stack() + index * 0x28)
    }

    pub(crate) fn viewport(self, window: usize) -> Option<[u8; 8]> {
        let offset = match self {
            Self::Legacy => 0x3990,
            Self::Current => 0x3c20,
        };
        read(window, offset)
    }

    pub(crate) fn clip(self, window: usize) -> Option<Option<[u8; 16]>> {
        let stack = match self {
            Self::Legacy => 0x2cc8,
            Self::Current => 0x2e60,
        };
        let count = usize::try_from(word(window, stack + 0x10)?).ok()?;
        if count == 0 {
            return Some(None);
        }
        let capacity = usize::try_from(word(window, stack)?).ok()?;
        let data = usize::try_from(word(window, stack + 8)?).ok()?;
        if count > 64 || count > capacity || data == 0 || !data.is_multiple_of(4) {
            return None;
        }
        read(data, (count - 1) * 16).map(Some)
    }
}

pub(crate) fn is_inline_name(element: usize, text: usize, len: usize) -> bool {
    read::<1>(element, 0) == Some([2])
        && read::<1>(element, 8) == Some([0x18])
        && word(element, 0x10) == Some(text as u64)
        && word(element, 0x18) == Some(len as u64)
}

#[derive(Clone, Copy)]
pub(crate) struct Rect {
    left: f32,
    top: f32,
    right: f32,
    bottom: f32,
}

impl Rect {
    pub(crate) fn logical_bounds(self) -> ([f64; 2], [f64; 2]) {
        (
            [self.left.into(), self.top.into()],
            [
                (self.right - self.left).into(),
                (self.bottom - self.top).into(),
            ],
        )
    }

    pub(crate) fn contains(self, [x, y]: [f32; 2]) -> bool {
        (self.left..self.right).contains(&x) && (self.top..self.bottom).contains(&y)
    }

    pub(crate) fn new([x, y, w, h]: [f32; 4]) -> Option<Self> {
        let rect = Self {
            left: x,
            top: y,
            right: x + w,
            bottom: y + h,
        };
        (rect.is_nonempty()
            && [rect.left, rect.top, rect.right, rect.bottom]
                .into_iter()
                .all(f32::is_finite))
        .then_some(rect)
    }

    fn read(ptr: usize) -> Option<Self> {
        Self::from_bytes(read::<16>(ptr, 0)?)
    }

    fn from_bytes(bytes: [u8; 16]) -> Option<Self> {
        Self::new(std::array::from_fn(|i| {
            f32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap())
        }))
    }

    fn intersect(self, other: Self) -> Self {
        Self {
            left: self.left.max(other.left),
            top: self.top.max(other.top),
            right: self.right.min(other.right),
            bottom: self.bottom.min(other.bottom),
        }
    }

    fn is_nonempty(self) -> bool {
        self.left < self.right && self.top < self.bottom
    }
}

/// Call only on a verified Window and live tile and fitted logical rectangles.
pub(crate) fn visibly_overlaps(window: usize, tile: usize, fitted: usize) -> Option<()> {
    visible_region(window, tile, fitted).map(drop)
}

pub(crate) fn visible_region(window: usize, tile: usize, fitted: usize) -> Option<Rect> {
    Layout::Legacy.visible_region(window, tile, fitted)
}

impl Layout {
    pub(crate) fn visible_region(self, window: usize, tile: usize, fitted: usize) -> Option<Rect> {
        let viewport = self.viewport(window)?;
        let viewport = Rect::new([
            0.0,
            0.0,
            f32::from_le_bytes(viewport[..4].try_into().ok()?),
            f32::from_le_bytes(viewport[4..].try_into().ok()?),
        ])?;
        let clip = match self.clip(window)? {
            Some(bytes) => Rect::from_bytes(bytes)?.intersect(viewport),
            None => viewport,
        };
        let region = Rect::read(tile)?
            .intersect(Rect::read(fitted)?)
            .intersect(clip);
        region.is_nonempty().then_some(region)
    }
}
