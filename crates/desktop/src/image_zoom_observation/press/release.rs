//! The fitted-still primary release's whole-image zoom call.
use serde::{Deserialize, Serialize};
use super::{
    Hitbox, Listener, Prepared as Down, direct, div_painter, pinned, point, read, table, word,
};
use crate::{image_zoom_observation::Still, reference_scan::ReferenceScan};
use phoenix_hook::{image::Image, x86};
use std::{
    ffi::c_void,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

type Zoom = unsafe extern "system-unwind" fn(*mut c_void, f32, *const c_void, *mut c_void);
type Claim = fn(&Release) -> bool;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct ReleasePrepared {
    site: usize,
    target: usize,
    inner_table: usize,
    outer_tables: [usize; 2],
    handler_returns: [usize; 3],
    wrapper_returns: [usize; 2],
    dispatch_return: usize,
    physical_return: usize,
    event_table: usize,
}

/// A synchronous snapshot of the verified up callback. The native Viewer and
/// event addresses are used only inside the gate and are never given to the owner.
pub(in super::super) struct Release {
    window: usize,
    entity: usize,
    map: usize,
    still: Still,
    hitbox: Hitbox,
    point: [f32; 2],
}

impl Release {
    /// Match the exact current drawn hitbox. The up and down closures have
    /// distinct allocations but the same Div painter copies this hitbox into both.
    pub(in super::super) fn matches(
        &self,
        window: usize,
        entity: usize,
        map: usize,
        still: Still,
        listener: Listener,
        point: [f32; 2],
    ) -> bool {
        self.window == window
            && self.entity == entity
            && self.map == map
            && self.still == still
            && self.hitbox == listener.hitbox
            && self.point == point
    }
}

/// Bodies of the current fitted image release route.
/// 2.0.102170 keeps every length and offset; only bodies holding relocated
/// references differ. One build's set is used for the whole route.
struct ReleaseDigests {
    dispatch: &'static str,
    registration: &'static str,
    up_constructor: &'static str,
    up_listener: &'static str,
    up_handler: &'static str,
    update: &'static str,
    lease: &'static str,
    selected: &'static str,
    painter: &'static str,
    up_register: &'static str,
    up_builder: &'static str,
    up_plain_wrapper: &'static str,
    up_tagged_wrapper: &'static str,
    zoom: &'static str,
    physical: &'static str,
}

const RELEASE_BUILDS: [ReleaseDigests; 2] = [
    // Official Phoenix 2.0.101989.
    ReleaseDigests {
        dispatch: "a23e092931a4a7775959d0d2b4346f2f3b60d710bbb272ab833e72c23a9897ea",
        registration: "9ba3abae8ca0b695d821afc05694f20b5064a25cb4753a638a2cc7733d232cbe",
        up_constructor: "c22bb01df31267a8e611a4b6f6826ef287939242973182d77ccac6428a1072b0",
        up_listener: "6dabb7f8a6f6e2825e6abcff4f5bb9157b92a413d45ca405bfd07404ff3785db",
        up_handler: "64d226fb6b3b2e59fa72a8dc2d300ca44e1e93fdba80b7e3d0d2b6997e309a99",
        update: "d472da9cc195592741ccf7fa2e954ae4bdf59ea3d6cfd9c45747cb4c236f1ef9",
        lease: "1f7c3c628f6e15e089c3162cc751dec246191949d3d05eabc8988b6b5ab998dd",
        selected: "75d65d42f05578d79df4bc2f9dc23a41cc4769a7b6628b71a154e272cbb1e4ec",
        painter: "70ef3145b06ba3ba429308ac373a948fc6b5786dd19672e8ceffbecf2bda013d",
        up_register: "ff37502461ef254aa4ad1eb8d38041021f7fd0f02b7b2b5ff179ef5bed4b1ea7",
        up_builder: "47a90255b51ccedd7bd099d6a6f7343ace357c55773ee0a3d4825dd09d0244d3",
        up_plain_wrapper: "8106014acf00f3453a352f7c61da7e37c5e412829459d00dc8c1330334fe3c4b",
        up_tagged_wrapper: "3d9d0c7434348329bb57dac75dbf42adfc1de778e79f5ca89212133df93b7406",
        zoom: "df1805c7bbbc3370c13aeb3409e43aaaf5420dd350f2631093eb19cbcfbb53ea",
        physical: "c70a2ecb4b27373c55b96174d68045d15be376b8ac7fcd7c7acb4b206c3a2c9d",
    },
    // Official Phoenix 2.0.102170.
    ReleaseDigests {
        dispatch: "1a2a43357cfca97f3964d2f260cf53eb62b0daa06d412cd0fa5e0a690a873919",
        registration: "4725f63d5cabd412ecf56f49733af2e6ca6ea45480b1f584a357d4b8f2ba10ab",
        up_constructor: "2dc9da7071b0d6e5f7f70008cf3a0a138f466a9369d2b62eeb5126fbc91da6a4",
        up_listener: "34c9b629bf3693aa764aaadc5394389b0153f8fe40c2d97be8a69752498c7e36",
        up_handler: "236741b4ced5c7a81e1911c63bb2956249fa96ea5c1c69fb4e31b4a3c449ef90",
        update: "733a50704e7bcd24918ea37d78e742281eca4afc93a70643e8293e76174f4c13",
        lease: "2fb9b917eccee552c28f604b73e0740dcaa7f34d5fd99d18931490fd16724d6f",
        selected: "f7518c0306e3f472c7e8cf29e2df9f971eb812ce5ccf420e84c1c9d9d6b8224d",
        painter: "e6344bdf1edfcddce1dd341dba4e53539f588a77b1915ca2e4cd780760fe4348",
        up_register: "bd2d52dfa8ae205e09de2fabe3d415b56e6777315d05bd6f24a433494d862637",
        up_builder: "e85e6f46398e727ba4652788f4f7704ceb07697609ab1c0e13b6f7c163c6e0e5",
        up_plain_wrapper: "d0c15fbb9a0c4dbf2d0186ad08f8ca231685d7ddb907d7c7d7554b738fe97c0d",
        up_tagged_wrapper: "9a8293784ed1d0c91c6377b24e6901017466d2921933dcc9192b7c91e9d2d145",
        zoom: "7fd0b538efd8bbd49b77ba7a02b360c1850dfcd2d1f767274a3f1ae2b88aabdd",
        physical: "ba247b8af78fc510838d3aa476b2f8388e36f442f533d877b7c15569fd147a6f",
    },
];

pub(in super::super) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    down: &Down,
    media: usize,
) -> Option<ReleasePrepared> {
    let mut found = RELEASE_BUILDS
        .iter()
        .filter_map(|d| prepare_build(scan, down, media, d));
    found.next().filter(|_| found.next().is_none())
}

fn prepare_build(
    scan: &ReferenceScan<'_, '_>,
    down: &Down,
    media: usize,
    d: &ReleaseDigests,
) -> Option<ReleasePrepared> {
    // The down proof has already joined the live selected-media render and
    // shared draw. Admit only the current release ABI alongside that proof.
    if down.layout.wrapper_return != super::CURRENT.wrapper_return {
        return None;
    }
    let dispatcher = pinned(
        scan,
        down.dispatch_return.checked_sub(0x7e5)?,
        0xc9c,
        d.dispatch,
    )?;
    let (physical_return, event_table) = physical_release(scan, dispatcher, d)?;

    let registration = pinned(
        scan,
        direct(scan, media + 0x1400)?,
        0x5f,
        d.registration,
    )?;
    let constructor = pinned(
        scan,
        direct(scan, registration + 0x3c)?,
        0xcb,
        d.up_constructor,
    )?;
    let inner_table = table(scan, constructor + 0x65, b"\x4c\x8d\x35", 0x28)?;
    let listener = pinned(
        scan,
        scan.read_usize(inner_table + 0x20)?,
        0x197,
        d.up_listener,
    )?;
    if scan.read_usize(inner_table + 0x28)? != listener {
        return None;
    }
    let update_table = table(scan, listener + 0x110, b"\x48\x8d\x05", 0x18)?;
    let handler = pinned(
        scan,
        scan.read_usize(update_table + 0x20)?,
        0x1b4,
        d.up_handler,
    )?;
    let update = pinned(
        scan,
        direct(scan, listener + 0x131)?,
        0x1f3,
        d.update,
    )?;
    let lease = pinned(
        scan,
        direct(scan, update + 0x7e)?,
        0xdd,
        d.lease,
    )?;
    if direct(scan, handler + 0x7e)? != down.target
        || [lease + 0x7d, update + 0x83] != [down.handler_returns[0], down.handler_returns[1]]
    {
        return None;
    }

    // Verify the live Viewer layout through this handler's own selected-item
    // reader. The accessor adds 0x4f0 before the leaf loads the index at +8.
    let selected = pinned(
        scan,
        direct(scan, handler + 0x10d)?,
        0x45,
        d.selected,
    )?;
    if direct(scan, handler + 0xac)? != selected
        || scan.read(direct(scan, selected + 0xf)?, 5)? != b"\x48\x8b\x41\x08\xc3"
    {
        return None;
    }

    let painter = div_painter(
        scan,
        0x2037,
        d.painter,
    )?;
    let register = pinned(
        scan,
        direct(scan, painter + 0x2f9)?,
        0xf4,
        d.up_register,
    )?;
    let builder = pinned(
        scan,
        direct(scan, register + 0x96)?,
        0x1ec,
        d.up_builder,
    )?;
    let plain = table(scan, builder + 0x61, b"\x48\x8d\x15", 0x40)?;
    let tagged = table(scan, builder + 0x19c, b"\x48\x8d\x15", 0x48)?;
    let plain_wrapper = pinned(
        scan,
        scan.read_usize(plain + 0x20)?,
        0xdd,
        d.up_plain_wrapper,
    )?;
    let tagged_wrapper = pinned(
        scan,
        scan.read_usize(tagged + 0x20)?,
        0x25e,
        d.up_tagged_wrapper,
    )?;

    // This one call receives Viewer in RCX, f32 in XMM1, a borrowed optional
    // anchor in R8 and borrowed Viewer context in R9. The pinned caller ignores
    // all result registers and runs its original propagation and cleanup.
    let site = handler + 0x15d;
    let target = pinned(
        scan,
        direct(scan, site)?,
        0x293,
        d.zoom,
    )?;
    Some(ReleasePrepared {
        site,
        target,
        inner_table,
        outer_tables: [plain, tagged],
        handler_returns: [lease + 0x7d, update + 0x83, listener + 0x136],
        wrapper_returns: [plain_wrapper + 0xd0, tagged_wrapper + 0x1e0],
        dispatch_return: down.dispatch_return,
        physical_return,
        event_table,
    })
}

fn physical_release(
    scan: &ReferenceScan<'_, '_>,
    dispatcher: usize,
    d: &ReleaseDigests,
) -> Option<(usize, usize)> {
    // Same physical call and independently typed MouseUp table as the shared
    // primary binding. Resolve from the already verified dispatcher.
    let references = scan.code_refs(dispatcher..dispatcher + 1);
    let mut matched = references.into_iter().filter_map(|reference| {
        let owner = reference.function;
        (reference.line.addr == owner + 0x98c && direct(scan, reference.line.addr)? == dispatcher)
            .then_some(owner)
    });
    let owner = matched.next()?;
    if matched.next().is_some() {
        return None;
    }
    pinned(
        scan,
        owner,
        0x3fb2,
        d.physical,
    )?;
    let up = table(scan, owner + 0x88d, b"\x4c\x8d\x05", 0x18)?;
    if scan.read_usize(up)? != 0 {
        return None;
    }
    let getter = scan.read_usize(up + 0x18)?;
    let bytes = scan.read(getter, 14)?;
    if !scan.is_code(getter)
        || bytes[..6] != *b"\x48\x89\xc8\x0f\x10\x05"
        || bytes[10..] != *b"\x0f\x11\x01\xc3"
    {
        return None;
    }
    let type_id = (getter + 10)
        .checked_add_signed(i32::from_le_bytes(bytes[6..10].try_into().ok()?) as isize)?;
    (scan.read(type_id, 16)? == b"\xb8\x2b\xb2\x19\x57\x79\x3b\xd0\x50\xb0\xac\xcf\x94\x9b\x72\x87")
        .then_some((owner + 0x991, up))
}

struct Binding {
    prepared: ReleasePrepared,
    original: Zoom,
    claim: Claim,
    active: AtomicBool,
}

static BINDING: OnceLock<Binding> = OnceLock::new();

pub(super) fn listener_tables() -> Option<([usize; 2], usize)> {
    let binding = BINDING.get().filter(|b| b.active.load(Ordering::Acquire))?;
    Some((binding.prepared.outer_tables, binding.prepared.inner_table))
}

pub(in super::super) fn attach(
    image: &Image<'static>,
    prepared: ReleasePrepared,
    claim: Claim,
) -> Result<(), String> {
    let site = prepared.site;
    let target = prepared.target;
    let error = "official fitted-still release zoom call changed";
    if image
        .read(site, 5)
        .and_then(|bytes| x86::call_target(image, bytes, site))
        != Some((5, target))
    {
        return Err(error.into());
    }
    // SAFETY: prepare proved the specific call ABI and the startup owner
    // keeps the native client suspended until attachment completes.
    let original = unsafe { std::mem::transmute::<usize, Zoom>(target) };
    BINDING
        .set(Binding {
            prepared,
            original,
            claim,
            active: AtomicBool::new(false),
        })
        .map_err(|_| "official fitted-still release already attached")?;
    let binding = BINDING.get().expect("release binding is initialized");
    if unsafe { image.hook_call(site, &[], zoom as *const () as usize) }.map_err(|_| error)?
        != target
    {
        return Err(error.into());
    }
    binding.active.store(true, Ordering::Release);
    Ok(())
}

unsafe extern "system-unwind" fn zoom(
    viewer: *mut c_void,
    scale: f32,
    anchor: *const c_void,
    context: *mut c_void,
) {
    let binding = BINDING
        .get()
        .expect("release binding precedes call attachment");
    finish(
        || {
            binding.active.load(Ordering::Acquire)
                && binding
                    .prepared
                    .borrow(viewer as usize, scale, anchor as usize, context as usize)
                    .is_some_and(|release| (binding.claim)(&release))
        },
        // SAFETY: the signed call's original arguments and borrow are intact.
        || unsafe { (binding.original)(viewer, scale, anchor, context) },
    );
}

fn finish(claim: impl FnOnce() -> bool, original: impl FnOnce()) {
    // Only Embercord's checks are inside catch_unwind. A panic or failed
    // qualification forwards the call through the original native ABI.
    if !catch_unwind(AssertUnwindSafe(claim)).unwrap_or(false) {
        original();
    }
}

impl ReleasePrepared {
    fn borrow(&self, viewer: usize, scale: f32, anchor: usize, context: usize) -> Option<Release> {
        // The handler sets R9 to RBP-0x50. RBP is caller RSP+0x80,
        // so the original call's incoming RSP is exactly R9-0x38.
        let stack = context.checked_sub(0x38)?;
        if viewer == 0
            || !viewer.is_multiple_of(8)
            || scale != 2.5
            || stack.checked_add(0x2c)? != anchor
            || read::<4>(anchor, 0)? != 1_u32.to_le_bytes()
            || word(stack, 0)? != self.site + 5
            || word(stack, 0xc0)? != self.handler_returns[0]
            || word(stack, 0x170)? != self.handler_returns[1]
            || word(stack, 0x220)? != self.handler_returns[2]
            || word(stack, 0x100)? != viewer
            || read::<1>(stack, 0xf8)? != [1]
        {
            return None;
        }
        let wrapper = word(stack, 0x310)?;
        let dispatch = if wrapper == self.wrapper_returns[0] {
            0x3a0
        } else if wrapper == self.wrapper_returns[1] {
            0x3e0
        } else {
            return None;
        };
        let window = word(stack, 0x338)?;
        let app = word(context, 0)?;
        let event = word(stack, 0x1f0)?;
        if window == 0
            || app == 0
            || word(stack, 0x110)? != app
            || word(stack, 0x340)? != app
            || word(stack, dispatch)? != self.dispatch_return
            || word(stack, dispatch + 0xf8)? != self.event_table
            || word(stack, dispatch + 0x108)? != event
            // The shared primary dispatcher can wrap the physical call.
            // In that case require the very same synchronous event, not its click count.
            || (word(stack, dispatch + 0x170)? != self.physical_return
                && !crate::input::primary::matches_release(window, app, event))
            || read::<1>(window, super::CURRENT.hover_override)? != [0]
            || read::<1>(window, super::CURRENT.hover_suppression)? != [0]
            || read::<4>(window, super::CURRENT.projection)? != [0; 4]
            || read::<1>(event, 0x10)? != [2]
        {
            return None;
        }
        let event_point = point(event, 0)?;
        if point(window, super::CURRENT.pointer)? != event_point {
            return None;
        }

        let entity = word(context, 8)?;
        let map = word(context, 16)?;
        if entity == 0 || map == 0 || word(stack, 0x118)? != entity {
            return None;
        }
        // Unlike the down wrapper, the up wrapper passes its inline Hitbox
        // without assigning the Window's current-Hitbox field.
        let payload = word(stack, 0x2e8)?;
        if payload == 0 || !payload.is_multiple_of(8) || word(payload, 8)? != self.inner_table {
            return None;
        }
        let boxed = word(payload, 0)?;
        if boxed == 0
            || !boxed.is_multiple_of(8)
            || word(boxed, 0)? != entity
            || word(boxed, 8)? != map
            || read::<1>(boxed, 0x20)? != [2]
        {
            return None;
        }
        let hitbox = Hitbox::from_bytes(&read::<0x29>(payload, 0x10)?)?;
        if !hitbox.bounds.contains(event_point)
            || !hitbox.mask.contains(event_point)
            || hitbox.id >= word(window, super::CURRENT.next_hitbox_id)?
        {
            return None;
        }
        Some(Release {
            window,
            entity,
            map,
            still: current_still(viewer)?,
            hitbox,
            point: event_point,
        })
    }
}

fn current_still(viewer: usize) -> Option<Still> {
    crate::image_zoom_observation::unobscured_item(viewer, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[repr(align(8))]
    struct Aligned<const N: usize>([u8; N]);

    fn put(bytes: &mut [u8], offset: usize, value: usize) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn put_point(bytes: &mut [u8], offset: usize, point: [f32; 2]) {
        for (index, coordinate) in point.into_iter().enumerate() {
            let at = offset + index * 4;
            bytes[at..at + 4].copy_from_slice(&coordinate.to_le_bytes());
        }
    }

    #[test]
    fn only_a_matching_owned_release_consumes_the_zoom_veto() {
        let prepared = ReleasePrepared {
            site: 0x1000,
            target: 0x1100,
            inner_table: 0x1200,
            outer_tables: [0x1210, 0x1220],
            handler_returns: [0x1300, 0x1400, 0x1500],
            wrapper_returns: [0x1600, 0x1700],
            dispatch_return: 0x1800,
            physical_return: 0x1900,
            event_table: 0x1a00,
        };
        let bounds = super::super::Bounds {
            origin: [0.0, 0.0],
            size: [10.0, 10.0],
        };
        let listener = Listener::fixture(1, bounds);
        let point = [5.0, 5.0];
        let mut item = Aligned([0; 0x2f8]);
        item.0[0x2f2] = 3;
        let still = Still {
            presentation: 0,
            kind: 3,
            provider: (0, 0),
            paired: false,
            selection: 0,
            count: 1,
            items: item.0.as_ptr() as usize,
        };
        let mut viewer = Aligned([0; 0x500]);
        put(&mut viewer.0, 0x218, still.items);
        put(&mut viewer.0, 0x220, 1);
        let mut storage = viewer;
        let viewer = storage.0.as_ptr() as usize;
        assert!(current_still(viewer) == Some(still));
        for route in [2, 4] {
            put(&mut storage.0, 0x398, 0x8000_0000_0000_0000 | route);
            item.0[0x10] = 2;
            assert!(
                current_still(viewer)
                    == Some(Still {
                        provider: (route as u8, 2),
                        ..still
                    })
            );
            assert!(current_still(viewer) != Some(still));
            item.0[0x2f1] = 1;
            assert!(current_still(viewer).is_none());
            item.0[0x2f1] = 2;
            let linked = current_still(viewer).unwrap();
            assert!(linked.linked() && linked != still);
            item.0[0x2f1] = 3;
            assert!(current_still(viewer).is_some_and(|v| v.linked() && v != linked));
            item.0[0x2f1] = 0;
        }
        put(&mut storage.0, 0x398, 0);
        std::hint::black_box(&storage);
        item.0[0x10] = 5;
        assert!(current_still(viewer).is_none());
        item.0[0x10] = 0;
        item.0[0x2e8] = 1;
        assert!(
            current_still(viewer)
                == Some(Still {
                    paired: true,
                    ..still
                })
        );
        item.0[0x2e8] = 2;
        assert!(current_still(viewer).is_none());
        item.0[0x2e8] = 0;
        item.0[0x2f2] = 1;
        assert!(current_still(viewer).is_none());
        item.0[0x2f2] = 3;
        std::hint::black_box(&item);
        let mut event = Aligned([0; 0x18]);
        put_point(&mut event.0, 0, point);
        let event_address = event.0.as_mut_ptr() as usize;
        let mut window = Aligned([0; 0x42e8]);
        put_point(&mut window.0, super::super::CURRENT.pointer, point);
        put(&mut window.0, super::super::CURRENT.next_hitbox_id, 2);
        let window = window.0.as_ptr() as usize;

        let mut boxed = Aligned([0; 0x28]);
        put(&mut boxed.0, 0, 3);
        put(&mut boxed.0, 8, 4);
        boxed.0[0x20] = 2;
        let mut payload = Aligned([0; 0x40]);
        put(&mut payload.0, 0, boxed.0.as_ptr() as usize);
        put(&mut payload.0, 8, prepared.inner_table);
        put(&mut payload.0, 0x10, 1);
        for offset in [0x18, 0x28] {
            put_point(&mut payload.0, offset, bounds.origin);
            put_point(&mut payload.0, offset + 8, bounds.size);
        }

        let mut stack = Aligned([0; 0x518]);
        for (offset, value) in [
            (0, prepared.site + 5),
            (0x38, 5),
            (0x40, 3),
            (0x48, 4),
            (0xc0, prepared.handler_returns[0]),
            (0x100, viewer),
            (0x110, 5),
            (0x118, 3),
            (0x170, prepared.handler_returns[1]),
            (0x1f0, event_address),
            (0x220, prepared.handler_returns[2]),
            (0x2e8, payload.0.as_ptr() as usize),
            (0x310, prepared.wrapper_returns[0]),
            (0x338, window),
            (0x340, 5),
            (0x3a0, prepared.dispatch_return),
            (0x498, prepared.event_table),
            (0x4a8, event_address),
            (0x510, prepared.physical_return),
        ] {
            put(&mut stack.0, offset, value);
        }
        stack.0[0x2c] = 1;
        stack.0[0xf8] = 1;
        let stack = stack.0.as_ptr() as usize;

        let pending = Cell::new(true);
        let forwarded = Cell::new(0);
        for (button, expected_window, expected_entity) in [
            (2, 7, 3),
            (3, window, 3),
            (2, window, 7),
            (2, window, 3),
            (2, window, 3),
        ] {
            event.0[0x10] = button;
            let native = prepared.borrow(viewer, 2.5, stack + 0x2c, stack + 0x38);
            assert_eq!(native.is_some(), button == 2);
            finish(
                || {
                    native.is_some_and(|release| {
                        release.matches(expected_window, expected_entity, 4, still, listener, point)
                            && pending.replace(false)
                    })
                },
                || forwarded.set(forwarded.get() + 1),
            );
        }
        finish(
            || panic!("release check failed"),
            || forwarded.set(forwarded.get() + 1),
        );
        assert!(!pending.get());
        assert_eq!(forwarded.get(), 5);
    }
}
