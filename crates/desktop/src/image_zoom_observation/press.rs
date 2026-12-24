//! Signed stock media primary-down call and rendered listener membership.
mod release;

pub(super) use release::{
    Release, ReleasePrepared, attach as attach_release, prepare as prepare_release,
};

use serde::{Deserialize, Serialize};
use super::{direct, pinned, word};
use crate::{
    native_call_observer::{self, Arguments},
    native_paint::read,
    reference_scan::ReferenceScan,
};
use embercord_core::install::sha256;
use phoenix_hook::{image::Image, x86};

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Layout {
    listeners: usize,
    hitboxes: usize,
    next_hitbox_id: usize,
    current_hitbox: usize,
    hover_override: usize,
    hover_suppression: usize,
    projection: usize,
    pointer: usize,
    wrapper_return: usize,
    dispatch_returns: [usize; 2],
    wrapper_payload: usize,
    window_arg: usize,
    app_arg: usize,
    callback_capture: usize,
    entity_borrow: usize,
}

const LEGACY: Layout = Layout {
    listeners: 0x9f0,
    hitboxes: 0xad8,
    next_hitbox_id: 0x3ff0,
    current_hitbox: 0x36d8,
    hover_override: 0x1c00,
    hover_suppression: 0x3678,
    projection: 0x2cf8,
    pointer: 0x4048,
    wrapper_return: 0x2d0,
    dispatch_returns: [0x3a0, 0x3d0],
    wrapper_payload: 0x2b0,
    window_arg: 0x2f8,
    app_arg: 0x300,
    callback_capture: 0x248,
    entity_borrow: 0x270,
};

// The listener adds 0x10 to the two wrapper frames' positions relative to
// the observer. Its saved event and the three inner return slots stay fixed.
const CURRENT: Layout = Layout {
    listeners: 0xa68,
    hitboxes: 0xb50,
    next_hitbox_id: 0x4280,
    current_hitbox: 0x38b0,
    hover_override: 0x1d20,
    hover_suppression: 0x3850,
    projection: 0x2e90,
    pointer: 0x42e0,
    wrapper_return: 0x2e0,
    dispatch_returns: [0x3b0, 0x3e0],
    wrapper_payload: 0x2c0,
    window_arg: 0x308,
    app_arg: 0x310,
    callback_capture: 0x268,
    entity_borrow: 0x228,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    layout: Layout,
    site: usize,
    target: usize,
    handler_returns: [usize; 3],
    wrapper_returns: [usize; 2],
    dispatch_return: usize,
    inner_table: usize,
    outer_tables: [usize; 2],
}

fn table(scan: &ReferenceScan<'_, '_>, lea: usize, opcode: &[u8], size: usize) -> Option<usize> {
    let displacement = scan.read(lea, 7)?.strip_prefix(opcode)?;
    let address =
        (lea + 7).checked_add_signed(i32::from_le_bytes(displacement.try_into().ok()?) as isize)?;
    (scan.read_usize(address + 8)? == size && scan.read_usize(address + 16)? == 8)
        .then_some(address)
}

impl Prepared {
    pub(super) fn requires_release(&self) -> bool {
        self.layout.wrapper_return == CURRENT.wrapper_return
    }
}

pub(super) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    draw: usize,
    render_adapter: usize,
    media: usize,
) -> Option<Prepared> {
    if scan.function_bounds(draw) == Some((draw, draw.checked_add(0x515d)?)) {
        let mut found = PRESS101989_BUILDS
            .iter()
            .filter_map(|d| prepare_101989(scan, draw, render_adapter, media, d));
        found.next().filter(|_| found.next().is_none())
    } else {
        prepare_legacy(scan, draw, render_adapter, media)
    }
}

fn stock_target(scan: &ReferenceScan<'_, '_>, site: usize, render_call: usize) -> Option<usize> {
    let target = direct(scan, site)?;
    (direct(scan, render_call)? == target
        && sha256(scan.read(target, 0x2a)?)
            == "e51e35d5360865f03b53e9dd7dd6073546420c7550244574a2ff8fce4fa6c81b")
        .then_some(target)
}

fn prepare_legacy(
    scan: &ReferenceScan<'_, '_>,
    draw: usize,
    render_adapter: usize,
    media: usize,
) -> Option<Prepared> {
    // All offsets below are relative to exact, structurally reached bodies.
    let constructor = pinned(
        scan,
        direct(scan, media + 0xebe)?,
        0x6c,
        "51ee19fb749054fd84a42a69191cc70cea87d6e3720509fd3e607d04af1e807e",
    )?;
    let inner_table = table(scan, constructor + 0x54, b"\x4c\x8d\x05", 0x28)?;
    let listener = pinned(
        scan,
        scan.read_usize(inner_table + 0x20)?,
        0x194,
        "cd11ff6725172b4200800b023b453fcdec3d42540c9e540498d51ad3b020dc79",
    )?;
    if scan.read_usize(inner_table + 0x28)? != listener {
        return None;
    }
    let update_table = table(scan, listener + 0x111, b"\x48\x8d\x05", 0x18)?;
    let handler = pinned(
        scan,
        scan.read_usize(update_table + 0x20)?,
        0x103,
        "bddd669138467c7a9866b7e710d3d4d05342b17cc09ba06fd119776f1e455797",
    )?;
    let update = pinned(
        scan,
        direct(scan, listener + 0x133)?,
        0x22b,
        "7fa9a65255fbe72642fbfba392762486a288a6229e9a00d48961bbdc3e21c1c4",
    )?;
    let lease = pinned(
        scan,
        direct(scan, update + 0x7a)?,
        0xdd,
        "04fa54c17cb14094e05cdea554bd02da5bef4d7a8b6ce45eea579c016d95c342",
    )?;

    let site = handler + 0x6d;
    let target = stock_target(scan, site, render_adapter + 0x72)?;

    // Same Div painter used by the shared mouse-up binding. Follow this
    // painter's down registration, whose plain and tagged paths both pass
    // the same inline Hitbox prefix to the stock boxed listener.
    let painter = div_painter(
        scan,
        0x2028,
        "45808d4b3f1c1585d1d53b2d05df554de25601248c145d56c48d34c0ce2e6bbe",
    )?;
    let register = pinned(
        scan,
        direct(scan, painter + 0x219)?,
        0xea,
        "f5800df007c88a9f241b037203776c35611a5f87d4e49763989f22d4f1ef465f",
    )?;
    let builder = pinned(
        scan,
        direct(scan, register + 0x8c)?,
        0x1e8,
        "569d2d60247bb4382a2c03f1596c08fe6853c0a816dc43222fa0d09e9c04513d",
    )?;
    let plain = table(scan, builder + 0x61, b"\x48\x8d\x15", 0x40)?;
    let tagged = table(scan, builder + 0x198, b"\x48\x8d\x15", 0x48)?;
    let plain_wrapper = pinned(
        scan,
        scan.read_usize(plain + 0x20)?,
        0x1bf,
        "fd5298cc7019d899f42bd21d7c9dea6cdbff3c7228ba2293c3dbc2d116a5ba11",
    )?;
    let tagged_wrapper = pinned(
        scan,
        scan.read_usize(tagged + 0x20)?,
        0x338,
        "bc8aee4c32572f9c35615805c662d37b2f79251490c5264c7f0015fc6339caf7",
    )?;
    pinned(
        scan,
        draw,
        0x5137,
        "25ea9ccf445ee554f5e54f7ac03daa57ce063968ebe908e2c70ffd6bd9756ae1",
    )?;
    let dispatch = pinned(
        scan,
        direct(scan, draw + 0x48b9)?,
        0xbd2,
        "d9e0b891942c66c8b4f8dd1809558b679c11262a385645ba042b1c7e7f294d33",
    )?;
    Some(Prepared {
        layout: LEGACY,
        site,
        target,
        handler_returns: [lease + 0x7d, update + 0x7f, listener + 0x138],
        wrapper_returns: [plain_wrapper + 0x187, tagged_wrapper + 0x242],
        dispatch_return: dispatch + 0x835,
        inner_table,
        outer_tables: [plain, tagged],
    })
}

fn div_painter(scan: &ReferenceScan<'_, '_>, len: usize, digest: &str) -> Option<usize> {
    const DRAIN: &[u8] = b"\x4c\x8d\xb3\xb0\x01\x00\x00\x4c\x8b\xbb\xc0\x01\x00\x00";
    let mut painters = scan
        .find_bytes_iter(DRAIN)
        .filter_map(|at| pinned(scan, scan.function_containing(at)?, len, digest));
    let painter = painters.next()?;
    painters.next().is_none().then_some(painter)
}

/// Bodies of the current primary press route.
/// 2.0.102170 keeps every length and offset; only bodies holding relocated
/// references differ. One build's set is used for the whole route.
struct Press101989 {
    draw: &'static str,
    constructor: &'static str,
    listener: &'static str,
    handler: &'static str,
    update: &'static str,
    lease: &'static str,
    painter: &'static str,
    register: &'static str,
    builder: &'static str,
    plain_wrapper: &'static str,
    tagged_wrapper: &'static str,
    dispatch: &'static str,
    hit_test: &'static str,
    listener_lease: &'static str,
}

const PRESS101989_BUILDS: [Press101989; 2] = [
    // Official Phoenix 2.0.101989.
    Press101989 {
        draw: "ff57c2f2135258d796866c4b5c9f572ac53208a9d8e0adbe6a5705146da15a2f",
        constructor: "75640104806f14d2a435649c89c30de8f4138591e1ff1121ef6e20032c3778cb",
        listener: "5c17547f65e3d7454a69371f4b87d473d598c56bb739b082f7a8c176c2163a14",
        handler: "ff3c3833e1ef5d1e4ae403779322cdd65c3475b43bbe1cb15780d30e29885160",
        update: "d472da9cc195592741ccf7fa2e954ae4bdf59ea3d6cfd9c45747cb4c236f1ef9",
        lease: "1f7c3c628f6e15e089c3162cc751dec246191949d3d05eabc8988b6b5ab998dd",
        painter: "70ef3145b06ba3ba429308ac373a948fc6b5786dd19672e8ceffbecf2bda013d",
        register: "4476d7a1abc02bdcabe63aa0806556bc48de45d93377868ffbe8a30473c8031e",
        builder: "0ba95fe8cb7d2b11fb1a3c877c8aa326d1c763095711a67871fcb6a071849af4",
        plain_wrapper: "f23dc539441c56528b016d0fa223b255599a58e4c276958cd5caf836506a6355",
        tagged_wrapper: "7aba163bdf393a66e41f9944d10c8516031792446fb268cbbc0eaa1d83ce1804",
        dispatch: "a23e092931a4a7775959d0d2b4346f2f3b60d710bbb272ab833e72c23a9897ea",
        hit_test: "d95c9d065f6678834bf12a343d357d9e7195cecb4ce7af097fde4f9d20a7df90",
        listener_lease: "6651b46ff4f773788787b810be861e2a96c541db41561c81a9fd1b3c151e82b0",
    },
    // Official Phoenix 2.0.102170.
    Press101989 {
        draw: "78634f72d85fde07769fa15132bfbfc6a56c6efdfe214e0cb4b39df45eb3ad58",
        constructor: "4efa09df109a30e0f41d2dd0e91be301c848b23a33c24d6492b816850fc066a4",
        listener: "f3b726d7e724fc4d0428ef87ce282937ae3d5d1acbd31fb6fcef817371f87a4c",
        handler: "c0b58afa2aaf530d1fee7c7a78c1b2007cbcdc60722827b59cbec9f34dfb7bd0",
        update: "733a50704e7bcd24918ea37d78e742281eca4afc93a70643e8293e76174f4c13",
        lease: "2fb9b917eccee552c28f604b73e0740dcaa7f34d5fd99d18931490fd16724d6f",
        painter: "e6344bdf1edfcddce1dd341dba4e53539f588a77b1915ca2e4cd780760fe4348",
        register: "60aebbdeddc1ee8f8dcc14c2ccc92affa65d6d7b8b20f1c08597e7e60afb3c75",
        builder: "5d2cb7462fa25cb04375d5d544e09f7773ac4295e923706a5941f40efedd3abc",
        plain_wrapper: "8c2714d7c90b6f0c9d7084a7c48f936a293e801750565b2e807f1ca913f4f911",
        tagged_wrapper: "bff49bd7fc41539eb65c3d3928a9ae11673f3033c74fdaaccbacfdb3fb38696f",
        dispatch: "1a2a43357cfca97f3964d2f260cf53eb62b0daa06d412cd0fa5e0a690a873919",
        hit_test: "295add2fcee326fe65a794fecf102a460d18335fc62c17d0fcd9d10335e7af11",
        listener_lease: "6651b46ff4f773788787b810be861e2a96c541db41561c81a9fd1b3c151e82b0",
    },
];

fn prepare_101989(
    scan: &ReferenceScan<'_, '_>,
    draw: usize,
    render_adapter: usize,
    media: usize,
    d: &Press101989,
) -> Option<Prepared> {
    pinned(
        scan,
        draw,
        0x515d,
        d.draw,
    )?;
    // The verified selected-media render appends this boxed
    // primary listener directly to the media Div's interactivity.
    let constructor = pinned(
        scan,
        direct(scan, media + 0x1380)?,
        0xcb,
        d.constructor,
    )?;
    let inner_table = table(scan, constructor + 0x65, b"\x4c\x8d\x35", 0x28)?;
    let listener = pinned(
        scan,
        scan.read_usize(inner_table + 0x20)?,
        0x19f,
        d.listener,
    )?;
    if scan.read_usize(inner_table + 0x28)? != listener {
        return None;
    }
    let update_table = table(scan, listener + 0x118, b"\x48\x8d\x05", 0x18)?;
    let handler = pinned(
        scan,
        scan.read_usize(update_table + 0x20)?,
        0x10c,
        d.handler,
    )?;
    let update = pinned(
        scan,
        direct(scan, listener + 0x139)?,
        0x1f3,
        d.update,
    )?;
    let lease = pinned(
        scan,
        direct(scan, update + 0x7e)?,
        0xdd,
        d.lease,
    )?;
    let site = handler + 0x70;
    let target = stock_target(scan, site, render_adapter + 0x79)?;

    let painter = div_painter(
        scan,
        0x2037,
        d.painter,
    )?;
    let register = pinned(
        scan,
        direct(scan, painter + 0x219)?,
        0xf4,
        d.register,
    )?;
    let builder = pinned(
        scan,
        direct(scan, register + 0x96)?,
        0x1ec,
        d.builder,
    )?;
    let plain = table(scan, builder + 0x61, b"\x48\x8d\x15", 0x40)?;
    let tagged = table(scan, builder + 0x19c, b"\x48\x8d\x15", 0x48)?;
    let plain_wrapper = pinned(
        scan,
        scan.read_usize(plain + 0x20)?,
        0x1bf,
        d.plain_wrapper,
    )?;
    let tagged_wrapper = pinned(
        scan,
        scan.read_usize(tagged + 0x20)?,
        0x33a,
        d.tagged_wrapper,
    )?;

    // This dispatcher is also validated by the physical primary binding.
    // It publishes node state before invoking the Bubble wrapper.
    let dispatch = pinned(
        scan,
        direct(scan, draw + 0x4a1c)?,
        0xc9c,
        d.dispatch,
    )?;
    // The dispatcher borrows Window+0x40 for hit testing. The 0x30-byte
    // hitbox vector data and length sit at +0xb18/+0xb20 in that frame.
    pinned(
        scan,
        direct(scan, dispatch + 0x78)?,
        0x107d,
        d.hit_test,
    )?;
    pinned(
        scan,
        direct(scan, listener + 0x79)?,
        0xa4,
        d.listener_lease,
    )?;

    Some(Prepared {
        layout: CURRENT,
        site,
        target,
        handler_returns: [lease + 0x7d, update + 0x83, listener + 0x13e],
        wrapper_returns: [plain_wrapper + 0x187, tagged_wrapper + 0x244],
        dispatch_return: dispatch + 0x7e5,
        inner_table,
        outer_tables: [plain, tagged],
    })
}

pub(super) fn attach(
    image: &Image<'static>,
    prepared: &Prepared,
    observe: native_call_observer::Observer,
) -> Result<(), String> {
    let error = "official stock viewer primary press observation refused";
    if image
        .read(prepared.site, 5)
        .and_then(|bytes| x86::call_target(image, bytes, prepared.site))
        != Some((5, prepared.target))
    {
        return Err(error.into());
    }
    // SAFETY: this is the one signed pre-write direct call inside the typed
    // Viewer lease. The bridge preserves native arguments and forwards.
    let entry = unsafe { native_call_observer::configure(15, prepared.target, observe) }?;
    if unsafe { image.hook_call(prepared.site, &[], entry) }.map_err(|_| error)? != prepared.target
    {
        return Err(error.into());
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
pub(super) struct Bounds {
    pub(super) origin: [f32; 2],
    pub(super) size: [f32; 2],
}

impl Bounds {
    fn from_bytes(bytes: [u8; 16]) -> Option<Self> {
        let [x, y, width, height] = std::array::from_fn(|i| {
            f32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap())
        });
        (width > 0.0
            && height > 0.0
            && [x, y, x + width, y + height]
                .into_iter()
                .all(f32::is_finite))
        .then_some(Self {
            origin: [x, y],
            size: [width, height],
        })
    }

    pub(super) fn read(address: usize, offset: usize) -> Option<Self> {
        Self::from_bytes(read(address, offset)?)
    }

    pub(super) fn contains(self, point: [f32; 2]) -> bool {
        (0..2).all(|axis| {
            (self.origin[axis]..self.origin[axis] + self.size[axis]).contains(&point[axis])
        })
    }

    fn overlaps(self, other: Self) -> bool {
        (0..2).all(|axis| {
            self.origin[axis] < other.origin[axis] + other.size[axis]
                && other.origin[axis] < self.origin[axis] + self.size[axis]
        })
    }
}

#[derive(Clone, Copy, PartialEq)]
struct Hitbox {
    id: usize,
    bounds: Bounds,
    mask: Bounds,
    behavior: u8,
}

impl Hitbox {
    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            id: local_word(bytes, 0)?,
            bounds: Bounds::from_bytes(bytes.get(8..0x18)?.try_into().ok()?)?,
            mask: Bounds::from_bytes(bytes.get(0x18..0x28)?.try_into().ok()?)?,
            behavior: *bytes.get(0x28)?,
        })
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(super) struct Listener {
    payload: usize,
    table: usize,
    boxed: usize,
    hitbox: Hitbox,
}

impl Listener {
    pub(super) fn contains(self, point: [f32; 2]) -> bool {
        self.hitbox.bounds.contains(point) && self.hitbox.mask.contains(point)
    }

    /// A fresh paint may install a new listener for the same stock surface.
    /// Keep the wrapper kind and initialized input geometry exact.
    pub(super) fn same_region(self, other: Self) -> bool {
        self.table == other.table
            && self.hitbox.bounds == other.hitbox.bounds
            && self.hitbox.mask == other.hitbox.mask
            && self.hitbox.behavior == other.hitbox.behavior
    }

    #[cfg(test)]
    pub(super) fn fixture(identity: usize, bounds: Bounds) -> Self {
        Self {
            payload: 0x1000 + identity * 8,
            table: 0x2000,
            boxed: 0x3000 + identity * 8,
            hitbox: Hitbox {
                id: identity,
                bounds,
                mask: bounds,
                behavior: 0,
            },
        }
    }

    fn matching(
        prepared: &Prepared,
        payload: usize,
        table: usize,
        entity: usize,
        map: usize,
    ) -> Option<Option<Self>> {
        Self::matching_tables(
            (prepared.outer_tables, prepared.inner_table),
            payload,
            table,
            entity,
            map,
        )
    }

    fn matching_tables(
        (outer, inner): ([usize; 2], usize),
        payload: usize,
        table: usize,
        entity: usize,
        map: usize,
    ) -> Option<Option<Self>> {
        if payload == 0 || !outer.contains(&table) {
            return Some(None);
        }
        super::paint::note(1 << 20);
        if !payload.is_multiple_of(8) {
            return None;
        }
        if word(payload, 8)? != inner {
            return Some(None);
        }
        super::paint::note(1 << 21);
        let boxed = word(payload, 0)?;
        if boxed == 0 || !boxed.is_multiple_of(8) {
            return None;
        }
        if word(boxed, 0)? != entity || word(boxed, 8)? != map || read::<1>(boxed, 0x20)? != [2] {
            return Some(None);
        }
        super::paint::note(1 << 22);
        let hitbox = Hitbox::from_bytes(&read::<0x29>(payload, 0x10)?)?;
        Some(Some(Self {
            payload,
            table,
            boxed,
            hitbox,
        }))
    }
}

fn local_word(bytes: &[u8], offset: usize) -> Option<usize> {
    Some(usize::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn rendered_vector(window: usize, offset: usize, stride: usize) -> Option<Vec<u8>> {
    let [capacity, data, len] = words(read::<24>(window, offset)?);
    if len == 0 || len > 16_384 || len > capacity || data == 0 || !data.is_multiple_of(8) {
        return None;
    }
    let size = len.checked_mul(stride)?;
    data.checked_add(size)?;
    x86::read_memory(data, size).filter(|bytes| bytes.len() == size)
}

fn words(bytes: [u8; 24]) -> [usize; 3] {
    std::array::from_fn(|i| local_word(&bytes, i * 8).unwrap())
}

pub(super) fn rendered_listener(
    prepared: &Prepared,
    window: usize,
    entity: usize,
    map: usize,
    fitted: Bounds,
) -> Option<Listener> {
    let listener = rendered_down(prepared, window, entity, map, None)?;
    (listener.hitbox.bounds.overlaps(fitted) && listener.hitbox.mask.overlaps(fitted))
        .then_some(listener)
}

// A linked animation can have its own presentation instead of the GPUI
// bitmap overlay. Use only its signed primary press and 2.5x zoom release
// pair. Neither an arbitrary image nor an unrelated media control qualifies.
pub(super) fn linked_surface(
    prepared: &Prepared,
    window: usize,
    entity: usize,
    map: usize,
    media: Bounds,
) -> Result<(Listener, Bounds), &'static str> {
    let up = release::listener_tables().ok_or("The viewer zoom control is unavailable.")?;
    let listener = rendered_down(prepared, window, entity, map, Some(up))
        .ok_or("The linked image has no matching press and release area.")?;
    let viewport = crate::native_paint::Layout::Current
        .viewport(window)
        .ok_or("The viewer window is unavailable.")?;
    let size =
        std::array::from_fn(|i| f32::from_le_bytes(viewport[i * 4..i * 4 + 4].try_into().unwrap()));
    let bounds = linked_bounds(listener.hitbox, size, media)
        .ok_or("The linked image does not fit inside the viewer.")?;
    Ok((listener, bounds))
}

fn linked_bounds(hitbox: Hitbox, viewport: [f32; 2], b: Bounds) -> Option<Bounds> {
    // Use the fitted media rectangle supplied by the renderer. The two
    // handlers may cover a larger area. Never sample outside the media.
    let mask = hitbox.mask;
    ((0..2).all(|axis| {
        let start = b.origin[axis];
        let end = start + b.size[axis];
        start >= 0.
            && start >= hitbox.bounds.origin[axis]
            && end <= hitbox.bounds.origin[axis] + hitbox.bounds.size[axis]
            && start >= mask.origin[axis]
            && end <= viewport[axis]
            && end <= mask.origin[axis] + mask.size[axis]
            && (start + end - viewport[axis]).abs() <= 2.
    }) && b.size != viewport)
        .then_some(b)
}

fn rendered_down(
    prepared: &Prepared,
    window: usize,
    entity: usize,
    map: usize,
    release: Option<([usize; 2], usize)>,
) -> Option<Listener> {
    let layout = prepared.layout;
    let listeners = rendered_vector(window, layout.listeners, 0x10)?;
    super::paint::note(1 << 19);
    let mut matched = None;
    let mut zoom_up = None;
    for entry in listeners.chunks_exact(0x10) {
        if let Some(tables) = release
            && let Some(up) = Listener::matching_tables(
                tables,
                local_word(entry, 0)?,
                local_word(entry, 8)?,
                entity,
                map,
            )?
            && zoom_up.replace(up.hitbox).is_some()
        {
            return None;
        }
        if let Some(listener) = Listener::matching(
            prepared,
            local_word(entry, 0)?,
            local_word(entry, 8)?,
            entity,
            map,
        )? && matched.replace(listener).is_some()
        {
            return None;
        }
    }
    let listener = matched?;
    super::paint::note(1 << 23);
    if (release.is_some() && zoom_up != Some(listener.hitbox))
        || listener.hitbox.id >= word(window, layout.next_hitbox_id)?
    {
        return None;
    }
    super::paint::note(1 << 24);
    let hitboxes = rendered_vector(window, layout.hitboxes, 0x30)?;
    super::paint::note(1 << 25);
    let mut matching = hitboxes
        .chunks_exact(0x30)
        .filter(|entry| local_word(entry, 0) == Some(listener.hitbox.id));
    let recorded = Hitbox::from_bytes(matching.next()?)?;
    super::paint::note(1 << 26);
    if recorded != listener.hitbox || matching.next().is_some() {
        return None;
    }
    Some(listener)
}

/// Join the pinned unprojected Bubble dispatch and return the live lease.
pub(super) fn borrowed_press(
    prepared: &Prepared,
    args: &Arguments,
    window: usize,
    listener: Listener,
) -> Option<BorrowedPress> {
    let stack = args.rsp;
    let layout = prepared.layout;
    let wrapper = word(stack, layout.wrapper_return)?;
    let dispatcher_offset = if wrapper == prepared.wrapper_returns[0]
        && listener.table == prepared.outer_tables[0]
    {
        layout.dispatch_returns[0]
    } else if wrapper == prepared.wrapper_returns[1] && listener.table == prepared.outer_tables[1] {
        layout.dispatch_returns[1]
    } else {
        return None;
    };
    if word(stack, 0)? != prepared.site + 5
        || word(stack, 0x90)? != prepared.handler_returns[0]
        || word(stack, 0x140)? != prepared.handler_returns[1]
        || word(stack, 0x1f0)? != prepared.handler_returns[2]
        || word(stack, dispatcher_offset)? != prepared.dispatch_return
        || word(stack, layout.window_arg)? != window
        || word(stack, 0xe0)? == 0
        || word(stack, 0xe0)? != word(stack, layout.app_arg)?
        || stack.checked_add(0x30)? != args.rcx
        || stack.checked_add(layout.callback_capture)? != args.rsi
        || stack.checked_add(layout.entity_borrow)? != args.rdx
        || word(stack, 0x1c0)? != args.r15
        || read::<1>(stack, 0xc8)? != [1]
        || read::<1>(args.r15, 0x10)? != [2]
    {
        return None;
    }

    let point = point(args.r15, 0)?;
    let entity = word(args.rdx, 0)?;
    let map = word(args.rdx, 8)?;
    let viewer = word(stack, 0xd0)?;
    (entity == word(stack, 0xe8)? && viewer != 0 && viewer.is_multiple_of(8)).then_some(
        BorrowedPress {
            viewer,
            entity,
            map,
            point,
        },
    )
}

pub(super) struct BorrowedPress {
    pub(super) viewer: usize,
    pub(super) entity: usize,
    pub(super) map: usize,
    pub(super) point: [f32; 2],
}

fn point(base: usize, offset: usize) -> Option<[f32; 2]> {
    let [x, y] = read::<8>(base, offset)?
        .as_chunks::<4>()
        .0
        .try_into()
        .ok()?;
    let point = [f32::from_le_bytes(x), f32::from_le_bytes(y)];
    point.into_iter().all(f32::is_finite).then_some(point)
}

pub(super) fn current_listener(
    prepared: &Prepared,
    args: &Arguments,
    window: usize,
    listener: Listener,
    media: &BorrowedPress,
) -> Option<()> {
    // The Window vector has been taken for dispatch. Read the actual
    // callback's own payload and the wrapper-installed native Hitbox.
    let layout = prepared.layout;
    let current = Listener::matching(
        prepared,
        word(args.rsp, layout.wrapper_payload)?,
        listener.table,
        media.entity,
        media.map,
    )??;
    (current == listener
        && Hitbox::from_bytes(&read::<0x29>(window, layout.current_hitbox)?)? == listener.hitbox
        && read::<1>(window, layout.hover_override)? == [0]
        && read::<1>(window, layout.hover_suppression)? == [0]
        && read::<4>(window, layout.projection)? == [0; 4]
        && point(window, layout.pointer)? == media.point)
        .then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(align(8))]
    struct Aligned<const N: usize>([u8; N]);

    fn put_word(bytes: &mut [u8], offset: usize, value: usize) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn set_vector(window: &mut [u8], offset: usize, address: usize, len: usize) {
        put_word(window, offset, len);
        put_word(window, offset + 8, address);
        put_word(window, offset + 16, len);
    }

    #[test]
    fn linked_media_rejects_the_backdrop_clips_and_pan() {
        let bounds = Bounds {
            origin: [320., 40.],
            size: [640., 640.],
        };
        let mut hit = Listener::fixture(8, bounds).hitbox;
        assert!(linked_bounds(hit, [1280., 720.], bounds) == Some(bounds));
        assert!(linked_bounds(hit, [1280., 700.], bounds).is_none());
        hit.mask.size[0] -= 1.;
        assert!(linked_bounds(hit, [1280., 720.], bounds).is_none());
        hit.bounds = Bounds {
            origin: [0., 0.],
            size: [1280., 720.],
        };
        hit.mask = hit.bounds;
        assert!(linked_bounds(hit, [1280., 720.], hit.bounds).is_none());
        assert!(linked_bounds(hit, [1280., 720.], bounds) == Some(bounds));
        hit.bounds.size[0] = 900.;
        assert!(linked_bounds(hit, [1280., 720.], bounds).is_none());
    }

    #[test]
    fn retained_membership_requires_the_exact_unique_rendered_hitbox() {
        for layout in [LEGACY, CURRENT] {
            check_retained_membership(layout);
        }
    }

    fn check_retained_membership(layout: Layout) {
        let prepared = Prepared {
            layout,
            site: 0,
            target: 0,
            handler_returns: [0; 3],
            wrapper_returns: [0; 2],
            dispatch_return: 0,
            inner_table: 0x1000,
            outer_tables: [0x2000, 0x3000],
        };
        let mut boxed = Aligned([0; 0x21]);
        put_word(&mut boxed.0, 0, 0x100);
        put_word(&mut boxed.0, 8, 0x200);
        boxed.0[0x20] = 2;

        let mut payload = Aligned([0; 0x40]);
        put_word(&mut payload.0, 0, boxed.0.as_ptr() as usize);
        put_word(&mut payload.0, 8, prepared.inner_table);
        put_word(&mut payload.0, 0x10, 4);
        for offset in [0x18, 0x28] {
            for (i, number) in [5.0_f32, 5.0, 20.0, 20.0].into_iter().enumerate() {
                let at = offset + i * 4;
                payload.0[at..at + 4].copy_from_slice(&number.to_le_bytes());
            }
        }

        let mut hitboxes = Aligned([0; 0x60]);
        hitboxes.0[..0x29].copy_from_slice(&payload.0[0x10..0x39]);
        hitboxes.0[0x30..0x59].copy_from_slice(&payload.0[0x10..0x39]);
        let entry = [payload.0.as_ptr() as usize, prepared.outer_tables[0]];
        let listeners = [entry, entry];
        let mut window = Aligned([0; 0x4290]);
        put_word(&mut window.0, layout.next_hitbox_id, 5);

        let fitted = Bounds {
            origin: [5.0; 2],
            size: [20.0; 2],
        };
        let find = |window: &Aligned<0x4290>| {
            rendered_listener(&prepared, window.0.as_ptr() as usize, 0x100, 0x200, fitted)
        };
        set_vector(
            &mut window.0,
            layout.listeners,
            listeners.as_ptr() as usize,
            1,
        );
        set_vector(
            &mut window.0,
            layout.hitboxes,
            hitboxes.0.as_ptr() as usize,
            1,
        );
        let fresh = find(&window).unwrap();
        assert!(fresh.contains([10.0, 10.0]));
        assert!(!fresh.contains([25.0, 25.0]));
        assert!(find(&window) == Some(fresh));

        let up_tables = ([0x4000, 0x5000], 0x6000);
        let mut up = Aligned(payload.0);
        put_word(&mut up.0, 8, up_tables.1);
        let up_entry = [up.0.as_ptr() as usize, up_tables.0[1]];
        let pair = [entry, up_entry, up_entry];
        let paired = |window: &Aligned<0x4290>| {
            rendered_down(
                &prepared,
                window.0.as_ptr() as usize,
                0x100,
                0x200,
                Some(up_tables),
            )
        };
        assert!(paired(&window).is_none());
        set_vector(&mut window.0, layout.listeners, pair.as_ptr() as usize, 2);
        assert!(paired(&window) == Some(fresh));
        set_vector(&mut window.0, layout.listeners, pair.as_ptr() as usize, 3);
        assert!(paired(&window).is_none());
        set_vector(&mut window.0, layout.listeners, pair.as_ptr() as usize, 2);
        put_word(&mut up.0, 0x10, 3);
        assert!(paired(&window).is_none());

        // Two listeners joining the same live entity must not select one by order.
        set_vector(
            &mut window.0,
            layout.listeners,
            listeners.as_ptr() as usize,
            2,
        );
        assert!(find(&window).is_none());
        set_vector(
            &mut window.0,
            layout.listeners,
            listeners.as_ptr() as usize,
            1,
        );

        // A duplicate ID and a changed content mask each revoke membership.
        set_vector(
            &mut window.0,
            layout.hitboxes,
            hitboxes.0.as_ptr() as usize,
            2,
        );
        assert!(find(&window).is_none());
        set_vector(
            &mut window.0,
            layout.hitboxes,
            hitboxes.0.as_ptr() as usize,
            1,
        );
        hitboxes.0[0x18..0x1c].copy_from_slice(&10.0_f32.to_le_bytes());
        assert!(find(&window).is_none());
    }
}
