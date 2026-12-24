//! ImageZoom contributions on the selected media viewer's stock image menu.
// The hosted row displays a Slider but does not accept pointer edits here.
// Keep its offline fixture separate from the operational Action2 menu.
#[cfg(test)]
#[path = "hosted_slider.rs"]
mod hosted_slider;
use serde::{Deserialize, Serialize};
use super::{
    Call, Callback, Contribution, Item, OwnedItem, RawMenuVec, SYMBOLS, Symbols, append_with,
    drop_callback, insert, invoke_action,
};
use crate::{
    context_menu::checkmark,
    gpui::RcFnVtbl,
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use embercord_core::install::sha256;
use phoenix_hook::{image::Image, x86};
use std::{ffi::c_void, mem::MaybeUninit, ptr, sync::OnceLock};

const VIEW: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-media-viewer/src\\viewer\\view.rs";
const RENDER: &str = "8426044f2c7447163f94d562436023b2902a3fc7225e7de788f5791456ffe8d7";
const PLUGIN: &str = "ImageZoom";
const ITEM_BYTES: usize = 0x220;
const ACTION: u64 = 2;
const WINDOW_ACTION: u64 = 1;
const ID_OFFSET: usize = 0x20 + 0xa8;
const SQUARE: Checkbox = Checkbox {
    id: "imagezoom-square",
    label: "Square Lens",
    key: "square",
};
const NEAREST: Checkbox = Checkbox {
    id: "imagezoom-nearest",
    label: "Nearest Neighbour",
    key: "nearestNeighbour",
};

#[derive(Clone, Copy)]
struct Checkbox {
    id: &'static str,
    label: &'static str,
    key: &'static str,
}

impl Checkbox {
    fn checked(self, preference: &embercord_core::Preference) -> bool {
        preference.settings.get(self.key).and_then(|v| v.as_bool()) == Some(true)
    }

    fn contribution(
        self,
        checkmark: &'static checkmark::Prepared,
        preference: &embercord_core::Preference,
    ) -> Contribution {
        Contribution::action_static(self.id, self.label, move |_, _| {
            let Some(profile) = crate::config::active_profile(PLUGIN) else {
                return;
            };
            let Some(current) = profile.plugins.get(PLUGIN) else {
                return;
            };
            let checked = !self.checked(current);
            if let Err(error) =
                crate::gpui::try_set_plugin_setting(PLUGIN, self.key, checked.into())
            {
                log::warn!("Could not save ImageZoom menu setting: {error}");
            }
        })
        .checkbox(checkmark, self.checked(preference))
    }
}

#[derive(Clone, Copy)]
struct Preset {
    id: &'static str,
    label: &'static str,
    unit: &'static str,
    key: &'static str,
    default: f64,
    stops: &'static [f64],
}

const PRESETS: [Preset; 3] = [
    Preset {
        id: "imagezoom-zoom",
        label: "Zoom",
        unit: "×",
        key: "zoom",
        default: 2.,
        stops: &[1., 2., 5., 10., 20., 30., 40., 50.],
    },
    Preset {
        id: "imagezoom-size",
        label: "Lens Size",
        unit: " px",
        key: "size",
        default: 100.,
        stops: &[50., 100., 250., 500., 750., 1000.],
    },
    Preset {
        id: "imagezoom-speed",
        label: "Zoom Speed",
        unit: "×",
        key: "zoomSpeed",
        default: 0.5,
        stops: &[0.1, 0.5, 1., 2., 3., 4., 5.],
    },
];

impl Preset {
    fn value(self, preference: &embercord_core::Preference) -> f64 {
        preference
            .settings
            .get(self.key)
            .and_then(|v| v.as_f64())
            .filter(|&v| v >= self.stops[0] && (self.key != "zoomSpeed" || v <= 5.))
            .unwrap_or(self.default)
    }

    fn next(self, value: f64) -> f64 {
        // Match the precision of the settings panel, including f32 slider input.
        let shown = (value * 100.).round() / 100.;
        self.stops
            .iter()
            .copied()
            .find(|&v| v > shown)
            .unwrap_or(self.stops[0])
    }

    fn contribution(self, preference: &embercord_core::Preference) -> Contribution {
        let value = self.value(preference);
        let next = self.next(value);
        let current = if value > 9999. {
            ">9999".to_string()
        } else {
            ((value * 100.).round() / 100.).to_string()
        };
        let label = format!("{}  {} → {}{}", self.label, current, next, self.unit);
        Contribution::action(self.id, label, move |_, _| {
            let Some(profile) = crate::config::active_profile(PLUGIN) else {
                return;
            };
            let Some(now) = profile.plugins.get(PLUGIN) else {
                return;
            };
            // A stale popup must never overwrite a later wheel or settings edit.
            if self.value(now) == value
                && let Err(error) =
                    crate::gpui::try_set_plugin_setting(PLUGIN, self.key, next.into())
            {
                log::warn!("Could not save ImageZoom preset: {error}");
            }
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    site: Call,
    target: usize,
    checkmark: checkmark::Prepared,
}

/// 2.0.102170 bodies of the same functions, keyed by the 2.0.101989 digest
/// they replace. Every size, call offset and data check is unchanged; the
/// bodies missing here are byte-identical in both builds.
const PHOENIX_102170: &[(&str, &str)] = &[
    (
        "8426044f2c7447163f94d562436023b2902a3fc7225e7de788f5791456ffe8d7",
        "46b58eed99fa7b0ddb1e85d9840097d57cdb27e9a386598b899b60c72dd49ef1",
    ), // render
    (
        "7b106f24585ad3db5b716a620d8ef973c825b62ca64defed77c82050d261eda3",
        "82b826213cc5b1fed644a19ebf4c29d077f8cf48f4ee82b53af1e9898599b2f6",
    ), // wrapper
    (
        "12e8054b101ec9aba0a89f03594c863f9bfff9a6ac66e1299f7482c6dbe5d839",
        "7a8079d88179892aa1646a35d1110cf04c15c20c777cea301e017b837efd6b42",
    ), // install
    (
        "b4fe39e542f57b545644c43f5f6f13f8a46afcd6a900a5d4f3ac3f739d81a7bc",
        "df66d02463adb524f2ecfc7ad64425c131e45fcb84b148e61121bbe1b7ce7fdf",
    ), // second capture
    (
        "6ed30196bae6e0c3cc4fa8b2cc046ad1032eb02437e591db13b682706f6528e0",
        "733cdc8eb6dd51398e12f555bd87310ce50e3b524eabff3f0323f4171ddb4e9f",
    ), // menu owner
    (
        "2eb65eb1d642999c74f8b9734f2191ed95e8de3d8b7402634f90f28e32edeaed",
        "61426f791fc0a88d363c4b5c0cc089aaab08b9c798d814b91f15344e490a1f31",
    ), // collect
    (
        "17e2634fea4eb0ee091dd343cfea11731c66acbc8945d6710127768658e18791",
        "5574d8ae3a3bdd039d0efe6d28d43f13cc9d38005b4c00a72c812d064069a778",
    ), // actions
    (
        "2655a59fd838b70678ca69e3db6e1f902e3c416e95c62929d1b986aabe194ce9",
        "cf7cdd3900cee77930d11f8c1fcf327198a696c336024a05fc1596422c5a8529",
    ), // copy
    (
        "d99e5b13362f67edbba6c3682f78ddb5116015f69c88049ccee976d4527abfbd",
        "07e7bbb2949c8691b10242660e52f2550b8b348b3d18cd21244b2439e42fb622",
    ), // target
    (
        "13f871accf684733c45025551e33f44c8face0aa835839dbc92b188c40cfd7bc",
        "39fdcbfbe9b64998c13165d9e30270ecefdf8a6d58c47089d5f8d37dbc47e13f",
    ), // popup capture
    (
        "7218b66e8d1665bf72c6588c88bb84bc30efb39dab178eafa3f87e2caa12822f",
        "decb0176fde773dc6d95001493bac2405c4c41da254cb9f31b5f60708aff2b7c",
    ), // popup
    (
        "fd75ceaf97a6aefde4aea1923037b02858bb98fd9b738d07b17e60ed76d46032",
        "c5c3da9b2f0d43f451b1668f16cde0435c3e99e1e9ba1339115ade183ff6757e",
    ), // project
    (
        "d4a970f3494702d306299c3f5fa645703b8a6f875cbecd79bc93fabdda88d4ca",
        "33d491e61366253704a937a67a6496b8443aa1b128e54be2e112157ee3ae6a2f",
    ), // copy handler
    (
        "059907a19793f5e17b45dcc5dfb749de1da90b1036cf8900f8506af481206cd7",
        "05cbd8d3fdced603600205d374253a54759867f7bd75967f5171a7e7389d454a",
    ), // register
    (
        "f3d74db87181b3203ca1f4f1cabf775eefb4d641ebe127dafca1798234a75f22",
        "c567152c5bf7738c8423b1f0996662be758a34b272112b6310629b4797c48530",
    ), // invoke
    (
        "e64d58e9560b52f7df4d8ac148ffa5a0a7120bffa51b5fc010cdfebeab87a1fa",
        "49bfd61abc98405f37ab4c4a048e61b0aaa6b95596caac8942ddc36b4bfbcbea",
    ), // queue
    (
        "6406a1d07cbcbd33679c6522f3d5ecc56cd35bfa8d71d10c2550e44b5987ddb7",
        "c5ac04989a33cf748ca54b56cf100217ef5a9d8f1dd6eedaf16a6edb1b7a25b7",
    ), // deferred
    (
        "4eb0567eddb72dde8a6a304244664976077c6d82391e1d3b5b40413677c8e992",
        "3cb2ecef3b5e1b4efeea44cdb4aabeb446ab075bcc2cf862f6c7fdb5bc37395a",
    ), // bridge
    (
        "0f5421f6cf3a8115eb17275c14bd29714c5fb06d4af4a015a7fbd045bf876de5",
        "360de0c35a7de36e1d31dcbad7f7045e21e380e4f8ad038e20fbb9804d7ecf62",
    ), // window update call
];

fn pick(profile: &[(&str, &'static str)], digest: &'static str) -> &'static str {
    profile
        .iter()
        .find_map(|&(old, new)| (old == digest).then_some(new))
        .unwrap_or(digest)
}

fn lea(scan: &ReferenceScan<'_, '_>, site: usize) -> Option<usize> {
    let line = x86::disasm(scan.read(site, 7)?, site, 1).pop()?;
    (line.len == 7 && line.text.starts_with("lea ")).then_some(line.target?)
}

pub(super) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    menu: &super::locators::Metadata,
    contribution: &super::locators::ContributionMetadata,
) -> Option<Prepared> {
    if scan.pointer_width != 8
        || menu.item_bytes != ITEM_BYTES
        || contribution.action.action_tag != ACTION
        || contribution.action.props_offset != 0x20
        || contribution.action.props_bytes != 0x1f0
        || contribution.action.handler_tag_offset != 8
        || contribution.action.handler_offset != 0x10
    {
        return None;
    }
    let refs = scan.source_code_refs(VIEW, 1475, 17);
    let [reference] = refs.as_slice() else {
        return None;
    };
    let render = reference.function;
    // The source-anchored render names the build.
    let newer = pinned(scan, render, 0x197a, pick(PHOENIX_102170, RENDER)).is_some();
    let p: &[(&str, &str)] = if newer { PHOENIX_102170 } else { &[] };
    if reference.line.addr != render + 0x991
        || scan.read(lea(scan, render + 0x1438)?, 23)? != b"media-viewer-image-menu"
    {
        return None;
    }
    pinned(
        scan,
        render,
        0x197a,
        pick(p, RENDER),
    )?;
    let wrapper = pinned_call(
        scan,
        render,
        0x1454,
        0x1a0,
        pick(p, "7b106f24585ad3db5b716a620d8ef973c825b62ca64defed77c82050d261eda3"),
    )?;
    let install = pinned_call(
        scan,
        wrapper,
        0x18b,
        0x1a8,
        pick(p, "12e8054b101ec9aba0a89f03594c863f9bfff9a6ac66e1299f7482c6dbe5d839"),
    )?;
    let owner = menu_owner(scan, p, install)?;
    let context = b"image-context";
    if scan.read(lea(scan, owner + 0x5fb)?, context.len())? != context
        || scan.read(owner + 0x609, 6)? != b"\x41\xb9\x0d\x00\x00\x00"
    {
        return None;
    }

    let groups = pinned_call(
        scan,
        owner,
        0x5c3,
        0x121,
        "22f45a37f6fef04cbf775306c1956cc244791712901aba92126341e29047dcb4",
    )?;
    let collect = pinned_call(
        scan,
        groups,
        0xb0,
        0x9f,
        pick(p, "2eb65eb1d642999c74f8b9734f2191ed95e8de3d8b7402634f90f28e32edeaed"),
    )?;
    let actions = pinned_call(
        scan,
        collect,
        0x70,
        0x5d3,
        pick(p, "17e2634fea4eb0ee091dd343cfea11731c66acbc8945d6710127768658e18791"),
    )?;
    let copy = pinned_call(
        scan,
        actions,
        0x172,
        0x8e,
        pick(p, "2655a59fd838b70678ca69e3db6e1f902e3c416e95c62929d1b986aabe194ce9"),
    )?;
    if call(scan, copy, 0x39)? != contribution.action.props_new
        || scan.read(lea(scan, actions + 0x18b)?, 10)? != b"copy-image"
        || scan.read(lea(scan, actions + 0x4df)?, 10)? != b"save-image"
    {
        return None;
    }
    // Both groups become one uniquely owned Vec before the popup captures it.
    let target = pinned_call(
        scan,
        owner,
        0x5d7,
        0x1cc,
        pick(p, "d99e5b13362f67edbba6c3682f78ddb5116015f69c88049ccee976d4527abfbd"),
    )?;
    if !matches!(menu.insertion, super::locators::Insertion::Grow(grow)
        if call(scan, target, 0x101) == Some(grow))
    {
        return None;
    }
    pinned_call(
        scan,
        owner,
        0x5e4,
        0x76,
        pick(p, "13f871accf684733c45025551e33f44c8face0aa835839dbc92b188c40cfd7bc"),
    )?;
    let popup = pinned_call(
        scan,
        owner,
        0x60f,
        0x364,
        pick(p, "7218b66e8d1665bf72c6588c88bb84bc30efb39dab178eafa3f87e2caa12822f"),
    )?;
    // This image popup projects the shared Action2 kind, checked and
    // dismissal fields into its native checkbox renderer.
    let project = pinned_call(
        scan,
        popup,
        0x115,
        0x28c1,
        pick(p, "fd75ceaf97a6aefde4aea1923037b02858bb98fd9b738d07b17e60ed76d46032"),
    )?;
    verify_window_action(scan, p, copy, project, contribution.ui.window_update)?;
    let address = owner + 0x5d7;
    let bytes: [u8; 5] = scan.read(address, 5)?.try_into().ok()?;
    (bytes[0] == 0xe8).then_some(())?;
    Some(Prepared {
        site: Call { address, bytes },
        target,
        checkmark: checkmark::prepare(scan)?,
    })
}

fn jump(scan: &ReferenceScan<'_, '_>, site: usize) -> Option<usize> {
    let line = x86::disasm(scan.read(site, 5)?, site, 1).pop()?;
    (line.len == 5 && line.text.starts_with("jmp ")).then_some(line.target?)
}

// Image popup actions use the Window/App arm of the native tagged Rc, with
// the same two counts and inline data as the shared Action2 allocation.
fn verify_window_action(
    scan: &ReferenceScan<'_, '_>,
    p: &[(&str, &'static str)],
    stock_copy: usize,
    project: usize,
    window_update: usize,
) -> Option<()> {
    pinned_call(
        scan,
        stock_copy,
        0x46,
        0x6c,
        pick(p, "d4a970f3494702d306299c3f5fa645703b8a6f875cbecd79bc93fabdda88d4ca"),
    )?;
    if scan.read(stock_copy + 0x62, 8)? != b"\x48\xc7\x46\x08\x01\x00\x00\x00" {
        return None;
    }
    let wrap = pinned_call(
        scan,
        project,
        0x18f0,
        0xe8,
        "61b40a46237e9587f00715f0e3cca0f899eacb97a82c9117cac1e424f2ffb050",
    )?;
    let register = pinned_call(
        scan,
        wrap,
        0x4f,
        0xc1,
        pick(p, "059907a19793f5e17b45dcc5dfb749de1da90b1036cf8900f8506af481206cd7"),
    )?;
    let table = lea(scan, register + 0x94)?;
    if scan.read_usize(table + 8)? != 0x20 || scan.read_usize(table + 0x10)? != 8 {
        return None;
    }
    let once = scan.read_usize(table + 0x18)?;
    pinned(
        scan,
        once,
        0x3d,
        "795b1fd4dd6f2fccbc6f6163d20422b0cc3c6d614f4f0557590422672675751c",
    )?;
    let invoke = pinned_call(
        scan,
        once,
        0x29,
        0xf0,
        pick(p, "f3d74db87181b3203ca1f4f1cabf775eefb4d641ebe127dafca1798234a75f22"),
    )?;
    let borrow = scan.read_usize(table + 0x20)?;
    if scan.read_usize(table + 0x28)? != borrow
        || sha256(scan.read(borrow, 0x15)?)
            != "40450051b4be3d7abf379d47750861462eabcdfe205e577e3f4353f0d5a853b6"
        || jump(scan, borrow + 0xf)? != invoke
    {
        return None;
    }

    // The deferred Window update also calls Fn with data, Window and App.
    let queue = pinned_call(
        scan,
        invoke,
        0xb0,
        0x80,
        pick(p, "e64d58e9560b52f7df4d8ac148ffa5a0a7120bffa51b5fc010cdfebeab87a1fa"),
    )?;
    let defer = lea(scan, queue + 0x51)?;
    if scan.read_usize(defer + 8)? != 0x38 || scan.read_usize(defer + 0x10)? != 8 {
        return None;
    }
    let deferred = scan.read_usize(defer + 0x18)?;
    pinned(
        scan,
        deferred,
        0x102,
        pick(p, "6406a1d07cbcbd33679c6522f3d5ecc56cd35bfa8d71d10c2550e44b5987ddb7"),
    )?;
    let bridge = pinned_call(
        scan,
        deferred,
        0x23,
        0x58,
        pick(p, "4eb0567eddb72dde8a6a304244664976077c6d82391e1d3b5b40413677c8e992"),
    )?;
    let update = lea(scan, bridge + 0x27)?;
    if call(scan, bridge, 0x38)? != window_update
        || scan.read_usize(update + 8)? != 0x10
        || scan.read_usize(update + 0x10)? != 8
    {
        return None;
    }
    pinned(
        scan,
        scan.read_usize(update + 0x20)?,
        0xed,
        pick(p, "0f5421f6cf3a8115eb17275c14bd29714c5fb06d4af4a015a7fbd045bf876de5"),
    )?;
    Some(())
}

fn menu_owner(
    scan: &ReferenceScan<'_, '_>,
    p: &[(&str, &'static str)],
    install: usize,
) -> Option<usize> {
    let first = capture_call(
        scan,
        install + 0xd2,
        0x3f,
        "ed2803be5df0cf1694080be272ccecb3a1008b97055b7c03aebc21fdbd21422e",
    )?;
    let second = capture_call(
        scan,
        install + 0x148,
        0xc7,
        pick(p, "b4fe39e542f57b545644c43f5f6f13f8a46afcd6a900a5d4f3ac3f739d81a7bc"),
    )?;
    let owner = call(scan, first, 0x1e)?;
    if call(scan, second, 0x5c)? != owner {
        return None;
    }
    pinned(
        scan,
        owner,
        0x7f5,
        pick(p, "6ed30196bae6e0c3cc4fa8b2cc046ad1032eb02437e591db13b682706f6528e0"),
    )?;
    Some(owner)
}

fn capture_call(
    scan: &ReferenceScan<'_, '_>,
    at: usize,
    len: usize,
    digest: &str,
) -> Option<usize> {
    let table = lea(scan, at)?;
    if scan.read_usize(table + 8)? != 8 || scan.read_usize(table + 16)? != 8 {
        return None;
    }
    let target = scan.read_usize(table + 0x20)?;
    pinned(scan, target, len, digest)?;
    Some(target)
}

static CLICK: RcFnVtbl = RcFnVtbl {
    drop_in_place: drop_callback as *const c_void,
    size: size_of::<Callback>(),
    align: align_of::<Callback>(),
    call_once: clicked_once as *const c_void,
    call_mut: clicked as *const c_void,
    call: clicked as *const c_void,
    extra: ptr::null(),
};

unsafe extern "C" fn clicked(data: *const Callback, window: *mut c_void, app: *mut c_void) {
    if !window.is_null() {
        // SAFETY: the image popup uses the verified Window/App arm.
        unsafe { invoke_action(data, window, app) };
    }
}

unsafe extern "C" fn clicked_once(data: *mut Callback, window: *mut c_void, app: *mut c_void) {
    // SAFETY: FnOnce consumes the inline callback. Phoenix owns allocation free.
    unsafe {
        clicked(data, window, app);
        if !data.is_null() {
            drop_callback(data);
        }
    }
}

type Flatten = unsafe extern "C" fn(*mut RawMenuVec, *mut [RawMenuVec; 2]) -> *mut RawMenuVec;
struct Native {
    original: Flatten,
    checkmark: checkmark::Prepared,
}
static NATIVE: OnceLock<Native> = OnceLock::new();

/// SAFETY: the official menu adapter holds the pristine startup image.
pub(super) unsafe fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    let error = "stock image menu converter changed after preparation";
    let site = prepared.site;
    if SYMBOLS.get().is_none() || image.read(site.address, 5) != Some(site.bytes.as_slice()) {
        return Err(error.into());
    }
    // SAFETY: preparation validates the caller, the two moved input Vecs,
    // and the converter's out-pointer return value.
    let original = unsafe { std::mem::transmute::<usize, Flatten>(prepared.target) };
    NATIVE
        .set(Native {
            original,
            checkmark: prepared.checkmark,
        })
        .map_err(|_| "stock image menu already attached")?;
    if unsafe { image.hook_call(site.address, &[], flatten as *const () as usize) }
        .map_err(|e| e.to_string())?
        != prepared.target
    {
        return Err(error.into());
    }
    Ok(())
}

unsafe extern "C" fn flatten(
    out: *mut RawMenuVec,
    groups: *mut [RawMenuVec; 2],
) -> *mut RawMenuVec {
    let Some(native) = NATIVE.get() else {
        return out;
    };
    // SAFETY: preserve the validated ABI and initial ownership transfer.
    let result = unsafe { (native.original)(out, groups) };
    if result == out && !out.is_null() && out.is_aligned() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            extend(out, &native.checkmark);
        }));
    }
    result
}

type MenuItem = MaybeUninit<[u8; ITEM_BYTES]>;

fn valid(menu: &RawMenuVec) -> bool {
    menu.len <= menu.cap
        && menu.cap <= isize::MAX as usize / ITEM_BYTES
        && !menu.ptr.is_null()
        && menu.ptr.cast::<u64>().is_aligned()
}

fn has_id(item: &MenuItem, id: &[u8]) -> bool {
    let ptr = item.as_ptr().cast::<u8>();
    // SAFETY: a native enum always initializes its tag, and Action2
    // initializes its ID state. Only the exact short inline shape is read.
    unsafe {
        if ptr.cast::<u64>().read_unaligned() != ACTION {
            return false;
        }
        let slot = ptr.add(ID_OFFSET);
        usize::from(slot.read()) == id.len()
            && std::slice::from_raw_parts(slot.add(1), id.len()) == id
    }
}

fn eligible(items: &[MenuItem]) -> bool {
    items
        .iter()
        .any(|item| has_id(item, b"copy-image") || has_id(item, b"save-image"))
        && !items.iter().any(|item| {
            [SQUARE.id, NEAREST.id]
                .into_iter()
                .chain(PRESETS.map(|preset| preset.id))
                .any(|id| has_id(item, id.as_bytes()))
        })
}

// Reclaim only the newly appended items if any part of the group failed.
struct Tail<'a> {
    out: *mut RawMenuVec,
    start: usize,
    symbols: &'a Symbols,
    committed: bool,
}

impl Drop for Tail<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        // SAFETY: this wrapper owns the output Vec until the original caller
        // moves it into the popup. The old prefix remains untouched.
        let menu = unsafe { &mut *self.out };
        if valid(menu) {
            while menu.len > self.start {
                menu.len -= 1;
                let slot = unsafe { menu.ptr.cast::<MenuItem>().add(menu.len) };
                unsafe { (self.symbols.item_drop)(slot.cast::<Item>()) };
            }
        }
    }
}

unsafe fn extend(out: *mut RawMenuVec, checkmark: &'static checkmark::Prepared) {
    let (Some(symbols), Some(profile)) = (SYMBOLS.get(), crate::config::active_profile(PLUGIN))
    else {
        return;
    };
    let Some(preference) = profile.plugins.get(PLUGIN) else {
        return;
    };
    let menu = unsafe { &*out };
    if symbols.item_bytes != ITEM_BYTES || !valid(menu) || menu.len == 0 {
        return;
    }
    let start = menu.len;
    if !eligible(unsafe { std::slice::from_raw_parts(menu.ptr.cast::<MenuItem>(), start) }) {
        return;
    }
    let mut tail = Tail {
        out,
        start,
        symbols,
        committed: false,
    };
    let mut separator = OwnedItem {
        raw: Item::zeroed(),
        drop: symbols.item_drop,
        owned: true,
    };
    separator.raw.put(0, 4u64);
    if unsafe { insert(&symbols.push, out, &mut separator, ITEM_BYTES) } {
        let mut rows = vec![
            SQUARE.contribution(checkmark, preference),
            NEAREST.contribution(checkmark, preference),
        ];
        rows.extend(PRESETS.map(|preset| preset.contribution(preference)));
        let expected = start + 1 + rows.len();
        unsafe { append_with(symbols, out, rows, &CLICK, WINDOW_ACTION) };
        tail.committed = unsafe { (*out).len == expected };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image_action(id: &[u8]) -> MenuItem {
        let mut bytes = [0; ITEM_BYTES];
        bytes[..8].copy_from_slice(&ACTION.to_le_bytes());
        bytes[ID_OFFSET] = id.len().try_into().unwrap();
        bytes[ID_OFFSET + 1..ID_OFFSET + 1 + id.len()].copy_from_slice(id);
        MaybeUninit::new(bytes)
    }

    #[test]
    fn accepts_the_stock_image_menu_and_refuses_repeated_or_other_insertions() {
        assert!(eligible(&[
            image_action(b"copy-image"),
            image_action(b"share-image")
        ]));
        assert!(eligible(&[image_action(b"save-image")]));
        assert!(!eligible(&[image_action(b"copy-native-link")]));
        assert!(!eligible(&[image_action(b"media-viewer-copy-image")]));
        assert!(!eligible(&[
            image_action(b"copy-image"),
            image_action(SQUARE.id.as_bytes())
        ]));
        for preset in PRESETS {
            assert!(!eligible(&[
                image_action(b"save-image"),
                image_action(preset.id.as_bytes())
            ]));
        }
    }

    #[test]
    fn presets_use_saved_values_and_wrap_without_rounding_up_to_the_same_stop() {
        let mut profile = embercord_core::Profile::default();
        let pref = profile.preference_or_insert(PLUGIN, true);
        let [zoom, size, speed] = PRESETS;
        assert_eq!(zoom.contribution(pref).label.as_str(), "Zoom  2 → 5×");
        assert_eq!(
            size.contribution(pref).label.as_str(),
            "Lens Size  100 → 250 px"
        );
        assert_eq!(
            speed.contribution(pref).label.as_str(),
            "Zoom Speed  0.5 → 1×"
        );
        pref.settings
            .insert("zoom".into(), 8.399999618530273.into());
        assert_eq!(zoom.contribution(pref).label.as_str(), "Zoom  8.4 → 10×");
        pref.settings.insert("zoomSpeed".into(), "invalid".into());
        assert_eq!(speed.value(pref), 0.5);
        assert_eq!(speed.next(0.49999999), 1.);
        assert_eq!(size.next(280.7), 500.);
        for preset in PRESETS {
            assert_eq!(preset.next(f64::MAX), preset.stops[0]);
            assert_eq!(preset.next(*preset.stops.last().unwrap()), preset.stops[0]);
            for pair in preset.stops.windows(2) {
                assert_eq!(preset.next(pair[0]), pair[1]);
            }
        }
    }

    #[test]
    fn image_action_uses_the_native_window_app_abi_and_consumes_once_payloads() {
        use std::{cell::Cell, mem::ManuallyDrop, rc::Rc};

        struct Capture(Rc<Cell<usize>>);
        impl Drop for Capture {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }

        let drops = Rc::new(Cell::new(0));
        let capture = Capture(Rc::clone(&drops));
        let called = Rc::new(Cell::new(None));
        let observed = Rc::clone(&called);
        let mut callback = ManuallyDrop::new(Callback {
            action: Box::new(move |window, app| {
                let _ = &capture;
                observed.set(Some((window as usize, app as usize)));
            }),
        });
        let mut window = 7_u64;
        let mut app = 8_u64;
        let window = (&raw mut window).cast::<c_void>();
        let app = (&raw mut app).cast::<c_void>();
        unsafe { clicked(&*callback, window, ptr::null_mut()) };
        assert_eq!(called.get(), None);
        unsafe { clicked(&*callback, window, app) };
        assert_eq!(called.get(), Some((window as usize, app as usize)));
        assert_eq!(drops.get(), 0);
        called.set(None);
        unsafe { clicked_once(&mut *callback, window, app) };
        assert_eq!(called.get(), Some((window as usize, app as usize)));
        assert_eq!(drops.get(), 1);
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed official file"]
    fn signed_image_context_menu_prepares_without_running_phoenix() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let shared = super::super::prepare_scanned(&ReferenceScan::new(file.image())).unwrap();
        assert!(shared.image_zoom.is_some());
    }
}
