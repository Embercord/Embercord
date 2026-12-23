//! Owner-scoped official title replacement. Preparation and attachment have no startup caller.
//! One exact nested call carries a synchronous borrowed capture in R9. No global formatter hook,
//! outer Render cast, host page enum replacement, persistent borrowed owner, or title cache write.
use serde::{Deserialize, Serialize};
use crate::{
    gpui::SharedString,
    native_entities::{OwnedStrong, RawEntity, StrongDrop, Upgrade},
    reference_scan::ReferenceScan,
    settings_entity_locators, settings_official_runtime,
    settings_title_locators::{self, Metadata},
    sidebar::Tab,
    sidebar_official_locators::Sidebar,
};
use phoenix_hook::{image::Image, x86};
use std::{
    ffi::c_void,
    mem::MaybeUninit,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

/// Padding and inactive native payloads need not be initialized by the original constructor.
/// Replacement writes a complete plain model; forwarding never reads/clones native model bytes.
#[repr(C, align(8))]
pub(crate) struct Model(MaybeUninit<[u8; 0x50]>);
#[repr(C, align(8))]
struct HostedModel(MaybeUninit<[u8; 0x78]>);

/// The two native return buffers have the same pointer ABI. Accept whole
/// layout profiles only, since combining fields from both would corrupt an
/// owner or write beyond the caller's slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum TitleLayout {
    Classic,
    Hosted,
}

impl TitleLayout {
    fn select(
        props: usize,
        model: usize,
        slot: usize,
        primary: usize,
        parent: usize,
        extra: usize,
        extra_bytes: usize,
    ) -> Option<Self> {
        match (props, model, slot, primary, parent, extra, extra_bytes) {
            (0x108, 0x50, 0x68, 0, 0x20, 0x38, 1) if size_of::<Model>() == model => {
                Some(Self::Classic)
            }
            (0x138, 0x78, 0x50, 0x40, 0x60, 0, 8) if size_of::<HostedModel>() == model => {
                Some(Self::Hosted)
            }
            _ => None,
        }
    }

    /// Safety: `out` is a fresh, aligned native sret of this exact profile.
    unsafe fn write_plain(self, out: *mut Model, label: &'static str) {
        match self {
            Self::Classic => {
                // SAFETY: this profile alone supplies the original 0x50-byte slot.
                unsafe { out.write(plain(label)) };
            }
            Self::Hosted => {
                let mut model = HostedModel(MaybeUninit::zeroed());
                let bytes = model.0.as_mut_ptr().cast::<u8>();
                // SAFETY: the paired constructor/drop proof requires a whole
                // qword None for the extra owner and a one-byte parent None.
                // SharedString is 8-aligned and lies in bytes 0x40..0x58.
                unsafe {
                    bytes.cast::<u64>().write(u64::MAX);
                    bytes
                        .add(0x40)
                        .cast::<SharedString>()
                        .write(SharedString::from_static(label));
                    bytes.add(0x60).write(0xff);
                    out.cast::<HostedModel>().write(model);
                }
            }
        }
    }
}

type Original = unsafe extern "C" fn(*mut Model, u8, *mut c_void) -> *mut Model;
type Selected = fn(&RawEntity, u8) -> Option<Tab>;
struct Bindings {
    layout: TitleLayout,
    original: Original,
    upgrade: Upgrade,
    strong_drop: StrongDrop,
    weak_offset: usize,
}
static BINDINGS: OnceLock<Bindings> = OnceLock::new();
static READY: AtomicBool = AtomicBool::new(false);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    layout: TitleLayout,
    metadata: Metadata,
    entity: settings_entity_locators::Metadata,
    props_code: Vec<u8>,
    call: [u8; 5],
}
impl Prepared {
    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }
}
pub(crate) fn prepare_scanned(
    scan: &ReferenceScan<'_, '_>,
    sidebar: &Sidebar,
    entity: &settings_entity_locators::Metadata,
) -> Result<Prepared, String> {
    let metadata = settings_title_locators::locate_scanned(scan, sidebar, entity)?;
    let layout = TitleLayout::select(
        metadata.props_bytes,
        metadata.model_bytes,
        metadata.model_offset,
        metadata.primary_offset,
        metadata.parent_none_offset,
        metadata.extra_none_offset,
        metadata.extra_none_bytes,
    )
    .ok_or("official title model and props layouts disagree")?;
    if metadata.props_arguments != 5
        || metadata.app_argument != 5
        || metadata.weak_offset != 0x38
        || metadata.none != 0xff
        || metadata.static_string_tag != 0x18
        || size_of::<SharedString>() != 24
        || align_of::<SharedString>() != 8
        || metadata.capture_register_prefix != [0x49, 0x89, 0xf1]
        || entity.entity_size != size_of::<RawEntity>()
        || entity.upgrade == 0
        || entity.strong_drop == 0
    {
        return Err("official title representation disagrees with native ownership".into());
    }
    let (_, end) = scan
        .function_bounds(metadata.props)
        .ok_or("official title props bounds")?;
    let props_code = scan
        .read(metadata.props, end - metadata.props)
        .ok_or("official title props unavailable")?
        .to_vec();
    let call = scan
        .read(metadata.model_call, 5)
        .and_then(|b| b.try_into().ok())
        .ok_or("official title call unavailable")?;
    Ok(Prepared {
        layout,
        metadata,
        entity: *entity,
        props_code,
        call,
    })
}

/// Attach during the same suspended pre-entry commit as other official settings adapters.
/// A failed patch retains native forwarding; READY is published only after target verification.
/// This does not claim that HostState notify alone schedules the separately retained native frame.
/// # Safety
/// The immutable metadata belongs to this live mapping; exclude all execution/writers throughout
/// attachment. Native code and this DLL must stay mapped for process lifetime. Callbacks are UI only.
pub(crate) unsafe fn attach_prepared(
    image: &Image<'static>,
    prepared: Prepared,
) -> Result<(), String> {
    if BINDINGS.get().is_some() {
        return Err("official title adapter already claimed".into());
    }
    let m = &prepared.metadata;
    if image.read(m.props, prepared.props_code.len()) != Some(prepared.props_code.as_slice())
        || image.read(m.model_call, 5) != Some(prepared.call.as_slice())
        || prepared.call[0] != 0xe8
        || x86::call_target(image, &prepared.call, m.model_call) != Some((5, m.model))
    {
        return Err("official title call/owner provenance changed after preparation".into());
    }
    // SAFETY: locator proves the original three-argument sret ABI and independently validated pair.
    let bindings = unsafe {
        Bindings {
            layout: prepared.layout,
            original: std::mem::transmute::<usize, Original>(m.model),
            upgrade: std::mem::transmute::<usize, Upgrade>(prepared.entity.upgrade),
            strong_drop: std::mem::transmute::<usize, StrongDrop>(prepared.entity.strong_drop),
            weak_offset: m.weak_offset,
        }
    };
    BINDINGS
        .set(bindings)
        .map_err(|_| "official title adapter already claimed")?;
    // SAFETY: the source-proven original callee ignores incoming R9, and RSI still holds the exact
    // retained props capture. The island changes only R9, never native args RCX/RDX/R8 or RSP.
    let original = unsafe {
        image.hook_call(
            m.model_call,
            &m.capture_register_prefix,
            model as *const () as usize,
        )
    }
    .map_err(|e| e.to_string())?;
    if original != m.model {
        return Err("official title target changed while attaching".into());
    }
    READY.store(true, Ordering::Release);
    Ok(())
}

fn plain(label: &'static str) -> Model {
    let mut model = Model(MaybeUninit::zeroed());
    // SAFETY: this is initialized, aligned native model storage. SharedString static18 owns no
    // allocation; parent+20 and extra+38 FF niches are the constructor/destructor-proven None values.
    unsafe {
        let out = model.0.as_mut_ptr().cast::<u8>();
        out.cast::<SharedString>()
            .write(SharedString::from_static(label));
        out.add(0x20).write(0xff);
        out.add(0x38).write(0xff);
    }
    model
}
unsafe fn render_with(
    bindings: &Bindings,
    enabled: bool,
    selected: Selected,
    out: *mut Model,
    page: u8,
    environment: *mut c_void,
    capture: *const u8,
) -> *mut Model {
    if enabled && !out.is_null() && !capture.is_null() {
        // SAFETY: the exact call island lends its caller-retained capture only for this invocation.
        // Upgrade verifies map, slot and full generation; its paired strong guard lives through
        // route lookup and model initialization. Nothing retains the borrowed capture pointer.
        let owner = unsafe {
            OwnedStrong::upgrade(
                capture.add(bindings.weak_offset).cast(),
                bindings.upgrade,
                bindings.strong_drop,
            )
        };
        if let Some(owner) = owner {
            if let Some(tab) = selected(owner.as_raw(), page) {
                // SAFETY: native sret owns this fresh model exactly once; native props cleanup
                // invokes its validated paired destructor after the heading clones its string.
                unsafe { bindings.layout.write_plain(out, tab.label()) };
                return out;
            }
        }
    }
    // SAFETY: forwarding preserves all three native arguments including real page and feature
    // environment. It never interprets or reconstructs the original model/optional owners.
    unsafe { (bindings.original)(out, page, environment) }
}
unsafe extern "C" fn model(
    out: *mut Model,
    page: u8,
    environment: *mut c_void,
    capture: *const u8,
) -> *mut Model {
    // Bindings are published before the call is patched. An unreachable missing binding cannot
    // return an uninitialized sret to native code.
    let Some(bindings) = BINDINGS.get() else {
        std::process::abort()
    };
    // SAFETY: installed only at the locator-proven synchronous capture/three-native-argument call.
    unsafe {
        render_with(
            bindings,
            READY.load(Ordering::Acquire),
            settings_official_runtime::selected_entity,
            out,
            page,
            environment,
            capture,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, ptr};
    #[repr(C)]
    struct Capture {
        padding: [u8; 0x38],
        weak: RawEntity,
    }
    struct Counts {
        up: Cell<usize>,
        down: Cell<usize>,
        native: Cell<usize>,
    }
    unsafe extern "C" fn upgrade(out: *mut RawEntity, source: *const c_void) -> *mut RawEntity {
        // SAFETY: mock captures carry a live, test-owned counter in their synthetic map word.
        unsafe {
            let raw = *source.cast::<RawEntity>();
            let counts = &*(raw.rest[0] as *const Counts);
            counts.up.set(counts.up.get() + 1);
            out.write(raw);
        }
        out
    }
    unsafe extern "C" fn drop_owner(entity: *mut RawEntity) {
        // SAFETY: this pairs exactly one successful test upgrade.
        unsafe {
            let counts = &*((*entity).rest[0] as *const Counts);
            counts.down.set(counts.down.get() + 1)
        };
    }
    unsafe extern "C" fn native(out: *mut Model, page: u8, environment: *mut c_void) -> *mut Model {
        // SAFETY: the test lends one counter and fresh output model; this is never Discord code.
        unsafe {
            let counts = &*environment.cast::<Counts>();
            counts.native.set(counts.native.get() + 1);
            out.write(plain(if page == 24 {
                "Native Phoenix"
            } else {
                "Native page"
            }));
        }
        out
    }
    fn selected(entity: &RawEntity, page: u8) -> Option<Tab> {
        (entity.lo == 1 && page == 24).then_some(Tab::Plugins)
    }
    unsafe fn label(model: &Model) -> &str {
        // SAFETY: every test model is initialized with static18 by plain or the mock native target.
        unsafe {
            let s = &*model.0.as_ptr().cast::<SharedString>();
            assert_eq!(s.tag, 0x18);
            std::str::from_utf8(std::slice::from_raw_parts(s.ptr, s.len)).unwrap()
        }
    }

    #[test]
    fn title_rejects_mixed_layouts_and_wrong_sentinel_widths() {
        let classic = TitleLayout::select(0x108, 0x50, 0x68, 0, 0x20, 0x38, 1);
        let hosted = TitleLayout::select(0x138, 0x78, 0x50, 0x40, 0x60, 0, 8);
        assert_eq!(classic, Some(TitleLayout::Classic));
        assert_eq!(hosted, Some(TitleLayout::Hosted));
        assert_eq!(
            TitleLayout::select(0x108, 0x50, 0x68, 0, 0x20, 0x38, 8),
            None
        );
        assert_eq!(
            TitleLayout::select(0x138, 0x78, 0x50, 0x40, 0x60, 0, 1),
            None
        );
        assert_eq!(
            TitleLayout::select(0x138, 0x50, 0x50, 0x40, 0x60, 0, 8),
            None
        );
        assert_eq!(
            TitleLayout::select(0x108, 0x78, 0x68, 0x40, 0x60, 0, 8),
            None
        );
    }

    #[repr(C, align(8))]
    struct Guarded([u8; 8 + 0x78 + 8]);

    #[test]
    fn plain_titles_write_only_the_proved_model_and_none_fields() {
        const TEXT: &str = "Synthetic title";
        for (layout, size, primary, parent, extra, width) in [
            (TitleLayout::Classic, 0x50, 0, 0x20, 0x38, 1),
            (TitleLayout::Hosted, 0x78, 0x40, 0x60, 0, 8),
        ] {
            let mut slot = Guarded([0xa5; 8 + 0x78 + 8]);
            // SAFETY: the aligned region between both guards fits either
            // profile. The replacement writes a complete zero-based model.
            unsafe {
                let out = slot.0.as_mut_ptr().add(8);
                layout.write_plain(out.cast(), TEXT);
                let title = &*out.add(primary).cast::<SharedString>();
                assert_eq!(title.tag, 0x18);
                assert_eq!(title.len, TEXT.len());
                assert_eq!(
                    std::slice::from_raw_parts(title.ptr, title.len),
                    TEXT.as_bytes()
                );
            }
            assert!(
                slot.0[..8]
                    .iter()
                    .chain(&slot.0[8 + size..])
                    .all(|&b| b == 0xa5)
            );
            let written = &slot.0[8..8 + size];
            assert_eq!(written[parent], 0xff);
            assert_eq!(written[parent + 1], 0);
            assert!(written[extra..extra + width].iter().all(|&b| b == 0xff));
            assert_eq!(written[extra + width], 0);
        }
    }

    unsafe extern "C" fn hosted_native(
        out: *mut Model,
        page: u8,
        environment: *mut c_void,
    ) -> *mut Model {
        // SAFETY: hosted forwarding fixtures provide a full slot and live counter.
        unsafe {
            let counts = &*environment.cast::<Counts>();
            counts.native.set(counts.native.get() + 1);
            out.cast::<HostedModel>()
                .write(HostedModel(MaybeUninit::new([page; 0x78])));
        }
        out
    }

    #[test]
    fn hosted_owner_replaces_only_the_selected_page_and_forwards_all_native_bytes() {
        let counts = Counts {
            up: Cell::new(0),
            down: Cell::new(0),
            native: Cell::new(0),
        };
        let bindings = Bindings {
            layout: TitleLayout::Hosted,
            original: hosted_native,
            upgrade,
            strong_drop: drop_owner,
            weak_offset: 0x38,
        };
        let capture = Capture {
            padding: [0; 0x38],
            weak: RawEntity {
                lo: 1,
                hi: 7,
                rest: [&counts as *const Counts as u64, 2, 3],
            },
        };
        let env = ptr::from_ref(&counts).cast_mut().cast();
        let mut out = HostedModel(MaybeUninit::uninit());
        // SAFETY: only test-owned stack objects and synthetic callbacks are used.
        unsafe {
            for (enabled, page) in [(true, 24), (true, 7), (false, 24)] {
                let target = ptr::from_mut(&mut out).cast();
                let result = render_with(
                    &bindings,
                    enabled,
                    selected,
                    target,
                    page,
                    env,
                    ptr::from_ref(&capture).cast(),
                );
                assert_eq!(result, target);
                let data = out.0.assume_init_ref();
                if enabled && page == 24 {
                    let label = &*data.as_ptr().add(0x40).cast::<SharedString>();
                    assert_eq!(label.tag, 0x18);
                    assert_eq!(
                        std::slice::from_raw_parts(label.ptr, label.len),
                        Tab::Plugins.label().as_bytes()
                    );
                    assert_eq!(&data[..8], &[0xff; 8]);
                    assert_eq!(data[0x60], 0xff);
                } else {
                    assert_eq!(data, &[page; 0x78]);
                }
            }
        }
        assert_eq!(
            (counts.up.get(), counts.down.get(), counts.native.get()),
            (2, 2, 2)
        );
    }

    #[test]
    fn exact_virtual_owner_replaces_title_and_other_native_owners_forward_intact() {
        let counts = Counts {
            up: Cell::new(0),
            down: Cell::new(0),
            native: Cell::new(0),
        };
        let bindings = Bindings {
            layout: TitleLayout::Classic,
            original: native,
            upgrade,
            strong_drop: drop_owner,
            weak_offset: 0x38,
        };
        let mut capture = Capture {
            padding: [0; 0x38],
            weak: RawEntity {
                lo: 1,
                hi: 7,
                rest: [&counts as *const Counts as u64, 2, 3],
            },
        };
        let mut out = Model(MaybeUninit::uninit());
        let env = ptr::from_ref(&counts).cast_mut().cast();
        // SAFETY: these invoke only the mock functions above with live stack-owned test storage.
        unsafe {
            assert_eq!(
                render_with(
                    &bindings,
                    true,
                    selected,
                    &raw mut out,
                    24,
                    env,
                    ptr::from_ref(&capture).cast()
                ),
                &raw mut out
            );
            assert_eq!(label(&out), Tab::Plugins.label());
            assert_eq!(out.0.assume_init_ref()[0x20], 0xff);
            assert_eq!(out.0.assume_init_ref()[0x38], 0xff);
            capture.weak.lo = 2;
            render_with(
                &bindings,
                true,
                selected,
                &raw mut out,
                24,
                env,
                ptr::from_ref(&capture).cast(),
            );
            assert_eq!(label(&out), "Native Phoenix");
            render_with(
                &bindings,
                false,
                selected,
                &raw mut out,
                7,
                env,
                ptr::null(),
            );
            assert_eq!(label(&out), "Native page");
        }
        assert_eq!(
            (counts.up.get(), counts.down.get(), counts.native.get()),
            (2, 2, 2)
        );
    }
}

