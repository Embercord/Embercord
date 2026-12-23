//! Frame-only mode-zero selected text-channel snapshot. No publication, route fallback or action.
//! The native RAX/RDX query is NOT invoked: active scalar fields are copied inside its actual
//! retained Workspace owner scope after the current typed service table is verified separately.
use crate::{
    reference_scan::ReferenceScan,
    settings_store::{NativeSettingsFrame, Prepared as SettingsStore},
};
use std::{ffi::c_void, mem::MaybeUninit};
#[path = "selected_channel_official_locators.rs"]
mod locators;

const MAX_SERVICE_BYTES: usize = 0x1000;
type GetService = unsafe extern "C" fn(*mut u8, *mut c_void) -> *mut u8;
pub(crate) struct Prepared {
    metadata: locators::Metadata,
    settings_types: [[u64; 2]; 2],
    service: GetService,
    expected_service: Vec<usize>,
    model_header: [usize; 3],
    any_header: [usize; 4],
}
pub(crate) fn prepare_scanned(
    s: &ReferenceScan<'_, '_>,
    settings: &SettingsStore,
) -> Result<Prepared, String> {
    let m = locators::locate_scanned(s)?;
    if m.service_bytes > MAX_SERVICE_BYTES
        || m.service_bytes % 8 != 0
        || m.query_slot % 8 != 0
        || m.query_slot >= m.service_bytes
    {
        return Err("selected channel service extent unsupported".into());
    }
    let expected_service = (0..m.service_bytes)
        .step_by(8)
        .map(|offset| {
            s.read_usize(m.service_table + offset)
                .ok_or("selected channel table unavailable")
        })
        .collect::<Result<Vec<_>, _>>()?;
    if expected_service.first().is_none_or(|&p| p == 0)
        || expected_service[m.query_slot / 8] != m.query
    {
        return Err("selected channel source query identity changed".into());
    }
    let header = |at, count| {
        (0..count)
            .map(|i| {
                s.read_usize(at + i * 8)
                    .ok_or("selected channel type table unavailable")
            })
            .collect::<Result<Vec<_>, _>>()
    };
    let model_header: [usize; 3] = header(m.model_vtable, 3)?.try_into().unwrap();
    let any_header: [usize; 4] = header(m.model_any_vtable, 4)?.try_into().unwrap();
    if model_header[1] != m.model_bytes
        || model_header[2] != m.model_alignment
        || any_header[3] != m.model_type_leaf
    {
        return Err("selected channel source type metadata changed".into());
    }
    Ok(Prepared {
        metadata: m,
        settings_types: settings.settings_types(),
        service: unsafe { std::mem::transmute::<usize, GetService>(m.context_getter) },
        expected_service,
        model_header,
        any_header,
    })
}
impl Prepared {
    /// Only actual source-proved Settings callback arguments may authorize this lookup. The
    /// service's POD Some is initialized in full; None initializes ONLY its first niche word.
    /// No native method is invoked while the later Workspace scope is borrowed.
    unsafe fn current_service(&self, app: *mut c_void) -> bool {
        #[repr(C, align(16))]
        struct Scratch([MaybeUninit<u8>; MAX_SERVICE_BYTES]);
        let mut out = Scratch([MaybeUninit::uninit(); MAX_SERVICE_BYTES]);
        unsafe { (self.service)(out.0.as_mut_ptr().cast(), app) };
        let pointer = out.0.as_ptr().cast::<u8>();
        let first = unsafe { pointer.cast::<usize>().read_unaligned() };
        if first == 0 || Some(&first) != self.expected_service.first() {
            return false;
        }
        self.expected_service
            .iter()
            .enumerate()
            .all(|(i, &expected)| unsafe {
                pointer.add(i * 8).cast::<usize>().read_unaligned() == expected
            })
    }
    unsafe fn copy_with_scope(
        &self,
        frame: &NativeSettingsFrame<'_>,
        scope: impl FnOnce(&Self) -> Result<Option<u64>, String>,
    ) -> Result<Option<u64>, String> {
        if !frame.matches_types(self.settings_types) {
            return Err("selected channel needs the actual Settings owner/frame".into());
        }
        let (_, app) = frame.window_app();
        if !unsafe { self.current_service(app) } {
            return Err("selected channel native service is unavailable or changed".into());
        }
        scope(self)
    }
    /// Copies the ordinary mode-zero text channel from this actual Window's authoritative
    /// Workspace. Preview and absent modes return None without touching the inactive ID.
    /// The caller can next consume the SAME frame through copy_multicall_current_url; this
    /// function's entire Workspace owner scope has ended before it returns the owned scalar.
    /// # Safety
    /// Actual native Settings frame/UI thread/exclusive App contract. Hold no additional model
    /// or Store lease. The frame's Window must be the original callback argument, not foreground
    /// or remembered state. Never invoke this from a detached modal/callback or fabricated App.
    pub(crate) unsafe fn copy_current_text_id(
        &self,
        frame: &NativeSettingsFrame<'_>,
    ) -> Result<Option<u64>, String> {
        unsafe {
            self.copy_with_scope(frame, |this| {
                let (window, app) = frame.window_app();
                crate::workspace_route::with_current_owner(window, app, |workspace| {
                    // This closure performs scalar reads ONLY. No native getter/TypeId method,
                    // service lookup, Store access or GPUI call may run under this owner borrow.
                    this.project(workspace.object())
                })
            })
        }
    }
    unsafe fn project(&self, workspace: *const u8) -> Result<Option<u64>, String> {
        let m = &self.metadata;
        if workspace.is_null() {
            return Err("selected channel Workspace absent".into());
        }
        let table = unsafe {
            workspace
                .add(m.workspace_model_vtable)
                .cast::<usize>()
                .read_unaligned()
        };
        if table != m.model_vtable {
            return Err("selected channel concrete model type changed".into());
        }
        for (i, &expected) in self.model_header.iter().enumerate() {
            if unsafe { (table as *const usize).add(i).read_unaligned() } != expected {
                return Err("selected channel model descriptor changed".into());
            }
        }
        for (i, &expected) in self.any_header.iter().enumerate() {
            if unsafe { (m.model_any_vtable as *const usize).add(i).read_unaligned() } != expected {
                return Err("selected channel native Any/type leaf changed".into());
            }
        }
        let model = unsafe {
            workspace
                .add(m.workspace_model_data)
                .cast::<*const u8>()
                .read_unaligned()
        };
        if model.is_null() || (model as usize) % m.model_alignment != 0 {
            return Err("selected channel model unavailable".into());
        }
        match unsafe { model.add(m.model_tag).read() } {
            1 | 2 => Ok(None),
            0 => {
                let id = unsafe { model.add(m.model_channel).cast::<u64>().read_unaligned() };
                if id == 0 {
                    Err("selected channel active ID is invalid".into())
                } else {
                    Ok(Some(id))
                }
            }
            _ => Err("selected channel active mode unsupported".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_entities::{RawContext, RawEntity};
    use std::cell::{Cell, RefCell};
    struct Service {
        some: Cell<bool>,
        changed: Cell<bool>,
        calls: Cell<usize>,
        events: RefCell<Vec<&'static str>>,
    }
    unsafe extern "C" fn get(out: *mut u8, app: *mut c_void) -> *mut u8 {
        let f = unsafe { &*app.cast::<Service>() };
        f.calls.set(f.calls.get() + 1);
        f.events.borrow_mut().push("service");
        unsafe { out.cast::<usize>().write_unaligned(0) };
        if f.some.get() {
            unsafe {
                out.cast::<usize>().write_unaligned(11);
                out.add(8)
                    .cast::<usize>()
                    .write_unaligned(if f.changed.get() { 99 } else { 22 })
            }
        }
        out
    }
    fn prepared(model_header: &[usize; 3], any: &[usize; 4]) -> Prepared {
        let mut metadata: locators::Metadata = unsafe { std::mem::zeroed() };
        metadata.workspace_model_data = 0;
        metadata.workspace_model_vtable = 8;
        metadata.model_vtable = model_header.as_ptr() as usize;
        metadata.model_any_vtable = any.as_ptr() as usize;
        metadata.model_bytes = 16;
        metadata.model_alignment = 8;
        metadata.model_tag = 0;
        metadata.model_channel = 8;
        metadata.service_bytes = 16;
        metadata.query_slot = 8;
        metadata.query = 22;
        Prepared {
            metadata,
            settings_types: [[7, 8], [9, 10]],
            service: get,
            expected_service: vec![11, 22],
            model_header: *model_header,
            any_header: *any,
        }
    }
    #[test]
    fn none_service_reads_only_niche_and_active_channel_fields_never_escape_owner_scope() {
        let service = Service {
            some: Cell::new(false),
            changed: Cell::new(false),
            calls: Cell::new(0),
            events: RefCell::new(Vec::new()),
        };
        let owner = RawEntity {
            lo: 1,
            hi: 2,
            rest: [3, 7, 8],
        };
        let context = RawContext {
            app: (&service as *const Service).cast_mut().cast(),
            weak: owner,
        };
        let frame =
            unsafe { NativeSettingsFrame::from_native_callback(&context, &owner, context.app) };
        let header = [55usize, 16, 8];
        let any = [55usize, 16, 8, 66];
        let p = prepared(&header, &any);
        let entered = Cell::new(0);
        assert!(
            unsafe {
                p.copy_with_scope(&frame, |_| {
                    entered.set(entered.get() + 1);
                    Ok(Some(17))
                })
            }
            .is_err()
        );
        assert_eq!(entered.get(), 0);
        assert_eq!(service.calls.get(), 1);
        service.some.set(true);
        service.changed.set(true);
        assert!(
            unsafe {
                p.copy_with_scope(&frame, |_| {
                    entered.set(entered.get() + 1);
                    Ok(Some(17))
                })
            }
            .is_err()
        );
        assert_eq!(entered.get(), 0);
        service.changed.set(false);
        let mut model = [MaybeUninit::<u64>::uninit(); 2];
        let workspace = [model.as_ptr() as usize, header.as_ptr() as usize];
        for tag in [1u8, 2] {
            unsafe { model.as_mut_ptr().cast::<u8>().write(tag) };
            assert_eq!(
                unsafe {
                    p.copy_with_scope(&frame, |p| {
                        service.events.borrow_mut().push("owner");
                        let result = p.project(workspace.as_ptr().cast());
                        service.events.borrow_mut().push("owner-end");
                        result
                    })
                }
                .unwrap(),
                None
            );
        }
        unsafe {
            model.as_mut_ptr().cast::<u8>().write(0);
            model.as_mut_ptr().add(1).write(MaybeUninit::new(17))
        };
        assert_eq!(
            unsafe { p.copy_with_scope(&frame, |p| p.project(workspace.as_ptr().cast())) }.unwrap(),
            Some(17)
        );
        unsafe { model.as_mut_ptr().cast::<u8>().write(3) };
        assert!(
            unsafe { p.copy_with_scope(&frame, |p| p.project(workspace.as_ptr().cast())) }.is_err()
        );
        assert!(
            service
                .events
                .borrow()
                .windows(3)
                .any(|events| events == ["service", "owner", "owner-end"])
        );
        let mut invalid = context.weak;
        invalid.hi += 1;
        let bad =
            unsafe { NativeSettingsFrame::from_native_callback(&context, &invalid, context.app) };
        let before = service.calls.get();
        assert!(
            unsafe { p.copy_with_scope(&bad, |_| panic!("invalid frame must not enter")) }.is_err()
        );
        assert_eq!(service.calls.get(), before);
        let absent_window = unsafe {
            NativeSettingsFrame::from_native_callback(&context, &owner, std::ptr::null_mut())
        };
        assert!(
            unsafe {
                p.copy_with_scope(&absent_window, |_| panic!("missing Window must not enter"))
            }
            .is_err()
        );
        assert_eq!(service.calls.get(), before);
        let wrong_model = [model.as_ptr() as usize, 1usize];
        assert!(unsafe { p.project(wrong_model.as_ptr().cast()) }.is_err());
    }
}
