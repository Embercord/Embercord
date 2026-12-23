//! Scoped current persisted Draft read. No global publication, State lease or insertion service.
use serde::{Deserialize, Serialize};
use crate::{
    message_actions::official_store, native_entities::RawContext, reference_scan::ReferenceScan,
};
use std::{ffi::c_void, marker::PhantomData, mem::MaybeUninit, rc::Rc};
#[path = "composer_draft_locators.rs"]
pub(crate) mod locators;

#[repr(C, align(8))]
struct NativeDraft([MaybeUninit<u8>; 0x58], PhantomData<Rc<()>>);
type Get = unsafe extern "C" fn(*mut NativeDraft, *const c_void, u64, u8) -> *mut NativeDraft;
type DropDraft = unsafe extern "C" fn(*mut NativeDraft);
crate::fn_ptr_addr!(Get, get_addr);
crate::fn_ptr_addr!(DropDraft, drop_draft_addr);
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    metadata: locators::Metadata,
    #[serde(with = "get_addr")]
    get: Get,
    #[serde(with = "drop_draft_addr")]
    drop: DropDraft,
}
pub(crate) fn prepare_scanned(
    scan: &ReferenceScan<'_, '_>,
    seed: locators::Seed,
    store: &official_store::Prepared,
) -> Result<Prepared, String> {
    let m = locators::locate(scan, seed, store.metadata())?;
    if m.bytes != size_of::<NativeDraft>() || m.alignment != align_of::<NativeDraft>() {
        return Err("current Draft opaque owner layout changed".into());
    }
    Ok(Prepared {
        metadata: m,
        get: unsafe { std::mem::transmute::<usize, Get>(m.get) },
        drop: unsafe { std::mem::transmute::<usize, DropDraft>(m.drop) },
    })
}

type ContextStore = unsafe extern "C" fn(*mut RawContext) -> *mut u8;
crate::fn_ptr_addr!(ContextStore, context_store_addr);
crate::fn_ptr_addr!(official_store::OwnerDrop, owner_drop_addr);
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkspacePrepared {
    draft: Prepared,
    #[serde(with = "context_store_addr")]
    try_context: ContextStore,
    #[serde(with = "context_store_addr")]
    get: ContextStore,
    #[serde(with = "owner_drop_addr")]
    release: official_store::OwnerDrop,
}

impl WorkspacePrepared {
    pub(crate) fn prepare(scan: &ReferenceScan<'_, '_>, draft: Prepared) -> Result<Self, String> {
        let owner = locators::workspace_owner(scan, draft.metadata())?;
        // SAFETY: the two native Workspace getters and the exact paired Store release
        // have been joined to the original Draft Store owner by the locators above.
        Ok(unsafe {
            Self {
                try_context: std::mem::transmute::<usize, ContextStore>(owner.try_context),
                get: std::mem::transmute::<usize, ContextStore>(owner.get),
                release: std::mem::transmute::<usize, official_store::OwnerDrop>(
                    draft.metadata.store_owner_drop,
                ),
                draft,
            }
        })
    }

    /// # Safety
    /// Verified original active Workspace overlay Context on the UI thread, with no
    /// Embercord mutex or native Store lease held. The projection may read this same Store
    /// only after the native draft getter returns. Only owned results may leave.
    pub(crate) unsafe fn copy_with<R>(
        &self,
        context: *mut RawContext,
        channel: u64,
        project: impl for<'a> FnOnce(&official_store::BorrowedArcRef<'a>) -> R,
    ) -> Result<(String, R), String> {
        if channel == 0 {
            return Err("Official Workspace draft context is unavailable".into());
        }
        unsafe {
            self.with_store(context, |arc| {
                let text = self
                    .draft
                    .copy_owned(arc.as_ptr(), channel)?
                    .unwrap_or_default();
                Some((text, project(arc)))
            })
        }
        .flatten()
        .ok_or_else(|| "Official Workspace draft read failed".into())
    }

    /// # Safety
    /// The caller holds a verified live Workspace Context on the UI thread, either
    /// the original overlay Context or the same typed owner via WeakContext.
    /// It must keep no other Store lease, and return no native pointers.
    pub(crate) unsafe fn with_store<R>(
        &self,
        context: *mut RawContext,
        project: impl for<'a> FnOnce(&official_store::BorrowedArcRef<'a>) -> R,
    ) -> Option<R> {
        if context.is_null() || unsafe { (self.try_context)(context) }.is_null() {
            return None;
        }
        let owner = unsafe { (self.get)(context) };
        unsafe { official_store::with_retained_store(owner, self.release, project) }
    }
}
struct OwnedDraft {
    raw: NativeDraft,
    drop: DropDraft,
    some: bool,
}
impl Drop for OwnedDraft {
    fn drop(&mut self) {
        if self.some {
            unsafe { (self.drop)(&raw mut self.raw) };
        }
    }
}
impl Prepared {
    pub(crate) fn metadata(&self) -> &locators::Metadata {
        &self.metadata
    }
    /// Outer None is refused/unavailable; Some(None) is the getter's native absent Draft.
    /// Some(Some(text)) copies only the persisted draft String, including a known empty String.
    /// # Safety
    /// The tuple is the actual current already-leased typed ChatPane/Window/Context on the UI
    /// thread. No State read, other Store/model lease or Embercord mutex is held. The selected
    /// channel must have been resolved at this callback boundary; never use a voice/history ID.
    pub(crate) unsafe fn copy_for_channel(
        &self,
        store: &official_store::Prepared,
        triple: &[*mut c_void; 3],
        channel: u64,
    ) -> Option<Option<String>> {
        if channel == 0
            || store.metadata().owner_get != self.metadata.store_owner_get
            || store.metadata().owner_drop != self.metadata.store_owner_drop
        {
            return None;
        }
        unsafe { store.with_owned_store(triple, |arc| self.copy_owned(arc.as_ptr(), channel)) }?
    }
    unsafe fn copy_owned(&self, arc: *const c_void, channel: u64) -> Option<Option<String>> {
        let mut owner = OwnedDraft {
            raw: NativeDraft([MaybeUninit::uninit(); 0x58], PhantomData),
            drop: self.drop,
            some: false,
        };
        // Only this niche is initialized by None. Keep every inactive tail byte opaque.
        unsafe {
            owner
                .raw
                .0
                .as_mut_ptr()
                .cast::<usize>()
                .write(self.metadata.none)
        };
        let output = &raw mut owner.raw;
        let returned = unsafe { (self.get)(output, arc, channel, 0) };
        let raw = owner.raw.0.as_ptr().cast::<u8>();
        let capacity = unsafe { raw.cast::<usize>().read_unaligned() };
        owner.some = capacity != self.metadata.none;
        if returned != output {
            return None;
        }
        if !owner.some {
            return Some(None);
        }
        // Some initializes this owned native String; the command/timestamp tail is never read
        // by Rust. Native whole-Draft destruction owns it on every exit after this point.
        let pointer = unsafe {
            raw.add(self.metadata.string_pointer)
                .cast::<*const u8>()
                .read_unaligned()
        };
        let length = unsafe {
            raw.add(self.metadata.string_length)
                .cast::<usize>()
                .read_unaligned()
        };
        if pointer.is_null()
            || length > capacity
            || capacity > isize::MAX as usize
            || (pointer as usize).checked_add(length).is_none()
        {
            return None;
        }
        let text =
            std::str::from_utf8(unsafe { std::slice::from_raw_parts(pointer, length) }).ok()?;
        Some(Some(text.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    struct Fixture {
        text: Vec<u8>,
        some: Cell<bool>,
        events: RefCell<Vec<&'static str>>,
    }
    unsafe extern "C" fn get(
        out: *mut NativeDraft,
        arc: *const c_void,
        channel: u64,
        kind: u8,
    ) -> *mut NativeDraft {
        let f = unsafe { &**arc.cast::<*const Fixture>() };
        f.events.borrow_mut().push("get");
        // The fake native ABI initializes only the first String and its None niche. The tail
        // stays deliberately uninitialized even for Some, and only the paired fake drop sees it.
        if !f.some.get() || channel != 19 || kind != 0 {
            unsafe { out.cast::<usize>().write(usize::MAX) };
        } else {
            unsafe {
                out.cast::<usize>().write(f.text.len());
                out.cast::<u8>()
                    .add(8)
                    .cast::<*const u8>()
                    .write(f.text.as_ptr());
                out.cast::<u8>().add(16).cast::<usize>().write(f.text.len());
            }
        }
        out
    }
    #[test]
    fn owned_string_is_copied_before_whole_drop_and_none_never_touches_tail() {
        // Each fake destructor closes over no production address. Its counter is discovered
        // from the live copied String pointer by this local thread fixture only.
        thread_local! { static CURRENT: Cell<*const Fixture> = const { Cell::new(std::ptr::null()) }; }
        unsafe extern "C" fn release(_: *mut NativeDraft) {
            CURRENT.with(|p| unsafe { &*p.get() }.events.borrow_mut().push("drop"));
        }
        let mut f = Fixture {
            text: b"current draft".to_vec(),
            some: Cell::new(true),
            events: RefCell::new(Vec::new()),
        };
        CURRENT.with(|p| p.set(&raw const f));
        let metadata = locators::Metadata {
            get: get as *const () as usize,
            drop: release as *const () as usize,
            bytes: 0x58,
            alignment: 8,
            none: usize::MAX,
            string_pointer: 8,
            string_length: 16,
            store_owner_get: 0,
            store_owner_drop: 0,
            store_ref: 0,
            hydration: 0,
            owned_drop_caller: 0,
            field_parser: 0,
        };
        let p = Prepared {
            metadata,
            get,
            drop: release,
        };
        let arc = &raw const f;
        let copied = unsafe { p.copy_owned((&raw const arc).cast(), 19) };
        assert_eq!(copied, Some(Some("current draft".into())));
        assert_eq!(&*f.events.borrow(), &["get", "drop"]);
        f.text.fill(b'x');
        assert_eq!(copied, Some(Some("current draft".into())));
        f.events.borrow_mut().clear();
        f.some.set(false);
        assert_eq!(
            unsafe { p.copy_owned((&raw const arc).cast(), 19) },
            Some(None)
        );
        assert_eq!(&*f.events.borrow(), &["get"]);
        f.events.borrow_mut().clear();
        f.some.set(true);
        f.text[0] = 0xff;
        assert_eq!(unsafe { p.copy_owned((&raw const arc).cast(), 19) }, None);
        assert_eq!(&*f.events.borrow(), &["get", "drop"]);
        CURRENT.with(|p| p.set(std::ptr::null()));
    }
}

