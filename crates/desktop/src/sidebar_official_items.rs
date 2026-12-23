//! Independently owned official sidebar rows. Native conversion consumes each Item once.
use serde::{Deserialize, Serialize};
use crate::{
    gpui::SharedString,
    settings_navigation::Insertion,
    settings_official_runtime::OwnedCallback,
    sidebar::Tab,
    sidebar_official_locators::{HeaderDivider, OrdinaryRow, Sidebar},
};
use std::{
    marker::PhantomData,
    mem::{ManuallyDrop, MaybeUninit},
    ptr,
    rc::Rc,
};

#[repr(C, align(8))]
pub(crate) struct RawItem {
    pub bytes: [u8; 0xa8],
}
type ItemDrop = unsafe extern "C" fn(*mut RawItem);
type Push = unsafe extern "C" fn(*mut RawVec, *mut RawItem);
type GrowOne = unsafe extern "C" fn(*mut RawVec);
crate::fn_ptr_addr!(ItemDrop, item_drop_addr);

crate::fn_ptr_addr!(Push, push_addr);
crate::fn_ptr_addr!(GrowOne, grow_one_addr);
#[derive(Clone, Copy, Serialize, Deserialize)]
enum Append {
    #[serde(with = "push_addr")]
    Push(Push),
    #[serde(with = "grow_one_addr")]
    GrowOne(GrowOne),
}

#[repr(C)]
pub(crate) struct RawVec {
    pub cap: usize,
    /// Foreign enum padding/inactive payload may be uninitialized. Move opaque slots without
    /// asserting that every byte in a host Item is an initialized Rust u8.
    pub ptr: *mut MaybeUninit<RawItem>,
    pub len: usize,
}
pub(crate) struct Section {
    items: Vec<OwnedItem>,
    push: Append,
}
impl Section {
    /// # Safety
    /// Vec is exclusively borrowed from the validated official constructor on the UI thread.
    /// It owns its original Items and allocation. This transfers every new owner to that Vec.
    pub unsafe fn insert(self, native: &mut RawVec, at: usize) -> Result<Insertion, String> {
        let insertion =
            Insertion::new(at, native.len).ok_or("official sidebar insertion is out of bounds")?;
        if self.items.len() != crate::settings_navigation::INSERTED_ROWS
            || native.len > native.cap
            || native.ptr.is_null()
            || !(native.ptr as usize).is_multiple_of(align_of::<RawItem>())
            || native.cap > isize::MAX as usize / size_of::<RawItem>()
        {
            return Err("official sidebar Vec ownership/layout is invalid".into());
        }
        // All new Items were built before touching native storage. Every recoverable refusal
        // above drops those owners; existing native rows remain untouched.
        let old_len = native.len;
        match self.push {
            Append::Push(push) => {
                for item in self.items {
                    let mut raw = item.into_raw();
                    // SAFETY: the native push consumes one complete Item.
                    unsafe { push(native, &raw mut raw) };
                }
            }
            Append::GrowOne(grow) => {
                // The newer renderer inlines the move. Keep all Rust owners
                // until capacity for the entire section has been obtained.
                // GrowOne takes a RawVec allocation, grows its storage,
                // and does not take ownership of any of the new Items.
                let needed = old_len
                    .checked_add(self.items.len())
                    .filter(|&n| n <= isize::MAX as usize / size_of::<RawItem>())
                    .ok_or("official sidebar section is too large")?;
                // Only request growth when the previous slot is full, just as
                // the native append loop does. An incomplete append rolls back
                // by restoring len while the Items still have their Rust owners.
                for item in &self.items {
                    if native.len == native.cap {
                        let len = native.len;
                        // SAFETY: the validated native allocator owns this exact
                        // full allocation, with Item stride and alignment proved.
                        unsafe { grow(native) };
                        if native.len != len
                            || native.cap <= len
                            || native.cap > isize::MAX as usize / size_of::<RawItem>()
                            || native.ptr.is_null()
                            || !native.ptr.is_aligned()
                        {
                            native.len = old_len;
                            return Err("official sidebar allocation failed to grow".into());
                        }
                    }
                    // SAFETY: one spare slot, nonoverlapping allocations. The
                    // native routine only reallocates storage and cannot observe
                    // provisional items. No Item destructor runs during growth.
                    unsafe {
                        native
                            .ptr
                            .add(native.len)
                            .cast::<RawItem>()
                            .copy_from_nonoverlapping(&item.raw, 1);
                    }
                    native.len += 1;
                }
                debug_assert_eq!(native.len, needed);
                for item in self.items {
                    // Transfer once after the entire section has been copied.
                    std::mem::forget(item);
                }
            }
        }
        // Move the appended section into place. rotate_right moves complete representations;
        // it does not clone/drop a string, callback, or existing native Item.
        // SAFETY: push initialized this entire live slice, and the original validated prefix
        // plus eight inserted Items bounds the rotation. Native retains every final owner.
        unsafe {
            std::slice::from_raw_parts_mut(
                native.ptr.add(at),
                old_len - at + crate::settings_navigation::INSERTED_ROWS,
            )
            .rotate_right(crate::settings_navigation::INSERTED_ROWS);
        }
        Ok(insertion)
    }
}

/// A constructed row owns its callback and native fields until transfer into one native Vec.
/// Rollback follows native Item drop; Rust never guesses a native allocator or nested destructor.
pub(crate) struct OwnedItem {
    raw: RawItem,
    drop: ItemDrop,
    _ui_thread: PhantomData<Rc<()>>,
}
impl OwnedItem {
    pub fn as_raw(&self) -> &RawItem {
        &self.raw
    }
    /// Transfer exactly once into the validated native push/Vec ownership boundary.
    pub fn into_raw(self) -> RawItem {
        let owned = ManuallyDrop::new(self);
        // SAFETY: ManuallyDrop revokes rollback before moving the complete representation out.
        unsafe { ptr::read(&owned.raw) }
    }
}
impl Drop for OwnedItem {
    fn drop(&mut self) {
        // SAFETY: only Factory constructs a complete native Item with this validated paired drop.
        unsafe { (self.drop)(&raw mut self.raw) };
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Factory {
    row: OrdinaryRow,
    structural: HeaderDivider,
    #[serde(with = "item_drop_addr")]
    drop: ItemDrop,
    push: Append,
}
impl Factory {
    /// # Safety
    /// Metadata must be successful current-image discovery. Its native mapping must outlive
    /// every constructed Item. This does not construct a row or execute a native function.
    pub unsafe fn from_validated(sidebar: &Sidebar) -> Result<Self, String> {
        let row = sidebar.ordinary_row;
        let structural = sidebar.header_divider;
        let fits = |offset: usize, bytes: usize| {
            offset
                .checked_add(bytes)
                .is_some_and(|end| end <= size_of::<RawItem>())
        };
        if sidebar.item_size != size_of::<RawItem>()
            || row.bytes != size_of::<RawItem>()
            || row.alignment != align_of::<RawItem>()
            || size_of::<SharedString>() != 24
            || row.static_string_tag != 0x18
            || structural.static_string_tag != row.static_string_tag
            || structural.label_bytes != size_of::<SharedString>()
            || !structural.label_offset.is_multiple_of(8)
            || !fits(structural.label_offset, size_of::<SharedString>())
            || structural.string_drop != row.string_drop
            || ![row.id_offset, row.label_offset]
                .iter()
                .all(|&offset| offset.is_multiple_of(8) && fits(offset, 24))
            || !fits(row.callback_data_offset, 8)
            || !fits(row.callback_vtable_offset, 8)
            || !fits(row.icon_offset, 2)
            || !fits(row.selected_offset, 1)
            || !fits(row.disabled_offset, 1)
            || sidebar.item_drop == 0
        {
            return Err(
                "official sidebar Item ownership/layout disagrees with native storage".into(),
            );
        }
        // Exactly one of the source-verified Vec operations must be available.
        let push = match (sidebar.push, sidebar.grow) {
            (push, None) if push != 0 => {
                // SAFETY: legacy full push takes the Vec and one owned Item.
                Append::Push(unsafe { std::mem::transmute::<usize, Push>(push) })
            }
            (0, Some(grow)) if grow != 0 => {
                // SAFETY: the hosted renderer proves the one-argument allocator.
                Append::GrowOne(unsafe { std::mem::transmute::<usize, GrowOne>(grow) })
            }
            _ => return Err("ambiguous official sidebar append operation".into()),
        };
        // SAFETY: caller supplies the locator-validated Item drop for this loaded image.
        Ok(Self {
            row,
            structural,
            drop: unsafe { std::mem::transmute::<usize, ItemDrop>(sidebar.item_drop) },
            push,
        })
    }

    /// Build the complete section before modifying a native Vec. Failure releases all completed
    /// callbacks through native rollback. Native rows and native page discriminators are untouched.
    /// # Safety
    /// UI thread only; icons and callback owners belong to this same validated host image.
    pub unsafe fn section(
        &self,
        selected: Option<Tab>,
        icons: [u16; 6],
        mut callback: impl FnMut(Tab) -> Option<OwnedCallback>,
    ) -> Option<Section> {
        let mut items = Vec::with_capacity(crate::settings_navigation::INSERTED_ROWS);
        // SAFETY: this operation is required to run on the native UI thread.
        items.push(unsafe { self.header("Embercord Settings") });
        for (index, tab) in Tab::ALL.into_iter().enumerate() {
            let callback = callback(tab)?;
            // SAFETY: icons/callbacks have the shared current-image provenance required above.
            items.push(unsafe {
                self.row(
                    tab.id(),
                    if tab == Tab::Updater {
                        crate::update_ui::sidebar_label()
                    } else {
                        tab.label()
                    },
                    icons[index],
                    selected == Some(tab),
                    false,
                    callback,
                )
            });
        }
        // SAFETY: the shared native structural Item contract is validated at preparation.
        items.push(unsafe { self.divider() });
        Some(Section {
            items,
            push: self.push,
        })
    }

    /// # Safety
    /// Construct/drop on the native UI thread, with the validated image still mapped.
    pub unsafe fn header(&self, label: &'static str) -> OwnedItem {
        let mut raw = RawItem {
            bytes: self.structural.header_template,
        };
        // SAFETY: this header payload is a native 24-byte SharedString, not the larger
        // localized descriptor accepted by the host's convenience constructor.
        unsafe {
            raw.bytes
                .as_mut_ptr()
                .add(self.structural.label_offset)
                .cast::<SharedString>()
                .write(SharedString::from_static(label));
        }
        self.own(raw)
    }

    /// # Safety
    /// Construct/drop on the native UI thread, with the validated image still mapped.
    pub unsafe fn divider(&self) -> OwnedItem {
        self.own(RawItem {
            bytes: self.structural.divider_template,
        })
    }

    fn own(&self, raw: RawItem) -> OwnedItem {
        OwnedItem {
            raw,
            drop: self.drop,
            _ui_thread: PhantomData,
        }
    }

    /// # Safety
    /// Native UI thread only. `icon` must be a validated host icon identifier, and callback must
    /// come from this same image's published settings controller. No native page value is created.
    pub unsafe fn row(
        &self,
        id: &'static str,
        label: &'static str,
        icon: u16,
        selected: bool,
        disabled: bool,
        callback: OwnedCallback,
    ) -> OwnedItem {
        let mut raw = RawItem {
            bytes: self.row.template,
        };
        // SAFETY: static tag18 owns no allocation. Both nonoverlapping aligned 24-byte fields
        // and every None/default niche were independently proved by the native row locator.
        unsafe {
            raw.bytes
                .as_mut_ptr()
                .add(self.row.id_offset)
                .cast::<SharedString>()
                .write(SharedString::from_static(id));
            raw.bytes
                .as_mut_ptr()
                .add(self.row.label_offset)
                .cast::<SharedString>()
                .write(SharedString::from_static(label));
        }
        raw.bytes[self.row.icon_offset..self.row.icon_offset + 2]
            .copy_from_slice(&icon.to_le_bytes());
        raw.bytes[self.row.selected_offset] = u8::from(selected);
        raw.bytes[self.row.disabled_offset] = u8::from(disabled);
        // All fallible layout checks ran before this owner transfer. These fixed field writes
        // cannot allocate or invoke native code; the Item immediately takes rollback ownership.
        let callback = callback.into_raw();
        raw.bytes[self.row.callback_data_offset..self.row.callback_data_offset + 8]
            .copy_from_slice(&(callback.data as usize).to_le_bytes());
        raw.bytes[self.row.callback_vtable_offset..self.row.callback_vtable_offset + 8]
            .copy_from_slice(&(callback.vtable as usize).to_le_bytes());
        self.own(raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static DROPS: [AtomicUsize; 20] = [const { AtomicUsize::new(0) }; 20];
    fn raw(id: u8) -> RawItem {
        let mut item = RawItem { bytes: [0; 0xa8] };
        item.bytes[0] = id;
        item
    }
    unsafe extern "C" fn drop_item(item: *mut RawItem) {
        // SAFETY: this fixture stores a counter ID in each synthetic native Item.
        let id = unsafe { item.cast::<u8>().read() } as usize;
        if let Some(count) = DROPS.get(id) {
            count.fetch_add(1, Ordering::SeqCst);
        }
    }
    unsafe extern "C" fn push(vector: *mut RawVec, item: *mut RawItem) {
        // SAFETY: the fixture supplies enough initialized backing storage and one movable Item.
        unsafe {
            let vector = &mut *vector;
            vector
                .ptr
                .add(vector.len)
                .write(MaybeUninit::new(item.read()));
            vector.len += 1;
        }
    }
    fn section() -> Section {
        Section {
            push: Append::Push(push),
            items: (10..18)
                .map(|id| OwnedItem {
                    raw: raw(id),
                    drop: drop_item,
                    _ui_thread: PhantomData,
                })
                .collect(),
        }
    }
    // Inline append starts from four live native rows. Keep this check in
    // the same test as the legacy append so drop accounting stays exclusive.
    unsafe extern "C" fn grow_one(vector: *mut RawVec) {
        // SAFETY: the fixture has sixteen slots and advertises a smaller cap.
        let v = unsafe { &mut *vector };
        if v.len == v.cap && v.cap < 16 {
            v.cap += 2;
        }
    }

    unsafe extern "C" fn grow_stalls(vector: *mut RawVec) {
        // SAFETY: the first growth opens two slots. The second fails.
        let v = unsafe { &mut *vector };
        if v.cap == 4 {
            v.cap = 6;
        }
    }

    fn inline_append(grow: GrowOne, success: bool) {
        for count in &DROPS {
            count.store(0, Ordering::SeqCst);
        }
        let mut backing: [MaybeUninit<RawItem>; 16] = [const { MaybeUninit::uninit() }; 16];
        for (index, slot) in backing[..4].iter_mut().enumerate() {
            slot.write(raw(index as u8 + 1));
        }
        let mut native = RawVec {
            cap: 4,
            ptr: backing.as_mut_ptr(),
            len: 4,
        };
        let mut prepared = section();
        prepared.push = Append::GrowOne(grow);
        // SAFETY: the mock growers never advertise more than the real capacity.
        let result = unsafe { prepared.insert(&mut native, 2) };
        assert_eq!(result.is_ok(), success);
        assert_eq!(native.len, if success { 12 } else { 4 });
        let mut ids = Vec::new();
        for slot in &mut backing[..native.len] {
            // SAFETY: only the successfully published prefix is live.
            unsafe {
                ids.push(slot.assume_init_ref().bytes[0]);
                drop_item(slot.as_mut_ptr());
            }
        }
        if success {
            assert_eq!(ids, [1, 2, 10, 11, 12, 13, 14, 15, 16, 17, 3, 4]);
            assert_eq!(native.cap, 12);
        } else {
            assert_eq!(ids, [1, 2, 3, 4]);
        }
        for id in (1..5).chain(10..18) {
            assert_eq!(DROPS[id].load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn native_insertion_moves_all_owners_and_failed_insertion_rolls_back() {
        inline_append(grow_one, true);
        inline_append(grow_stalls, false);
        for count in &DROPS {
            count.store(0, Ordering::SeqCst);
        }
        let mut backing: [MaybeUninit<RawItem>; 16] = [const { MaybeUninit::uninit() }; 16];
        for (index, item) in backing[..4].iter_mut().enumerate() {
            // SAFETY: simulate foreign enum storage: only the fake discriminator is initialized;
            // inactive payload/padding must survive insertion without being read as Rust bytes.
            unsafe { item.as_mut_ptr().cast::<u8>().write(index as u8 + 1) };
        }
        let mut native = RawVec {
            cap: backing.len(),
            ptr: backing.as_mut_ptr().cast(),
            len: 4,
        };
        // SAFETY: mock push uses this exclusive, sufficiently large fixture allocation.
        let mapping = unsafe { section().insert(&mut native, 2) }.unwrap();
        assert_eq!(native.len, 12);
        assert_eq!(
            backing[..12]
                .iter()
                // SAFETY: each live slot has an initialized discriminator, including moved slots.
                .map(|item| unsafe { item.as_ptr().cast::<u8>().read() })
                .collect::<Vec<_>>(),
            [1, 2, 10, 11, 12, 13, 14, 15, 16, 17, 3, 4]
        );
        assert_eq!(mapping.native_row(2), Some(10));
        assert!(DROPS.iter().all(|count| count.load(Ordering::SeqCst) == 0));
        for item in &mut backing[..native.len] {
            // SAFETY: native ownership was transferred once, and the fixture now closes its Vec.
            unsafe { drop_item(item.as_mut_ptr()) };
        }
        for id in (1..5).chain(10..18) {
            assert_eq!(DROPS[id].load(Ordering::SeqCst), 1);
        }
        for count in &DROPS {
            count.store(0, Ordering::SeqCst);
        }
        let mut empty = RawVec {
            cap: 0,
            ptr: ptr::dangling_mut(),
            len: 0,
        };
        // SAFETY: invalid position must refuse before calling mock push or dereferencing Vec data.
        assert!(unsafe { section().insert(&mut empty, 1) }.is_err());
        assert_eq!(empty.len, 0);
        for id in 10..18 {
            assert_eq!(DROPS[id].load(Ordering::SeqCst), 1);
        }
    }
}
