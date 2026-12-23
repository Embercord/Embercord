//! Shared native GPUI Entity/Context ownership. Function pairs come from validated host locators.
//! Raw FFI representations never drop themselves; owned guards are non-Copy and stay on the UI thread.
use std::{ffi::c_void, marker::PhantomData, rc::Rc};

/// Borrow-only FFI view. Copying these bytes does not retain or release a native Entity.
#[repr(C, align(8))]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct RawEntity {
    pub lo: u32,
    pub hi: u32,
    pub rest: [u64; 3],
}
#[repr(C, align(8))]
pub struct RawContext {
    pub app: *mut c_void,
    pub weak: RawEntity,
}
pub type Downgrade = unsafe extern "C" fn(*mut RawEntity, *const RawEntity) -> *mut RawEntity;
pub type WeakDrop = unsafe extern "C" fn(*mut c_void);

/// One retained native WeakEntity inside a Context. The guard cannot be copied or sent to a worker.
pub struct WeakContext {
    raw: RawContext,
    drop: WeakDrop,
    weak_pointer: usize,
    _ui_thread: PhantomData<Rc<()>>,
}
// Both sides retain their native maps, so allocation addresses cannot be recycled while
// compared. Include the full generation, slot and type words; a Self pointer is insufficient.
impl PartialEq for WeakContext {
    fn eq(&self, other: &Self) -> bool {
        self.raw.weak == other.raw.weak
    }
}
impl Eq for WeakContext {}
impl std::borrow::Borrow<RawEntity> for WeakContext {
    fn borrow(&self) -> &RawEntity {
        &self.raw.weak
    }
}
impl WeakContext {
    /// # Safety
    /// Must run on the native UI thread with live App/Entity. Downgrade, weak-pointer offset and
    /// drop must be the locator-validated pair for that Entity layout. Entity remains live here.
    pub unsafe fn new(
        entity: &RawEntity,
        app: *mut c_void,
        downgrade: Downgrade,
        drop: WeakDrop,
        weak_pointer: usize,
    ) -> Option<Self> {
        if app.is_null()
            || !weak_pointer.is_multiple_of(align_of::<usize>())
            || weak_pointer.checked_add(size_of::<usize>())? > size_of::<RawEntity>()
        {
            return None;
        }
        let mut raw = RawContext {
            app,
            weak: RawEntity::default(),
        };
        // SAFETY: caller provides the proven retaining constructor for this live Entity.
        unsafe { downgrade(&raw mut raw.weak, entity) };
        Some(Self {
            raw,
            drop,
            weak_pointer,
            _ui_thread: PhantomData,
        })
    }
    pub fn as_mut_ptr(&mut self) -> *mut RawContext {
        &raw mut self.raw
    }
    /// Borrow the retained WeakEntity identity only while this UI-thread guard lives.
    pub fn entity(&self) -> &RawEntity {
        &self.raw.weak
    }
}
impl Drop for WeakContext {
    fn drop(&mut self) {
        // SAFETY: new retained exactly one native WeakEntity. The guard moves but never clones it;
        // native weak drop consumes its owner slot once, including during Rust unwinding.
        unsafe {
            (self.drop)(
                (&raw mut self.raw.weak)
                    .cast::<u8>()
                    .add(self.weak_pointer)
                    .cast(),
            )
        };
    }
}

pub type Upgrade = unsafe extern "C" fn(*mut RawEntity, *const c_void) -> *mut RawEntity;
pub type StrongDrop = unsafe extern "C" fn(*mut RawEntity);

/// serde has no fn-pointer impls and the orphan rule blocks them here, so a
/// callback field stores its image address as u64 and transmutes back. The
/// stored address is only valid while the same loaded image lives.
#[macro_export]
macro_rules! fn_ptr_addr {
    ($ty:ty, $mod:ident) => {
        mod $mod {
            #[allow(unused_imports)]
            use super::*;
            use serde::{Deserialize, Deserializer, Serializer};

            pub fn serialize<S: Serializer>(value: &$ty, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_u64(*value as u64)
            }

            pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<$ty, D::Error> {
                let address = u64::deserialize(deserializer)?;
                Ok(unsafe { std::mem::transmute::<usize, $ty>(address as usize) })
            }
        }
    };
}

/// Same address transport for an `Option<$ty>` field.
#[macro_export]
macro_rules! fn_ptr_opt_addr {
    ($ty:ty, $mod:ident) => {
        mod $mod {
            #[allow(unused_imports)]
            use super::*;
            use serde::{Deserialize, Deserializer, Serializer};

            pub fn serialize<S: Serializer>(value: &Option<$ty>, serializer: S) -> Result<S::Ok, S::Error> {
                match value {
                    Some(callback) => serializer.serialize_u64(*callback as u64),
                    None => serializer.serialize_none(),
                }
            }

            pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<$ty>, D::Error> {
                let address = Option::<u64>::deserialize(deserializer)?;
                Ok(address.map(|stored| unsafe { std::mem::transmute::<usize, $ty>(stored as usize) }))
            }
        }
    };
}
pub struct OwnedStrong {
    raw: RawEntity,
    drop: StrongDrop,
    _ui_thread: PhantomData<Rc<()>>,
}
impl OwnedStrong {
    /// Take one already retained native Entity from a validated owning factory.
    /// # Safety
    /// `raw` must own exactly one strong reference on the UI thread; its bytes must never be
    /// dropped again by the caller. `drop` must be this factory Entity's validated paired drop.
    /// A zero-lo None value owns no Entity and is returned as None without calling drop.
    pub unsafe fn from_raw(raw: RawEntity, drop: StrongDrop) -> Option<Self> {
        if raw.lo == 0 {
            return None;
        }
        Some(Self {
            raw,
            drop,
            _ui_thread: PhantomData,
        })
    }
    /// Transfer this guard's one strong reference to native owning storage without dropping it.
    pub fn into_raw(self) -> RawEntity {
        let owned = std::mem::ManuallyDrop::new(self);
        owned.raw
    }
    /// # Safety
    /// Source must be a live native WeakEntity on the UI thread; functions are its validated
    /// upgrade/strong-drop pair. The native Option<Entity> None niche must be lo=0.
    pub unsafe fn upgrade(
        source: *const c_void,
        upgrade: Upgrade,
        drop: StrongDrop,
    ) -> Option<Self> {
        if source.is_null() {
            return None;
        }
        let mut raw = RawEntity::default();
        // SAFETY: paired native upgrade initializes an owned Some(Entity) or the proven None niche.
        unsafe { upgrade(&raw mut raw, source) };
        if raw.lo == 0 {
            return None;
        }
        Some(Self {
            raw,
            drop,
            _ui_thread: PhantomData,
        })
    }
    pub fn as_raw(&self) -> &RawEntity {
        &self.raw
    }
}
impl Drop for OwnedStrong {
    fn drop(&mut self) {
        // SAFETY: successful upgrade retained exactly one strong Entity; this guard cannot clone.
        unsafe { (self.drop)(&raw mut self.raw) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    struct Counts {
        retained: Cell<usize>,
        dropped: Cell<usize>,
    }
    impl Counts {
        fn raw(&self, lo: u32) -> RawEntity {
            RawEntity {
                lo,
                hi: 1,
                rest: [self as *const Self as u64, 0, 0],
            }
        }
    }
    unsafe extern "C" fn downgrade(
        out: *mut RawEntity,
        entity: *const RawEntity,
    ) -> *mut RawEntity {
        // SAFETY: tests pass one live stack-owned synthetic ABI counter through the raw owner slot.
        unsafe {
            let raw = *entity;
            let counts = &*(raw.rest[0] as *const Counts);
            counts.retained.set(counts.retained.get() + 1);
            out.write(raw)
        };
        out
    }
    unsafe extern "C" fn weak_drop(owner: *mut c_void) {
        // SAFETY: the guard must forward exactly the owner slot initialized by synthetic downgrade.
        unsafe {
            let counts = &*((*owner.cast::<u64>()) as *const Counts);
            counts.dropped.set(counts.dropped.get() + 1)
        };
    }
    #[test]
    fn retained_identity_includes_generation_and_map_and_releases_each_owner() {
        let a = Counts {
            retained: Cell::new(0),
            dropped: Cell::new(0),
        };
        let b = Counts {
            retained: Cell::new(0),
            dropped: Cell::new(0),
        };
        let make = |entity: RawEntity| unsafe {
            WeakContext::new(
                &entity,
                std::ptr::dangling_mut::<u8>().cast(),
                downgrade,
                weak_drop,
                8,
            )
            .unwrap()
        };
        let first = make(a.raw(7));
        let same = make(a.raw(7));
        let mut next = a.raw(7);
        next.lo += 1;
        let next = make(next);
        let other_map = make(b.raw(7));
        assert!(first == same);
        assert!(first != next);
        assert!(first != other_map);
        drop((first, same, next, other_map));
        assert_eq!((a.retained.get(), a.dropped.get()), (3, 3));
        assert_eq!((b.retained.get(), b.dropped.get()), (1, 1));
    }
    #[test]
    fn weak_context_releases_once_after_move_and_unwind() {
        let counts = Counts {
            retained: Cell::new(0),
            dropped: Cell::new(0),
        };
        assert_eq!(size_of::<RawEntity>(), 32);
        assert_eq!(size_of::<RawContext>(), 40);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let entity = counts.raw(1);
            // SAFETY: test-local paired callbacks model only native retaining/releasing ownership.
            let guard = unsafe {
                WeakContext::new(
                    &entity,
                    (&raw const counts).cast_mut().cast(),
                    downgrade,
                    weak_drop,
                    8,
                )
            }
            .unwrap();
            let _moved = guard;
            panic!("simulated Rust callback failure");
        }));
        assert!(result.is_err());
        assert_eq!(counts.retained.get(), 1);
        assert_eq!(counts.dropped.get(), 1);
    }
    #[test]
    fn invalid_context_layout_never_retains() {
        let counts = Counts {
            retained: Cell::new(0),
            dropped: Cell::new(0),
        };
        let raw = counts.raw(1);
        for offset in [1, 32, usize::MAX] {
            // SAFETY: test callbacks receive live synthetic data; invalid layouts must be rejected.
            assert!(
                unsafe {
                    WeakContext::new(
                        &raw,
                        (&raw const counts).cast_mut().cast(),
                        downgrade,
                        weak_drop,
                        offset,
                    )
                }
                .is_none()
            );
        }
        assert_eq!(counts.retained.get(), 0);
        assert_eq!(counts.dropped.get(), 0);
    }
    #[test]
    fn expired_upgrade_does_not_release_an_unowned_entity() {
        unsafe extern "C" fn upgrade(out: *mut RawEntity, source: *const c_void) -> *mut RawEntity {
            // SAFETY: test source is a valid synthetic RawEntity; lo=0 models the native None niche.
            unsafe { out.write(*source.cast::<RawEntity>()) };
            out
        }
        unsafe extern "C" fn drop(entity: *mut RawEntity) {
            // SAFETY: paired successful ownership would release this exact initialized owner slot.
            unsafe { weak_drop((&raw mut (*entity).rest[0]).cast()) };
        }
        let counts = Counts {
            retained: Cell::new(0),
            dropped: Cell::new(0),
        };
        let none = counts.raw(0);
        // SAFETY: all pointers/functions are paired synthetic ABI inputs, without native calls.
        assert!(unsafe { OwnedStrong::upgrade((&raw const none).cast(), upgrade, drop) }.is_none());
        assert_eq!(counts.dropped.get(), 0);
        let some = counts.raw(1);
        let guard =
            unsafe { OwnedStrong::upgrade((&raw const some).cast(), upgrade, drop) }.unwrap();
        std::mem::drop(guard);
        assert_eq!(counts.dropped.get(), 1);
    }
}
