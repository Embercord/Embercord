//! Validate live native call targets, including executable loader mappings outside PE sections.
use std::{ffi::c_void, mem::MaybeUninit};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, VirtualQuery,
};

/// A point-in-time mapping check, not an ABI or ownership proof. Callers must separately prove
/// the pointer's native source, signature, lifetime and exclusion of concurrent slot writers.
pub(crate) fn executable_pointer(pointer: usize) -> bool {
    if pointer == 0 {
        return false;
    }
    let mut information = MaybeUninit::<MEMORY_BASIC_INFORMATION>::uninit();
    // SAFETY: VirtualQuery inspects the current process mapping without dereferencing the target.
    let queried = unsafe {
        VirtualQuery(
            pointer as *const c_void,
            information.as_mut_ptr(),
            size_of_val(&information),
        )
    };
    if queried != size_of_val(&information) {
        return false;
    }
    // SAFETY: VirtualQuery returned the complete native structure.
    let information = unsafe { information.assume_init() };
    information.State == MEM_COMMIT
        && information.Protect & PAGE_GUARD == 0
        && matches!(
            information.Protect & 0xff,
            PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
        )
        && (information.BaseAddress as usize)
            .checked_add(information.RegionSize)
            .is_some_and(|end| (information.BaseAddress as usize..end).contains(&pointer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Memory::{
        MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualProtect,
    };

    #[test]
    fn executable_loader_mapping_need_not_belong_to_a_pe_section() {
        assert!(!executable_pointer(0));
        // An owned mapping reproduces the non-PE target rejected by the old module-only check.
        // No instructions are written or executed, and the mapping is released on every path.
        let allocation = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                4096,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
        };
        assert!(!allocation.is_null());
        struct Allocation(*mut c_void);
        impl Drop for Allocation {
            fn drop(&mut self) {
                unsafe { VirtualFree(self.0, 0, MEM_RELEASE) };
            }
        }
        let allocation = Allocation(allocation);
        assert!(!executable_pointer(allocation.0 as usize));
        let mut old = 0;
        assert_ne!(
            unsafe { VirtualProtect(allocation.0, 4096, PAGE_EXECUTE_READ, &raw mut old) },
            0
        );
        assert!(executable_pointer(allocation.0 as usize));
        assert_ne!(
            unsafe {
                VirtualProtect(
                    allocation.0,
                    4096,
                    PAGE_EXECUTE_READ | PAGE_GUARD,
                    &raw mut old,
                )
            },
            0
        );
        assert!(!executable_pointer(allocation.0 as usize));
    }
}
