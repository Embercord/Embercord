//! Return shareable pages read during the suspended official host's startup.
use phoenix_hook::image::Image;
#[cfg(feature = "native-development-hooks")]
use serde_json::{Value, json};
#[cfg(feature = "native-development-hooks")]
use std::sync::OnceLock;
use std::{borrow::Cow, ffi::c_void, mem::size_of_val, ops::Range};
use windows_sys::Win32::{
    Foundation::{ERROR_NOT_LOCKED, GetLastError},
    System::{
        Memory::{PAGE_EXECUTE_READ, PAGE_READONLY, VirtualUnlock},
        ProcessStatus::{K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION},
        SystemInformation::{GetSystemInfo, SYSTEM_INFO},
        Threading::GetCurrentProcess,
    },
};

const VALID: usize = 1;
const SHAREABLE: usize = 1 << 15;
const LOCKED: usize = 1 << 22;
const LARGE_PAGE: usize = 1 << 23;
const BAD: usize = 1 << 31;
const MAX_PAGES: usize = 256 * 1024;
#[cfg(feature = "native-development-hooks")]
static REPORT: OnceLock<Value> = OnceLock::new();

pub(crate) struct Snapshot {
    release: bool,
    page_size: usize,
    pages: Vec<PSAPI_WORKING_SET_EX_INFORMATION>,
    before: Vec<bool>,
}

fn flags(page: &PSAPI_WORKING_SET_EX_INFORMATION) -> usize {
    // SAFETY: Flags is the integer representation of this bitfield union.
    unsafe { page.VirtualAttributes.Flags }
}

fn query(pages: &mut [PSAPI_WORKING_SET_EX_INFORMATION]) -> Option<()> {
    let bytes = u32::try_from(size_of_val(pages)).ok()?;
    // SAFETY: the initialized array is writable for exactly bytes bytes. The process is self.
    (unsafe { K32QueryWorkingSetEx(GetCurrentProcess(), pages.as_mut_ptr().cast(), bytes) } != 0)
        .then_some(())
}

#[cfg(feature = "native-development-hooks")]
fn resident(pages: &[PSAPI_WORKING_SET_EX_INFORMATION]) -> usize {
    pages.iter().filter(|page| flags(page) & VALID != 0).count()
}

fn discardable(was_resident: bool, attributes: usize) -> bool {
    let protection = ((attributes >> 4) & 0x7ff) as u32;
    !was_resident
        && attributes & (VALID | SHAREABLE) == (VALID | SHAREABLE)
        && attributes & (LOCKED | LARGE_PAGE | BAD) == 0
        && matches!(protection, PAGE_READONLY | PAGE_EXECUTE_READ)
}

pub(crate) fn capture(image: &Image<'static>, official_trial: bool) -> Option<Snapshot> {
    let observe_only = cfg!(feature = "native-development-hooks")
        && official_trial
        && std::env::var_os("EMBERCORD_OFFICIAL_STARTUP_PAGE_POLICY")
            .is_some_and(|value| value == "observe");
    let mut system = SYSTEM_INFO::default();
    // SAFETY: system is a writable SYSTEM_INFO.
    unsafe { GetSystemInfo(&mut system) };
    let page_size = system.dwPageSize as usize;
    if !page_size.is_power_of_two() {
        return None;
    }

    let mut pages = Vec::new();
    for section in image.segments.iter().filter(|section| !section.writable) {
        if !matches!(&section.bytes, Cow::Borrowed(bytes) if bytes.as_ptr() as usize == section.addr)
        {
            return None;
        }
        let start = section.addr.checked_add(page_size - 1)? & !(page_size - 1);
        let end = section.addr.checked_add(section.bytes.len())? & !(page_size - 1);
        let count = end.saturating_sub(start) / page_size;
        if pages.len().checked_add(count)? > MAX_PAGES {
            return None;
        }
        pages.try_reserve(count).ok()?;
        pages.extend((start..end).step_by(page_size).map(|address| {
            PSAPI_WORKING_SET_EX_INFORMATION {
                VirtualAddress: address as *mut c_void,
                ..Default::default()
            }
        }));
    }
    if pages.is_empty() {
        return None;
    }
    pages.sort_unstable_by_key(|page| page.VirtualAddress as usize);
    pages.dedup_by_key(|page| page.VirtualAddress as usize);
    query(&mut pages)?;
    let before = pages.iter().map(|page| flags(page) & VALID != 0).collect();
    Some(Snapshot {
        release: !observe_only,
        page_size,
        pages,
        before,
    })
}

impl Snapshot {
    pub(crate) fn finish(mut self) {
        if query(&mut self.pages).is_none() {
            return;
        }
        #[cfg(feature = "native-development-hooks")]
        let after_startup = resident(&self.pages);
        let mut ranges: Vec<Range<usize>> = Vec::new();
        for (page, was_resident) in self.pages.iter().zip(&self.before) {
            if !discardable(*was_resident, flags(page)) {
                continue;
            }
            let address = page.VirtualAddress as usize;
            let end = address + self.page_size;
            if let Some(range) = ranges.last_mut()
                && range.end == address
            {
                range.end = end;
            } else {
                ranges.push(address..end);
            }
        }
        #[cfg(feature = "native-development-hooks")]
        let eligible: usize = ranges
            .iter()
            .map(|range| range.len() / self.page_size)
            .sum();
        let mut unexpected_errors = 0;
        if self.release {
            for range in ranges {
                // SAFETY: pre-entry initialization is still in the loader transaction. Every
                // selected page is an unlocked, shareable page of the live read-only image.
                // For such pages Windows evicts residency and reports ERROR_NOT_LOCKED.
                let result =
                    unsafe { VirtualUnlock(range.start as *const c_void, range.end - range.start) };
                if result != 0 || unsafe { GetLastError() } != ERROR_NOT_LOCKED {
                    unexpected_errors += 1;
                }
            }
        }
        if unexpected_errors != 0 {
            log::debug!("Could not release {unexpected_errors} read-only startup page ranges.");
        }
        #[cfg(feature = "native-development-hooks")]
        {
            let after_release = query(&mut self.pages).map(|()| resident(&self.pages));
            let _ = REPORT.set(json!({
                "release_requested": self.release,
                "page_bytes": self.page_size,
                "checked_pages": self.pages.len(),
                "resident_before_startup": self.before.iter().filter(|&&value| value).count(),
                "resident_after_startup": after_startup,
                "new_unlocked_shareable_pages": eligible,
                "resident_after_release": after_release,
                "unexpected_release_results": unexpected_errors,
            }));
        }
    }
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn report() -> Option<&'static Value> {
    REPORT.get()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_preserves_resident_locked_private_and_writable_pages() {
        let read = VALID | SHAREABLE | ((PAGE_EXECUTE_READ as usize) << 4);
        assert!(discardable(false, read));
        assert!(!discardable(true, read));
        assert!(!discardable(false, read | LOCKED));
        assert!(!discardable(false, read | LARGE_PAGE));
        assert!(!discardable(false, read | BAD));
        assert!(!discardable(false, read & !SHAREABLE));
        let writable = VALID
            | SHAREABLE
            | ((windows_sys::Win32::System::Memory::PAGE_READWRITE as usize) << 4);
        assert!(!discardable(false, writable));
    }
}
