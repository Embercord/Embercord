use serde::{Deserialize, Serialize};
use super::keyboard::{NavigationRequest, project_order, request};
use crate::{native_layout_read as native, reference_scan::ReferenceScan};
use phoenix_hook::{image::Image, x86};
use std::{cell::Cell, collections::BTreeSet, sync::OnceLock};

const UNREAD: usize = 0x169;
const PRIVATE_IDS: usize = 0x4b;
const DM_SCOPE: usize = 1;
const KEYBINDS_PATH: &[u8] = br"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-workspace/src\nav\keybinds.rs";
const PROLOGUE: &[u8] =
    b"\x55\x41\x57\x41\x56\x41\x55\x41\x54\x56\x57\x53\x48\x81\xec\xc8\x02\x00\x00";

type Select = unsafe extern "C" fn(usize, usize, usize, usize, usize, usize, u8, i32) -> usize;
type ReadIds = unsafe extern "C" fn(*mut OwnedIds, usize) -> usize;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Unread {
    select: (usize, usize),
    ids: (usize, usize),
}

fn keybind_source(scan: &ReferenceScan<'_, '_>, start: usize, offset: usize) -> Option<()> {
    let instruction = start.checked_add(offset)?;
    let location = x86::disasm(scan.read(instruction, 7)?, instruction, 1)
        .first()?
        .target?;
    let path = usize::from_le_bytes(scan.read(location, 8)?.try_into().ok()?);
    (scan.read(path, KEYBINDS_PATH.len())? == KEYBINDS_PATH).then_some(())
}

/// Exact bodies per Phoenix build, in the keyboard locator's `BUILDS` order.
/// 2.0.102170 keeps every 101989 size, call offset and direction immediate.
struct Profile {
    owner: &'static str,
    schedule: &'static str,
    previous: &'static str,
    next: &'static str,
    select: &'static str,
    search: &'static str,
    candidates: &'static str,
    ids: &'static str,
    consume: &'static str,
}

const BUILDS: [Profile; 2] = [
    // 2.0.101989
    Profile {
        owner: "caedef7eba9d4b7154bab189db8976a31ee9f1f8f07b04632316c957e23c10ca",
        schedule: "94742c22e4f2fbd3c3ccf988beadb561af524e1851f2e26cbe5661326388c794",
        previous: "8ef60e8172aad56d65ba4e1614330752b6dc389f93bb4e5a272d81ff577b3c4b",
        next: "f4f5ed7f09e600422f1dcb0faa89118075fa59c2298116da989fdf865241738f",
        select: "1e672eb2c98599a4f15bdc27a2f98ea3ad3790baa6ff1a4b0b4ed772b189ab0b",
        search: "0d495f12ea98f5b02193d5fb44311ea3f8f97dba530cc5e1e20129ce6511a195",
        candidates: "073882c52ab11be58cca2d25c76537889a0e12c985b15eec9ef5cc2409bc84c9",
        ids: "9b8016a282f23fbd6e4ff0fb677bb16ccb10bfd30de92b6a9ec3acebfe981e99",
        consume: "00155dc91f739dd31a7ff69ec988d4b83aa2462d86a95d571384b7c91e1f2b19",
    },
    // 2.0.102170
    Profile {
        owner: "739be427addd5871cf23665bbc69e7cb5984f3122b5815c19d83a20adbdd0fd5",
        schedule: "5528d3896285bcb97e8fc6849d26d66bccbed8ea9b1b1f77fd53be9e09a68589",
        previous: "b2f70c6a242291078fce26802ae1ec38c5fe0aecc04f11908a003d776352d1e4",
        next: "56b13ce087ebcff1219cc183fc49f15bf0d63011bed49bd2b9e768adb2275718",
        select: "9406dc179a753859c4d9bd9d8a450233019d21a67d8dd387de841f4837114387",
        search: "b403ada8a84d845fef47a21240af4b2cb09a75c5c20dbeb3f7b87bfbeb2dbccd",
        candidates: "a92ec5aaf1eb8a2893e9de7fed07c4e69b1656d28873f80d37464bc6a672e565",
        ids: "2bd464bae9cab30a1dac707eba10b4b0aa614424fefe7ac213dc42bb1a69f12a",
        consume: "3e55955aa29a6c5d76e3cb7b581cc25668ed3523f21d31323dbdcbe43cf06ee9",
    },
];

impl Unread {
    /// `build` is the profile index the keyboard locator already selected.
    pub(super) fn prepare(scan: &ReferenceScan<'_, '_>, build: usize) -> Option<Self> {
        let profile = BUILDS.get(build)?;
        let owners = scan
            .find_bytes_iter(PROLOGUE)
            .filter(|&start| {
                native::pinned(scan, start, 751, profile.owner).is_some()
                    && keybind_source(scan, start, 0x1bf).is_some()
            })
            .collect::<BTreeSet<_>>();
        if owners.len() != 1 {
            return None;
        }
        let owner = *owners.first()?;
        // The keybind executor is also invoked by its debounced task. Both immediate unread
        // directions reach this executor with mentions cleared and the original signed step.
        let schedule = scan
            .code_refs(owner..owner + 1)
            .into_iter()
            .map(|r| r.function)
            .find(|&start| native::pinned(scan, start, 722, profile.schedule).is_some())?;
        let directions = scan
            .code_refs(schedule..schedule + 1)
            .into_iter()
            .map(|r| r.function)
            .filter(|&start| native::call(scan, start, 0x87) == Some(schedule))
            .filter_map(|start| {
                let code = scan.read(start + 0x7c, 8)?;
                native::pinned(
                    scan,
                    start,
                    195,
                    match code {
                        [0x31, 0xd2, 0x41, 0xb8, 0xff, 0xff, 0xff, 0xff] => profile.previous,
                        [0x31, 0xd2, 0x41, 0xb8, 1, 0, 0, 0] => profile.next,
                        _ => return None,
                    },
                )?;
                Some(code[4])
            })
            .collect::<BTreeSet<_>>();
        if directions != BTreeSet::from([1, 255]) {
            return None;
        }
        let select = native::pinned_call(scan, owner, UNREAD, 222, profile.select)?;
        let search = native::pinned_call(scan, select, 0xb8, 1271, profile.search)?;
        let candidates = native::pinned_call(scan, search, 0xf7, 386, profile.candidates)?;
        // This call is only in the native DM route arm. The producer owns its plain IDs and
        // the next call consumes them into a candidate vector before the unread search.
        let ids = native::pinned_call(scan, candidates, PRIVATE_IDS, 257, profile.ids)?;
        native::pinned_call(scan, candidates, 0x7a, 379, profile.consume)?;
        Some(Self {
            select: (owner + UNREAD, select),
            ids: (candidates + PRIVATE_IDS, ids),
        })
    }

    /// SAFETY: Attach only during suspended startup with this exact live UI image.
    pub(super) unsafe fn attach(self, image: &Image<'static>) -> Result<(), String> {
        let error = "PinDMs private unread mapping changed";
        for (site, target) in [self.select, self.ids] {
            if image
                .read(site, 5)
                .and_then(|code| x86::call_target(image, code, site))
                != Some((5, target))
            {
                return Err(error.into());
            }
        }
        // SAFETY: The pinned callers and callees establish both Win64 signatures.
        let (select, ids) = unsafe {
            (
                std::mem::transmute::<usize, Select>(self.select.1),
                std::mem::transmute::<usize, ReadIds>(self.ids.1),
            )
        };
        UNREAD_BINDINGS
            .set(Bindings { select, ids })
            .map_err(|_| error)?;
        // SAFETY: The caller holds the suspended startup lease for both validated calls.
        unsafe {
            image
                .hook_call(self.ids.0, &[], private_ids as *const () as usize)
                .map_err(|err| err.to_string())?;
            image
                .hook_call(
                    self.select.0,
                    &[],
                    embercord_pin_dms_unread as *const () as usize,
                )
                .map_err(|err| err.to_string())?;
        }
        Ok(())
    }
}

struct Bindings {
    select: Select,
    ids: ReadIds,
}

static UNREAD_BINDINGS: OnceLock<Bindings> = OnceLock::new();

thread_local! {
    static INITIAL_DM_READ: Cell<Option<NavigationRequest>> = const { Cell::new(None) };
}

struct RestoreRequest(Option<NavigationRequest>);

impl Drop for RestoreRequest {
    fn drop(&mut self) {
        let _ = INITIAL_DM_READ.try_with(|current| current.set(self.0));
    }
}

// The pinned workspace caller holds Workspace in RBX and its app context in RDI.
// This bridge forwards the four existing stack arguments and appends the two witnesses.
core::arch::global_asm!(r#"
    .text
    .p2align 4
    .globl embercord_pin_dms_unread
    .seh_proc embercord_pin_dms_unread
embercord_pin_dms_unread:
    sub rsp, 0x58
    .seh_stackalloc 0x58
    .seh_endprologue
    mov rax, [rsp + 0x80]
    mov [rsp + 0x20], rax
    mov rax, [rsp + 0x88]
    mov [rsp + 0x28], rax
    mov rax, [rsp + 0x90]
    mov [rsp + 0x30], rax
    mov rax, [rsp + 0x98]
    mov [rsp + 0x38], rax
    mov [rsp + 0x40], rbx
    mov [rsp + 0x48], rdi
    call {select}
    add rsp, 0x58
    ret
    .seh_endproc
"#, select = sym select_unread);

unsafe extern "C" {
    fn embercord_pin_dms_unread();
}

unsafe extern "C" fn select_unread(
    out: usize,
    read_context: usize,
    scope: usize,
    scope_data: usize,
    primary: usize,
    channel: usize,
    mentions: u8,
    delta: i32,
    workspace: usize,
    context: usize,
) -> usize {
    let bindings = UNREAD_BINDINGS
        .get()
        .expect("PinDMs unread published before attachment");
    let projected = if scope == DM_SCOPE && mentions == 0 && matches!(delta, -1 | 1) {
        request(workspace, context)
    } else {
        None
    };
    let _scope = INITIAL_DM_READ
        .try_with(|current| RestoreRequest(current.replace(projected)))
        .ok();
    // SAFETY: Every native argument remains unchanged. The appended witnesses are local only.
    unsafe {
        (bindings.select)(
            out,
            read_context,
            scope,
            scope_data,
            primary,
            channel,
            mentions,
            delta,
        )
    }
}

#[repr(C)]
struct OwnedIds {
    capacity: usize,
    ids: *mut u64,
    len: usize,
}

unsafe extern "C" fn private_ids(out: *mut OwnedIds, read_context: usize) -> usize {
    let bindings = UNREAD_BINDINGS
        .get()
        .expect("PinDMs unread published before attachment");
    // SAFETY: The native call site supplies the original writable result slot and read context.
    let result = unsafe { (bindings.ids)(out, read_context) };
    if let Some(request) = INITIAL_DM_READ.try_with(Cell::take).ok().flatten()
        && !out.is_null()
        && result == out as usize
    {
        // SAFETY: The producer initialized an exclusive owned Vec<u64> in the caller's slot.
        let native = unsafe { &mut *out };
        if native.len <= native.capacity
            && let Some(projected) = project_order(request, native.ids, native.len)
        {
            // SAFETY: project_order only returns a unique subset of the initialized IDs. The
            // destination has enough space, the replacement is a disjoint owned buffer, and
            // the unchanged native capacity still governs deallocation.
            unsafe {
                native
                    .ids
                    .copy_from_nonoverlapping(projected.as_ptr().cast(), projected.len())
            };
            native.len = projected.len();
        }
    }
    result
}
