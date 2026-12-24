//! Current official primary Navigation query. Uses the registered, type-checked host and
//! projects the verified Friends, home-channel and guild-channel branches.
use serde::{Deserialize, Serialize};
use crate::native_entities::RawContext;
use phoenix_hook::{
    image::Image,
    x86::{self, Line},
};
use std::{ffi::c_void, mem::MaybeUninit};

#[path = "workspace_route_primary_official/current.rs"]
mod current;

const HISTORY: &[u8] = b"\x55\x56\x57\x53\x48\x81\xec\x48\x01\x00\x00\x48\x8d\xac\x24\x80\x00\x00\x00\x48\xc7\x85\xc0\x00\x00\x00\xfe\xff";
const REGISTER: &[u8] = b"\x41\x57\x41\x56\x56\x57\x55\x53\x48\x81\xec\x28\x07\x00\x00\xe8\x7b\x65\x2a\x07\x48\x89\xc6\x48\x8d\x3d\xaa\x85\xce";
const FIRST_HOST_SLOT: usize = 0x668;

fn checked_body(image: &Image<'_>, at: usize, digest: &str, max: usize) -> Option<Vec<Line>> {
    let (begin, end) = image.function_bounds(at)?;
    let size = end.checked_sub(begin)?;
    if begin != at || size > max || !image.is_code(begin) {
        return None;
    }
    let bytes = image.read(begin, size)?;
    (embercord_core::install::sha256(bytes) == digest)
        .then(|| x86::disasm(bytes, begin, usize::MAX))
}

fn unique<T>(items: impl Iterator<Item = T>) -> Option<T> {
    let mut items = items;
    let first = items.next()?;
    items.next().is_none().then_some(first)
}

struct History {
    body: Vec<Line>,
    query: Vec<Line>,
    call: usize,
    target: usize,
}

fn history(image: &Image<'_>) -> Option<History> {
    let body = unique(image.find_bytes(HISTORY).into_iter().filter_map(|start| {
        checked_body(
            image,
            start,
            "474e06728e2155d874bd1854a13bf9c27f392d55f43403b07c0f29574b9eca2f",
            0x200,
        )
    }))?;
    let site = body.iter().find(|line| line.text.starts_with("call "))?;
    if site.len != 5 {
        return None;
    }
    let (call, target) = (site.addr, site.target?);
    let query = checked_body(
        image,
        target,
        "6d28b14f48b731f31149283ec552ba096d8016b3930077b2b7f9df7b9994ab8c",
        0x60,
    )?;
    Some(History {
        body,
        query,
        call,
        target,
    })
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
pub(super) fn history_query(image: &Image<'_>) -> Option<(usize, usize)> {
    let history = history(image)?;
    Some((history.call, history.target))
}

fn calls(body: &[Line]) -> impl Iterator<Item = usize> + '_ {
    body.iter()
        .filter(|line| line.text.starts_with("call "))
        .filter_map(|line| line.target)
}

#[repr(C, align(8))]
struct Navigation([MaybeUninit<u8>; 0x118]);
type Lookup = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type Read = unsafe extern "C" fn(*mut Navigation, *const u8, *mut RawContext) -> *mut Navigation;
type DropNavigation = unsafe extern "C" fn(*mut Navigation);
crate::fn_ptr_addr!(Lookup, lookup_addr);
crate::fn_ptr_addr!(Read, read_addr);
crate::fn_ptr_addr!(DropNavigation, drop_navigation_addr);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisteredPrimary {
    #[serde(with = "lookup_addr")]
    app_context: Lookup,
    #[serde(with = "lookup_addr")]
    workspace_host: Lookup,
    #[serde(with = "read_addr")]
    read: Read,
    #[serde(with = "drop_navigation_addr")]
    drop: DropNavigation,
}

#[derive(Serialize, Deserialize)]
enum Profile {
    Registered(RegisteredPrimary),
    Current(current::Primary),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Primary(Profile);
#[derive(Debug, Eq, PartialEq)]
pub(super) struct Selected {
    pub channel: Option<u64>,
    pub guild: Option<u64>,
}

/// Read only the payload initialized by the native discriminants. Tag 2 carries no channel;
/// tag 7 carries the effective selected channel, with a guild ID only for nested place tag 2.
/// These fields are independent of the composer that invoked the current Workspace host.
unsafe fn project(navigation: &Navigation) -> Result<Selected, String> {
    let raw = navigation.0.as_ptr().cast::<u8>();
    let guild = match unsafe { raw.cast::<u32>().read_unaligned() } {
        2 => {
            return Ok(Selected {
                channel: None,
                guild: None,
            });
        }
        7 => match unsafe { raw.add(8).cast::<u64>().read_unaligned() } {
            1 => None,
            2 => {
                let guild = unsafe { raw.add(0x10).cast::<u64>().read_unaligned() };
                if guild == 0 {
                    return Err("Official Workspace guild is unavailable".into());
                }
                Some(guild)
            }
            _ => {
                return Err(
                    "This official Workspace place has no verified channel projection".into(),
                );
            }
        },
        _ => return Err("This official Workspace route has no verified channel projection".into()),
    };
    let channel = unsafe { raw.add(0x18).cast::<u64>().read_unaligned() };
    if channel == 0 {
        return Err("Official Workspace channel is unavailable".into());
    }
    Ok(Selected {
        channel: Some(channel),
        guild,
    })
}

fn discover_registered(image: &Image<'_>) -> Option<RegisteredPrimary> {
    let history = history(image)?;
    let drop = calls(&history.body).nth(3)?;
    if !image.is_code(drop)
        || embercord_core::install::sha256(image.read(drop, 10)?)
            != "e8543b0170dc3aa8c9dfd140c098a93559658d7b4392dabf014ee090a938b69d"
    {
        return None;
    }
    let table_or_placeholder = checked_body(
        image,
        calls(&history.query).next()?,
        "45af876b3b01a5c1b19afa8bc7485faa55e4ef6209638ace0d772dc48c23e575",
        0x100,
    )?;
    let table = checked_body(
        image,
        calls(&table_or_placeholder).next()?,
        "994f8ff149cf361b1a36f5421c0cd3b6c6028e36ce74b633af18832bef87bc57",
        0x80,
    )?;
    let [app_context, workspace_host, _] = calls(&table).collect::<Vec<_>>().try_into().ok()?;
    checked_body(
        image,
        app_context,
        "16bd5d30169b6c8032c946c4e9daa19083337a825812d3773e7420daac8ba92f",
        0x80,
    )?;
    checked_body(
        image,
        workspace_host,
        "74fa9d3aae707aaeffd9d69939837ea56eea9f8ab034786992667af4a3a6bd05",
        0x80,
    )?;

    // The independently validated registration populates the same typed host table. Resolve
    // its actual first callback, so neither the placeholder nor a differently shaped callback
    // can supply the owned Navigation.
    let registration = unique(image.find_bytes(REGISTER).into_iter().filter_map(|start| {
        checked_body(
            image,
            start,
            "00f15f9864dc0953c85332a3cc9b778f49cd43bb9fbaee442973109f78de85a2",
            0x1200,
        )
    }))?;
    let read = unique(registration.windows(2).filter_map(|lines| {
        (lines[0].text.starts_with("lea rax,[") && lines[1].text == "mov [r14+668h],rax")
            .then_some(lines[0].target)
            .flatten()
    }))?;
    checked_body(
        image,
        read,
        "8600aae14b8259417632606004cff61c1087691d436a5c90657d3f2346c12834",
        0x140,
    )?;
    // SAFETY: the exact full bodies join original caller, registration, and paired drop.
    Some(unsafe {
        RegisteredPrimary {
            app_context: std::mem::transmute::<usize, Lookup>(app_context),
            workspace_host: std::mem::transmute::<usize, Lookup>(workspace_host),
            read: std::mem::transmute::<usize, Read>(read),
            drop: std::mem::transmute::<usize, DropNavigation>(drop),
        }
    })
}

pub(super) fn prepare(image: &Image<'_>) -> Result<Primary, String> {
    discover_registered(image)
        .map(Profile::Registered)
        .or_else(|| current::discover(image).map(Profile::Current))
        .map(Primary)
        .ok_or_else(|| "Official Workspace primary navigation profile changed".into())
}

impl Primary {
    /// # Safety
    /// Current typed Workspace and its live Context on the UI thread. The actual registered
    /// app/host borrows are synchronous. Nothing native escapes the call.
    pub(super) unsafe fn selected(
        &self,
        workspace: *const u8,
        context: *mut RawContext,
    ) -> Result<Selected, String> {
        match &self.0 {
            Profile::Registered(route) => unsafe { route.selected(workspace, context) },
            Profile::Current(route) => unsafe { route.selected(workspace, (*context).app) },
        }
    }
}

impl RegisteredPrimary {
    unsafe fn selected(
        &self,
        workspace: *const u8,
        context: *mut RawContext,
    ) -> Result<Selected, String> {
        let app = unsafe { (*context).app };
        let app_context = unsafe { (self.app_context)(app) };
        if app_context.is_null() {
            return Err("Official Workspace app context is unavailable".into());
        }
        let host = unsafe { (self.workspace_host)(app_context) };
        if host.is_null()
            || unsafe {
                host.cast::<u8>()
                    .add(FIRST_HOST_SLOT)
                    .cast::<usize>()
                    .read_unaligned()
            } != self.read as usize
        {
            return Err("Official Workspace host changed".into());
        }
        let mut output = Navigation([MaybeUninit::uninit(); 0x118]);
        if !std::ptr::eq(
            unsafe { (self.read)(&raw mut output, workspace, context) },
            &raw mut output,
        ) {
            return Err("Official Workspace navigation return changed".into());
        }
        let selected = unsafe { project(&output) };
        unsafe { (self.drop)(&raw mut output) };
        selected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed current file"]
    fn signed_current_primary_navigation_reader() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        assert!(discover_registered(file.image()).is_none());
        current::discover(file.image()).expect("current primary navigation reader changed");
    }

    #[test]
    fn primary_navigation_projects_only_initialized_channel_and_place_fields() {
        let mut value = Navigation([MaybeUninit::uninit(); 0x118]);
        let raw = value.0.as_mut_ptr().cast::<u8>();
        unsafe { raw.cast::<u32>().write_unaligned(2) };
        assert_eq!(
            unsafe { project(&value) }.unwrap(),
            Selected {
                channel: None,
                guild: None,
            }
        );
        unsafe {
            raw.cast::<u32>().write_unaligned(7);
            raw.add(8).cast::<u64>().write_unaligned(0);
        }
        assert!(unsafe { project(&value) }.is_err());
        unsafe { raw.add(8).cast::<u64>().write_unaligned(1) };
        unsafe { raw.add(0x18).cast::<u64>().write_unaligned(101) };
        assert_eq!(
            unsafe { project(&value) }.unwrap(),
            Selected {
                channel: Some(101),
                guild: None,
            }
        );
        unsafe { raw.add(8).cast::<u64>().write_unaligned(2) };
        unsafe { raw.add(0x10).cast::<u64>().write_unaligned(0) };
        assert!(unsafe { project(&value) }.is_err());
        unsafe { raw.add(0x10).cast::<u64>().write_unaligned(102) };
        assert_eq!(
            unsafe { project(&value) }.unwrap(),
            Selected {
                channel: Some(101),
                guild: Some(102),
            }
        );
    }
}

