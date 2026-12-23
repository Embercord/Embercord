//! Opt-in observation of the native Workspace history's primary navigation query.
//! The history caller retains and drops the native result. Only active variant facts are saved.
use serde::{Deserialize, Serialize};
use phoenix_hook::{image::Image, x86};
use std::{
    ffi::c_void,
    sync::{Mutex, OnceLock},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    call: usize,
    target: usize,
}

pub(crate) fn prepare(image: &Image<'_>) -> Result<Option<Prepared>, String> {
    if !std::env::var_os("EMBERCORD_WORKSPACE_NAVIGATION_DIAGNOSTICS")
        .is_some_and(|flag| flag == "1")
    {
        return Ok(None);
    }
    super::primary_official::history_query(image)
        .map(|(call, target)| Some(Prepared { call, target }))
        .ok_or_else(|| "Workspace history diagnostic preparation refused".into())
}

type Read = unsafe extern "C" fn(*mut u8, *mut c_void, *mut c_void) -> *mut u8;
static ORIGINAL: OnceLock<Read> = OnceLock::new();
#[derive(Clone, Copy, PartialEq, Eq)]
struct Fact {
    variant: u32,
    place_variant: Option<u64>,
    guild_present: Option<bool>,
    channel_present: Option<bool>,
}
static OBSERVED: Mutex<Vec<Fact>> = Mutex::new(Vec::new());

fn write(facts: &[Fact]) {
    if let Ok(directory) = embercord_core::data_directory() {
        let facts = facts
            .iter()
            .map(|fact| {
                serde_json::json!({
                    "variant": fact.variant,
                    "place_variant": fact.place_variant,
                    "guild_present": fact.guild_present,
                    "channel_present": fact.channel_present,
                })
            })
            .collect::<Vec<_>>();
        let json = serde_json::json!({"attached": true, "facts": facts});
        let _ = std::fs::write(
            directory.join("workspace-navigation-diagnostics.json"),
            json.to_string(),
        );
    }
}

unsafe extern "C" fn observe(
    out: *mut u8,
    workspace: *mut c_void,
    context: *mut c_void,
) -> *mut u8 {
    // SAFETY: this exact native call site supplies owned output and the original UI borrows.
    let result = unsafe { (ORIGINAL.get().unwrap())(out, workspace, context) };
    if out.is_null() || result != out {
        return result;
    }
    let _ = std::panic::catch_unwind(|| {
        let Ok(mut facts) = OBSERVED.try_lock() else {
            return;
        };
        if facts.len() >= 8 {
            return;
        }
        // The native route consumes the nested place and channel only for Navigation tag 7.
        // Place tag 2 alone owns the optional word at +0x10. Save only discriminator/presence.
        let variant = unsafe { out.cast::<u32>().read_unaligned() };
        let place_variant =
            (variant == 7).then(|| unsafe { out.add(8).cast::<u64>().read_unaligned() });
        let guild_present = (place_variant == Some(2))
            .then(|| unsafe { out.add(0x10).cast::<u64>().read_unaligned() != 0 });
        let channel_present =
            (variant == 7).then(|| unsafe { out.add(0x18).cast::<u64>().read_unaligned() != 0 });
        let fact = Fact {
            variant,
            place_variant,
            guild_present,
            channel_present,
        };
        if facts.last() != Some(&fact) {
            facts.push(fact);
            write(&facts);
        }
    });
    result
}

pub(crate) fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    let Prepared { call, target } = prepared;
    let error = "Workspace history diagnostic attachment refused";
    if image
        .read(call, 5)
        .and_then(|bytes| x86::call_target(image, bytes, call))
        != Some((5, target))
    {
        return Err(error.into());
    }
    // SAFETY: the exact caller and target bodies verify the three-pointer/out-pointer ABI.
    ORIGINAL
        .set(unsafe { std::mem::transmute::<usize, Read>(target) })
        .map_err(|_| error)?;
    // SAFETY: called during suspended startup; forwards the verified native call once.
    if unsafe { image.hook_call(call, &[], observe as *const () as usize) }.map_err(|_| error)?
        != target
    {
        return Err(error.into());
    }
    write(&[]);
    Ok(())
}

