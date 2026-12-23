//! Local history for the stock edited caption. Fixture receipts are development only.
use serde::{Deserialize, Serialize};
#[cfg(feature = "native-development-hooks")]
use crate::{
    message_logger_background, message_logger_fixture,
    message_logger_fixture::stock_caption_owner_checks as mark, message_logger_ui,
};
#[cfg(not(feature = "native-development-hooks"))]
fn mark(_: u32) {}
pub(crate) mod conversion;
mod current;

fn admitted() -> bool {
    #[cfg(feature = "native-development-hooks")]
    {
        crate::command_runtime::no_send_guard_status().0
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        crate::config::active_profile("MessageLogger").is_some()
    }
}
use crate::{
    native_call_observer::{self, Arguments},
    native_layout_read::{pinned, pinned_call, word},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, x86};
use std::sync::OnceLock;

pub(crate) mod action;
pub(crate) mod named;
pub(crate) mod owner;

const MARKER_NAMES: &[u8] = b"\x0fmessage-edited-\xc0\x00\x07edited-\xc0\x00";

#[derive(Serialize, Deserialize)]
enum Route {
    Current(current::Current),
    Wrapped(Wrapped),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wrapped {
    inline_return: usize,
    wrapper_return: usize,
    caption_return: usize,
    text_return: usize,
    empty_return: usize,
    owner: Option<owner::Prepared>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    site: usize,
    target: usize,
    route: Route,
    draw: Option<crate::composer_lifecycle_locators::DrawFrame>,
    action: bool,
    #[cfg(feature = "native-development-hooks")]
    hide_inline: bool,
    #[cfg(not(feature = "native-development-hooks"))]
    normal: Option<Normal>,
}

pub(crate) fn body_and_name_helper(scan: &ReferenceScan<'_, '_>) -> Option<(usize, usize)> {
    let mut names = scan.find_bytes_iter(MARKER_NAMES);
    let names_at = names.next()?;
    if names.next().is_some() {
        return None;
    }
    let name_refs = scan.code_refs(names_at..names_at + 1);
    let mut helpers = name_refs.iter().filter(|reference| {
        reference.line.addr == reference.function + 0x45
            && pinned(
                scan,
                reference.function,
                0xca,
                "3c42058455b6a8b638642cca7600ac6a71db8c2e59111cc5a58d547a4737390c",
            )
            .is_some()
    });
    let target = helpers.next()?.function;
    if helpers.next().is_some() {
        return None;
    }
    let calls = scan.code_refs(target..target + 1);
    let [first, second] = calls.as_slice() else {
        return None;
    };
    let body = first.function;
    pinned(
        scan,
        body,
        0x3772,
        "c019b7ae5e52d0b3abb3c9572953be131eaf67e345ef44da0e9939540a4b1eb4",
    )?;
    let separate_caption = body + 0x15cd;
    if second.function != body
        || ![first.line.addr, second.line.addr].contains(&separate_caption)
        || ![first.line.addr, second.line.addr].contains(&(body + 0xf04))
    {
        return None;
    }
    Some((body, target))
}

fn locate(scan: &ReferenceScan<'_, '_>, observe_owner: bool) -> Option<Prepared> {
    if let Some((site, target, route)) = current::locate(scan, observe_owner) {
        return Some(Prepared {
            site,
            target,
            route: Route::Current(route),
            draw: None,
            action: false,
            #[cfg(feature = "native-development-hooks")]
            hide_inline: false,
            #[cfg(not(feature = "native-development-hooks"))]
            normal: None,
        });
    }
    let (body, _) = body_and_name_helper(scan)?;
    let caption = pinned_call(
        scan,
        body,
        0xf54,
        0x72,
        "921fc67546f91e0ed227c48c9f262774df26e8923aed3e304141ec915a289a8c",
    )?;
    let formatter = pinned_call(
        scan,
        caption,
        0x62,
        0x17,
        "7dd846a56f514f0a974ef3732996c3a2055b75c39de035b6b96f63194c1d95f2",
    )?;
    let target = pinned_call(
        scan,
        formatter,
        0xc,
        0x19a,
        "00145f3d82a944b5f5499f4106e635cab0884006e9e9eee77dcc390908115e0b",
    )?;
    let callers = scan.code_refs(target..target + 1);
    let mut captions = callers.iter().filter(|reference| {
        reference.line.addr == reference.function + 0x1dd
            && pinned(
                scan,
                reference.function,
                0x4a8,
                "cd0a418e359f57365be1fe0cb78c2d9cf480d9bdee0e8613b9df69f9d4adf925",
            )
            .is_some()
    });
    let inline = captions.next()?.line.addr;
    if captions.next().is_some()
        || scan
            .read(inline, 5)
            .and_then(|bytes| x86::call_target(scan, bytes, inline))
            != Some((5, target))
    {
        return None;
    }
    let append = pinned_call(
        scan,
        target,
        0x18b,
        0xf5,
        "333a48a8a7c7a747b10951df712259d53655c53294af009b89c223865ddf7864",
    )?;
    Some(Prepared {
        site: target + 0x18b,
        target: append,
        route: Route::Wrapped(Wrapped {
            inline_return: inline + 5,
            wrapper_return: formatter + 0x11,
            caption_return: caption + 0x67,
            text_return: body + 0xf59,
            empty_return: body + 0x7bf,
            owner: if observe_owner {
                Some(owner::prepare(scan, target)?)
            } else {
                None
            },
        }),
        draw: None,
        action: false,
        #[cfg(feature = "native-development-hooks")]
        hide_inline: false,
        #[cfg(not(feature = "native-development-hooks"))]
        normal: None,
    })
}

#[cfg(not(feature = "native-development-hooks"))]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Normal {
    primary: crate::workspace_route::OfficialPrimaryPane,
    conversion: conversion::Prepared,
}

#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn prepare(scan: &ReferenceScan<'_, '_>) -> Result<Prepared, String> {
    let mut prepared = locate(scan, true).ok_or("official edited marker body route changed")?;
    prepared.normal = Some(Normal {
        primary: crate::workspace_route::OfficialPrimaryPane::prepare(scan)?,
        conversion: conversion::prepare(scan).ok_or("edited label conversion changed")?,
    });
    prepared.draw = Some(crate::composer_lifecycle_locators::locate_draw_frame(scan)?);
    prepared.action = true;
    Ok(prepared)
}

/// # Safety
/// Called only from the Workspace observation with the same live Window and App.
#[cfg(not(feature = "native-development-hooks"))]
pub(crate) unsafe fn observe_scope(
    scope: Option<crate::message_logger_ui::Scope>,
    window: *mut std::ffi::c_void,
    app: *mut std::ffi::c_void,
) {
    action::observe_scope(scope, || unsafe {
        let pane = PROBE
            .get()?
            .normal
            .as_ref()?
            .primary
            .primary_in_render(window, app)?;
        Some([pane.lo, pane.hi])
    });
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn prepare(scan: &ReferenceScan<'_, '_>) -> Result<Option<Prepared>, String> {
    let enabled = |flag: &str| std::env::var_os(flag).is_some_and(|value| value == "1");
    let names = enabled("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_EDITED_MARKER_NAME_PROBE");
    let action = enabled("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_EDITED_MARKER_ACTION");
    let hide_inline = enabled("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_FIXTURE_HIDE_INLINE");
    if hide_inline && !action {
        return Err("The inline-off fixture requires the guarded stock caption action".into());
    }
    if action && !names {
        return Err("The guarded edit action requires the stock caption identity check".into());
    }
    if !names && !enabled("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_EDITED_MARKER_PROBE") {
        return Ok(None);
    }
    if !crate::settings_official::no_send_trial_requested()
        || !(if names {
            enabled("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_TEXT_COLUMN")
                && message_logger_background::fixture_cache_requested()
                && !message_logger_background::requested()
        } else {
            message_logger_background::requested()
        })
        || !message_logger_fixture::enabled()
    {
        return Err(
            "official edited marker observation requires the guarded MessageLogger fixture".into(),
        );
    }
    let mut prepared = locate(scan, names || owner::requested())
        .ok_or("official edited marker body route changed")?;
    if names {
        prepared.draw = Some(crate::composer_lifecycle_locators::locate_draw_frame(scan)?);
        prepared.action = action;
        prepared.hide_inline = hide_inline;
    }
    Ok(Some(prepared))
}

static PROBE: OnceLock<Prepared> = OnceLock::new();

#[cfg(feature = "native-development-hooks")]
pub(crate) fn fixture_hides_inline_edits() -> bool {
    PROBE
        .get()
        .is_some_and(|probe| probe.action && probe.hide_inline)
        && crate::command_runtime::no_send_guard_status().0
}

pub(crate) fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    let error = "official edited marker observation refused";
    let Prepared { site, target, .. } = prepared;
    if image
        .read(site, 5)
        .and_then(|bytes| x86::call_target(image, bytes, site))
        != Some((5, target))
    {
        return Err(error.into());
    }
    if let Some(draw) = prepared.draw {
        // SAFETY: share the existing verified UI activation at suspended startup.
        unsafe { crate::composer_lifecycle::mounted::frame::attach_draw(image, draw) }?;
    }
    #[cfg(not(feature = "native-development-hooks"))]
    prepared
        .normal
        .as_ref()
        .ok_or(error)?
        .conversion
        .attach(image)?;
    PROBE.set(prepared).map_err(|_| error)?;
    // SAFETY: the exact signed caption append and unchanged native
    // arguments are verified. The observer compares identity scalars only.
    let entry = unsafe { native_call_observer::configure(14, target, observe) }?;
    if unsafe { image.hook_call(site, &[], entry) }.map_err(|_| error)? != target {
        return Err(error.into());
    }
    #[cfg(feature = "native-development-hooks")]
    if PROBE.get().is_some_and(|probe| match &probe.route {
        Route::Wrapped(w) => w.owner.is_some(),
        Route::Current(c) => c.inspecting(),
    }) {
        message_logger_fixture::stock_caption_owner_checks(owner::ATTACHED);
    }
    Ok(())
}

unsafe fn observe(args: &Arguments) {
    let Some(probe) = PROBE.get() else {
        return;
    };
    if !admitted()
        || word(args.rsp, 0) != Some((probe.site + 5) as u64)
        || args.rcx == 0
        || args.rcx != args.rsi
        || args.rdx == 0
        || args.rdx != args.rax
    {
        return;
    }
    let probe = match &probe.route {
        Route::Wrapped(w) => w,
        Route::Current(c) => return c.observe(args),
    };
    const INLINE: u32 = 2;
    const TEXT: u32 = 4;
    const EMPTY: u32 = 8;
    const OTHER: u32 = 16;
    let path = match word(args.rsp, 0x90) {
        Some(caller) if caller == probe.inline_return as u64 => INLINE,
        Some(caller)
            if caller == probe.wrapper_return as u64
                && word(args.rsp, 0xc0) == Some(probe.caption_return as u64) =>
        {
            match word(args.rsp, 0x160) {
                Some(return_to_body) if return_to_body == probe.text_return as u64 => TEXT,
                Some(return_to_body) if return_to_body == probe.empty_return as u64 => EMPTY,
                _ => OTHER,
            }
        }
        _ => OTHER,
    };
    #[cfg(feature = "native-development-hooks")]
    {
        let scoped = message_logger_ui::retained_scope().is_some();
        message_logger_fixture::stock_caption_checks(1 | path | if scoped { path << 4 } else { 0 });
        if scoped && matches!(path, INLINE | TEXT) {
            message_logger_fixture::stock_edited_marker();
        }
    }
    if path == TEXT
        && let Some(owner) = &probe.owner
    {
        // SAFETY: the checks above authenticate the ordinary caption's live append arguments.
        unsafe { owner.observe(args) };
    }
}

