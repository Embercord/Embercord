//! A guarded, one-use native field scoped to the current picker. No chat destination.
use super::{Preview, composer_lifecycle, gpui, refresh, with_current};
use crate::{composer_service::ReceiverFocus, fields::isolated_editor::DisposableField};
use std::{ffi::c_void, rc::Rc};

pub(super) enum Trial {
    New,
    Unavailable,
    Ready(Rc<DisposableField>),
    Finished(Rc<DisposableField>, &'static str),
}

pub(super) fn render(
    mut body: gpui::RawDiv,
    id: u64,
    window: *mut c_void,
    app: *mut c_void,
) -> Option<(gpui::RawDiv, bool)> {
    let create = with_current(id, |state| {
        if matches!(state.local, Some(Trial::New)) {
            state.local = Some(Trial::Unavailable);
            return true;
        }
        false
    })?;
    if create {
        // SAFETY: this is the current panel's render in the opening Window.
        // Keep a separate owner outside ACTIVE across all native operations.
        if let Some(editor) = unsafe { DisposableField::new(id, window, app) }.map(Rc::new) {
            with_current(id, |state| state.local = Some(Trial::Ready(editor.clone())))?;
        }
    }
    let display = with_current(id, |state| match state.local.as_ref()? {
        Trial::Ready(field) => Some((field.clone(), None)),
        Trial::Finished(field, status) => Some((field.clone(), Some(*status))),
        _ => None,
    })?;
    let Some((field, status)) = display else {
        return Some((
            gpui::push_div(body, gpui::label("Local test editor unavailable.", 14.0)?),
            false,
        ));
    };
    let label = status.unwrap_or("Local test only. Select the word “selected” below.");
    body = gpui::push_div(body, gpui::label(label, 14.0)?);
    // SAFETY: no borrow of the picker is held. The field checks the current panel and Window.
    let mut widget = unsafe { field.render(window, app) }?;
    gpui::push_any(&mut body, &mut widget).then_some(())?;
    Some((body, status.is_none()))
}

fn outcome(preview: Preview, focus: Option<ReceiverFocus>, actual: Option<&str>) -> &'static str {
    if focus.is_none() {
        "Local editor unavailable. No replacement confirmed."
    } else if actual != Some(format!("before {} !", preview.markup()).as_str()) {
        "The local selection did not match."
    } else if focus == Some(ReceiverFocus::Matched) {
        "Local selection and editor focus verified."
    } else {
        "Local selection verified. Editor focus unconfirmed."
    }
}

pub(super) fn insert(id: u64, window: *mut c_void, app: *mut c_void) {
    let Some((field, preview)) = with_current(id, |state| {
        let Trial::Ready(field) = state.local.as_ref()? else {
            return None;
        };
        let preview = state.picker.displayed.take()?;
        let field = field.clone();
        // Consume before the native call so another activation cannot repeat it.
        state.local = Some(Trial::Finished(
            field.clone(),
            "Checking the local selection…",
        ));
        Some((field, preview))
    })
    .flatten() else {
        return;
    };
    // SAFETY: only the reserved FieldState is reachable from this button. Native
    // calls revalidate its registration, Window and ownership before accessing it.
    let focus =
        unsafe { composer_lifecycle::official::insert_local_preview(&field, preview, window, app) };
    let actual = unsafe { field.read(window, app) };
    let status = outcome(preview, focus, actual.as_deref());
    with_current(id, |state| {
        if let Some(Trial::Finished(current, message)) = &mut state.local
            && Rc::ptr_eq(current, &field)
        {
            *message = status;
        }
    });
    refresh::redraw();
}

#[test]
fn local_result_requires_native_delivery_exact_replacement_and_focus() {
    let preview = embercord_features::send_timestamps::Picker::default()
        .render(Some(100_000), || unreachable!());
    let exact = Some("before <t:100> !");
    let matched = Some(ReceiverFocus::Matched);
    let success = outcome(preview, matched, exact);
    assert_eq!(success, "Local selection and editor focus verified.");
    for focus in [
        None,
        Some(ReceiverFocus::Mismatched),
        Some(ReceiverFocus::Unavailable),
    ] {
        assert_ne!(outcome(preview, focus, exact), success);
    }
    for text in [
        None,
        Some("before <t:100>!"),
        Some("before <t:101> !"),
        Some("before <t:100> selected!"),
    ] {
        assert_ne!(outcome(preview, matched, text), success);
    }
}
