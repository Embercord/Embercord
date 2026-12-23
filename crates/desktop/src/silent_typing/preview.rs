//! Guarded composer preview with an optional local preference save.

use super::{options, save_privacy_enabled};
use crate::{command_runtime, composer_ui, config, gpui::RawAnyElement, refresh};
use embercord_features::silent_typing::{Button, ID, Options, PrivacyChange, Session};
use std::{cell::RefCell, ffi::c_void, sync::OnceLock};

const BUTTON: &str = "embercord-silent-typing";
const TOOLTIP: &str = "embercord-silent-typing-tip";
static SAVE_PREVIEW: OnceLock<bool> = OnceLock::new();

fn caption(button: Button) -> &'static str {
    if button.danger_strike {
        "Disable Silent Typing (preview only)"
    } else {
        "Enable Silent Typing (preview only)"
    }
}

#[derive(Clone, Copy)]
struct Shown {
    generation: u64,
    committed_enabled: bool,
    preview_enabled: bool,
}

impl Shown {
    fn save_toggle(
        self,
        active: Option<u64>,
        rendered_enabled: bool,
        committed: Options<'_>,
        commit: impl FnOnce(bool) -> bool,
    ) -> bool {
        if active != Some(self.generation)
            || !committed.show_icon
            || self.committed_enabled != rendered_enabled
            || committed.is_enabled != rendered_enabled
        {
            return false;
        }
        commit(PrivacyChange::Toggle.resolve(committed.is_enabled))
    }
}

#[derive(Default)]
struct Preview {
    shown: Option<Shown>,
}

impl Preview {
    fn button(
        &mut self,
        active: Option<u64>,
        generation: u64,
        committed: Options<'_>,
        is_main_chat: bool,
    ) -> Option<Button> {
        if active != Some(generation) {
            return None;
        }
        let committed_enabled = committed.is_enabled;
        // A local toggle applies only while the same registration sees the same saved value.
        let preview_enabled = self
            .shown
            .filter(|shown| {
                shown.generation == generation && shown.committed_enabled == committed_enabled
            })
            .map_or(committed_enabled, |shown| shown.preview_enabled);
        // The launch flag scopes this demonstration of the source button's active appearance.
        let button = Session::start(true).composer_button(
            Options {
                is_enabled: preview_enabled,
                ..committed
            },
            is_main_chat,
        )?;
        self.shown = Some(Shown {
            generation,
            committed_enabled,
            preview_enabled,
        });
        Some(button)
    }

    fn toggle(&mut self, active: Option<u64>) -> bool {
        let Some(shown) = self
            .shown
            .as_mut()
            .filter(|shown| active == Some(shown.generation))
        else {
            return false;
        };
        shown.preview_enabled = PrivacyChange::Toggle.resolve(shown.preview_enabled);
        true
    }
}

thread_local! {
    static PREVIEW: RefCell<Preview> = const { RefCell::new(Preview { shown: None }) };
}

fn enabled() -> bool {
    command_runtime::no_send_guard_status().0
        && config::policy_snapshot().is_ok_and(|committed| options(&committed).show_icon)
}

pub(crate) fn register_requested() -> Result<(), String> {
    let save = std::env::var_os("EMBERCORD_OFFICIAL_SILENT_TYPING_SAVE_PREVIEW")
        .is_some_and(|flag| flag == "1");
    if !std::env::var_os("EMBERCORD_OFFICIAL_SILENT_TYPING_PREVIEW").is_some_and(|flag| flag == "1")
    {
        if save {
            return Err(
                "Saving Silent Typing from the composer requires the guarded preview".into(),
            );
        }
        return Ok(());
    }
    if !command_runtime::no_send_guard_status().0 || !composer_ui::available() {
        return Err("Silent Typing preview requires the guarded main composer controls".into());
    }
    SAVE_PREVIEW
        .set(save)
        .map_err(|_| "Silent Typing preview was already configured")?;
    composer_ui::subscribe(ID, enabled, render)
}

unsafe fn render(context: composer_ui::RenderContext) -> Option<RawAnyElement> {
    let active = composer_ui::active_generation(ID);
    let committed = config::policy_snapshot().ok()?;
    // The provider requires a main ChannelMessage owner, an enabled composer and stock controls.
    let button = PREVIEW.with_borrow_mut(|preview| {
        preview.button(active, context.generation, options(&committed), true)
    })?;
    // The chosen callback carries this render's value in the shared button payload.
    let click: composer_ui::Click = match (SAVE_PREVIEW.get() == Some(&true), button.danger_strike)
    {
        (true, true) => clicked_save::<true>,
        (true, false) => clicked_save::<false>,
        (false, _) => clicked,
    };
    // SAFETY: this synchronous factory holds the provider's current render context.
    unsafe {
        composer_ui::keyboard_button(
            context,
            BUTTON,
            TOOLTIP,
            caption(button),
            click,
            button.danger_strike,
        )
    }
}

unsafe fn clicked(_: u64, _: *mut c_void, _: *mut c_void) {
    // The shared button dispatcher validates the owned callback's registration generation.
    // Recheck the live generation and both visibility gates before toggling the local preview.
    let active = composer_ui::active_generation(ID);
    if PREVIEW.with_borrow_mut(|preview| preview.toggle(active)) {
        refresh::redraw();
    }
}

unsafe fn clicked_save<const RENDERED_ENABLED: bool>(_: u64, _: *mut c_void, _: *mut c_void) {
    if SAVE_PREVIEW.get() != Some(&true) || !command_runtime::no_send_guard_status().0 {
        return;
    }
    // The shared dispatcher validated this callback's registration. End the preview
    // borrow before entering the settings writer.
    let Some(shown) = PREVIEW.with_borrow(|preview| preview.shown) else {
        return;
    };
    if commit_shown_toggle(shown, RENDERED_ENABLED) {
        refresh::redraw();
    }
}

fn commit_shown_toggle(shown: Shown, rendered_enabled: bool) -> bool {
    let active = composer_ui::active_generation(ID);
    let Ok(committed) = config::policy_snapshot() else {
        return false;
    };
    shown.save_toggle(active, rendered_enabled, options(&committed), |enabled| {
        let saved = save_privacy_enabled(enabled);
        if !saved {
            log::warn!("Silent Typing preview setting could not be saved");
        }
        saved
    })
}

#[cfg(test)]
#[path = "preview/tests.rs"]
mod tests;
