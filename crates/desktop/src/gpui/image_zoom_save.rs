//! Commit a held ImageZoom wheel result through the local settings owner.

use super::APP;
use crate::config;
use embercord_core::Profile;
use embercord_features::image_zoom::{Options, SavedValue};
use serde_json::{Number, Value};
use std::sync::Arc;

const ID: &str = "ImageZoom";

/// Pass the active snapshot used for this wheel event after releasing the lens state.
/// A stale, disabled, or identical edit returns false without publishing settings.
pub(crate) fn save_image_zoom_wheel(
    captured: &Arc<Profile>,
    saved: SavedValue,
) -> Result<bool, &'static str> {
    let defaults = Options::default();
    let (key, value, minimum, default) = match saved {
        SavedValue::Zoom(value) => ("zoom", value, 1.0, defaults.zoom),
        SavedValue::Size(value) => ("size", value, 50.0, defaults.size),
    };
    let Some(number) = Number::from_f64(value).filter(|_| value >= minimum) else {
        return Ok(false);
    };
    let mut app = APP
        .try_lock()
        .map_err(|_| "ImageZoom settings are in use.")?;
    if !config::active_profile(ID).is_some_and(|active| Arc::ptr_eq(&active, captured))
        || app.committed_profile != **captured
        || app.profile != app.committed_profile
    {
        return Ok(false);
    }
    if !app.writable {
        return Err("Saving is disabled to protect your settings.");
    }
    let Some(preference) = app.profile.plugins.get_mut(ID) else {
        return Ok(false);
    };
    let settings = &mut preference.settings;
    if !saves_wheel_values(settings.get("saveZoomValues"))
        || settings.get(key).and_then(Value::as_f64).unwrap_or(default) == value
    {
        return Ok(false);
    }
    settings.insert(key.into(), Value::Number(number));
    app.try_save()?;
    Ok(true)
}

fn saves_wheel_values(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_bool)
        .unwrap_or_else(|| Options::default().save_zoom_values)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugin_settings::private_restart;
    use embercord_features::image_zoom::Lens;
    use std::{fs, path::Path};

    fn seed(path: &Path) {
        let mut profile = Profile::default();
        profile
            .preference_or_insert(ID, true)
            .settings
            .insert("square".into(), false.into());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        profile.save(path).unwrap();
    }

    fn wheel(lens: &mut Lens, delta: f64, shift: bool) -> Result<bool, &'static str> {
        let captured = config::active_profile(ID).unwrap();
        let options = Options {
            save_zoom_values: saves_wheel_values(
                captured.plugins[ID].settings.get("saveZoomValues"),
            ),
            ..Options::default()
        };
        match lens.wheel(delta, shift, options) {
            Some(saved) => save_image_zoom_wheel(&captured, saved),
            None => Ok(false),
        }
    }

    fn set_saving(enabled: bool) {
        let mut app = APP.lock().unwrap();
        app.profile
            .plugins
            .get_mut(ID)
            .unwrap()
            .settings
            .insert("saveZoomValues".into(), enabled.into());
        app.try_save().unwrap();
    }

    #[test]
    fn wheel_saves_fractional_zoom_and_size_across_restart() {
        private_restart::isolated(
            "gpui::image_zoom_save::tests::wheel_saves_fractional_zoom_and_size_across_restart",
            |restarted| {
                let path = embercord_core::data_directory()
                    .unwrap()
                    .join("profile.json");
                if !restarted {
                    seed(&path);
                    let mut lens = Lens::from_options(Options::default()).unwrap();
                    assert_eq!(wheel(&mut lens, 1000.0, false), Ok(true));
                    let minimum = config::active_profile(ID).unwrap();
                    assert_eq!(minimum.plugins[ID].settings["zoom"].as_f64(), Some(1.0));
                    assert_eq!(wheel(&mut lens, 100.0, false), Ok(false));
                    assert!(Arc::ptr_eq(&minimum, &config::active_profile(ID).unwrap()));

                    assert_eq!(wheel(&mut lens, -25.0, false), Ok(true));
                    assert_eq!(wheel(&mut lens, -12.5, false), Ok(true));
                    assert_eq!(wheel(&mut lens, -10000.0, false), Ok(true));
                    assert_eq!(wheel(&mut lens, -2000.5, true), Ok(true));
                    let on = config::active_profile(ID).unwrap();
                    assert_eq!(on.plugins[ID].settings["zoom"].as_f64(), Some(51.1875));
                    assert_eq!(on.plugins[ID].settings["size"].as_f64(), Some(1100.25));
                    set_saving(false);
                    let off = config::active_profile(ID).unwrap();
                    assert_eq!(wheel(&mut lens, -75.0, false), Ok(false));
                    assert_eq!(
                        save_image_zoom_wheel(&off, SavedValue::Size(100.0)),
                        Ok(false)
                    );
                    assert_eq!(save_image_zoom_wheel(&on, SavedValue::Zoom(2.5)), Ok(false));
                    assert!(Arc::ptr_eq(&off, &config::active_profile(ID).unwrap()));
                    assert_eq!(Profile::load_existing(&path).unwrap(), *off);

                    set_saving(true);
                    assert_eq!(wheel(&mut lens, -25.0, false), Ok(true));
                }
                let committed = config::active_profile(ID).unwrap();
                let settings = &committed.plugins[ID].settings;
                assert_eq!(settings["zoom"].as_f64(), Some(51.6875));
                assert_eq!(settings["size"].as_f64(), Some(1100.25));
                assert_eq!(settings["square"].as_bool(), Some(false));
                assert_eq!(Profile::load_existing(&path).unwrap(), *committed);
            },
        );
    }

    #[test]
    fn wheel_save_rolls_back_after_an_external_profile_edit() {
        private_restart::isolated(
            "gpui::image_zoom_save::tests::wheel_save_rolls_back_after_an_external_profile_edit",
            |restarted| {
                let path = embercord_core::data_directory()
                    .unwrap()
                    .join("profile.json");
                if restarted {
                    let profile = config::active_profile(ID).unwrap();
                    let settings = &profile.plugins[ID].settings;
                    assert_eq!(settings["square"].as_bool(), Some(true));
                    assert_eq!(settings["zoom"].as_f64(), Some(2.5));
                    assert!(!settings.contains_key("size"));
                    return;
                }

                seed(&path);
                let initial = config::active_profile(ID).unwrap();
                for unchanged in [
                    SavedValue::Zoom(2.0),
                    SavedValue::Size(100.0),
                    SavedValue::Zoom(f64::NAN),
                    SavedValue::Zoom(0.75),
                    SavedValue::Size(49.5),
                ] {
                    assert_eq!(save_image_zoom_wheel(&initial, unchanged), Ok(false));
                }
                assert_eq!(
                    save_image_zoom_wheel(&initial, SavedValue::Zoom(2.5)),
                    Ok(true)
                );
                let committed = config::active_profile(ID).unwrap();
                assert_eq!(
                    save_image_zoom_wheel(&initial, SavedValue::Size(110.0)),
                    Ok(false)
                );
                let mut external = (*committed).clone();
                external
                    .plugins
                    .get_mut(ID)
                    .unwrap()
                    .settings
                    .insert("square".into(), true.into());
                external.save(&path).unwrap();

                assert!(save_image_zoom_wheel(&committed, SavedValue::Size(50.0)).is_err());
                let app = APP.lock().unwrap();
                assert_eq!(app.profile, *committed);
                assert_eq!(app.committed_profile, *committed);
                assert!(Arc::ptr_eq(
                    &committed,
                    &config::active_profile(ID).unwrap()
                ));
                assert_eq!(Profile::load_existing(&path).unwrap(), external);
            },
        );
    }
}
