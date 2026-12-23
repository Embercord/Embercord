//! Scoped JSON for the PinDMs entry under Vencord's saved plugins object.

use super::{Category, Options, PinDms, PinOrder, Session, normalize};
use serde_json::{Map, Value, map::Entry};
use std::collections::{BTreeMap, HashMap};

type PluginSettings = BTreeMap<String, Value>;

const PIN_ORDER: &str = "pinOrder";
const CAN_COLLAPSE_DM_SECTION: &str = "canCollapseDmSection";
const DM_SECTION_COLLAPSED: &str = "dmSectionCollapsed";
const USER_CATEGORIES: &str = "userBasedCategoryList";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SettingsError {
    InvalidOption(&'static str),
    InvalidAccountMap,
    InvalidCategoryList,
    InvalidCategoryField(&'static str),
    StaleSession,
    CategoriesChanged,
    ConflictingCategoryFields,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OptionEdit {
    PinOrder(PinOrder),
    CanCollapseDmSection(bool),
    DmSectionCollapsed(bool),
}

pub fn read_options(settings: &PluginSettings) -> Result<Options, SettingsError> {
    let order = match settings.get(PIN_ORDER).map(Value::as_f64) {
        None | Some(Some(0.0)) => PinOrder::LastMessage,
        Some(Some(1.0)) => PinOrder::Custom,
        _ => return Err(SettingsError::InvalidOption(PIN_ORDER)),
    };
    let flag = |key| {
        settings.get(key).map_or(Ok(false), |value| {
            value.as_bool().ok_or(SettingsError::InvalidOption(key))
        })
    };
    Ok(Options {
        pin_order: order,
        can_collapse_dm_section: flag(CAN_COLLAPSE_DM_SECTION)?,
        dm_section_collapsed: flag(DM_SECTION_COLLAPSED)?,
    })
}

/// Set only the selected source option and leave an absent default absent.
pub fn write_option(settings: &mut PluginSettings, edit: OptionEdit) -> bool {
    let (key, value, default) = match edit {
        OptionEdit::PinOrder(order) => (
            PIN_ORDER,
            Value::from(u8::from(order == PinOrder::Custom)),
            Value::from(0),
        ),
        OptionEdit::CanCollapseDmSection(value) => (
            CAN_COLLAPSE_DM_SECTION,
            Value::Bool(value),
            Value::Bool(false),
        ),
        OptionEdit::DmSectionCollapsed(value) => {
            (DM_SECTION_COLLAPSED, Value::Bool(value), Value::Bool(false))
        }
    };
    if settings.get(key).unwrap_or(&default) == &value {
        return false;
    }
    settings.insert(key.into(), value);
    true
}

/// Read only the verified account's saved categories. Missing data resolves to an empty list.
pub fn read_account(
    settings: &PluginSettings,
    account: &str,
) -> Result<Vec<Category>, SettingsError> {
    decode_categories(account_values(settings, account)?)
}

impl PinDms<String> {
    /// Apply the currently bound owner's edits to the latest fragment. Capture `before` from
    /// that owner's categories prior to editing. An already-applied retry leaves the JSON alone.
    pub fn write_account_settings(
        &self,
        session: &Session,
        settings: &mut PluginSettings,
        before: &[Category],
    ) -> Result<bool, SettingsError> {
        let active = self
            .active
            .as_ref()
            .filter(|active| active.owns(session))
            .ok_or(SettingsError::StaleSession)?;
        let desired = self
            .categories(session)
            .ok_or(SettingsError::StaleSession)?;
        let values = account_values(settings, &active.account)?;
        let current = decode_categories(values)?;
        if current == desired {
            return Ok(false);
        }
        if current != before {
            return Err(SettingsError::CategoriesChanged);
        }

        let next = encode_categories(values, desired)?;
        let accounts = settings
            .entry(USER_CATEGORIES.into())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .ok_or(SettingsError::InvalidAccountMap)?;
        accounts.insert(active.account.clone(), Value::Array(next));
        Ok(true)
    }
}

fn account_values<'a>(
    settings: &'a PluginSettings,
    account: &str,
) -> Result<&'a [Value], SettingsError> {
    let Some(value) = settings.get(USER_CATEGORIES) else {
        return Ok(&[]);
    };
    let accounts = value.as_object().ok_or(SettingsError::InvalidAccountMap)?;
    let Some(value) = accounts.get(account) else {
        return Ok(&[]);
    };
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or(SettingsError::InvalidCategoryList)
}

fn decode_categories(values: &[Value]) -> Result<Vec<Category>, SettingsError> {
    let categories = values
        .iter()
        .map(decode_category)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(normalize(categories))
}

fn decode_category(value: &Value) -> Result<Category, SettingsError> {
    let record = value
        .as_object()
        .ok_or(SettingsError::InvalidCategoryList)?;
    let field_error = SettingsError::InvalidCategoryField;
    let text = |key| {
        record
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| field_error(key))
    };
    let color = record
        .get("color")
        .and_then(Value::as_u64)
        .filter(|color| *color <= 0xff_ffff)
        .ok_or_else(|| field_error("color"))? as u32;
    let channels = record
        .get("channels")
        .and_then(Value::as_array)
        .ok_or_else(|| field_error("channels"))?
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| field_error("channels"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let collapsed = record.get("collapsed").map_or(Ok(false), |value| {
        value.as_bool().ok_or_else(|| field_error("collapsed"))
    })?;
    Ok(Category {
        id: text("id")?,
        name: text("name")?,
        color,
        channels,
        collapsed,
    })
}

fn encode_categories(
    previous: &[Value],
    categories: &[Category],
) -> Result<Vec<Value>, SettingsError> {
    let mut existing: HashMap<&str, Option<Map<String, Value>>> = categories
        .iter()
        .map(|category| (category.id.as_str(), None))
        .collect();
    for record in previous.iter().filter_map(Value::as_object) {
        let Some(fields) = record
            .get("id")
            .and_then(Value::as_str)
            .and_then(|id| existing.get_mut(id))
        else {
            continue;
        };
        let fields = fields.get_or_insert_with(Map::new);
        for (key, value) in record {
            match fields.entry(key.clone()) {
                Entry::Vacant(slot) => {
                    slot.insert(value.clone());
                }
                Entry::Occupied(slot)
                    if slot.get() != value
                        && !matches!(
                            key.as_str(),
                            "id" | "name" | "color" | "channels" | "collapsed"
                        ) =>
                {
                    return Err(SettingsError::ConflictingCategoryFields);
                }
                Entry::Occupied(_) => {}
            }
        }
    }

    Ok(categories
        .iter()
        .map(|category| {
            let previous = existing.remove(category.id.as_str()).flatten();
            let new_category = previous.is_none();
            let mut record = previous.unwrap_or_default();
            record.insert("id".into(), Value::from(category.id.clone()));
            record.insert("name".into(), Value::from(category.name.clone()));
            record.insert("color".into(), Value::from(category.color));
            record.insert("channels".into(), Value::from(category.channels.clone()));
            if new_category || category.collapsed || record.contains_key("collapsed") {
                record.insert("collapsed".into(), Value::Bool(category.collapsed));
            }
            Value::Object(record)
        })
        .collect())
}

#[cfg(test)]
mod tests;
