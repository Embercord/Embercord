//! Desktop VolumeBooster policy for a native user or stream control.
//! Vencord copyright (c) 2022 Vendicated and contributors, GPL-3.0-or-later.
//! Source: volumeBooster/index.ts at 383409e6a6ec9008ee8a7496500f1e75f17824d1,
//! SHA-256 1b628f16a6a8e8b1040e2bfff300f65987a6c4491d2510cac98c494018c136c4.

use std::rc::Rc;

pub const SYNC_MAX_PERCENT: f64 = 200.0;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Multiplier(u8);

impl Multiplier {
    pub fn from_setting(value: f64) -> Option<Self> {
        let half_steps = value * 2.0;
        if (2.0..=10.0).contains(&half_steps) && half_steps.fract() == 0.0 {
            Some(Self(half_steps as u8))
        } else {
            None
        }
    }

    pub fn get(self) -> f64 {
        f64::from(self.0) / 2.0
    }
}

impl Default for Multiplier {
    fn default() -> Self {
        Self(4)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Volume(f64);

impl Volume {
    pub fn from_percent(percent: f64) -> Option<Self> {
        (percent.is_finite() && percent >= 0.0).then_some(Self(percent))
    }

    pub fn percent(self) -> f64 {
        self.0
    }
}

/// A value on the Audio Context Settings sync path, bounded by the sync ceiling.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SyncVolume(Volume);

impl SyncVolume {
    pub fn from_percent(percent: f64) -> Option<Self> {
        Volume::from_percent(percent)
            .filter(|value| value.0 <= SYNC_MAX_PERCENT)
            .map(Self)
    }

    pub fn percent(self) -> f64 {
        self.0.percent()
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SliderBounds {
    pub min: Volume,
    pub max: Volume,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Target<Context, Key> {
    User { context: Context, key: Key },
    Stream { context: Context, key: Key },
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum CurrentVolume {
    Stock(Volume),
    Local(Volume),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LocalChange {
    /// Replace the target's stored override and use this volume locally.
    Set(Volume),
    /// Preserve the stored override and pass its volume to the incoming apply path.
    Retain(Volume),
}

/// The native adapter owns each target and serializes reads and applies on the same event path.
pub trait TargetVolumes<Context, Key> {
    /// The unmodified desktop maximum observed on this exact slider.
    fn stock_slider_max(&self, target: &Target<Context, Key>) -> Option<Volume>;

    /// An absent target is unavailable. A live target may use stock fallback or a local override.
    fn current(&self, target: &Target<Context, Key>) -> Option<CurrentVolume>;

    fn apply(&mut self, target: &Target<Context, Key>, change: LocalChange);
}

/// Created for one enabled control owner. Remounting creates a new token.
#[derive(Clone)]
pub struct Owner(Rc<()>);

impl Owner {
    fn matches(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
}

#[derive(Default)]
pub struct VolumeBooster {
    active: Option<Active>,
}

struct Active {
    owner: Owner,
    slider_multiplier: Option<Multiplier>,
}

impl VolumeBooster {
    /// Synchronization belongs to the enabled mixer. Slider availability also needs a multiplier.
    pub fn enable(&mut self, slider_multiplier: Option<Multiplier>) -> Owner {
        let owner = Owner(Rc::new(()));
        self.active = Some(Active {
            owner: owner.clone(),
            slider_multiplier,
        });
        owner
    }

    /// Retire callbacks without rewriting the host's local volume values.
    pub fn disable(&mut self) {
        self.active = None;
    }

    pub fn set_multiplier(&mut self, owner: &Owner, multiplier: Option<Multiplier>) -> bool {
        let Some(current) = self
            .active
            .as_mut()
            .filter(|active| active.owner.matches(owner))
        else {
            return false;
        };
        current.slider_multiplier = multiplier;
        true
    }

    pub fn slider_bounds<C, K>(
        &self,
        owner: &Owner,
        volumes: &impl TargetVolumes<C, K>,
        target: &Target<C, K>,
    ) -> Option<SliderBounds> {
        let multiplier = self.active_for(owner)?.slider_multiplier?;
        let stock_max = volumes.stock_slider_max(target)?;
        let max = Volume::from_percent(stock_max.percent() * multiplier.get())?;
        if max.percent() == 0.0 {
            return None;
        }
        volumes.current(target)?;
        Some(SliderBounds {
            min: Volume(0.0),
            max,
        })
    }

    pub fn set_from_slider<C, K>(
        &self,
        owner: &Owner,
        volumes: &mut impl TargetVolumes<C, K>,
        target: &Target<C, K>,
        requested: Volume,
    ) -> Option<Volume> {
        let bounds = self.slider_bounds(owner, volumes, target)?;
        let local = Volume(requested.0.min(bounds.max.0));
        volumes.apply(target, LocalChange::Set(local));
        Some(local)
    }

    /// Cap the validated volume from the host's current serialization entry.
    pub fn volume_for_sync(&self, owner: &Owner, outgoing: Volume) -> Option<SyncVolume> {
        self.active_for(owner)?;
        Some(SyncVolume(Volume(outgoing.0.min(SYNC_MAX_PERCENT))))
    }

    /// Preserve a local override strictly above 200%, even after changing the slider limit.
    pub fn merge_incoming<C, K>(
        &self,
        owner: &Owner,
        volumes: &mut impl TargetVolumes<C, K>,
        target: &Target<C, K>,
        synced: SyncVolume,
    ) -> Option<LocalChange> {
        self.active_for(owner)?;
        let change = match volumes.current(target)? {
            CurrentVolume::Local(local) if local.0 > SYNC_MAX_PERCENT => LocalChange::Retain(local),
            _ => LocalChange::Set(synced.0),
        };
        volumes.apply(target, change);
        Some(change)
    }

    fn active_for(&self, owner: &Owner) -> Option<&Active> {
        self.active
            .as_ref()
            .filter(|active| active.owner.matches(owner))
    }
}

#[cfg(test)]
mod tests;
