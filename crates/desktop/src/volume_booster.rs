//! Scoped desktop bridge for the shared VolumeBooster policy.
//! The caller supplies committed profile data, verified mixer facts and the local volume adapter.

mod display;
#[cfg(all(test, target_arch = "x86_64"))]
mod mixer;
#[cfg(all(test, target_arch = "x86_64"))]
mod stream_slider;
#[cfg(all(test, target_arch = "x86_64"))]
mod user_slider;

use embercord_core::Profile;
use embercord_features::volume_booster::{
    LocalChange, Multiplier, Owner, SliderBounds, SyncVolume, Target, TargetVolumes, Volume,
    VolumeBooster,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MixerOwner(pub u64);

/// Identity of one native target in its owner scope. Recycled controls need a fresh generation.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct MixerTarget<C, K> {
    pub mixer: MixerOwner,
    pub generation: u64,
    pub target: Target<C, K>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RefreshError {
    ProfileUnavailable,
}

#[derive(Default)]
pub(crate) struct DesktopVolumeBooster {
    mixer: Option<MixerOwner>,
    owner: Option<Owner>,
    policy: VolumeBooster,
}

impl DesktopVolumeBooster {
    /// Apply only on the verified mixer lifecycle event. Replacement retires all prior callbacks.
    pub fn bind_mixer(&mut self, mixer: Option<MixerOwner>) {
        if self.mixer != mixer {
            self.disable();
            self.mixer = mixer;
        }
    }

    /// The caller supplies effective activation from the committed runtime and its attachment.
    /// Multiplier updates retain the existing synchronization owner while activation is effective.
    pub fn refresh(
        &mut self,
        mixer: MixerOwner,
        profile: Option<&Profile>,
        committed_enabled: bool,
    ) -> Result<Option<Owner>, RefreshError> {
        if self.mixer != Some(mixer) {
            return Ok(None);
        }
        if !committed_enabled {
            self.disable();
            return Ok(None);
        }
        let Some(profile) = profile else {
            self.disable();
            return Err(RefreshError::ProfileUnavailable);
        };
        let multiplier = committed_multiplier(profile);
        if let Some(owner) = &self.owner {
            self.policy.set_multiplier(owner, multiplier);
        } else {
            self.owner = Some(self.policy.enable(multiplier));
        }
        Ok(self.owner.clone())
    }

    /// Use the provider's observed desktop maximum for the verified user or stream slider.
    pub fn slider_bounds<C: Eq, K: Eq>(
        &self,
        owner: &Owner,
        captured: &MixerTarget<C, K>,
        current: Option<&MixerTarget<C, K>>,
        volumes: &impl TargetVolumes<C, K>,
    ) -> Option<SliderBounds> {
        let target = self.current_target(captured, current)?;
        self.policy.slider_bounds(owner, volumes, target)
    }

    pub fn set_from_slider<C: Eq, K: Eq>(
        &self,
        owner: &Owner,
        captured: &MixerTarget<C, K>,
        current: Option<&MixerTarget<C, K>>,
        requested_percent: f64,
        volumes: &mut impl TargetVolumes<C, K>,
    ) -> Option<Volume> {
        let target = self.current_target(captured, current)?;
        let requested = display::Position::new(requested_percent)?;
        let bounds = self.policy.slider_bounds(owner, volumes, target)?;
        // The slider is in display units. The recorder, stored level and
        // sync policy all operate on the converted mixer value.
        let local = requested.to_local(bounds)?;
        volumes.apply(target, LocalChange::Set(local));
        Some(local)
    }

    /// Project the actual volume operand of a verified change, mute or local entry.
    pub fn project_sync<C: Eq, K: Eq>(
        &self,
        owner: &Owner,
        captured: &MixerTarget<C, K>,
        current: Option<&MixerTarget<C, K>>,
        outgoing_percent: f64,
    ) -> Option<SyncVolume> {
        self.current_target(captured, current)?;
        let outgoing = Volume::from_percent(outgoing_percent)?;
        self.policy.volume_for_sync(owner, outgoing)
    }

    pub fn merge_incoming<C: Eq, K: Eq>(
        &self,
        owner: &Owner,
        captured: &MixerTarget<C, K>,
        current: Option<&MixerTarget<C, K>>,
        synced_percent: f64,
        volumes: &mut impl TargetVolumes<C, K>,
    ) -> Option<LocalChange> {
        let target = self.current_target(captured, current)?;
        let sync = SyncVolume::from_percent(synced_percent)?;
        self.policy.merge_incoming(owner, volumes, target, sync)
    }

    fn current_target<'a, C: Eq, K: Eq>(
        &self,
        captured: &'a MixerTarget<C, K>,
        current: Option<&MixerTarget<C, K>>,
    ) -> Option<&'a Target<C, K>> {
        (self.mixer == Some(captured.mixer) && current == Some(captured))
            .then_some(&captured.target)
    }

    fn disable(&mut self) {
        self.owner = None;
        self.policy.disable();
    }
}

fn committed_multiplier(profile: &Profile) -> Option<Multiplier> {
    let saved = profile
        .plugins
        .get("VolumeBooster")
        .and_then(|preference| preference.settings.get("multiplier"));
    match saved {
        None => Some(Multiplier::default()),
        Some(saved) => saved.as_f64().and_then(Multiplier::from_setting),
    }
}

#[cfg(test)]
mod tests;
