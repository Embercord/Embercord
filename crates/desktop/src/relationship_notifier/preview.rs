//! Synthetic input for the guarded native RelationshipNotifier previews.

use super::{
    AccountSnapshot, DeletedChannel, GROUP_DM, GroupChannel, GroupEvent, Observer, OpenProfile,
};
use embercord_core::Profile;
use embercord_features::notifications::Notification;
use std::num::NonZeroU64;

const GROUPS: [(NonZeroU64, &str); 2] = [
    (NonZeroU64::new(3).unwrap(), "Local Test Group One"),
    (NonZeroU64::new(2).unwrap(), "Local Test Group Two"),
];

/// The development caller owns admission. This preview returns only top-notice intents.
pub(crate) fn preview_notices(profile: &Profile) -> Vec<(String, &'static str)> {
    let mut notices = Vec::new();
    preview_removals(profile, |body, button| notices.push((body, button)), |_| {});
    notices
}

/// Return the observer's ordinary notification intents for the development caller.
pub(crate) fn preview_notifications(profile: &Profile) -> Vec<Notification<OpenProfile>> {
    let mut notifications = Vec::new();
    preview_removals(
        profile,
        |_, _| {},
        |notification| notifications.push(notification),
    );
    notifications
}

fn preview_removals(
    profile: &Profile,
    mut notice: impl FnMut(String, &'static str),
    mut notification: impl FnMut(Notification<OpenProfile>),
) {
    let mut observer = Observer::default();
    let session = observer.start(
        1,
        AccountSnapshot {
            account: NonZeroU64::MIN,
            groups: GROUPS
                .into_iter()
                .map(|(id, name)| GroupChannel {
                    id,
                    name: Some(name.into()),
                    recipient_usernames: Vec::new(),
                    icon: None,
                })
                .collect(),
            guilds: Vec::new(),
            unavailable_guilds: Default::default(),
            relationships: Default::default(),
        },
    );

    for (order, (id, _)) in (2..).zip(GROUPS) {
        observer.accepted_group_event::<OpenProfile>(
            &session,
            order,
            GroupEvent::ChannelDeleted {
                channel: DeletedChannel {
                    id,
                    channel_type: GROUP_DM,
                },
            },
            profile,
            &mut notice,
            &mut notification,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relationship_notifier::ID;

    fn profile(notices: bool, groups: bool) -> Profile {
        let mut profile = Profile::default();
        let settings = &mut profile.preference_or_insert(ID, false).settings;
        settings.insert("notices".into(), notices.into());
        settings.insert("groups".into(), groups.into());
        profile
    }

    #[test]
    fn preview_notices_use_saved_options_and_removal_order() {
        assert!(preview_notices(&Profile::default()).is_empty());
        assert!(preview_notices(&profile(false, true)).is_empty());
        assert!(preview_notices(&profile(true, false)).is_empty());
        assert_eq!(
            preview_notices(&profile(true, true)),
            [
                (
                    "You were removed from the group Local Test Group One.".to_owned(),
                    "OK",
                ),
                (
                    "You were removed from the group Local Test Group Two.".to_owned(),
                    "OK",
                ),
            ],
        );
    }

    #[test]
    fn preview_notifications_keep_plain_intents_when_notices_are_off() {
        let notifications = preview_notifications(&profile(false, true));
        assert_eq!(notifications.len(), 2);
        let bodies = [
            "You were removed from the group Local Test Group One.",
            "You were removed from the group Local Test Group Two.",
        ];
        for (intent, body) in notifications.into_iter().zip(bodies) {
            assert_eq!(intent.data.title, "Relationship Notifier");
            assert_eq!(intent.data.body, body.encode_utf16().collect::<Vec<_>>());
            assert!(intent.data.icon.is_none());
            assert!(intent.data.image.is_none());
            assert!(intent.data.color.is_none());
            assert!(intent.on_click.is_none());
            assert!(intent.on_close.is_none());
            assert!(intent.rich_body.is_none());
            assert!(!intent.permanent);
            assert!(!intent.no_persist);
            assert!(intent.dismiss_on_click);
        }

        assert!(preview_notifications(&profile(true, false)).is_empty());
    }
}
