//! Owned display data carried by one eligible baseline. Never an identity
//! source for message actions. Images use Discord's fixed public asset paths.
use std::{num::NonZeroU64, sync::Arc};

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Asset(Kind);

#[derive(Clone, PartialEq, Eq, Hash)]
enum Kind {
    User(NonZeroU64, Arc<str>),
    Member(NonZeroU64, NonZeroU64, Arc<str>),
    Default(NonZeroU64, u8),
    Badge(NonZeroU64, Arc<str>),
}

fn asset_hash(raw: &str, animated: bool) -> Option<Arc<str>> {
    let hex = if animated {
        raw.strip_prefix("a_").unwrap_or(raw)
    } else {
        raw
    };
    (hex.len() == 32 && hex.bytes().all(|c| c.is_ascii_hexdigit())).then(|| raw.into())
}

impl Asset {
    pub(super) fn matches_avatar(
        avatar: Option<&Self>,
        author: NonZeroU64,
        guild: Option<NonZeroU64>,
    ) -> bool {
        match avatar.map(|a| &a.0) {
            Some(Kind::User(id, _) | Kind::Default(id, _)) => *id == author,
            Some(Kind::Member(server, id, _)) => *id == author && Some(*server) == guild,
            Some(Kind::Badge(..)) => false,
            None => true,
        }
    }

    pub fn avatar(
        author: NonZeroU64,
        member: Option<(NonZeroU64, &str)>,
        account_hash: Option<&str>,
        default_discriminator: Option<&str>,
    ) -> Option<Self> {
        if let Some((guild, hash)) = member {
            return Some(Self(Kind::Member(guild, author, asset_hash(hash, true)?)));
        }
        if let Some(hash) = account_hash {
            return Some(Self(Kind::User(author, asset_hash(hash, true)?)));
        }
        let value = default_discriminator?;
        let index = if value == "0" {
            (author.get() >> 22) % 6
        } else if value.len() == 4 && value.bytes().all(|c| c.is_ascii_digit()) {
            value.parse::<NonZeroU64>().ok()?.get() % 5
        } else {
            return None;
        };
        Some(Self(Kind::Default(author, index as u8)))
    }

    pub fn url(&self) -> String {
        let path = match &self.0 {
            Kind::User(id, hash) => format!("avatars/{id}/{hash}"),
            Kind::Member(guild, id, hash) => format!("guilds/{guild}/users/{id}/avatars/{hash}"),
            Kind::Default(_, index) => format!("embed/avatars/{index}"),
            Kind::Badge(guild, hash) => format!("guild-tag-badges/{guild}/{hash}"),
        };
        format!("https://cdn.discordapp.com/{path}.png")
    }

    pub fn badge(&self) -> bool {
        matches!(self.0, Kind::Badge(..))
    }
}

pub struct GuildTag {
    guild: NonZeroU64,
    pub text: Box<str>,
    pub badge: Option<Asset>,
}

impl GuildTag {
    pub fn displayed(
        enabled: Option<bool>,
        guild: NonZeroU64,
        text: &str,
        badge: Option<&str>,
    ) -> Option<Self> {
        if enabled != Some(true)
            || !super::valid_author_label(text)
            || text.chars().count() > 4
            || text.trim() != text
        {
            return None;
        }
        Some(Self {
            guild,
            text: text.into(),
            badge: badge
                .and_then(|hash| asset_hash(hash, false))
                .map(|hash| Asset(Kind::Badge(guild, hash))),
        })
    }

    fn fill_badge(&mut self, incoming: Self) -> bool {
        if self.guild != incoming.guild || self.text != incoming.text || self.badge.is_some() {
            return false;
        }
        self.badge = incoming.badge;
        self.badge.is_some()
    }
}

/// An edit can supply artwork without repeating the original display name.
/// Only an existing, independently matched sender can consume such an edit.
pub struct Update {
    pub name: Option<Box<str>>,
    pub avatar: Option<Asset>,
    pub tag: Option<GuildTag>,
}

impl Update {
    pub fn into_presentation(self) -> Option<Presentation> {
        Some(Presentation {
            name: self.name?,
            avatar: self.avatar,
            tag: self.tag,
        })
    }
}

impl From<Presentation> for Update {
    fn from(value: Presentation) -> Self {
        Self {
            name: Some(value.name),
            avatar: value.avatar,
            tag: value.tag,
        }
    }
}

pub struct Presentation {
    pub name: Box<str>,
    pub avatar: Option<Asset>,
    pub tag: Option<GuildTag>,
}

impl Presentation {
    pub fn named(name: &str) -> Self {
        Self {
            name: name.into(),
            avatar: None,
            tag: None,
        }
    }

    pub(super) fn fill_artwork(&mut self, incoming: Update) -> bool {
        let avatar_added = self.avatar.is_none() && incoming.avatar.is_some();
        if avatar_added {
            self.avatar = incoming.avatar;
        }
        let tag_added = match (&mut self.tag, incoming.tag) {
            (None, Some(tag)) => {
                self.tag = Some(tag);
                true
            }
            (Some(current), Some(tag)) => current.fill_badge(tag),
            _ => false,
        };
        avatar_added || tag_added
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const HASH: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn presentation_uses_only_the_selected_authors_exact_asset() {
        let id = NonZeroU64::MIN;
        let guild = NonZeroU64::new(9).unwrap();
        let mut p = Presentation::named("River");
        p.avatar = Asset::avatar(id, Some((guild, HASH)), Some(HASH), None);
        assert!(Asset::matches_avatar(p.avatar.as_ref(), id, Some(guild)));
        assert!(!Asset::matches_avatar(p.avatar.as_ref(), id, None));
        assert!(!Asset::matches_avatar(
            p.avatar.as_ref(),
            guild,
            Some(guild)
        ));
        assert_eq!(
            p.avatar.unwrap().url(),
            format!("https://cdn.discordapp.com/guilds/9/users/1/avatars/{HASH}.png")
        );
        assert!(Asset::avatar(id, None, Some("../other"), None).is_none());
        assert!(Asset::avatar(id, None, Some(&format!("a_{HASH}")), None).is_some());
        assert!(Asset::avatar(id, None, None, None).is_none());
        assert!(
            Asset::avatar(id, None, None, Some("0007"))
                .unwrap()
                .url()
                .ends_with("/2.png")
        );
        assert!(
            Asset::avatar(id, None, None, Some("0"))
                .unwrap()
                .url()
                .ends_with("/0.png")
        );
    }

    #[test]
    fn server_tag_requires_explicit_display_and_a_bounded_label() {
        let tag = |enabled, label| GuildTag::displayed(enabled, NonZeroU64::MIN, label, Some(HASH));
        for enabled in [None, Some(false)] {
            assert!(tag(enabled, "TEST").is_none());
        }
        for text in ["", " ", "ABCDE", "\nZ", "A\u{202e}"] {
            assert!(tag(Some(true), text).is_none());
        }
        let visible = tag(Some(true), "LNX").unwrap();
        assert_eq!(&*visible.text, "LNX");
        assert!(
            visible
                .badge
                .unwrap()
                .url()
                .ends_with(&format!("guild-tag-badges/1/{HASH}.png"))
        );
    }
}
