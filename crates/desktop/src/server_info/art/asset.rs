use image::ImageFormat;
use std::{fmt, num::NonZeroU64};

const CDN: &str = "https://cdn.discordapp.com/";

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) enum Asset {
    GuildIcon(NonZeroU64, Digest),
    GuildBanner(NonZeroU64, Digest),
    UserAvatar(NonZeroU64, Digest),
    MemberAvatar(NonZeroU64, NonZeroU64, Digest),
    DefaultAvatar(u8),
}

impl Asset {
    pub(super) fn parse(url: &str) -> Option<Self> {
        if url.len() > 150 {
            return None;
        }
        let (path, size) = url.strip_prefix(CDN)?.split_once("?size=")?;
        let mut segments = path.split('/');
        let kind = segments.next()?;
        let id = segments.next()?;
        let file = segments.next()?;
        let asset = match (kind, size) {
            ("icons", "512") => Self::GuildIcon(snowflake(id)?, Digest::parse(file)?),
            ("banners", "1024") => Self::GuildBanner(snowflake(id)?, Digest::parse(file)?),
            ("avatars", "512") => Self::UserAvatar(snowflake(id)?, Digest::parse(file)?),
            ("guilds", "512") if file == "users" => {
                let user = snowflake(segments.next()?)?;
                if segments.next()? != "avatars" {
                    return None;
                }
                Self::MemberAvatar(snowflake(id)?, user, Digest::parse(segments.next()?)?)
            }
            ("embed", "512") if id == "avatars" => match file.as_bytes() {
                [index @ b'0'..=b'5', b'.', b'p', b'n', b'g'] => Self::DefaultAvatar(index - b'0'),
                _ => return None,
            },
            _ => return None,
        };
        segments.next().is_none().then_some(asset)
    }

    pub(super) fn format(&self) -> ImageFormat {
        match self {
            Self::GuildIcon(_, digest)
            | Self::GuildBanner(_, digest)
            | Self::UserAvatar(_, digest)
            | Self::MemberAvatar(_, _, digest)
                if digest.animated =>
            {
                ImageFormat::Gif
            }
            _ => ImageFormat::Png,
        }
    }

    /// Reconstruct the verified URL from the closed list of public asset types.
    pub(super) fn url(&self) -> String {
        match self {
            Self::GuildIcon(guild, hash) => format!("{CDN}icons/{guild}/{hash}?size=512"),
            Self::GuildBanner(guild, hash) => format!("{CDN}banners/{guild}/{hash}?size=1024"),
            Self::UserAvatar(user, hash) => format!("{CDN}avatars/{user}/{hash}?size=512"),
            Self::MemberAvatar(guild, user, hash) => {
                format!("{CDN}guilds/{guild}/users/{user}/avatars/{hash}?size=512")
            }
            Self::DefaultAvatar(index) => format!("{CDN}embed/avatars/{index}.png?size=512"),
        }
    }
}

fn snowflake(value: &str) -> Option<NonZeroU64> {
    if value.starts_with('0') || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct Digest {
    bytes: [u8; 32],
    animated: bool,
}

impl Digest {
    fn parse(file: &str) -> Option<Self> {
        let (name, extension) = file.split_once('.')?;
        let animated = name.starts_with("a_");
        let hex = match (animated, extension) {
            (true, "gif") => name.strip_prefix("a_")?,
            (false, "png") => name,
            _ => return None,
        };
        let bytes = hex.as_bytes().try_into().ok()?;
        hex.bytes()
            .all(|byte| byte.is_ascii_hexdigit())
            .then_some(Self { bytes, animated })
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex = std::str::from_utf8(&self.bytes).map_err(|_| fmt::Error)?;
        if self.animated {
            write!(out, "a_{hex}.gif")
        } else {
            write!(out, "{hex}.png")
        }
    }
}
