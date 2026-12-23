//! Receive only our registered domain changes after the native consumer accepts them.
//! No login envelope or unrelated record is inspected or retained.
use super::{Relationship, Target, native};
use crate::{
    gateway_dispatch_observation as gateway, gateway_message_create::Forward,
    gateway_message_create_locators, message_logger_logout, message_policy_official::AccountReader,
    reference_scan::ReferenceScan,
};
use serde::{Deserialize, Serialize};
use std::{ffi::c_void, num::NonZeroU64 as Id, sync::OnceLock};

mod registry;
const COUNT: usize = 10;
const NAMES: [&[u8]; COUNT] = [
    b"READY",
    b"RELATIONSHIP_ADD",
    b"RELATIONSHIP_UPDATE",
    b"RELATIONSHIP_REMOVE",
    b"GUILD_CREATE",
    b"GUILD_DELETE",
    b"CHANNEL_CREATE",
    b"CHANNEL_DELETE",
    b"READY_SUPPLEMENTAL",
    b"RESUMED",
];

#[derive(Clone, PartialEq, Eq)]
pub(super) enum Change {
    Login,
    Reconnect,
    Refresh,
    Relationship(Id, Relationship),
    Removed(Id, Option<Relationship>),
    Guild(Id, bool),
    Group(Id),
    Local(Target<Id>),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Routes {
    pub(crate) site: usize,
    pub(crate) slot: usize,
    pub(crate) dispatcher: usize,
    pub(crate) logout: Option<message_logger_logout::Prepared>,
    functions: [usize; COUNT],
    accounts: AccountReader,
}
struct Bound {
    callbacks: [Forward; COUNT],
    accounts: AccountReader,
}
static BOUND: OnceLock<Bound> = OnceLock::new();
impl Routes {
    pub(crate) fn prepare(
        s: &ReferenceScan<'_, '_>,
        slot: usize,
        accounts: AccountReader,
        shared_logout: bool,
    ) -> Result<Self, String> {
        let invoker = gateway_message_create_locators::locate_with_dispatch_slot(s, slot)?;
        let functions = registry::find(s, &invoker)
            .ok_or("RelationshipNotifier registered event handlers did not validate")?;
        Ok(Self {
            site: invoker.invoke_site,
            slot: invoker.indirect_dispatch_slot,
            dispatcher: invoker.indirect_dispatch_stub,
            logout: (!shared_logout)
                .then(|| message_logger_logout::prepare(s, accounts))
                .transpose()?,
            accounts,
            functions,
        })
    }

    pub(crate) fn bind(self) -> Result<[(usize, Forward); COUNT], String> {
        let observers: [Forward; COUNT] = [
            observe::<0>,
            observe::<1>,
            observe::<2>,
            observe::<3>,
            observe::<4>,
            observe::<5>,
            observe::<6>,
            observe::<7>,
            observe::<8>,
            observe::<9>,
        ];
        // SAFETY: the two registered domain tables, supplemental session table,
        // handlers and shared four-argument caller were all verified in prepare.
        let callbacks = self
            .functions
            .map(|ptr| unsafe { std::mem::transmute::<usize, Forward>(ptr) });
        BOUND
            .set(Bound {
                callbacks,
                accounts: self.accounts,
            })
            .map_err(|_| "RelationshipNotifier events already bound")?;
        Ok(std::array::from_fn(|i| (self.functions[i], observers[i])))
    }
}

#[derive(Deserialize)]
struct Identity {
    id: Snowflake,
    #[serde(rename = "type")]
    kind: Option<u32>,
    #[serde(default)]
    unavailable: Option<bool>,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Snowflake {
    Text(String),
    Number(Id),
}
impl Snowflake {
    fn id(self) -> Option<Id> {
        match self {
            Self::Number(n) => Some(n),
            Self::Text(text) => text.parse().ok(),
        }
    }
}
fn kind(tag: u32) -> Relationship {
    match tag {
        1 => Relationship::Friend,
        2 => Relationship::Blocked,
        3 => Relationship::IncomingRequest,
        4 => Relationship::OutgoingRequest,
        _ => Relationship::Other,
    }
}
fn decode(index: usize, payload: impl FnOnce() -> Option<Identity>) -> Option<Change> {
    // These are invalidations. In particular READY contains unrelated private
    // data, so it only contributes an accepted readiness edge.
    match index {
        0 => return Some(Change::Login),
        8 | 9 => return Some(Change::Reconnect),
        4 | 6 => return Some(Change::Refresh),
        _ => {}
    }
    let item = payload()?;
    let id = item.id.id()?;
    match index {
        1 | 2 => Some(item.kind.map_or(Change::Refresh, |value| {
            Change::Relationship(id, kind(value))
        })),
        3 => Some(Change::Removed(id, item.kind.map(kind))),
        5 => Some(Change::Guild(id, item.unavailable.unwrap_or(false))),
        7 if item.kind == Some(super::GROUP_DM) => Some(Change::Group(id)),
        _ => None,
    }
}

unsafe extern "C" fn observe<const I: usize>(
    out: *mut c_void,
    state: *mut c_void,
    event: *const c_void,
    deltas: *mut c_void,
) -> *mut c_void {
    let source = BOUND
        .get()
        .expect("registered observers are published before attachment");
    // SAFETY: the shared invoker owns State and the initialized borrowed event
    // for the original call. Only a small owned removal identity can escape.
    super::mark(4);
    if matches!(I, 0 | 8 | 9) {
        super::mark(5);
    }
    let pending = std::panic::catch_unwind(|| {
        if !native::listening() {
            return None;
        }
        let before = if I == 0 || I == 8 || I == 9 {
            None
        } else {
            Some(unsafe { source.accounts.read(state) }?)
        };
        let change = decode(I, || {
            let bytes = unsafe { gateway::event_payload(event, NAMES[I]) }?;
            serde_json::from_slice(bytes).ok()
        })?;
        Some((before, change))
    })
    .ok()
    .flatten();
    let returned = unsafe { (source.callbacks[I])(out, state, event, deltas) };
    if let Some((before, change)) = pending
        && unsafe { gateway::accepted(out, returned) }
    {
        super::mark(6);
        let _ = std::panic::catch_unwind(|| {
            if let Some(account) = unsafe { source.accounts.read(state) }
                && before.is_none_or(|prior| prior == account)
            {
                native::enqueue(account, change);
            }
        });
    }
    returned
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn readiness_and_refresh_never_consume_a_payload() {
        for i in [0, 4, 6, 8, 9] {
            assert!(decode(i, || panic!("must not read any fields")).is_some());
        }
    }
    #[test]
    fn dispatch_ignores_non_groups_and_unknown_identity_and_preserves_outage() {
        let parse = |i, s: &str| decode(i, || serde_json::from_str(s).ok());
        let id = Id::new(72).unwrap();
        assert!(parse(7, r#"{"id":"72","type":1}"#).is_none());
        assert!(parse(7, r#"{"id":"0","type":3}"#).is_none());
        assert!(parse(7, r#"{"id":"72","type":3}"#) == Some(Change::Group(id)));
        assert!(parse(5, r#"{"id":"72","unavailable":true}"#) == Some(Change::Guild(id, true)));
        assert!(
            parse(3, r#"{"id":"72","type":3}"#)
                == Some(Change::Removed(id, Some(Relationship::IncomingRequest)))
        );
        assert!(
            parse(1, r#"{"id":"72","type":1}"#)
                == Some(Change::Relationship(id, Relationship::Friend))
        );
        assert!(parse(3, r#"{"id":"72"}"#) == Some(Change::Removed(id, None)));
    }
}
