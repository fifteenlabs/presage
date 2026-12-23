//! Blocks, accepted requests and spam reports made on another of our devices.
//!
//! The storage service carries the same state, so what is applied here is not
//! marked as owing it a write: it only takes effect sooner, and the next storage
//! sync corrects it if it was wrong.

use std::collections::HashSet;

use chrono::TimeDelta;
use libsignal_service::{
    content::{Content, ContentBody, Metadata},
    prelude::Uuid,
    proto::{
        sync_message::{
            message_request_response::Type as ResponseType, Blocked, Content as SyncContent,
            MessageRequestResponse,
        },
        SyncMessage,
    },
    protocol::{Aci, ServiceId},
    push_service::DEFAULT_DEVICE_ID,
    zkgroup::{
        groups::{GroupMasterKey, GroupSecretParams},
        GroupMasterKeyBytes,
    },
};
use tracing::{debug, warn};

use crate::{model::contacts::Contact, store::Store};

/// Something another of our devices did to a one-to-one chat, to show in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatNotice {
    Blocked,
    Unblocked,
    /// A message request was accepted from someone who wasn't blocked.
    Accepted,
    ReportedSpam,
}

pub type ChatNotices = Vec<(Aci, ChatNotice)>;

/// How long a message may have waited on the server and still change state.
/// After that the storage service has it, and possibly something newer.
const MAX_QUEUED: TimeDelta = TimeDelta::minutes(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Standing {
    blocked: bool,
    whitelisted: bool,
}

/// Apply a `MessageRequestResponse` or `Blocked` sync message. `None` when
/// `content` is neither.
pub(super) async fn apply_chat_response<S: Store>(
    store: &mut S,
    content: &Content,
    own_aci: Aci,
) -> Option<ChatNotices> {
    let ContentBody::SynchronizeMessage(SyncMessage {
        content: Some(sync),
        ..
    }) = &content.body
    else {
        return None;
    };
    let metadata = &content.metadata;
    let result = match sync {
        SyncContent::MessageRequestResponse(response) => {
            apply_response(store, response, own_aci, was_queued(metadata)).await
        }
        SyncContent::Blocked(list) => {
            if !trusts_list(metadata) {
                debug!("leaving a blocked list to the storage service");
                return Some(Vec::new());
            }
            apply_list(store, list, own_aci).await
        }
        _ => return None,
    };
    Some(result.unwrap_or_else(|error| {
        warn!(%error, "could not apply a chat response; the storage service will carry it");
        Vec::new()
    }))
}

fn was_queued(metadata: &Metadata) -> bool {
    metadata
        .server_delivered_timestamp
        .is_some_and(|delivered| delivered - metadata.server_timestamp > MAX_QUEUED)
}

/// A list unblocks whatever it leaves out, and linked devices have sent
/// incomplete ones, so only the primary's counts.
fn trusts_list(metadata: &Metadata) -> bool {
    metadata.sender_device == *DEFAULT_DEVICE_ID && !was_queued(metadata)
}

/// Same outcomes as `applyMessageRequestResponse` in Signal-Desktop, without
/// deleting the chat.
fn respond(now: Standing, response: ResponseType, queued: bool) -> (Standing, Vec<ChatNotice>) {
    let next = match response {
        _ if queued => now,
        ResponseType::Block | ResponseType::BlockAndDelete | ResponseType::BlockAndSpam => {
            Standing {
                blocked: true,
                whitelisted: false,
            }
        }
        ResponseType::Accept => Standing {
            blocked: false,
            whitelisted: true,
        },
        ResponseType::Delete => Standing {
            whitelisted: false,
            ..now
        },
        ResponseType::Spam | ResponseType::Unknown => now,
    };

    let mut notices = Vec::new();
    match (now.blocked, next.blocked) {
        (false, true) => notices.push(ChatNotice::Blocked),
        (true, false) => notices.push(ChatNotice::Unblocked),
        _ => {}
    }
    if response == ResponseType::Accept && !now.blocked && !now.whitelisted {
        notices.push(ChatNotice::Accepted);
    }
    if matches!(response, ResponseType::Spam | ResponseType::BlockAndSpam) {
        notices.push(ChatNotice::ReportedSpam);
    }
    (next, notices)
}

async fn apply_response<S: Store>(
    store: &mut S,
    response: &MessageRequestResponse,
    own_aci: Aci,
    queued: bool,
) -> Result<ChatNotices, S::ContentsStoreError> {
    if let Some(uuid) = named_aci(response) {
        if uuid == Uuid::from(own_aci) {
            return Ok(Vec::new());
        }
        let aci = Aci::from(uuid);
        let mut contact = store
            .contact_by_id(&ServiceId::Aci(aci))
            .await?
            .unwrap_or_else(|| Contact::minimal(uuid));
        let now = Standing {
            blocked: contact.blocked,
            whitelisted: contact.whitelisted,
        };
        let (next, notices) = respond(now, response.r#type(), queued);
        if next != now {
            contact.blocked = next.blocked;
            contact.whitelisted = next.whitelisted;
            store.save_contact(&contact).await?;
        }
        return Ok(notices.into_iter().map(|notice| (aci, notice)).collect());
    }

    let Ok(group_id) = <[u8; 32]>::try_from(response.group_id()) else {
        return Ok(Vec::new());
    };
    let Some(master_key) = store.group_by_group_id(&group_id).await? else {
        return Ok(Vec::new());
    };
    let Some(mut group) = store.group(master_key).await? else {
        return Ok(Vec::new());
    };
    let now = Standing {
        blocked: group.blocked,
        whitelisted: group.whitelisted,
    };
    let (next, _) = respond(now, response.r#type(), queued);
    if next != now {
        group.blocked = next.blocked;
        group.whitelisted = next.whitelisted;
        store.save_group(master_key, group).await?;
    }
    Ok(Vec::new())
}

fn named_aci(response: &MessageRequestResponse) -> Option<Uuid> {
    Uuid::from_slice(response.thread_aci_binary())
        .ok()
        .or_else(|| response.thread_aci().parse().ok())
}

async fn apply_list<S: Store>(
    store: &mut S,
    list: &Blocked,
    own_aci: Aci,
) -> Result<ChatNotices, S::ContentsStoreError> {
    let Some(acis) = listed_acis(list) else {
        warn!("ignoring a blocked list with a malformed ACI");
        return Ok(Vec::new());
    };
    let contacts = store.contacts().await?.collect::<Result<Vec<_>, _>>()?;
    let groups = store.groups().await?.collect::<Result<Vec<_>, _>>()?;

    let mut notices = Vec::new();
    for contact in changed_contacts(contacts, acis, &list.numbers, own_aci) {
        store.save_contact(&contact).await?;
        let notice = if contact.blocked {
            ChatNotice::Blocked
        } else {
            ChatNotice::Unblocked
        };
        notices.push((Aci::from(contact.uuid), notice));
    }
    for (master_key, mut group) in groups {
        let blocked = list.group_ids.contains(&group_id(master_key));
        if group.blocked != blocked {
            group.blocked = blocked;
            group.whitelisted = !blocked;
            store.save_group(master_key, group).await?;
        }
    }
    Ok(notices)
}

fn listed_acis(list: &Blocked) -> Option<HashSet<Uuid>> {
    if list.acis_binary.is_empty() {
        list.acis.iter().map(|aci| aci.parse().ok()).collect()
    } else {
        list.acis_binary
            .iter()
            .map(|aci| Uuid::from_slice(aci).ok())
            .collect()
    }
}

fn changed_contacts(
    contacts: Vec<Contact>,
    mut acis: HashSet<Uuid>,
    numbers: &[String],
    own_aci: Aci,
) -> Vec<Contact> {
    let own = Uuid::from(own_aci);
    acis.remove(&own);
    let mut changed = Vec::new();
    for mut contact in contacts {
        if contact.uuid == own {
            continue;
        }
        let listed = acis.remove(&contact.uuid);
        let blocked = listed
            || contact
                .phone_number
                .as_ref()
                .is_some_and(|number| numbers.contains(&number.to_string()));
        if contact.blocked != blocked {
            contact.blocked = blocked;
            contact.whitelisted = !blocked;
            changed.push(contact);
        }
    }
    changed.extend(acis.into_iter().map(|uuid| Contact {
        blocked: true,
        ..Contact::minimal(uuid)
    }));
    changed
}

pub(super) fn group_id(master_key: GroupMasterKeyBytes) -> Vec<u8> {
    GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master_key))
        .get_group_identifier()
        .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    const STRANGER: Standing = Standing {
        blocked: false,
        whitelisted: false,
    };
    const TRUSTED: Standing = Standing {
        blocked: false,
        whitelisted: true,
    };
    const BLOCKED: Standing = Standing {
        blocked: true,
        whitelisted: false,
    };

    fn contact(id: u128, blocked: bool) -> Contact {
        Contact {
            blocked,
            whitelisted: !blocked,
            ..Contact::minimal(Uuid::from_u128(id))
        }
    }

    fn metadata(device: u32, waited: TimeDelta) -> Metadata {
        let own = ServiceId::Aci(Uuid::from_u128(99).into());
        let sent = chrono::DateTime::UNIX_EPOCH;
        Metadata {
            sender: own,
            destination: own,
            sender_device: device.try_into().unwrap(),
            pni_verified: None,
            client_timestamp: sent,
            server_timestamp: sent,
            server_delivered_timestamp: Some(sent + waited),
            urgent: false,
            needs_receipt: false,
            unidentified_sender: false,
            was_plaintext: false,
            server_guid: None,
            report_spam_token: None,
        }
    }

    #[test]
    fn a_response_changes_the_chat_and_says_so_once() {
        use ChatNotice::*;
        for (now, response, next, notices) in [
            (TRUSTED, ResponseType::Block, BLOCKED, vec![Blocked]),
            (BLOCKED, ResponseType::Block, BLOCKED, vec![]),
            (
                TRUSTED,
                ResponseType::BlockAndDelete,
                BLOCKED,
                vec![Blocked],
            ),
            (
                TRUSTED,
                ResponseType::BlockAndSpam,
                BLOCKED,
                vec![Blocked, ReportedSpam],
            ),
            (
                BLOCKED,
                ResponseType::BlockAndSpam,
                BLOCKED,
                vec![ReportedSpam],
            ),
            (TRUSTED, ResponseType::Spam, TRUSTED, vec![ReportedSpam]),
            (TRUSTED, ResponseType::Delete, STRANGER, vec![]),
            (TRUSTED, ResponseType::Unknown, TRUSTED, vec![]),
        ] {
            assert_eq!(
                respond(now, response, false),
                (next, notices),
                "{now:?} {response:?}"
            );
        }
    }

    #[test]
    fn accepting_is_an_unblock_only_for_someone_blocked() {
        let accept = |now| respond(now, ResponseType::Accept, false);
        assert_eq!(accept(BLOCKED), (TRUSTED, vec![ChatNotice::Unblocked]));
        assert_eq!(accept(STRANGER), (TRUSTED, vec![ChatNotice::Accepted]));
        assert_eq!(accept(TRUSTED), (TRUSTED, vec![]));
    }

    #[test]
    fn a_response_that_waited_on_the_server_changes_no_state() {
        let late = |now, response| respond(now, response, true);
        assert_eq!(late(TRUSTED, ResponseType::Block), (TRUSTED, vec![]));
        assert_eq!(late(BLOCKED, ResponseType::Accept), (BLOCKED, vec![]));
        assert_eq!(
            late(TRUSTED, ResponseType::BlockAndSpam),
            (TRUSTED, vec![ChatNotice::ReportedSpam])
        );
    }

    #[test]
    fn only_a_fresh_list_from_the_primary_counts() {
        assert!(trusts_list(&metadata(1, TimeDelta::seconds(2))));
        assert!(!trusts_list(&metadata(2, TimeDelta::seconds(2))));
        assert!(!trusts_list(&metadata(1, TimeDelta::hours(2))));
    }

    #[test]
    fn a_list_changes_only_who_it_disagrees_about() {
        let with_number = Contact {
            phone_number: Some("+14155550123".parse().unwrap()),
            ..contact(4, false)
        };
        let mut changed = changed_contacts(
            vec![
                contact(1, false),
                contact(2, true),
                contact(3, true),
                with_number,
                contact(5, false),
                contact(99, false),
            ],
            [1, 3, 6, 99].map(Uuid::from_u128).into(),
            &["+14155550123".to_owned()],
            Uuid::from_u128(99).into(),
        );
        changed.sort_by_key(|contact| contact.uuid);
        let changed: Vec<_> = changed
            .iter()
            .map(|contact| (contact.uuid.as_u128(), contact.blocked, contact.whitelisted))
            .collect();
        assert_eq!(
            changed,
            [
                (1, true, false),
                (2, false, true),
                (4, true, false),
                (6, true, false)
            ]
        );
    }

    #[test]
    fn acis_are_read_in_either_form_and_never_partly() {
        let uuid = Uuid::from_u128(1);
        let text = Blocked {
            acis: vec![uuid.to_string()],
            ..Default::default()
        };
        let binary = Blocked {
            acis_binary: vec![uuid.as_bytes().to_vec()],
            ..Default::default()
        };
        assert_eq!(listed_acis(&text), Some([uuid].into()));
        assert_eq!(listed_acis(&binary), Some([uuid].into()));

        let malformed = Blocked {
            acis_binary: vec![uuid.as_bytes().to_vec(), vec![1]],
            ..Default::default()
        };
        assert_eq!(listed_acis(&malformed), None);

        for response in [
            MessageRequestResponse {
                thread_aci: Some(uuid.to_string()),
                ..Default::default()
            },
            MessageRequestResponse {
                thread_aci_binary: Some(uuid.as_bytes().to_vec()),
                ..Default::default()
            },
        ] {
            assert_eq!(named_aci(&response), Some(uuid));
        }
    }
}
