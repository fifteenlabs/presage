//! Blocks, accepted requests and spam reports made on another of our devices.
//!
//! The storage service carries the same state, so what is applied here is not
//! marked as owing it a write: it only takes effect sooner, and the next storage
//! sync corrects it if it was wrong. It goes into the chat's stored record too:
//! what a chat owes is where the two differ, so a mute still waiting to
//! be published would otherwise take this along as if it were made here.

use std::{collections::HashSet, time::Duration};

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

use super::group_updates::QueueProgress;
use crate::{
    model::{contacts::Contact, groups::Group},
    storage_record::{
        set_contact_blocked, set_contact_whitelisted, set_group_blocked, set_group_whitelisted,
        StorageRecordEditError,
    },
    store::Store,
};

/// Something another of our devices did to a chat, to show in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatNotice {
    Blocked,
    Unblocked,
    /// A message request was accepted in a chat that wasn't blocked.
    Accepted,
    ReportedSpam,
}

impl ChatNotice {
    pub fn from_blocked(blocked: bool) -> Self {
        if blocked {
            Self::Blocked
        } else {
            Self::Unblocked
        }
    }
}

pub type ChatNotices = Vec<(Aci, ChatNotice)>;

/// Never `ReportedSpam`.
pub type GroupNotices = Vec<(GroupMasterKeyBytes, ChatNotice)>;

#[derive(Debug, Default)]
pub(super) struct ChatChanges {
    pub(super) notices: ChatNotices,
    pub(super) groups: GroupNotices,
}

/// How long a message may have waited on the server and still change state.
/// After that the storage service has it, and possibly something newer.
const MAX_QUEUED: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Standing {
    pub(super) blocked: bool,
    pub(super) whitelisted: bool,
}

impl Standing {
    /// Blocking takes the profile away, and unblocking gives it back.
    fn from_blocked(blocked: bool) -> Self {
        Self {
            blocked,
            whitelisted: !blocked,
        }
    }

    /// A list turns profile sharing off for who it blocks, but doesn't turn it
    /// on again for who it unblocks.
    fn after_list(self, blocked: bool) -> Self {
        Self {
            blocked,
            whitelisted: self.whitelisted && !blocked,
        }
    }

    pub(super) fn of(contact: &Contact) -> Self {
        Self {
            blocked: contact.blocked,
            whitelisted: contact.whitelisted,
        }
    }

    pub(super) fn of_group(group: &Group) -> Self {
        Self {
            blocked: group.blocked,
            whitelisted: group.whitelisted,
        }
    }

    fn in_record(self, record: &[u8]) -> Result<Vec<u8>, StorageRecordEditError> {
        let record = set_contact_blocked(record, self.blocked)?;
        set_contact_whitelisted(&record, self.whitelisted)
    }

    fn in_group_record(self, record: &[u8]) -> Result<Vec<u8>, StorageRecordEditError> {
        let record = set_group_blocked(record, self.blocked)?;
        set_group_whitelisted(&record, self.whitelisted)
    }

    pub(super) fn apply_to(self, contact: &mut Contact) {
        contact.blocked = self.blocked;
        contact.whitelisted = self.whitelisted;
    }

    pub(super) fn apply_to_group(self, group: &mut Group) {
        group.set_blocked(self.blocked);
        group.whitelisted = self.whitelisted;
    }
}

/// Apply a `MessageRequestResponse` or `Blocked` sync message. `None` when
/// `content` is neither.
pub(super) async fn apply_chat_response<S: Store>(
    store: &mut S,
    progress: &QueueProgress,
    content: &Content,
    own_aci: Aci,
) -> Option<ChatChanges> {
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
            apply_response(store, progress, response, own_aci, was_queued(metadata)).await
        }
        SyncContent::Blocked(list) => {
            if !trusts_list(metadata) {
                debug!("leaving a blocked list to the storage service");
                return Some(ChatChanges::default());
            }
            apply_list(store, progress, list, own_aci).await
        }
        _ => return None,
    };
    Some(result.unwrap_or_else(|error| {
        warn!(%error, "could not apply a chat response; the storage service will carry it");
        ChatChanges::default()
    }))
}

fn was_queued(metadata: &Metadata) -> bool {
    metadata.server_delivery_age() > MAX_QUEUED
}

/// A list unblocks whatever it leaves out, and linked devices have sent
/// incomplete ones, so only the primary's counts.
fn trusts_list(metadata: &Metadata) -> bool {
    metadata.sender_device == *DEFAULT_DEVICE_ID && !was_queued(metadata)
}

/// Same outcomes as `applyMessageRequestResponse` in Signal-Desktop, without
/// deleting the chat.
pub(super) fn respond(
    now: Standing,
    response: ResponseType,
    queued: bool,
) -> (Standing, Vec<ChatNotice>) {
    let next = match response {
        _ if queued => now,
        ResponseType::Block | ResponseType::BlockAndDelete | ResponseType::BlockAndSpam => {
            Standing::from_blocked(true)
        }
        ResponseType::Accept => Standing::from_blocked(false),
        ResponseType::Delete => Standing {
            whitelisted: false,
            ..now
        },
        ResponseType::Spam | ResponseType::Unknown => now,
    };

    let mut notices = Vec::new();
    if now.blocked != next.blocked {
        notices.push(ChatNotice::from_blocked(next.blocked));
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
    progress: &QueueProgress,
    response: &MessageRequestResponse,
    own_aci: Aci,
    queued: bool,
) -> Result<ChatChanges, S::ContentsStoreError> {
    if let Some(aci) = response.parse_thread_aci() {
        if aci == own_aci {
            return Ok(ChatChanges::default());
        }
        let mut notices = Vec::new();
        change_contact(store, aci, |now| {
            let (next, shown) = respond(now, response.r#type(), queued);
            notices = shown;
            next
        })
        .await?;
        return Ok(ChatChanges {
            notices: notices.into_iter().map(|notice| (aci, notice)).collect(),
            groups: Vec::new(),
        });
    }

    let Ok(group_id) = <[u8; 32]>::try_from(response.group_id()) else {
        return Ok(ChatChanges::default());
    };
    let Some(master_key) = store.group_by_group_id(&group_id).await? else {
        return Ok(ChatChanges::default());
    };
    let answer = |now| respond(now, response.r#type(), queued);
    let changed = change_group(store, progress, master_key, |now| answer(now).0).await?;
    Ok(ChatChanges {
        notices: Vec::new(),
        groups: changed
            .map(|(was, _)| answer(was).1)
            .unwrap_or_default()
            .into_iter()
            .filter(|notice| *notice != ChatNotice::ReportedSpam)
            .map(|notice| (master_key, notice))
            .collect(),
    })
}

/// Reads the contact right before saving it, so little else can change it in
/// between.
async fn change_contact<S: Store>(
    store: &mut S,
    aci: Aci,
    change: impl FnOnce(Standing) -> Standing,
) -> Result<(), S::ContentsStoreError> {
    let id = ServiceId::Aci(aci);
    let mut contact = store
        .contact_by_id(&id)
        .await?
        .unwrap_or_else(|| Contact::minimal(Uuid::from(aci)));
    let now = Standing::of(&contact);
    let next = change(now);
    if next != now {
        next.apply_to(&mut contact);
        store.save_contact(&contact).await?;
        if let Some(mut identity) = store.contact_storage_identity(&id).await? {
            match next.in_record(&identity.record) {
                Ok(record) => {
                    identity.record = record;
                    store.save_contact_storage_identity(&id, &identity).await?;
                }
                Err(error) => warn!(%error, "could not update a contact's stored record"),
            }
        }
    }
    Ok(())
}

/// Reads the group again once nothing else is moving it, so an older copy is
/// never saved over a newer one. A change that does nothing doesn't wait for
/// that: an edit can hold the receive loop up for as long as its requests take.
/// Returns what the group was and what it became, when that differs.
async fn change_group<S: Store>(
    store: &mut S,
    progress: &QueueProgress,
    master_key: GroupMasterKeyBytes,
    change: impl Fn(Standing) -> Standing,
) -> Result<Option<(Standing, Standing)>, S::ContentsStoreError> {
    let stays = store.group(master_key).await?.is_none_or(|group| {
        let now = Standing::of_group(&group);
        change(now) == now
    });
    if stays {
        return Ok(None);
    }
    let _moving = progress.moving(&master_key).await;
    let Some(mut group) = store.group(master_key).await? else {
        return Ok(None);
    };
    let now = Standing::of_group(&group);
    let next = change(now);
    if next != now {
        next.apply_to_group(&mut group);
        store.save_group(master_key, group).await?;
        if let Some(mut identity) = store.group_storage_identity(master_key).await? {
            match next.in_group_record(&identity.record) {
                Ok(record) => {
                    identity.record = record;
                    store
                        .save_group_storage_identity(master_key, &identity)
                        .await?;
                }
                Err(error) => warn!(%error, "could not update a group's stored record"),
            }
        }
    }
    Ok((next != now).then_some((now, next)))
}

async fn apply_list<S: Store>(
    store: &mut S,
    progress: &QueueProgress,
    list: &Blocked,
    own_aci: Aci,
) -> Result<ChatChanges, S::ContentsStoreError> {
    let Some(listed) = Listed::read(list) else {
        warn!("ignoring a blocked list with a malformed entry");
        return Ok(ChatChanges::default());
    };
    let contacts = store.contacts().await?.collect::<Result<Vec<_>, _>>()?;
    let groups = store.groups().await?.collect::<Result<Vec<_>, _>>()?;

    let mut changes = ChatChanges::default();
    for (uuid, blocked) in changed_contacts(contacts, listed.acis, &listed.numbers, own_aci) {
        let aci = Aci::from(uuid);
        match change_contact(store, aci, |now| now.after_list(blocked)).await {
            Ok(()) => changes
                .notices
                .push((aci, ChatNotice::from_blocked(blocked))),
            Err(error) => warn!(%error, "could not apply a blocked list to a contact"),
        }
    }
    for (master_key, group) in groups {
        let blocked = listed.group_ids.contains(&group_id(master_key));
        if group.blocked != blocked {
            let change = |now: Standing| now.after_list(blocked);
            match change_group(store, progress, master_key, change).await {
                Ok(Some((was, now))) if was.blocked != now.blocked => changes
                    .groups
                    .push((master_key, ChatNotice::from_blocked(now.blocked))),
                Ok(_) => {}
                Err(error) => warn!(%error, "could not apply a blocked list to a group"),
            }
        }
    }
    Ok(changes)
}

/// Who a `Blocked` list names.
#[derive(Debug, PartialEq, Eq)]
struct Listed {
    acis: HashSet<Uuid>,
    numbers: Vec<String>,
    group_ids: Vec<Vec<u8>>,
}

impl Listed {
    /// `None` when an entry can't be read: the list unblocks whatever it leaves
    /// out. As in Signal-Desktop, the deprecated fields count only when none of
    /// their replacements is filled in.
    fn read(list: &Blocked) -> Option<Self> {
        let dated = !(list.blocked_e164s.is_empty()
            && list.blocked_acis.is_empty()
            && list.blocked_groups.is_empty());
        if dated {
            return Some(Self {
                acis: list
                    .blocked_acis
                    .iter()
                    .map(|item| Uuid::from_slice(item.aci_binary()).ok())
                    .collect::<Option<_>>()?,
                numbers: list
                    .blocked_e164s
                    .iter()
                    .map(|item| item.e164.clone())
                    .collect::<Option<_>>()?,
                group_ids: list
                    .blocked_groups
                    .iter()
                    .map(|item| item.group_id.clone())
                    .collect::<Option<_>>()?,
            });
        }
        let acis = if list.acis_binary.is_empty() {
            list.acis
                .iter()
                .map(|aci| aci.parse().ok())
                .collect::<Option<_>>()
        } else {
            list.acis_binary
                .iter()
                .map(|aci| Uuid::from_slice(aci).ok())
                .collect()
        };
        Some(Self {
            acis: acis?,
            numbers: list.numbers.clone(),
            group_ids: list.group_ids.clone(),
        })
    }
}

fn changed_contacts(
    contacts: Vec<Contact>,
    mut acis: HashSet<Uuid>,
    numbers: &[String],
    own_aci: Aci,
) -> Vec<(Uuid, bool)> {
    let own = Uuid::from(own_aci);
    acis.remove(&own);
    let mut changed = Vec::new();
    for contact in contacts {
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
            changed.push((contact.uuid, blocked));
        }
    }
    changed.extend(acis.into_iter().map(|uuid| (uuid, true)));
    changed
}

pub(super) fn group_id(master_key: GroupMasterKeyBytes) -> Vec<u8> {
    GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master_key))
        .get_group_identifier()
        .to_vec()
}

#[cfg(test)]
mod tests {
    use libsignal_service::{
        prelude::ProtobufMessage,
        proto::{
            storage_record::Record,
            sync_message::blocked::{BlockedAci, BlockedE164, BlockedGroup},
            ContactRecord, GroupV2Record, StorageRecord,
        },
    };

    use chrono::TimeDelta;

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
        changed.sort();
        assert_eq!(
            changed,
            [(1, true), (2, false), (4, true), (6, true)]
                .map(|(id, blocked)| (Uuid::from_u128(id), blocked))
        );
    }

    #[test]
    fn a_stored_record_takes_the_change_and_keeps_the_rest() {
        let record = StorageRecord {
            record: Some(Record::Contact(ContactRecord {
                whitelisted: true,
                muted_until_timestamp: 7,
                ..Default::default()
            })),
        }
        .encode_to_vec();
        let edited = BLOCKED.in_record(&record).unwrap();
        let Some(Record::Contact(contact)) =
            StorageRecord::decode(edited.as_slice()).unwrap().record
        else {
            panic!("not a contact");
        };
        assert!(contact.blocked && !contact.whitelisted);
        assert_eq!(contact.muted_until_timestamp, 7);
    }

    #[test]
    fn a_stored_group_record_takes_the_change_and_keeps_the_rest() {
        let record = StorageRecord {
            record: Some(Record::GroupV2(GroupV2Record {
                whitelisted: true,
                muted_until_timestamp: 7,
                ..Default::default()
            })),
        }
        .encode_to_vec();
        let edited = BLOCKED.in_group_record(&record).unwrap();
        let Some(Record::GroupV2(group)) = StorageRecord::decode(edited.as_slice()).unwrap().record
        else {
            panic!("not a group");
        };
        assert!(group.blocked && !group.whitelisted);
        assert_eq!(group.muted_until_timestamp, 7);
    }

    #[test]
    fn a_list_never_turns_profile_sharing_on() {
        assert_eq!(TRUSTED.after_list(true), BLOCKED);
        assert_eq!(BLOCKED.after_list(false), STRANGER);
        assert_eq!(TRUSTED.after_list(false), TRUSTED);
    }

    #[test]
    fn a_list_is_read_from_the_plain_or_the_dated_fields() {
        let uuid = Uuid::from_u128(1);
        let number = "+14155550123".to_owned();
        let group = vec![7; 32];
        let text = Blocked {
            acis: vec![uuid.to_string()],
            numbers: vec![number.clone()],
            group_ids: vec![group.clone()],
            ..Default::default()
        };
        let binary = Blocked {
            acis: Vec::new(),
            acis_binary: vec![uuid.as_bytes().to_vec()],
            ..text.clone()
        };
        let dated = Blocked {
            blocked_acis: vec![BlockedAci {
                aci_binary: Some(uuid.as_bytes().to_vec()),
                timestamp: Some(5),
            }],
            blocked_e164s: vec![BlockedE164 {
                e164: Some(number.clone()),
                timestamp: Some(5),
            }],
            blocked_groups: vec![BlockedGroup {
                group_id: Some(group.clone()),
                timestamp: None,
            }],
            ..Default::default()
        };
        let both = Blocked {
            acis: vec![Uuid::from_u128(2).to_string()],
            ..dated.clone()
        };
        for list in [text, binary, dated, both] {
            assert_eq!(
                Listed::read(&list),
                Some(Listed {
                    acis: [uuid].into(),
                    numbers: vec![number.clone()],
                    group_ids: vec![group.clone()],
                }),
                "{list:?}"
            );
        }
    }

    #[test]
    fn a_list_naming_only_a_group_keeps_the_dated_fields() {
        let list = Blocked {
            blocked_groups: vec![BlockedGroup {
                group_id: Some(vec![7; 32]),
                timestamp: Some(5),
            }],
            ..Default::default()
        };
        assert_eq!(Listed::read(&list).unwrap().group_ids, [vec![7; 32]]);
    }

    #[test]
    fn a_list_with_an_unreadable_entry_is_not_read_at_all() {
        let good = Uuid::from_u128(1).as_bytes().to_vec();
        let plain = Blocked {
            acis_binary: vec![good.clone(), vec![1]],
            ..Default::default()
        };
        let dated = |aci_binary| Blocked {
            blocked_acis: [Some(good.clone()), aci_binary]
                .map(|aci_binary| BlockedAci {
                    aci_binary,
                    timestamp: None,
                })
                .into(),
            ..Default::default()
        };
        let no_number = Blocked {
            blocked_e164s: vec![BlockedE164::default()],
            ..Default::default()
        };
        let no_group = Blocked {
            blocked_groups: vec![BlockedGroup::default()],
            ..Default::default()
        };
        for list in [
            plain,
            dated(Some(vec![1])),
            dated(None),
            no_number,
            no_group,
        ] {
            assert_eq!(Listed::read(&list), None, "{list:?}");
        }
    }
}
