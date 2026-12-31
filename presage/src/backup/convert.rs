use std::collections::HashMap;

use libsignal_service::{
    content::{Content, ContentBody, Metadata},
    groups_v2::{AccessRequired, GroupOperations, Role},
    prelude::{Timer, Uuid},
    proto::{
        attachment_pointer::{AttachmentIdentifier, Flags as AttachPointerFlags},
        backup::{
            self,
            chat_item::{DirectionalDetails, Item},
            file_pointer::locator_info::IntegrityCheck,
            message_attachment::Flag as AttachmentFlag,
        },
        body_range::AssociatedValue,
        data_message,
        sync_message::{self, Content as SyncContent},
        AttachmentPointer, BodyRange, DataMessage, EditMessage, GroupContextV2, Preview,
        SyncMessage,
    },
    protocol::{Aci, ServiceId},
    push_service::DEFAULT_DEVICE_ID,
    ServiceIdExt,
};

use super::group_change::{
    access_level, aci_bytes, group_operations, plan_group_update, GroupUpdate,
};
use super::ChatItem;
use crate::model::groups::{
    default_access_required, AccessControl, Group, Member, PendingMember, RequestingMember,
};
use crate::store::{BackupPollVote, BackupSendStatus, Thread};

/// Resolved identity of a backup recipient — either a contact's ACI or a group's master key.
pub struct RecipientInfo {
    pub service_id: Option<ServiceId>,
    pub group_master_key: Option<[u8; 32]>,
}

/// Extracts the identity of a backup `Recipient`, returning `(recipient_id, info)` or `None`
/// for unsupported destination types (e.g. distribution lists, release notes channel).
pub fn recipient_info(r: &backup::Recipient, our_aci: Aci) -> Option<(u64, RecipientInfo)> {
    use libsignal_service::proto::backup::recipient::Destination;
    let info = match r.destination.as_ref()? {
        Destination::Contact(c) => RecipientInfo {
            service_id: c.aci.as_deref().and_then(aci_bytes).map(ServiceId::Aci),
            group_master_key: None,
        },
        Destination::Group(g) if g.master_key.len() == 32 => RecipientInfo {
            service_id: None,
            group_master_key: g.master_key.as_slice().try_into().ok(),
        },
        Destination::Self_(_) => RecipientInfo {
            service_id: Some(ServiceId::Aci(our_aci)),
            group_master_key: None,
        },
        _ => return None,
    };
    Some((r.id, info))
}

/// Maps a backup `Chat` to a presage `Thread`, returning `(chat_id, thread)` or `None`
/// if the chat's recipient hasn't been resolved yet (e.g. unsupported destination type).
pub fn chat_to_thread(
    chat: &backup::Chat,
    recipients: &HashMap<u64, RecipientInfo>,
) -> Option<(u64, Thread)> {
    let ri = recipients.get(&chat.recipient_id)?;
    let thread = if let Some(key) = ri.group_master_key {
        Thread::Group(key)
    } else {
        Thread::Contact(ri.service_id?)
    };
    Some((chat.id, thread))
}

/// Gives a 1:1 chat's contact the disappearing-message timer its backed-up
/// chat has, whatever version the contact holds, and says whether that
/// changed it. The import runs while linking, before any message is
/// received, so nothing has set the contact's timer yet: neither its Recipient
/// frame nor a storage-service record carries one. A version of 0 is one the
/// backup left out, and counts as 1, the version a chat starts at, as
/// Signal-Desktop reads it. Stored as 0, it would let a timer change that
/// carries no version count as newer.
pub fn restore_chat_timer(
    contact: &mut crate::model::contacts::Contact,
    chat: &backup::Chat,
) -> bool {
    let restored = (
        timer_secs(chat.expiration_timer_ms).unwrap_or(0),
        chat.expire_timer_version.max(1),
    );
    let changed = (contact.expire_timer, contact.expire_timer_version) != restored;
    (contact.expire_timer, contact.expire_timer_version) = restored;
    changed
}

/// Converts a backup `FilePointer` to a wire-format `AttachmentPointer`. One the backup gives no
/// transit CDN location for keeps its metadata but has no `attachment_identifier`, which is how a
/// reader tells that it can't be downloaded.
fn file_pointer_to_attachment_pointer(
    fp: &backup::FilePointer,
    flags: Option<u32>,
) -> AttachmentPointer {
    let metadata = AttachmentPointer {
        content_type: fp.content_type.clone(),
        size: fp.locator_info.as_ref().map(|locator| locator.size),
        file_name: fp.file_name.clone(),
        flags,
        width: fp.width,
        height: fp.height,
        caption: fp.caption.clone(),
        blur_hash: fp.blur_hash.clone(),
        ..Default::default()
    };
    let Some(locator) = &fp.locator_info else {
        return metadata;
    };
    let Some(cdn_key) = locator.transit_cdn_key.as_deref().and_then(non_empty) else {
        return metadata;
    };

    AttachmentPointer {
        attachment_identifier: Some(AttachmentIdentifier::CdnKey(cdn_key)),
        cdn_number: locator.transit_cdn_number,
        key: (!locator.key.is_empty()).then(|| locator.key.clone()),
        digest: match &locator.integrity_check {
            Some(IntegrityCheck::EncryptedDigest(d)) => Some(d.clone()),
            Some(IntegrityCheck::PlaintextHash(_)) | None => None,
        },
        upload_timestamp: locator.transit_tier_upload_timestamp,
        incremental_mac: fp.incremental_mac.clone(),
        chunk_size: fp.incremental_mac_chunk_size,
        ..metadata
    }
}

/// Converts a `MessageAttachment` to a wire-format `AttachmentPointer`, mapping backup flag
/// values to their wire equivalents (they differ — e.g. backup Gif = 3, wire Gif = 8).
fn message_attachment_to_pointer(ma: &backup::MessageAttachment) -> AttachmentPointer {
    // Backup Gif = 3, wire Gif = 8 — values differ, so we map explicitly.
    let flags = match AttachmentFlag::try_from(ma.flag).unwrap_or(AttachmentFlag::None) {
        AttachmentFlag::None => None,
        AttachmentFlag::VoiceMessage => Some(AttachPointerFlags::VoiceMessage as u32),
        AttachmentFlag::Borderless => Some(AttachPointerFlags::Borderless as u32),
        AttachmentFlag::Gif => Some(AttachPointerFlags::Gif as u32),
    };
    let pointer = match ma.pointer.as_ref() {
        Some(fp) => file_pointer_to_attachment_pointer(fp, flags),
        None => AttachmentPointer {
            flags,
            ..Default::default()
        },
    };
    AttachmentPointer {
        client_uuid: ma.client_uuid.clone(),
        ..pointer
    }
}

/// Converts a backup `Text`'s body ranges — @-mentions and text styles — to their
/// wire form. Without this the body keeps its U+FFFC placeholder per mention but
/// loses the target, so imported history renders a blank gap where the `@Name`
/// should be.
///
/// Backup makes `start`/`length` required and carries the mentioned ACI as raw
/// bytes, where the wire form has them optional and takes those bytes as-is in its
/// binary field. The `Style` values are identical. A range with no associated value
/// is dropped, as the backup spec requires.
fn backup_body_ranges_to_wire(text: Option<&backup::Text>) -> Vec<BodyRange> {
    let Some(text) = text else {
        return Vec::new();
    };
    text.body_ranges
        .iter()
        .filter_map(|br| {
            let associated_value = match br.associated_value.as_ref()? {
                backup::body_range::AssociatedValue::MentionAci(aci) => {
                    AssociatedValue::MentionAciBinary(aci.clone())
                }
                backup::body_range::AssociatedValue::Style(style) => AssociatedValue::Style(*style),
            };
            Some(BodyRange {
                start: Some(br.start),
                length: Some(br.length),
                associated_value: Some(associated_value),
            })
        })
        .collect()
}

/// Signal-Android's marker for a quoted view-once; the wire's `Quote.Type` has no value for one.
const VIEW_ONCE_CONTENT_TYPE: &str = "application/x-signal-view-once";

fn backup_quote_attachments(q: &backup::Quote) -> Vec<data_message::quote::QuotedAttachment> {
    if q.r#type() == backup::quote::Type::ViewOnce {
        return vec![data_message::quote::QuotedAttachment {
            content_type: Some(VIEW_ONCE_CONTENT_TYPE.to_string()),
            ..Default::default()
        }];
    }
    q.attachments
        .iter()
        .map(|attachment| data_message::quote::QuotedAttachment {
            content_type: attachment.content_type.clone(),
            file_name: attachment.file_name.clone(),
            thumbnail: attachment
                .thumbnail
                .as_ref()
                .map(message_attachment_to_pointer),
        })
        .collect()
}

/// Converts a backup `Quote` to a wire-format `DataMessage::Quote`. Returns `None` if the
/// quoted author can't be resolved to an ACI (required by the wire format).
fn backup_quote_to_dm_quote(
    q: &backup::Quote,
    recipients: &HashMap<u64, RecipientInfo>,
) -> Option<data_message::Quote> {
    let author_aci = recipients.get(&q.author_id)?.service_id?.aci()?;
    let author_aci_bytes = Into::<Uuid>::into(author_aci).into_bytes();

    let dm_type = match q.r#type() {
        backup::quote::Type::GiftBadge => data_message::quote::Type::GiftBadge as i32,
        backup::quote::Type::Poll => data_message::quote::Type::Poll as i32,
        _ => data_message::quote::Type::Normal as i32,
    };

    Some(data_message::Quote {
        id: q.target_sent_timestamp,
        author_aci: Some(author_aci.service_id_string()),
        author_aci_binary: Some(author_aci_bytes.to_vec()),
        text: q.text.as_ref().map(|t| t.body.clone()),
        attachments: backup_quote_attachments(q),
        body_ranges: backup_body_ranges_to_wire(q.text.as_ref()),
        r#type: Some(dm_type),
    })
}

/// Converts a backup `LinkPreview` to a wire-format `Preview`.
fn backup_link_preview_to_preview(lp: &backup::LinkPreview) -> Preview {
    Preview {
        url: Some(lp.url.clone()),
        title: lp.title.clone(),
        image: lp
            .image
            .as_ref()
            .map(|fp| file_pointer_to_attachment_pointer(fp, None)),
        description: lp.description.clone(),
        date: lp.date,
    }
}

/// Converts a backup `Sticker` to a wire-format `DataMessage::Sticker`.
fn backup_sticker_to_dm_sticker(s: &backup::Sticker) -> data_message::Sticker {
    data_message::Sticker {
        pack_id: Some(s.pack_id.clone()),
        pack_key: Some(s.pack_key.clone()),
        sticker_id: Some(s.sticker_id),
        data: s
            .data
            .as_ref()
            .map(|fp| file_pointer_to_attachment_pointer(fp, None)),
        emoji: s.emoji.clone(),
    }
}

/// Converts backup reactions (stored as a list on the parent message) into individual
/// `Content` objects matching Signal's wire format, where each reaction is its own envelope.
fn reactions_to_contents(
    reactions: &[backup::Reaction],
    parent_item: &ChatItem,
    parent_timestamp: u64,
    recipients: &HashMap<u64, RecipientInfo>,
    thread: &Thread,
    our_aci: Aci,
) -> Vec<ImportedContent> {
    let parent_author_aci = recipients
        .get(&parent_item.author_id)
        .and_then(|r| r.service_id)
        .and_then(|s| s.aci())
        .unwrap_or(our_aci);
    let parent_author_aci_bytes = Into::<Uuid>::into(parent_author_aci).into_bytes();

    // Clients export either a timestamp or an index here, so only the order means anything.
    let mut reactions: Vec<&backup::Reaction> = reactions.iter().collect();
    reactions.sort_by_key(|reaction| reaction.sort_order);

    reactions
        .into_iter()
        .filter_map(|reaction| {
            let author = recipients.get(&reaction.author_id)?.service_id?;
            let dm_reaction = DataMessage {
                reaction: Some(data_message::Reaction {
                    emoji: Some(reaction.emoji.clone()),
                    remove: Some(false),
                    target_author_aci: Some(parent_author_aci.service_id_string()),
                    target_author_aci_binary: Some(parent_author_aci_bytes.to_vec()),
                    target_sent_timestamp: Some(parent_timestamp),
                }),
                timestamp: Some(reaction.sent_timestamp),
                ..Default::default()
            };
            Some(ImportedContent {
                content: dm_content(
                    dm_reaction,
                    author,
                    thread,
                    our_aci,
                    reaction.sent_timestamp,
                ),
                thread: thread.clone(),
                // A backup `Reaction` carries only when it was sent, so that is
                // the best arrival there is for it.
                received_at_ms: reaction.sent_timestamp,
            })
        })
        .collect()
}

/// A row the import is about to write, together with the arrival time it must
/// be stamped with. The importer cannot read the clock for this: a backup
/// replays history the exporting device received long ago, and stamping it
/// `now` makes every imported conversation look like it arrived this second.
pub struct ImportedContent {
    pub content: Content,
    pub thread: Thread,
    /// When the exporting device learned of this row — `dateReceived` for a
    /// directional message, and the row's own timestamp for everything the
    /// backup dates but does not address to a direction (reactions, call
    /// updates, block/unblock rows).
    pub received_at_ms: u64,
}

/// The item that dates a message. An edited message is exported as its
/// latest version, dated by the edit, with every earlier version under
/// `revisions`, oldest first — and the oldest is when the message was sent
/// and arrived. An item nobody edited dates itself.
fn first_version(item: &ChatItem) -> &ChatItem {
    item.revisions.first().unwrap_or(item)
}

/// The sent timestamp a message's row is stored under and addressed by.
fn chat_item_sent_ms(item: &ChatItem) -> u64 {
    first_version(item).date_sent
}

/// When one version of a message reached the exporting device. Only a
/// directional `ChatItem` records that; a `0` there means the backup left it
/// out, and the send time stands in, the same substitution migration 17 made
/// for the whole column.
fn arrival_ms(item: &ChatItem) -> u64 {
    let date_received = match item.directional_details.as_ref() {
        Some(DirectionalDetails::Incoming(inc)) => Some(inc.date_received),
        Some(DirectionalDetails::Outgoing(out)) => Some(out.date_received),
        _ => None,
    };
    date_received.filter(|ms| *ms > 0).unwrap_or(item.date_sent)
}

/// A disappearing-message timer the backup keeps in milliseconds, in the
/// whole seconds the wire's `expire_timer` carries. `None` for no timer.
fn timer_secs(ms: Option<u64>) -> Option<u32> {
    ms.map(|ms| (ms / 1000) as u32).filter(|secs| *secs > 0)
}

/// When the primary started a disappearing message's countdown, as the
/// backup records it in `expireStartDate`.
fn recorded_start(item: &ChatItem) -> Option<u64> {
    item.expire_start_date.filter(|ms| *ms > 0)
}

/// When a disappearing message's countdown starts on this device, or `None`
/// for a message with no countdown: one that never disappears, or one whose
/// countdown hasn't started on the primary either. That is the start the
/// backup recorded. Where it recorded none, a countdown that should have
/// started starts at `imported_at_ms`, as Signal-iOS's importer starts it:
/// one we received and read, or one we sent that reached every recipient.
/// Signal-Android's exporter fills in the start for exactly those two, so
/// one still missing means the primary never started it. Backdating it to
/// the message's arrival would delete here, or leave out of the import, a
/// message the primary still shows. Any other message waits: a received one
/// starts when it is read here, and one we sent that is pending or failed
/// does not count down at all.
fn disappearing_since(item: &ChatItem, imported_at_ms: u64) -> Option<u64> {
    timer_secs(item.expires_in_ms)?;
    if let Some(started_ms) = recorded_start(item) {
        return Some(started_ms);
    }
    let started = match item.directional_details.as_ref()? {
        DirectionalDetails::Outgoing(out) => out.send_status.iter().all(|status| {
            !matches!(
                status.delivery_status,
                Some(
                    backup::send_status::DeliveryStatus::Pending(_)
                        | backup::send_status::DeliveryStatus::Failed(_)
                )
            )
        }),
        DirectionalDetails::Incoming(inc) => inc.read || opened_view_once(item),
        DirectionalDetails::Directionless(_) => false,
    };
    started.then_some(imported_at_ms)
}

/// Whether a disappearing message's countdown had run out by `now_ms`, so it
/// is already gone from the phone. Signal-Desktop leaves such a message out of
/// an import, and so does this: Signal-Android's link backup leaves out only
/// what had expired when it exported, so a message that expires in the minutes
/// before the import still arrives. Only a start the backup recorded counts:
/// one it doesn't record hasn't run on the primary. A message is due at its
/// deadline, as the stores' own expiry has it.
pub fn expired_before(item: &ChatItem, now_ms: u64) -> bool {
    timer_secs(item.expires_in_ms)
        .zip(recorded_start(item))
        .is_some_and(|(secs, started_ms)| started_ms + u64::from(secs) * 1000 <= now_ms)
}

/// Converts a single backup `ChatItem` into zero or more rows to import.
///
/// Returns the main message first, then one entry per reaction and one hidden
/// `EditMessage` entry per version the message was edited through, each
/// reconstructed as the envelope a live client would have stored.
///
/// Pure dispatcher: each item kind has its own helper. Update rows are
/// reconstructed as the wire message a live client would have received for
/// the same event — a sync `call_event`, a `MessageRequestResponse`, a
/// `DataMessage` carrying a timer flag, a pin, a poll end, or an encrypted
/// group change — so everything that reads stored history sees no
/// difference between imported and live rows.
///
/// Dropped, with nothing stored: unknown item kinds, and the update kinds
/// with no wire form at all — profile-name and learned-name changes, thread
/// merges, session switchovers, and every `SimpleUpdate` other than
/// block/unblock. Those are client-local notifications a live client
/// synthesises for itself, and would need a row that is not a `Content`.
///
/// `group_ops` caches the group operations per master key across the import;
/// deriving them is elliptic-curve work, and a backup has many rows per group.
/// Holds a group change back so that the items a primary wrote for one
/// group state change import as the single batch the wire carried.
///
/// Desktop exports a batched change as one item with one update per
/// action. The phone apps export one item per action, every one of them
/// at the instant of the change, from the same author, in the same chat.
/// Stored rows are keyed by thread, time and sender, so those items would
/// overwrite each other and only the last member added would survive.
/// Absorbing the run into its first item gives both exports the same shape.
///
/// `next` is absorbed into `pending` when both are group changes of the
/// same chat, author and instant. Otherwise the caller gets back whatever
/// is now ready to import, in order: the pending item, if a different item
/// ended its run, and `next` itself unless it starts a run of its own.
pub fn coalesce_group_changes(pending: &mut Option<ChatItem>, next: ChatItem) -> Vec<ChatItem> {
    let mut ready = Vec::new();
    match pending.take() {
        Some(mut held) if same_group_change_run(&held, &next) => {
            if let (Some(into), Some(from)) = (
                group_change_updates_mut(&mut held),
                group_change_updates(&next),
            ) {
                into.extend(from.iter().cloned());
            }
            *pending = Some(held);
            return ready;
        }
        Some(held) => ready.push(held),
        None => {}
    }
    if group_change_updates(&next).is_some() {
        *pending = Some(next);
    } else {
        ready.push(next);
    }
    ready
}

fn same_group_change_run(held: &ChatItem, next: &ChatItem) -> bool {
    held.chat_id == next.chat_id
        && held.author_id == next.author_id
        && held.date_sent == next.date_sent
        && group_change_updates(next).is_some()
}

fn group_change_updates(item: &ChatItem) -> Option<&Vec<backup::group_change_chat_update::Update>> {
    use backup::chat_update_message::Update;
    match item.item.as_ref()? {
        Item::UpdateMessage(backup::ChatUpdateMessage {
            update: Some(Update::GroupChange(gc)),
        }) => Some(&gc.updates),
        _ => None,
    }
}

fn group_change_updates_mut(
    item: &mut ChatItem,
) -> Option<&mut Vec<backup::group_change_chat_update::Update>> {
    use backup::chat_update_message::Update;
    match item.item.as_mut()? {
        Item::UpdateMessage(backup::ChatUpdateMessage {
            update: Some(Update::GroupChange(gc)),
        }) => Some(&mut gc.updates),
        _ => None,
    }
}

pub fn chat_item_to_contents(
    item: &ChatItem,
    recipients: &HashMap<u64, RecipientInfo>,
    chats: &HashMap<u64, Thread>,
    group_ops: &mut HashMap<[u8; 32], GroupOperations>,
    our_aci: Aci,
    imported_at_ms: u64,
) -> Vec<ImportedContent> {
    use backup::chat_update_message::Update;

    let Some(thread) = chats.get(&item.chat_id).cloned() else {
        return vec![];
    };
    let timestamp = chat_item_sent_ms(item);

    let mut rows = match item.item.as_ref() {
        Some(Item::StandardMessage(sm)) => {
            standard_message_to_contents(sm, item, &thread, recipients, our_aci, timestamp)
        }
        Some(Item::StickerMessage(sm)) => {
            sticker_message_to_contents(sm, item, &thread, recipients, our_aci, timestamp)
        }
        Some(Item::ViewOnceMessage(vo)) => {
            view_once_message_to_contents(vo, item, &thread, recipients, our_aci, timestamp)
        }
        Some(Item::Poll(poll)) => {
            poll_to_contents(poll, item, &thread, recipients, our_aci, timestamp)
        }
        Some(Item::RemoteDeletedMessage(_) | Item::AdminDeletedMessage(_)) => {
            deleted_message_to_contents(item, &thread, recipients, our_aci, timestamp)
        }
        Some(Item::UpdateMessage(cu)) => match cu.update.as_ref() {
            Some(Update::IndividualCall(_)) => {
                individual_call_to_contents(cu, &thread, our_aci, timestamp)
            }
            Some(Update::GroupCall(_)) => {
                group_call_to_contents(cu, &thread, recipients, group_ops, our_aci, timestamp)
            }
            Some(Update::SimpleUpdate(_)) => {
                simple_update_to_contents(cu, &thread, our_aci, timestamp)
            }
            Some(update) => update_row(
                update, item, &thread, recipients, group_ops, our_aci, timestamp,
            ),
            None => vec![],
        },
        _ => vec![],
    };
    if let Some(started_ms) = disappearing_since(item, imported_at_ms) {
        start_transcript_countdown(rows.first_mut(), started_ms);
    }
    rows
}

/// A message we sent is stored as a `Sent` transcript, which says when its
/// disappearing countdown started, as it does live. The message's own row
/// comes first in what [`chat_item_to_contents`] returns.
fn start_transcript_countdown(row: Option<&mut ImportedContent>, started_ms: u64) {
    if let Some(ImportedContent {
        content:
            Content {
                body:
                    ContentBody::SynchronizeMessage(SyncMessage {
                        content: Some(SyncContent::Sent(sent)),
                        ..
                    }),
                ..
            },
        ..
    }) = row
    {
        sent.expiration_start_timestamp = Some(started_ms);
    }
}

/// One imported row for an update that is a `DataMessage` on the wire: a
/// timer change, a pin, a poll end, or a group change. The backup dates
/// such a row but records no arrival for it, so the send time stands in —
/// as it does for the call and block rows. Kinds with no wire form yield
/// nothing; the calls and block/unblock are routed before this.
fn update_row(
    update: &backup::chat_update_message::Update,
    item: &ChatItem,
    thread: &Thread,
    recipients: &HashMap<u64, RecipientInfo>,
    group_ops: &mut HashMap<[u8; 32], GroupOperations>,
    our_aci: Aci,
    timestamp: u64,
) -> Vec<ImportedContent> {
    use backup::chat_update_message::Update;

    let author = item_author(item, recipients, our_aci);
    let (sender, dm) = match update {
        Update::ExpirationTimerChange(timer) => (
            author,
            DataMessage {
                flags: Some(data_message::Flags::ExpirationTimerUpdate as u32),
                expire_timer: Some((timer.expires_in_ms / 1000) as u32),
                ..Default::default()
            },
        ),
        Update::PollTerminate(pt) => (
            author,
            DataMessage {
                poll_terminate: Some(data_message::PollTerminate {
                    target_sent_timestamp: Some(pt.target_sent_timestamp),
                }),
                ..Default::default()
            },
        ),
        // The wire form names the pinned message by author, so a pin whose
        // author the backup cannot resolve has no wire form.
        Update::PinMessage(pin) => {
            let Some(target_author) = recipients.get(&pin.author_id).and_then(|r| r.service_id)
            else {
                return vec![];
            };
            (
                author,
                DataMessage {
                    pin_message: Some(data_message::PinMessage {
                        target_author_aci_binary: Some(
                            target_author.raw_uuid().as_bytes().to_vec(),
                        ),
                        target_sent_timestamp: Some(pin.target_sent_timestamp),
                        pin_duration: None,
                    }),
                    ..Default::default()
                },
            )
        }
        Update::GroupChange(gc) => {
            let Some(row) = group_change_data_message(gc, thread, group_ops, author, our_aci)
            else {
                return vec![];
            };
            row
        }
        _ => return vec![],
    };
    let dm = DataMessage {
        timestamp: Some(timestamp),
        ..dm
    };
    vec![ImportedContent {
        content: dm_content(dm, sender, thread, our_aci, timestamp),
        thread: thread.clone(),
        received_at_ms: timestamp,
    }]
}

/// Rebuilds a backup group update as the `DataMessage` a live member would
/// have received for it: a `GroupContextV2` carrying the change, encrypted
/// under the group's own key, from the member who made it. A batch of
/// updates is one row, as it is one message live: the row is keyed by
/// thread, time and sender, and the change it carries holds every update's
/// actions, so the reader renders one line per change.
fn group_change_data_message(
    gc: &backup::GroupChangeChatUpdate,
    thread: &Thread,
    group_ops: &mut HashMap<[u8; 32], GroupOperations>,
    author: ServiceId,
    our_aci: Aci,
) -> Option<(ServiceId, DataMessage)> {
    let Thread::Group(master_key) = thread else {
        return None;
    };
    if gc.updates.is_empty() {
        return None;
    }
    let ops = group_ops_for(group_ops, *master_key);
    let fallback_editor = author.aci().unwrap_or(our_aci);
    let (editor, update) = plan_group_update(&gc.updates, ops, our_aci, fallback_editor)?;
    let (revision, group_change) = match update {
        GroupUpdate::Created => (Some(0), None),
        GroupUpdate::Change(change) => (None, Some(change)),
    };
    let dm = DataMessage {
        group_v2: Some(GroupContextV2 {
            master_key: Some(master_key.to_vec()),
            revision,
            group_change,
        }),
        ..Default::default()
    };
    Some((ServiceId::Aci(editor), dm))
}

fn group_ops_for(
    group_ops: &mut HashMap<[u8; 32], GroupOperations>,
    master_key: [u8; 32],
) -> &GroupOperations {
    group_ops
        .entry(master_key)
        .or_insert_with(|| group_operations(master_key))
}

/// Who a backup item says did it, or ourselves when the backup cannot say.
/// Update items are directionless, so this is the only sender they have.
fn item_author(
    item: &ChatItem,
    recipients: &HashMap<u64, RecipientInfo>,
    our_aci: Aci,
) -> ServiceId {
    recipients
        .get(&item.author_id)
        .and_then(|r| r.service_id)
        .unwrap_or(ServiceId::Aci(our_aci))
}

/// Restored state for a backup message row that the wire `Content` cannot
/// carry: read and viewed state, when a received message's disappearing
/// countdown started, and per-recipient send status. Arrival time is not among
/// them — it is stamped at save time from [`ImportedContent`], which also
/// reaches the rows this hook cannot address: directionless updates, and
/// reactions, whose row is keyed by their own timestamp rather than the item's.
pub struct BackupMessageState {
    pub thread: Thread,
    /// The sent timestamp of the row the state is restored onto.
    pub ts: u64,
    /// `Some` for incoming rows, `None` for outgoing.
    pub read: Option<bool>,
    /// An incoming view-once the primary already opened.
    pub viewed: bool,
    /// When an incoming disappearing message's countdown started, if it
    /// has. An outgoing message's start rides on its `Sent` transcript, as
    /// it does live.
    pub expire_started_ms: Option<u64>,
    pub send_states: Vec<(String, BackupSendStatus, u64)>,
}

/// The primary exports a view-once's attachment only while it is unopened, so
/// one without an attachment in the archive was opened.
fn opened_view_once(item: &ChatItem) -> bool {
    matches!(&item.item, Some(Item::ViewOnceMessage(vo)) if vo.attachment.is_none())
}

/// Extract read / per-recipient send state from a backup `ChatItem` so the
/// store can restore them after the row is saved — the wire `Content` the
/// converter produces carries neither. Read state belongs to the message's
/// own row; delivery state to its latest version's, which is the version the
/// message shows and where a receipt for it lands. Returns `None` when the
/// chat is unknown or directional details are absent.
fn chat_item_backup_state(
    item: &ChatItem,
    recipients: &HashMap<u64, RecipientInfo>,
    chats: &HashMap<u64, Thread>,
    imported_at_ms: u64,
) -> Option<BackupMessageState> {
    let thread = chats.get(&item.chat_id).cloned()?;
    match item.directional_details.as_ref()? {
        DirectionalDetails::Incoming(inc) => Some(BackupMessageState {
            thread,
            ts: chat_item_sent_ms(item),
            read: Some(inc.read),
            viewed: opened_view_once(item),
            expire_started_ms: disappearing_since(item, imported_at_ms),
            send_states: Vec::new(),
        }),
        DirectionalDetails::Outgoing(out) => {
            let send_states = out
                .send_status
                .iter()
                .filter_map(|s| {
                    let recipient = recipients
                        .get(&s.recipient_id)
                        .and_then(|r| r.service_id)
                        .map(|sid| sid.service_id_string())?;
                    let status = match s.delivery_status.as_ref()? {
                        backup::send_status::DeliveryStatus::Sent(_) => BackupSendStatus::Sent,
                        backup::send_status::DeliveryStatus::Delivered(_) => {
                            BackupSendStatus::Delivered
                        }
                        backup::send_status::DeliveryStatus::Read(_) => BackupSendStatus::Read,
                        backup::send_status::DeliveryStatus::Viewed(_) => BackupSendStatus::Viewed,
                        // Pending / Skipped / Failed → no tick (Sent fallback).
                        _ => return None,
                    };
                    Some((recipient, status, s.timestamp))
                })
                .collect();
            Some(BackupMessageState {
                thread,
                ts: item.date_sent,
                read: None,
                viewed: false,
                expire_started_ms: None,
                send_states,
            })
        }
        _ => None, // Directionless
    }
}

/// The message's state and, behind it, one for each hidden edit row of an
/// incoming message, marking it read: the rows are stored unread, and the
/// message's own read state is the one that counts, as on Desktop.
pub fn chat_item_backup_states(
    item: &ChatItem,
    recipients: &HashMap<u64, RecipientInfo>,
    chats: &HashMap<u64, Thread>,
    imported_at_ms: u64,
) -> Vec<BackupMessageState> {
    let Some(thread) = chats.get(&item.chat_id) else {
        return vec![];
    };
    let incoming_edits = matches!(item.item, Some(Item::StandardMessage(_)))
        && matches!(
            item.directional_details,
            Some(DirectionalDetails::Incoming(_))
        );
    let edit_rows_read =
        edits(item)
            .filter(|_| incoming_edits)
            .map(|(_, version)| BackupMessageState {
                thread: thread.clone(),
                ts: version.date_sent,
                read: Some(true),
                viewed: false,
                expire_started_ms: None,
                send_states: Vec::new(),
            });
    chat_item_backup_state(item, recipients, chats, imported_at_ms)
        .into_iter()
        .chain(edit_rows_read)
        .collect()
}

/// The thread, sent timestamp and sender the importer stored a message's row
/// under, which a restore hook needs to find that row again.
fn stored_row_address(
    item: &ChatItem,
    recipients: &HashMap<u64, RecipientInfo>,
    chats: &HashMap<u64, Thread>,
    our_aci: Aci,
) -> Option<(Thread, u64, ServiceId)> {
    Some((
        chats.get(&item.chat_id).cloned()?,
        chat_item_sent_ms(item),
        message_sender(item, recipients, our_aci)?,
    ))
}

/// A message that is pinned on the primary device, addressed like the row the
/// importer stored for it.
pub struct BackupPin {
    pub thread: Thread,
    /// The pinned message's sent timestamp.
    pub ts: u64,
    /// The pinned message's author — the stored row's sender.
    pub author: ServiceId,
    pub pinned_at_ms: u64,
    /// `None` when the pin never expires.
    pub expires_at_ms: Option<u64>,
}

/// Extract the pin a backup `ChatItem` carries, if any. Only message kinds the
/// importer stores a row for can be pinned here — a pin on anything else would
/// point at a message this device doesn't have. An unset expiry is read as
/// never expiring.
pub fn chat_item_pin(
    item: &ChatItem,
    recipients: &HashMap<u64, RecipientInfo>,
    chats: &HashMap<u64, Thread>,
    our_aci: Aci,
) -> Option<BackupPin> {
    use backup::chat_item::pin_details::PinExpiry;

    let pin = item.pin_details.as_ref()?;
    if !matches!(
        item.item,
        Some(
            Item::StandardMessage(_)
                | Item::StickerMessage(_)
                | Item::ViewOnceMessage(_)
                | Item::Poll(_)
        )
    ) {
        return None;
    }
    let (thread, ts, author) = stored_row_address(item, recipients, chats, our_aci)?;
    Some(BackupPin {
        thread,
        ts,
        author,
        pinned_at_ms: pin.pinned_at_timestamp,
        expires_at_ms: match pin.pin_expiry {
            Some(PinExpiry::PinExpiresAtTimestamp(at)) => Some(at),
            Some(PinExpiry::PinNeverExpires(_)) | None => None,
        },
    })
}

/// The votes and the end of a poll, addressed like the row the importer
/// stored for it.
pub struct BackupPoll {
    pub thread: Thread,
    /// The poll's sent timestamp.
    pub ts: u64,
    /// The poll's author — the stored row's sender.
    pub author: ServiceId,
    pub votes: Vec<BackupPollVote>,
    /// `None` while the poll is open. A backup poll records only that it
    /// ended, so an ended poll ends at its own send time, as Signal-Desktop's
    /// import has it.
    pub ended_at_ms: Option<u64>,
}

/// Extract the votes and the end of a backup `Poll`. The backup lists votes
/// per option, while a live client keeps one vote per voter carrying every
/// option they chose, so votes are grouped by voter, in option order, as
/// Signal-Desktop's import groups them. A voter the backup cannot resolve is
/// left out.
pub fn chat_item_poll(
    item: &ChatItem,
    recipients: &HashMap<u64, RecipientInfo>,
    chats: &HashMap<u64, Thread>,
    our_aci: Aci,
) -> Option<BackupPoll> {
    let Some(Item::Poll(poll)) = item.item.as_ref() else {
        return None;
    };
    let (thread, ts, author) = stored_row_address(item, recipients, chats, our_aci)?;
    let mut votes: Vec<BackupPollVote> = Vec::new();
    for (index, option) in (0u32..).zip(&poll.options) {
        for vote in &option.votes {
            let Some(voter) = recipients.get(&vote.voter_id).and_then(|r| r.service_id) else {
                continue;
            };
            match votes.iter_mut().find(|v| v.voter == voter) {
                Some(theirs) => theirs.option_indexes.push(index),
                None => votes.push(BackupPollVote {
                    voter,
                    option_indexes: vec![index],
                    vote_count: vote.vote_count,
                }),
            }
        }
    }
    Some(BackupPoll {
        thread,
        ts,
        author,
        votes,
        ended_at_ms: poll.has_ended.then_some(ts),
    })
}

/// A message deleted for everyone, addressed like the row the importer stored
/// for it.
pub struct BackupDeletion {
    pub thread: Thread,
    pub ts: u64,
    pub author: ServiceId,
    /// The group admin who deleted it. `None` when its author did, or when the
    /// admin can't be resolved.
    pub admin: Option<ServiceId>,
    /// The backup doesn't record when it was deleted, so this is when the
    /// message arrived.
    pub deleted_at_ms: u64,
}

pub fn chat_item_deletion(
    item: &ChatItem,
    recipients: &HashMap<u64, RecipientInfo>,
    chats: &HashMap<u64, Thread>,
    our_aci: Aci,
) -> Option<BackupDeletion> {
    let admin = match item.item.as_ref()? {
        Item::RemoteDeletedMessage(_) => None,
        Item::AdminDeletedMessage(deleted) => recipients
            .get(&deleted.admin_id)
            .and_then(|admin| admin.service_id),
        _ => return None,
    };
    let (thread, ts, author) = stored_row_address(item, recipients, chats, our_aci)?;
    Some(BackupDeletion {
        thread,
        ts,
        author,
        admin: admin.filter(|admin| *admin != author),
        deleted_at_ms: arrival_ms(item),
    })
}

/// An edited message and the versions it replaced, addressed like the row
/// the importer stored for it.
#[derive(Debug, Clone)]
pub struct BackupEdit {
    pub thread: Thread,
    /// The sent timestamp of the message as it was first sent.
    pub ts: u64,
    /// The edited message's author — the stored row's sender.
    pub author: ServiceId,
    /// When the version the row holds was sent.
    pub edited_at_ms: u64,
    /// Every version before the one the row holds, oldest first.
    pub earlier: Vec<BackupMessageVersion>,
}

/// A version an edit replaced: what the message said, and when that
/// version was sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupMessageVersion {
    pub sent_ms: u64,
    pub text: Option<String>,
}

/// Extract the edit a backup `ChatItem` carries, if any. Only a standard
/// message is both editable and stored by the importer.
pub fn chat_item_edit(
    item: &ChatItem,
    recipients: &HashMap<u64, RecipientInfo>,
    chats: &HashMap<u64, Thread>,
    our_aci: Aci,
) -> Option<BackupEdit> {
    if item.revisions.is_empty() || !matches!(item.item, Some(Item::StandardMessage(_))) {
        return None;
    }
    let (thread, ts, author) = stored_row_address(item, recipients, chats, our_aci)?;
    Some(BackupEdit {
        thread,
        ts,
        author,
        edited_at_ms: item.date_sent,
        earlier: item
            .revisions
            .iter()
            .map(|version| BackupMessageVersion {
                sent_ms: version.date_sent,
                text: standard_text(version),
            })
            .collect(),
    })
}

/// The text of a standard message, and nothing for any other kind.
fn standard_text(item: &ChatItem) -> Option<String> {
    match item.item.as_ref()? {
        Item::StandardMessage(sm) => sm.text.as_ref().map(|t| t.body.clone()),
        _ => None,
    }
}

/// Build a `DataMessage` for a backup `StandardMessage` (text + attachments +
/// quote + link previews), then hand off to the shared envelope/reactions
/// wrapper.
fn standard_message_to_contents(
    sm: &backup::StandardMessage,
    item: &ChatItem,
    thread: &Thread,
    recipients: &HashMap<u64, RecipientInfo>,
    our_aci: Aci,
    timestamp: u64,
) -> Vec<ImportedContent> {
    let dm = standard_data_message(sm, recipients, timestamp);
    let mut rows = wrap_dm_with_reactions(
        dm,
        &sm.reactions,
        item,
        thread,
        recipients,
        our_aci,
        timestamp,
    );
    rows.extend(edit_rows(item, thread, recipients, our_aci));
    rows
}

/// The wire form of one version of a standard message, dated `timestamp`.
fn standard_data_message(
    sm: &backup::StandardMessage,
    recipients: &HashMap<u64, RecipientInfo>,
    timestamp: u64,
) -> DataMessage {
    DataMessage {
        body: sm.text.as_ref().map(|t| t.body.clone()),
        body_ranges: backup_body_ranges_to_wire(sm.text.as_ref()),
        attachments: sm
            .attachments
            .iter()
            .map(message_attachment_to_pointer)
            .collect(),
        quote: sm
            .quote
            .as_ref()
            .and_then(|q| backup_quote_to_dm_quote(q, recipients)),
        preview: sm
            .link_preview
            .iter()
            .map(backup_link_preview_to_preview)
            .collect(),
        timestamp: Some(timestamp),
        ..Default::default()
    }
}

/// Each version after the first, with the version it replaced.
fn edits(item: &ChatItem) -> impl Iterator<Item = (&ChatItem, &ChatItem)> {
    item.revisions
        .iter()
        .zip(item.revisions.iter().skip(1).chain(std::iter::once(item)))
}

/// One hidden `EditMessage` row per version after the first, as a live edit
/// leaves one: at that version's sent time, naming the version before it.
fn edit_rows(
    item: &ChatItem,
    thread: &Thread,
    recipients: &HashMap<u64, RecipientInfo>,
    our_aci: Aci,
) -> Vec<ImportedContent> {
    let Some(sender) = message_sender(item, recipients, our_aci) else {
        return vec![];
    };
    edits(item)
        .filter_map(|(previous, version)| {
            let Some(Item::StandardMessage(sm)) = version.item.as_ref() else {
                return None;
            };
            Some(ImportedContent {
                content: Content {
                    metadata: imported_metadata(sender, ServiceId::Aci(our_aci), version.date_sent),
                    body: ContentBody::EditMessage(EditMessage {
                        target_sent_timestamp: Some(previous.date_sent),
                        data_message: Some(DataMessage {
                            expire_timer: timer_secs(item.expires_in_ms),
                            ..standard_data_message(sm, recipients, version.date_sent)
                        }),
                    }),
                },
                thread: thread.clone(),
                received_at_ms: arrival_ms(version),
            })
        })
        .collect()
}

/// Build a `DataMessage` for a backup `StickerMessage`, then hand off to the
/// shared envelope/reactions wrapper.
fn sticker_message_to_contents(
    sm: &backup::StickerMessage,
    item: &ChatItem,
    thread: &Thread,
    recipients: &HashMap<u64, RecipientInfo>,
    our_aci: Aci,
    timestamp: u64,
) -> Vec<ImportedContent> {
    let dm = DataMessage {
        sticker: sm.sticker.as_ref().map(backup_sticker_to_dm_sticker),
        timestamp: Some(timestamp),
        ..Default::default()
    };
    wrap_dm_with_reactions(
        dm,
        &sm.reactions,
        item,
        thread,
        recipients,
        our_aci,
        timestamp,
    )
}

/// Build the `PollCreate` a live client would have received for a backup
/// `Poll`, then hand off to the shared envelope/reactions wrapper. The poll's
/// votes and end have no place on the wire message; [`chat_item_poll`]
/// carries them to the store.
fn poll_to_contents(
    poll: &backup::Poll,
    item: &ChatItem,
    thread: &Thread,
    recipients: &HashMap<u64, RecipientInfo>,
    our_aci: Aci,
    timestamp: u64,
) -> Vec<ImportedContent> {
    let dm = DataMessage {
        poll_create: Some(data_message::PollCreate {
            question: Some(poll.question.clone()),
            allow_multiple: Some(poll.allow_multiple),
            options: poll.options.iter().map(|o| o.option.clone()).collect(),
        }),
        timestamp: Some(timestamp),
        ..Default::default()
    };
    wrap_dm_with_reactions(
        dm,
        &poll.reactions,
        item,
        thread,
        recipients,
        our_aci,
        timestamp,
    )
}

/// Build a view-once `DataMessage` for a backup `ViewOnceMessage`, then hand
/// off to the shared envelope/reactions wrapper. The primary exports the
/// attachment only into a link-and-sync archive and only while the message is
/// unopened, so an opened one (or one from any other backup) still imports as
/// a view-once row, just without media, and [`chat_item_backup_states`] marks
/// an incoming opened one viewed.
fn view_once_message_to_contents(
    vo: &backup::ViewOnceMessage,
    item: &ChatItem,
    thread: &Thread,
    recipients: &HashMap<u64, RecipientInfo>,
    our_aci: Aci,
    timestamp: u64,
) -> Vec<ImportedContent> {
    let dm = DataMessage {
        attachments: vo
            .attachment
            .as_ref()
            .map(message_attachment_to_pointer)
            .into_iter()
            .collect(),
        is_view_once: Some(true),
        timestamp: Some(timestamp),
        ..Default::default()
    };
    wrap_dm_with_reactions(
        dm,
        &vo.reactions,
        item,
        thread,
        recipients,
        our_aci,
        timestamp,
    )
}

/// The backup keeps nothing of what a deleted message said, so its row is an
/// empty message that [`chat_item_deletion`] marks deleted.
fn deleted_message_to_contents(
    item: &ChatItem,
    thread: &Thread,
    recipients: &HashMap<u64, RecipientInfo>,
    our_aci: Aci,
    timestamp: u64,
) -> Vec<ImportedContent> {
    let dm = DataMessage {
        timestamp: Some(timestamp),
        ..Default::default()
    };
    wrap_dm_with_reactions(dm, &[], item, thread, recipients, our_aci, timestamp)
}

/// Who sent a message item, as the row stored for it records: ourselves for
/// outgoing, the resolved author for incoming. `None` for directionless items
/// and for incoming items whose author can't be resolved — the importer stores
/// no row for either, so nothing may refer to one.
fn message_sender(
    item: &ChatItem,
    recipients: &HashMap<u64, RecipientInfo>,
    our_aci: Aci,
) -> Option<ServiceId> {
    match item.directional_details.as_ref()? {
        DirectionalDetails::Outgoing(_) => Some(ServiceId::Aci(our_aci)),
        DirectionalDetails::Incoming(_) => recipients.get(&item.author_id)?.service_id,
        DirectionalDetails::Directionless(_) => None,
    }
}

/// Wrap a `DataMessage` into a sync (outgoing) or direct (incoming) envelope,
/// carrying the item's disappearing timer, then append per-reaction Contents.
/// Returns `vec![]` when [`message_sender`] has no sender for the item.
fn wrap_dm_with_reactions(
    dm: DataMessage,
    reactions: &[backup::Reaction],
    item: &ChatItem,
    thread: &Thread,
    recipients: &HashMap<u64, RecipientInfo>,
    our_aci: Aci,
    timestamp: u64,
) -> Vec<ImportedContent> {
    let Some(sender) = message_sender(item, recipients, our_aci) else {
        return vec![];
    };

    let dm = DataMessage {
        expire_timer: timer_secs(item.expires_in_ms),
        ..dm
    };
    let mut results = vec![ImportedContent {
        content: dm_content(dm, sender, thread, our_aci, timestamp),
        thread: thread.clone(),
        received_at_ms: arrival_ms(first_version(item)),
    }];
    results.extend(reactions_to_contents(
        reactions, item, timestamp, recipients, thread, our_aci,
    ));
    results
}

/// Envelopes a `DataMessage` the way it would have arrived: as a sync `Sent`
/// transcript when we sent it, or as a direct message from `sender` when
/// someone else did.
pub(crate) fn dm_content(
    dm: DataMessage,
    sender: ServiceId,
    thread: &Thread,
    our_aci: Aci,
    timestamp: u64,
) -> Content {
    let (body, destination) = if sender.aci() == Some(our_aci) {
        let dest_str = match thread {
            Thread::Contact(sid) => Some(sid.service_id_string()),
            Thread::Group(_) => None,
        };
        let destination = match thread {
            Thread::Contact(sid) => *sid,
            Thread::Group(_) => ServiceId::Aci(our_aci),
        };
        let sent = sync_message::Sent {
            destination_service_id: dest_str,
            timestamp: Some(timestamp),
            message: Some(dm),
            ..Default::default()
        };
        (
            ContentBody::SynchronizeMessage(SyncMessage {
                content: Some(SyncContent::Sent(sent)),
                ..Default::default()
            }),
            destination,
        )
    } else {
        (ContentBody::DataMessage(dm), ServiceId::Aci(our_aci))
    };

    Content {
        metadata: imported_metadata(sender, destination, timestamp),
        body,
    }
}

/// The envelope metadata of an imported row. Nothing about the transport
/// survives a backup, so every row looks like a plain, receipted delivery
/// from the sender's primary device at the time it was sent.
fn imported_metadata(sender: ServiceId, destination: ServiceId, timestamp: u64) -> Metadata {
    let at = chrono::DateTime::from_timestamp_millis(timestamp as i64).unwrap_or_default();
    Metadata {
        sender,
        destination,
        sender_device: *DEFAULT_DEVICE_ID,
        server_guid: None,
        client_timestamp: at,
        server_timestamp: at,
        server_delivered_timestamp: None,
        urgent: true,
        needs_receipt: false,
        unidentified_sender: false,
        was_plaintext: false,
        report_spam_token: None,
        pni_verified: None,
    }
}

/// Convert a backup `ChatUpdateMessage` carrying an `IndividualCall` into a
/// synthetic sync `call_event` Content, so it flows through the normal
/// `save_message` path. Group/adhoc updates and non-call ChatUpdates return
/// empty — they require resolution that v1 doesn't provide.
fn individual_call_to_contents(
    cu: &backup::ChatUpdateMessage,
    thread: &Thread,
    our_aci: Aci,
    fallback_ts: u64,
) -> Vec<ImportedContent> {
    use backup::chat_update_message::Update;
    use backup::individual_call;
    use sync_message::call_event::{Direction as WireDir, Event as WireEvent, Type as WireType};

    let Some(Update::IndividualCall(call)) = cu.update.as_ref() else {
        return vec![];
    };

    // Only 1:1 calls are modelled. A non-Contact thread here would mean the
    // backup put an IndividualCall on a group chat — out of spec; drop.
    let Thread::Contact(peer) = thread else {
        return vec![];
    };
    let conv_id: Vec<u8> = peer.raw_uuid().as_bytes().to_vec();

    // Proto defaults follow the comments in Backup.proto:
    //   UNKNOWN_TYPE      → Audio
    //   UNKNOWN_DIRECTION → Incoming
    //   UNKNOWN_STATE     → Accepted
    let wire_type = match individual_call::Type::try_from(call.r#type) {
        Ok(individual_call::Type::VideoCall) => WireType::VideoCall,
        _ => WireType::AudioCall,
    };
    let wire_dir = match individual_call::Direction::try_from(call.direction) {
        Ok(individual_call::Direction::Outgoing) => WireDir::Outgoing,
        _ => WireDir::Incoming,
    };
    // The backup carries the final state, so we synthesise a single event that
    // collapses through `transition_call_history` to the right canonical
    // status: Accepted → Accepted; Missed / MissedNotificationProfile /
    // NotAccepted → NotAccepted (state machine resolves to `Missed`; the UI
    // layer applies the Missed/Declined label based on direction).
    let wire_event = match individual_call::State::try_from(call.state) {
        Ok(individual_call::State::Missed)
        | Ok(individual_call::State::MissedNotificationProfile)
        | Ok(individual_call::State::NotAccepted) => WireEvent::NotAccepted,
        _ => WireEvent::Accepted,
    };

    let call_ts = if call.started_call_timestamp != 0 {
        call.started_call_timestamp
    } else {
        fallback_ts
    };

    let call_event = sync_message::CallEvent {
        conversation_id: Some(conv_id),
        call_id: call.call_id,
        timestamp: Some(call_ts),
        r#type: Some(wire_type as i32),
        direction: Some(wire_dir as i32),
        event: Some(wire_event as i32),
    };

    let body = ContentBody::SynchronizeMessage(SyncMessage {
        content: Some(SyncContent::CallEvent(call_event)),
        ..Default::default()
    });

    vec![ImportedContent {
        content: Content {
            metadata: imported_metadata(ServiceId::Aci(our_aci), ServiceId::Aci(our_aci), call_ts),
            body,
        },
        thread: thread.clone(),
        received_at_ms: call_ts,
    }]
}

/// Convert a backup `ChatUpdateMessage` carrying a `SimpleChatUpdate` of type
/// `BLOCKED`/`UNBLOCKED` into the same `SyncMessage.message_request_response`
/// Content the app synthesises live, so it flows through `save_message` and is
/// rendered as a "You blocked/unblocked X" system row. Other `SimpleChatUpdate`
/// types (identity, spam-report, etc.) and non-Contact threads drop — block
/// history is 1:1-only, matching the rest of the block/unblock feature.
fn simple_update_to_contents(
    cu: &backup::ChatUpdateMessage,
    thread: &Thread,
    our_aci: Aci,
    timestamp: u64,
) -> Vec<ImportedContent> {
    use backup::chat_update_message::Update;
    use backup::simple_chat_update::Type as SimpleType;
    use sync_message::message_request_response::Type as MrrType;
    use sync_message::MessageRequestResponse;

    let Some(Update::SimpleUpdate(su)) = cu.update.as_ref() else {
        return vec![];
    };
    // Block/unblock rows live on the 1:1 chat with the blocked contact; a
    // SimpleUpdate on a group chat is out of scope (group blocking deferred).
    let Thread::Contact(peer) = thread else {
        return vec![];
    };
    let mrr_type = match su.r#type() {
        SimpleType::Blocked => MrrType::Block,
        SimpleType::Unblocked => MrrType::Accept,
        _ => return vec![],
    };

    let body = ContentBody::SynchronizeMessage(SyncMessage {
        content: Some(SyncContent::MessageRequestResponse(
            MessageRequestResponse {
                thread_aci_binary: Some(peer.raw_uuid().as_bytes().to_vec()),
                r#type: Some(mrr_type as i32),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    vec![ImportedContent {
        content: Content {
            metadata: imported_metadata(ServiceId::Aci(our_aci), *peer, timestamp),
            body,
        },
        thread: thread.clone(),
        received_at_ms: timestamp,
    }]
}

/// Convert a backup `ChatUpdateMessage` carrying a `GroupCall` into a synthetic
/// sync `call_event` Content, so it flows through the normal `save_message` +
/// `save_call_history` pipeline. The 8-variant backup `group_call::State`
/// collapses through the 4-value wire `Event` surface our state machine
/// consumes — same shape as `individual_call_to_contents`, but with
/// state→event and direction-derivation logic specific to groups.
fn group_call_to_contents(
    cu: &backup::ChatUpdateMessage,
    thread: &Thread,
    recipients: &HashMap<u64, RecipientInfo>,
    group_ops: &mut HashMap<[u8; 32], GroupOperations>,
    our_aci: Aci,
    fallback_ts: u64,
) -> Vec<ImportedContent> {
    use backup::chat_update_message::Update;
    use backup::group_call;
    use sync_message::call_event::{Direction as WireDir, Event as WireEvent, Type as WireType};

    let Some(Update::GroupCall(call)) = cu.update.as_ref() else {
        return vec![];
    };

    // Only group threads are modelled. A non-Group thread here would mean the
    // backup put a GroupCall on a 1:1 chat — out of spec; drop.
    let Thread::Group(master_key) = thread else {
        return vec![];
    };

    // conversation_id for a group call is the 32-byte derived group_id, not
    // the master_key. Derive it the same way live sync would emit it so the
    // downstream `resolve_call_peer` lookup matches.
    let conv_id: Vec<u8> = group_ops_for(group_ops, *master_key)
        .group_secret_params
        .get_group_identifier()
        .to_vec();

    let state = group_call::State::try_from(call.state).unwrap_or(group_call::State::Generic);

    // Direction: backup tells us who started the call. Compare the recipient's
    // ACI to ours. OUTGOING_RING implies us regardless (the state alone is
    // proof we initiated).
    let started_by_us = call
        .started_call_recipient_id
        .and_then(|id| recipients.get(&id))
        .and_then(|r| r.service_id)
        .and_then(|s| s.aci())
        .map(|a| a == our_aci)
        .unwrap_or(matches!(state, group_call::State::OutgoingRing));
    let wire_dir = if started_by_us {
        WireDir::Outgoing
    } else {
        WireDir::Incoming
    };

    // 8 backup states → 4 wire events. `transition_group` then resolves to
    // the final GroupCallStatus:
    //   JOINED | ACCEPTED                              → Accepted    → Joined
    //   MISSED | MISSED_NOTIFICATION_PROFILE | DECLINED → NotAccepted → Missed
    //   GENERIC | RINGING | OUTGOING_RING | UNKNOWN    → Observed    → Generic
    //
    // DECLINED collapses to Missed for v1 — the state machine has no Declined
    // path for groups from wire events, and the renderer applies the
    // Declined/Missed labelling at render time based on direction anyway.
    let wire_event = match state {
        group_call::State::Joined | group_call::State::Accepted => WireEvent::Accepted,
        group_call::State::Missed
        | group_call::State::MissedNotificationProfile
        | group_call::State::Declined => WireEvent::NotAccepted,
        _ => WireEvent::Observed,
    };

    let call_ts = if call.started_call_timestamp != 0 {
        call.started_call_timestamp
    } else {
        fallback_ts
    };

    let call_event = sync_message::CallEvent {
        conversation_id: Some(conv_id),
        call_id: call.call_id,
        timestamp: Some(call_ts),
        r#type: Some(WireType::GroupCall as i32),
        direction: Some(wire_dir as i32),
        event: Some(wire_event as i32),
    };

    let body = ContentBody::SynchronizeMessage(SyncMessage {
        content: Some(SyncContent::CallEvent(call_event)),
        ..Default::default()
    });

    vec![ImportedContent {
        content: Content {
            metadata: imported_metadata(ServiceId::Aci(our_aci), ServiceId::Aci(our_aci), call_ts),
            body,
        },
        thread: thread.clone(),
        received_at_ms: call_ts,
    }]
}

/// Build a presage `Contact` from a backup `Recipient` whose destination is a
/// contact. Returns `None` for any other destination (self, group, distribution
/// list, …) or when the ACI is missing/invalid.
///
/// The display `name` is composed exactly like the storage-service sync derives
/// it (`Contact::try_from(ContactRecord)` in `model/contacts.rs`) — from the
/// profile given/family name via `ProfileName` — so when the later storage sync
/// re-saves the same contact it writes an identical string and the title never
/// visibly changes.
pub fn recipient_to_contact(r: &backup::Recipient) -> Option<crate::model::contacts::Contact> {
    use libsignal_service::profile_name::ProfileName;
    use libsignal_service::proto::backup::recipient::Destination;
    use libsignal_service::utils::{phonenumber_from_signal, TryIntoE164};

    let Some(Destination::Contact(c)) = r.destination.as_ref() else {
        return None;
    };

    let uuid = c
        .aci
        .as_ref()
        .and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
        .map(Uuid::from_bytes)?;

    let pni = c
        .pni
        .as_ref()
        .and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
        .map(Uuid::from_bytes);

    // Backup stores e164 as a numeric; ContactRecord stores it as a string. Render
    // it back to "+<digits>" so the same `try_into_e164`/`phonenumber_from_signal`
    // path as the storage-sync conversion applies.
    let phone_number = c
        .e164
        .filter(|n| *n != 0)
        .and_then(|n| format!("+{n}").as_str().try_into_e164().ok())
        .map(|e| phonenumber_from_signal(&e));

    let name = ProfileName {
        given_name: c.profile_given_name.clone().unwrap_or_default(),
        family_name: c.profile_family_name.clone().filter(|s| !s.is_empty()),
    }
    .to_string();

    let (nickname_given_name, nickname_family_name) = c
        .nickname
        .as_ref()
        .map(|n| (n.given.clone(), n.family.clone()))
        .unwrap_or_default();

    Some(crate::model::contacts::Contact {
        uuid,
        phone_number,
        name,
        verified: Default::default(),
        profile_key: c.profile_key.clone().unwrap_or_default(),
        // The contact's Chat frame, read after its Recipient, replaces both
        // (`restore_chat_timer`). A contact without a chat keeps the timer a
        // chat starts with, at the version Signal-Desktop and Signal-Android
        // start it at, so the contact's first timer change, version 2, is
        // newer.
        expire_timer: 0,
        expire_timer_version: 1,
        inbox_position: 0,
        avatar: None,
        pni,
        username: c.username.clone().filter(|s| !s.is_empty()),
        blocked: c.blocked,
        whitelisted: c.profile_sharing,
        archived: false,
        marked_unread: false,
        muted_until_timestamp: 0,
        hide_story: c.hide_story,
        hidden: false,
        unregistered_at_timestamp: 0,
        pni_signature_verified: false,
        system_given_name: c.system_given_name.clone(),
        system_family_name: c.system_family_name.clone(),
        system_nickname: c.system_nickname.clone(),
        nickname_given_name,
        nickname_family_name,
        note: c.note.clone(),
    })
}

/// Build a presage `Group` from a backup `Recipient` whose destination is a
/// group. Returns `None` for any other destination or a malformed master key.
///
/// The backup's snapshot is the group at `revision` as the exporting device
/// knew it: members and their roles, invitees, requests to join, the rules,
/// the description, the avatar, the timer and the invite link. Signal-Android
/// restores a group from it the same way (`GroupArchiveImporter`), so a linked
/// device knows who is in a group, and who may send to it, before it has
/// fetched anything. The avatar is the same CDN path the group server hands
/// out, so a group the server no longer shows this account keeps its photo.
///
/// `needs_hydration` stays `true` so the group server still has the last word,
/// and supplies what the snapshot doesn't:
/// - members' profile keys, which a backup leaves to their contact records;
/// - who may set member labels, which this copy of the backup format lacks.
///
/// Banned members aren't kept: `Group` has nowhere to put them.
pub fn recipient_to_group(
    r: &backup::Recipient,
) -> Option<(libsignal_service::zkgroup::GroupMasterKeyBytes, Group)> {
    use libsignal_service::proto::backup::group::group_attribute_blob::Content;
    use libsignal_service::proto::backup::recipient::Destination;

    let Some(Destination::Group(g)) = r.destination.as_ref() else {
        return None;
    };
    let master_key: libsignal_service::zkgroup::GroupMasterKeyBytes =
        g.master_key.as_slice().try_into().ok()?;
    let empty = backup::group::GroupSnapshot::default();
    let snapshot = g.snapshot.as_ref().unwrap_or(&empty);

    let group = Group {
        title: attribute(&snapshot.title, |content| match content {
            Content::Title(title) => non_empty(title),
            _ => None,
        }),
        avatar: non_empty(&snapshot.avatar_url),
        disappearing_messages_timer: attribute(&snapshot.disappearing_messages_timer, |content| {
            match content {
                Content::DisappearingMessagesDuration(duration) => Some(Timer {
                    duration: *duration,
                }),
                _ => None,
            }
        }),
        access_control: snapshot.access_control.as_ref().map(access_control),
        revision: snapshot.version,
        members: snapshot.members.iter().filter_map(member).collect(),
        pending_members: snapshot
            .members_pending_profile_key
            .iter()
            .filter_map(pending_member)
            .collect(),
        requesting_members: snapshot
            .members_pending_admin_approval
            .iter()
            .filter_map(|request| {
                Some(RequestingMember {
                    aci: aci_bytes(&request.user_id)?,
                    profile_key: None,
                    timestamp: request.timestamp,
                })
            })
            .collect(),
        invite_link_password: snapshot.invite_link_password.clone(),
        description: attribute(&snapshot.description, |content| match content {
            Content::DescriptionText(description) => non_empty(description),
            _ => None,
        }),
        announcements_only: snapshot.announcements_only,
        needs_hydration: true,
        blocked: g.blocked,
        whitelisted: g.whitelisted,
        archived: false,
        marked_unread: false,
        muted_until_timestamp: 0,
        dont_notify_for_mentions_if_muted: false,
        hide_story: g.hide_story,
        story_send_mode: i64::from(g.story_send_mode),
    };
    Some((master_key, group))
}

/// What a snapshot attribute holds, when it is set and holds what `pick` wants.
fn attribute<T>(
    blob: &Option<backup::group::GroupAttributeBlob>,
    pick: impl FnOnce(&backup::group::group_attribute_blob::Content) -> Option<T>,
) -> Option<T> {
    blob.as_ref()?.content.as_ref().and_then(pick)
}

fn non_empty(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| text.to_owned())
}

/// `None` for a malformed id, so the member is skipped rather than invented.
fn member(member: &backup::group::Member) -> Option<Member> {
    Some(Member {
        aci: aci_bytes(&member.user_id)?,
        role: role(member.role),
        profile_key: None,
        joined_at_revision: member.joined_at_version,
        label: non_empty(&member.label_string),
        label_emoji: non_empty(&member.label_emoji),
    })
}

/// An invitee, who may be named by ACI or by PNI.
fn pending_member(invite: &backup::group::MemberPendingProfileKey) -> Option<PendingMember> {
    let invitee = invite.member.as_ref()?;
    let pending = libsignal_service::groups_v2::PendingMember {
        address: ServiceId::parse_from_service_id_binary(&invitee.user_id)?,
        role: role(invitee.role),
        added_by_aci: aci_bytes(&invite.added_by_user_id)?,
        timestamp: invite.timestamp,
    };
    Some(pending.into())
}

/// A backup role has the wire `Role`'s numbering.
fn role(role: i32) -> Role {
    Role::try_from(role).unwrap_or(Role::Unknown)
}

fn access_control(rules: &backup::group::AccessControl) -> AccessControl {
    let access = |level| access_level(level).unwrap_or(AccessRequired::Unknown);
    AccessControl {
        attributes: access(rules.attributes),
        members: access(rules.members),
        add_from_invite_link: access(rules.add_from_invite_link),
        member_label: default_access_required(),
    }
}

/// Our own profile as the backup's `AccountData` records it, in the shape a
/// profile fetch returns, so it can be cached where that fetch caches it.
///
/// The backup leaves an unset field empty rather than absent; an empty one
/// becomes `None`, as it would come back decrypted from the server.
/// `unrestricted_unidentified_access` is not in the backup and stays `false`
/// until the first fetch.
pub fn account_profile(account: &backup::AccountData) -> libsignal_service::Profile {
    use libsignal_service::profile_name::ProfileName;

    let name = Some(ProfileName {
        given_name: account.given_name.clone(),
        family_name: non_empty(&account.family_name),
    })
    .filter(|name| !name.is_empty());
    libsignal_service::Profile {
        name,
        about: non_empty(&account.bio_text),
        about_emoji: non_empty(&account.bio_emoji),
        avatar: non_empty(&account.avatar_url_path),
        unrestricted_unidentified_access: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libsignal_service::proto::backup::{self, recipient::Destination};

    fn contact_recipient() -> backup::Recipient {
        backup::Recipient {
            id: 1,
            destination: Some(Destination::Contact(backup::Contact {
                aci: Some(vec![1u8; 16]),
                e164: Some(15551234567),
                profile_given_name: Some("Ada".to_string()),
                profile_family_name: Some("Lovelace".to_string()),
                profile_sharing: true,
                ..Default::default()
            })),
        }
    }

    fn group_recipient() -> backup::Recipient {
        backup::Recipient {
            id: 2,
            destination: Some(Destination::Group(backup::Group {
                master_key: vec![2u8; 32],
                snapshot: Some(backup::group::GroupSnapshot {
                    title: Some(backup::group::GroupAttributeBlob {
                        content: Some(backup::group::group_attribute_blob::Content::Title(
                            "Team Lovelace".to_string(),
                        )),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            })),
        }
    }

    #[test]
    fn recipient_to_contact_extracts_identity_and_name() {
        let contact = recipient_to_contact(&contact_recipient()).expect("contact");
        assert_eq!(contact.uuid, Uuid::from_bytes([1u8; 16]));
        assert_eq!(contact.name, "Ada Lovelace");
        assert!(contact.phone_number.is_some());
        assert!(contact.whitelisted);
    }

    #[test]
    fn recipient_to_group_extracts_master_key_and_title() {
        let (master_key, group) = recipient_to_group(&group_recipient()).expect("group");
        assert_eq!(master_key, [2u8; 32]);
        assert_eq!(group.title.as_deref(), Some("Team Lovelace"));
        assert!(group.needs_hydration);
    }

    mod group_snapshot {
        use super::*;
        use backup::group::{
            access_control::AccessRequired as BackupAccess, group_attribute_blob::Content,
            member::Role as BackupRole, GroupAttributeBlob,
        };
        use libsignal_service::protocol::Pni;

        const ADMIN: [u8; 16] = [1; 16];
        const MEMBER: [u8; 16] = [3; 16];
        const INVITED_BY_ACI: [u8; 16] = [4; 16];
        const INVITED_BY_PNI: [u8; 16] = [5; 16];
        const REQUESTER: [u8; 16] = [6; 16];

        fn blob(content: Content) -> Option<GroupAttributeBlob> {
            Some(GroupAttributeBlob {
                content: Some(content),
            })
        }

        fn backup_member(user_id: Vec<u8>, role: BackupRole) -> backup::group::Member {
            backup::group::Member {
                user_id,
                role: role as i32,
                joined_at_version: 2,
                ..Default::default()
            }
        }

        fn invite(invitee: ServiceId) -> backup::group::MemberPendingProfileKey {
            backup::group::MemberPendingProfileKey {
                member: Some(backup_member(
                    invitee.service_id_binary(),
                    BackupRole::Default,
                )),
                added_by_user_id: ADMIN.to_vec(),
                timestamp: 1_700_000_000_000,
            }
        }

        fn restored(snapshot: Option<backup::group::GroupSnapshot>) -> Group {
            let recipient = backup::Recipient {
                id: 2,
                destination: Some(Destination::Group(backup::Group {
                    master_key: vec![2u8; 32],
                    snapshot,
                    blocked: true,
                    hide_story: true,
                    ..Default::default()
                })),
            };
            recipient_to_group(&recipient).expect("group").1
        }

        fn announcement_group() -> backup::group::GroupSnapshot {
            backup::group::GroupSnapshot {
                title: blob(Content::Title("Lovelace news".into())),
                description: blob(Content::DescriptionText("Admins post here".into())),
                avatar_url: "groups/lovelace-news".into(),
                disappearing_messages_timer: blob(Content::DisappearingMessagesDuration(3_600)),
                access_control: Some(backup::group::AccessControl {
                    attributes: BackupAccess::Administrator as i32,
                    members: BackupAccess::Member as i32,
                    add_from_invite_link: BackupAccess::Unsatisfiable as i32,
                }),
                version: 17,
                members: vec![
                    backup::group::Member {
                        label_string: "Editor".into(),
                        label_emoji: "📰".into(),
                        ..backup_member(ADMIN.to_vec(), BackupRole::Administrator)
                    },
                    backup_member(MEMBER.to_vec(), BackupRole::Default),
                ],
                members_pending_profile_key: vec![
                    invite(Aci::from_uuid_bytes(INVITED_BY_ACI).into()),
                    invite(Pni::from_uuid_bytes(INVITED_BY_PNI).into()),
                ],
                members_pending_admin_approval: vec![backup::group::MemberPendingAdminApproval {
                    user_id: REQUESTER.to_vec(),
                    timestamp: 1_700_000_000_001,
                }],
                invite_link_password: vec![9; 16],
                announcements_only: true,
                ..Default::default()
            }
        }

        #[test]
        fn a_group_is_restored_as_the_snapshot_left_it() {
            let group = restored(Some(announcement_group()));
            let admin = Aci::from_uuid_bytes(ADMIN);
            let member = Aci::from_uuid_bytes(MEMBER);

            assert_eq!(group.title.as_deref(), Some("Lovelace news"));
            assert_eq!(group.description.as_deref(), Some("Admins post here"));
            assert_eq!(group.avatar.as_deref(), Some("groups/lovelace-news"));
            assert_eq!(
                group.disappearing_messages_timer,
                Some(Timer { duration: 3_600 })
            );
            assert_eq!(group.revision, 17);
            assert!(group.announcements_only);
            assert!(group.is_admin(admin));
            assert!(group.is_member(member) && !group.is_admin(member));
            assert_eq!(group.members[0].label.as_deref(), Some("Editor"));
            assert_eq!(group.members[0].label_emoji.as_deref(), Some("📰"));
            assert_eq!(group.members[1].label, None);
            assert_eq!(group.members[1].joined_at_revision, 2);
            assert!(group.is_pending(Aci::from_uuid_bytes(INVITED_BY_ACI).into()));
            assert!(group.is_pending(Pni::from_uuid_bytes(INVITED_BY_PNI).into()));
            assert!(group
                .pending_members
                .iter()
                .all(|p| p.added_by_aci == admin));
            assert_eq!(
                group.requesting_members[0].aci,
                Aci::from_uuid_bytes(REQUESTER)
            );
            assert_eq!(group.invite_link_password, vec![9; 16]);
            assert_eq!(
                group.access_control,
                Some(AccessControl {
                    attributes: AccessRequired::Administrator,
                    members: AccessRequired::Member,
                    add_from_invite_link: AccessRequired::Unsatisfiable,
                    member_label: default_access_required(),
                })
            );
        }

        #[test]
        fn the_group_server_still_has_the_last_word() {
            let group = restored(Some(announcement_group()));

            assert!(group.needs_hydration);
            assert!(group.members.iter().all(|m| m.profile_key.is_none()));
            assert!(group
                .requesting_members
                .iter()
                .all(|r| r.profile_key.is_none()));
        }

        #[test]
        fn what_only_this_account_knows_comes_from_the_group_record() {
            let group = restored(Some(announcement_group()));

            assert!(group.blocked);
            assert!(group.hide_story);
            assert!(!group.whitelisted);
        }

        #[test]
        fn a_malformed_id_drops_only_its_own_entry() {
            let mut snapshot = announcement_group();
            snapshot
                .members
                .push(backup_member(vec![7; 15], BackupRole::Administrator));
            snapshot.members_pending_profile_key[0].added_by_user_id = vec![1; 3];
            snapshot.members_pending_admin_approval[0].user_id = Vec::new();

            let group = restored(Some(snapshot));

            assert_eq!(group.members.len(), 2);
            assert_eq!(group.pending_members.len(), 1);
            assert!(group.requesting_members.is_empty());
        }

        #[test]
        fn an_unknown_role_is_no_admin() {
            let mut snapshot = announcement_group();
            snapshot.members[0].role = BackupRole::Unknown as i32;

            let group = restored(Some(snapshot));

            assert_eq!(group.members[0].role, Role::Unknown);
            assert!(!group.is_admin(Aci::from_uuid_bytes(ADMIN)));
        }

        #[test]
        fn a_group_without_a_snapshot_waits_for_the_server() {
            let group = restored(None);

            assert_eq!(group.title, None);
            assert_eq!(group.avatar, None);
            assert_eq!(group.revision, 0);
            assert!(group.members.is_empty());
            assert!(!group.announcements_only);
            assert!(group.needs_hydration);
        }
    }

    /// A mentioning body: one U+FFFC placeholder, with the target carried
    /// out-of-band in a body range — Signal's on-the-wire shape for `@Ada hi`.
    fn mention_text() -> backup::Text {
        backup::Text {
            body: "\u{FFFC} hi".to_string(),
            body_ranges: vec![backup::BodyRange {
                start: 0,
                length: 1,
                associated_value: Some(backup::body_range::AssociatedValue::MentionAci(vec![
                    1u8;
                    16
                ])),
            }],
        }
    }

    /// An incoming ChatItem in chat 10 authored by recipient 1.
    fn incoming_item() -> ChatItem {
        ChatItem {
            chat_id: 10,
            author_id: 1,
            date_sent: 1700000000000,
            directional_details: Some(DirectionalDetails::Incoming(
                backup::chat_item::IncomingMessageDetails {
                    date_received: 1700000000001,
                    read: true,
                    ..Default::default()
                },
            )),
            ..Default::default()
        }
    }

    fn sender_recipients() -> HashMap<u64, RecipientInfo> {
        HashMap::from([(
            1,
            RecipientInfo {
                service_id: Some(ServiceId::Aci(Aci::from(Uuid::from_bytes([9u8; 16])))),
                group_master_key: None,
            },
        )])
    }

    fn our_aci() -> Aci {
        Aci::from(Uuid::from_bytes([7u8; 16]))
    }

    fn sender_thread() -> Thread {
        Thread::Contact(ServiceId::Aci(Aci::from(Uuid::from_bytes([9u8; 16]))))
    }

    fn incoming_data_message(sm: &backup::StandardMessage) -> DataMessage {
        let our_aci = our_aci();
        let thread = sender_thread();
        let item = incoming_item();
        let contents = standard_message_to_contents(
            sm,
            &item,
            &thread,
            &sender_recipients(),
            our_aci,
            item.date_sent,
        );
        match contents
            .into_iter()
            .next()
            .expect("one content")
            .content
            .body
        {
            ContentBody::DataMessage(dm) => dm,
            other => panic!("expected a DataMessage, got {other:?}"),
        }
    }

    #[test]
    fn standard_message_carries_mention_body_ranges() {
        let sm = backup::StandardMessage {
            text: Some(mention_text()),
            ..Default::default()
        };
        let dm = incoming_data_message(&sm);

        // Without the range the body is just a placeholder, and the app has
        // nothing to resolve it against — it renders as a blank gap.
        assert_eq!(dm.body.as_deref(), Some("\u{FFFC} hi"));
        assert_eq!(dm.body_ranges.len(), 1);
        let range = &dm.body_ranges[0];
        assert_eq!(range.start, Some(0));
        assert_eq!(range.length, Some(1));
        assert_eq!(
            range.associated_value,
            Some(AssociatedValue::MentionAciBinary(vec![1u8; 16]))
        );
    }

    #[test]
    fn quote_carries_mention_body_ranges() {
        let sm = backup::StandardMessage {
            text: Some(backup::Text {
                body: "agreed".to_string(),
                body_ranges: Vec::new(),
            }),
            quote: Some(backup::Quote {
                target_sent_timestamp: Some(1699999999000),
                author_id: 1,
                text: Some(mention_text()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let quote = incoming_data_message(&sm).quote.expect("quote");

        // The reply preview renders the quoted text, so it needs the ranges too.
        assert_eq!(quote.text.as_deref(), Some("\u{FFFC} hi"));
        assert_eq!(quote.body_ranges.len(), 1);
        assert_eq!(
            quote.body_ranges[0].associated_value,
            Some(AssociatedValue::MentionAciBinary(vec![1u8; 16]))
        );
    }

    fn imported_quote(quote: backup::Quote) -> data_message::Quote {
        incoming_data_message(&backup::StandardMessage {
            quote: Some(backup::Quote {
                author_id: 1,
                ..quote
            }),
            ..Default::default()
        })
        .quote
        .expect("quote")
    }

    #[test]
    fn a_quote_keeps_its_attachments() {
        let quote = imported_quote(backup::Quote {
            attachments: vec![
                backup::quote::QuotedAttachment {
                    content_type: Some("video/mp4".to_string()),
                    file_name: Some("clip.mp4".to_string()),
                    thumbnail: Some(transit_photo("k-1")),
                },
                backup::quote::QuotedAttachment {
                    content_type: Some("application/pdf".to_string()),
                    file_name: None,
                    thumbnail: None,
                },
            ],
            ..Default::default()
        });

        let [video, pdf] = quote.attachments.as_slice() else {
            panic!("expected two attachments, got {:?}", quote.attachments);
        };
        assert_eq!(video.content_type.as_deref(), Some("video/mp4"));
        assert_eq!(video.file_name.as_deref(), Some("clip.mp4"));
        let thumbnail = video.thumbnail.as_ref().expect("a thumbnail");
        assert_eq!(thumbnail.content_type.as_deref(), Some("image/jpeg"));
        assert_eq!(
            thumbnail.attachment_identifier,
            Some(AttachmentIdentifier::CdnKey("k-1".to_string()))
        );
        assert_eq!(pdf.content_type.as_deref(), Some("application/pdf"));
        assert_eq!(pdf.thumbnail, None);
    }

    #[test]
    fn a_quote_whose_target_the_phone_never_found_is_kept_without_an_id() {
        let quote = imported_quote(backup::Quote {
            target_sent_timestamp: None,
            text: Some(mention_text()),
            ..Default::default()
        });

        assert_eq!(quote.id, None);
        assert!(quote.author_aci.is_some());
        assert_eq!(quote.text.as_deref(), Some("\u{FFFC} hi"));
    }

    #[test]
    fn a_quote_of_a_view_once_is_marked_by_its_content_type() {
        let quote = imported_quote(backup::Quote {
            r#type: backup::quote::Type::ViewOnce as i32,
            ..Default::default()
        });

        let [attachment] = quote.attachments.as_slice() else {
            panic!("expected one attachment, got {:?}", quote.attachments);
        };
        assert_eq!(
            attachment.content_type.as_deref(),
            Some(VIEW_ONCE_CONTENT_TYPE)
        );
    }

    #[test]
    fn reactions_are_imported_in_their_sort_order() {
        let reaction = |emoji: &str, sent_timestamp, sort_order| backup::Reaction {
            emoji: emoji.to_string(),
            author_id: 1,
            sent_timestamp,
            sort_order,
        };
        let mut item = incoming_item();
        item.item = Some(Item::StandardMessage(backup::StandardMessage {
            reactions: vec![
                reaction("b", 1700000500000, 2),
                reaction("a", 1700000600000, 1),
            ],
            ..Default::default()
        }));

        let emojis: Vec<String> = imported(&item)
            .iter()
            .filter_map(|row| row_message(row)?.reaction.as_ref()?.emoji.clone())
            .collect();
        assert_eq!(emojis, ["a", "b"]);
    }

    #[test]
    fn styles_carry_and_valueless_body_ranges_are_dropped() {
        let sm = backup::StandardMessage {
            text: Some(backup::Text {
                body: "bold text".to_string(),
                body_ranges: vec![
                    backup::BodyRange {
                        start: 0,
                        length: 4,
                        associated_value: Some(backup::body_range::AssociatedValue::Style(
                            backup::body_range::Style::Bold as i32,
                        )),
                    },
                    // The backup spec: importers ignore these rather than erroring.
                    backup::BodyRange {
                        start: 5,
                        length: 4,
                        associated_value: None,
                    },
                ],
            }),
            ..Default::default()
        };
        let dm = incoming_data_message(&sm);

        assert_eq!(dm.body_ranges.len(), 1);
        assert_eq!(
            dm.body_ranges[0].associated_value,
            Some(AssociatedValue::Style(
                backup::body_range::Style::Bold as i32
            ))
        );
    }

    fn sender_chats() -> HashMap<u64, Thread> {
        HashMap::from([(10, sender_thread())])
    }

    fn all_chats() -> HashMap<u64, Thread> {
        sender_chats().into_iter().chain(group_chats()).collect()
    }

    fn imported(item: &ChatItem) -> Vec<ImportedContent> {
        chat_item_to_contents(
            item,
            &sender_recipients(),
            &all_chats(),
            &mut HashMap::new(),
            our_aci(),
            IMPORTED_AT,
        )
    }

    /// Every row an import writes has to carry the arrival the backup recorded.
    /// Stamping any of them with the clock at import time sorts the whole
    /// conversation to the top of the app's chat list, and the reaction and
    /// call rows are the ones no after-the-fact repair can reach: they are
    /// keyed by their own timestamp, or carry no direction to repair from.
    #[test]
    fn every_imported_row_carries_the_arrival_the_backup_recorded() {
        let mut item = incoming_item();
        item.item = Some(Item::StandardMessage(backup::StandardMessage {
            text: Some(backup::Text {
                body: "hi".to_string(),
                body_ranges: Vec::new(),
            }),
            reactions: vec![backup::Reaction {
                emoji: "❤️".to_string(),
                author_id: 1,
                sent_timestamp: 1700000500000,
                sort_order: 0,
            }],
            ..Default::default()
        }));

        let rows = imported(&item);
        assert_eq!(rows.len(), 2, "expected the message and its reaction");
        assert_eq!(
            rows[0].received_at_ms, 1700000000001,
            "the message lost the dateReceived the backup carried"
        );
        assert_eq!(
            rows[1].received_at_ms, 1700000500000,
            "the reaction did not keep its own send time — the only time a \
             backup Reaction records"
        );

        // A backup that omits dateReceived leaves a 0 behind; falling back to
        // the send time is what migration 17 did when it seeded the column.
        let mut undated = item.clone();
        undated.directional_details = Some(DirectionalDetails::Incoming(
            backup::chat_item::IncomingMessageDetails {
                date_received: 0,
                read: true,
                ..Default::default()
            },
        ));
        assert_eq!(imported(&undated)[0].received_at_ms, undated.date_sent);

        // A call update has no direction at all, so nothing about it can be
        // repaired after the save; it arrives when the call happened.
        let call = ChatItem {
            chat_id: 10,
            author_id: 1,
            date_sent: 1700000000000,
            directional_details: None,
            item: Some(Item::UpdateMessage(backup::ChatUpdateMessage {
                update: Some(backup::chat_update_message::Update::IndividualCall(
                    backup::IndividualCall {
                        call_id: Some(77),
                        state: backup::individual_call::State::Missed as i32,
                        started_call_timestamp: 1699000000000,
                        ..Default::default()
                    },
                )),
            })),
            ..Default::default()
        };
        let rows = imported(&call);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].received_at_ms, 1699000000000);
    }

    #[test]
    fn converters_reject_mismatched_or_unsupported_destinations() {
        // Wrong kind for each converter.
        assert!(recipient_to_group(&contact_recipient()).is_none());
        assert!(recipient_to_contact(&group_recipient()).is_none());

        // Self / empty destinations yield nothing for either converter.
        let self_recipient = backup::Recipient {
            id: 3,
            destination: Some(Destination::Self_(backup::Self_::default())),
        };
        assert!(recipient_to_contact(&self_recipient).is_none());
        assert!(recipient_to_group(&self_recipient).is_none());

        let empty = backup::Recipient {
            id: 4,
            destination: None,
        };
        assert!(recipient_to_contact(&empty).is_none());
        assert!(recipient_to_group(&empty).is_none());
    }

    use backup::chat_update_message::Update as ChatUpdate;
    use backup::group_change_chat_update::update::Update as GroupUpdateKind;
    use libsignal_service::groups_v2::{
        decrypt_group_context_changes, AccessRequired, GroupChange, GroupChanges,
    };

    const GROUP_KEY: [u8; 32] = [2u8; 32];

    /// Recipient 1's ACI — the "other person" in every fixture.
    fn peer() -> Aci {
        Aci::from(Uuid::from_bytes([9u8; 16]))
    }

    fn group_chats() -> HashMap<u64, Thread> {
        HashMap::from([(20, Thread::Group(GROUP_KEY))])
    }

    fn update_item(chat_id: u64, author_id: u64, update: ChatUpdate) -> ChatItem {
        ChatItem {
            chat_id,
            author_id,
            date_sent: 1700000000000,
            directional_details: Some(DirectionalDetails::Directionless(Default::default())),
            item: Some(Item::UpdateMessage(backup::ChatUpdateMessage {
                update: Some(update),
            })),
            ..Default::default()
        }
    }

    fn group_update(update: GroupUpdateKind) -> ChatUpdate {
        group_updates(vec![update])
    }

    fn group_updates(updates: Vec<GroupUpdateKind>) -> ChatUpdate {
        ChatUpdate::GroupChange(backup::GroupChangeChatUpdate {
            updates: updates
                .into_iter()
                .map(|update| backup::group_change_chat_update::Update {
                    update: Some(update),
                })
                .collect(),
        })
    }

    fn member_added(updater: Aci, new_member: Aci) -> GroupUpdateKind {
        GroupUpdateKind::GroupMemberAddedUpdate(backup::GroupMemberAddedUpdate {
            updater_aci: Some(Uuid::from(updater).into_bytes().to_vec()),
            new_member_aci: Uuid::from(new_member).into_bytes().to_vec(),
            ..Default::default()
        })
    }

    /// A second "other person", for batches that name more than one.
    fn second_peer() -> Aci {
        Aci::from(Uuid::from_bytes([10u8; 16]))
    }

    fn invitee(aci: Aci) -> backup::group_invitation_revoked_update::Invitee {
        backup::group_invitation_revoked_update::Invitee {
            invitee_aci: Some(Uuid::from(aci).into_bytes().to_vec()),
            ..Default::default()
        }
    }

    #[test]
    fn a_batched_member_add_keeps_every_member() {
        let item = update_item(
            20,
            1,
            group_updates(vec![
                member_added(our_aci(), peer()),
                member_added(our_aci(), second_peer()),
            ]),
        );
        let (_, dm) = imported_update(&item);
        let changes = decrypted(&dm);
        assert_eq!(changes.editor, our_aci());
        assert!(
            matches!(
                changes.changes.as_slice(),
                [GroupChange::NewMember(a), GroupChange::NewMember(b)]
                    if a.aci == peer() && b.aci == second_peer()
            ),
            "{:?}",
            changes.changes
        );
    }

    #[test]
    fn a_mixed_batch_merges_actions_and_takes_the_last_named_editor() {
        let item = update_item(
            20,
            1,
            group_updates(vec![
                member_added(peer(), second_peer()),
                GroupUpdateKind::GroupNameUpdate(backup::GroupNameUpdate {
                    updater_aci: Some(Uuid::from(our_aci()).into_bytes().to_vec()),
                    new_group_name: Some("renamed".to_string()),
                }),
            ]),
        );
        let (_, dm) = imported_update(&item);
        let changes = decrypted(&dm);
        assert_eq!(changes.editor, our_aci());
        assert!(
            matches!(
                changes.changes.as_slice(),
                [GroupChange::NewMember(m), GroupChange::Title(t)]
                    if m.aci == second_peer() && t == "renamed"
            ),
            "{:?}",
            changes.changes
        );
    }

    #[test]
    fn one_item_per_member_at_the_same_instant_coalesces_into_a_batch() {
        let first = update_item(20, 1, group_update(member_added(our_aci(), peer())));
        let second = update_item(20, 1, group_update(member_added(our_aci(), second_peer())));
        let mut later = update_item(20, 1, group_update(member_added(our_aci(), peer())));
        later.date_sent += 1;
        let text = update_item(20, 1, ChatUpdate::ExpirationTimerChange(Default::default()));

        let mut pending = None;
        assert!(coalesce_group_changes(&mut pending, first).is_empty());
        assert!(coalesce_group_changes(&mut pending, second).is_empty());

        let ready = coalesce_group_changes(&mut pending, later);
        assert_eq!(ready.len(), 1, "a later instant ends the run");
        let (_, dm) = imported_update(&ready[0]);
        let changes = decrypted(&dm);
        assert!(
            matches!(
                changes.changes.as_slice(),
                [GroupChange::NewMember(a), GroupChange::NewMember(b)]
                    if a.aci == peer() && b.aci == second_peer()
            ),
            "{:?}",
            changes.changes
        );

        let ready = coalesce_group_changes(&mut pending, text);
        assert_eq!(
            ready.len(),
            2,
            "a non-group item flushes the run and passes through itself"
        );
        assert!(pending.is_none());
    }

    #[test]
    fn a_batched_invitation_revoke_removes_every_invitee() {
        let (_, dm) = imported_group_update(GroupUpdateKind::GroupInvitationRevokedUpdate(
            backup::GroupInvitationRevokedUpdate {
                updater_aci: Some(Uuid::from(our_aci()).into_bytes().to_vec()),
                invitees: vec![invitee(peer()), invitee(second_peer())],
            },
        ));
        let changes = decrypted(&dm);
        assert!(
            matches!(
                changes.changes.as_slice(),
                [GroupChange::DeletePendingMember(a), GroupChange::DeletePendingMember(b)]
                    if *a == ServiceId::from(peer()) && *b == ServiceId::from(second_peer())
            ),
            "{:?}",
            changes.changes
        );
    }

    /// The one row an update imports as.
    fn imported_row(item: &ChatItem) -> ImportedContent {
        let mut rows = imported(item);
        assert_eq!(rows.len(), 1, "an update imports as exactly one row");
        rows.remove(0)
    }

    /// The sender and inner `DataMessage` of the one row an update imports as,
    /// unwrapped from whichever envelope it was given.
    fn row_message(row: &ImportedContent) -> Option<&DataMessage> {
        match &row.content.body {
            ContentBody::DataMessage(dm) => Some(dm),
            ContentBody::EditMessage(edit) => edit.data_message.as_ref(),
            ContentBody::SynchronizeMessage(SyncMessage {
                content: Some(SyncContent::Sent(sent)),
                ..
            }) => sent.message.as_ref(),
            _ => None,
        }
    }

    fn imported_update(item: &ChatItem) -> (ServiceId, DataMessage) {
        let row = imported_row(item);
        let dm = row_message(&row)
            .cloned()
            .expect("a DataMessage or a Sent transcript");
        (row.content.metadata.sender, dm)
    }

    fn imported_group_update(update: GroupUpdateKind) -> (ServiceId, DataMessage) {
        imported_update(&update_item(20, 1, group_update(update)))
    }

    fn decrypted(dm: &DataMessage) -> GroupChanges {
        decrypt_group_context_changes(dm.group_v2.as_ref().expect("group context"))
            .expect("the change decrypts under the group key")
            .expect("the context carries a change")
    }

    #[test]
    fn group_change_by_us_is_a_sync_transcript_that_decrypts_under_the_group_key() {
        let added_by_us = update_item(
            20,
            1,
            group_update(GroupUpdateKind::GroupMemberAddedUpdate(
                backup::GroupMemberAddedUpdate {
                    updater_aci: Some(Uuid::from(our_aci()).into_bytes().to_vec()),
                    new_member_aci: Uuid::from(peer()).into_bytes().to_vec(),
                    ..Default::default()
                },
            )),
        );
        let row = imported_row(&added_by_us);
        assert_eq!(row.content.metadata.sender, ServiceId::Aci(our_aci()));
        assert!(
            matches!(row.content.body, ContentBody::SynchronizeMessage(_)),
            "our own change arrives as a sent transcript, as it does live"
        );

        let (_, dm) = imported_update(&added_by_us);
        let changes = decrypted(&dm);
        assert_eq!(changes.editor, our_aci());
        assert!(
            matches!(changes.changes.as_slice(), [GroupChange::NewMember(m)] if m.aci == peer()),
            "expected one NewMember(peer), got {:?}",
            changes.changes
        );
    }

    /// Leaving, joining and requesting are the member's own act, so the row
    /// is theirs — that is what lets it read "You left the group".
    #[test]
    fn member_led_events_are_sent_by_the_member() {
        let (sender, dm) = imported_group_update(GroupUpdateKind::GroupMemberLeftUpdate(
            backup::GroupMemberLeftUpdate {
                aci: Uuid::from(peer()).into_bytes().to_vec(),
            },
        ));
        assert_eq!(sender, ServiceId::Aci(peer()));
        let changes = decrypted(&dm);
        assert_eq!(changes.editor, peer());
        assert!(matches!(
            changes.changes.as_slice(),
            [GroupChange::DeleteMember(aci)] if *aci == peer()
        ));

        let (sender, dm) = imported_group_update(GroupUpdateKind::GroupJoinRequestUpdate(
            backup::GroupJoinRequestUpdate {
                requestor_aci: Uuid::from(peer()).into_bytes().to_vec(),
            },
        ));
        assert_eq!(sender, ServiceId::Aci(peer()));
        assert!(matches!(
            decrypted(&dm).changes.as_slice(),
            [GroupChange::NewRequestingMember(m)] if m.aci == peer()
        ));
    }

    #[test]
    fn group_creation_is_revision_zero_with_no_change() {
        let (_, dm) = imported_group_update(GroupUpdateKind::GroupCreationUpdate(
            backup::GroupCreationUpdate {
                updater_aci: Some(Uuid::from(peer()).into_bytes().to_vec()),
            },
        ));
        let ctx = dm.group_v2.expect("group context");
        assert_eq!(ctx.revision, Some(0));
        assert_eq!(ctx.group_change, None);
        assert_eq!(ctx.master_key.as_deref(), Some(&GROUP_KEY[..]));
    }

    #[test]
    fn group_timer_is_a_timer_change_in_the_group_context() {
        let (_, dm) = imported_group_update(GroupUpdateKind::GroupExpirationTimerUpdate(
            backup::GroupExpirationTimerUpdate {
                expires_in_ms: 86_400_000,
                updater_aci: Some(Uuid::from(peer()).into_bytes().to_vec()),
            },
        ));
        assert_eq!(dm.flags, None);
        assert!(matches!(
            decrypted(&dm).changes.as_slice(),
            [GroupChange::Timer(Some(t))] if t.duration == 86_400
        ));
    }

    /// The backup names who did it separately from whom it was done to; a
    /// participant it left out costs the row its actions, not its author.
    #[test]
    fn an_unresolvable_participant_keeps_the_editor() {
        let (sender, dm) = imported_group_update(GroupUpdateKind::GroupMemberRemovedUpdate(
            backup::GroupMemberRemovedUpdate {
                remover_aci: Some(Uuid::from(our_aci()).into_bytes().to_vec()),
                removed_aci: vec![1, 2, 3],
            },
        ));
        assert_eq!(sender, ServiceId::Aci(our_aci()));
        let changes = decrypted(&dm);
        assert_eq!(changes.editor, our_aci());
        assert!(changes.changes.is_empty());
    }

    #[test]
    fn attribute_blobs_and_access_levels_decrypt() {
        let (_, dm) =
            imported_group_update(GroupUpdateKind::GroupNameUpdate(backup::GroupNameUpdate {
                updater_aci: None,
                new_group_name: Some("Team Lovelace".to_string()),
            }));
        assert!(matches!(
            decrypted(&dm).changes.as_slice(),
            [GroupChange::Title(t)] if t == "Team Lovelace"
        ));

        let (_, dm) =
            imported_group_update(GroupUpdateKind::GroupMembershipAccessLevelChangeUpdate(
                backup::GroupMembershipAccessLevelChangeUpdate {
                    updater_aci: None,
                    access_level: backup::GroupV2AccessLevel::Administrator as i32,
                },
            ));
        assert!(matches!(
            decrypted(&dm).changes.as_slice(),
            [GroupChange::MemberAccess(AccessRequired::Administrator)]
        ));

        let (_, dm) = imported_group_update(GroupUpdateKind::GroupInviteLinkEnabledUpdate(
            backup::GroupInviteLinkEnabledUpdate {
                updater_aci: None,
                link_requires_admin_approval: true,
            },
        ));
        assert!(matches!(
            decrypted(&dm).changes.as_slice(),
            [GroupChange::InviteLinkAccess(AccessRequired::Administrator)]
        ));
    }

    #[test]
    fn pending_members_decrypt_with_the_invitee_address() {
        let (sender, dm) = imported_group_update(GroupUpdateKind::SelfInvitedToGroupUpdate(
            backup::SelfInvitedToGroupUpdate {
                inviter_aci: Some(Uuid::from(peer()).into_bytes().to_vec()),
            },
        ));
        assert_eq!(sender, ServiceId::Aci(peer()));
        assert!(matches!(
            decrypted(&dm).changes.as_slice(),
            [GroupChange::NewPendingMember(p)] if p.address == ServiceId::Aci(our_aci())
        ));
    }

    /// A kind the wire cannot express still becomes a row: an empty change
    /// that decrypts to no actions. An empty blob would look like a silent
    /// update and never be stored.
    #[test]
    fn inexpressible_updates_become_an_empty_change_from_the_item_author() {
        let (sender, dm) = imported_group_update(GroupUpdateKind::GroupV2MigrationUpdate(
            backup::GroupV2MigrationUpdate {},
        ));
        assert_eq!(
            sender,
            ServiceId::Aci(peer()),
            "falls back to the item's author"
        );
        assert!(dm
            .group_v2
            .as_ref()
            .and_then(|ctx| ctx.group_change.as_ref())
            .is_some_and(|change| !change.is_empty()));
        let changes = decrypted(&dm);
        assert_eq!(changes.editor, peer());
        assert!(changes.changes.is_empty());
    }

    #[test]
    fn one_to_one_timer_pin_and_poll_end_are_plain_data_messages() {
        let (sender, dm) = imported_update(&update_item(
            10,
            1,
            ChatUpdate::ExpirationTimerChange(backup::ExpirationTimerChatUpdate {
                expires_in_ms: 300_000,
            }),
        ));
        assert_eq!(sender, ServiceId::Aci(peer()));
        assert_eq!(
            dm.flags,
            Some(data_message::Flags::ExpirationTimerUpdate as u32)
        );
        assert_eq!(dm.expire_timer, Some(300));
        assert!(dm.group_v2.is_none());

        let (_, dm) = imported_update(&update_item(
            10,
            1,
            ChatUpdate::PinMessage(backup::PinMessageUpdate {
                target_sent_timestamp: 1699999999000,
                author_id: 1,
            }),
        ));
        let pin = dm.pin_message.expect("pin");
        assert_eq!(pin.target_sent_timestamp, Some(1699999999000));
        assert_eq!(
            pin.target_author_aci_binary.as_deref(),
            Some(&Uuid::from(peer()).into_bytes()[..])
        );

        let (_, dm) = imported_update(&update_item(
            10,
            1,
            ChatUpdate::PollTerminate(backup::PollTerminateUpdate {
                target_sent_timestamp: 1699999999000,
                question: "lunch?".to_string(),
            }),
        ));
        assert_eq!(
            dm.poll_terminate.and_then(|pt| pt.target_sent_timestamp),
            Some(1699999999000)
        );
    }

    #[test]
    fn pin_of_an_unresolvable_author_is_dropped_and_unknown_updater_is_us() {
        let dropped = imported(&update_item(
            10,
            1,
            ChatUpdate::PinMessage(backup::PinMessageUpdate {
                target_sent_timestamp: 1,
                author_id: 99,
            }),
        ));
        assert!(dropped.is_empty());

        let (sender, _) = imported_update(&update_item(
            10,
            99,
            ChatUpdate::ExpirationTimerChange(backup::ExpirationTimerChatUpdate {
                expires_in_ms: 0,
            }),
        ));
        assert_eq!(sender, ServiceId::Aci(our_aci()));
    }

    fn text_message(body: &str) -> Item {
        Item::StandardMessage(backup::StandardMessage {
            text: Some(backup::Text {
                body: body.to_string(),
                body_ranges: Vec::new(),
            }),
            ..Default::default()
        })
    }

    /// `incoming_item` sent at 1700000000000, then edited an hour later.
    fn edited_item() -> ChatItem {
        let mut first = incoming_item();
        first.item = Some(text_message("first"));

        let mut item = incoming_item();
        item.date_sent = 1700003600000;
        if let Some(DirectionalDetails::Incoming(incoming)) = item.directional_details.as_mut() {
            incoming.date_received = 1700003600001;
        }
        item.item = Some(text_message("edited"));
        item.revisions = vec![first];
        item
    }

    /// `edited_item`, edited once more two hours after it was sent: the
    /// version it held becomes the second revision, saying "second".
    fn edited_twice_item() -> ChatItem {
        let mut item = edited_item();
        let mut second = item.clone();
        second.revisions.clear();
        second.item = Some(text_message("second"));
        item.revisions.push(second);
        item.date_sent = 1700007200000;
        if let Some(DirectionalDetails::Incoming(incoming)) = item.directional_details.as_mut() {
            incoming.date_received = 1700007200001;
        }
        item
    }

    fn edit_of(item: &ChatItem) -> Option<BackupEdit> {
        chat_item_edit(item, &sender_recipients(), &sender_chats(), our_aci())
    }

    /// A backup exports an edited message as its latest version, dated by the
    /// edit. Importing it under that date moves the message to where the
    /// edit happened — an old message edited today becomes today's newest.
    #[test]
    fn an_edited_message_stays_where_it_was_first_sent() {
        let item = edited_item();
        let row = imported(&item).remove(0);
        assert_eq!(
            row.content.metadata.client_timestamp.timestamp_millis(),
            1700000000000,
            "the row is keyed by the edit, not by the message"
        );
        assert_eq!(
            row.received_at_ms, 1700000000001,
            "the row arrived when the edit did, not when the message did"
        );
        match row.content.body {
            ContentBody::DataMessage(dm) => {
                assert_eq!(dm.timestamp, Some(1700000000000));
                assert_eq!(dm.body.as_deref(), Some("edited"));
            }
            other => panic!("expected a DataMessage, got {other:?}"),
        }
    }

    #[test]
    fn everything_about_an_edited_message_addresses_its_row() {
        let mut item = edited_item();
        if let Some(Item::StandardMessage(sm)) = item.item.as_mut() {
            sm.reactions = vec![backup::Reaction {
                emoji: "❤️".to_string(),
                author_id: 1,
                sent_timestamp: 1700003700000,
                sort_order: 0,
            }];
        }
        item.pin_details = Some(backup::chat_item::PinDetails {
            pinned_at_timestamp: 1700003800000,
            pin_expiry: None,
        });

        let rows = imported(&item);
        assert_eq!(rows.len(), 3, "the message, its reaction and its edit");
        let target = match &rows[1].content.body {
            ContentBody::DataMessage(dm) => {
                dm.reaction.as_ref().and_then(|r| r.target_sent_timestamp)
            }
            other => panic!("expected a DataMessage, got {other:?}"),
        };
        assert_eq!(target, Some(1700000000000), "the reaction");

        let state =
            chat_item_backup_state(&item, &sender_recipients(), &sender_chats(), IMPORTED_AT)
                .expect("state");
        assert_eq!(state.ts, 1700000000000, "the restored state");
        assert_eq!(pin_of(&item).expect("pin").ts, 1700000000000, "the pin");

        let edit = edit_of(&item).expect("edit");
        assert_eq!(edit.ts, 1700000000000, "the edit");
        assert_eq!(edit.author, rows[0].content.metadata.sender);
        assert_eq!(edit.edited_at_ms, item.date_sent);
    }

    /// The history dialog shows what a message said before each edit. The
    /// backup has every version; the row keeps only the last.
    #[test]
    fn an_edit_carries_the_versions_it_replaced() {
        let version = |sent_ms: u64, text: &str| BackupMessageVersion {
            sent_ms,
            text: Some(text.to_string()),
        };
        let edit = edit_of(&edited_twice_item()).expect("edit");
        assert_eq!(
            edit.earlier,
            vec![
                version(1700000000000, "first"),
                version(1700003600000, "second")
            ],
            "the earlier versions, oldest first, and not the one the row holds"
        );
        assert_eq!(
            edit.ts, 1700000000000,
            "the first version dates the message, not the latest revision"
        );
    }

    /// A live edit leaves a hidden `EditMessage` row at the edit time, naming
    /// the version before it, and everything addressed by an edit time
    /// resolves through those rows. An imported edit has to leave the same.
    #[test]
    fn an_edited_message_leaves_the_rows_a_live_edit_leaves() {
        let item = edited_twice_item();
        let rows = imported(&item);
        assert_eq!(rows.len(), 3, "the message and one row per edit");
        let edit_row = |row: &ImportedContent| match &row.content.body {
            ContentBody::EditMessage(edit) => (
                row.content.metadata.client_timestamp.timestamp_millis() as u64,
                edit.target_sent_timestamp,
                edit.data_message.as_ref().and_then(|dm| dm.body.clone()),
                row.received_at_ms,
            ),
            other => panic!("expected an EditMessage, got {other:?}"),
        };
        assert_eq!(
            rows[1..].iter().map(edit_row).collect::<Vec<_>>(),
            vec![
                (
                    1700003600000,
                    Some(1700000000000),
                    Some("second".to_string()),
                    1700003600001
                ),
                (
                    1700007200000,
                    Some(1700003600000),
                    Some("edited".to_string()),
                    1700007200001
                ),
            ],
            "each edit at its own time, naming the version before it"
        );
        assert!(
            rows[1..]
                .iter()
                .all(|row| row.content.metadata.sender == rows[0].content.metadata.sender),
            "an edit row comes from the message's author"
        );
    }

    #[test]
    fn an_edit_row_is_imported_read() {
        let mut item = edited_twice_item();
        if let Some(DirectionalDetails::Incoming(incoming)) =
            item.revisions[1].directional_details.as_mut()
        {
            incoming.read = false;
        }
        let states =
            chat_item_backup_states(&item, &sender_recipients(), &sender_chats(), IMPORTED_AT);
        assert_eq!(
            states
                .iter()
                .map(|state| (state.ts, state.read))
                .collect::<Vec<_>>(),
            vec![
                (1700000000000, Some(true)),
                (1700003600000, Some(true)),
                (1700007200000, Some(true))
            ],
            "the message's own read state, then every edit row read whatever the primary said"
        );
    }

    #[test]
    fn an_outgoing_delivery_state_sits_on_the_latest_version() {
        let mut outgoing = edited_twice_item();
        outgoing.directional_details = Some(DirectionalDetails::Outgoing(Default::default()));
        let states = chat_item_backup_states(
            &outgoing,
            &sender_recipients(),
            &sender_chats(),
            IMPORTED_AT,
        );
        assert_eq!(
            states.iter().map(|state| state.ts).collect::<Vec<_>>(),
            vec![1700007200000],
            "the delivery state is the latest version's, and an outgoing message is never unread"
        );
    }

    #[test]
    fn no_edit_without_an_earlier_version() {
        let mut item = incoming_item();
        item.item = Some(text_message("hi"));
        assert!(edit_of(&item).is_none(), "never edited");

        let mut sticker = edited_item();
        sticker.item = Some(Item::StickerMessage(Default::default()));
        assert!(
            edit_of(&sticker).is_none(),
            "kind that cannot have been edited"
        );
    }

    use backup::chat_item::pin_details::PinExpiry;

    fn pinned(mut item: ChatItem, expiry: Option<PinExpiry>) -> ChatItem {
        item.item = Some(Item::StandardMessage(backup::StandardMessage::default()));
        item.pin_details = Some(backup::chat_item::PinDetails {
            pinned_at_timestamp: 1700000005000,
            pin_expiry: expiry,
        });
        item
    }

    fn pin_of(item: &ChatItem) -> Option<BackupPin> {
        chat_item_pin(item, &sender_recipients(), &sender_chats(), our_aci())
    }

    #[test]
    fn a_pin_addresses_the_row_the_import_stored() {
        let item = pinned(
            incoming_item(),
            Some(PinExpiry::PinExpiresAtTimestamp(1700000009000)),
        );
        let pin = pin_of(&item).expect("pin");
        let row = imported_row(&item);
        assert_eq!(pin.thread, row.thread);
        assert_eq!(pin.ts, item.date_sent);
        assert_eq!(pin.author, row.content.metadata.sender);
        assert_eq!(pin.pinned_at_ms, 1700000005000);
        assert_eq!(pin.expires_at_ms, Some(1700000009000));
    }

    #[test]
    fn an_outgoing_pin_is_ours_and_an_unset_expiry_never_expires() {
        let mut item = pinned(incoming_item(), Some(PinExpiry::PinNeverExpires(true)));
        item.directional_details = Some(DirectionalDetails::Outgoing(Default::default()));
        let pin = pin_of(&item).expect("pin");
        assert_eq!(pin.author, ServiceId::Aci(our_aci()));
        assert_eq!(pin.expires_at_ms, None);

        let unset = pinned(incoming_item(), None);
        assert_eq!(pin_of(&unset).expect("pin").expires_at_ms, None);
    }

    #[test]
    fn no_pin_without_a_row_to_point_at() {
        assert!(pin_of(&incoming_item()).is_none(), "not pinned");

        let mut unresolved = pinned(incoming_item(), None);
        unresolved.author_id = 99;
        assert!(pin_of(&unresolved).is_none(), "author unresolvable");

        let mut payment = pinned(incoming_item(), None);
        payment.item = Some(Item::PaymentNotification(Default::default()));
        assert!(
            pin_of(&payment).is_none(),
            "kind the importer stores no row for"
        );
    }

    #[test]
    fn a_pinned_poll_keeps_its_pin() {
        let poll = pinned(poll_item(vec![], false), None);
        let pin = pin_of(&poll).expect("a poll is stored, so its pin is kept");
        assert_eq!(pin.ts, poll.date_sent);
    }

    fn poll_item(options: Vec<backup::poll::PollOption>, has_ended: bool) -> ChatItem {
        let mut item = incoming_item();
        item.item = Some(Item::Poll(backup::Poll {
            question: "Lunch?".to_string(),
            allow_multiple: true,
            options,
            has_ended,
            reactions: vec![backup::Reaction {
                emoji: "❤️".to_string(),
                author_id: 1,
                sent_timestamp: 1700000500000,
                sort_order: 0,
            }],
        }));
        item
    }

    fn poll_option(option: &str, votes: &[(u64, u32)]) -> backup::poll::PollOption {
        backup::poll::PollOption {
            option: option.to_string(),
            votes: votes
                .iter()
                .map(
                    |&(voter_id, vote_count)| backup::poll::poll_option::PollVote {
                        voter_id,
                        vote_count,
                    },
                )
                .collect(),
        }
    }

    #[test]
    fn a_backup_poll_imports_as_the_poll_a_live_client_receives() {
        let item = poll_item(
            vec![poll_option("pizza", &[(1, 1)]), poll_option("sushi", &[])],
            false,
        );
        let rows = imported(&item);
        let dm = row_message(&rows[0]).expect("the poll");
        assert_eq!(
            dm.poll_create,
            Some(data_message::PollCreate {
                question: Some("Lunch?".to_string()),
                allow_multiple: Some(true),
                options: vec!["pizza".to_string(), "sushi".to_string()],
            })
        );
        assert_eq!(rows.len(), 2, "the poll and its reaction, but no vote rows");
        let reaction = row_message(&rows[1]).expect("its reaction");
        assert_eq!(
            reaction
                .reaction
                .as_ref()
                .and_then(|r| r.target_sent_timestamp),
            Some(item.date_sent)
        );
    }

    #[test]
    fn a_backup_polls_votes_go_to_one_vote_per_voter_and_its_end_to_its_send_time() {
        let voter = ServiceId::Aci(Aci::from(Uuid::from_bytes([5u8; 16])));
        let mut recipients = sender_recipients();
        recipients.insert(
            2,
            RecipientInfo {
                service_id: Some(voter),
                group_master_key: None,
            },
        );
        let author = recipients[&1].service_id.expect("the author resolves");
        let item = poll_item(
            vec![
                poll_option("pizza", &[(1, 3), (2, 1)]),
                poll_option("sushi", &[(1, 3), (99, 1)]),
                poll_option("tacos", &[]),
            ],
            true,
        );

        let poll = chat_item_poll(&item, &recipients, &sender_chats(), our_aci()).expect("a poll");
        assert_eq!(poll.thread, sender_thread());
        assert_eq!(poll.ts, item.date_sent);
        assert_eq!(poll.author, author);
        assert_eq!(
            poll.votes,
            vec![
                BackupPollVote {
                    voter: author,
                    option_indexes: vec![0, 1],
                    vote_count: 3,
                },
                BackupPollVote {
                    voter,
                    option_indexes: vec![0],
                    vote_count: 1,
                },
            ],
            "voter 99 cannot be resolved, so their vote is left out"
        );
        assert_eq!(poll.ended_at_ms, Some(item.date_sent));

        let open = poll_item(vec![poll_option("pizza", &[])], false);
        let open = chat_item_poll(&open, &recipients, &sender_chats(), our_aci()).expect("a poll");
        assert_eq!(open.ended_at_ms, None);
        assert!(
            chat_item_poll(&incoming_item(), &recipients, &sender_chats(), our_aci()).is_none(),
            "not a poll"
        );
    }

    fn remote_deleted(mut item: ChatItem) -> ChatItem {
        item.item = Some(Item::RemoteDeletedMessage(Default::default()));
        item
    }

    fn admin_deleted(mut item: ChatItem) -> ChatItem {
        item.item = Some(Item::AdminDeletedMessage(Default::default()));
        item
    }

    fn deletion_of(item: &ChatItem) -> Option<BackupDeletion> {
        chat_item_deletion(item, &sender_recipients(), &all_chats(), our_aci())
    }

    /// The row carries no group context: an empty group `DataMessage` with one
    /// reads as a group update that changed nothing, which stores may drop.
    #[test]
    fn a_deleted_message_leaves_an_empty_row_marked_deleted() {
        let mut in_group = remote_deleted(incoming_item());
        in_group.chat_id = 20;
        for item in [
            remote_deleted(incoming_item()),
            admin_deleted(incoming_item()),
            in_group,
        ] {
            let row = imported_row(&item);
            let ContentBody::DataMessage(dm) = &row.content.body else {
                panic!("expected a DataMessage, got {:?}", row.content.body);
            };
            assert_eq!(
                dm,
                &DataMessage {
                    timestamp: Some(item.date_sent),
                    ..Default::default()
                }
            );
            assert_eq!(row.received_at_ms, 1700000000001);

            let deletion = deletion_of(&item).expect("deletion");
            assert_eq!(deletion.thread, row.thread);
            assert_eq!(deletion.ts, item.date_sent);
            assert_eq!(deletion.author, row.content.metadata.sender);
            assert_eq!(deletion.deleted_at_ms, row.received_at_ms);
        }
    }

    #[test]
    fn a_deletion_names_the_admin_who_made_it_unless_the_author_did() {
        let mut recipients = sender_recipients();
        recipients.insert(
            2,
            RecipientInfo {
                service_id: Some(ServiceId::Aci(our_aci())),
                group_master_key: None,
            },
        );
        let deleted_by = |admin_id| {
            let mut item = incoming_item();
            item.item = Some(Item::AdminDeletedMessage(backup::AdminDeletedMessage {
                admin_id,
            }));
            chat_item_deletion(&item, &recipients, &all_chats(), our_aci())
                .expect("deletion")
                .admin
        };
        assert_eq!(deleted_by(2), Some(ServiceId::Aci(our_aci())));
        assert_eq!(deleted_by(1), None, "the author is the admin");
        assert_eq!(deleted_by(99), None, "no such recipient");
        let by_author = deletion_of(&remote_deleted(incoming_item())).expect("deletion");
        assert_eq!(by_author.admin, None);
    }

    #[test]
    fn a_message_we_deleted_is_a_sync_transcript_from_us() {
        let mut item = remote_deleted(incoming_item());
        item.directional_details = Some(DirectionalDetails::Outgoing(Default::default()));
        let row = imported_row(&item);
        assert!(matches!(
            row.content.body,
            ContentBody::SynchronizeMessage(SyncMessage {
                content: Some(SyncContent::Sent(_)),
                ..
            })
        ));
        assert_eq!(row.content.metadata.sender, ServiceId::Aci(our_aci()));
        assert_eq!(
            deletion_of(&item).expect("deletion").author,
            row.content.metadata.sender
        );
    }

    #[test]
    fn no_deletion_without_a_deleted_row() {
        let mut item = incoming_item();
        item.item = Some(text_message("hi"));
        assert!(deletion_of(&item).is_none(), "not deleted");

        let mut unresolved = remote_deleted(incoming_item());
        unresolved.author_id = 99;
        assert!(imported(&unresolved).is_empty(), "no row stored");
        assert!(deletion_of(&unresolved).is_none(), "nothing to mark");
    }

    fn transit_photo(cdn_key: &str) -> backup::MessageAttachment {
        backup::MessageAttachment {
            pointer: Some(backup::FilePointer {
                content_type: Some("image/jpeg".to_string()),
                locator_info: Some(backup::file_pointer::LocatorInfo {
                    key: vec![1; 64],
                    size: 1024,
                    transit_cdn_key: Some(cdn_key.to_string()),
                    transit_cdn_number: Some(3),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn without_transit(mut attachment: backup::MessageAttachment) -> backup::MessageAttachment {
        let locator = attachment
            .pointer
            .as_mut()
            .and_then(|pointer| pointer.locator_info.as_mut())
            .expect("a located attachment");
        locator.transit_cdn_key = None;
        locator.transit_cdn_number = None;
        attachment
    }

    #[test]
    fn an_attachment_without_a_transit_copy_keeps_its_place_and_metadata() {
        let mut missing = without_transit(transit_photo("k-2"));
        missing.flag = AttachmentFlag::Gif as i32;
        missing.client_uuid = Some(vec![2; 16]);
        let pointer = missing.pointer.as_mut().expect("a pointer");
        pointer.file_name = Some("beach.jpg".to_string());
        pointer.width = Some(640);
        pointer.height = Some(480);
        pointer.blur_hash = Some("LEHV6n".to_string());
        pointer.caption = Some("the beach".to_string());
        let mut unlocated = transit_photo("k-3");
        unlocated.pointer.as_mut().expect("a pointer").locator_info = None;

        let mut item = incoming_item();
        item.item = Some(Item::StandardMessage(backup::StandardMessage {
            attachments: vec![transit_photo("k-1"), missing, unlocated],
            ..Default::default()
        }));
        let (_, dm) = imported_update(&item);

        let [present, missing, unlocated] = dm.attachments.as_slice() else {
            panic!("expected all three, got {:?}", dm.attachments);
        };
        assert_eq!(
            present.attachment_identifier,
            Some(AttachmentIdentifier::CdnKey("k-1".to_string()))
        );
        assert_eq!(
            *missing,
            AttachmentPointer {
                content_type: Some("image/jpeg".to_string()),
                size: Some(1024),
                file_name: Some("beach.jpg".to_string()),
                flags: Some(AttachPointerFlags::Gif as u32),
                width: Some(640),
                height: Some(480),
                caption: Some("the beach".to_string()),
                blur_hash: Some("LEHV6n".to_string()),
                client_uuid: Some(vec![2; 16]),
                ..Default::default()
            }
        );
        assert_eq!(unlocated.attachment_identifier, None);
        assert_eq!(unlocated.content_type.as_deref(), Some("image/jpeg"));
    }

    fn view_once_item(attachment: Option<backup::MessageAttachment>) -> ChatItem {
        let mut item = incoming_item();
        item.item = Some(Item::ViewOnceMessage(backup::ViewOnceMessage {
            attachment,
            reactions: Vec::new(),
        }));
        item
    }

    /// A link-and-sync archive carries the photo of a view-once the phone has
    /// not opened yet, so it arrives fetchable, as Signal Desktop imports it.
    #[test]
    fn an_unopened_view_once_imports_with_its_media() {
        let (sender, dm) = imported_update(&view_once_item(Some(transit_photo("k-1"))));
        assert_eq!(
            sender,
            ServiceId::Aci(Aci::from(Uuid::from_bytes([9u8; 16])))
        );
        assert_eq!(dm.is_view_once, Some(true));
        let [photo] = dm.attachments.as_slice() else {
            panic!("expected the one photo, got {:?}", dm.attachments);
        };
        assert_eq!(
            photo.attachment_identifier,
            Some(AttachmentIdentifier::CdnKey("k-1".to_string()))
        );
        assert_eq!(photo.content_type.as_deref(), Some("image/jpeg"));
    }

    /// Once opened on the phone the backup drops the attachment, but the
    /// message itself must survive: dropping the item left a gap where the
    /// conversation had a view-once.
    #[test]
    fn an_opened_view_once_still_imports_as_a_view_once_without_media() {
        let (_, dm) = imported_update(&view_once_item(None));
        assert_eq!(dm.is_view_once, Some(true));
        assert!(dm.attachments.is_empty());
    }

    #[test]
    fn a_view_once_we_sent_is_a_sync_transcript() {
        let mut item = view_once_item(Some(transit_photo("k-1")));
        item.directional_details = Some(DirectionalDetails::Outgoing(Default::default()));
        let row = imported_row(&item);
        assert_eq!(row.content.metadata.sender, ServiceId::Aci(our_aci()));
        let ContentBody::SynchronizeMessage(SyncMessage {
            content: Some(SyncContent::Sent(sent)),
            ..
        }) = row.content.body
        else {
            panic!("expected a Sent transcript, got {:?}", row.content.body);
        };
        let dm = sent.message.expect("sent transcript carries the message");
        assert_eq!(dm.is_view_once, Some(true));
        assert_eq!(dm.attachments.len(), 1);
    }

    #[test]
    fn a_view_once_keeps_its_reactions_and_its_pin() {
        let mut item = view_once_item(None);
        if let Some(Item::ViewOnceMessage(vo)) = item.item.as_mut() {
            vo.reactions.push(backup::Reaction {
                emoji: "❤️".to_string(),
                author_id: 1,
                sent_timestamp: 1700000500000,
                sort_order: 0,
            });
        }
        let rows = imported(&item);
        let [view_once, reaction] = rows.as_slice() else {
            panic!(
                "expected the view-once and its reaction, got {} rows",
                rows.len()
            );
        };
        let (ContentBody::DataMessage(view_once_dm), ContentBody::DataMessage(reaction_dm)) =
            (&view_once.content.body, &reaction.content.body)
        else {
            panic!("expected two DataMessage rows");
        };
        let target = reaction_dm.reaction.as_ref().expect("a reaction");
        assert_eq!(target.target_sent_timestamp, view_once_dm.timestamp);
        assert_eq!(
            target.target_author_aci,
            Some(view_once.content.metadata.sender.service_id_string())
        );

        let mut pinned_view_once = pinned(incoming_item(), None);
        pinned_view_once.item = view_once_item(None).item;
        let pin = pin_of(&pinned_view_once).expect("pin");
        let row = imported_row(&pinned_view_once);
        let (sender, dm) = imported_update(&pinned_view_once);
        assert_eq!(pin.thread, row.thread);
        assert_eq!(Some(pin.ts), dm.timestamp);
        assert_eq!(pin.author, sender);
    }

    #[test]
    fn an_opened_view_once_is_restored_viewed_and_an_unopened_one_is_not() {
        let viewed = |item: &ChatItem| {
            let states =
                chat_item_backup_states(item, &sender_recipients(), &sender_chats(), IMPORTED_AT);
            let [state] = states.as_slice() else {
                panic!("expected one state, got {}", states.len());
            };
            state.viewed
        };

        assert!(viewed(&view_once_item(None)), "opened on the phone");
        assert!(
            !viewed(&view_once_item(Some(transit_photo("k-1")))),
            "unopened, its photo in the archive"
        );

        assert!(
            !viewed(&view_once_item(Some(without_transit(transit_photo("k-1"))))),
            "unopened, though its photo can't be downloaded"
        );

        let mut sent = view_once_item(None);
        sent.directional_details = Some(DirectionalDetails::Outgoing(Default::default()));
        assert!(!viewed(&sent), "the recipient's view is a send state");

        let mut text = incoming_item();
        text.item = Some(text_message("hi"));
        assert!(!viewed(&text));
    }

    #[test]
    fn the_account_profile_is_what_a_profile_fetch_would_return() {
        let profile = account_profile(&backup::AccountData {
            given_name: "Ada".to_string(),
            family_name: "Lovelace".to_string(),
            bio_text: "Analyst".to_string(),
            bio_emoji: "🧮".to_string(),
            avatar_url_path: "profiles/abc".to_string(),
            ..Default::default()
        });
        assert_eq!(
            profile.name.map(|name| name.to_string()).as_deref(),
            Some("Ada Lovelace")
        );
        assert_eq!(profile.about.as_deref(), Some("Analyst"));
        assert_eq!(profile.about_emoji.as_deref(), Some("🧮"));
        assert_eq!(profile.avatar.as_deref(), Some("profiles/abc"));
    }

    #[test]
    fn empty_account_fields_are_absent_not_empty() {
        let profile = account_profile(&backup::AccountData {
            given_name: "Ada".to_string(),
            ..Default::default()
        });
        assert_eq!(
            profile.name.as_ref().map(|name| name.family_name.clone()),
            Some(None)
        );
        assert_eq!(profile.about, None);
        assert_eq!(profile.about_emoji, None);
        assert_eq!(profile.avatar, None, "no avatar to download");

        assert!(account_profile(&backup::AccountData::default())
            .name
            .is_none());
    }

    const WEEK_MS: u64 = 7 * 24 * 60 * 60 * 1000;

    const IMPORTED_AT: u64 = 1800000000000;

    fn text_item() -> ChatItem {
        ChatItem {
            item: Some(text_message("hello")),
            ..incoming_item()
        }
    }

    fn disappearing(item: ChatItem, started_ms: Option<u64>) -> ChatItem {
        ChatItem {
            expires_in_ms: Some(WEEK_MS),
            expire_start_date: started_ms,
            ..item
        }
    }

    fn sent_by_us(item: ChatItem) -> ChatItem {
        ChatItem {
            directional_details: Some(DirectionalDetails::Outgoing(Default::default())),
            ..item
        }
    }

    fn unread(mut item: ChatItem) -> ChatItem {
        if let Some(DirectionalDetails::Incoming(incoming)) = item.directional_details.as_mut() {
            incoming.read = false;
        }
        item
    }

    fn row_timer(row: &ImportedContent) -> Option<u32> {
        row_message(row)?.expire_timer
    }

    fn transcript_start(row: &ImportedContent) -> Option<u64> {
        match &row.content.body {
            ContentBody::SynchronizeMessage(SyncMessage {
                content: Some(SyncContent::Sent(sent)),
                ..
            }) => sent.expiration_start_timestamp,
            other => panic!("expected a Sent transcript, got {other:?}"),
        }
    }

    fn received_start(item: &ChatItem) -> Option<u64> {
        chat_item_backup_states(item, &sender_recipients(), &sender_chats(), IMPORTED_AT)[0]
            .expire_started_ms
    }

    #[test]
    fn a_disappearing_message_and_its_edits_carry_its_timer_and_its_reactions_do_not() {
        let mut item = disappearing(edited_item(), Some(1700000005000));
        if let Some(Item::StandardMessage(sm)) = item.item.as_mut() {
            sm.reactions = vec![backup::Reaction {
                emoji: "👍".to_string(),
                author_id: 1,
                sent_timestamp: 1700000009000,
                ..Default::default()
            }];
        }
        assert_eq!(
            imported(&item).iter().map(row_timer).collect::<Vec<_>>(),
            vec![Some(604_800), None, Some(604_800)],
            "the message, its reaction, then its edit"
        );
    }

    #[test]
    fn the_countdown_starts_where_the_primary_started_it() {
        let started = Some(1700000005000);
        assert_eq!(received_start(&disappearing(text_item(), started)), started);
        assert_eq!(
            received_start(&unread(disappearing(text_item(), started))),
            started,
            "a start the primary recorded counts even on a message it shows unread"
        );
        let ours = imported(&sent_by_us(disappearing(text_item(), started)));
        assert_eq!(transcript_start(&ours[0]), started);
    }

    fn sent_to_one(item: ChatItem, status: backup::send_status::DeliveryStatus) -> ChatItem {
        ChatItem {
            directional_details: Some(DirectionalDetails::Outgoing(
                backup::chat_item::OutgoingMessageDetails {
                    send_status: vec![backup::SendStatus {
                        recipient_id: 1,
                        delivery_status: Some(status),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            )),
            ..item
        }
    }

    #[test]
    fn without_a_recorded_start_a_started_countdown_starts_at_the_import() {
        use backup::send_status::DeliveryStatus;

        assert_eq!(
            received_start(&disappearing(text_item(), Some(0))),
            Some(IMPORTED_AT),
            "a read message counts from the import, not from its arrival"
        );
        assert_eq!(
            received_start(&unread(disappearing(text_item(), None))),
            None,
            "an unread message starts when it is read here"
        );
        let delivered = sent_to_one(
            disappearing(text_item(), None),
            DeliveryStatus::Delivered(Default::default()),
        );
        assert_eq!(
            transcript_start(&imported(&delivered)[0]),
            Some(IMPORTED_AT)
        );
        for unsent in [
            DeliveryStatus::Pending(Default::default()),
            DeliveryStatus::Failed(Default::default()),
        ] {
            let ours = imported(&sent_to_one(disappearing(text_item(), None), unsent));
            assert_eq!(
                transcript_start(&ours[0]),
                None,
                "a message that never reached everyone has not started"
            );
        }
    }

    #[test]
    fn a_message_that_never_disappears_has_no_countdown() {
        let ours = imported(&sent_by_us(ChatItem {
            expire_start_date: Some(1700000005000),
            ..text_item()
        }));
        assert_eq!(row_timer(&ours[0]), None);
        assert_eq!(transcript_start(&ours[0]), None);
        assert_eq!(received_start(&text_item()), None);
        let under_a_second = ChatItem {
            expires_in_ms: Some(999),
            ..text_item()
        };
        assert_eq!(row_timer(&imported(&under_a_second)[0]), None);
        assert_eq!(received_start(&under_a_second), None);
    }

    #[test]
    fn a_message_whose_countdown_ran_out_before_the_import_has_expired() {
        let item = disappearing(text_item(), Some(1700000005000));
        let due = 1700000005000 + WEEK_MS;
        assert!(!expired_before(&item, due - 1));
        assert!(expired_before(&item, due));
        for unrecorded in [
            disappearing(text_item(), None),
            sent_by_us(disappearing(text_item(), None)),
        ] {
            assert!(
                !expired_before(&unrecorded, u64::MAX),
                "a start the backup didn't record hasn't run on the primary"
            );
        }
        assert!(
            !expired_before(&text_item(), u64::MAX),
            "a message without a timer never expires"
        );
    }

    #[test]
    fn a_backed_up_chat_gives_its_contact_the_chat_timer_and_version() {
        let mut contact = recipient_to_contact(&contact_recipient()).expect("contact");
        assert_eq!(
            (contact.expire_timer, contact.expire_timer_version),
            (0, 1),
            "a contact starts where a chat does, so its first timer change is newer"
        );
        assert!(
            !restore_chat_timer(&mut contact, &backup::Chat::default()),
            "a chat without a timer leaves a new contact as it was"
        );
        assert!(restore_chat_timer(
            &mut contact,
            &backup::Chat {
                expiration_timer_ms: Some(WEEK_MS),
                expire_timer_version: 1,
                ..Default::default()
            },
        ));
        assert_eq!(
            (contact.expire_timer, contact.expire_timer_version),
            (604_800, 1),
            "a chat still at its first version keeps its timer"
        );
        assert!(restore_chat_timer(&mut contact, &backup::Chat::default()));
        assert_eq!(
            (contact.expire_timer, contact.expire_timer_version),
            (0, 1),
            "no timer, and a version the backup left out counts as 1"
        );
    }
}
