//! Keeps the stored groups in step with the message queue.
//!
//! Whether a message belongs in a group depends on who was in the group when it was
//! sent, so the stored copy has to move through the group's versions as the queue
//! does. As in Signal-Desktop (`getGroupUpdates`), a message that names a newer
//! version brings the copy to that version and no further: by the signed change it
//! carries, or else by the group's change log. Only when the server refuses the log
//! is the newest state fetched instead.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use libsignal_service::{
    content::{Content, ContentBody},
    groups_v2::{
        decrypt_signed_group_context_changes, GroupChanges, GroupLogEntry, GroupsManager,
        SUPPORTED_CHANGE_EPOCH,
    },
    prelude::{ProtobufMessage, ServiceError},
    proto::{
        self, sync_message::Content as SyncContent, DataMessage, EditMessage, GroupContextV2,
        SyncMessage,
    },
    protocol::{Aci, ServiceId},
    zkgroup::{GroupMasterKeyBytes, ServerPublicParams},
    ServiceIdExt,
};
use rand::{rngs::StdRng, SeedableRng};
use tokio::{
    sync::watch,
    time::{error::Elapsed, timeout},
};
use tracing::{debug, trace, warn};

use super::registered::{
    fetch_and_store_group, group_by_id, group_by_master_key, load_group, GroupCredentials,
};
use crate::{
    backup::convert::dm_content,
    model::groups::Group,
    store::{Store, Thread},
    Error,
};

/// How long the queue may bring nothing before waiting for its end is given up, as in
/// Signal-Desktop's `waitForEmptyEventQueue`.
const QUEUE_SILENCE_LIMIT: Duration = Duration::from_secs(60);

/// How far the receive loop has read the messages that arrived while offline, shared
/// with everything that changes stored groups.
///
/// A group's newest state may be ahead of those messages: someone who left since would
/// look like an outsider in what they sent as a member. So what can wait for the end
/// of the queue does ([`Self::until_read`]). What can't — a photo the receive loop
/// itself asks for, a refused change log — marks the group instead, and messages in it
/// are not judged until the queue is read.
#[derive(Clone, Default)]
pub(crate) struct QueueProgress(Arc<Shared>);

#[derive(Default)]
struct Shared {
    phase: watch::Sender<Phase>,
    groups: Mutex<Groups>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Phase {
    /// Nothing receives messages, so there is no queue to wait for.
    #[default]
    Idle,
    /// Messages may be waiting; counts the ones read so far.
    Reading(u64),
    Read,
}

#[derive(Default)]
struct Groups {
    ahead: HashSet<GroupMasterKeyBytes>,
    /// The versions whose change was shown from the log, because the message that
    /// carries it hadn't come.
    shown: HashSet<(GroupMasterKeyBytes, u32)>,
}

impl QueueProgress {
    fn groups(&self) -> MutexGuard<'_, Groups> {
        self.0.groups.lock().expect("queue progress lock poisoned")
    }

    /// We are connecting, or got disconnected.
    pub(crate) fn reading(&self) {
        self.0.phase.send_replace(Phase::Reading(0));
    }

    pub(crate) fn message_read(&self) {
        self.0.phase.send_if_modified(|phase| match phase {
            Phase::Reading(count) => {
                *count += 1;
                true
            }
            Phase::Idle | Phase::Read => false,
        });
    }

    pub(crate) fn read(&self) {
        let mut groups = self.groups();
        self.0.phase.send_replace(Phase::Read);
        groups.ahead.clear();
    }

    /// Waits until the messages that arrived while offline are read. Never call this
    /// from what the receive loop waits for: the loop would wait for itself.
    pub(crate) async fn until_read(&self) -> Result<(), Elapsed> {
        let mut phase = self.0.phase.subscribe();
        while matches!(*phase.borrow_and_update(), Phase::Reading(_)) {
            // `self` holds the sender, so this can only fail by running out of time.
            let _ = timeout(QUEUE_SILENCE_LIMIT, phase.changed()).await?;
        }
        Ok(())
    }

    /// Call before storing a group's newest state, so that the receive loop never
    /// sees the state without the mark.
    pub(crate) fn mark_ahead(&self, master_key: GroupMasterKeyBytes) {
        let mut groups = self.groups();
        if *self.0.phase.borrow() != Phase::Read {
            groups.ahead.insert(master_key);
        }
    }

    fn is_ahead(&self, master_key: &GroupMasterKeyBytes) -> bool {
        self.groups().ahead.contains(master_key)
    }

    fn mark_shown(&self, master_key: GroupMasterKeyBytes, revision: u32) {
        self.groups().shown.insert((master_key, revision));
    }

    /// Whether a message only brings a group change that was already shown from the log.
    pub(super) fn already_shown(&self, body: &ContentBody, change: &GroupChanges) -> bool {
        let Some(message) = posted_message(body) else {
            return false;
        };
        message
            .group_v2
            .as_ref()
            .and_then(|context| context.master_key.as_deref()?.try_into().ok())
            .is_some_and(|key: GroupMasterKeyBytes| {
                self.groups().shown.contains(&(key, change.version))
            })
            && carries_nothing_else(message)
    }
}

/// Reads the signed change a received message carries, and takes it out of the message
/// when the server didn't sign it for that group: a client shows the change as it
/// stands, so a forged one would announce something that never happened.
pub(super) fn take_signed_change(
    server_public_params: &ServerPublicParams,
    body: &mut ContentBody,
) -> Option<GroupChanges> {
    let context = group_context_mut(body)?;
    decrypt_signed_group_context_changes(server_public_params, context).unwrap_or_else(|error| {
        warn!(%error, "ignoring the group change of a message");
        context.group_change = None;
        None
    })
}

/// What a received message did to its group.
#[derive(Default)]
pub(super) struct GroupUpdated {
    /// The group as it stands after the message's own update. `None` when it can't say
    /// what the message was allowed to do: the message is outside a group, the group
    /// couldn't be read or updated, or our copy may be ahead of the message
    /// ([`QueueProgress`]).
    pub(super) group: Option<Group>,
    /// The changes we had missed until this message, oldest first, each as the message
    /// its author would have sent. They go before the message itself.
    pub(super) missed: Vec<Content>,
}

/// Brings the group a received message belongs to up to the version the message names.
/// One that names no version is checked against the stored group. A typing message
/// names its group by id and carries no update.
pub(super) async fn update_group_of<S: Store>(
    store: &S,
    groups_manager: &mut GroupsManager<GroupCredentials>,
    progress: &QueueProgress,
    content: &Content,
    change: Option<&GroupChanges>,
    self_aci: Aci,
) -> GroupUpdated {
    if let ContentBody::TypingMessage(typing) = &content.body {
        let group = match typing.group_id.as_deref() {
            Some(id) => group_by_id(store, id).await.unwrap_or_else(|error| {
                warn!(%error, "could not read the group of a typing message");
                None
            }),
            None => None,
        };
        return GroupUpdated {
            group: group.filter(|group| !group.needs_hydration),
            missed: vec![],
        };
    }
    let Some((context, master_key)) = group_context(&content.body).and_then(|context| {
        let master_key: GroupMasterKeyBytes = context.master_key.as_deref()?.try_into().ok()?;
        Some((context, master_key))
    }) else {
        return GroupUpdated::default();
    };
    let (group, missed) = match context.revision {
        Some(revision) => update_group_to(
            store,
            groups_manager,
            progress,
            master_key,
            revision,
            change,
            self_aci,
        )
        .await
        .map(|(group, missed)| (Some(group), missed))
        .unwrap_or_else(|error| {
            warn!(%error, "could not update the group of a message");
            (None, vec![])
        }),
        None => {
            let group = group_by_master_key(store, Some(&master_key))
                .await
                .unwrap_or_else(|error| {
                    warn!(%error, "could not read the group of a message");
                    None
                });
            (group, vec![])
        }
    };
    trace!(?group, "updated group");
    for (revision, _) in &missed {
        progress.mark_shown(master_key, *revision);
    }
    GroupUpdated {
        group: group.filter(|group| !group.needs_hydration && !progress.is_ahead(&master_key)),
        missed: missed_as_messages(store, master_key, missed, content, self_aci).await,
    }
}

/// A change found in the log, with its editor, by the version it led to.
type MissedChange = (u32, (Aci, proto::GroupChange));

/// Dresses changes from the log as the messages their editors would have sent. The log
/// doesn't say when a change was made, so, as in Signal-Desktop, they are dated right
/// before the message that led to them. A chat holds one message per time and sender,
/// so times already taken are skipped.
async fn missed_as_messages<S: Store>(
    store: &S,
    master_key: GroupMasterKeyBytes,
    missed: Vec<MissedChange>,
    before: &Content,
    self_aci: Aci,
) -> Vec<Content> {
    let thread = Thread::Group(master_key);
    let mut timestamp = before.metadata.client_timestamp.timestamp_millis() as u64;
    let mut messages = Vec::with_capacity(missed.len());
    for (revision, (editor, change)) in missed.into_iter().rev() {
        timestamp = timestamp.saturating_sub(1);
        while timestamp > 0 && matches!(store.message(&thread, timestamp).await, Ok(Some(_))) {
            timestamp -= 1;
        }
        let message = DataMessage {
            timestamp: Some(timestamp),
            group_v2: Some(GroupContextV2 {
                master_key: Some(master_key.to_vec()),
                revision: Some(revision),
                group_change: Some(change.encode_to_vec()),
            }),
            ..Default::default()
        };
        messages.push(dm_content(
            message,
            editor.into(),
            &thread,
            self_aci,
            timestamp,
        ));
    }
    messages.reverse();
    messages
}

/// Brings the stored group to `revision`, or to its newest version when that is older,
/// and returns it with the changes that were missed on the way. An error means that the
/// server couldn't be asked.
async fn update_group_to<S: Store>(
    store: &S,
    groups_manager: &mut GroupsManager<GroupCredentials>,
    progress: &QueueProgress,
    master_key: GroupMasterKeyBytes,
    revision: u32,
    change: Option<&GroupChanges>,
    self_aci: Aci,
) -> Result<(Group, Vec<MissedChange>), Error<S::Error>> {
    let local = match load_group(store, master_key).await {
        Some(local) if local.is_current_at(revision) => return Ok((local, vec![])),
        local => local,
    };

    if let Some(changed) = local
        .as_ref()
        .zip(change)
        .and_then(|(local, change)| group_after_change(local, change, revision, self_aci))
    {
        debug!(revision, "applied the group change of a message");
        return Ok((save_newer(store, master_key, changed).await?, vec![]));
    }

    // From our version, so each change is applied in turn. The log starts where this
    // account joined, so after leaving and rejoining only the second one is answered.
    let known = local
        .as_ref()
        .filter(|local| !local.needs_hydration && local.is_member(self_aci));
    let mut csprng = StdRng::from_os_rng();
    for from in known
        .map(|local| local.revision)
        .into_iter()
        .chain([revision])
    {
        let log = match groups_manager
            .fetch_group_log(&mut csprng, &master_key, from, revision)
            .await
        {
            Ok(log) => log,
            Err(
                error @ (ServiceError::Unauthorized
                | ServiceError::NotFoundError
                | ServiceError::UnhandledResponseCode { .. }
                | ServiceError::GroupsV2DecryptionError(_)),
            ) => {
                debug!(%error, from, "no group log from this version");
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let start = known.filter(|_| from != revision);
        if let Some((group, mut missed)) = follow_log(start, log, revision) {
            debug!(from, to = group.revision, "followed the group log");
            if group.revision < revision {
                // The message names a version that doesn't exist: this is the newest.
                progress.mark_ahead(master_key);
            }
            // The message shows the change it carries by itself.
            missed.retain(|(version, _)| change.is_none_or(|own| own.version != *version));
            return Ok((save_newer(store, master_key, group).await?, missed));
        }
    }

    debug!(revision, "no usable group log; fetching the newest state");
    let group =
        fetch_and_store_group(store, groups_manager, progress, master_key, local, self_aci).await?;
    // The server refused a group we never stored: we aren't in it, nor is anyone we know.
    Ok((group.unwrap_or_default(), vec![]))
}

/// `local` after the change a message carries, when that is all it takes to be at
/// `revision`. A change that brings this account in isn't enough: the rest of the
/// group may have moved while we were out. While waiting to be let in, versions can be
/// skipped, because the server doesn't show us the ones in between.
fn group_after_change(
    local: &Group,
    change: &GroupChanges,
    revision: u32,
    self_aci: Aci,
) -> Option<Group> {
    let awaiting_approval = local.requesting_members.iter().any(|r| r.aci == self_aci);
    let is_next = local.revision.checked_add(1) == Some(revision);
    if local.needs_hydration
        || change.change_epoch > SUPPORTED_CHANGE_EPOCH
        || change.version != revision
        || !(is_next || awaiting_approval)
    {
        return None;
    }
    local
        .changed_by(change)
        .filter(|changed| local.is_member(self_aci) || !changed.is_member(self_aci))
}

/// Applies a group log one version at a time, up to `until`. It starts from `start`, or
/// from the first state in the log. `None` when the log has a gap that no state fills.
/// Returns the changes made since `start` too; without one, nothing was missed: the
/// group is new to us.
fn follow_log(
    start: Option<&Group>,
    log: Vec<GroupLogEntry>,
    until: u32,
) -> Option<(Group, Vec<MissedChange>)> {
    let mut current = start.cloned();
    let mut missed = Vec::new();
    for entry in log {
        let version = entry.version()?;
        if version > until {
            break;
        }
        if current.as_ref().is_some_and(|g| version < g.revision) {
            continue;
        }
        if start.is_some_and(|start| version > start.revision) {
            if let (Some(change), Some(signed)) = (&entry.change, &entry.signed_change) {
                missed.push((version, (change.editor, signed.clone())));
            }
        }
        current = match (current, entry) {
            // The state is the server's word on the version, so it settles any
            // difference with what our copy came to.
            (
                _,
                GroupLogEntry {
                    state: Some(state), ..
                },
            ) => Some(state.into()),
            (Some(group), _) if group.revision == version => Some(group),
            (
                Some(group),
                GroupLogEntry {
                    change: Some(change),
                    ..
                },
            ) if group.revision + 1 == version => Some(group.changed_by(&change)?),
            _ => return None,
        };
    }
    Some((current?, missed))
}

/// Stores a group the queue led to, unless this device stored a newer one meanwhile.
/// Returns the one that is stored.
async fn save_newer<S: Store>(
    store: &S,
    master_key: GroupMasterKeyBytes,
    mut group: Group,
) -> Result<Group, Error<S::Error>> {
    if let Some(stored) = load_group(store, master_key).await {
        if !stored.needs_hydration && stored.revision > group.revision {
            return Ok(stored);
        }
        group.keep_device_settings(&stored);
    }
    store.save_group(master_key, group.clone()).await?;
    Ok(group)
}

/// Whether the receive loop drops this message because its sender, or this account,
/// isn't a member of the group it was sent to: Signal-Desktop's rule in
/// `handleDataMessage`. `group` is the group as it stands after the message's own
/// group update.
///
/// Kept from someone who isn't a member: the group change that made them leave, or
/// that removed us, and deleting their own messages, which only ever matches the
/// author. What our own devices report sending isn't checked.
pub(super) fn ignores_non_member(
    body: &ContentBody,
    group: &Group,
    sender: &ServiceId,
    self_aci: Aci,
) -> bool {
    let sender_is_member = sender.aci().is_some_and(|aci| group.is_member(aci));
    if sender_is_member && group.is_member(self_aci) {
        return false;
    }
    match body {
        ContentBody::DataMessage(message) => {
            let has_change = message
                .group_v2
                .as_ref()
                .is_some_and(|context| context.group_change.is_some());
            // A member's bare context announces a new group to the people invited to it.
            let allowed = sender_is_member || has_change || message.delete.is_some();
            !(allowed && carries_nothing_else(message))
        }
        ContentBody::EditMessage(_)
        | ContentBody::StoryMessage(_)
        | ContentBody::TypingMessage(_) => true,
        _ => false,
    }
}

/// Whether a message has nothing but its group context, a delete, and what every
/// message carries. Compared as a whole, so that a field added later isn't let through.
fn carries_nothing_else(message: &DataMessage) -> bool {
    let rest = DataMessage {
        group_v2: None,
        delete: None,
        timestamp: None,
        profile_key: None,
        expire_timer: None,
        expire_timer_version: None,
        required_protocol_version: None,
        flags: message.flags.filter(|flags| *flags != 0),
        ..message.clone()
    };
    rest == DataMessage::default()
}

/// The data message a received message posts: a data message itself, the new version an
/// edit carries, or what a sent transcript says our other device sent or edited.
pub(super) fn posted_message(body: &ContentBody) -> Option<&DataMessage> {
    match body {
        ContentBody::DataMessage(message) => Some(message),
        ContentBody::EditMessage(edit) => edit.data_message.as_ref(),
        ContentBody::SynchronizeMessage(SyncMessage {
            content: Some(SyncContent::Sent(sent)),
            ..
        }) => sent
            .message
            .as_ref()
            .or_else(|| sent.edit_message.as_ref()?.data_message.as_ref()),
        _ => None,
    }
}

fn group_context(body: &ContentBody) -> Option<&GroupContextV2> {
    match body {
        ContentBody::StoryMessage(story) => story.group.as_ref(),
        _ => posted_message(body)?.group_v2.as_ref(),
    }
}

fn group_context_mut(body: &mut ContentBody) -> Option<&mut GroupContextV2> {
    let message = match body {
        ContentBody::StoryMessage(story) => return story.group.as_mut(),
        ContentBody::DataMessage(message) => message,
        ContentBody::EditMessage(EditMessage { data_message, .. }) => data_message.as_mut()?,
        ContentBody::SynchronizeMessage(SyncMessage {
            content: Some(SyncContent::Sent(sent)),
            ..
        }) => match &mut sent.message {
            Some(message) => message,
            None => sent.edit_message.as_mut()?.data_message.as_mut()?,
        },
        _ => return None,
    };
    message.group_v2.as_mut()
}

#[cfg(test)]
mod tests {
    use libsignal_service::{
        groups_v2::{self as server, GroupChange, GroupOperations, Role},
        prelude::{ProfileKey, ProtobufMessage, Uuid},
        proto::{
            data_message::{Delete, GroupCallUpdate, PollVote, Reaction},
            group_change::Actions,
            sync_message, StoryMessage, TypingMessage,
        },
        zkgroup::{
            groups::{GroupMasterKey, GroupSecretParams},
            ServerSecretParams,
        },
    };

    use super::*;

    const KEY: GroupMasterKeyBytes = [7; 32];

    fn us() -> Aci {
        Aci::from(Uuid::from_u128(1))
    }

    /// The admin.
    fn a() -> Aci {
        Aci::from(Uuid::from_u128(2))
    }

    /// The one who gets removed.
    fn b() -> Aci {
        Aci::from(Uuid::from_u128(3))
    }

    fn state(version: u32, members: &[Aci]) -> server::Group {
        server::Group {
            title: format!("version {version}"),
            avatar: String::new(),
            disappearing_messages_timer: None,
            access_control: None,
            version,
            members: members
                .iter()
                .map(|aci| server::Member {
                    aci: *aci,
                    role: Role::Default,
                    profile_key: ProfileKey::create([1; 32]),
                    joined_at_version: 0,
                    label: None,
                    label_emoji: None,
                })
                .collect(),
            members_pending_profile_key: vec![],
            members_pending_admin_approval: vec![],
            invite_link_password: vec![],
            description_text: None,
            announcements_only: false,
            members_banned: vec![],
            terminated: false,
        }
    }

    fn group(revision: u32, members: &[Aci]) -> Group {
        state(revision, members).into()
    }

    fn change(version: u32, change: GroupChange) -> GroupChanges {
        GroupChanges {
            group_id: [0; 32],
            editor: a(),
            version,
            changes: vec![change],
            change_epoch: 0,
        }
    }

    fn adding(version: u32, aci: Aci) -> GroupChanges {
        let member = state(0, &[aci]).members.remove(0);
        change(version, GroupChange::NewMember(member))
    }

    fn removing(version: u32, aci: Aci) -> GroupChanges {
        change(version, GroupChange::DeleteMember(aci))
    }

    fn step(change: Option<GroupChanges>, state: Option<server::Group>) -> GroupLogEntry {
        let signed_change = change.as_ref().map(|change| proto::GroupChange {
            actions: vec![change.version as u8],
            ..Default::default()
        });
        GroupLogEntry {
            change,
            signed_change,
            state,
        }
    }

    mod one_change {
        use super::*;

        fn next(local: &Group, change: &GroupChanges, revision: u32) -> Option<Group> {
            group_after_change(local, change, revision, us())
        }

        #[test]
        fn the_next_version_is_applied() {
            let local = group(4, &[us(), a(), b()]);
            let changed = next(&local, &removing(5, b()), 5).unwrap();
            assert_eq!(changed.revision, 5);
            assert!(!changed.is_member(b()));
        }

        #[test]
        fn our_own_removal_is_applied() {
            let local = group(4, &[us(), a()]);
            let changed = next(&local, &removing(5, us()), 5).unwrap();
            assert!(!changed.is_member(us()) && changed.is_member(a()));
        }

        #[test]
        fn anything_else_needs_the_server() {
            let local = group(4, &[us(), a(), b()]);
            assert!(
                next(&local, &removing(6, b()), 6).is_none(),
                "one was missed"
            );
            assert!(
                next(&local, &removing(5, b()), 6).is_none(),
                "an old change"
            );
            let newer_kind = GroupChanges {
                change_epoch: SUPPORTED_CHANGE_EPOCH + 1,
                ..removing(5, b())
            };
            assert!(next(&local, &newer_kind, 5).is_none());
            let stub = Group {
                needs_hydration: true,
                ..local
            };
            assert!(next(&stub, &removing(5, b()), 5).is_none());
        }

        #[test]
        fn being_added_back_needs_the_rest_of_the_group() {
            let left = group(4, &[a(), b()]);
            assert!(next(&left, &adding(5, us()), 5).is_none());
        }

        #[test]
        fn a_refused_request_to_join_is_applied_over_a_gap() {
            let mut asking = group(4, &[a()]);
            asking
                .requesting_members
                .push(crate::model::groups::RequestingMember {
                    aci: us(),
                    profile_key: None,
                    timestamp: 0,
                });
            let refused = change(9, GroupChange::DeleteRequestingMember(us()));
            let changed = next(&asking, &refused, 9).unwrap();
            assert!(changed.requesting_members.is_empty());
            assert_eq!(changed.revision, 9);
        }
    }

    mod log {
        use super::*;

        /// B is removed in version 6; the log runs on to 7.
        fn log() -> Vec<GroupLogEntry> {
            vec![
                step(None, Some(state(4, &[us(), a(), b()]))),
                step(Some(change(5, GroupChange::Title("five".into()))), None),
                step(Some(removing(6, b())), None),
                step(
                    Some(change(7, GroupChange::Title("seven".into()))),
                    Some(state(7, &[us(), a()])),
                ),
            ]
        }

        #[test]
        fn it_stops_at_the_version_the_message_names() {
            let local = group(4, &[us(), a(), b()]);
            let (at_5, _) = follow_log(Some(&local), log(), 5).unwrap();
            assert_eq!((at_5.revision, at_5.is_member(b())), (5, true));
            assert_eq!(at_5.title.as_deref(), Some("five"));

            let (at_6, _) = follow_log(Some(&at_5), log(), 6).unwrap();
            assert_eq!((at_6.revision, at_6.is_member(b())), (6, false));
        }

        #[test]
        fn it_ends_at_the_newest_when_the_message_names_a_later_one() {
            let local = group(4, &[us(), a(), b()]);
            let (newest, _) = follow_log(Some(&local), log(), 1000).unwrap();
            assert_eq!((newest.revision, newest.is_member(b())), (7, false));
        }

        #[test]
        fn a_group_we_do_not_have_starts_from_the_first_state() {
            let (at_5, _) = follow_log(None, log(), 5).unwrap();
            assert_eq!((at_5.revision, at_5.is_member(b())), (5, true));
        }

        #[test]
        fn the_state_wins_over_a_copy_that_went_wrong() {
            let wrong = group(4, &[us()]);
            let (at_5, _) = follow_log(Some(&wrong), log(), 5).unwrap();
            assert!(at_5.is_member(a()) && at_5.is_member(b()));
        }

        #[test]
        fn a_gap_no_state_fills_is_refused() {
            let local = group(4, &[us(), a(), b()]);
            let gap = vec![step(Some(removing(6, b())), None)];
            assert!(follow_log(Some(&local), gap, 6).is_none());
            let unread = vec![step(None, None)];
            assert!(follow_log(Some(&local), unread, 6).is_none());
            assert!(follow_log(None, vec![step(Some(removing(6, b())), None)], 6).is_none());
            assert!(follow_log(None, vec![], 6).is_none());
        }

        #[test]
        fn the_changes_since_our_copy_are_the_missed_ones() {
            let versions = |start: Option<&Group>, until| -> Vec<u32> {
                let (_, missed) = follow_log(start, log(), until).unwrap();
                missed.into_iter().map(|(version, _)| version).collect()
            };
            assert_eq!(versions(Some(&group(4, &[us(), a(), b()])), 6), [5, 6]);
            assert_eq!(versions(Some(&group(5, &[us(), a(), b()])), 1000), [6, 7]);
            assert!(versions(None, 6).is_empty(), "a group that is new to us");
        }
    }

    #[test]
    fn groups_are_ahead_only_until_the_queue_is_read() {
        let progress = QueueProgress::default();
        progress.mark_ahead(KEY);
        assert!(progress.is_ahead(&KEY));
        assert!(!progress.is_ahead(&[8; 32]));

        progress.read();
        assert!(!progress.is_ahead(&KEY));
        progress.mark_ahead(KEY);
        assert!(
            !progress.is_ahead(&KEY),
            "a removal made here counts at once"
        );

        progress.clone().reading();
        progress.mark_ahead(KEY);
        assert!(progress.is_ahead(&KEY));
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_ends_when_the_queue_is_read_or_goes_silent() {
        let progress = QueueProgress::default();
        progress.until_read().await.expect("nothing receives");

        progress.reading();
        let reader = progress.clone();
        let read_slowly = async move {
            for _ in 0..5 {
                tokio::time::sleep(QUEUE_SILENCE_LIMIT / 2).await;
                reader.message_read();
            }
            reader.read();
        };
        let (waited, ()) = tokio::join!(progress.until_read(), read_slowly);
        waited.expect("a long queue that keeps coming is waited for");
        progress.until_read().await.expect("already read");

        progress.reading();
        assert!(progress.until_read().await.is_err());
    }

    #[test]
    fn a_change_shown_from_the_log_is_not_shown_again() {
        let message = |rest| {
            ContentBody::DataMessage(DataMessage {
                group_v2: Some(GroupContextV2 {
                    master_key: Some(KEY.to_vec()),
                    revision: Some(6),
                    group_change: Some(vec![1]),
                }),
                ..rest
            })
        };
        let bare = message(DataMessage::default());
        let progress = QueueProgress::default();
        assert!(!progress.already_shown(&bare, &removing(6, b())));
        progress.mark_shown(KEY, 6);
        assert!(progress.already_shown(&bare, &removing(6, b())));
        assert!(!progress.already_shown(&bare, &removing(7, b())));
        let with_text = message(DataMessage {
            body: Some("hi".into()),
            ..Default::default()
        });
        assert!(!progress.already_shown(&with_text, &removing(6, b())));
    }

    mod non_members {
        use super::*;

        fn in_group(group_change: Option<Vec<u8>>, message: DataMessage) -> DataMessage {
            DataMessage {
                timestamp: Some(1),
                profile_key: Some(vec![1; 32]),
                flags: message.flags.or(Some(0)),
                group_v2: Some(GroupContextV2 {
                    master_key: Some(KEY.to_vec()),
                    revision: Some(4),
                    group_change,
                }),
                ..message
            }
        }

        fn posts() -> Vec<DataMessage> {
            let empty = DataMessage::default;
            vec![
                DataMessage {
                    body: Some("hi".into()),
                    ..empty()
                },
                DataMessage {
                    reaction: Some(Reaction::default()),
                    ..empty()
                },
                DataMessage {
                    poll_vote: Some(PollVote::default()),
                    ..empty()
                },
                DataMessage {
                    group_call_update: Some(GroupCallUpdate::default()),
                    ..empty()
                },
                DataMessage {
                    flags: Some(2),
                    ..empty()
                },
            ]
        }

        fn ignored(body: impl Into<ContentBody>, group: &Group, sender: Aci) -> bool {
            ignores_non_member(&body.into(), group, &sender.into(), us())
        }

        #[test]
        fn what_a_removed_person_sends_is_dropped() {
            let before = group(4, &[us(), a(), b()]);
            let after = group(5, &[us(), a()]);
            for post in posts() {
                let post = in_group(None, post);
                assert!(!ignored(post.clone(), &before, b()), "{post:?}");
                assert!(!ignored(post.clone(), &after, a()), "{post:?}");
                assert!(ignored(post.clone(), &after, b()), "{post:?}");
                let edit = ContentBody::EditMessage(EditMessage {
                    target_sent_timestamp: Some(1),
                    data_message: Some(post),
                });
                assert!(ignored(edit, &after, b()));
            }
            for body in [
                ContentBody::TypingMessage(TypingMessage::default()),
                ContentBody::StoryMessage(StoryMessage::default()),
            ] {
                assert!(ignored(body.clone(), &after, b()), "{body:?}");
                assert!(!ignored(body.clone(), &after, a()), "{body:?}");
            }
        }

        #[test]
        fn everything_is_dropped_once_we_are_out() {
            let without_us = group(5, &[a(), b()]);
            for post in posts() {
                assert!(ignored(in_group(None, post), &without_us, a()));
            }
        }

        #[test]
        fn a_group_change_and_a_delete_are_kept_but_not_what_rides_along() {
            let after = group(5, &[us(), a()]);
            let delete = || DataMessage {
                delete: Some(Delete {
                    target_sent_timestamp: Some(1),
                }),
                ..Default::default()
            };
            assert!(!ignored(in_group(None, delete()), &after, b()));
            let bare = DataMessage::default();
            assert!(!ignored(in_group(Some(vec![1]), bare.clone()), &after, b()));
            assert!(ignored(in_group(None, bare.clone()), &after, b()));
            for post in posts() {
                assert!(ignored(in_group(Some(vec![1]), post.clone()), &after, b()));
                let with_delete = DataMessage {
                    delete: delete().delete,
                    ..post
                };
                assert!(ignored(in_group(None, with_delete), &after, b()));
            }

            // Our removal, and the message that announces a group we are invited to.
            let without_us = group(5, &[a()]);
            assert!(!ignored(
                in_group(Some(vec![1]), bare.clone()),
                &without_us,
                a()
            ));
            assert!(!ignored(in_group(None, bare), &without_us, a()));
        }

        #[test]
        fn what_our_own_devices_sent_is_kept() {
            let without_us = group(5, &[a()]);
            let sent = ContentBody::SynchronizeMessage(SyncMessage {
                content: Some(SyncContent::Sent(sync_message::Sent {
                    message: Some(in_group(None, posts().remove(0))),
                    ..Default::default()
                })),
                ..Default::default()
            });
            assert!(!ignored(sent, &without_us, us()));
        }
    }

    #[test]
    fn a_forged_group_change_is_taken_out_of_the_message() {
        let server = ServerSecretParams::generate([1; 32]);
        let operations = GroupOperations::new(GroupSecretParams::derive_from_master_key(
            GroupMasterKey::new(KEY),
        ));
        let mut signed = operations
            .encrypt_group_change(
                a(),
                Actions {
                    version: 5,
                    delete_members: vec![operations.build_remove_member_action(b()).unwrap()],
                    ..Default::default()
                },
            )
            .unwrap();
        let unsigned = signed.clone();
        signed.server_signature = server.sign([2; 32], &signed.actions).to_vec();
        let message = |change: &libsignal_service::proto::GroupChange| {
            ContentBody::DataMessage(DataMessage {
                group_v2: Some(GroupContextV2 {
                    master_key: Some(KEY.to_vec()),
                    revision: Some(5),
                    group_change: Some(change.encode_to_vec()),
                }),
                ..Default::default()
            })
        };
        let params = server.get_public_params();
        let carried = |body: &ContentBody| group_context(body).unwrap().group_change.is_some();

        let mut body = message(&signed);
        let read = take_signed_change(&params, &mut body).unwrap();
        assert!(matches!(read.changes[..], [GroupChange::DeleteMember(aci)] if aci == b()));
        assert!(carried(&body));

        let mut body = message(&unsigned);
        assert!(take_signed_change(&params, &mut body).is_none());
        assert!(!carried(&body));
    }
}
