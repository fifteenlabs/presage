//! Keeps the stored groups in step with the message queue.
//!
//! Whether a message belongs in a group depends on who was in the group when it was
//! sent, so the stored copy has to move through the group's versions as the queue
//! does. As in Signal-Desktop (`getGroupUpdates`), a message that names a newer
//! version brings the copy to that version and no further: by the signed change it
//! carries, or else by the group's change log. Only when the server refuses the log
//! is the newest state fetched instead.
//!
//! What a group went through is shown once, when our copy moves: from the change a
//! message carries, from the log, or by comparing the two copies. A change our copy
//! already had is not shown again, whoever sends it.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use libsignal_service::{
    content::{Content, ContentBody},
    groups_v2::{
        decrypt_signed_group_context_changes, GroupChanges, GroupLogEntry, GroupsManager,
        LoggedChange, SUPPORTED_CHANGE_EPOCH,
    },
    prelude::{ProtobufMessage, ServiceError},
    proto::{
        self, group_change::Actions, sync_message, sync_message::Content as SyncContent,
        DataMessage, GroupContextV2, SyncMessage,
    },
    protocol::{Aci, ServiceId},
    websocket::{Identified, SignalWebSocket},
    zkgroup::{GroupMasterKeyBytes, ServerPublicParams},
    ServiceIdExt,
};
use rand::{rngs::StdRng, SeedableRng};
use tokio::{
    sync::{watch, Notify, OwnedMutexGuard},
    time::{error::Elapsed, timeout},
};
use tracing::{debug, error, trace, warn};

use super::group_comparison::actions_between;
use super::registered::{
    data_message_mut, fetch_newest_group, group_by_id, load_group, save_message,
    signed_group_change, GroupCredentials, Newest,
};
use crate::{
    backup::{
        convert::dm_content,
        group_change::{add_member, group_operations},
    },
    model::groups::Group,
    store::{Store, Thread},
    Error,
};

/// How long the queue may bring nothing before waiting for its end is given up, as in
/// Signal-Desktop's `waitForEmptyEventQueue`.
const QUEUE_SILENCE_LIMIT: Duration = Duration::from_secs(60);

/// How long changing a group waits for the queue before failing with
/// [`Error::Timeout`], to be tried again. Short, so that a caller with a time limit of
/// its own doesn't run out of it between the server taking the change and our storing it.
const EDIT_WAIT_LIMIT: Duration = Duration::from_secs(20);

/// How far the receive loop has read the messages that arrived while offline, shared
/// with everything that changes stored groups.
///
/// A group's newest state may be ahead of those messages: someone who left since would
/// look like an outsider in what they sent as a member. So what can wait for the end
/// of the queue does ([`Self::until_read`]). What can't — a refused change log, or an
/// edit that takes someone out over a connection that had died — marks the group instead,
/// and messages in it are not judged until the queue is read.
#[derive(Clone, Default)]
pub(crate) struct QueueProgress(Arc<Shared>);

#[derive(Default)]
struct Shared {
    phase: watch::Sender<Phase>,
    groups: Mutex<Groups>,
    /// One lock per group, held while the stored copy moves, so that the receive loop and
    /// an edit don't both show what they find on the way.
    moving: Mutex<HashMap<GroupMasterKeyBytes, Arc<tokio::sync::Mutex<()>>>>,
    /// What edits found others had changed: saved, for the receive loop to yield.
    found: Mutex<VecDeque<Content>>,
    found_more: Notify,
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
    /// Stored at their newest state since the queue was last read. Kept while connected
    /// too: a connection can be long dead before we notice, and what was sent
    /// meanwhile then comes after a state that is ahead of it.
    ahead: HashSet<GroupMasterKeyBytes>,
    /// The versions whose change is shown while our copy is still behind it, because the
    /// server couldn't be asked or an edit is about to store it. The log will list them
    /// again.
    told: HashSet<(GroupMasterKeyBytes, u32)>,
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

    /// [`Self::until_read`] for a change to a group, which waits less.
    pub(crate) async fn until_read_for_edit(&self) -> Result<(), Elapsed> {
        timeout(EDIT_WAIT_LIMIT, self.until_read()).await?
    }

    /// [`Self::mark_ahead`] for an edit. Our copy only gets ahead of what a dead
    /// connection still holds in a way that matters when someone is no longer in it.
    fn mark_if_someone_left(
        &self,
        master_key: GroupMasterKeyBytes,
        before: Option<&Group>,
        after: &Group,
    ) {
        if before.is_some_and(|before| before.members.iter().any(|m| !after.is_member(m.aci))) {
            self.mark_ahead(master_key);
        }
    }

    fn mark_ahead(&self, master_key: GroupMasterKeyBytes) {
        self.groups().ahead.insert(master_key);
    }

    fn is_ahead(&self, master_key: &GroupMasterKeyBytes) -> bool {
        let groups = self.groups();
        *self.0.phase.borrow() != Phase::Read && groups.ahead.contains(master_key)
    }

    /// Whether messages that arrived offline may still be waiting.
    pub(crate) fn is_reading(&self) -> bool {
        matches!(*self.0.phase.borrow(), Phase::Reading(_))
    }

    /// Waits for whoever is moving this stored group. An edit holds this from the version
    /// it builds on until its change is stored. It must not wait for the queue to be read
    /// meanwhile: a message that brings a newer version waits for the edit.
    pub(crate) async fn moving(&self, master_key: &GroupMasterKeyBytes) -> OwnedMutexGuard<()> {
        let lock = {
            let mut moving = self.0.moving.lock().expect("moving groups lock poisoned");
            moving.entry(*master_key).or_default().clone()
        };
        lock.lock_owned().await
    }

    /// The stored group for a message that names `revision`, and the right to move it when
    /// it has to. A message our copy is new enough for doesn't wait for an edit in
    /// progress, as in Signal-iOS: its sender may be who the edit takes out, and was still
    /// a member when the message came. Signal-Desktop makes it wait, and drops it.
    async fn stored_for_message<F>(
        &self,
        master_key: &GroupMasterKeyBytes,
        revision: Option<u32>,
        load: impl Fn() -> F,
    ) -> (Option<Group>, Option<OwnedMutexGuard<()>>)
    where
        F: Future<Output = Option<Group>>,
    {
        let stored = load().await;
        let stays = revision.is_none_or(|revision| {
            stored
                .as_ref()
                .is_some_and(|stored| has_reached(stored, revision))
        });
        if stays {
            return (stored, None);
        }
        let moving = self.moving(master_key).await;
        // It may have moved while we waited.
        (load().await, Some(moving))
    }

    pub(super) fn found_by_edit(&self, changes: Vec<Content>) {
        let mut found = self.0.found.lock().expect("found changes lock poisoned");
        found.extend(changes);
        self.0.found_more.notify_one();
    }

    /// The next change an edit found, for the receive loop to yield. Safe to cancel.
    pub(crate) async fn next_found(&self) -> Content {
        loop {
            let found = self
                .0
                .found
                .lock()
                .expect("found changes lock poisoned")
                .pop_front();
            if let Some(change) = found {
                return change;
            }
            self.0.found_more.notified().await;
        }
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

/// Whether our copy already had `change` when a message brought it. The version decides,
/// as in Signal-Desktop, so neither a restart nor someone sending an old change again
/// makes it show twice.
fn is_old(stored: Option<&Group>, change: &GroupChanges) -> bool {
    stored.is_some_and(|stored| stored.revision >= change.version)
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
    /// The message brings nothing but a group change that is shown already, by now or
    /// by `missed`.
    pub(super) nothing_new: bool,
}

/// Who a change is attributed to when only its effect is known. No account has this id,
/// so clients name nobody.
const UNKNOWN_EDITOR: Aci = Aci::from_uuid_bytes([0; 16]);

/// A change to show that no message brought.
struct MissedChange {
    editor: Aci,
    /// `None` for a comparison, which can span several versions.
    revision: Option<u32>,
    change: proto::GroupChange,
}

impl From<LoggedChange> for MissedChange {
    fn from(LoggedChange { changes, signed }: LoggedChange) -> Self {
        Self {
            editor: changes.editor,
            revision: Some(changes.version),
            change: signed,
        }
    }
}

/// A stored group brought to the version of a message.
struct Brought {
    group: Group,
    missed: Vec<MissedChange>,
    /// `missed` covers the change the message carries too.
    covers_message: bool,
    to_store: ToStore,
}

/// What storing a [`Brought`] group takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToStore {
    /// It is stored already, or there is nothing to store.
    Nothing,
    /// It is at the version the message names.
    Version,
    /// It is the newest state, which may be ahead of the messages still to be read.
    Newest,
    /// It is the newest state, and the message names a later version without proving that
    /// it exists. No honest client does, so the message is judged by this state. Our copy
    /// stays where it is: putting it ahead of the queue would let anyone who still has
    /// the group's key turn off judging for everyone.
    FalseClaim,
}

impl ToStore {
    /// For the state the server gave when asked for `revision`.
    fn asked_for(revision: u32, group: &Group, change: Option<&GroupChanges>) -> Self {
        if group.revision >= revision {
            Self::Version
        } else if change.is_none() {
            Self::FalseClaim
        } else {
            Self::Newest
        }
    }
}

impl Brought {
    fn with(group: Group, missed: Vec<MissedChange>, to_store: ToStore) -> Self {
        Self {
            group,
            missed,
            covers_message: false,
            to_store,
        }
    }

    /// Stores the group, and has it be the one that is stored. The caller holds
    /// [`QueueProgress::moving`].
    async fn store<S: Store>(
        &mut self,
        store: &S,
        progress: &QueueProgress,
        master_key: GroupMasterKeyBytes,
    ) -> Result<(), Error<S::Error>> {
        self.group = match self.to_store {
            ToStore::Nothing | ToStore::FalseClaim => return Ok(()),
            ToStore::Version => save_newer(store, master_key, self.group.clone()).await?,
            ToStore::Newest => save_newest(store, progress, master_key, self.group.clone()).await?,
        };
        Ok(())
    }

    /// Whether the group says what the message that led here was allowed to do.
    fn judges(&self, progress: &QueueProgress, master_key: &GroupMasterKeyBytes) -> bool {
        !self.group.needs_hydration
            && (self.to_store == ToStore::FalseClaim || !progress.is_ahead(master_key))
    }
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
            ..Default::default()
        };
    }
    let Some((context, master_key)) = group_context(&content.body).and_then(|context| {
        let master_key: GroupMasterKeyBytes = context.master_key.as_deref()?.try_into().ok()?;
        Some((context, master_key))
    }) else {
        return GroupUpdated::default();
    };
    // A signed change proves that its version exists; the rest is the sender's word.
    let revision = change.map(|change| change.version).or(context.revision);
    let (stored, _moving) = progress
        .stored_for_message(&master_key, revision, || load_group(store, master_key))
        .await;
    let is_old = change.is_some_and(|change| {
        is_old(stored.as_ref(), change)
            || progress
                .groups()
                .told
                .contains(&(master_key, change.version))
    });
    let brought = match (revision, stored) {
        (Some(revision), stored) => {
            let updated = async {
                let mut brought = update_group_to::<S::Error>(
                    groups_manager,
                    progress,
                    master_key,
                    stored,
                    revision,
                    change,
                    self_aci,
                )
                .await?;
                brought.store(store, progress, master_key).await?;
                Ok::<_, Error<S::Error>>(brought)
            };
            match updated.await {
                Ok(brought) => brought,
                Err(error) => {
                    warn!(%error, "could not update the group of a message");
                    if let Some(change) = change.filter(|_| !is_old) {
                        progress.groups().told.insert((master_key, change.version));
                    }
                    return GroupUpdated {
                        nothing_new: is_old && brings_only_a_change(&content.body),
                        ..Default::default()
                    };
                }
            }
        }
        (None, Some(stored)) => Brought::with(stored, vec![], ToStore::Nothing),
        (None, None) => return GroupUpdated::default(),
    };
    let judged = brought.judges(progress, &master_key);
    let Brought {
        group,
        missed,
        covers_message,
        ..
    } = brought;
    trace!(?group, "updated group");
    let before = content.metadata.client_timestamp.timestamp_millis() as u64;
    GroupUpdated {
        group: judged.then_some(group),
        missed: missed_as_messages(store, master_key, missed, before, self_aci).await,
        nothing_new: (is_old || covers_message) && brings_only_a_change(&content.body),
    }
}

/// Whether nothing is lost by not showing a message once its group change is.
fn brings_only_a_change(body: &ContentBody) -> bool {
    posted_message(body).is_some_and(|message| {
        message.delete.is_none()
            && message
                .group_v2
                .as_ref()
                .is_some_and(|context| context.group_change.is_some())
            && carries_nothing_else(message)
    })
}

/// Dresses missed changes as the messages their editors would have sent. Nothing says
/// when a change was made, so, as in Signal-Desktop, they are dated right
/// before the message that led to them, sent at `before`. A chat holds one message per time and sender,
/// so times already taken are skipped.
async fn missed_as_messages<S: Store>(
    store: &S,
    master_key: GroupMasterKeyBytes,
    missed: Vec<MissedChange>,
    before: u64,
    self_aci: Aci,
) -> Vec<Content> {
    let thread = Thread::Group(master_key);
    let mut timestamp = before;
    let mut messages = Vec::with_capacity(missed.len());
    for MissedChange {
        editor,
        revision,
        change,
    } in missed.into_iter().rev()
    {
        timestamp = timestamp.saturating_sub(1);
        while timestamp > 0 && matches!(store.message(&thread, timestamp).await, Ok(Some(_))) {
            timestamp -= 1;
        }
        let message = DataMessage {
            timestamp: Some(timestamp),
            group_v2: Some(GroupContextV2 {
                master_key: Some(master_key.to_vec()),
                revision,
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

/// Brings a copy of the stored group to `revision`, or to its newest version when that is
/// older, and says what was missed on the way. Storing it is up to the caller. An error
/// means that the server couldn't be asked.
async fn update_group_to<E: std::error::Error>(
    groups_manager: &mut GroupsManager<GroupCredentials>,
    progress: &QueueProgress,
    master_key: GroupMasterKeyBytes,
    local: Option<Group>,
    revision: u32,
    change: Option<&GroupChanges>,
    self_aci: Aci,
) -> Result<Brought, Error<E>> {
    let local = match local {
        Some(local) if has_reached(&local, revision) => {
            return Ok(Brought::with(local, vec![], ToStore::Nothing))
        }
        local => local,
    };

    if let Some(changed) = local
        .as_ref()
        .zip(change)
        .and_then(|(local, change)| group_after_change(local, change, revision, self_aci))
    {
        debug!(revision, "applied the group change of a message");
        return Ok(Brought::with(changed, vec![], ToStore::Version));
    }

    // From our version, so each change is applied in turn. The log starts where this
    // account joined, so after leaving and rejoining only the second one is answered.
    let known = local
        .as_ref()
        .filter(|local| !local.needs_hydration && local.is_member(self_aci));
    let mut csprng = StdRng::from_os_rng();
    let starts = known.map(|local| (local.revision, Some(local)));
    for (from, start) in starts.into_iter().chain([(revision, None)]) {
        let log = match groups_manager
            .fetch_group_log(&mut csprng, &master_key, from, revision)
            .await
        {
            Ok(log) => log,
            Err(error) if refuses_log(&error) => {
                debug!(%error, from, "no group log from this version");
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let Some((group, mut missed)) = follow_log(start, log, revision) else {
            continue;
        };
        debug!(from, to = group.revision, "followed the group log");
        let to_store = ToStore::asked_for(revision, &group, change);
        if to_store == ToStore::FalseClaim {
            debug!(
                revision,
                "a message names a group version that doesn't exist"
            );
            return Ok(Brought::with(group, vec![], to_store));
        }
        if start.is_none() {
            return Ok(compared(
                master_key,
                local.as_ref(),
                group,
                to_store,
                change,
                self_aci,
            ));
        }
        // The message shows the change it carries by itself.
        missed.retain(|logged| {
            let version = logged.changes.version;
            change.is_none_or(|own| own.version != version)
                && !progress.groups().told.remove(&(master_key, version))
        });
        let missed = missed.into_iter().map(MissedChange::from).collect();
        return Ok(Brought::with(group, missed, to_store));
    }

    debug!(revision, "no usable group log; fetching the newest state");
    let (group, to_store) =
        match fetch_newest_group(groups_manager, master_key, local.clone(), self_aci).await? {
            Newest::State(group) => {
                if ToStore::asked_for(revision, &group, change) == ToStore::FalseClaim {
                    debug!(
                        revision,
                        "a message names a group version that doesn't exist"
                    );
                    return Ok(Brought::with(group, vec![], ToStore::FalseClaim));
                }
                (group, ToStore::Newest)
            }
            Newest::Refused(Some(left)) => (left, ToStore::Newest),
            // We never stored it: we aren't in it, nor is anyone we know. While the queue
            // is being read, we may have been in it when the message was sent.
            Newest::Refused(None) => {
                progress.mark_ahead(master_key);
                (Group::default(), ToStore::Nothing)
            }
        };
    Ok(compared(
        master_key,
        local.as_ref(),
        group,
        to_store,
        change,
        self_aci,
    ))
}

/// A group that went from `before` to `after` without its log being read, with what
/// that changed. As in Signal-Desktop, what happened while this account was out of the
/// group isn't told, only that it is back in; and nothing is for a group new to us.
fn compared(
    master_key: GroupMasterKeyBytes,
    before: Option<&Group>,
    after: Group,
    to_store: ToStore,
    change: Option<&GroupChanges>,
    self_aci: Aci,
) -> Brought {
    let Some(before) = before.filter(|before| {
        !before.needs_hydration && (after.revision > before.revision || !after.is_member(self_aci))
    }) else {
        return Brought::with(after, vec![], to_store);
    };
    let operations = group_operations(master_key);
    let actions = if before.is_member(self_aci) {
        actions_between(&operations, before, &after, &mut StdRng::from_os_rng())
    } else if after.is_member(self_aci) && change.is_none() {
        add_member(&operations, self_aci, false)
    } else {
        // The message itself says who let this account in.
        None
    };
    let missed: Vec<_> = actions
        .filter(|actions| *actions != Actions::default())
        .and_then(|actions| {
            operations
                .encrypt_group_change(UNKNOWN_EDITOR, actions)
                .ok()
        })
        .map(|change| MissedChange {
            editor: UNKNOWN_EDITOR,
            revision: None,
            change,
        })
        .into_iter()
        .collect();
    Brought {
        group: after,
        covers_message: !missed.is_empty(),
        missed,
        to_store,
    }
}

/// Whether the stored copy needs nothing from the server for a message that names
/// `revision`. A copy restored from a backup waits for its hydration, and what was sent
/// before the backup was made must not take it back to an older version.
fn has_reached(local: &Group, revision: u32) -> bool {
    local.is_current_at(revision) || local.revision > revision
}

/// Whether the group log won't be answered however often it is asked for. A server in
/// trouble isn't a refusal: the next message asks again, and no change is missed.
fn refuses_log(error: &ServiceError) -> bool {
    match error {
        ServiceError::Unauthorized
        | ServiceError::NotFoundError
        | ServiceError::GroupsV2DecryptionError(_) => true,
        ServiceError::UnhandledResponseCode { status, .. } => !status.is_server_error(),
        _ => false,
    }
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
    let awaiting_approval = local.is_requesting(self_aci);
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
/// from the first state in the log. `None` when the log has a gap that no state fills, or
/// a change since `start` that can't be read and so can't be told.
/// Returns the changes made since `start` too; without one, nothing was missed: the
/// group is new to us.
fn follow_log(
    start: Option<&Group>,
    log: Vec<GroupLogEntry>,
    until: u32,
) -> Option<(Group, Vec<LoggedChange>)> {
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
        current = Some(if let Some(state) = entry.state {
            // The server's word on the version settles any difference with what our
            // copy came to.
            state.into()
        } else {
            let group = current?;
            if group.revision == version {
                group
            } else if group.revision + 1 == version {
                group.changed_by(&entry.change.as_ref()?.changes)?
            } else {
                return None;
            }
        });
        if start.is_some_and(|start| version > start.revision) {
            missed.push(entry.change?);
        }
    }
    Some((current?, missed))
}

/// Stores the newest state of a group, which may be ahead of the messages still being
/// read. Everything that doesn't follow the queue stores groups through here. The caller
/// holds [`QueueProgress::moving`].
pub(super) async fn save_newest<S: Store>(
    store: &S,
    progress: &QueueProgress,
    master_key: GroupMasterKeyBytes,
    group: Group,
) -> Result<Group, Error<S::Error>> {
    // First, so that the receive loop never sees the state without the mark.
    progress.mark_ahead(master_key);
    save_newer(store, master_key, group).await
}

/// Brings our copy to `revision` for an edit, before the edit is built on that version.
/// What others had changed until then is saved as messages from right before `before`, and
/// yielded by the receive loop. As in Signal-Desktop, our own change is then always the
/// next one. The caller holds [`QueueProgress::moving`].
///
/// A client may give up on an edit at any await. Nothing shows these changes once our
/// copy has moved, so they are saved first.
#[allow(clippy::too_many_arguments)]
pub(super) async fn catch_up_for_edit<S: Store>(
    store: &mut S,
    websocket: &mut SignalWebSocket<Identified>,
    groups_manager: &mut GroupsManager<GroupCredentials>,
    progress: &QueueProgress,
    master_key: GroupMasterKeyBytes,
    revision: u32,
    before: u64,
    self_aci: Aci,
) -> Result<(), Error<S::Error>> {
    let local = load_group(store, master_key).await;
    let mut brought = update_group_to::<S::Error>(
        groups_manager,
        progress,
        master_key,
        local.clone(),
        revision,
        None,
        self_aci,
    )
    .await?;
    let missed = std::mem::take(&mut brought.missed);
    let versions: Vec<_> = missed
        .iter()
        .filter_map(|missed| Some((master_key, missed.revision?)))
        .collect();
    let found = missed_as_messages(store, master_key, missed, before, self_aci).await;
    progress.groups().told.extend(&versions);
    for change in &found {
        if let Err(error) = save_message(store, websocket, change.clone(), None).await {
            error!(%error, "error saving a group change found by an edit");
        }
    }
    progress.mark_if_someone_left(master_key, local.as_ref(), &brought.group);
    let stored = brought.store(store, progress, master_key).await;
    // After the group, which clients read when they get these.
    progress.found_by_edit(found);
    stored?;
    let mut groups = progress.groups();
    for version in &versions {
        groups.told.remove(version);
    }
    Ok(())
}

/// Brings our copy past the change this device just made. The change has landed, so a
/// failure is only logged: an error would invite making the change again, and a later
/// message brings the copy up. The caller holds [`QueueProgress::moving`].
pub(super) async fn apply_own_change<S: Store>(
    store: &S,
    groups_manager: &mut GroupsManager<GroupCredentials>,
    progress: &QueueProgress,
    master_key: GroupMasterKeyBytes,
    change: &GroupChanges,
    self_aci: Aci,
) {
    let local = load_group(store, master_key).await;
    let applied = async {
        // Nothing can be missed: the change was built on our copy.
        let mut brought = update_group_to::<S::Error>(
            groups_manager,
            progress,
            master_key,
            local.clone(),
            change.version,
            Some(change),
            self_aci,
        )
        .await?;
        progress.mark_if_someone_left(master_key, local.as_ref(), &brought.group);
        brought.store(store, progress, master_key).await
    };
    if let Err(error) = applied.await {
        warn!(%error, "changed the group but could not update our copy of it");
        progress.groups().told.insert((master_key, change.version));
    }
}

/// Stores what this account last knew of a group it just left. The caller holds
/// [`QueueProgress::moving`].
pub(super) async fn save_left<S: Store>(
    store: &S,
    progress: &QueueProgress,
    master_key: GroupMasterKeyBytes,
    left: Group,
) -> Result<(), Error<S::Error>> {
    save_newest(store, progress, master_key, left).await?;
    Ok(())
}

/// Stores a group unless a newer one was stored meanwhile, with the settings only this
/// device knows as they are now. Returns the one that is stored. The caller holds
/// [`QueueProgress::moving`], as does everything that changes a stored group, or it could
/// be put back at an older version in between.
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
            let has_change = signed_group_change(body).is_some();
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
        ContentBody::StoryMessage(story)
        | ContentBody::SynchronizeMessage(SyncMessage {
            content:
                Some(SyncContent::Sent(sync_message::Sent {
                    story_message: Some(story),
                    ..
                })),
            ..
        }) => story.group.as_ref(),
        _ => posted_message(body)?.group_v2.as_ref(),
    }
}

fn group_context_mut(body: &mut ContentBody) -> Option<&mut GroupContextV2> {
    match body {
        ContentBody::StoryMessage(story)
        | ContentBody::SynchronizeMessage(SyncMessage {
            content:
                Some(SyncContent::Sent(sync_message::Sent {
                    story_message: Some(story),
                    ..
                })),
            ..
        }) => story.group.as_mut(),
        _ => data_message_mut(body)?.group_v2.as_mut(),
    }
}

#[cfg(test)]
mod tests {
    use libsignal_service::{
        groups_v2::{self as server, GroupChange, GroupOperations, Role},
        prelude::{ProfileKey, ProtobufMessage, Uuid},
        proto::{
            self,
            data_message::{Delete, GroupCallUpdate, PollVote, Reaction},
            group_change::Actions,
            sync_message, EditMessage, StoryMessage, TypingMessage,
        },
        zkgroup::{
            groups::{GroupMasterKey, GroupSecretParams},
            ServerSecretParams,
        },
    };

    use super::*;
    use crate::model::groups::tests::server_group;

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
            ..server_group(version)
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
        GroupLogEntry {
            change: change.map(|changes| LoggedChange {
                changes,
                signed: proto::GroupChange::default(),
            }),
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
                missed.iter().map(|change| change.changes.version).collect()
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
        assert!(
            progress.is_ahead(&KEY),
            "the connection may have been dead when it was stored"
        );
        progress.read();
        progress.reading();
        assert!(!progress.is_ahead(&KEY));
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

    #[tokio::test(start_paused = true)]
    async fn an_edit_gives_up_on_a_long_queue_that_keeps_coming() {
        let progress = QueueProgress::default();
        progress.reading();
        let reader = progress.clone();
        let started = tokio::time::Instant::now();
        let keeps_coming = async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                reader.message_read();
            }
        };
        tokio::select! {
            waited = progress.until_read_for_edit() => assert!(waited.is_err()),
            () = keeps_coming => unreachable!(),
        }
        assert_eq!(started.elapsed(), EDIT_WAIT_LIMIT);
    }

    #[test]
    fn a_backup_copy_is_not_taken_back_to_an_older_version() {
        let mut backup = group(9, &[us()]);
        backup.needs_hydration = true;
        assert!(has_reached(&backup, 7));
        assert!(!has_reached(&backup, 9), "a message may bring it along");
        assert!(!has_reached(&backup, 10));
        assert!(has_reached(&group(9, &[us()]), 9));
    }

    #[test]
    fn a_server_in_trouble_has_not_refused_the_log() {
        let answered = |status: u16| ServiceError::UnhandledResponseCode {
            status: status.try_into().unwrap(),
            body: String::new(),
        };
        assert!(refuses_log(&ServiceError::Unauthorized));
        assert!(refuses_log(&answered(400)));
        assert!(!refuses_log(&answered(503)));
    }

    #[test]
    fn a_change_our_copy_already_had_is_old() {
        let stored = group(6, &[us(), a()]);
        assert!(is_old(Some(&stored), &removing(3, b())), "sent again");
        assert!(is_old(Some(&stored), &removing(6, b())), "shown already");
        assert!(!is_old(Some(&stored), &removing(7, b())));
        assert!(!is_old(None, &removing(3, b())), "a group new to us");
    }

    #[test]
    fn naming_a_version_that_does_not_exist_does_not_stop_the_judging() {
        let newest = || group(7, &[us(), a()]);
        let claim = |revision, change| ToStore::asked_for(revision, &newest(), change);
        assert_eq!(claim(7, None), ToStore::Version);
        assert_eq!(claim(999, None), ToStore::FalseClaim);
        // The server signed it, so it is the server that is behind.
        assert_eq!(claim(8, Some(&removing(8, b()))), ToStore::Newest);

        let progress = QueueProgress::default();
        progress.reading();
        let lied = Brought::with(newest(), vec![], ToStore::FalseClaim);
        assert!(lied.judges(&progress, &KEY));
        progress.mark_ahead(KEY);
        assert!(
            lied.judges(&progress, &KEY),
            "even in a group that is ahead"
        );
        assert!(!Brought::with(newest(), vec![], ToStore::Newest).judges(&progress, &KEY));
    }

    #[test]
    fn an_edit_marks_the_group_only_when_someone_is_gone() {
        let progress = QueueProgress::default();
        let before = group(4, &[us(), a()]);
        progress.mark_if_someone_left(KEY, Some(&before), &group(5, &[us(), a(), b()]));
        progress.mark_if_someone_left(KEY, None, &group(5, &[us()]));
        assert!(!progress.is_ahead(&KEY));
        progress.mark_if_someone_left(KEY, Some(&before), &group(5, &[us()]));
        assert!(progress.is_ahead(&KEY));
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_message_that_moves_the_group_waits_for_an_edit() {
        let progress = QueueProgress::default();
        let stored = Mutex::new(group(5, &[us(), a(), b()]));
        let load = || async { Some(stored.lock().unwrap().clone()) };
        let limit = Duration::from_secs(1);
        let edit = progress.moving(&KEY).await;

        for revision in [None, Some(4), Some(5)] {
            let (group, moving) = timeout(limit, progress.stored_for_message(&KEY, revision, load))
                .await
                .expect("our copy is new enough");
            assert!(group.unwrap().is_member(b()), "{revision:?}");
            assert!(moving.is_none(), "{revision:?}");
        }
        timeout(limit, progress.stored_for_message(&[8; 32], Some(6), load))
            .await
            .expect("another group isn't held up");

        let newer = progress.stored_for_message(&KEY, Some(6), load);
        tokio::pin!(newer);
        assert!(timeout(limit, &mut newer).await.is_err(), "waits");
        *stored.lock().unwrap() = group(6, &[us(), a()]);
        drop(edit);
        let (group, moving) = newer.await;
        assert!(!group.unwrap().is_member(b()), "read again after the wait");
        assert!(moving.is_some());
    }

    #[tokio::test]
    async fn what_edits_find_is_yielded_once_and_in_order() {
        let progress = QueueProgress::default();
        let found = |timestamp| {
            let thread = Thread::Group(KEY);
            dm_content(DataMessage::default(), a().into(), &thread, us(), timestamp)
        };
        let time = |content: Content| content.metadata.client_timestamp.timestamp_millis();
        let waiting = tokio::spawn({
            let progress = progress.clone();
            async move { progress.next_found().await }
        });
        tokio::task::yield_now().await;
        progress.found_by_edit(vec![found(1), found(2)]);
        assert_eq!(time(waiting.await.unwrap()), 1);
        assert_eq!(time(progress.next_found().await), 2);
        let none = timeout(Duration::from_millis(10), progress.next_found()).await;
        assert!(none.is_err());
    }

    #[test]
    fn a_message_is_skipped_only_when_it_brings_nothing_else() {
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
        assert!(brings_only_a_change(&message(DataMessage::default())));
        assert!(!brings_only_a_change(&message(DataMessage {
            body: Some("hi".into()),
            ..Default::default()
        })));
        assert!(!brings_only_a_change(&message(DataMessage {
            delete: Some(Delete::default()),
            ..Default::default()
        })));
        assert!(!brings_only_a_change(&ContentBody::DataMessage(
            DataMessage::default()
        )));
    }

    mod comparing {
        use super::*;

        fn compare(before: Option<&Group>, after: Group, change: Option<&GroupChanges>) -> Brought {
            compared(KEY, before, after, ToStore::Newest, change, us())
        }

        fn told(brought: &Brought) -> Vec<GroupChange> {
            let read = |missed: &MissedChange| {
                assert_eq!((missed.editor, missed.revision), (UNKNOWN_EDITOR, None));
                group_operations(KEY)
                    .decrypt_group_change(missed.change.clone())
                    .unwrap()
                    .changes
            };
            brought.missed.iter().flat_map(read).collect()
        }

        #[test]
        fn what_changed_is_told_in_place_of_the_message() {
            let before = group(4, &[us(), a(), b()]);
            let mut after = group(8, &[us(), a()]);
            after.title = before.title.clone();
            let brought = compare(Some(&before), after, Some(&removing(8, b())));
            assert!(matches!(told(&brought)[..], [GroupChange::DeleteMember(gone)] if gone == b()));
            assert!(brought.covers_message);
        }

        #[test]
        fn losing_the_group_is_told_once() {
            let before = group(4, &[us(), a()]);
            let mut denied = before.clone();
            denied.mark_denied(us());
            let brought = compare(Some(&before), denied.clone(), None);
            assert!(
                matches!(told(&brought)[..], [GroupChange::DeleteMember(gone)] if gone == us())
            );
            let again = compare(Some(&denied), denied.clone(), None);
            assert!(told(&again).is_empty() && !again.covers_message);
        }

        #[test]
        fn coming_back_tells_only_that() {
            let before = group(4, &[a(), b()]);
            let after = group(20, &[us(), a()]);
            let brought = compare(Some(&before), after.clone(), None);
            assert!(matches!(&told(&brought)[..], [GroupChange::NewMember(m)] if m.aci == us()));
            let by_message = compare(Some(&before), after, Some(&removing(20, b())));
            assert!(told(&by_message).is_empty() && !by_message.covers_message);
        }

        #[test]
        fn a_group_new_to_us_has_nothing_to_compare() {
            let after = group(8, &[us(), a()]);
            assert!(told(&compare(None, after.clone(), None)).is_empty());
            let mut stub = group(0, &[]);
            stub.needs_hydration = true;
            assert!(told(&compare(Some(&stub), after, None)).is_empty());
        }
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
    fn a_story_names_its_group_whoever_posted_it() {
        let context = GroupContextV2 {
            master_key: Some(KEY.to_vec()),
            revision: Some(5),
            group_change: None,
        };
        let story = StoryMessage {
            group: Some(context.clone()),
            ..Default::default()
        };
        let sent = |story_message| {
            ContentBody::SynchronizeMessage(SyncMessage {
                content: Some(SyncContent::Sent(sync_message::Sent {
                    story_message,
                    ..Default::default()
                })),
                ..Default::default()
            })
        };

        for mut body in [ContentBody::StoryMessage(story.clone()), sent(Some(story))] {
            assert_eq!(group_context(&body), Some(&context));
            assert_eq!(group_context_mut(&mut body), Some(&mut context.clone()));
        }
        assert_eq!(group_context(&sent(Some(StoryMessage::default()))), None);
        assert_eq!(group_context(&sent(None)), None);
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
