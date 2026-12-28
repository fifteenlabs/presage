//! The storage service: reading the account's manifest, and writing to it.
//!
//! Signal's storage service holds an encrypted, server-side record of the
//! account — contacts, groups, settings — that every device syncs from. This
//! module owns both directions: [`sync_storage_service`] pulls it down, and the
//! `*_storage_record` methods below publish changes back.
//!
//! A record is immutable under its identifier, so changing one is an insert
//! under a fresh id plus a delete of the old, in a single write. That shape is
//! why an update needs to remember where a record lives, and why the retry
//! policy here is stricter than a plain "try again": a conflict means the
//! account moved, so the write has to be rebuilt rather than resent.
//!
//! Callers must serialise everything in this module. The manifest is one
//! mutable document with a version and a resume cursor, so two concurrent
//! operations interleave checkpoints and silently skip records.

use std::time::Duration;

use libsignal_service::{
    master_key::StorageServiceKey,
    prelude::{ProfileKey, ProtobufMessage, Uuid},
    proto::{
        manifest_record, storage_record, sync_message, ManifestRecord, StorageRecord, SyncMessage,
    },
    protocol::{Aci, ServiceId},
    push_service::PushService,
    zkgroup::GroupMasterKeyBytes,
    Profile, StorageService,
};
use rand::{rngs::StdRng, RngCore, SeedableRng};
use tracing::{debug, info, warn};

use super::chat_folders::stage_chat_folder;
use super::group_updates::QueueProgress;
use crate::model::account::AccountChatState;
use crate::model::chat_folders::{ChatFolder, ChatFolderType};
use crate::model::contacts::Contact;
use crate::model::groups::Group;
use crate::storage_record::{
    account_profile_key, chat_folder_unknown_fields, contact_archived, contact_blocked,
    contact_muted_until, contact_whitelisted, encode_chat_folder_record, group_archived,
    group_blocked, group_muted_until, group_whitelisted, set_account_note_to_self_archived,
    set_account_pinned_conversations, set_account_profile, set_contact_archived,
    set_contact_blocked, set_contact_muted_until, set_contact_whitelisted, set_group_archived,
    set_group_blocked, set_group_muted_until, set_group_whitelisted, set_sticker_pack_state,
    sticker_pack_state, StorageRecordEditError,
};
use crate::store::{
    StickerPackRecordState, StorageRecordIdentity, StorageRecordKey, StorageSyncCursor, Store,
    Thread,
};
use crate::{Error, Manager};

use super::Registered;

/// Maximum number of storage-service keys to request in a single `ReadOperation`.
/// Signal Desktop uses 2500; the server's hard limit is ~5120.
const STORAGE_SERVICE_BATCH_SIZE: usize = 2500;

/// How long a best-effort sync message may hold up what it follows.
const BEST_EFFORT_SYNC_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a chat-folder tombstone stays in the manifest before this device
/// drops it. Signal-Desktop uses `max(messageQueueTime, 30 days)`; presage has
/// no remote config, so the floor is the value.
const CHAT_FOLDER_TOMBSTONE_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// A tombstone timestamp that is already past [`CHAT_FOLDER_TOMBSTONE_TTL`].
/// Given to a row that must leave the manifest on the next publish without
/// ever being published as a tombstone — a duplicate all-chats folder, which
/// every client would revive if it saw a tombstone for it.
const CHAT_FOLDER_EXPIRED_AT_MS: u64 = 1;

/// How many times to attempt a manifest write before giving up.
///
/// The phone writes to this manifest too, so a conflict is routine rather than
/// exceptional. Three matches Signal-Android's `StorageSyncJob`
/// (`setMaxAttempts(3)`); Signal-Desktop effectively allows two before latching
/// off for the rest of the process.
const MANIFEST_WRITE_ATTEMPTS: usize = 3;

/// Delays between those attempts, roughly Signal-Desktop's 1s/5s and
/// Signal-Android's ~2s/4s jittered.
///
/// A conflict means another writer is active *right now*, so retrying
/// immediately just loses again. Sized off [`MANIFEST_WRITE_ATTEMPTS`] so the
/// two cannot drift: there is one delay between each pair of attempts.
const MANIFEST_WRITE_BACKOFF: [Duration; MANIFEST_WRITE_ATTEMPTS - 1] =
    [Duration::from_secs(1), Duration::from_secs(4)];

impl<S: Store> Manager<S, Registered> {
    /// Tell our other devices to re-read something — the manifest after a
    /// record write, our own profile after we change it. The same `FetchLatest`
    /// the app listens for.
    ///
    /// Best-effort by design: what changed is already written, so a failure
    /// here costs propagation delay, not correctness.
    pub(super) async fn notify_fetch_latest(&mut self, kind: sync_message::fetch_latest::Type) {
        self.send_best_effort_sync(
            sync_message::FetchLatest {
                r#type: Some(kind.into()),
            },
            kind,
        )
        .await
    }

    /// Send our other devices a sync message whose loss costs only propagation
    /// delay: a failure is logged as `kind`, never returned.
    pub(super) async fn send_best_effort_sync(
        &mut self,
        message: impl Into<SyncMessage>,
        kind: impl std::fmt::Debug,
    ) {
        let send = async {
            let mut sender = match self.new_message_sender().await {
                Ok(sender) => sender,
                Err(e) => {
                    warn!(%e, ?kind, "building the sync sender to notify other devices failed");
                    return;
                }
            };

            if let Err(e) = sender.send_sync_message(message).await {
                warn!(%e, ?kind, "notifying other devices failed");
            }
        };
        if tokio::time::timeout(BEST_EFFORT_SYNC_TIMEOUT, send)
            .await
            .is_err()
        {
            warn!(?kind, "notifying other devices took too long");
        }
    }

    /// Publish our name and avatar path to the account record, as Signal-Desktop
    /// does after a profile write. `profileKey` is left alone: ours may be the
    /// stale one.
    ///
    /// Callers must hold the storage-service lock.
    pub(super) async fn publish_account_profile(
        &mut self,
        profile: &Profile,
    ) -> Result<(), Error<S::Error>> {
        let (given_name, family_name) = profile.name.as_ref().map_or(("", ""), |name| {
            (
                name.given_name.as_str(),
                name.family_name.as_deref().unwrap_or(""),
            )
        });
        if given_name.is_empty() {
            // A profile always has a given name. Without one this is a version
            // nothing was written under yet, and publishing it would erase
            // the name the record holds.
            debug!("storage manifest: profile has no name, leaving the account record alone");
            return Ok(());
        }
        let avatar_url_path = profile.avatar.as_deref().unwrap_or("");
        self.edit_account_record(|record| {
            set_account_profile(record, given_name, family_name, avatar_url_path)
        })
        .await
    }

    /// Publish `edit` of the account record, or nothing when it changes no
    /// byte.
    ///
    /// Callers must hold the storage-service lock.
    pub(super) async fn edit_account_record(
        &mut self,
        edit: impl Fn(&[u8]) -> Result<Vec<u8>, StorageRecordEditError>,
    ) -> Result<(), Error<S::Error>> {
        self.update_storage_record(&StorageRecordKey::Account, |record| {
            let edited = edit(record)?;
            Ok((edited != record).then_some(edited))
        })
        .await
    }

    /// Take the profile key the account record carries when it isn't ours.
    ///
    /// The primary rotates the key (Signal-Android does when you block someone)
    /// and publishes the new one here. Every device has to encrypt our profile
    /// with it, or a write lands under a version no contact reads. The account's
    /// unidentified access key is the primary's to set, which it does as it rotates.
    async fn adopt_account_profile_key(&mut self) -> Result<(), Error<S::Error>> {
        let Some(identity) = self.storage_identity(&StorageRecordKey::Account).await? else {
            return Ok(());
        };
        let Some(bytes) = account_profile_key(&identity.record)? else {
            return Ok(());
        };
        let remote = ProfileKey::create(bytes);
        if remote.get_bytes() == self.state.profile_key().get_bytes() {
            return Ok(());
        }
        info!("storage sync: adopting the rotated profile key from the account record");
        let mut data = (*self.state.data).clone();
        data.profile_key = remote;
        self.store.save_registration_data(&data).await?;
        self.state.set_profile_key(remote);
        Ok(())
    }

    /// An authenticated storage-service handle for this account.
    async fn storage_service(&mut self) -> Result<StorageService, Error<S::Error>> {
        let master_key = self
            .master_key()
            .await?
            .ok_or_else(|| Error::MissingKeyError("master_key".into()))?;
        Ok(StorageService::new(
            self.identified_push_service(),
            StorageServiceKey::from_master_key(&master_key),
        )
        .await?)
    }

    /// Append one record to the account's storage manifest.
    ///
    /// Every existing identifier is copied through **verbatim**, including record types
    /// presage does not model (story distribution lists, call links, notification
    /// profiles). The server treats the manifest as the complete
    /// index of the account, so anything dropped here would be deleted from every device
    /// the user owns — which is why this appends rather than regenerating the way
    /// Signal-Desktop's `generateManifest` does.
    ///
    /// Deliberately offers no way to express an update or a delete: those require
    /// re-encoding records we cannot decode.
    pub(super) async fn append_storage_record(
        &mut self,
        item_type: manifest_record::identifier::Type,
        record: Vec<u8>,
    ) -> Result<Vec<u8>, Error<S::Error>> {
        let storage_service = self.storage_service().await?;

        for attempt in 1..=MANIFEST_WRITE_ATTEMPTS {
            let current = storage_service.manifest().await?;
            let version = current.version + 1;

            // Storage IDs are 16 random bytes, and a record is only ever addressed by the
            // id it was inserted under.
            let mut raw_id = vec![0u8; 16];
            StdRng::from_os_rng().fill_bytes(&mut raw_id);

            let mut identifiers = current.identifiers.clone();
            identifiers.push(manifest_record::Identifier {
                raw: raw_id.clone(),
                r#type: item_type.into(),
            });

            // `record_ikm` must be carried forward unchanged: item keys derive from it, so
            // dropping it would make every existing item undecryptable. `write_items`
            // encrypts the record with whatever this manifest declares, so the two cannot
            // disagree.
            let new_manifest = ManifestRecord {
                version,
                source_device: self.state.device_id().into(),
                identifiers,
                record_ikm: current.record_ikm.clone(),
            };

            match storage_service
                // Encoding here is lossless: this record was just built, so it
                // has no unknown fields for prost to drop. An *edit* of a record
                // read from the server must never do this — see
                // [`crate::storage_record`].
                .write_items(
                    new_manifest,
                    vec![(raw_id.clone(), record.clone())],
                    Vec::new(),
                )
                .await
            {
                Ok(()) => {
                    self.store.store_storage_manifest_version(version).await?;
                    debug!(version, "storage manifest: appended record");

                    self.notify_fetch_latest(sync_message::fetch_latest::Type::StorageManifest)
                        .await;
                    return Ok(raw_id);
                }
                // A conflict means another device wrote in between; the next iteration
                // re-reads the manifest and rebuilds on top of it.
                Err(libsignal_service::StorageServiceError::Conflict) => {
                    debug!(
                        attempt,
                        our_version = version,
                        "storage manifest: version conflict, retrying"
                    );
                    if let Some(backoff) = MANIFEST_WRITE_BACKOFF.get(attempt - 1) {
                        tokio::time::sleep(*backoff).await;
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }

        Err(Error::StorageManifestConflict)
    }

    /// One manifest write: put `inserts` in under fresh identifiers and drop
    /// `delete_ids`. Returns the fresh identifiers in `inserts` order.
    ///
    /// A record is immutable under its identifier, so a replace is an insert
    /// plus a delete, and a reorder of N folders is N of each; this is the one
    /// shape every edit takes. Every identifier not named in `delete_ids` is
    /// copied through with its bytes, its type and its position — the server
    /// treats the manifest as the complete index of the account, so anything
    /// dropped here is deleted from every device the user owns, record types
    /// presage cannot model included.
    ///
    /// Each identifier in `delete_ids` must be present exactly once in
    /// `current`. Being caught up should guarantee that; it survives as a guard
    /// against a peer that rewrites records in place, and fails as
    /// [`Error::StorageRecordMoved`] so the caller re-syncs and rebuilds.
    ///
    /// `current` must be the manifest as the server holds it *now*, and the
    /// caller must already be caught up to it. Both are the caller's job because
    /// the recovery for either being untrue is a sync, which this layer cannot
    /// do without knowing what it was editing.
    async fn write_manifest_edit(
        &self,
        storage_service: &StorageService,
        current: &ManifestRecord,
        inserts: Vec<(manifest_record::identifier::Type, Vec<u8>)>,
        delete_ids: Vec<Vec<u8>>,
    ) -> Result<Vec<Vec<u8>>, Error<S::Error>> {
        let mut identifiers = current.identifiers.clone();
        for old in &delete_ids {
            let before = identifiers.len();
            identifiers.retain(|id| &id.raw != old);
            if before - identifiers.len() != 1 {
                debug!(
                    removed = before - identifiers.len(),
                    "storage manifest: record is not at the identifier we hold"
                );
                return Err(Error::StorageRecordMoved);
            }
        }

        let mut rng = StdRng::from_os_rng();
        let mut new_ids = Vec::with_capacity(inserts.len());
        let mut insert_records = Vec::with_capacity(inserts.len());
        for (item_type, record) in inserts {
            let mut raw_id = vec![0u8; 16];
            rng.fill_bytes(&mut raw_id);
            if identifiers.iter().any(|id| id.raw == raw_id) {
                // 2^-128, but inserting and deleting the same key in one write
                // is the one shape the server is entitled to interpret either way.
                warn!("storage manifest: generated identifier already in use");
                return Err(Error::StorageManifestConflict);
            }
            identifiers.push(manifest_record::Identifier {
                raw: raw_id.clone(),
                r#type: item_type.into(),
            });
            insert_records.push((raw_id.clone(), record));
            new_ids.push(raw_id);
        }

        // Signal-Desktop and Signal-Android both validate the insert/delete
        // sets against the id-set delta at runtime, so this is checked in
        // release too, not just asserted.
        let expected = current.identifiers.len() + new_ids.len() - delete_ids.len();
        if identifiers.len() != expected {
            warn!("storage manifest: identifier count does not match the edit");
            return Err(Error::StorageManifestConflict);
        }

        let new_manifest = ManifestRecord {
            version: current.version + 1,
            source_device: self.state.device_id().into(),
            identifiers,
            record_ikm: current.record_ikm.clone(),
        };

        match storage_service
            .write_items(new_manifest, insert_records, delete_ids)
            .await
        {
            Ok(()) => Ok(new_ids),
            Err(libsignal_service::StorageServiceError::Conflict) => {
                Err(Error::StorageManifestConflict)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Replace one record with another: the new bytes go in under a fresh
    /// identifier and the old identifier is deleted, in a single write.
    /// `new_record` is an encoded `StorageRecord` and is written byte-for-byte —
    /// build it with [`crate::storage_record`], not by re-encoding a decoded
    /// record. See [`write_manifest_edit`](Self::write_manifest_edit) for the
    /// preconditions.
    async fn write_replacing_storage_record(
        &self,
        storage_service: &StorageService,
        current: &ManifestRecord,
        item_type: manifest_record::identifier::Type,
        old_raw_id: &[u8],
        new_record: Vec<u8>,
    ) -> Result<Vec<u8>, Error<S::Error>> {
        let mut ids = self
            .write_manifest_edit(
                storage_service,
                current,
                vec![(item_type, new_record)],
                vec![old_raw_id.to_vec()],
            )
            .await?;
        Ok(ids.remove(0))
    }

    /// Apply `edit` to a storage-service record and publish the result.
    ///
    /// `edit` receives the record as the server last gave it to us and returns the
    /// bytes to write, or `None` when the record already says what we want — which
    /// skips the write entirely rather than republishing an identical record.
    ///
    /// The caller supplies the *edit* rather than a finished record on purpose. A
    /// conflict means another device rewrote the account, so the retry has to
    /// re-read that contact and re-apply the change to whatever it now says;
    /// resending bytes derived from a stale snapshot is exactly what
    /// [`StorageServiceError::Conflict`] warns against.
    ///
    /// ## Only ever writing while caught up
    ///
    /// Each pass compares our stored manifest version against the server's, and
    /// syncs first if they differ. Two things follow, and they are why the check is
    /// here rather than a conditional further down:
    ///
    /// - The stored record bytes are provably current. A record is immutable under
    ///   its identifier, so if we are at the server's version, what we hold under
    ///   that identifier *is* what the server holds. No read is needed to confirm
    ///   it — which is why this does not fetch the record it is about to edit.
    /// - Recording `version + 1` after the write is unconditionally safe. Writing
    ///   while behind would claim a version whose records we never read, and the
    ///   next `manifest_if_changed` would answer 204 and skip them for good.
    ///
    /// On a conflict the local edit wins: it is re-applied over the freshly synced
    /// record. Signal-Desktop and Signal-Android both drop the local change here
    /// instead, but a block the user asked for a moment ago should not evaporate
    /// because an unrelated device touched the same contact.
    ///
    /// The record is marked as needing a storage sync before the first attempt and
    /// unmarked only once the server has taken the write, so an exhausted retry or
    /// a crash leaves a durable record of what still needs publishing.
    ///
    /// Note the syncs here apply remote state to the local row, which can revert
    /// the very field being published. The published *bytes* stay correct — they
    /// are rebuilt from the edit — but keeping the local row in step needs the
    /// pending-change guard in the sync merge.
    ///
    /// Callers must hold the storage-service lock.
    pub async fn update_storage_record(
        &mut self,
        key: &StorageRecordKey,
        edit: impl Fn(&[u8]) -> Result<Option<Vec<u8>>, StorageRecordEditError>,
    ) -> Result<(), Error<S::Error>> {
        /// Catching up does not consume a write attempt, so the loop needs its own
        /// ceiling. Reaching it means we lost the race to sync repeatedly, which is
        /// the same outcome as losing it at the write.
        const MAX_PASSES: usize = MANIFEST_WRITE_ATTEMPTS * 2;

        self.set_needs_storage_sync(key, true).await?;

        let storage_service = self.storage_service().await?;
        let mut write_attempts = 0usize;

        for _ in 0..MAX_PASSES {
            let local_version = self.store.fetch_storage_manifest_version().await?;
            let current = storage_service.manifest().await?;

            if current.version != local_version {
                debug!(
                    local_version,
                    remote_version = current.version,
                    "storage manifest: behind the server, syncing before writing"
                );
                // Also refreshes this contact's stored identifier and bytes, so the
                // next pass edits what the server actually holds.
                self.sync_storage_service().await?;
                continue;
            }

            let Some(identity) = self.storage_identity(key).await? else {
                return Err(Error::StorageRecordUnknown);
            };

            let Some(new_record) = edit(&identity.record)? else {
                debug!("storage manifest: record already current, skipping write");
                self.set_needs_storage_sync(key, false).await?;
                return Ok(());
            };

            match self
                .write_replacing_storage_record(
                    &storage_service,
                    &current,
                    key.item_type(),
                    &identity.storage_id,
                    new_record.clone(),
                )
                .await
            {
                Ok(new_raw_id) => {
                    let version = current.version + 1;
                    self.store.store_storage_manifest_version(version).await?;
                    // Only now is the write real. Committing earlier would leave us
                    // pointing at an identifier the server never accepted.
                    self.save_storage_identity(
                        key,
                        &StorageRecordIdentity {
                            storage_id: new_raw_id,
                            storage_version: version,
                            record: new_record,
                        },
                    )
                    .await?;
                    self.set_needs_storage_sync(key, false).await?;
                    debug!(version, "storage manifest: replaced storage record");
                    self.notify_fetch_latest(sync_message::fetch_latest::Type::StorageManifest)
                        .await;
                    return Ok(());
                }
                Err(Error::StorageManifestConflict) | Err(Error::StorageRecordMoved) => {
                    write_attempts += 1;
                    let Some(backoff) = MANIFEST_WRITE_BACKOFF.get(write_attempts - 1) else {
                        break;
                    };
                    debug!(
                        write_attempts,
                        backoff_ms = backoff.as_millis() as u64,
                        "storage manifest: conflict, backing off before retry"
                    );
                    tokio::time::sleep(*backoff).await;
                }
                Err(e) => return Err(e),
            }
        }

        // The flag stays set: the change is still pending, and a later storage
        // operation is expected to flush it.
        warn!("storage manifest: gave up publishing storage record after conflicts");
        Err(Error::StorageManifestConflict)
    }

    /// The three store calls [`update_storage_record`](Self::update_storage_record)
    /// makes on the record it is publishing, each dispatched on the record type.
    /// Keeping the match here rather than inline leaves that function one shape
    /// for every key, and leaves a new `StorageRecordKey` variant three compile
    /// errors in one place.
    async fn set_needs_storage_sync(
        &mut self,
        key: &StorageRecordKey,
        needs_sync: bool,
    ) -> Result<(), Error<S::Error>> {
        match key {
            StorageRecordKey::Contact(service_id) => {
                self.store
                    .set_contact_needs_storage_sync(service_id, needs_sync)
                    .await?
            }
            StorageRecordKey::GroupV2(master_key) => {
                self.store
                    .set_group_needs_storage_sync(*master_key, needs_sync)
                    .await?
            }
            StorageRecordKey::ChatFolder(id) => {
                self.store
                    .set_chat_folder_needs_storage_sync(*id, needs_sync)
                    .await?
            }
            StorageRecordKey::StickerPack(id) => {
                self.store
                    .set_sticker_pack_needs_storage_sync(id, needs_sync)
                    .await?
            }
            StorageRecordKey::Account => {
                self.store
                    .set_account_needs_storage_sync(needs_sync)
                    .await?
            }
        }
        Ok(())
    }

    async fn storage_identity(
        &self,
        key: &StorageRecordKey,
    ) -> Result<Option<StorageRecordIdentity>, Error<S::Error>> {
        Ok(match key {
            StorageRecordKey::Contact(service_id) => {
                self.store.contact_storage_identity(service_id).await?
            }
            StorageRecordKey::GroupV2(master_key) => {
                self.store.group_storage_identity(*master_key).await?
            }
            StorageRecordKey::ChatFolder(id) => {
                self.store.chat_folder_storage_identity(*id).await?
            }
            StorageRecordKey::StickerPack(id) => {
                self.store.sticker_pack_storage_identity(id).await?
            }
            StorageRecordKey::Account => self.store.account_storage_identity().await?,
        })
    }

    async fn save_storage_identity(
        &mut self,
        key: &StorageRecordKey,
        identity: &StorageRecordIdentity,
    ) -> Result<(), Error<S::Error>> {
        match key {
            StorageRecordKey::Contact(service_id) => {
                self.store
                    .save_contact_storage_identity(service_id, identity)
                    .await?
            }
            StorageRecordKey::GroupV2(master_key) => {
                self.store
                    .save_group_storage_identity(*master_key, identity)
                    .await?
            }
            StorageRecordKey::ChatFolder(id) => {
                self.store
                    .save_chat_folder_storage_identity(*id, identity)
                    .await?
            }
            StorageRecordKey::StickerPack(id) => {
                self.store
                    .save_sticker_pack_storage_identity(id, identity)
                    .await?
            }
            StorageRecordKey::Account => self.store.save_account_storage_identity(identity).await?,
        }
        Ok(())
    }

    /// Publish every contact whose local state has not reached the storage service.
    ///
    /// Takes no argument on purpose. The work list is the store — every contact
    /// a block, mute or archive flagged — not something a caller passes in, so a coalesced or dropped request costs latency and never data.
    /// It is safe to call at any time, and doing so after every sync is what gives
    /// an interrupted or failed publish another chance without a retry timer.
    ///
    /// The edit is derived from the local row rather than carried, which is only
    /// sound because a sync cannot revert a row with a publish outstanding — see
    /// the `pending` guard in `merge_contact_from_snapshot`.
    ///
    /// One contact's failure does not stop the rest: its flag stays set and the
    /// next call tries again.
    ///
    /// Callers must hold the storage-service lock.
    pub async fn push_pending_contact_records(&mut self) -> Result<(), Error<S::Error>> {
        let pending = self.store.contacts_needing_storage_sync().await?;
        if pending.is_empty() {
            return Ok(());
        }
        debug!(
            count = pending.len(),
            "storage manifest: publishing pending contact records"
        );

        for service_id in pending {
            if let Err(e) = self.push_contact_record(&service_id).await {
                warn!(%e, "storage manifest: failed to publish a contact record");
            }
        }
        Ok(())
    }

    /// Bring one contact's storage-service record in line with the local row.
    async fn push_contact_record(&mut self, service_id: &ServiceId) -> Result<(), Error<S::Error>> {
        let Some(contact) = self.store.contact_by_id(service_id).await? else {
            // Flagged but gone: nothing to publish, and leaving the flag set
            // would make every future drain retry a contact that cannot exist.
            warn!("storage manifest: pending contact is no longer in the store");
            self.store
                .set_contact_needs_storage_sync(service_id, false)
                .await?;
            return Ok(());
        };
        // Catching up can bring a newer record than this row was read with. What
        // the row didn't owe by now is another device's change, not ours.
        let owed = pending_publish_intent(&self.store, service_id, &contact, true).await;
        match self
            .update_storage_record(&StorageRecordKey::Contact(*service_id), |record| {
                // One closure settles every publishable field — the pending
                // flag is per contact, so a drain that fixed only one could
                // clear the flag another still needs. `PendingPublish::diff`
                // is the shared enumeration of those fields, so this writes
                // exactly what the merge guard protects.
                let diff = PendingPublish::diff(record, &contact)?.only(owed);
                diff.any().then(|| diff.apply(record, &contact)).transpose()
            })
            .await
        {
            // The account holds no record for this contact, so there is nothing to
            // edit. Creating one cannot clobber anything, which is the only reason
            // building it from our lossy `Contact` is sound here.
            Err(Error::StorageRecordUnknown) => {
                self.append_contact_record(service_id, &contact).await?
            }
            other => other?,
        }

        // The row was read before a manifest fetch, a write, and possibly two
        // backoff sleeps — seconds, in which the user may have toggled again. The
        // publish path clears the pending flag on success, so without this the
        // newer value would be left unflagged and never republished: the local row
        // and the server would disagree permanently. Re-raise the flag instead and
        // let the next drain carry the newer value.
        if let Some(current) = self.store.contact_by_id(service_id).await? {
            if PendingPublish::between(&current, &contact).any() {
                debug!("storage manifest: contact changed while publishing, re-flagging");
                self.store
                    .set_contact_needs_storage_sync(service_id, true)
                    .await?;
            }
        }
        Ok(())
    }

    /// Add a first storage-service record for a contact the account has never had one for.
    async fn append_contact_record(
        &mut self,
        service_id: &ServiceId,
        contact: &Contact,
    ) -> Result<(), Error<S::Error>> {
        debug!("storage manifest: contact has no record yet, appending one");

        let record = StorageRecord {
            record: Some(storage_record::Record::Contact(
                contact.to_new_storage_record(),
            )),
        };
        self.append_record(&StorageRecordKey::Contact(*service_id), record)
            .await
    }

    /// Publish every group whose local state has not reached the storage service.
    ///
    /// The group twin of
    /// [`push_pending_contact_records`](Self::push_pending_contact_records), and
    /// the same contract: no argument, the work list is the store, safe to call
    /// at any time, and one group's failure never stops the rest.
    ///
    /// Callers must hold the storage-service lock.
    pub async fn push_pending_group_records(&mut self) -> Result<(), Error<S::Error>> {
        let pending = self.store.groups_needing_storage_sync().await?;
        if pending.is_empty() {
            return Ok(());
        }
        debug!(
            count = pending.len(),
            "storage manifest: publishing pending group records"
        );

        for master_key in pending {
            if let Err(e) = self.push_group_record(master_key).await {
                warn!(%e, "storage manifest: failed to publish a group record");
            }
        }
        Ok(())
    }

    /// Bring one group's storage-service record in line with the local row.
    async fn push_group_record(
        &mut self,
        master_key: GroupMasterKeyBytes,
    ) -> Result<(), Error<S::Error>> {
        let Some(group) = self.store.group(master_key).await? else {
            // Flagged but gone: nothing to publish, and leaving the flag set
            // would make every future drain retry a group that cannot exist.
            warn!("storage manifest: pending group is no longer in the store");
            self.store
                .set_group_needs_storage_sync(master_key, false)
                .await?;
            return Ok(());
        };
        // As for contacts: catching up can bring another device's change.
        let owed = group_pending_publish_intent(&self.store, master_key, &group, true).await;

        match self
            .update_storage_record(&StorageRecordKey::GroupV2(master_key), |record| {
                // One closure settles every publishable field, for the same
                // reason as the contact path: the pending flag is per group, so
                // a drain that fixed only one could clear a flag another still
                // needs.
                let diff = GroupPendingPublish::diff(record, &group)?.only(owed);
                diff.any().then(|| diff.apply(record, &group)).transpose()
            })
            .await
        {
            // The account holds no record for this group, so there is nothing to
            // edit. Creating one cannot clobber anything, which is the only reason
            // building it from our lossy `Group` is sound here.
            Err(Error::StorageRecordUnknown) => {
                self.append_group_record(master_key, &group).await?
            }
            other => other?,
        }

        // The row was read before a manifest fetch, a write, and possibly two
        // backoff sleeps — seconds, in which the user may have toggled again. See
        // `push_contact_record` for why the flag has to go back up rather than the
        // newer value being left unflagged.
        if let Some(current) = self.store.group(master_key).await? {
            if GroupPendingPublish::between(&current, &group).any() {
                debug!("storage manifest: group changed while publishing, re-flagging");
                self.store
                    .set_group_needs_storage_sync(master_key, true)
                    .await?;
            }
        }
        Ok(())
    }

    /// Publish the account's pins and Note to Self archive if they have changed
    /// here since the storage service last heard.
    ///
    /// Same contract as the contact drain: no argument, the work list is the
    /// store's flag, safe to call at any time. One difference: when no sync has
    /// read the account's record, nothing is appended (see
    /// [`StorageRecordKey::Account`]). That is [`Error::StorageRecordUnknown`],
    /// and the flag stays up for the next drain.
    ///
    /// Callers must hold the storage-service lock.
    pub async fn push_pending_account_record(&mut self) -> Result<(), Error<S::Error>> {
        if !self.store.account_needs_storage_sync().await? {
            return Ok(());
        }
        let state = self.store.account_chat_state().await?;
        debug!("storage manifest: publishing the account record");

        self.update_storage_record(&StorageRecordKey::Account, |record| {
            let diff = AccountPendingPublish::diff(record, &state)?;
            diff.any().then(|| diff.apply(record, &state)).transpose()
        })
        .await?;

        // See `push_contact_record`: the user may have pinned again while this
        // publish was in flight, and the flag it cleared has to go back up.
        let current = self.store.account_chat_state().await?;
        if AccountPendingPublish::between(&current, &state).any() {
            debug!("storage manifest: account changed while publishing, re-flagging");
            self.store.set_account_needs_storage_sync(true).await?;
        }
        Ok(())
    }

    /// Publish every sticker pack installed or removed here that the storage
    /// service has not heard about.
    ///
    /// Same contract as the contact and group drains: no argument, the work list
    /// is the store, safe to call at any time, and one pack's failure never
    /// stops the rest. It takes their one-record-at-a-time shape rather than the
    /// chat folders' single write because no pack's record depends on another's:
    /// an install takes the next position and a removal only tombstones.
    ///
    /// Callers must hold the storage-service lock.
    pub async fn push_pending_sticker_pack_records(&mut self) -> Result<(), Error<S::Error>> {
        let pending = self.store.sticker_packs_needing_storage_sync().await?;
        if pending.is_empty() {
            return Ok(());
        }
        debug!(
            count = pending.len(),
            "storage manifest: publishing pending sticker pack records"
        );

        for id in pending {
            if let Err(e) = self.push_sticker_pack_record(&id).await {
                warn!(%e, "storage manifest: failed to publish a sticker pack record");
            }
        }
        Ok(())
    }

    /// Bring one pack's storage-service record in line with the local row.
    async fn push_sticker_pack_record(&mut self, id: &[u8]) -> Result<(), Error<S::Error>> {
        let Some(wanted) = self.store.sticker_pack_record_state(id).await? else {
            // Flagged with nothing to say: clear it, or every drain retries it.
            warn!("storage manifest: pending sticker pack has no state to publish");
            self.store
                .set_sticker_pack_needs_storage_sync(id, false)
                .await?;
            return Ok(());
        };
        let key = StorageRecordKey::StickerPack(id.to_vec());

        match self
            .update_storage_record(&key, |record| {
                if wanted.published_as(&sticker_pack_state(record)?) {
                    return Ok(None);
                }
                Ok(Some(set_sticker_pack_state(record, &wanted)?))
            })
            .await
        {
            // The account holds no record for this pack. A removal is appended
            // too, as Signal-Desktop does for any pack that had been installed:
            // the other devices were already told of the install, and the
            // tombstone is what they converge on if the removal never reaches
            // them.
            Err(Error::StorageRecordUnknown) => {
                debug!("storage manifest: sticker pack has no record yet, appending one");
                let record = StorageRecord {
                    record: Some(storage_record::Record::StickerPack(wanted.to_record(id))),
                };
                self.append_record(&key, record).await?
            }
            other => other?,
        }

        // The state was read before a manifest fetch, a write, and possibly two
        // backoff sleeps. See `push_contact_record` for why the flag goes back up.
        let changed = match self.store.sticker_pack_record_state(id).await? {
            Some(current) => !current.published_as(&wanted),
            None => false,
        };
        if changed {
            debug!("storage manifest: sticker pack changed while publishing, re-flagging");
            self.store
                .set_sticker_pack_needs_storage_sync(id, true)
                .await?;
        }
        Ok(())
    }

    /// Publish every chat folder with an unpublished local change, and drop
    /// tombstones older than [`CHAT_FOLDER_TOMBSTONE_TTL`] from the manifest, in
    /// one write.
    ///
    /// Same contract as the contact and group drains: no argument, the work list
    /// is the store, safe to call at any time, retried on the next drain if it
    /// fails. It differs in shape because a delete renumbers every live folder,
    /// so "pending" is usually the whole set — one manifest write for all of
    /// them rather than one each, which is also what Signal-Desktop does when
    /// it rotates every folder's key on a reorder.
    ///
    /// A folder's record is rebuilt from the row plus the unknown-field bytes of
    /// the record last read for it, so a field a newer client wrote survives an
    /// edit made here. A folder with no identity yet is a plain insert.
    ///
    /// Callers must hold the storage-service lock.
    pub async fn push_pending_chat_folder_records(&mut self) -> Result<(), Error<S::Error>> {
        let expired = self.expired_chat_folder_tombstones().await?;
        let pending: Vec<Uuid> = self
            .store
            .chat_folders_needing_storage_sync()
            .await?
            .into_iter()
            .filter(|id| !expired.contains(id))
            .collect();
        if pending.is_empty() && expired.is_empty() {
            return Ok(());
        }
        debug!(
            pending = pending.len(),
            expired = expired.len(),
            "storage manifest: publishing chat folders"
        );

        const MAX_PASSES: usize = MANIFEST_WRITE_ATTEMPTS * 2;
        let storage_service = self.storage_service().await?;
        let mut write_attempts = 0usize;

        for _ in 0..MAX_PASSES {
            // Only ever write while caught up — see `update_storage_record`.
            let local_version = self.store.fetch_storage_manifest_version().await?;
            let current = storage_service.manifest().await?;
            if current.version != local_version {
                debug!(
                    local_version,
                    remote_version = current.version,
                    "storage manifest: behind the server, syncing before writing folders"
                );
                self.sync_storage_service().await?;
                continue;
            }

            let mut inserts = Vec::new();
            let mut delete_ids = Vec::new();
            let mut published: Vec<(Uuid, Vec<u8>)> = Vec::new();
            for id in &pending {
                let Some(folder) = self.store.chat_folder(*id).await? else {
                    // Flagged but gone: nothing to publish, and leaving the flag
                    // set would make every future drain retry it.
                    warn!("storage manifest: pending chat folder is no longer in the store");
                    self.store
                        .set_chat_folder_needs_storage_sync(*id, false)
                        .await?;
                    continue;
                };
                let identity = self.store.chat_folder_storage_identity(*id).await?;
                let unknown = identity
                    .as_ref()
                    .map(|i| chat_folder_unknown_fields(&i.record))
                    .transpose()?
                    .unwrap_or_default();
                let record = encode_chat_folder_record(&folder, &unknown);
                if let Some(identity) = identity {
                    delete_ids.push(identity.storage_id);
                }
                inserts.push((
                    manifest_record::identifier::Type::ChatFolder,
                    record.clone(),
                ));
                published.push((*id, record));
            }
            for id in &expired {
                if let Some(identity) = self.store.chat_folder_storage_identity(*id).await? {
                    delete_ids.push(identity.storage_id);
                }
            }
            if inserts.is_empty() && delete_ids.is_empty() {
                return self.purge_chat_folders(&expired).await;
            }

            match self
                .write_manifest_edit(&storage_service, &current, inserts, delete_ids)
                .await
            {
                Ok(new_ids) => {
                    let version = current.version + 1;
                    self.store.store_storage_manifest_version(version).await?;
                    for ((id, record), storage_id) in published.into_iter().zip(new_ids) {
                        self.store
                            .save_chat_folder_storage_identity(
                                id,
                                &StorageRecordIdentity {
                                    storage_id,
                                    storage_version: version,
                                    record,
                                },
                            )
                            .await?;
                        self.store
                            .set_chat_folder_needs_storage_sync(id, false)
                            .await?;
                    }
                    self.purge_chat_folders(&expired).await?;
                    debug!(version, "storage manifest: published chat folders");
                    self.notify_fetch_latest(sync_message::fetch_latest::Type::StorageManifest)
                        .await;
                    return Ok(());
                }
                Err(Error::StorageManifestConflict) | Err(Error::StorageRecordMoved) => {
                    write_attempts += 1;
                    let Some(backoff) = MANIFEST_WRITE_BACKOFF.get(write_attempts - 1) else {
                        break;
                    };
                    debug!(
                        write_attempts,
                        backoff_ms = backoff.as_millis() as u64,
                        "storage manifest: conflict publishing folders, backing off"
                    );
                    tokio::time::sleep(*backoff).await;
                }
                Err(e) => return Err(e),
            }
        }

        warn!("storage manifest: gave up publishing chat folders after conflicts");
        Err(Error::StorageManifestConflict)
    }

    async fn purge_chat_folders(&mut self, ids: &[Uuid]) -> Result<(), Error<S::Error>> {
        for id in ids {
            self.store.delete_chat_folder(*id).await?;
        }
        Ok(())
    }

    async fn expired_chat_folder_tombstones(&self) -> Result<Vec<Uuid>, Error<S::Error>> {
        let now = chrono::Utc::now().timestamp_millis() as u64;
        Ok(self
            .store
            .chat_folders()
            .await?
            .into_iter()
            .filter(|f| chat_folder_tombstone_expired(f, now))
            .map(|f| f.id)
            .collect())
    }

    /// Add a first storage-service record for a group the account has never had one for.
    ///
    /// [`Group::to_new_storage_record`] cannot fill `avatar_color` or
    /// `verified_name_hash` — presage does not model either. Only reached when the
    /// account holds no GroupV2 record for this group at all, where there is
    /// nothing to clobber; an *edit* must never be built this way.
    async fn append_group_record(
        &mut self,
        master_key: GroupMasterKeyBytes,
        group: &Group,
    ) -> Result<(), Error<S::Error>> {
        debug!("storage manifest: group has no record yet, appending one");

        let record = StorageRecord {
            record: Some(storage_record::Record::GroupV2(
                group.to_new_storage_record(master_key),
            )),
        };
        self.append_record(&StorageRecordKey::GroupV2(master_key), record)
            .await
    }

    /// Insert a freshly-built record under a new identifier and record where it
    /// landed.
    ///
    /// Routed through the same three key helpers as
    /// [`update_storage_record`](Self::update_storage_record), so the promise
    /// they carry — that a new [`StorageRecordKey`] variant is a compile error
    /// in one place — holds for the append paths too.
    async fn append_record(
        &mut self,
        key: &StorageRecordKey,
        record: StorageRecord,
    ) -> Result<(), Error<S::Error>> {
        let encoded = record.encode_to_vec();
        let storage_id = self
            .append_storage_record(key.item_type(), encoded.clone())
            .await?;

        let version = self.store.fetch_storage_manifest_version().await?;
        self.save_storage_identity(
            key,
            &StorageRecordIdentity {
                storage_id,
                storage_version: version,
                record: encoded,
            },
        )
        .await?;
        self.set_needs_storage_sync(key, false).await?;
        Ok(())
    }

    /// Pull the manifest down, then adopt the profile key the account record
    /// carries if the primary rotated it.
    pub async fn sync_storage_service(&mut self) -> Result<(), Error<S::Error>> {
        let master_key = self
            .master_key()
            .await?
            .ok_or_else(|| Error::MissingKeyError("master_key".into()))?;
        let storage_key = StorageServiceKey::from_master_key(&master_key);
        let push_service = self.identified_push_service();
        let progress = self.state.queue_progress.clone();
        sync_storage_service(&mut self.store, &progress, &push_service, storage_key).await?;
        // The sync itself worked. A record we can't read the key from must not
        // turn it into a failure, or every storage write that catches up
        // through here would fail with it.
        if let Err(e) = self.adopt_account_profile_key().await {
            warn!(%e, "storage sync: could not adopt the account record's profile key");
        }
        Ok(())
    }
}

/// Parse a [`Contact`]'s raw profile-key bytes into a [`ProfileKey`].
///
/// The field is a `Vec<u8>` that is legitimately empty — `Contact::minimal` and a
/// `ContactRecord` carrying no key both produce one — so anything that isn't exactly
/// 32 bytes is treated as absent.
pub(super) fn contact_profile_key(contact: &Contact) -> Option<ProfileKey> {
    <[u8; 32]>::try_from(contact.profile_key.as_slice())
        .ok()
        .map(ProfileKey::create)
}

/// Merge the locally-stored contact into one rebuilt from a remote snapshot, and report
/// which at-risk fields were protected.
///
/// Applies to both snapshot sources: a storage-service `ContactRecord` and a backup
/// `Recipient` frame. Each is a full snapshot, but only of what the *writing* device knew —
/// and proto3 gives these scalars no presence, so an empty value is indistinguishable from
/// an unset one and carries no information. Letting one overwrite local data loses the
/// contact's name, profile key, phone number, PNI or username for nothing. Neither source
/// carries the locally-derived fields below, so both want them restored verbatim.
///
/// A *non-empty* remote value still wins. Storage sync is the only channel that delivers a
/// renamed contact to the app — presage only re-fetches a profile on first sight or a
/// profile-key rotation — so remote stays authoritative whenever it has something to say.
///
/// `pending` is the exception to that. A contact whose local change has not yet reached the
/// storage service must keep it: the record we are merging *from* is the one we are about
/// to overwrite, so letting it win would discard the user's action and then publish the
/// discarded value back. The protection is per field, not per contact — the
/// [`ContentsStore::set_contact_needs_storage_sync`] flag only says *a* change is owed, and
/// blanket-preserving every publishable field under it would keep stale local values for
/// fields nobody edited, which the next publish would then push over a remote change. See
/// [`pending_publish_intent`] for how the per-field intent is derived.
pub(super) fn merge_contact_from_snapshot(
    contact: &mut Contact,
    existing: Contact,
    pending: PendingPublish,
) -> Vec<&'static str> {
    // Not carried by either snapshot source at all — always local.
    contact.expire_timer = existing.expire_timer;
    contact.expire_timer_version = existing.expire_timer_version;
    contact.inbox_position = existing.inbox_position;
    contact.avatar = existing.avatar;
    contact.verified = existing.verified;

    let mut preserved = Vec::new();
    if contact.name.is_empty() && !existing.name.is_empty() {
        contact.name = existing.name;
        preserved.push("name");
    }
    if contact.profile_key.is_empty() && !existing.profile_key.is_empty() {
        contact.profile_key = existing.profile_key;
        preserved.push("profile_key");
    }
    if contact.phone_number.is_none() && existing.phone_number.is_some() {
        contact.phone_number = existing.phone_number;
        preserved.push("phone_number");
    }
    if contact.pni.is_none() && existing.pni.is_some() {
        contact.pni = existing.pni;
        preserved.push("pni");
    }
    if contact.username.is_none() && existing.username.is_some() {
        contact.username = existing.username;
        preserved.push("username");
    }
    let PendingPublish {
        blocked,
        whitelisted,
        muted,
        archived,
    } = pending;
    if blocked && contact.blocked != existing.blocked {
        contact.blocked = existing.blocked;
        preserved.push("blocked");
    }
    if whitelisted && contact.whitelisted != existing.whitelisted {
        contact.whitelisted = existing.whitelisted;
        preserved.push("whitelisted");
    }
    if muted && contact.muted_until_timestamp != existing.muted_until_timestamp {
        contact.muted_until_timestamp = existing.muted_until_timestamp;
        preserved.push("muted_until_timestamp");
    }
    if archived && contact.archived != existing.archived {
        contact.archived = existing.archived;
        preserved.push("archived");
    }
    preserved
}

/// The set of storage-service-publishable contact fields, as a "which ones"
/// bitmap. Doubles as the pending-publish intent the merge guard consumes.
///
/// Derived rather than stored: a field is pending iff the whole-contact
/// [`ContentsStore::set_contact_needs_storage_sync`] flag is raised *and* the
/// local row disagrees with the last-published record bytes. [`Self::diff`] is
/// that comparison, and [`Manager::push_contact_record`] publishes off the same
/// diff — so the merge protects exactly what the publish will write. A new
/// publishable field is one field here plus its arm in `diff`, `between` and
/// [`Self::apply`]; `apply` and the merge guard destructure the struct, so the
/// compiler points at both.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct PendingPublish {
    pub blocked: bool,
    pub whitelisted: bool,
    pub muted: bool,
    pub archived: bool,
}

impl PendingPublish {
    const ALL: Self = Self {
        blocked: true,
        whitelisted: true,
        muted: true,
        archived: true,
    };

    /// What `local` may owe when there is no record to compare it with. Every
    /// new contact starts without profile sharing, so that alone is nobody's
    /// choice: it counts only once sharing is on, or off because of a block.
    fn without_record(local: &Contact) -> Self {
        Self {
            whitelisted: local.whitelisted || local.blocked,
            ..Self::ALL
        }
    }

    /// The publishable fields on which `local` disagrees with the published
    /// record bytes.
    fn diff(record: &[u8], local: &Contact) -> Result<Self, StorageRecordEditError> {
        Ok(Self {
            blocked: contact_blocked(record)? != local.blocked,
            whitelisted: contact_whitelisted(record)? != local.whitelisted,
            muted: contact_muted_until(record)? != local.muted_until_timestamp,
            archived: contact_archived(record)? != local.archived,
        })
    }

    /// The publishable fields on which two contact rows disagree.
    fn between(a: &Contact, b: &Contact) -> Self {
        Self {
            blocked: a.blocked != b.blocked,
            whitelisted: a.whitelisted != b.whitelisted,
            muted: a.muted_until_timestamp != b.muted_until_timestamp,
            archived: a.archived != b.archived,
        }
    }

    fn only(self, owed: Self) -> Self {
        Self {
            blocked: self.blocked && owed.blocked,
            whitelisted: self.whitelisted && owed.whitelisted,
            muted: self.muted && owed.muted,
            archived: self.archived && owed.archived,
        }
    }

    fn any(&self) -> bool {
        *self != Self::default()
    }

    /// `record` with every pending field set to `local`'s value.
    fn apply(self, record: &[u8], local: &Contact) -> Result<Vec<u8>, StorageRecordEditError> {
        let Self {
            blocked,
            whitelisted,
            muted,
            archived,
        } = self;
        let mut edited = record.to_vec();
        if blocked {
            edited = set_contact_blocked(&edited, local.blocked)?;
        }
        if whitelisted {
            edited = set_contact_whitelisted(&edited, local.whitelisted)?;
        }
        if muted {
            edited = set_contact_muted_until(&edited, local.muted_until_timestamp)?;
        }
        if archived {
            edited = set_contact_archived(&edited, local.archived)?;
        }
        Ok(edited)
    }
}

/// Apply a storage-service `GroupV2Record` to the stored group, keeping what
/// only this device knows.
///
/// The group analogue of [`merge_contact_from_snapshot`], and simpler for one
/// reason: every field a `GroupV2Record` carries is storage-service-owned, so
/// there is no "an empty remote value must not overwrite local data" rule here —
/// the locally-derived fields (title, members, revision, avatar, timer) are not
/// in the record at all and are simply left alone.
///
/// `pending` is the same exception it is for contacts. A group whose local block,
/// mute or archive has not reached the storage service must keep it: the record we
/// are merging *from* is the one we are about to overwrite, and
/// `update_storage_record` calls `sync_storage_service` whenever it finds itself
/// behind — so the publish path triggers the very sync that would revert it.
pub(super) fn merge_group_from_snapshot(
    existing: &mut Group,
    remote: &libsignal_service::proto::GroupV2Record,
    pending: GroupPendingPublish,
) {
    let GroupPendingPublish {
        blocked,
        whitelisted,
        muted,
        archived,
    } = pending;
    if !blocked {
        existing.set_blocked(remote.blocked);
    }
    if !whitelisted {
        existing.whitelisted = remote.whitelisted;
    }
    if !archived {
        existing.archived = remote.archived;
    }
    existing.marked_unread = remote.marked_unread;
    if !muted {
        existing.muted_until_timestamp = remote.muted_until_timestamp;
    }
    existing.dont_notify_for_mentions_if_muted = remote.dont_notify_for_mentions_if_muted;
    existing.hide_story = remote.hide_story;
    existing.story_send_mode = remote.story_send_mode.into();
}

/// The set of storage-service-publishable group fields, as a "which ones"
/// bitmap. The group twin of [`PendingPublish`], and the same contract: a field
/// is pending iff the whole-group
/// [`ContentsStore::set_group_needs_storage_sync`] flag is raised *and* the local
/// row disagrees with the last-published record bytes.
///
/// A new publishable field is one field here plus its arm in `diff`, `between`
/// and [`Self::apply`]; `apply` and the merge guard destructure the struct, so
/// the compiler points at both.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct GroupPendingPublish {
    pub blocked: bool,
    pub whitelisted: bool,
    pub muted: bool,
    pub archived: bool,
}

impl GroupPendingPublish {
    const ALL: Self = Self {
        blocked: true,
        whitelisted: true,
        muted: true,
        archived: true,
    };

    /// See [`PendingPublish::without_record`].
    fn without_record(local: &Group) -> Self {
        Self {
            whitelisted: local.whitelisted || local.blocked,
            ..Self::ALL
        }
    }

    /// The publishable fields on which `local` disagrees with the published
    /// record bytes.
    fn diff(record: &[u8], local: &Group) -> Result<Self, StorageRecordEditError> {
        Ok(Self {
            blocked: group_blocked(record)? != local.blocked,
            whitelisted: group_whitelisted(record)? != local.whitelisted,
            muted: group_muted_until(record)? != local.muted_until_timestamp,
            archived: group_archived(record)? != local.archived,
        })
    }

    /// The publishable fields on which two group rows disagree.
    fn between(a: &Group, b: &Group) -> Self {
        Self {
            blocked: a.blocked != b.blocked,
            whitelisted: a.whitelisted != b.whitelisted,
            muted: a.muted_until_timestamp != b.muted_until_timestamp,
            archived: a.archived != b.archived,
        }
    }

    fn only(self, owed: Self) -> Self {
        Self {
            blocked: self.blocked && owed.blocked,
            whitelisted: self.whitelisted && owed.whitelisted,
            muted: self.muted && owed.muted,
            archived: self.archived && owed.archived,
        }
    }

    fn any(&self) -> bool {
        *self != Self::default()
    }

    /// `record` with every pending field set to `local`'s value.
    fn apply(self, record: &[u8], local: &Group) -> Result<Vec<u8>, StorageRecordEditError> {
        let Self {
            blocked,
            whitelisted,
            muted,
            archived,
        } = self;
        let mut edited = record.to_vec();
        if blocked {
            edited = set_group_blocked(&edited, local.blocked)?;
        }
        if whitelisted {
            edited = set_group_whitelisted(&edited, local.whitelisted)?;
        }
        if muted {
            edited = set_group_muted_until(&edited, local.muted_until_timestamp)?;
        }
        if archived {
            edited = set_group_archived(&edited, local.archived)?;
        }
        Ok(edited)
    }
}

/// Apply the account's `AccountRecord` over the stored chat state, keeping
/// whatever this device changed and has not published yet. The account twin
/// of [`merge_contact_from_snapshot`]: the record we merge from is the one the
/// pending publish is about to replace.
///
/// `keepMutedChatsArchived` is only ever read here, so the record's value
/// always wins.
pub(super) fn merge_account_from_snapshot(
    local: AccountChatState,
    remote: AccountChatState,
    pending: AccountPendingPublish,
) -> AccountChatState {
    let AccountPendingPublish {
        note_to_self_archived,
        pinned,
    } = pending;
    AccountChatState {
        note_to_self_archived: if note_to_self_archived {
            local.note_to_self_archived
        } else {
            remote.note_to_self_archived
        },
        keep_muted_chats_archived: remote.keep_muted_chats_archived,
        pinned: if pinned { local.pinned } else { remote.pinned },
    }
}

/// The first `AccountRecord` this device reads. With no earlier copy there is
/// nothing to diff a pending change against, so the per-field guard cannot
/// tell an edit from a default. What it can tell: every pin made here before
/// now was an addition, since a pin this device never heard of cannot have
/// been removed here. Those are kept after the account's own; everything else
/// is the record's.
pub(super) fn adopt_first_account_record(
    local: AccountChatState,
    remote: AccountChatState,
) -> AccountChatState {
    let mut adopted = remote;
    for thread in local.pinned_threads() {
        adopted.pin(&thread);
    }
    adopted
}

/// The publishable fields of the account's chat state, as a "which ones"
/// bitmap. The account twin of [`PendingPublish`], and the same contract.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct AccountPendingPublish {
    pub note_to_self_archived: bool,
    pub pinned: bool,
}

impl AccountPendingPublish {
    const ALL: Self = Self {
        note_to_self_archived: true,
        pinned: true,
    };

    /// The publishable fields on which `local` disagrees with the published
    /// record bytes.
    fn diff(record: &[u8], local: &AccountChatState) -> Result<Self, StorageRecordEditError> {
        Ok(Self::between(
            &AccountChatState::from_record(record)?,
            local,
        ))
    }

    /// The publishable fields on which two stored states disagree.
    fn between(a: &AccountChatState, b: &AccountChatState) -> Self {
        Self {
            note_to_self_archived: a.note_to_self_archived != b.note_to_self_archived,
            pinned: a.pinned != b.pinned,
        }
    }

    fn any(&self) -> bool {
        *self != Self::default()
    }

    /// `record` with every pending field set to `local`'s value.
    fn apply(
        self,
        record: &[u8],
        local: &AccountChatState,
    ) -> Result<Vec<u8>, StorageRecordEditError> {
        let Self {
            note_to_self_archived,
            pinned,
        } = self;
        let mut edited = record.to_vec();
        if note_to_self_archived {
            edited = set_account_note_to_self_archived(&edited, local.note_to_self_archived)?;
        }
        if pinned {
            edited = set_account_pinned_conversations(&edited, &local.pinned)?;
        }
        Ok(edited)
    }
}

/// Merge the `AccountRecord` a sync read into the stored state.
///
/// The first record this device reads is adopted, see
/// [`adopt_first_account_record`]. After that, which local fields are an
/// unpublished change is decided as for contacts — see
/// [`pending_publish_intent`] — against the record last read or published.
async fn merge_account_record<S: Store>(
    store: &S,
    remote: AccountChatState,
    flagged: bool,
) -> AccountChatState {
    let local = store.account_chat_state().await.unwrap_or_default();
    let published = match store.account_storage_identity().await {
        Ok(None) => return adopt_first_account_record(local, remote),
        Ok(Some(identity)) => Some(identity),
        Err(_) => None,
    };
    let pending = match published {
        _ if !flagged => AccountPendingPublish::default(),
        Some(identity) => AccountPendingPublish::diff(&identity.record, &local)
            .unwrap_or(AccountPendingPublish::ALL),
        None => AccountPendingPublish::ALL,
    };
    merge_account_from_snapshot(local, remote, pending)
}

/// A pinned chat is never archived: Signal-Desktop clears `isArchived` on every
/// chat the account record pins. Local only, as there — the chat's own record
/// is not republished, so nothing is flagged.
///
/// A chat with an unpublished change of its own is left alone. That change may
/// be the archive the user just made, whose unpin this sync has not seen yet.
async fn unarchive_pinned<S: Store>(
    store: &mut S,
    progress: &QueueProgress,
    state: &AccountChatState,
    contact_pending: &std::collections::HashSet<ServiceId>,
    group_pending: &std::collections::HashSet<GroupMasterKeyBytes>,
) {
    for thread in state.pinned_threads() {
        match thread {
            Thread::Contact(service_id) => {
                if contact_pending.contains(&service_id) {
                    continue;
                }
                let Ok(Some(mut contact)) = store.contact_by_id(&service_id).await else {
                    continue;
                };
                if contact.archived {
                    contact.archived = false;
                    if let Err(e) = store.save_contact(&contact).await {
                        warn!(%e, "storage sync: failed to unarchive a pinned contact");
                    }
                }
            }
            Thread::Group(master_key) => {
                if group_pending.contains(&master_key) {
                    continue;
                }
                let _moving = progress.moving(&master_key).await;
                let Ok(Some(mut group)) = store.group(master_key).await else {
                    continue;
                };
                if group.archived {
                    group.archived = false;
                    if let Err(e) = store.save_group(master_key, group).await {
                        warn!(%e, "storage sync: failed to unarchive a pinned group");
                    }
                }
            }
        }
    }
}

/// Compute [`GroupPendingPublish`] for a group. The contact twin's contract
/// applies unchanged — see [`pending_publish_intent`], including why this must
/// run *before* the fresh identity from an in-flight sync overwrites the stored
/// bytes.
pub(super) async fn group_pending_publish_intent<S: Store>(
    store: &S,
    master_key: GroupMasterKeyBytes,
    local: &Group,
    flagged: bool,
) -> GroupPendingPublish {
    if !flagged {
        return GroupPendingPublish::default();
    }
    match store.group_storage_identity(master_key).await {
        Ok(Some(identity)) => GroupPendingPublish::diff(&identity.record, local)
            .unwrap_or_else(|_| GroupPendingPublish::without_record(local)),
        _ => GroupPendingPublish::without_record(local),
    }
}

/// Compute [`PendingPublish`] for a contact. `flagged` is the contact's
/// whole-contact needs-sync flag — without it nothing is pending, and folding
/// the guard in here means no caller can forget it. Call this *before* the
/// fresh identity from an in-flight sync overwrites the stored bytes. No
/// record to diff against — never published, unreadable, or malformed — means
/// [`PendingPublish::without_record`].
pub(super) async fn pending_publish_intent<S: Store>(
    store: &S,
    service_id: &ServiceId,
    local: &Contact,
    flagged: bool,
) -> PendingPublish {
    if !flagged {
        return PendingPublish::default();
    }
    match store.contact_storage_identity(service_id).await {
        Ok(Some(identity)) => PendingPublish::diff(&identity.record, local)
            .unwrap_or_else(|_| PendingPublish::without_record(local)),
        _ => PendingPublish::without_record(local),
    }
}

async fn sync_storage_service<S: Store>(
    store: &mut S,
    progress: &QueueProgress,
    push_service: &PushService,
    storage_key: StorageServiceKey,
) -> Result<(), Error<S::Error>> {
    use libsignal_service::{
        proto::manifest_record::identifier::Type as StorageType, StorageService,
    };

    debug!("storage sync: authenticating with storage service");
    let storage_service = StorageService::new(push_service.clone(), storage_key).await?;

    let local_version = store.fetch_storage_manifest_version().await?;
    debug!(local_version, "storage sync: fetching manifest");
    let Some(manifest_record) = storage_service.manifest_if_changed(local_version).await? else {
        debug!(
            local_version,
            "storage sync: server version unchanged (204), skipping"
        );
        // Server reports no change — a leftover cursor would be stale.
        store.clear_storage_sync_cursor().await.ok();
        // Nothing was read, so nothing can be created: a missing all-chats
        // folder here may simply be one this build has never read, and
        // publishing a second would duplicate it on every device.
        ensure_single_all_chats_folder(store, false).await;
        return Ok(());
    };
    let manifest_version = manifest_record.version;
    debug!(
        version = manifest_version,
        local_version,
        identifiers = manifest_record.identifiers.len(),
        has_record_ikm = !manifest_record.record_ikm.is_empty(),
        "storage sync: got and decrypted manifest"
    );

    let record_ikm: Option<Vec<u8>> = if manifest_record.record_ikm.is_empty() {
        None
    } else {
        Some(manifest_record.record_ikm.clone())
    };

    let mut contact_keys: Vec<Vec<u8>> = Vec::new();
    let mut group_keys: Vec<Vec<u8>> = Vec::new();
    let mut folder_keys: Vec<Vec<u8>> = Vec::new();
    let mut sticker_pack_keys: Vec<Vec<u8>> = Vec::new();
    let mut account_keys: Vec<Vec<u8>> = Vec::new();
    let mut manifest_ids: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    for id in &manifest_record.identifiers {
        match id.r#type() {
            StorageType::Contact => contact_keys.push(id.raw.clone()),
            StorageType::Groupv2 => group_keys.push(id.raw.clone()),
            StorageType::ChatFolder => folder_keys.push(id.raw.clone()),
            StorageType::StickerPack => sticker_pack_keys.push(id.raw.clone()),
            StorageType::Account => account_keys.push(id.raw.clone()),
            _ => {}
        }
        manifest_ids.insert(id.raw.clone());
    }
    // Every client expects exactly one account record. Should there be more,
    // read only the last, as Signal-Desktop does; writing never adds one.
    if account_keys.len() > 1 {
        warn!(
            count = account_keys.len(),
            "storage sync: manifest lists more than one account record, reading the last"
        );
        account_keys.drain(..account_keys.len() - 1);
    }
    debug!(
        count = contact_keys.len(),
        "storage sync: contact keys in manifest"
    );
    debug!(
        count = group_keys.len(),
        "storage sync: group keys in manifest"
    );
    debug!(
        count = folder_keys.len(),
        "storage sync: chat folder keys in manifest"
    );

    if contact_keys.is_empty()
        && group_keys.is_empty()
        && folder_keys.is_empty()
        && sticker_pack_keys.is_empty()
        && account_keys.is_empty()
    {
        debug!("storage sync: nothing to sync");
        store
            .store_storage_manifest_version(manifest_version)
            .await?;
        reappend_chat_folders_missing_from_manifest(store, &manifest_ids).await;
        ensure_single_all_chats_folder(store, true).await;
        return Ok(());
    }

    // Folders and the account record go in their own batches after every
    // contact and group batch, so by the time one is merged the chats it names
    // are already in the store — the ordering Signal-Desktop imposes. For the
    // account that matters twice: a pinned chat is unarchived only once its
    // record has been merged. Keeping them out of the contact and group batches
    // is what makes that hold under the per-batch resume cursor; the account
    // shares the last folder batch rather than costing a request of its own.
    let subject_keys: Vec<Vec<u8>> = contact_keys
        .into_iter()
        .chain(group_keys)
        .chain(sticker_pack_keys)
        .collect();
    let trailing_keys: Vec<Vec<u8>> = folder_keys.into_iter().chain(account_keys).collect();
    let total = subject_keys.len() + trailing_keys.len();
    let batches: Vec<&[Vec<u8>]> = subject_keys
        .chunks(STORAGE_SERVICE_BATCH_SIZE)
        .chain(trailing_keys.chunks(STORAGE_SERVICE_BATCH_SIZE))
        .collect();
    debug!(total, "storage sync: fetching storage records in batches");

    // Read once for the whole sync rather than per record. These contacts hold a
    // local change the server has not taken yet, so the record we are about to
    // merge is the one we are about to overwrite — letting it win would discard
    // the user's action and then publish the discarded value back.
    let contact_pending: std::collections::HashSet<ServiceId> = store
        .contacts_needing_storage_sync()
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();
    let group_pending: std::collections::HashSet<GroupMasterKeyBytes> = store
        .groups_needing_storage_sync()
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();
    let folder_pending: std::collections::HashSet<Uuid> = store
        .chat_folders_needing_storage_sync()
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();
    let sticker_pack_pending: std::collections::HashSet<Vec<u8>> = store
        .sticker_packs_needing_storage_sync()
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();
    let account_pending = store.account_needs_storage_sync().await.unwrap_or_default();
    if !contact_pending.is_empty()
        || !group_pending.is_empty()
        || !folder_pending.is_empty()
        || !sticker_pack_pending.is_empty()
    {
        debug!(
            contacts = contact_pending.len(),
            groups = group_pending.len(),
            folders = folder_pending.len(),
            sticker_packs = sticker_pack_pending.len(),
            "storage sync: subjects with an unpublished local change"
        );
    }

    // If we have a saved cursor that targets this same manifest version,
    // skip the batches already completed in the prior attempt. A cursor
    // for any other version is stale — discard and start fresh.
    let resume_from = match store.fetch_storage_sync_cursor().await? {
        Some(cursor) if cursor.target_version == manifest_version => {
            debug!(
                target_version = cursor.target_version,
                next_batch_index = cursor.next_batch_index,
                "storage sync: resuming from saved cursor"
            );
            cursor.next_batch_index as usize
        }
        Some(stale) => {
            debug!(
                stale_version = stale.target_version,
                current_version = manifest_version,
                "storage sync: stale cursor for old manifest version, discarding"
            );
            store.clear_storage_sync_cursor().await.ok();
            0
        }
        None => 0,
    };

    let mut total_processed = 0usize;
    for (i, batch) in batches.into_iter().enumerate().skip(resume_from) {
        debug!(
            batch = i,
            size = batch.len(),
            "storage sync: fetching batch"
        );
        let records = storage_service
            .read_items(batch.to_vec(), record_ikm.as_deref())
            .await?;
        debug!(count = records.len(), "storage sync: got storage records");
        total_processed += records.len();

        for item in records {
            match item.record.record {
                Some(libsignal_service::proto::storage_record::Record::Contact(cr)) => {
                    debug!(aci = %cr.aci, name = %cr.given_name, "storage sync: saving contact");
                    let mut contact: Contact = match Contact::try_from(cr) {
                        Ok(c) => c,
                        Err(e) => {
                            warn!("storage sync: skipping contact record: {e}");
                            continue;
                        }
                    };

                    // Merge the stored contact into the one rebuilt from the record:
                    // restore what the record cannot carry, and refuse to let an empty
                    // record field overwrite local data.
                    let service_id = ServiceId::Aci(Aci::from(contact.uuid));
                    if let Some(existing) = store.contact_by_id(&service_id).await.ok().flatten() {
                        // Derived from the identity we are about to replace, so
                        // it has to be read before the save below.
                        let pending = pending_publish_intent(
                            store,
                            &service_id,
                            &existing,
                            contact_pending.contains(&service_id),
                        )
                        .await;
                        merge_contact_from_snapshot(&mut contact, existing, pending);
                    }
                    if let Err(e) = store.save_contact(&contact).await {
                        warn!(%e, "storage sync: failed to save contact");
                    }
                    // Remember where this record lives so it can be updated later. The
                    // plaintext is stored as read: an update edits these bytes rather
                    // than re-encoding a lossy `Contact`.
                    let identity = StorageRecordIdentity {
                        storage_id: item.key,
                        storage_version: manifest_version,
                        record: item.plaintext,
                    };
                    if let Err(e) = store
                        .save_contact_storage_identity(&service_id, &identity)
                        .await
                    {
                        warn!(%e, "storage sync: failed to save contact storage identity");
                    }
                    // Keep `profile_keys` in step with the contact row — it is the
                    // table `ContentsStore::profile_key` reads, and until now only the
                    // first-sight message path wrote to it.
                    if let Some(profile_key) = contact_profile_key(&contact) {
                        if let Err(e) = store.upsert_profile_key(&contact.uuid, profile_key).await {
                            warn!(%e, "storage sync: failed to upsert profile key");
                        }
                    }
                }
                Some(libsignal_service::proto::storage_record::Record::GroupV2(gr)) => {
                    let master_key: GroupMasterKeyBytes = match gr.master_key.as_slice().try_into()
                    {
                        Ok(mk) => mk,
                        Err(_) => {
                            warn!("storage sync: invalid group master key length, skipping");
                            continue;
                        }
                    };
                    // Until it is stored: a group change applied in between would be lost.
                    let _moving = progress.moving(&master_key).await;
                    let group = match store.group(master_key).await {
                        Ok(Some(mut existing)) => {
                            // Derived from the identity we are about to replace, so
                            // it has to be read before the save below.
                            let pending = group_pending_publish_intent(
                                store,
                                master_key,
                                &existing,
                                group_pending.contains(&master_key),
                            )
                            .await;
                            merge_group_from_snapshot(&mut existing, &gr, pending);
                            existing
                        }
                        _ => {
                            debug!("storage sync: saving group stub");
                            let mut stub = Group {
                                needs_hydration: true,
                                ..Default::default()
                            };
                            merge_group_from_snapshot(
                                &mut stub,
                                &gr,
                                GroupPendingPublish::default(),
                            );
                            stub
                        }
                    };
                    if let Err(e) = store.save_group(master_key, group).await {
                        warn!(%e, "storage sync: failed to save group");
                    }
                    // Remember where this record lives so it can be updated later.
                    // The plaintext is stored as read: an update edits these bytes
                    // rather than re-encoding a `Group`, which carries neither
                    // `avatar_color` nor `verified_name_hash`.
                    let identity = StorageRecordIdentity {
                        storage_id: item.key,
                        storage_version: manifest_version,
                        record: item.plaintext,
                    };
                    if let Err(e) = store
                        .save_group_storage_identity(master_key, &identity)
                        .await
                    {
                        warn!(%e, "storage sync: failed to save group storage identity");
                    }
                }
                Some(libsignal_service::proto::storage_record::Record::ChatFolder(fr)) => {
                    let remote = match ChatFolder::try_from(fr) {
                        Ok(f) => f,
                        Err(e) => {
                            warn!("storage sync: skipping chat folder record: {e}");
                            continue;
                        }
                    };
                    let id = remote.id;
                    debug!(%id, name = %remote.name, "storage sync: saving chat folder");
                    let local = store.chat_folder(id).await.ok().flatten();
                    if let Some(merged) =
                        merge_chat_folder_from_snapshot(local, remote, folder_pending.contains(&id))
                    {
                        if let Err(e) = store.save_chat_folder(&merged).await {
                            warn!(%e, "storage sync: failed to save chat folder");
                        }
                    }
                    // Saved even when the merge kept the local row: the next
                    // publish has to replace the identifier the server holds now.
                    let identity = StorageRecordIdentity {
                        storage_id: item.key,
                        storage_version: manifest_version,
                        record: item.plaintext,
                    };
                    if let Err(e) = store.save_chat_folder_storage_identity(id, &identity).await {
                        warn!(%e, "storage sync: failed to save chat folder storage identity");
                    }
                }
                Some(libsignal_service::proto::storage_record::Record::StickerPack(record)) => {
                    let Some((id, state)) = sticker_pack_change(record) else {
                        warn!("storage sync: skipping malformed sticker pack record");
                        continue;
                    };
                    match &state {
                        // A pack installed or removed here and not yet published
                        // is kept as it is: this record is the one that change is
                        // about to replace.
                        _ if sticker_pack_pending.contains(&id) => debug!(
                            pack_id = %hex::encode(&id),
                            "storage sync: sticker pack has an unpublished local change, keeping it"
                        ),
                        StickerPackRecordState::Removed { .. } => {
                            debug!(pack_id = %hex::encode(&id), "storage sync: sticker pack removed");
                            if let Err(e) = store.remove_sticker_pack(&id).await {
                                warn!(%e, "storage sync: failed to remove sticker pack");
                            }
                        }
                        StickerPackRecordState::Installed { key, position } => {
                            if let Err(e) = store
                                .note_installed_sticker_pack(&id, key, Some(*position))
                                .await
                            {
                                warn!(%e, "storage sync: failed to note an installed sticker pack");
                            }
                        }
                    }
                    // Saved even when the local state was kept: the next publish
                    // has to replace the identifier the server holds now.
                    let identity = StorageRecordIdentity {
                        storage_id: item.key,
                        storage_version: manifest_version,
                        record: item.plaintext,
                    };
                    if let Err(e) = store
                        .save_sticker_pack_storage_identity(&id, &identity)
                        .await
                    {
                        warn!(%e, "storage sync: failed to save sticker pack storage identity");
                    }
                }
                Some(libsignal_service::proto::storage_record::Record::Account(_)) => {
                    // Read from the plaintext rather than the decoded record:
                    // the pins are kept as the bytes the record carried.
                    let remote = match AccountChatState::from_record(&item.plaintext) {
                        Ok(state) => state,
                        Err(e) => {
                            warn!("storage sync: skipping account record: {e}");
                            continue;
                        }
                    };
                    debug!(
                        pinned = remote.pinned.len(),
                        "storage sync: saving account chat state"
                    );
                    let merged = merge_account_record(store, remote, account_pending).await;
                    if let Err(e) = store.save_account_chat_state(&merged).await {
                        warn!(%e, "storage sync: failed to save account chat state");
                    }
                    let identity = StorageRecordIdentity {
                        storage_id: item.key,
                        storage_version: manifest_version,
                        record: item.plaintext,
                    };
                    if let Err(e) = store.save_account_storage_identity(&identity).await {
                        warn!(%e, "storage sync: failed to save account storage identity");
                    }
                    unarchive_pinned(store, progress, &merged, &contact_pending, &group_pending)
                        .await;
                }
                Some(other) => {
                    debug!(?other, "storage sync: skipping unmodelled record");
                }
                None => {
                    debug!("storage sync: empty record, skipping");
                }
            }
        }

        // Per-batch checkpoint: every record in batches 0..=i has been
        // attempted (successes are persisted via INSERT OR REPLACE in the
        // store impls; failures were warn-logged and skipped). If the app
        // dies after this point, the next sync targeting this same manifest
        // version will resume at batch i+1.
        let cursor = StorageSyncCursor {
            target_version: manifest_version,
            next_batch_index: (i + 1) as u32,
        };
        if let Err(e) = store.store_storage_sync_cursor(&cursor).await {
            warn!(%e, "storage sync: failed to persist sync cursor, continuing");
        }
    }

    store
        .store_storage_manifest_version(manifest_version)
        .await?;
    reappend_chat_folders_missing_from_manifest(store, &manifest_ids).await;
    ensure_single_all_chats_folder(store, true).await;
    // Sync completed end-to-end — clear the cursor so it doesn't survive
    // as a stale entry on the next call.
    store.clear_storage_sync_cursor().await.ok();
    info!(
        count = total_processed,
        version = manifest_version,
        "storage service sync complete"
    );
    Ok(())
}

fn chat_folder_tombstone_expired(folder: &ChatFolder, now_ms: u64) -> bool {
    let ttl_ms = CHAT_FOLDER_TOMBSTONE_TTL.as_millis() as u64;
    folder.deleted_at_timestamp_ms != 0 && folder.deleted_at_timestamp_ms + ttl_ms < now_ms
}

const STICKER_PACK_ID_LEN: usize = 16;
const STICKER_PACK_KEY_LEN: usize = 32;

/// The pack a `StickerPackRecord` is about and what it says of it, or `None`
/// for a record no client could act on: a pack is named by its 16-byte id, and
/// an installed one needs its 32-byte key to be of use. A tombstone needs no
/// key, and is meant to have none.
fn sticker_pack_change(
    mut record: libsignal_service::proto::StickerPackRecord,
) -> Option<(Vec<u8>, StickerPackRecordState)> {
    if record.pack_id.len() != STICKER_PACK_ID_LEN {
        return None;
    }
    let id = std::mem::take(&mut record.pack_id);
    let state = StickerPackRecordState::from(record);
    match &state {
        StickerPackRecordState::Installed { key, .. } if !is_sticker_pack_pointer(&id, key) => None,
        _ => Some((id, state)),
    }
}

/// Whether an id and a key are the sizes Signal gives a sticker pack's.
pub(super) fn is_sticker_pack_pointer(id: &[u8], key: &[u8]) -> bool {
    id.len() == STICKER_PACK_ID_LEN && key.len() == STICKER_PACK_KEY_LEN
}

/// Signal-Desktop's `mergeChatFolderRecord`, with presage's rule for the
/// contact and group twins layered on top: a local row with an unpublished
/// change is kept as it is, because the record being merged is the one that
/// change is about to replace.
///
/// Returns the row to save, or `None` when nothing should change locally.
///
/// - The all-chats folder is structural. Its name and rules are fixed, and a
///   tombstone for it is ignored — every official client revives it — so the
///   record only ever contributes its identity.
/// - A tombstone for a folder this device has never seen is not materialised.
/// - A delete can never be undone and can only move earlier: the earliest
///   non-zero `deletedAtTimestampMs` on either side wins.
/// - Otherwise the remote record replaces the local row wholesale.
pub(super) fn merge_chat_folder_from_snapshot(
    local: Option<ChatFolder>,
    remote: ChatFolder,
    local_pending: bool,
) -> Option<ChatFolder> {
    if local_pending {
        return None;
    }
    if remote.folder_type == ChatFolderType::All {
        // A local tombstone on an all-chats folder is this device dropping a
        // duplicate; reviving it would undo that every sync until the drain.
        return match local {
            Some(local) if !local.is_live() => None,
            _ => Some(ChatFolder::all_chats(remote.id)),
        };
    }
    let local = match local {
        None if remote.deleted_at_timestamp_ms != 0 => return None,
        None => return Some(remote),
        Some(local) => local,
    };
    let deleted_at = [
        local.deleted_at_timestamp_ms,
        remote.deleted_at_timestamp_ms,
    ]
    .into_iter()
    .filter(|&t| t != 0)
    .min()
    .unwrap_or(0);
    let mut merged = remote;
    if deleted_at != 0 {
        merged.tombstone(deleted_at);
    }
    Some(merged)
}

/// A local folder whose identifier the manifest no longer lists was rewritten
/// or dropped by another device; forget the identity so the next publish
/// appends it afresh. Best-effort: a failure costs a folder a round trip.
async fn reappend_chat_folders_missing_from_manifest<S: Store>(
    store: &mut S,
    manifest_ids: &std::collections::HashSet<Vec<u8>>,
) {
    let Ok(folders) = store.chat_folders().await else {
        return;
    };
    for folder in &folders {
        let Ok(Some(identity)) = store.chat_folder_storage_identity(folder.id).await else {
            continue;
        };
        if manifest_ids.contains(&identity.storage_id) {
            continue;
        }
        debug!(id = %folder.id, "storage sync: chat folder left the manifest, re-appending");
        store
            .clear_chat_folder_storage_identity(folder.id)
            .await
            .ok();
        store
            .set_chat_folder_needs_storage_sync(folder.id, true)
            .await
            .ok();
    }
}

/// Every client expects exactly one live all-chats folder. Duplicates collapse
/// to the one the server has held longest; with `create_missing`, an account
/// with none gets one, the way Signal-Desktop backfills it on upgrade.
///
/// `create_missing` is only true after the whole manifest was read. A store
/// that has never read the folder records — a database migrated from a build
/// that skipped them — has no all-chats row either, and creating one on that
/// evidence is how an account ends up with two.
///
/// A duplicate that never reached the server is dropped outright. One that did
/// is given an already-expired tombstone, so the next publish deletes it from
/// the manifest without ever publishing a tombstone other clients would revive
/// from. Best-effort: a failure costs a round trip, never the sync.
async fn ensure_single_all_chats_folder<S: Store>(store: &mut S, create_missing: bool) {
    let Ok(folders) = store.chat_folders().await else {
        return;
    };
    let mut all_chats: Vec<(Uuid, Option<u64>)> = Vec::new();
    for folder in folders
        .iter()
        .filter(|f| f.is_live() && f.folder_type == ChatFolderType::All)
    {
        let version = store
            .chat_folder_storage_identity(folder.id)
            .await
            .ok()
            .flatten()
            .map(|i| i.storage_version);
        all_chats.push((folder.id, version));
    }
    all_chats.sort_by_key(|(id, version)| (std::cmp::Reverse(*version), *id));

    for (id, version) in all_chats.iter().skip(1) {
        debug!(%id, "storage sync: dropping a duplicate all-chats folder");
        match version {
            None => {
                store.delete_chat_folder(*id).await.ok();
            }
            Some(_) => {
                if let Ok(Some(mut folder)) = store.chat_folder(*id).await {
                    folder.tombstone(CHAT_FOLDER_EXPIRED_AT_MS);
                    store.save_chat_folder(&folder).await.ok();
                }
            }
        }
    }

    if all_chats.is_empty() && create_missing {
        let mut raw = [0u8; 16];
        StdRng::from_os_rng().fill_bytes(&mut raw);
        let all = ChatFolder::all_chats(Uuid::from_bytes(raw));
        debug!(id = %all.id, "storage sync: account has no all-chats folder, creating one");
        stage_chat_folder(store, &all).await.ok();
    }
}

#[cfg(test)]
mod sticker_pack_tests {
    use libsignal_service::proto::StickerPackRecord;

    use super::{sticker_pack_change, StickerPackRecordState};

    fn record(id_len: usize, key_len: usize, deleted_at_timestamp: u64) -> StickerPackRecord {
        StickerPackRecord {
            pack_id: vec![1; id_len],
            pack_key: vec![2; key_len],
            position: 7,
            deleted_at_timestamp,
        }
    }

    #[test]
    fn a_live_record_installs_the_pack_at_its_position() {
        assert_eq!(
            sticker_pack_change(record(16, 32, 0)),
            Some((
                vec![1; 16],
                StickerPackRecordState::Installed {
                    key: vec![2; 32],
                    position: 7,
                }
            ))
        );
    }

    #[test]
    fn a_tombstone_removes_the_pack_with_or_without_a_key() {
        for key_len in [0, 32] {
            assert_eq!(
                sticker_pack_change(record(16, key_len, 1_700_000_000_000)),
                Some((
                    vec![1; 16],
                    StickerPackRecordState::Removed {
                        deleted_at_ms: 1_700_000_000_000
                    }
                ))
            );
        }
    }

    #[test]
    fn a_record_no_client_could_act_on_is_skipped() {
        assert_eq!(sticker_pack_change(record(0, 32, 0)), None);
        assert_eq!(sticker_pack_change(record(15, 32, 1)), None);
        assert_eq!(sticker_pack_change(record(16, 0, 0)), None);
        assert_eq!(sticker_pack_change(record(16, 31, 0)), None);
    }
}

#[cfg(test)]
mod chat_folder_tests {
    use super::*;
    use libsignal_service::prelude::Uuid;

    fn custom(id: u128, name: &str) -> ChatFolder {
        ChatFolder::custom(Uuid::from_u128(id), name)
    }

    #[test]
    fn a_pending_local_change_is_kept() {
        let local = custom(1, "Mine");
        let mut remote = custom(1, "Theirs");
        remote.deleted_at_timestamp_ms = 5;
        assert_eq!(
            merge_chat_folder_from_snapshot(Some(local), remote, true),
            None
        );
    }

    #[test]
    fn a_tombstone_for_an_unknown_folder_is_not_materialised() {
        let mut remote = custom(1, "Gone");
        remote.tombstone(5);
        assert_eq!(merge_chat_folder_from_snapshot(None, remote, false), None);
    }

    #[test]
    fn a_new_remote_folder_is_taken_as_is() {
        let remote = custom(1, "New");
        assert_eq!(
            merge_chat_folder_from_snapshot(None, remote.clone(), false),
            Some(remote)
        );
    }

    #[test]
    fn a_remote_edit_replaces_the_local_row_wholesale() {
        let mut local = custom(1, "Old");
        local.show_only_unread = true;
        let remote = custom(1, "New");
        assert_eq!(
            merge_chat_folder_from_snapshot(Some(local), remote.clone(), false),
            Some(remote)
        );
    }

    #[test]
    fn a_remote_delete_tombstones_a_live_local_folder() {
        let local = custom(1, "Live");
        let mut remote = custom(1, "Live");
        remote.tombstone(7);
        let merged = merge_chat_folder_from_snapshot(Some(local), remote, false).expect("saved");
        assert_eq!(merged.deleted_at_timestamp_ms, 7);
        assert_eq!(
            merged.position,
            crate::model::chat_folders::CHAT_FOLDER_DELETED_POSITION
        );
    }

    #[test]
    fn a_delete_cannot_be_undone_and_only_moves_earlier() {
        let mut local = custom(1, "x");
        local.tombstone(9);
        let revived = custom(1, "x");
        let merged =
            merge_chat_folder_from_snapshot(Some(local.clone()), revived, false).expect("saved");
        assert_eq!(merged.deleted_at_timestamp_ms, 9);

        let mut earlier = custom(1, "x");
        earlier.tombstone(3);
        let merged = merge_chat_folder_from_snapshot(Some(local), earlier, false).expect("saved");
        assert_eq!(merged.deleted_at_timestamp_ms, 3);
    }

    #[test]
    fn the_all_chats_folder_only_contributes_its_identity() {
        let mut remote = ChatFolder::all_chats(Uuid::from_u128(1));
        remote.name = "renamed".into();
        remote.show_muted_chats = false;
        remote.deleted_at_timestamp_ms = 4;
        let merged = merge_chat_folder_from_snapshot(None, remote, false).expect("saved");
        assert_eq!(merged, ChatFolder::all_chats(Uuid::from_u128(1)));
    }

    #[test]
    fn a_dropped_duplicate_all_chats_folder_is_not_revived() {
        let mut local = ChatFolder::all_chats(Uuid::from_u128(1));
        local.tombstone(CHAT_FOLDER_EXPIRED_AT_MS);
        let remote = ChatFolder::all_chats(Uuid::from_u128(1));
        assert_eq!(
            merge_chat_folder_from_snapshot(Some(local), remote, false),
            None
        );
    }

    #[test]
    fn tombstones_expire_after_the_ttl() {
        let ttl = CHAT_FOLDER_TOMBSTONE_TTL.as_millis() as u64;
        let mut f = custom(1, "x");
        assert!(!chat_folder_tombstone_expired(&f, ttl * 2));
        f.tombstone(10);
        assert!(!chat_folder_tombstone_expired(&f, 10 + ttl));
        assert!(chat_folder_tombstone_expired(&f, 11 + ttl));
        f.tombstone(CHAT_FOLDER_EXPIRED_AT_MS);
        assert!(chat_folder_tombstone_expired(&f, 2 + ttl));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libsignal_service::prelude::Uuid;

    fn contact_with_profile_key(bytes: Vec<u8>) -> Contact {
        let mut contact = Contact::minimal(Uuid::nil());
        contact.profile_key = bytes;
        contact
    }

    #[test]
    fn contact_profile_key_accepts_32_bytes() {
        let bytes = vec![7u8; 32];
        let key = contact_profile_key(&contact_with_profile_key(bytes.clone()))
            .expect("32 bytes is a profile key");
        assert_eq!(key.bytes.as_slice(), bytes.as_slice());
    }

    #[test]
    fn contact_profile_key_rejects_empty() {
        // What `Contact::minimal` and a `ContactRecord` with no key both produce.
        assert!(contact_profile_key(&Contact::minimal(Uuid::nil())).is_none());
    }

    #[test]
    fn contact_profile_key_rejects_wrong_length() {
        assert!(contact_profile_key(&contact_with_profile_key(vec![7u8; 31])).is_none());
    }

    /// A contact as the store holds it: everything populated.
    fn stored_contact() -> Contact {
        let mut c = Contact::minimal(Uuid::nil());
        c.name = "Local Name".into();
        c.profile_key = vec![7u8; 32];
        c.phone_number = Some(
            libsignal_service::prelude::phonenumber::parse(None, "+15555550123").expect("valid"),
        );
        c.pni = Some(Uuid::from_u128(1));
        c.username = Some("local.42".into());
        c.expire_timer = 3600;
        c.expire_timer_version = 9;
        c.inbox_position = 5;
        c
    }

    /// A contact as rebuilt from a `ContactRecord` that carried nothing but an ACI —
    /// the "whitelisted-only stub" shape observed in real storage-service data.
    fn empty_record_contact() -> Contact {
        Contact::minimal(Uuid::nil())
    }

    /// The window this exists for: the user blocked someone, the write has not
    /// reached the server, and a sync arrives carrying the pre-block record. The
    /// record we are merging is the one we are about to overwrite, so letting it
    /// win would discard the block — and, because publishing derives the edit
    /// from this row, then publish the discarded value back as an *unblock*.
    #[test]
    fn a_pending_block_survives_the_record_it_is_about_to_replace() {
        let mut local = stored_contact();
        local.blocked = true;

        let mut incoming = empty_record_contact();
        incoming.blocked = false;

        let preserved = merge_contact_from_snapshot(
            &mut incoming,
            local,
            PendingPublish {
                blocked: true,
                ..Default::default()
            },
        );

        assert!(incoming.blocked, "the pending block was reverted");
        assert!(preserved.contains(&"blocked"));
    }

    #[test]
    fn a_publish_leaves_what_it_did_not_owe_as_the_newer_record_has_it() {
        let owed = PendingPublish {
            muted: true,
            ..Default::default()
        };
        let changed = PendingPublish {
            whitelisted: true,
            muted: true,
            ..Default::default()
        };
        assert_eq!(changed.only(owed), owed);
    }

    #[test]
    fn publishing_a_mute_keeps_a_block_another_device_just_made() {
        let record = |blocked| {
            StorageRecord {
                record: Some(libsignal_service::proto::storage_record::Record::GroupV2(
                    libsignal_service::proto::GroupV2Record {
                        blocked,
                        whitelisted: !blocked,
                        ..Default::default()
                    },
                )),
            }
            .encode_to_vec()
        };
        let local = Group {
            whitelisted: true,
            muted_until_timestamp: 7,
            ..Default::default()
        };
        let owed = GroupPendingPublish::diff(&record(false), &local).unwrap();

        let newer = record(true);
        let published = GroupPendingPublish::diff(&newer, &local)
            .unwrap()
            .only(owed)
            .apply(&newer, &local)
            .unwrap();
        assert!(group_blocked(&published).unwrap());
        assert!(!group_whitelisted(&published).unwrap());
        assert_eq!(group_muted_until(&published).unwrap(), 7);
    }

    #[test]
    fn profile_sharing_nobody_chose_is_not_published() {
        let owes = |blocked, whitelisted| {
            let mut local = stored_contact();
            local.blocked = blocked;
            local.whitelisted = whitelisted;
            PendingPublish::without_record(&local).whitelisted
        };
        assert!(!owes(false, false), "a new contact that was only muted");
        assert!(owes(true, false));
        assert!(owes(false, true));
    }

    #[test]
    fn a_pending_profile_sharing_change_survives_the_record_it_replaces() {
        let mut local = stored_contact();
        local.whitelisted = false;

        let mut incoming = empty_record_contact();
        incoming.whitelisted = true;

        let preserved = merge_contact_from_snapshot(
            &mut incoming,
            local,
            PendingPublish {
                whitelisted: true,
                ..Default::default()
            },
        );

        assert!(!incoming.whitelisted);
        assert!(preserved.contains(&"whitelisted"));
    }

    /// Without a pending change the remote value is authoritative, so a block or
    /// unblock made on another device still lands here.
    #[test]
    fn a_remote_unblock_wins_when_nothing_is_pending() {
        let mut local = stored_contact();
        local.blocked = true;

        let mut incoming = empty_record_contact();
        incoming.blocked = false;

        let preserved =
            merge_contact_from_snapshot(&mut incoming, local, PendingPublish::default());

        assert!(!incoming.blocked);
        assert!(!preserved.contains(&"blocked"));
    }

    /// The guard is about *disagreement*, not about the flag. A pending contact
    /// whose remote record already agrees needs no protection and should not be
    /// reported as protected.
    #[test]
    fn agreement_is_not_reported_as_preserved() {
        let mut local = stored_contact();
        local.blocked = true;

        let mut incoming = empty_record_contact();
        incoming.blocked = true;

        let preserved = merge_contact_from_snapshot(
            &mut incoming,
            local,
            PendingPublish {
                blocked: true,
                ..Default::default()
            },
        );

        assert!(incoming.blocked);
        assert!(!preserved.contains(&"blocked"));
    }

    /// The point of per-field intent: a pending *block* must not shield the
    /// mute field, or a mute made on another device would be preserved away
    /// here and then overwritten by our next publish.
    #[test]
    fn a_pending_block_still_takes_a_remote_mute() {
        let mut local = stored_contact();
        local.blocked = true;
        local.muted_until_timestamp = 0;

        let mut incoming = empty_record_contact();
        incoming.blocked = false;
        incoming.muted_until_timestamp = 1_700_000_000_000;

        let preserved = merge_contact_from_snapshot(
            &mut incoming,
            local,
            PendingPublish {
                blocked: true,
                ..Default::default()
            },
        );

        assert!(incoming.blocked, "the pending block was reverted");
        assert_eq!(
            incoming.muted_until_timestamp, 1_700_000_000_000,
            "the remote mute was preserved away by an unrelated pending block"
        );
        assert!(preserved.contains(&"blocked"));
        assert!(!preserved.contains(&"muted_until_timestamp"));
    }

    fn local_group() -> Group {
        Group {
            title: Some("Book club".into()),
            revision: 7,
            whitelisted: true,
            ..Default::default()
        }
    }

    fn empty_group_record() -> libsignal_service::proto::GroupV2Record {
        libsignal_service::proto::GroupV2Record {
            master_key: vec![7u8; 32],
            ..Default::default()
        }
    }

    /// With nothing pending, remote wins — the same rule every official client
    /// applies, and the reason a mute or archive made on the phone reaches us.
    #[test]
    fn a_group_with_nothing_pending_takes_the_remote_values() {
        let mut local = local_group();
        local.muted_until_timestamp = i64::MAX as u64;
        local.archived = true;

        merge_group_from_snapshot(
            &mut local,
            &empty_group_record(),
            GroupPendingPublish::default(),
        );

        assert_eq!(local.muted_until_timestamp, 0);
        assert!(!local.archived);
    }

    /// The guard exists because `update_storage_record` syncs when it finds
    /// itself behind, so the publish path triggers the sync that would revert
    /// the mute it is publishing. It is per field, not per group: a pending mute
    /// must not shield anything else, or a change made on another device would
    /// be preserved away here and then overwritten by our next publish.
    #[test]
    fn a_pending_group_mute_shields_only_the_mute() {
        let mut local = local_group();
        local.muted_until_timestamp = i64::MAX as u64;
        local.blocked = false;
        local.archived = false;

        let mut remote = empty_group_record();
        remote.blocked = true;
        remote.archived = true;
        merge_group_from_snapshot(
            &mut local,
            &remote,
            GroupPendingPublish {
                muted: true,
                ..Default::default()
            },
        );

        assert_eq!(local.muted_until_timestamp, i64::MAX as u64);
        assert!(local.blocked, "the remote block was preserved away");
        assert!(local.archived, "the remote archive was preserved away");
    }

    /// An archive made here must survive the sync the publish path runs when it
    /// finds itself behind — the record it merges from still says unarchived —
    /// while a mute made on another device still lands.
    #[test]
    fn a_pending_group_archive_survives_but_takes_a_remote_mute() {
        let mut local = local_group();
        local.archived = true;
        local.muted_until_timestamp = 0;

        let mut remote = empty_group_record();
        remote.archived = false;
        remote.muted_until_timestamp = i64::MAX as u64;
        merge_group_from_snapshot(
            &mut local,
            &remote,
            GroupPendingPublish {
                archived: true,
                ..Default::default()
            },
        );

        assert!(local.archived, "the pending archive was reverted");
        assert_eq!(
            local.muted_until_timestamp,
            i64::MAX as u64,
            "the remote mute was preserved away by an unrelated pending archive"
        );
    }

    /// Blocking takes profile sharing away, so both survive the older record.
    #[test]
    fn a_pending_group_block_survives_but_takes_a_remote_mute() {
        let mut local = local_group();
        local.blocked = true;
        local.whitelisted = false;

        let mut remote = empty_group_record();
        remote.whitelisted = true;
        remote.muted_until_timestamp = i64::MAX as u64;
        let record = encoded_group_record(remote.clone());
        let pending = GroupPendingPublish {
            muted: false,
            ..GroupPendingPublish::diff(&record, &local).unwrap()
        };
        merge_group_from_snapshot(&mut local, &remote, pending);

        assert!(local.blocked && !local.whitelisted);
        assert_eq!(local.muted_until_timestamp, i64::MAX as u64);
    }

    #[test]
    fn a_group_without_a_record_owes_sharing_only_when_chosen() {
        let owes = |blocked, whitelisted| {
            let local = Group {
                blocked,
                whitelisted,
                ..Default::default()
            };
            GroupPendingPublish::without_record(&local).whitelisted
        };
        assert!(!owes(false, false));
        assert!(owes(true, false));
        assert!(owes(false, true));
    }

    /// The locally-derived fields are not in the record at all, so a merge must
    /// leave them alone rather than zeroing them.
    #[test]
    fn merging_a_group_record_leaves_local_fields_alone() {
        let mut local = local_group();
        merge_group_from_snapshot(
            &mut local,
            &empty_group_record(),
            GroupPendingPublish::default(),
        );

        assert_eq!(local.title.as_deref(), Some("Book club"));
        assert_eq!(local.revision, 7);
        assert!(!local.needs_hydration);
    }

    fn encoded_group_record(group: libsignal_service::proto::GroupV2Record) -> Vec<u8> {
        StorageRecord {
            record: Some(storage_record::Record::GroupV2(group)),
        }
        .encode_to_vec()
    }

    /// The intent is derived from the published bytes, not stored: a row that
    /// disagrees with its record is what makes the field pending.
    #[test]
    fn group_publish_intent_diffs_against_the_record() {
        let record = encoded_group_record(libsignal_service::proto::GroupV2Record {
            archived: true,
            ..empty_group_record()
        });
        let mut local = local_group();
        local.blocked = true;
        local.muted_until_timestamp = i64::MAX as u64;

        assert_eq!(
            GroupPendingPublish::diff(&record, &local).unwrap(),
            GroupPendingPublish::ALL
        );

        local.blocked = false;
        local.whitelisted = false;
        local.muted_until_timestamp = 0;
        local.archived = true;
        assert_eq!(
            GroupPendingPublish::diff(&record, &local).unwrap(),
            GroupPendingPublish::default()
        );
    }

    /// `apply` must write every field `diff` reports: a field it skipped would
    /// publish nothing and still clear the pending flag.
    #[test]
    fn applying_a_group_diff_leaves_nothing_pending() {
        let record = encoded_group_record(empty_group_record());
        let mut local = local_group();
        local.blocked = true;
        local.muted_until_timestamp = i64::MAX as u64;
        local.archived = true;

        let diff = GroupPendingPublish::diff(&record, &local).unwrap();
        assert_eq!(diff, GroupPendingPublish::ALL);
        let edited = diff.apply(&record, &local).unwrap();
        assert_eq!(
            GroupPendingPublish::diff(&edited, &local).unwrap(),
            GroupPendingPublish::default()
        );
    }

    #[test]
    fn applying_a_contact_diff_leaves_nothing_pending() {
        let record = StorageRecord {
            record: Some(storage_record::Record::Contact(Default::default())),
        }
        .encode_to_vec();
        let mut local = stored_contact();
        local.blocked = true;
        local.whitelisted = true;
        local.muted_until_timestamp = i64::MAX as u64;
        local.archived = true;

        let diff = PendingPublish::diff(&record, &local).unwrap();
        assert_eq!(diff, PendingPublish::ALL);
        let edited = diff.apply(&record, &local).unwrap();
        assert_eq!(
            PendingPublish::diff(&edited, &local).unwrap(),
            PendingPublish::default()
        );
    }

    /// And the mirror image: a pending mute survives the pre-mute record,
    /// while a block made on another device still lands.
    #[test]
    fn a_pending_mute_survives_but_takes_a_remote_block() {
        let mut local = stored_contact();
        local.blocked = false;
        local.muted_until_timestamp = i64::MAX as u64;

        let mut incoming = empty_record_contact();
        incoming.blocked = true;
        incoming.muted_until_timestamp = 0;

        let preserved = merge_contact_from_snapshot(
            &mut incoming,
            local,
            PendingPublish {
                muted: true,
                ..Default::default()
            },
        );

        assert_eq!(
            incoming.muted_until_timestamp,
            i64::MAX as u64,
            "the pending mute was reverted"
        );
        assert!(incoming.blocked, "the remote block was preserved away");
        assert!(preserved.contains(&"muted_until_timestamp"));
        assert!(!preserved.contains(&"blocked"));
    }

    #[test]
    fn a_pending_archive_survives_but_takes_a_remote_block() {
        let mut local = stored_contact();
        local.blocked = false;
        local.archived = true;

        let mut incoming = empty_record_contact();
        incoming.blocked = true;
        incoming.archived = false;

        let preserved = merge_contact_from_snapshot(
            &mut incoming,
            local,
            PendingPublish {
                archived: true,
                ..Default::default()
            },
        );

        assert!(incoming.archived, "the pending archive was reverted");
        assert!(incoming.blocked, "the remote block was preserved away");
        assert!(preserved.contains(&"archived"));
        assert!(!preserved.contains(&"blocked"));
    }

    #[test]
    fn empty_record_does_not_wipe_local_fields() {
        let mut incoming = empty_record_contact();
        let preserved =
            merge_contact_from_snapshot(&mut incoming, stored_contact(), PendingPublish::default());

        assert_eq!(incoming.name, "Local Name");
        assert_eq!(incoming.profile_key, vec![7u8; 32]);
        assert!(incoming.phone_number.is_some());
        assert_eq!(incoming.pni, Some(Uuid::from_u128(1)));
        assert_eq!(incoming.username.as_deref(), Some("local.42"));
        assert_eq!(
            preserved,
            ["name", "profile_key", "phone_number", "pni", "username"]
        );
    }

    #[test]
    fn non_empty_record_still_wins() {
        // The decision not to follow Signal-Desktop's second condition: storage sync is
        // the only channel that delivers a rename, so a record with something to say must
        // overwrite the local value.
        let mut incoming = empty_record_contact();
        incoming.name = "Renamed Remotely".into();
        incoming.profile_key = vec![9u8; 32];
        incoming.username = Some("remote.99".into());

        let preserved =
            merge_contact_from_snapshot(&mut incoming, stored_contact(), PendingPublish::default());

        assert_eq!(incoming.name, "Renamed Remotely");
        assert_eq!(incoming.profile_key, vec![9u8; 32]);
        assert_eq!(incoming.username.as_deref(), Some("remote.99"));
        // Only the fields the record left empty were protected.
        assert_eq!(preserved, ["phone_number", "pni"]);
    }

    #[test]
    fn fields_absent_from_the_record_are_always_restored() {
        let mut incoming = empty_record_contact();
        incoming.name = "Renamed Remotely".into();

        merge_contact_from_snapshot(&mut incoming, stored_contact(), PendingPublish::default());

        assert_eq!(incoming.expire_timer, 3600);
        assert_eq!(incoming.expire_timer_version, 9);
        assert_eq!(incoming.inbox_position, 5);
        assert!(incoming.avatar.is_none());
    }

    #[test]
    fn nothing_is_preserved_when_the_store_is_also_empty() {
        let mut incoming = empty_record_contact();
        let preserved = merge_contact_from_snapshot(
            &mut incoming,
            empty_record_contact(),
            PendingPublish::default(),
        );

        assert!(preserved.is_empty());
        assert!(incoming.name.is_empty());
    }

    fn pinned_contact(n: u128) -> Thread {
        Thread::Contact(ServiceId::Aci(Aci::from(Uuid::from_u128(n))))
    }

    fn pins(threads: &[Thread]) -> Vec<crate::model::account::PinnedConversation> {
        threads
            .iter()
            .map(crate::model::account::PinnedConversation::for_thread)
            .collect()
    }

    fn empty_account_record() -> Vec<u8> {
        StorageRecord {
            record: Some(storage_record::Record::Account(Default::default())),
        }
        .encode_to_vec()
    }

    /// A pin made here and not yet published survives the record it is about
    /// to replace, while the phone's keep-muted setting still lands.
    #[test]
    fn a_pending_pin_survives_but_takes_a_remote_keep_muted() {
        let local = AccountChatState {
            pinned: pins(&[pinned_contact(1), pinned_contact(2)]),
            ..Default::default()
        };
        let remote = AccountChatState {
            pinned: pins(&[pinned_contact(1)]),
            keep_muted_chats_archived: true,
            note_to_self_archived: true,
        };

        let merged = merge_account_from_snapshot(
            local.clone(),
            remote,
            AccountPendingPublish {
                pinned: true,
                ..Default::default()
            },
        );
        assert_eq!(merged.pinned, local.pinned);
        assert!(merged.keep_muted_chats_archived);
        assert!(merged.note_to_self_archived);
    }

    #[test]
    fn an_account_with_nothing_pending_takes_the_remote_values() {
        let local = AccountChatState {
            pinned: pins(&[pinned_contact(1)]),
            note_to_self_archived: true,
            ..Default::default()
        };
        let remote = AccountChatState {
            pinned: pins(&[Thread::Group([5u8; 32])]),
            keep_muted_chats_archived: true,
            ..Default::default()
        };

        assert_eq!(
            merge_account_from_snapshot(local, remote.clone(), AccountPendingPublish::default()),
            remote
        );
    }

    #[test]
    fn account_publish_intent_diffs_against_the_record() {
        let record =
            set_account_pinned_conversations(&empty_account_record(), &pins(&[pinned_contact(1)]))
                .unwrap();
        let mut local = AccountChatState::from_record(&record).unwrap();
        assert_eq!(
            AccountPendingPublish::diff(&record, &local).unwrap(),
            AccountPendingPublish::default()
        );

        local.pin(&pinned_contact(2));
        local.note_to_self_archived = true;
        assert_eq!(
            AccountPendingPublish::diff(&record, &local).unwrap(),
            AccountPendingPublish::ALL
        );
    }

    #[test]
    fn applying_an_account_diff_leaves_nothing_pending() {
        let record = empty_account_record();
        let local = AccountChatState {
            note_to_self_archived: true,
            pinned: pins(&[pinned_contact(1), Thread::Group([5u8; 32])]),
            ..Default::default()
        };

        let diff = AccountPendingPublish::diff(&record, &local).unwrap();
        assert_eq!(diff, AccountPendingPublish::ALL);
        let edited = diff.apply(&record, &local).unwrap();
        assert_eq!(
            AccountPendingPublish::diff(&edited, &local).unwrap(),
            AccountPendingPublish::default()
        );
        assert_eq!(AccountChatState::from_record(&edited).unwrap(), local);
    }

    /// A pin made before this device ever read the account record must not
    /// replace the pins the phone already has.
    #[test]
    fn a_pin_made_before_the_first_read_joins_the_accounts_pins() {
        let local = AccountChatState {
            pinned: pins(&[pinned_contact(3), pinned_contact(1)]),
            ..Default::default()
        };
        let remote = AccountChatState {
            pinned: pins(&[pinned_contact(1), pinned_contact(2)]),
            keep_muted_chats_archived: true,
            note_to_self_archived: true,
        };

        let adopted = adopt_first_account_record(local, remote);
        assert_eq!(
            adopted.pinned,
            pins(&[pinned_contact(1), pinned_contact(2), pinned_contact(3)])
        );
        assert!(adopted.keep_muted_chats_archived);
        assert!(adopted.note_to_self_archived);
    }
}
