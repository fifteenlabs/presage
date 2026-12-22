use std::ops::{Bound, RangeBounds};

use presage::{
    AvatarBytes,
    libsignal_service::{
        Profile,
        content::Metadata,
        prelude::{Content, ProfileKey, Uuid},
        protocol::ServiceId,
        zkgroup::GroupMasterKeyBytes,
    },
    model::{
        calls::{CallDirection, CallHistoryEntry, CallMode, CallStatus, CallType},
        contacts::Contact,
        groups::Group,
    },
    proto::{Verified, verified},
    store::{ContentsStore, StickerPack, Thread},
};
use sqlx::{query, query_as, query_scalar, types::Json};

use crate::{
    SqliteStore, SqliteStoreError,
    data::{SqlContact, SqlGroup, SqlMessage, SqlProfile, SqlStickerPack},
    error::SqlxErrorExt,
};

impl ContentsStore for SqliteStore {
    type ContentsStoreError = SqliteStoreError;

    type ContactsIter =
        Box<dyn Iterator<Item = Result<Contact, Self::ContentsStoreError>> + Send + Sync>;

    type GroupsIter = Box<
        dyn Iterator<Item = Result<(GroupMasterKeyBytes, Group), Self::ContentsStoreError>>
            + Send
            + Sync,
    >;

    type MessagesIter = Box<
        dyn DoubleEndedIterator<Item = Result<Content, Self::ContentsStoreError>> + Send + Sync,
    >;

    type StickerPacksIter =
        Box<dyn Iterator<Item = Result<StickerPack, Self::ContentsStoreError>> + Send + Sync>;

    async fn clear_profiles(&mut self) -> Result<(), Self::ContentsStoreError> {
        let mut transaction = self.begin_write().await.into_protocol_error()?;
        query!("DELETE FROM profiles")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM profile_keys")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM profile_avatars")
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await.into_protocol_error()?;
        Ok(())
    }

    async fn clear_contents(&mut self) -> Result<(), Self::ContentsStoreError> {
        let mut transaction = self.begin_write().await.into_protocol_error()?;
        query!("DELETE FROM thread_messages")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM threads")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM contacts")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM contacts_verification_state")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM groups")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM group_avatars")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM sticker_packs")
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await.into_protocol_error()?;
        Ok(())
    }

    async fn clear_messages(&mut self) -> Result<(), Self::ContentsStoreError> {
        let mut transaction = self.begin_write().await.into_protocol_error()?;
        query!("DELETE FROM thread_messages")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM threads")
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await.into_protocol_error()?;
        Ok(())
    }

    async fn clear_thread(&mut self, thread: &Thread) -> Result<(), Self::ContentsStoreError> {
        let (group_master_key, recipient_id) = thread.unzip();
        query!(
            "DELETE FROM thread_messages WHERE thread_id = (
                SELECT id FROM threads WHERE group_master_key = ? OR recipient_id = ?)",
            group_master_key,
            recipient_id,
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn save_message(
        &self,
        thread: &Thread,
        Content { metadata, body }: Content,
    ) -> Result<(), Self::ContentsStoreError> {
        let mut tx = self.begin_write().await?;

        let thread_id = match thread {
            Thread::Contact(service_id) => {
                let uuid = service_id.raw_uuid();
                query_scalar!(
                    "INSERT INTO threads(recipient_id, group_master_key) VALUES (?1, NULL)
                    ON CONFLICT DO UPDATE SET recipient_id = ?1 RETURNING id",
                    uuid,
                )
                .fetch_one(&mut *tx)
                .await?
            }
            Thread::Group(master_key_bytes) => {
                let master_key_bytes = master_key_bytes.as_slice();
                query_scalar!(
                    "INSERT INTO threads(recipient_id, group_master_key) VALUES (NULL, ?1)
                    ON CONFLICT DO UPDATE SET group_master_key = ?1 RETURNING id",
                    master_key_bytes
                )
                .fetch_one(&mut *tx)
                .await?
            }
        };

        let Metadata {
            sender,
            destination,
            sender_device,
            client_timestamp,
            needs_receipt,
            unidentified_sender,
            server_guid: _,
            was_plaintext,
            server_timestamp: _,
            server_delivered_timestamp: _,
            urgent: _,
            report_spam_token: _,
            pni_verified,
        } = metadata;

        let sender_device: u8 = sender_device.into();
        let sender_service_id = sender.service_id_string();
        let destination_service_id = destination.service_id_string();

        let proto_bytes = prost::Message::encode_to_vec(&body.into_proto());
        let timestamp = client_timestamp.timestamp_millis();

        query!(
            "INSERT OR REPLACE INTO thread_messages (
                ts,
                thread_id,
                sender_service_id,
                sender_device_id,
                destination_service_id,
                needs_receipt,
                unidentified_sender,
                content_body,
                was_plaintext,
                pni_verified
            )
            VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            timestamp,
            thread_id,
            sender_service_id,
            sender_device,
            destination_service_id,
            needs_receipt,
            unidentified_sender,
            proto_bytes,
            was_plaintext,
            pni_verified.as_ref().map(|p| p.service_id_string())
        )
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    async fn save_call_history(
        &self,
        entry: &CallHistoryEntry,
    ) -> Result<(), Self::ContentsStoreError> {
        // INTEGER columns are i64; u64 is bit-preserved (RingRTC reserves
        // u64::MAX as a sentinel for "invalid call_id", which round-trips as
        // -1i64 here — fine, it's still a unique key).
        let call_id = entry.call_id as i64;
        let timestamp_ms: i64 = entry
            .timestamp_ms
            .try_into()
            .map_err(|_| SqliteStoreError::InvalidFormat)?;
        let mode = entry.mode.as_str();
        let call_type = entry.call_type.as_str();
        let direction = entry.direction.as_str();
        let status = entry.status.as_str();

        // `ringer_id`, `started_by_id`, `ended_timestamp_ms` columns stay
        // nullable in the schema for future live-call lifecycle code, but
        // nothing on this branch populates them — omit them from the INSERT
        // so they default to NULL.
        query!(
            "INSERT OR REPLACE INTO call_history (
                call_id,
                peer_id,
                mode,
                call_type,
                direction,
                status,
                timestamp_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?)",
            call_id,
            entry.peer_id,
            mode,
            call_type,
            direction,
            status,
            timestamp_ms,
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn get_call_history(
        &self,
        call_id: u64,
    ) -> Result<Option<CallHistoryEntry>, Self::ContentsStoreError> {
        let call_id_signed = call_id as i64;
        let Some(row) = query!(
            r#"SELECT
                call_id, peer_id, mode, call_type, direction, status, timestamp_ms
               FROM call_history WHERE call_id = ? LIMIT 1"#,
            call_id_signed,
        )
        .fetch_optional(&self.db)
        .await?
        else {
            return Ok(None);
        };
        // CallStatus is mode-typed; parse `mode` first so the overlapping
        // status strings ("Accepted", "Missed", …) land in the right variant.
        let mode = CallMode::parse(&row.mode);
        Ok(Some(CallHistoryEntry {
            call_id: row.call_id as u64,
            peer_id: row.peer_id,
            mode,
            call_type: CallType::parse(&row.call_type),
            direction: CallDirection::parse(&row.direction),
            status: CallStatus::parse(mode, &row.status),
            timestamp_ms: row.timestamp_ms as u64,
        }))
    }

    async fn delete_message(
        &mut self,
        thread: &Thread,
        timestamp: u64,
    ) -> Result<bool, Self::ContentsStoreError> {
        let timestamp: i64 = timestamp
            .try_into()
            .map_err(|_| SqliteStoreError::InvalidFormat)?;
        let (group_master_key, recipient_id) = thread.unzip();
        let res = query!(
            "DELETE FROM thread_messages
            WHERE ts = ? AND thread_id = (
                SELECT id FROM threads WHERE group_master_key = ? OR recipient_id = ?)",
            timestamp,
            group_master_key,
            recipient_id,
        )
        .execute(&self.db)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn restore_backup_deletion(
        &self,
        thread: &Thread,
        ts: u64,
        _author: &ServiceId,
        _admin: Option<&ServiceId>,
        _deleted_at_ms: u64,
    ) -> Result<(), Self::ContentsStoreError> {
        self.clone().delete_message(thread, ts).await?;
        Ok(())
    }

    async fn message(
        &self,
        thread: &Thread,
        timestamp: u64,
    ) -> Result<Option<Content>, Self::ContentsStoreError> {
        let timestamp: i64 = timestamp
            .try_into()
            .map_err(|_| SqliteStoreError::InvalidFormat)?;
        let (group_master_key, recipient_id) = thread.unzip();
        let message = query_as!(
            SqlMessage,
            r#"SELECT
                ts AS "ts: _",
                server_ts AS "server_ts: _",
                sender_service_id,
                sender_device_id AS "sender_device_id: _",
                destination_service_id,
                needs_receipt,
                unidentified_sender,
                content_body,
                was_plaintext,
                pni_verified
            FROM thread_messages
            WHERE ts = ? AND thread_id = (
                SELECT id FROM threads WHERE group_master_key = ? OR recipient_id = ?)"#,
            timestamp,
            group_master_key,
            recipient_id,
        )
        .fetch_optional(&self.db)
        .await?;
        message.map(|m| m.try_into()).transpose()
    }

    async fn messages(
        &self,
        thread: &Thread,
        range: impl RangeBounds<u64>,
    ) -> Result<Self::MessagesIter, Self::ContentsStoreError> {
        let (group_master_key, recipient_id) = thread.unzip();

        let (start_incl, start_excl) = range.start_bound().into_sql_bound();
        let (end_incl, end_excl) = range.end_bound().into_sql_bound();

        let rows = query_as!(
            SqlMessage,
            r#"SELECT
                ts AS "ts: _",
                server_ts AS "server_ts: _",
                sender_service_id,
                sender_device_id AS "sender_device_id: _",
                destination_service_id,
                needs_receipt,
                unidentified_sender,
                content_body,
                was_plaintext,
                pni_verified
            FROM thread_messages
            WHERE thread_id = (
                SELECT id FROM threads WHERE group_master_key = ? OR recipient_id = ?)
                AND coalesce(ts > ?, ts >= ?, true)
                AND coalesce(ts < ?, ts <= ?, true)
            ORDER BY ts DESC"#,
            group_master_key,
            recipient_id,
            start_incl,
            start_excl,
            end_incl,
            end_excl
        )
        .fetch_all(&self.db)
        .await?;

        Ok(Box::new(rows.into_iter().map(TryInto::try_into)))
    }

    async fn clear_contacts(&mut self) -> Result<(), Self::ContentsStoreError> {
        let mut transaction = self.begin_write().await.into_protocol_error()?;
        query!("DELETE FROM contacts")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM contacts_verification_state")
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await.into_protocol_error()?;
        Ok(())
    }

    async fn save_contact(&mut self, contact: &Contact) -> Result<(), Self::ContentsStoreError> {
        let profile_key: &[u8] = contact.profile_key.as_ref();
        let avatar_bytes = contact.avatar.as_ref().map(|a| a.reader.to_vec());
        let phone_number = contact.phone_number.as_ref().map(|p| p.to_string());
        let pni = contact.pni.map(|p| p.to_string());
        let muted_until_timestamp = contact.muted_until_timestamp as i64;
        let unregistered_at_timestamp = contact.unregistered_at_timestamp as i64;

        let mut tx = self.begin_write().await?;

        query!(
            "INSERT OR REPLACE INTO contacts(
                uuid, phone_number, name, profile_key,
                expire_timer, expire_timer_version, inbox_position, avatar,
                pni, username, blocked, whitelisted, archived, marked_unread,
                muted_until_timestamp, hide_story, hidden, unregistered_at_timestamp,
                pni_signature_verified, system_given_name, system_family_name,
                system_nickname, nickname_given_name, nickname_family_name, note
            ) VALUES(
                ?, ?, ?, ?,
                ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?,
                ?, ?, ?,
                ?, ?, ?, ?
            )",
            contact.uuid,
            phone_number,
            contact.name,
            profile_key,
            contact.expire_timer,
            contact.expire_timer_version,
            contact.inbox_position,
            avatar_bytes,
            pni,
            contact.username,
            contact.blocked,
            contact.whitelisted,
            contact.archived,
            contact.marked_unread,
            muted_until_timestamp,
            contact.hide_story,
            contact.hidden,
            unregistered_at_timestamp,
            contact.pni_signature_verified,
            contact.system_given_name,
            contact.system_family_name,
            contact.system_nickname,
            contact.nickname_given_name,
            contact.nickname_family_name,
            contact.note,
        )
        .execute(&mut *tx)
        .await?;

        let Verified {
            destination_aci,
            identity_key,
            state,
            ..
        } = &contact.verified;
        let is_verified = match verified::State::try_from(state.unwrap_or_default()) {
            Err(_) | Ok(verified::State::Default) => None,
            Ok(verified::State::Unverified) => Some(false),
            Ok(verified::State::Verified) => Some(true),
        };

        if let Some((destination_aci, identity_key)) =
            destination_aci.as_ref().zip(identity_key.as_ref())
        {
            query!(
                "INSERT OR REPLACE INTO contacts_verification_state(
                    destination_aci, identity_key, is_verified
                ) VALUES(?, ?, ?)",
                destination_aci,
                identity_key,
                is_verified,
            )
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;

        Ok(())
    }

    async fn contacts(&self) -> Result<Self::ContactsIter, Self::ContentsStoreError> {
        let sql_contacts = query_as!(
            SqlContact,
            r#"SELECT
                uuid AS "uuid: _",
                phone_number,
                name,
                profile_key,
                expire_timer,
                expire_timer_version,
                inbox_position,
                avatar,
                destination_aci AS "destination_aci: _",
                identity_key,
                is_verified,
                pni,
                username,
                blocked,
                whitelisted,
                archived,
                marked_unread,
                muted_until_timestamp,
                hide_story,
                hidden,
                unregistered_at_timestamp,
                pni_signature_verified,
                system_given_name,
                system_family_name,
                system_nickname,
                nickname_given_name,
                nickname_family_name,
                note
            FROM contacts c
            LEFT JOIN contacts_verification_state cv ON c.uuid = cv.destination_aci
            ORDER BY c.inbox_position"#
        )
        .fetch_all(&self.db)
        .await?;
        Ok(Box::new(sql_contacts.into_iter().map(TryInto::try_into)))
    }

    async fn contact_by_id(
        &self,
        id: &ServiceId,
    ) -> Result<Option<Contact>, Self::ContentsStoreError> {
        let id = id.raw_uuid();
        query_as!(
            SqlContact,
            r#"SELECT
                uuid AS "uuid: _",
                phone_number,
                name,
                profile_key,
                expire_timer,
                expire_timer_version,
                inbox_position,
                avatar,
                destination_aci AS "destination_aci: _",
                identity_key,
                is_verified,
                pni,
                username,
                blocked,
                whitelisted,
                archived,
                marked_unread,
                muted_until_timestamp,
                hide_story,
                hidden,
                unregistered_at_timestamp,
                pni_signature_verified,
                system_given_name,
                system_family_name,
                system_nickname,
                nickname_given_name,
                nickname_family_name,
                note
            FROM contacts c
            LEFT JOIN contacts_verification_state cv ON c.uuid = cv.destination_aci
            WHERE c.uuid = ?"#,
            id
        )
        .fetch_optional(&self.db)
        .await?
        .map(TryInto::try_into)
        .transpose()
    }

    async fn clear_groups(&mut self) -> Result<(), Self::ContentsStoreError> {
        let mut transaction = self.begin_write().await.into_protocol_error()?;
        query!("DELETE FROM groups")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM group_avatars")
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await.into_protocol_error()?;
        Ok(())
    }

    async fn save_group(
        &self,
        master_key: GroupMasterKeyBytes,
        group: impl Into<Group>,
    ) -> Result<(), Self::ContentsStoreError> {
        // Derive the 32-byte public `group_id` from the master_key once at
        // write time so future call_event lookups hit the index instead of
        // re-deriving across every row.
        use presage::libsignal_service::zkgroup::groups::{GroupMasterKey, GroupSecretParams};
        let group_id: [u8; 32] =
            GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master_key))
                .get_group_identifier();
        let group_id_slice: &[u8] = &group_id;

        let g = SqlGroup::from_group(&master_key, group.into());
        let master_key = g.master_key.as_ref();
        let mut transaction = self.begin_write().await?;
        query!(
            r#"INSERT OR REPLACE INTO groups (
                master_key, group_id, title, revision, invite_link_password,
                access_control, avatar, description,
                members, pending_members, requesting_members,
                needs_hydration, blocked, whitelisted, archived, marked_unread,
                muted_until_timestamp, dont_notify_for_mentions_if_muted,
                hide_story, story_send_mode, disappearing_messages_timer,
                announcements_only
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
            master_key,
            group_id_slice,
            g.title,
            g.revision,
            g.invite_link_password,
            g.access_control,
            g.avatar,
            g.description,
            g.members,
            g.pending_members,
            g.requesting_members,
            g.needs_hydration,
            g.blocked,
            g.whitelisted,
            g.archived,
            g.marked_unread,
            g.muted_until_timestamp,
            g.dont_notify_for_mentions_if_muted,
            g.hide_story,
            g.story_send_mode,
            g.disappearing_messages_timer,
            g.announcements_only,
        )
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn groups(&self) -> Result<Self::GroupsIter, Self::ContentsStoreError> {
        let sql_groups = query_as!(
            SqlGroup,
            r#"SELECT
                master_key,
                title,
                revision AS "revision: _",
                invite_link_password,
                access_control AS "access_control: _",
                avatar,
                description,
                members AS "members: _",
                pending_members AS "pending_members: _",
                requesting_members AS "requesting_members: _",
                needs_hydration,
                blocked, whitelisted, archived, marked_unread,
                muted_until_timestamp,
                dont_notify_for_mentions_if_muted,
                hide_story,
                story_send_mode,
                disappearing_messages_timer,
                announcements_only
            FROM groups"#,
        )
        .fetch_all(&self.db)
        .await?;
        Ok(Box::new(sql_groups.into_iter().map(SqlGroup::into_group)))
    }

    async fn group(
        &self,
        master_key: GroupMasterKeyBytes,
    ) -> Result<Option<Group>, Self::ContentsStoreError> {
        let master_key_bytes = master_key.as_slice();
        query_as!(
            SqlGroup,
            r#"SELECT
                master_key,
                title,
                revision AS "revision: _",
                invite_link_password,
                access_control AS "access_control: _",
                avatar,
                description,
                members AS "members: _",
                pending_members AS "pending_members: _",
                requesting_members AS "requesting_members: _",
                needs_hydration,
                blocked, whitelisted, archived, marked_unread,
                muted_until_timestamp,
                dont_notify_for_mentions_if_muted,
                hide_story,
                story_send_mode,
                disappearing_messages_timer,
                announcements_only
            FROM groups
            WHERE master_key = ?
            LIMIT 1"#,
            master_key_bytes,
        )
        .fetch_optional(&self.db)
        .await?
        .map(|g| g.into_group().map(|(_master_key, group)| group))
        .transpose()
    }

    async fn group_by_group_id(
        &self,
        group_id: &[u8; 32],
    ) -> Result<Option<GroupMasterKeyBytes>, Self::ContentsStoreError> {
        let group_id_slice: &[u8] = group_id;
        let Some(row) = query!(
            "SELECT master_key FROM groups WHERE group_id = ? LIMIT 1",
            group_id_slice,
        )
        .fetch_optional(&self.db)
        .await?
        else {
            return Ok(None);
        };
        let master_key: GroupMasterKeyBytes = row
            .master_key
            .as_slice()
            .try_into()
            .map_err(|_| SqliteStoreError::InvalidFormat)?;
        Ok(Some(master_key))
    }

    async fn save_group_avatar(
        &self,
        master_key: GroupMasterKeyBytes,
        avatar: &AvatarBytes,
        url: &str,
    ) -> Result<(), Self::ContentsStoreError> {
        let master_key_bytes = master_key.as_slice();
        query!(
            "INSERT OR REPLACE INTO group_avatars(group_master_key, bytes, url) VALUES (?, ?, ?)",
            master_key_bytes,
            avatar,
            url,
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn group_avatar(
        &self,
        master_key: GroupMasterKeyBytes,
    ) -> Result<Option<(Option<String>, AvatarBytes)>, Self::ContentsStoreError> {
        let master_key_bytes = master_key.as_slice();
        query!(
            "SELECT bytes, url FROM group_avatars WHERE group_master_key = ?",
            master_key_bytes,
        )
        .fetch_optional(&self.db)
        .await
        .map_err(From::from)
        .map(|opt| opt.map(|r| (r.url, r.bytes)))
    }

    async fn upsert_profile_key(
        &mut self,
        uuid: &Uuid,
        key: ProfileKey,
    ) -> Result<bool, Self::ContentsStoreError> {
        let profile_key_bytes = key.bytes.as_slice();
        let res = query_scalar!(
            "INSERT OR REPLACE INTO profile_keys (uuid, key) VALUES (?, ?)",
            uuid,
            profile_key_bytes
        )
        .execute(&self.db)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn profile_key(
        &self,
        service_id: &ServiceId,
    ) -> Result<Option<ProfileKey>, Self::ContentsStoreError> {
        let uuid = service_id.raw_uuid();
        let profile_key = query_scalar!("SELECT key FROM profile_keys WHERE uuid = ?", uuid)
            .fetch_optional(&self.db)
            .await?
            .and_then(|bytes| bytes.try_into().ok().map(ProfileKey::create));
        Ok(profile_key)
    }

    async fn save_profile(
        &mut self,
        uuid: Uuid,
        key: ProfileKey,
        profile: Profile,
    ) -> Result<(), Self::ContentsStoreError> {
        self.upsert_profile_key(&uuid, key).await?;
        let Profile {
            name,
            about,
            about_emoji,
            avatar,
            unrestricted_unidentified_access,
        } = profile;
        let (given_name, family_name) = name.map(|n| (n.given_name, n.family_name)).unzip();
        let family_name = family_name.flatten();
        query!(
            "INSERT OR REPLACE INTO profiles VALUES (?, ?, ?, ?, ?, ?, ?)",
            uuid,
            given_name,
            family_name,
            about,
            about_emoji,
            avatar,
            unrestricted_unidentified_access,
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn profile(
        &self,
        uuid: Uuid,
        key: ProfileKey,
    ) -> Result<Option<Profile>, Self::ContentsStoreError> {
        let profile_key_bytes = key.bytes.as_slice();
        let profile = query_as!(
            SqlProfile,
            "SELECT
                p.given_name,
                p.family_name,
                p.about,
                p.about_emoji,
                p.avatar,
                p.unrestricted_unidentified_access
            FROM profile_keys pk
            INNER JOIN profiles p ON p.uuid = pk.uuid
            WHERE pk.uuid = ? AND pk.key = ?",
            uuid,
            profile_key_bytes,
        )
        .fetch_optional(&self.db)
        .await?;
        Ok(profile.map(|p| p.into()))
    }

    async fn save_profile_avatar(
        &mut self,
        uuid: Uuid,
        _key: ProfileKey,
        profile: &AvatarBytes,
        url: &str,
    ) -> Result<(), Self::ContentsStoreError> {
        query!(
            "INSERT OR REPLACE INTO profile_avatars(uuid, bytes, url) VALUES (?, ?, ?)",
            uuid,
            profile,
            url,
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn profile_avatar(
        &self,
        uuid: Uuid,
        _key: ProfileKey,
    ) -> Result<Option<(Option<String>, AvatarBytes)>, Self::ContentsStoreError> {
        query!(
            "SELECT bytes, url FROM profile_avatars WHERE uuid = ?",
            uuid
        )
        .fetch_optional(&self.db)
        .await
        .map_err(From::from)
        .map(|opt| opt.map(|r| (r.url, r.bytes)))
    }

    async fn add_sticker_pack(
        &mut self,
        pack: &StickerPack,
    ) -> Result<(), Self::ContentsStoreError> {
        let manifest_json = Json(&pack.manifest);
        query!(
            "INSERT OR REPLACE INTO sticker_packs(id, key, manifest) VALUES(?, ?, ?)",
            pack.id,
            pack.key,
            manifest_json,
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn sticker_pack(
        &self,
        id: &[u8],
    ) -> Result<Option<StickerPack>, Self::ContentsStoreError> {
        let pack = query_as!(
            SqlStickerPack,
            r#"SELECT id, key, manifest AS "manifest: _" FROM sticker_packs WHERE id = ?"#,
            id
        )
        .fetch_optional(&self.db)
        .await?;
        Ok(pack.map(From::from))
    }

    async fn has_sticker_pack(&self, id: &[u8]) -> Result<bool, Self::ContentsStoreError> {
        Ok(query_scalar!(
            r#"SELECT EXISTS(SELECT 1 FROM sticker_packs WHERE id = ?) AS "installed: bool""#,
            id
        )
        .fetch_one(&self.db)
        .await?)
    }

    async fn sticker_pack_ids(&self) -> Result<Vec<Vec<u8>>, Self::ContentsStoreError> {
        Ok(query_scalar!("SELECT id FROM sticker_packs")
            .fetch_all(&self.db)
            .await?)
    }

    async fn remove_sticker_pack(&mut self, id: &[u8]) -> Result<bool, Self::ContentsStoreError> {
        let res = query!("DELETE FROM sticker_packs WHERE id = ?", id)
            .execute(&self.db)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn sticker_packs(&self) -> Result<Self::StickerPacksIter, Self::ContentsStoreError> {
        let sql_packs = query_as!(
            SqlStickerPack,
            r#"SELECT id, key, manifest AS "manifest: _" FROM sticker_packs"#,
        )
        .fetch_all(&self.db)
        .await?;
        Ok(Box::new(sql_packs.into_iter().map(|pack| Ok(pack.into()))))
    }

    async fn thread_for_sender_and_timestamp(
        &self,
        sender: &ServiceId,
        timestamp: u64,
    ) -> Result<Option<Thread>, Self::ContentsStoreError> {
        let timestamp: i64 = timestamp
            .try_into()
            .map_err(|_| SqliteStoreError::InvalidFormat)?;
        let sender_service_id = sender.service_id_string();
        let thread = query!(r#"SELECT group_master_key, recipient_id AS "recipient_id: Uuid" FROM threads JOIN thread_messages ON threads.id = thread_messages.thread_id WHERE sender_service_id = ? AND ts = ?"#, sender_service_id, timestamp)
            .fetch_optional(&self.db).await?;

        let Some(thread) = thread else {
            return Ok(None);
        };

        match (thread.group_master_key, thread.recipient_id) {
            (Some(group_master_key), None) => {
                Ok(group_master_key.try_into().ok().map(Thread::Group))
            }
            (None, Some(contact)) => Ok(Some(Thread::Contact(ServiceId::Aci(contact.into())))),
            _ => panic!("Thread table stored both group master key and recipient"),
        }
    }
}

trait ThreadExt {
    fn group_master_key(&self) -> Option<&[u8]>;
    fn recipient_id(&self) -> Option<Uuid>;

    fn unzip(&self) -> (Option<&[u8]>, Option<Uuid>) {
        (self.group_master_key(), self.recipient_id())
    }
}

impl ThreadExt for Thread {
    fn group_master_key(&self) -> Option<&[u8]> {
        match self {
            Thread::Contact(_) => None,
            Thread::Group(master_key) => Some(master_key.as_slice()),
        }
    }

    fn recipient_id(&self) -> Option<Uuid> {
        match self {
            Thread::Contact(service_id) => Some(service_id.raw_uuid()),
            Thread::Group(_) => None,
        }
    }
}

trait BoundExt {
    fn into_sql_bound(self) -> (Option<i64>, Option<i64>);
}

impl BoundExt for Bound<&u64> {
    fn into_sql_bound(self) -> (Option<i64>, Option<i64>) {
        match self {
            Bound::Excluded(x) => (Some(*x as i64), None),
            Bound::Included(x) => (None, Some(*x as i64)),
            Bound::Unbounded => (None, None),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::OnNewIdentity;

    #[tokio::test]
    async fn upsert_profile_key_reports_the_write() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        let uuid = Uuid::nil();
        let key = ProfileKey::create([1u8; 32]);

        assert!(store.upsert_profile_key(&uuid, key).await?);
        assert!(store.upsert_profile_key(&uuid, key).await?);

        Ok(())
    }

    #[tokio::test]
    async fn a_backup_deletion_removes_the_empty_row() -> Result<(), Box<dyn std::error::Error>> {
        use presage::libsignal_service::{
            content::ContentBody, protocol::Aci, push_service::DEFAULT_DEVICE_ID,
        };
        use presage::proto::DataMessage;

        let store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        let author = ServiceId::Aci(Aci::from(Uuid::from_u128(1)));
        let thread = Thread::Contact(author);
        let at = chrono::DateTime::from_timestamp_millis(1_000).ok_or("timestamp")?;
        let tombstone = Content {
            metadata: Metadata {
                sender: author,
                destination: author,
                sender_device: *DEFAULT_DEVICE_ID,
                client_timestamp: at,
                server_timestamp: at,
                server_delivered_timestamp: None,
                urgent: true,
                needs_receipt: false,
                unidentified_sender: false,
                was_plaintext: false,
                server_guid: None,
                report_spam_token: None,
                pni_verified: None,
            },
            body: ContentBody::DataMessage(DataMessage {
                timestamp: Some(1_000),
                ..Default::default()
            }),
        };

        store.save_message(&thread, tombstone).await?;
        assert!(store.message(&thread, 1_000).await?.is_some());
        store
            .restore_backup_deletion(&thread, 1_000, &author, None, 1_001)
            .await?;
        assert!(store.message(&thread, 1_000).await?.is_none());

        Ok(())
    }

    #[tokio::test]
    async fn sticker_pack_lookups_follow_installs() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        let pack = StickerPack {
            id: vec![1; 16],
            key: vec![2; 32],
            manifest: presage::store::StickerPackManifest {
                title: "pack".into(),
                author: "author".into(),
                cover: None,
                stickers: vec![],
            },
        };

        assert!(!store.has_sticker_pack(&pack.id).await?);
        assert!(store.sticker_pack_ids().await?.is_empty());
        store.add_sticker_pack(&pack).await?;
        assert!(store.has_sticker_pack(&pack.id).await?);
        assert!(!store.has_sticker_pack(&[3; 16]).await?);
        assert_eq!(store.sticker_pack_ids().await?, vec![pack.id.clone()]);
        store.remove_sticker_pack(&pack.id).await?;
        assert!(!store.has_sticker_pack(&pack.id).await?);

        Ok(())
    }

    #[tokio::test]
    async fn a_call_event_that_changes_nothing_is_not_applied_again()
    -> Result<(), Box<dyn std::error::Error>> {
        use presage::model::calls::{CallEventInfo, CallEventKind, CallPeer};

        let store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        let peer = CallPeer::Direct(Uuid::from_u128(1));
        let missed = CallEventInfo {
            call_id: 42,
            conversation_id: vec![0; 16],
            timestamp_ms: 1_000,
            mode: CallMode::Direct,
            call_type: CallType::Video,
            direction: CallDirection::Incoming,
            event: CallEventKind::NotAccepted,
        };

        let logged = store.ingest_call_event(&missed, &peer).await?;
        assert!(logged.is_some());
        let synced_later = CallEventInfo {
            timestamp_ms: 5_000,
            ..missed.clone()
        };
        assert_eq!(store.ingest_call_event(&synced_later, &peer).await?, None);
        assert_eq!(store.get_call_history(42).await?, logged);

        let accepted = CallEventInfo {
            event: CallEventKind::Accepted,
            ..missed
        };
        let changed = store.ingest_call_event(&accepted, &peer).await?;
        assert!(changed.is_some());
        assert_ne!(changed, logged);
        assert_eq!(store.get_call_history(42).await?, changed);

        Ok(())
    }
}
