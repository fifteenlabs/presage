use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::TimeZone;
use futures::{future, AsyncReadExt, FutureExt, Stream, StreamExt};
use libsignal_service::pre_keys::PreKeysStore;
use libsignal_service::prelude::SessionStoreExt;
use libsignal_service::protocol::{ProtocolAddress, SessionStore};
use libsignal_service::session_lock::SessionLocks;
use libsignal_service::{
    attachment_cipher::decrypt_in_place,
    backup::MessageBackupKey,
    cipher,
    configuration::{ServiceConfiguration, SignalServers},
    content::{CallMessage, Content, ContentBody, Metadata},
    encrypt_device_name,
    groups_v2::{
        decrypt_group, decrypt_group_context_changes, AccessControl, AccessRequired, BannedMember,
        CredentialsCache, CredentialsCacheError, GroupChange, GroupChanges, GroupInviteLink,
        GroupMemberCandidate, GroupOperations, GroupsManager, Role, Timer,
    },
    libsignal_account_keys::AccountEntropyPool,
    messagepipe::{Incoming, MessagePipe, ServiceCredentials},
    prelude::{
        phonenumber::PhoneNumber, MasterKey, MessageSenderError, ProtobufMessage, ServiceError,
        Uuid,
    },
    profile_cipher::ProfileCipher,
    proto::{
        data_message::Delete,
        group_change, manifest_record, storage_record,
        sync_message::{
            self, message_request_response::Type as MessageRequestResponseType,
            sticker_pack_operation, Content as SyncContent, StickerPackOperation,
        },
        AttachmentPointer, DataMessage, EditMessage, GroupContextV2, GroupV2Record, NullMessage,
        StorageRecord, SyncMessage,
    },
    protocol::{
        Aci, CiphertextMessageType, DeviceId, IdentityKey, IdentityKeyStore, SenderCertificate,
        ServiceId, ServiceIdKind, SignalProtocolError, Username,
    },
    provisioning::{ProvisioningError, ProvisioningSecrets},
    push_service::linking::{TransferArchiveError, TransferArchiveResult},
    push_service::{AvatarWrite, PushService, ServiceIds, DEFAULT_DEVICE_ID},
    sender::{AttachmentSpec, AttachmentUploadError},
    sticker_cipher::derive_key,
    unidentified_access::UnidentifiedAccess,
    utils::TryIntoE164,
    websocket::{
        self,
        account::{AccountAttributes, DeviceCapabilities, DeviceInfo, WhoAmIResponse},
        calling::TurnServer,
        SignalWebSocket,
    },
    zkgroup::{
        auth::AuthCredentialWithPniResponse,
        groups::{GroupMasterKey, GroupSecretParams},
        profiles::{ExpiringProfileKeyCredential, ProfileKey},
        GroupMasterKeyBytes, ServerPublicParams,
    },
    AccountManager, Profile, ProfileCredentialRequest, ServiceIdExt,
};
use rand::{rng, rngs::StdRng, CryptoRng, Rng, RngCore, SeedableRng};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use tracing::{debug, error, info, trace, warn, Instrument};
use url::Url;

use super::group_updates::{
    apply_own_change, catch_up_for_edit, ignores_non_member, posted_message, save_left,
    save_newest, take_signed_change, update_group_of, GroupUpdated, QueueProgress,
};
use crate::backup::{
    convert::BackupEdit,
    convert::{self, RecipientInfo},
    BackupImportProgress, ChatItem, FrameItem, TransferArchive,
};
use crate::model::account::{AccountChatState, LinkedPrivacy};
use crate::model::calls::{extract_call_event, CallPeer};
use crate::model::contacts::{default_expire_timer_version, Contact};
use crate::model::profile::{AvatarEdit, ProfileEdit};
use crate::serde::serde_profile_key;
// Imported by name because `storage_record` in this module already refers to
// the protobuf module of the same name.
use super::chat_responses::{apply_chat_response, group_id, respond, ChatChanges, Standing};
use super::storage::{
    contact_profile_key, is_sticker_pack_pointer, merge_contact_from_snapshot,
    pending_publish_intent,
};
use crate::store::{ContentsStore, Sticker, StickerPack, StickerPackManifest, Store, Thread};
use crate::{
    model::groups::{Group, GroupAvatarEdit, GroupLinkAccess, GroupMembersUpdate, GroupUpdate},
    AvatarBytes, Error, Manager,
};

pub use crate::model::messages::Received;

type ServiceCipher<S> = cipher::ServiceCipher<S>;
type MessageSender<S> = libsignal_service::prelude::MessageSender<S>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistrationType {
    Primary,
    Secondary,
}

/// A received message as a spam report names it, from its [`Metadata`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportedMessage {
    pub server_guid: Uuid,
    pub token: Option<Vec<u8>>,
}

/// Progress while downloading an attachment.
///
/// `downloaded` and `total` count encrypted CDN response bytes, not decrypted attachment bytes.
/// `Processing` is emitted after the encrypted response reaches EOF. The final result still
/// indicates whether digest validation and decryption succeeded.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttachmentDownloadProgress {
    Downloading { downloaded: u64, total: Option<u64> },
    Processing { downloaded: u64, total: Option<u64> },
}

/// Manager state when the client is registered and can send and receive messages from Signal
#[derive(Clone)]
pub struct Registered {
    pub(crate) identified_push_service: OnceLock<PushService>,
    pub(crate) unidentified_push_service: OnceLock<PushService>,
    pub(crate) identified_websocket: Arc<Mutex<Option<SignalWebSocket<websocket::Identified>>>>,
    pub(crate) unidentified_websocket: Arc<Mutex<Option<SignalWebSocket<websocket::Unidentified>>>>,
    /// The `X-Signal-Receive-Stories` value the identified websocket was
    /// opened with. The server reads it once, when the socket connects.
    receives_stories: Arc<AtomicBool>,
    pub(crate) unidentified_sender_certificate: Arc<Mutex<Option<SenderCertificate>>>,
    /// Shared by every cipher and sender this manager builds — and, since
    /// `Manager` clones share `state`, by every clone of it. That sharing is
    /// what keeps a send and a concurrent decrypt off the same session.
    ///
    /// One map covers both the ACI and PNI stores. Their session records are
    /// distinct, so this is marginally stricter than needed, but PNI sessions
    /// are rare and the alternative is two maps to keep in step.
    pub(crate) session_locks: SessionLocks,
    /// How far the receive loop has read; it and every clone share one.
    pub(crate) queue_progress: QueueProgress,

    pub(crate) data: Arc<RegistrationData>,
    /// Our profile key: `data`'s, until the account record carries one the
    /// primary rotated. `data` is shared and immutable and goes stale then, so
    /// read the key through [`Registered::profile_key`], never from `data`.
    profile_key: Arc<std::sync::RwLock<ProfileKey>>,
}

impl fmt::Debug for Registered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registered").finish_non_exhaustive()
    }
}

impl Registered {
    pub(crate) fn with_data(data: RegistrationData) -> Self {
        Self {
            identified_push_service: Default::default(),
            unidentified_push_service: Default::default(),
            identified_websocket: Default::default(),
            unidentified_websocket: Default::default(),
            receives_stories: Arc::new(AtomicBool::new(true)),
            unidentified_sender_certificate: Default::default(),
            session_locks: Default::default(),
            queue_progress: Default::default(),
            profile_key: Arc::new(std::sync::RwLock::new(data.profile_key)),
            data: Arc::new(data),
        }
    }

    pub(crate) fn profile_key(&self) -> ProfileKey {
        *self.profile_key.read().expect("profile key lock poisoned")
    }

    pub(crate) fn set_profile_key(&self, key: ProfileKey) {
        *self.profile_key.write().expect("profile key lock poisoned") = key;
    }

    fn servers(&self) -> SignalServers {
        self.data.signal_servers
    }

    pub(super) fn service_configuration(&self) -> ServiceConfiguration {
        self.servers().into()
    }

    pub fn device_id(&self) -> DeviceId {
        self.data
            .device_id
            .and_then(|d| d.try_into().ok())
            .unwrap_or(*DEFAULT_DEVICE_ID)
    }

    pub(crate) fn identified_push_service(&self) -> PushService {
        self.identified_push_service
            .get_or_init(|| {
                PushService::new(self.servers(), Some(self.credentials()), crate::USER_AGENT)
            })
            .clone()
    }

    pub(crate) fn credentials(&self) -> ServiceCredentials {
        ServiceCredentials {
            aci: Some(self.data.service_ids.aci),
            pni: Some(self.data.service_ids.pni),
            phonenumber: (&self.data.phone_number)
                .try_into_e164()
                .expect("valid phone number"),
            password: Some(self.data.password.clone()),
            device_id: self.data.device_id.and_then(|d| d.try_into().ok()),
        }
    }
}

/// Registration data like device name, and credentials to connect to Signal
#[derive(Serialize, Deserialize, Clone)]
pub struct RegistrationData {
    pub signal_servers: SignalServers,
    pub device_name: Option<String>,
    pub phone_number: PhoneNumber,
    #[serde(flatten)]
    pub service_ids: ServiceIds,
    pub(crate) password: String,
    pub device_id: Option<u32>,
    pub registration_id: u32,
    #[serde(default)]
    pub pni_registration_id: Option<u32>,
    #[serde(with = "serde_profile_key")]
    pub(crate) profile_key: ProfileKey,
}

impl RegistrationData {
    /// The name of the device (if linked as secondary)
    pub fn device_name(&self) -> Option<&str> {
        self.device_name.as_deref()
    }
}

impl<S: Store> Manager<S, Registered> {
    /// Loads a previously registered account from the implemented [Store].
    ///
    /// Returns a instance of [Manager] you can use to send & receive messages.
    pub async fn load_registered(store: S) -> Result<Self, Error<S::Error>> {
        let registration_data = store
            .load_registration_data()
            .await?
            .ok_or(Error::NotYetRegisteredError)?;

        let registered = Registered::with_data(registration_data);

        if let Some(sender_certificate) = store.sender_certificate().await? {
            registered
                .unidentified_sender_certificate
                .lock()
                .await
                .replace(sender_certificate);
        }

        Ok(Self {
            store,
            state: registered,
        })
    }

    /// Returns a handle to the [Store] implementation.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Returns a handle on the [RegistrationData].
    pub fn registration_data(&self) -> &RegistrationData {
        &self.state.data
    }

    /// Our profile key: the one we linked with, or a rotated one adopted since
    /// from the account record.
    pub fn profile_key(&self) -> ProfileKey {
        self.state.profile_key()
    }

    /// Returns a clone of a cached push service (with credentials).
    ///
    /// If no service is yet cached, it will create and cache one.
    pub(super) fn identified_push_service(&self) -> PushService {
        self.state.identified_push_service()
    }

    /// Returns a clone of a cached push service (without credentials).
    ///
    /// If no service is yet cached, it will create and cache one.
    fn unidentified_push_service(&self) -> PushService {
        self.state
            .unidentified_push_service
            .get_or_init(|| PushService::new(self.state.servers(), None, crate::USER_AGENT))
            .clone()
    }

    /// Returns the current identified websocket, or creates a new one
    ///
    /// A new one is created if the current websocket is closed, or if there is none yet.
    async fn identified_websocket(
        &self,
        require_unused: bool,
    ) -> Result<SignalWebSocket<websocket::Identified>, Error<S::Error>> {
        let mut identified_ws = self.state.identified_websocket.lock().await;
        match identified_ws
            .as_ref()
            .filter(|ws| !ws.is_closed())
            .filter(|ws| !(require_unused && ws.is_used()))
        {
            Some(ws) => Ok(ws.clone()),
            None => {
                let receives_stories = self.stories_enabled().await;
                let headers = &[(
                    "X-Signal-Receive-Stories",
                    if receives_stories { "true" } else { "false" },
                )];
                let ws = self
                    .identified_push_service()
                    .ws(
                        "/v1/websocket/",
                        "/v1/keepalive",
                        headers,
                        Some(self.credentials()),
                    )
                    .await?;
                identified_ws.replace(ws.clone());
                self.state
                    .receives_stories
                    .store(receives_stories, Ordering::Relaxed);
                debug!(receives_stories, "initialized identified websocket");

                Ok(ws)
            }
        }
    }

    /// Whether the account wants stories: true until a storage sync has read
    /// an account record that says `storiesDisabled`.
    async fn stories_enabled(&self) -> bool {
        match self.account_settings().await {
            Ok(settings) => settings.is_none_or(|settings| settings.stories),
            Err(error) => {
                warn!(%error, "could not read the account settings; asking for stories");
                true
            }
        }
    }

    /// Whether the identified websocket asked the server for stories when it
    /// connected. The server only reads that header on connect, so when the
    /// account's [stories setting](crate::model::account::AccountSettings::stories) no longer matches
    /// it, the receive stream has to reconnect for the change to take effect.
    pub fn receives_stories(&self) -> bool {
        self.state.receives_stories.load(Ordering::Relaxed)
    }

    /// An [`AccountManager`] for our own account, on the identified websocket.
    pub(super) async fn own_account_manager(&self) -> Result<AccountManager, Error<S::Error>> {
        Ok(AccountManager::new(
            self.identified_push_service(),
            self.identified_websocket(false).await?,
            Some(self.state.profile_key()),
        ))
    }

    /// Returns the current unidentified websocket, or creates a new one
    ///
    /// A new one is created if the current websocket is closed, or if there is none yet.
    async fn unidentified_websocket(
        &self,
    ) -> Result<SignalWebSocket<websocket::Unidentified>, Error<S::Error>> {
        let mut unidentified_ws = self.state.unidentified_websocket.lock().await;
        match unidentified_ws.as_ref().filter(|ws| !ws.is_closed()) {
            Some(ws) => Ok(ws.clone()),
            None => {
                let ws = self
                    .unidentified_push_service()
                    .ws("/v1/websocket/", "/v1/keepalive", &[], None)
                    .await?;
                unidentified_ws.replace(ws.clone());
                debug!("initialized unidentified websocket");

                Ok(ws)
            }
        }
    }

    /// Request the primary device to encrypt & send all of its contacts.
    ///
    /// **Note**: If successful, the contacts are not yet received and stored, but will only be
    /// processed when they're received after polling on the
    pub async fn request_contacts(&mut self) -> Result<(), Error<S::Error>> {
        trace!("requesting contacts sync");
        let sync_message = SyncMessage {
            content: Some(SyncContent::Request(sync_message::Request {
                r#type: Some(sync_message::request::Type::Contacts.into()),
            })),
            ..SyncMessage::with_padding(&mut rand::rng())
        };

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("Time went backwards")
            .as_millis() as u64;

        self.send_message(self.state.data.service_ids.aci(), sync_message, timestamp)
            .await?;

        Ok(())
    }

    async fn sender_certificate(&self) -> Result<SenderCertificate, Error<S::Error>> {
        let needs_renewal = |sender_certificate: Option<&SenderCertificate>| -> bool {
            if sender_certificate.is_none() {
                return true;
            }

            let seconds_since_epoch = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("Time went backwards")
                .as_secs();

            if let Some(expiration) = sender_certificate.and_then(|s| s.expiration().ok()) {
                expiration.epoch_millis() / 1000 <= seconds_since_epoch + 600
            } else {
                true
            }
        };

        let mut unidentified_sender_certificate =
            self.state.unidentified_sender_certificate.lock().await;
        if needs_renewal(unidentified_sender_certificate.as_ref()) {
            let sender_certificate = self
                .identified_websocket(false)
                .await?
                .get_uuid_only_sender_certificate()
                .await?;
            self.store
                .save_sender_certificate(&sender_certificate)
                .await?;
            unidentified_sender_certificate.replace(sender_certificate);
        }

        Ok(unidentified_sender_certificate
            .clone()
            .expect("logic error"))
    }

    pub(super) async fn master_key(&self) -> Result<Option<MasterKey>, Error<S::Error>> {
        let from_store = self.store().fetch_master_key().await?;

        if let Some(key) = from_store {
            Ok(Some(key))
        } else {
            let aep = self.account_entropy_pool().await?;
            Ok(aep.map(|aep| {
                MasterKey::from_slice(aep.derive_svr_key().as_slice())
                    .expect("Derived SVR key from account entropy pool to be a valid master key")
            }))
        }
    }

    async fn account_entropy_pool(&self) -> Result<Option<AccountEntropyPool>, Error<S::Error>> {
        let from_store = self.store().fetch_account_entropy_pool().await?;

        if let Some(key) = from_store {
            Ok(Some(key))
        } else if self.registration_type() == RegistrationType::Primary {
            let key = AccountEntropyPool::generate(&mut rand::rng());
            self.store().store_account_entropy_pool(Some(&key)).await?;
            Ok(Some(key))
        } else {
            Ok(None)
        }
    }

    pub async fn submit_recaptcha_challenge(
        &self,
        token: &str,
        captcha: &str,
    ) -> Result<(), Error<S::Error>> {
        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            self.identified_websocket(false).await?,
            None,
        );
        account_manager
            .submit_recaptcha_challenge(token, captcha)
            .await?;
        Ok(())
    }

    /// Fetches basic information on the registered device.
    pub async fn whoami(&self) -> Result<WhoAmIResponse, Error<S::Error>> {
        Ok(self.identified_websocket(false).await?.whoami().await?)
    }

    pub fn device_id(&self) -> DeviceId {
        self.state.device_id()
    }

    /// Fetches the profile (name, about, status emoji) of the registered user.
    pub async fn retrieve_profile(&mut self) -> Result<Profile, Error<S::Error>> {
        self.retrieve_profile_by_uuid(self.state.data.service_ids.aci, self.state.profile_key())
            .await
    }

    /// Fetches the profile of the provided user by UUID and profile key.
    pub async fn retrieve_profile_by_uuid(
        &mut self,
        aci: impl Into<Aci>,
        profile_key: ProfileKey,
    ) -> Result<Profile, Error<S::Error>> {
        let aci = aci.into();

        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            self.identified_websocket(false).await?,
            Some(profile_key),
        );

        let profile = account_manager.retrieve_profile(aci).await?;

        let _ = self
            .store
            .save_profile(aci.into(), profile_key, profile.clone())
            .await;
        Ok(profile)
    }

    /// Fetch our own expiring profile key credential.
    ///
    /// Required — and non-optional — to create a group: the creator is always a full
    /// member, so a failure here is fatal rather than a downgrade to a pending invite.
    ///
    /// Uses the authenticated socket, as Signal-Desktop does for self.
    pub async fn own_profile_key_credential(
        &mut self,
    ) -> Result<ExpiringProfileKeyCredential, Error<S::Error>> {
        let aci = self.state.data.service_ids.aci();
        let profile_key = self.state.profile_key();
        let server_public_params = self
            .state
            .service_configuration()
            .zkgroup_server_public_params;

        // See the note in `fetch_and_store_group`: a `ThreadRng` temporary living across the
        // await below would make this future `!Send` for no reason.
        let mut csprng = StdRng::from_os_rng();
        let request =
            ProfileCredentialRequest::new(&mut csprng, &server_public_params, aci, profile_key);

        let response = self
            .identified_websocket(false)
            .await?
            .retrieve_own_profile_key_credential(&request)
            .await?;

        Ok(request.receive(&response, SystemTime::now())?)
    }

    /// Resolve group member candidates for the given service IDs.
    ///
    /// Returns exactly what `GroupOperations::encrypt_group_with_credentials` consumes:
    /// a candidate carrying a credential joins as a full member, one without joins as a
    /// pending invite. Three things collapse to `credential: None`, all of them normal —
    /// no profile key on file, a PNI-only contact (credentials are ACI-only), or a failed
    /// fetch. None of them is fatal, mirroring Signal-Desktop, which downgrades the member
    /// rather than failing the whole group.
    pub async fn group_member_candidates(
        &mut self,
        members: &[ServiceId],
    ) -> Result<Vec<GroupMemberCandidate>, Error<S::Error>> {
        let server_public_params = self
            .state
            .service_configuration()
            .zkgroup_server_public_params;

        let mut candidates = Vec::with_capacity(members.len());
        for service_id in members {
            let credential = self
                .member_profile_key_credential(*service_id, &server_public_params)
                .await;
            candidates.push(GroupMemberCandidate {
                service_id: *service_id,
                credential,
            });
        }
        Ok(candidates)
    }

    /// Create a group, returning its master key.
    ///
    /// The master key is generated locally — the group id derives from it, so the server
    /// assigns nothing and only validates the member presentations. Members whose profile
    /// key credential could not be obtained join as pending invites rather than failing the
    /// creation, matching Signal-Desktop.
    ///
    /// Unlike Desktop, the disappearing-messages timer goes into the create proto rather
    /// than a follow-up group change, so creation stays a single operation. The photo
    /// goes in the same way, as Desktop's does: uploaded first, then named by the group
    /// at revision 0. It is the same encoding [`GroupAvatarEdit::Set`] takes.
    pub async fn create_group(
        &mut self,
        title: &str,
        description: Option<&str>,
        expire_timer: Option<Timer>,
        avatar: Option<&AvatarBytes>,
        members: &[ServiceId],
    ) -> Result<GroupMasterKeyBytes, Error<S::Error>> {
        // See `fetch_and_store_group`: a `ThreadRng` temporary across the awaits below would make
        // this future `!Send` for no reason.
        let mut csprng = StdRng::from_os_rng();
        let mut master_key_bytes: GroupMasterKeyBytes = [0u8; 32];
        csprng.fill_bytes(&mut master_key_bytes);
        let group_secret_params =
            GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master_key_bytes));

        let self_credential = self.own_profile_key_credential().await?;
        let candidates = self.group_member_candidates(members).await?;

        // Signal-Desktop's create-time defaults. `add_from_invite_link` is deliberately
        // unsatisfiable: a new group has no invite link until one is explicitly created.
        let access_control = AccessControl {
            attributes: AccessRequired::Member,
            members: AccessRequired::Member,
            add_from_invite_link: AccessRequired::Unsatisfiable,
            member_label: AccessRequired::Member,
        };

        let server_public_params = self
            .state
            .service_configuration()
            .zkgroup_server_public_params;

        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        // Nothing on the server ties the upload to the group until the create
        // names it, so a create that fails leaves only an orphaned blob.
        let avatar_path = match avatar {
            Some(bytes) => {
                groups_manager
                    .upload_avatar(&mut csprng, &master_key_bytes, bytes)
                    .await?
            }
            None => String::new(),
        };

        let encrypted_group = GroupOperations::new(group_secret_params)
            .encrypt_group_with_credentials(
                title,
                description,
                expire_timer.as_ref(),
                Some(&access_control),
                &self_credential,
                &candidates,
                &server_public_params,
                avatar_path.clone(),
                &mut csprng,
            )?;

        let response = groups_manager
            .create_group(&mut csprng, &master_key_bytes, encrypted_group)
            .await?;

        // The response carries the group as the server stored it, revision 0, so the local
        // copy is canonically the server's without a second request that could fail after
        // the group already exists. A reply without it still created the group, so read it
        // back: failing here would have the caller create a second one.
        let group = match response.group {
            Some(stored) => decrypt_group(&master_key_bytes, stored)?,
            None => fetch_group(&mut groups_manager, &mut csprng, &master_key_bytes).await?,
        };
        let group = Group {
            // As in the storage record below.
            whitelisted: true,
            ..group.into()
        };
        self.store.save_group(master_key_bytes, group).await?;
        if let Some(bytes) = avatar {
            self.cache_uploaded_group_avatar(&master_key_bytes, bytes, &avatar_path)
                .await;
        }

        // Our own linked devices learn about the group from the storage manifest, not from
        // the fan-out below, which excludes self. Non-fatal for the same reason as the
        // fan-out: the group already exists, and surfacing an error here would invite a
        // retry that creates a second one.
        let storage_record = StorageRecord {
            record: Some(storage_record::Record::GroupV2(GroupV2Record {
                master_key: master_key_bytes.to_vec(),
                // Desktop sets `profileSharing: true` at create, which is this field.
                whitelisted: true,
                ..Default::default()
            })),
        };
        // Encoding here is lossless: the record was just built, so it has no
        // unknown fields for prost to drop. An *edit* of a record read from the
        // server must never do this — see [`crate::storage_record`].
        if let Err(e) = self
            .append_storage_record(
                manifest_record::identifier::Type::Groupv2,
                storage_record.encode_to_vec(),
            )
            .await
        {
            warn!(%e, "group created but adding it to the storage manifest failed");
        }

        // The members are NOT notified here. The server tells nobody about a new group;
        // the creator has to announce it with an otherwise-empty message carrying only the
        // group context, exactly as Signal-Desktop's `sendGroupUpdate` does.
        //
        // That announcement is a plain message send, so it belongs on the caller's durable
        // send queue rather than inline here: Desktop enqueues its `GroupUpdate` on the
        // DB-backed `conversationJobQueue` and retries it for a day, while keeping the
        // `PUT` itself inline. Doing it inline meant a failure could only be logged — the
        // group already exists, so returning an error would invite a retry that creates a
        // second one — which silently cost the members their invite.
        //
        // Callers must send a `DataMessage` whose only payload is `group_v2` at revision 0
        // to this group. `Manager::send_message_to_group` saves it locally as it sends, so
        // that is also what gives the creator its own "created the group" row.
        Ok(master_key_bytes)
    }

    /// Change a group's attributes in one revision.
    ///
    /// Everything set on `update` goes into a single change, so the members see one
    /// revision bump however many fields moved. While messages that arrived offline are
    /// still being read, this waits for the last of them, so the receive loop has to be
    /// running and must not wait for this. The change is built against the stored
    /// revision; when another client got there first the server refuses it, and the
    /// group is refetched and the change rebuilt against what it became — a few times,
    /// after which the conflict is returned. What the others changed is saved and yielded
    /// by the receive stream. Once the change lands it is applied to the stored group.
    ///
    /// A new photo is uploaded before the change and cached under its path once the
    /// change lands, so `retrieve_group_avatar` serves it without downloading it back.
    ///
    /// The members are NOT notified here, for the reason `create_group` gives. The
    /// returned context carries the change as the server signed it: send it to the
    /// group in a `DataMessage` whose only payload is `group_v2`, and every member
    /// applies it without fetching, while `send_message_to_group` saves it locally as
    /// the editor's own "changed the group" row.
    pub async fn update_group(
        &mut self,
        master_key_bytes: &GroupMasterKeyBytes,
        update: GroupUpdate,
    ) -> Result<GroupContextV2, Error<S::Error>> {
        if update.is_empty() {
            return Err(Error::EmptyGroupUpdate);
        }
        let started = edit_time();
        let progress = self.state.queue_progress.clone();
        progress.until_read_for_edit().await?;
        self.stored_group(master_key_bytes).await?;
        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        // Uploaded once, outside the retries: where the photo lives does not
        // depend on the revision the change is rebuilt against.
        let avatar_path = match &update.avatar {
            None => None,
            Some(GroupAvatarEdit::Remove) => Some(String::new()),
            Some(GroupAvatarEdit::Set(bytes)) => Some(
                groups_manager
                    .upload_avatar(&mut StdRng::from_os_rng(), master_key_bytes, bytes)
                    .await?,
            ),
        };
        let _moving = progress.moving(master_key_bytes).await;
        let local = self.stored_group(master_key_bytes).await?;
        let clearing = update
            .member_label_access
            .map(|access| local.members_losing_labels(access))
            .unwrap_or_default();
        let (context, change) = self
            .apply_group_change(
                &mut groups_manager,
                master_key_bytes,
                started,
                GroupBase::stored(&local),
                |operations, base, rng| {
                    group_update_actions(
                        operations,
                        &clearing,
                        &update,
                        avatar_path.as_deref(),
                        base,
                        rng,
                    )
                },
            )
            .await?;
        if let (Some(GroupAvatarEdit::Set(bytes)), Some(path)) = (&update.avatar, &avatar_path) {
            self.cache_uploaded_group_avatar(master_key_bytes, bytes, path)
                .await;
        }
        self.apply_own_group_change(&mut groups_manager, master_key_bytes, &change)
            .await;
        Ok(context)
    }

    /// Keep the photo just uploaded under its path, as `retrieve_group_avatar` would
    /// after downloading it, so our own copy shows without fetching it back. The
    /// change has landed by now: a failure here costs a download, not the change.
    async fn cache_uploaded_group_avatar(
        &self,
        master_key_bytes: &GroupMasterKeyBytes,
        avatar: &AvatarBytes,
        path: &str,
    ) {
        if let Err(e) = self
            .store
            .save_group_avatar(*master_key_bytes, avatar, path)
            .await
        {
            warn!(%e, "group photo uploaded but caching it locally failed");
        }
    }

    /// Add, remove, promote and demote members in one revision.
    ///
    /// Whoever this account holds a profile key credential for joins outright; the
    /// rest are invited, and join when they accept. Ids that are already in the
    /// group, and this account's own, are dropped rather than sent — the server
    /// refuses a change that re-adds a member. It also refuses to add anyone still
    /// banned, so an add lifts their ban in the same change. Removing a member bans
    /// them, so they can't come back through the group link; withdrawing an
    /// invitation doesn't. Signal-Android and Signal-Desktop do the same.
    ///
    /// Denying a request to join bans whoever made it, as removing a member does.
    /// Requests that were answered or withdrawn already are skipped.
    ///
    /// Someone already gone from the server's copy is neither removed nor banned.
    /// If that leaves nothing to change, the returned context carries no change,
    /// only the group's current revision.
    ///
    /// Everything else `update_group` says about revisions, conflicts and telling
    /// the members holds here too; the returned context must reach the invitees as
    /// well, which `send_message_to_group` now does.
    pub async fn update_group_members(
        &mut self,
        master_key_bytes: &GroupMasterKeyBytes,
        mut update: GroupMembersUpdate,
    ) -> Result<GroupContextV2, Error<S::Error>> {
        let started = edit_time();
        let progress = self.state.queue_progress.clone();
        progress.until_read_for_edit().await?;
        let self_aci = self.state.data.service_ids.aci();
        let local = self.stored_group(master_key_bytes).await?;
        if !local.is_member(self_aci) {
            return Err(Error::NotAGroupMember);
        }
        update.add.retain(|id| {
            *id != ServiceId::from(self_aci)
                && !local.is_pending(*id)
                && id.aci().is_none_or(|aci| !local.is_member(aci))
        });
        if update.is_empty() {
            return Err(Error::EmptyGroupMembersUpdate);
        }
        let server_public_params = self
            .state
            .service_configuration()
            .zkgroup_server_public_params;

        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        let (candidates, server) =
            if update.add.is_empty() && update.remove.is_empty() && update.deny.is_empty() {
                (Vec::new(), None)
            } else {
                // Only the server's copy says who is banned.
                let mut csprng = StdRng::from_os_rng();
                let (candidates, server) = future::try_join(
                    self.group_member_candidates(&update.add),
                    fetch_group(&mut groups_manager, &mut csprng, master_key_bytes),
                )
                .await?;
                (candidates, Some(server))
            };
        let _moving = progress.moving(master_key_bytes).await;
        let base = match &server {
            Some(server) => {
                self.catch_up_group_for_edit(
                    &mut groups_manager,
                    master_key_bytes,
                    server.version,
                    started,
                )
                .await?;
                GroupBase::server(server)
            }
            None => GroupBase::stored(&self.stored_group(master_key_bytes).await?),
        };
        let applied = self
            .apply_group_change(
                &mut groups_manager,
                master_key_bytes,
                started,
                base,
                |operations, base, _| {
                    group_members_actions(
                        operations,
                        self_aci,
                        &candidates,
                        &update,
                        &server_public_params,
                        base,
                    )
                },
            )
            .await;
        match applied {
            Ok((context, change)) => {
                self.apply_own_group_change(&mut groups_manager, master_key_bytes, &change)
                    .await;
                return Ok(context);
            }
            Err(Error::EmptyGroupMembersUpdate) => {}
            Err(error) => return Err(error),
        }
        let revision = self.stored_group(master_key_bytes).await?.revision;
        Ok(GroupContextV2 {
            master_key: Some(master_key_bytes.to_vec()),
            revision: Some(revision),
            group_change: None,
        })
    }

    /// Leave a group, promoting `promote_to_admin` on the way out.
    ///
    /// Any member may leave; an invitee withdraws the invitation instead. The one
    /// rule is the clients', not the server's: the last administrator of a group
    /// that still has members must hand the role to someone first, or the group is
    /// left with nobody who can change it — `LastAdminMustPromote` says so.
    ///
    /// The group is not read back afterwards, since the server no longer answers
    /// this account for it; the stored copy is edited to say we are gone, and the
    /// storage-service record stays in the manifest until group records can be
    /// edited. The returned context is the caller's to send, as with `update_group`.
    ///
    /// `None` when there is nobody to tell: this account wasn't in the group, or it
    /// was invited by phone number. The members would learn from that one which
    /// account the number belongs to, so only our own devices are told, as on
    /// Signal-Desktop.
    pub async fn leave_group(
        &mut self,
        master_key_bytes: &GroupMasterKeyBytes,
        promote_to_admin: &[Aci],
    ) -> Result<Option<GroupContextV2>, Error<S::Error>> {
        let started = edit_time();
        let progress = self.state.queue_progress.clone();
        progress.until_read_for_edit().await?;
        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        let self_aci = self.state.data.service_ids.aci();
        let self_pni = self.state.data.service_ids.pni();
        let local = self.stored_group(master_key_bytes).await?;
        if local.needs_hydration {
            fetch_and_store_group(
                &self.store,
                &mut groups_manager,
                &progress,
                *master_key_bytes,
                Some(local),
                self_aci,
            )
            .await?;
        }
        let moving = progress.moving(master_key_bytes).await;
        let local = self.stored_group(master_key_bytes).await?;
        let invitation = local.own_invitation(self_aci, self_pni);
        if invitation.is_none() && !local.is_member(self_aci) {
            return Ok(None);
        }
        if invitation.is_none() && leave_orphans_the_group(&local, self_aci, promote_to_admin) {
            return Err(Error::LastAdminMustPromote);
        }

        let applied = self
            .apply_group_change(
                &mut groups_manager,
                master_key_bytes,
                started,
                GroupBase::stored(&local),
                |operations, base, _| {
                    leave_actions(
                        operations,
                        self_aci,
                        invitation,
                        promote_to_admin,
                        base.next_version(),
                    )
                },
            )
            .await;
        let context = match applied {
            Ok((context, _)) => Some(context),
            Err(Error::ServiceError(ServiceError::Unauthorized | ServiceError::NotFoundError))
                if matches!(
                    fetch_newest_group::<S::Error>(
                        &mut groups_manager,
                        *master_key_bytes,
                        None,
                        self_aci
                    )
                    .await?,
                    Newest::Refused(_)
                ) =>
            {
                debug!("already out of the group, unknown to our copy of it");
                None
            }
            Err(error) => return Err(error),
        };

        // Read again: a conflict brings the copy up.
        let mut left = self.stored_group(master_key_bytes).await?;
        match &context {
            Some(context) => left.mark_left(self_aci, promote_to_admin, context.revision),
            None => left.mark_denied(self_aci),
        }
        if let Some(invitation) = invitation {
            left.pending_members
                .retain(|pending| pending.service_id() != invitation);
        }
        save_left(&self.store, &progress, *master_key_bytes, left).await?;
        drop(moving);

        let Some(context) = context else {
            return Ok(None);
        };
        if matches!(invitation, Some(ServiceId::Pni(_))) {
            self.send_best_effort_sync(sent_group_change(context, started), "declined invitation")
                .await;
            return Ok(None);
        }
        Ok(Some(context))
    }

    /// Bring the stored group to its newest version, and say whether that changed it.
    ///
    /// Whoever asks to join can't tell the members, so nothing else brings their request:
    /// Signal's clients do this whenever a group is opened.
    pub async fn refresh_group(
        &self,
        master_key_bytes: &GroupMasterKeyBytes,
    ) -> Result<bool, Error<S::Error>> {
        let started = edit_time();
        let progress = self.state.queue_progress.clone();
        progress.until_read_for_edit().await?;
        let self_aci = self.state.data.service_ids.aci();
        let local = self.stored_group(master_key_bytes).await?;
        let waiting = local.is_requesting(self_aci);
        if !waiting && !local.is_active(self_aci) {
            return Ok(false);
        }
        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        let newest = fetch_newest_group::<S::Error>(
            &mut groups_manager,
            *master_key_bytes,
            Some(local),
            self_aci,
        )
        .await?;

        let _moving = progress.moving(master_key_bytes).await;
        let stored = self.stored_group(master_key_bytes).await?;
        let group = match newest {
            Newest::State(group) if stored.is_current_at(group.revision) => return Ok(false),
            Newest::State(group) if stored.is_member(self_aci) => {
                self.catch_up_group_for_edit(
                    &mut groups_manager,
                    master_key_bytes,
                    group.revision,
                    started,
                )
                .await?;
                return Ok(true);
            }
            Newest::State(group) => group,
            // The server shows a group to nobody who only asked to join it.
            Newest::Refused(_) if waiting => return Ok(false),
            Newest::Refused(Some(left)) => left,
            Newest::Refused(None) => return Ok(false),
        };
        save_newest(&self.store, &progress, *master_key_bytes, group).await?;
        Ok(true)
    }

    pub(super) async fn stored_group(
        &self,
        master_key_bytes: &GroupMasterKeyBytes,
    ) -> Result<Group, Error<S::Error>> {
        self.store
            .group(*master_key_bytes)
            .await?
            .ok_or(Error::UnknownGroup)
    }

    /// [`catch_up_for_edit`] with what this manager holds.
    async fn catch_up_group_for_edit(
        &self,
        groups_manager: &mut GroupsManager<GroupCredentials>,
        master_key_bytes: &GroupMasterKeyBytes,
        revision: u32,
        started: u64,
    ) -> Result<(), Error<S::Error>> {
        // First, so that nothing slow comes between showing what others changed and
        // storing the group.
        let mut websocket = self.identified_websocket(false).await?;
        catch_up_for_edit(
            &mut self.store.clone(),
            &mut websocket,
            groups_manager,
            &self.state.queue_progress,
            *master_key_bytes,
            revision,
            started,
            self.state.data.service_ids.aci(),
        )
        .await
    }

    async fn apply_own_group_change(
        &self,
        groups_manager: &mut GroupsManager<GroupCredentials>,
        master_key_bytes: &GroupMasterKeyBytes,
        change: &GroupChanges,
    ) {
        apply_own_change(
            &self.store,
            groups_manager,
            &self.state.queue_progress,
            *master_key_bytes,
            change,
            self.state.data.service_ids.aci(),
        )
        .await
    }

    /// Build a change against `base`, PATCH it, and rebuild it against
    /// the server's copy when another client got there first — a few times, then the
    /// conflict is the caller's. Each time, the stored group first catches up with that
    /// copy, so the change is always the next one for it. Returns the context carrying
    /// the signed change, and the change itself, for the caller to apply. The caller
    /// holds [`QueueProgress::moving`].
    ///
    /// The caller's groups manager is used throughout, so one change and what goes
    /// with it — an upload, the read-back — share one day's group credential.
    async fn apply_group_change(
        &self,
        groups_manager: &mut GroupsManager<GroupCredentials>,
        master_key_bytes: &GroupMasterKeyBytes,
        started: u64,
        mut base: GroupBase,
        mut build: impl FnMut(
            &GroupOperations,
            &GroupBase,
            &mut StdRng,
        ) -> Result<group_change::Actions, Error<S::Error>>,
    ) -> Result<(GroupContextV2, GroupChanges), Error<S::Error>> {
        // Seeded from the OS so the future stays `Send` — see `fetch_and_store_group`.
        let mut csprng = StdRng::from_os_rng();
        let operations = GroupOperations::new(GroupSecretParams::derive_from_master_key(
            GroupMasterKey::new(*master_key_bytes),
        ));

        let mut conflicts = 0;
        let (signed_change, applied_revision) = loop {
            let actions = build(&operations, &base, &mut csprng)?;
            match groups_manager
                .patch_group(&mut csprng, master_key_bytes, actions)
                .await
            {
                Ok(change) => break (change, base.next_version()),
                Err(ServiceError::GroupChangeConflict)
                    if conflicts < GROUP_UPDATE_CONFLICT_RETRIES =>
                {
                    conflicts += 1;
                    let server = fetch_group(groups_manager, &mut csprng, master_key_bytes).await?;
                    debug!(
                        from = base.revision,
                        to = server.version,
                        "the group moved under the change; rebuilding it"
                    );
                    self.catch_up_group_for_edit(
                        groups_manager,
                        master_key_bytes,
                        server.version,
                        started,
                    )
                    .await?;
                    base = GroupBase::server(&server);
                }
                Err(error) => return Err(error.into()),
            }
        };

        let context = group_context(master_key_bytes, applied_revision, &signed_change);
        // It has landed: failing now would invite making it again. Without it, our copy
        // follows the log instead.
        let change = operations
            .decrypt_group_change(signed_change)
            .unwrap_or_else(|error| {
                warn!(%error, "could not read the group change just made");
                GroupChanges {
                    group_id: [0; 32],
                    editor: self.state.data.service_ids.aci(),
                    version: applied_revision,
                    changes: vec![],
                    change_epoch: u32::MAX,
                }
            });
        Ok((context, change))
    }

    /// One member's credential, or `None` with a reason logged. Never fails the caller.
    async fn member_profile_key_credential(
        &mut self,
        service_id: ServiceId,
        server_public_params: &ServerPublicParams,
    ) -> Option<ExpiringProfileKeyCredential> {
        // Credentials are ACI-only, so a PNI-only contact can only ever be invited.
        let Some(aci) = service_id.aci() else {
            debug!(service_id = %service_id.service_id_string(), "no credential: PNI-only contact");
            return None;
        };
        let profile_key = match self.store.profile_key(&service_id).await {
            Ok(Some(key)) => key,
            Ok(None) => {
                debug!(service_id = %service_id.service_id_string(), "no credential: no profile key on file");
                return None;
            }
            Err(e) => {
                warn!(service_id = %service_id.service_id_string(), %e, "no credential: profile key lookup failed");
                return None;
            }
        };

        let mut csprng = StdRng::from_os_rng();
        let request =
            ProfileCredentialRequest::new(&mut csprng, server_public_params, aci, profile_key);

        let mut websocket = match self.unidentified_websocket().await {
            Ok(ws) => ws,
            Err(e) => {
                warn!(service_id = %service_id.service_id_string(), %e, "no credential: unidentified websocket unavailable");
                return None;
            }
        };
        let response = match websocket.retrieve_profile_key_credential(&request).await {
            Ok(response) => response,
            // 401/403 means our profile key is stale; 404 that the version is unknown.
            Err(e) => {
                warn!(service_id = %service_id.service_id_string(), %e, "no credential: fetch failed");
                return None;
            }
        };

        match request.receive(&response, SystemTime::now()) {
            Ok(credential) => Some(credential),
            Err(e) => {
                warn!(service_id = %service_id.service_id_string(), %e, "no credential: response did not verify");
                None
            }
        }
    }

    /// Rewrites our profile, then tells our other devices, as Signal-Desktop does:
    /// the name and avatar go to the account record, and a `FetchLatest` asks
    /// them to fetch the profile again.
    ///
    /// `edit` is the whole profile (see [`ProfileEdit`]). Sync the storage service
    /// first, so a profile key the primary rotated is adopted before this
    /// encrypts with it.
    ///
    /// Callers must hold the storage-service lock.
    pub async fn update_profile(&mut self, edit: ProfileEdit) -> Result<Profile, Error<S::Error>> {
        let aci = self.state.data.service_ids.aci();
        let profile_key = self.state.profile_key();
        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            self.identified_websocket(false).await?,
            Some(profile_key),
        );

        let ProfileEdit {
            name,
            about,
            about_emoji,
            avatar,
        } = edit;
        let mut new_avatar;
        let write = match &avatar {
            AvatarEdit::Keep => AvatarWrite::RetainAvatar,
            AvatarEdit::Remove => AvatarWrite::NoAvatar,
            AvatarEdit::Set(bytes) => {
                new_avatar = std::io::Cursor::new(bytes.as_slice());
                AvatarWrite::NewAvatar(&mut new_avatar)
            }
        };
        account_manager
            .upload_versioned_profile(aci, name, about, about_emoji, write, &mut rand::rng())
            .await?;

        // Read back what the server now holds, avatar path included. The
        // write has landed: a failure to cache it locally costs a download
        // later, not the write, so it must not stop the account record and
        // our other devices from hearing about it.
        let profile = account_manager.retrieve_profile(aci).await?;
        if let Err(e) = self
            .store
            .save_profile(aci.into(), profile_key, profile.clone())
            .await
        {
            warn!(%e, "profile written but caching it locally failed");
        }
        if let (AvatarEdit::Set(bytes), Some(url)) = (&avatar, profile.avatar.as_deref()) {
            if let Err(e) = self
                .store
                .save_profile_avatar(aci.into(), profile_key, bytes, url)
                .await
            {
                warn!(%e, "avatar uploaded but caching it locally failed");
            }
        }

        if let Err(e) = self.publish_account_profile(&profile).await {
            warn!(%e, "profile written but publishing it to the account record failed");
        }
        self.notify_fetch_latest(sync_message::fetch_latest::Type::LocalProfile)
            .await;
        Ok(profile)
    }

    /// The photo of a group, fetching the group first if it isn't stored at the version
    /// the context names. Until the messages that arrived offline are read, that is
    /// [`Error::QueueNotRead`] instead: the group's newest state would be ahead of them.
    pub async fn retrieve_group_avatar(
        &mut self,
        context: GroupContextV2,
    ) -> Result<Option<AvatarBytes>, Error<S::Error>> {
        let master_key_bytes: GroupMasterKeyBytes = context
            .master_key()
            .try_into()
            .expect("Master key bytes to be of size 32.");

        // A groups manager costs a configuration parse and a websocket handle, and
        // a cached avatar needs neither: build one only for a fetch or a download.
        let mut gm = None;
        let local = load_group(&self.store, master_key_bytes).await;
        let group = if local
            .as_ref()
            .is_some_and(|group| group.is_current_at(context.revision()))
        {
            local
        } else if self.state.queue_progress.is_reading() {
            return Err(Error::QueueNotRead);
        } else {
            let gm = gm.insert(Box::pin(self.groups_manager()).await?);
            refresh_group(
                &self.store,
                gm,
                &self.state.queue_progress,
                master_key_bytes,
                local,
                self.state.data.service_ids.aci(),
            )
            .await?
        };
        let Some(group) = group else {
            return Ok(None);
        };

        // Empty path means no avatar was set.
        let Some(avatar_url) = group.avatar.as_deref().filter(|s| !s.is_empty()) else {
            return Ok(None);
        };

        // Signal-Desktop compares `avatar.url`: the URL is the avatar's version.
        if let Some((_, cached)) = self
            .store
            .group_avatar(master_key_bytes)
            .await
            .ok()
            .flatten()
            .filter(|(url, _)| url.as_deref() == Some(avatar_url))
        {
            return Ok(Some(cached));
        }

        let mut gm = match gm {
            Some(gm) => gm,
            None => Box::pin(self.groups_manager()).await?,
        };
        let avatar = gm
            .retrieve_avatar(
                avatar_url,
                GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master_key_bytes)),
            )
            .await?;
        if let Some(avatar) = &avatar {
            let _ = self
                .store
                .save_group_avatar(master_key_bytes, avatar, avatar_url)
                .await;
        }
        Ok(avatar)
    }

    pub async fn retrieve_profile_avatar_by_uuid(
        &mut self,
        uuid: Uuid,
        profile_key: ProfileKey,
    ) -> Result<Option<AvatarBytes>, Error<S::Error>> {
        // Always fetch a fresh profile from the network to get the current avatar URL.
        // The server-side URL acts as the version identifier — if it changed, the
        // avatar changed. Mirrors Signal Desktop's existingProfileAvatar.url === avatarUrl check.
        let profile = self.retrieve_profile_by_uuid(uuid, profile_key).await?;
        self.retrieve_avatar_for_profile(uuid, profile_key, &profile)
            .await
    }

    /// The avatar of a profile the caller already fetched: the cached bytes if
    /// they were cached under the profile's avatar URL, otherwise downloaded,
    /// decrypted and cached now. `None` when the profile has no avatar.
    pub async fn retrieve_avatar_for_profile(
        &mut self,
        uuid: Uuid,
        profile_key: ProfileKey,
        profile: &Profile,
    ) -> Result<Option<AvatarBytes>, Error<S::Error>> {
        let Some(avatar_url) = profile.avatar.as_deref() else {
            return Ok(None);
        };

        // Return cached bytes if the URL matches — no re-download needed.
        if let Ok(Some((cached_url, cached_bytes))) =
            self.store.profile_avatar(uuid, profile_key).await
        {
            if cached_url.as_deref() == Some(avatar_url) {
                return Ok(Some(cached_bytes));
            }
        }

        // URL changed or no cache — download, decrypt, save, and return.
        self.download_profile_avatar(uuid, profile_key, avatar_url)
            .await
            .map(Some)
    }

    /// Downloads the avatar at `avatar_url`, decrypts it with `profile_key` and
    /// caches it for `uuid` under that URL.
    async fn download_profile_avatar(
        &mut self,
        uuid: Uuid,
        profile_key: ProfileKey,
        avatar_url: &str,
    ) -> Result<AvatarBytes, Error<S::Error>> {
        let mut websocket = self.unidentified_websocket().await?;
        let mut avatar_stream = websocket.retrieve_profile_avatar(avatar_url).await?;
        let mut contents = Vec::new();
        avatar_stream.read_to_end(&mut contents).await?;

        let cipher = ProfileCipher::new(profile_key);
        let avatar = cipher.decrypt_avatar(&contents)?;
        let _ = self
            .store
            .save_profile_avatar(uuid, profile_key, &avatar, avatar_url)
            .await;
        Ok(avatar)
    }

    pub(super) async fn groups_manager(
        &self,
    ) -> Result<GroupsManager<GroupCredentials>, Error<S::Error>> {
        Box::pin(self.groups_manager_with(GroupCredentials::default())).await
    }

    async fn groups_manager_with<C: CredentialsCache>(
        &self,
        credentials: C,
    ) -> Result<GroupsManager<C>, Error<S::Error>> {
        let service_configuration = self.state.service_configuration();
        let server_public_params = service_configuration.zkgroup_server_public_params;

        let groups_manager = GroupsManager::new(
            self.state.data.service_ids.clone(),
            self.identified_push_service(),
            self.unidentified_websocket().await?,
            credentials,
            server_public_params,
        );

        Ok(groups_manager)
    }

    /// Starts receiving and storing messages.
    ///
    /// As a client, it is heavily recommended to process incoming messages and wait for the `Received::QueueEmpty` messages
    /// until giving the ability for users to send messages. That way, all possible updates (sessions, profile keys, sender keys)
    /// are processed _before_ trying to encrypt and send messages, which might get rejected by recipients otherwise.
    ///
    /// Returns a [futures::Stream] of messages to consume. Messages will also be stored by the implementation of the [Store].
    ///
    /// Must be called inside a [tokio::task::LocalSet] that keeps running while the stream is
    /// consumed: it spawns a local task that registers this device and refreshes the pre-keys, and
    /// cancels it when the stream ends or is dropped.
    pub async fn receive_messages(
        &mut self,
    ) -> Result<impl Stream<Item = Received>, Error<S::Error>> {
        struct StreamState<Receiver, Store, AciStore, PniStore> {
            store: Store,
            identified_websocket: SignalWebSocket<websocket::Identified>,
            unidentified_websocket: SignalWebSocket<websocket::Unidentified>,
            encrypted_messages: Receiver,
            service_cipher_aci: ServiceCipher<AciStore>,
            service_cipher_pni: ServiceCipher<PniStore>,
            groups_manager: GroupsManager<GroupCredentials>,
            queue_progress: QueueProgress,
            service_ids: ServiceIds,
            message_sender: MessageSender<AciStore>,
            master_key: Option<MasterKey>,
            account_entropy_pool: Option<AccountEntropyPool>,
            registration_type: RegistrationType,
            /// Read and saved, and still to be yielded.
            pending: VecDeque<Received>,
            _refresh_registration: future::RemoteHandle<()>,
        }

        // Before connecting, so that nothing refreshes groups in the meantime.
        self.state.queue_progress.reading();

        let identified_push_service = self.identified_push_service();
        // NB: here, we initialise a *fresh* Signal websocket, which means any other use of the previous one will go into nirvana
        let identified_websocket = self.identified_websocket(true).await?;

        let mut account_manager = AccountManager::new(
            identified_push_service.clone(),
            identified_websocket.clone(),
            None,
        );

        let store_inner = self.store.clone();
        let registration_data_inner = self.registration_data().clone();
        let registration_type = self.registration_type();

        // Registers this device and refreshes the pre-keys on every connect, as a local
        // task of its own. It is spawned only once the stream is built, so a failed or cancelled
        // `receive_messages` never starts it, and the stream state holds its handle, so it is
        // cancelled when the stream ends or is dropped.
        //
        // It must not be polled from inside the stream, as it was when it was the stream's
        // `take_until` stop future. It reads the store, and a store behind a fair async lock (a
        // tokio Mutex) hands the lock to the oldest waiter on release. When the refresh queued
        // behind a store user on another thread, the lock went to the refresh, which only took it
        // the next time the stream was polled. If the stream yielded an item in the same poll, the
        // consumer asked the store for that item on the same task and never polled the stream
        // again: the receive loop and every other store user waited for ever.
        let (refresh_registration, refresh_registration_handle) = async move {
            if let Err(error) = register_device(
                &mut account_manager,
                &store_inner,
                &registration_data_inner,
                registration_type,
            )
            .await
            {
                error!(%error, "failed to register this device with the server, this is problematic and should never happen!");
            }

            if let Err(error) = register_pre_keys(&store_inner, &mut account_manager).await {
                error!(%error, "failed to register pre-keys, this is problematic and should never happen!");
            }
        }
        .in_current_span()
        .remote_handle();

        let encrypted_messages = MessagePipe::from_socket(identified_websocket.clone());

        let init = StreamState {
            store: self.store.clone(),
            identified_websocket,
            unidentified_websocket: self.unidentified_websocket().await?,
            encrypted_messages: Box::pin(encrypted_messages.stream()),
            service_cipher_aci: self.new_service_cipher_aci(),
            service_cipher_pni: self.new_service_cipher_pni(),
            groups_manager: Box::pin(self.groups_manager()).await?,
            queue_progress: self.state.queue_progress.clone(),
            service_ids: self.state.data.service_ids.clone(),
            message_sender: self.new_message_sender().await?,
            master_key: self.master_key().await?,
            account_entropy_pool: self.account_entropy_pool().await?,
            registration_type: self.registration_type(),
            pending: VecDeque::new(),
            _refresh_registration: refresh_registration_handle,
        };

        tokio::task::spawn_local(refresh_registration);

        debug!("starting to consume incoming message stream");

        let incoming_messages_stream = futures::stream::unfold(init, |mut state| {
            async move {
                loop {
                    if let Some(received) = state.pending.pop_front() {
                        return Some((received, state));
                    }
                    let incoming = tokio::select! {
                        found = state.queue_progress.next_found() => {
                            state.pending.push_back(Received::Content(Box::new(found)));
                            continue;
                        }
                        incoming = state.encrypted_messages.next() => incoming,
                    };
                    match incoming {
                        Some(Ok(Incoming::Envelope {
                            envelope,
                            server_delivered_timestamp,
                        })) => {
                            state.queue_progress.message_read();
                            let failed_timestamp = envelope.client_timestamp();
                            let opened = {
                                // the permit is released at the end of the block (impl Drop)
                                match envelope.parse_destination_service_id() {
                                    None => {
                                        warn!("Message has no destination service ID, dropping.");
                                        continue;
                                    }
                                    Some(ServiceId::Aci(_)) => {
                                        state
                                            .service_cipher_aci
                                            .open_envelope(
                                                &envelope,
                                                server_delivered_timestamp,
                                                &mut rand::rng(),
                                            )
                                            .await
                                    }
                                    Some(ServiceId::Pni(pni)) => {
                                        if pni == state.service_ids.pni()
                                            && envelope.parse_source_service_id().is_none()
                                        {
                                            warn!("Got a sealed sender message to our PNI? Invalid message, ignoring.");
                                            continue;
                                        }
                                        state
                                            .service_cipher_pni
                                            .open_envelope(
                                                &envelope,
                                                server_delivered_timestamp,
                                                &mut rng(),
                                            )
                                            .await
                                    }
                                }
                            };
                            match opened {
                                Ok(Some(mut content)) => {
                                    // First, so nothing below takes a forged change for real.
                                    let group_change = take_signed_change(
                                        state.groups_manager.server_public_params(),
                                        &mut content.body,
                                    );

                                    // Before anything is saved, yielded or acknowledged, so a
                                    // blocked contact gets no delivery receipt and the client
                                    // never shows, counts or downloads what they sent.
                                    match is_blocked_content(&state.store, &content).await {
                                        Ok(true) => {
                                            debug!(
                                                sender = %content.metadata.sender.service_id_string(),
                                                timestamp = content.metadata.client_timestamp.timestamp_millis(),
                                                "dropping a message from a blocked contact or in a blocked group"
                                            );
                                            continue;
                                        }
                                        Ok(false) => {}
                                        // Dropping is permanent, so a store we cannot read must not
                                        // lose a message: process it as if nothing were blocked.
                                        Err(error) => {
                                            warn!(%error, "could not read blocked state; processing the message")
                                        }
                                    }

                                    if let ContentBody::DecryptionErrorMessage(e) = &content.body {
                                        error!(
                                            error = ?e,
                                            "a peer could not decrypt a message we sent"
                                        );
                                        return Some((
                                            Received::PeerDecryptionError {
                                                sender: content.metadata.sender,
                                            },
                                            state,
                                        ));
                                    }

                                    if let Some(changes) = apply_chat_response(
                                        &mut state.store,
                                        &state.queue_progress,
                                        &content,
                                        state.service_ids.aci(),
                                    )
                                    .await
                                    {
                                        let ChatChanges { notices, groups } = changes;
                                        if notices.is_empty() && groups.is_empty() {
                                            continue;
                                        }
                                        let at = content.metadata.client_timestamp;
                                        return Some((
                                            Received::ChatNotices {
                                                at,
                                                notices,
                                                groups,
                                            },
                                            state,
                                        ));
                                    }

                                    if let ContentBody::SynchronizeMessage(SyncMessage {
                                        content: Some(SyncContent::Request(request)),
                                        ..
                                    }) = &content.body
                                    {
                                        use libsignal_service::content::sync_message::request::Type as RequestType;

                                        match request.r#type() {
                                            // Only the primary answers sync requests, as
                                            // Signal-Android and Signal-Desktop do. The
                                            // requester replaces its contacts, blocked list or
                                            // keys with the answer, and a linked device holds
                                            // only what the storage service and the primary
                                            // gave it.
                                            t if state.registration_type
                                                != RegistrationType::Primary =>
                                            {
                                                debug!(type = ?t, "ignoring sync request: only the primary device answers it");
                                            }
                                            RequestType::Contacts => {
                                                let contacts = state
                                                    .store
                                                    .contacts()
                                                    .await
                                                    .map(|i| {
                                                        i.collect::<Result<Vec<_>, _>>()
                                                            .unwrap_or_default()
                                                    })
                                                    .unwrap_or_default();

                                                let mut message_sender =
                                                    state.message_sender.clone();
                                                let aci = state.service_ids.aci();
                                                tokio::task::spawn_local(async move {
                                                    let result = message_sender
                                                    .send_contact_details(
                                                        &ServiceId::Aci(aci),
                                                        None,
                                                        contacts.into_iter().map(|c| libsignal_service::sender::ContactDetails {
                                                            number: c.phone_number.map(|p| p.to_string()),
                                                            aci: Some(c.uuid.to_string()),
                                                            aci_binary: Some(c.uuid.into_bytes().into()),
                                                            name: Some(c.name),
                                                            // send_contact_details doesn't write avatar data yet.
                                                            avatar: None,
                                                            expire_timer: Some(c.expire_timer),
                                                            expire_timer_version: Some(c.expire_timer_version),
                                                            inbox_position: None,
                                                        }),
                                                        false,
                                                        true,
                                                    )
                                                    .await;

                                                    if let Err(error) = result {
                                                        warn!(%error, "Error sending contact details to other devices");
                                                    }
                                                });
                                            }
                                            RequestType::Keys => {
                                                let mut message_sender =
                                                    state.message_sender.clone();
                                                let account_entropy_pool = state
                                                    .account_entropy_pool
                                                    .as_ref()
                                                    .map(|aep| aep.to_string());
                                                tokio::task::spawn_local(async move {
                                                    let result = message_sender.send_sync_message(SyncMessage {
                                                        content: Some(SyncContent::Keys(libsignal_service::content::sync_message::Keys {
                                                            account_entropy_pool,
                                                            media_root_backup_key: None,
                                                        })),
                                                        ..SyncMessage::with_padding(&mut rand::rng())
                                                    }).await;

                                                    if let Err(error) = result {
                                                        warn!(%error, "Error sending keys to other devices");
                                                    }
                                                });
                                            }
                                            RequestType::Blocked => {
                                                match blocked_list(&state.store).await {
                                                    Ok(blocked) => {
                                                        let mut message_sender =
                                                            state.message_sender.clone();
                                                        tokio::task::spawn_local(async move {
                                                            let result = message_sender
                                                                .send_sync_message(blocked)
                                                                .await;

                                                            if let Err(error) = result {
                                                                warn!(%error, "Error sending the blocked list to other devices");
                                                            }
                                                        });
                                                    }
                                                    Err(error) => {
                                                        warn!(%error, "could not read the blocked list; not answering the request");
                                                    }
                                                }
                                            }
                                            t => {
                                                info!(type = ?t, "Got sync request of currently unhandled type")
                                            }
                                        }
                                    }

                                    // contacts synchronization sent from the primary device (happens after linking, or on demand)
                                    if let ContentBody::SynchronizeMessage(SyncMessage {
                                        content: Some(SyncContent::Contacts(contacts)),
                                        ..
                                    }) = &content.body
                                    {
                                        debug!(
                                            "received contacts sync: blob={}, complete={:?}",
                                            contacts.blob.is_some(),
                                            contacts.complete
                                        );
                                        // Contacts come from the storage service, which carries
                                        // fields the blob lacks (profile key, blocked, accepted
                                        // message requests, system names); saving the blob's
                                        // entries over those would erase them. Nothing is saved,
                                        // so `saved` is `None`: clients must not prune on it.
                                        return Some((
                                            Received::Contacts {
                                                complete: contacts.complete(),
                                                saved: None,
                                            },
                                            state,
                                        ));
                                    }

                                    // sticker pack operations
                                    if let ContentBody::SynchronizeMessage(SyncMessage {
                                        sticker_pack_operation,
                                        ..
                                    }) = &content.body
                                    {
                                        for operation in sticker_pack_operation {
                                            match operation.r#type() {
                                                sticker_pack_operation::Type::Install => {
                                                    // the primary resends every installed pack on
                                                    // a configuration request
                                                    match state
                                                        .store
                                                        .has_sticker_pack(operation.pack_id())
                                                        .await
                                                    {
                                                        Ok(true) => {
                                                            debug!(
                                                                "sticker pack already installed"
                                                            );
                                                            continue;
                                                        }
                                                        Ok(false) => {}
                                                        Err(error) => warn!(
                                                            %error,
                                                            "failed to look up sticker pack, downloading it"
                                                        ),
                                                    }
                                                    let store = state.store.clone();
                                                    let unidentified_websocket =
                                                        state.unidentified_websocket.clone();
                                                    let operation = operation.clone();

                                                    // download stickers in the background
                                                    tokio::spawn(async move {
                                                        match download_sticker_pack(
                                                            store,
                                                            unidentified_websocket,
                                                            &operation,
                                                        )
                                                        .await
                                                        {
                                                            Ok(sticker_pack) => {
                                                                debug!(
                                                                "downloaded sticker pack: {} made by {}",
                                                                sticker_pack.manifest.title,
                                                                sticker_pack.manifest.author
                                                            );
                                                            }
                                                            Err(error) => error!(
                                                                %error,
                                                                "failed to download sticker pack"
                                                            ),
                                                        }
                                                    });
                                                }
                                                sticker_pack_operation::Type::Remove => match state
                                                    .store
                                                    .remove_sticker_pack(operation.pack_id())
                                                    .await
                                                {
                                                    Ok(was_present) => {
                                                        debug!(was_present, "removed stick pack")
                                                    }
                                                    Err(error) => {
                                                        error!(
                                                            %error,
                                                            "failed to remove sticker pack"
                                                        )
                                                    }
                                                },
                                            }
                                        }
                                    }

                                    // key synchronization sent from the primary device
                                    if let ContentBody::SynchronizeMessage(SyncMessage {
                                        content: Some(SyncContent::Keys(keys)),
                                        ..
                                    }) = &content.body
                                    {
                                        debug!("received key sync message");
                                        if state.registration_type == RegistrationType::Primary {
                                            warn!("received a key sync message as a primary device; ignoring")
                                        } else {
                                            match keys
                                                .account_entropy_pool
                                                .as_ref()
                                                .map(|s| AccountEntropyPool::from_str(s))
                                            {
                                                Some(Ok(aep)) => {
                                                    if let Err(error) = state
                                                        .store
                                                        .store_account_entropy_pool(Some(&aep))
                                                        .await
                                                    {
                                                        error!(%error, "failed to store account entropy pool");
                                                    }
                                                    state.account_entropy_pool = Some(aep);
                                                }
                                                Some(Err(error)) => {
                                                    warn!(%error, "cannot convert account entropy pool from string")
                                                }
                                                None => {}
                                            }
                                            // The keys sync no longer carries a master key of
                                            // its own, so it is derived from the pool.
                                            if let Some(aep) = state.account_entropy_pool.as_ref() {
                                                let master = MasterKey::from_slice(
                                                    aep.derive_svr_key().as_slice(),
                                                )
                                                .expect(
                                                    "svr key derived from account entropy pool to be a master key",
                                                );
                                                if let Err(error) = state
                                                    .store
                                                    .store_master_key(Some(&master))
                                                    .await
                                                {
                                                    error!(%error, "failed to store master key");
                                                }
                                                state.master_key = Some(master);
                                            } else {
                                                trace!("no account entropy pool; master key stays unset");
                                            }
                                        }
                                    }

                                    // NB: `FetchLatest { StorageManifest }` is intentionally NOT
                                    // handled here. It is delivered to the app as
                                    // `Received::Content`; the client drives the storage sync +
                                    // its own UI refresh (keeps storage-service orchestration in
                                    // the client layer, matching Signal Desktop).

                                    // After the message's own group update, so a member it
                                    // makes an admin counts as one, and before it is saved or
                                    // yielded, so the client never shows it or sends a
                                    // delivery receipt for it.
                                    let GroupUpdated {
                                        group,
                                        missed,
                                        nothing_new,
                                    } = update_group_of(
                                        &state.store,
                                        &mut state.groups_manager,
                                        &state.queue_progress,
                                        &content,
                                        group_change.as_ref(),
                                        state.service_ids.aci(),
                                    )
                                    .await;
                                    // Saved in order, ahead of the message that led to them.
                                    for change in missed {
                                        if let Err(error) = save_message(
                                            &mut state.store,
                                            &mut state.identified_websocket,
                                            change.clone(),
                                            None,
                                        )
                                        .await
                                        {
                                            error!(%error, "error saving a missed group change");
                                        }
                                        state
                                            .pending
                                            .push_back(Received::Content(Box::new(change)));
                                    }
                                    if nothing_new {
                                        debug!("skipping a group change that is shown already");
                                        continue;
                                    }
                                    if group.as_ref().is_some_and(|group| {
                                        ignores_non_member(
                                            &content.body,
                                            group,
                                            &content.metadata.sender,
                                            state.service_ids.aci(),
                                        )
                                    }) {
                                        info!(
                                            sender = %content.metadata.sender.service_id_string(),
                                            timestamp = content.metadata.client_timestamp.timestamp_millis(),
                                            "dropping a message to a group that its sender or this account isn't in"
                                        );
                                        continue;
                                    }
                                    if group.is_some_and(|group| {
                                        ignores_announcement_only(
                                            &content.body,
                                            &group,
                                            &content.metadata.sender,
                                        )
                                    }) {
                                        debug!(
                                            sender = %content.metadata.sender.service_id_string(),
                                            timestamp = content.metadata.client_timestamp.timestamp_millis(),
                                            "dropping what a member who isn't an admin sent to an announcement-only group"
                                        );
                                        continue;
                                    }

                                    if let Err(error) = save_pni_identities(
                                        &mut state.store.aci_protocol_store(),
                                        &content.body,
                                    )
                                    .await
                                    {
                                        error!(%error, "error saving the identity key of a PNI");
                                    }

                                    if let Err(error) = save_message(
                                        &mut state.store,
                                        &mut state.identified_websocket,
                                        content.clone(),
                                        None,
                                    )
                                    .await
                                    {
                                        error!(%error, "error saving message to store");
                                    }

                                    state
                                        .pending
                                        .push_back(Received::Content(Box::new(content)));
                                    continue;
                                }
                                Ok(None) => {
                                    debug!("empty envelope, message will be skipped!")
                                }
                                Err(error) => {
                                    error!(%error, "error opening envelope, message will be skipped!");

                                    let retry = match error {
                                        libsignal_service::prelude::ServiceError::SealedSenderDecryptionError(
                                            libsignal_service::cipher::SealedSenderDecryptionError {
                                                sender: Some(address),
                                                original,
                                                ..
                                            },
                                        ) => ServiceId::parse_from_service_id_string(address.name())
                                            .map(|sender| RetryContext {
                                                sender,
                                                sender_device: address.device_id(),
                                                original,
                                            }),
                                        _ => session_retry_context(&envelope),
                                    };

                                    if let Some(RetryContext {
                                        sender,
                                        sender_device,
                                        original,
                                    }) = retry
                                    {
                                        // A retry request would ask a blocked contact to send the
                                        // message again, as Desktop's "Error from blocked sender;
                                        // no further processing" avoids. Unreadable state asks anyway.
                                        let blocked = is_blocked_sender(&state.store, &sender)
                                            .await
                                            .unwrap_or_else(|error| {
                                                warn!(%error, "could not read blocked state; asking for a resend");
                                                false
                                            });
                                        if blocked {
                                            debug!(
                                                sender = %sender.service_id_string(),
                                                "not asking a blocked contact to resend a message we could not decrypt"
                                            );
                                            continue;
                                        }
                                        return Some((
                                            Received::DecryptionError {
                                                sender,
                                                sender_device,
                                                timestamp: failed_timestamp,
                                                original,
                                            },
                                            state,
                                        ));
                                    }
                                }
                            }
                        }
                        Some(Ok(Incoming::QueueEmpty)) => {
                            debug!("got empty queue");
                            state.queue_progress.read();
                            if state.account_entropy_pool.is_none() {
                                debug!("device does not have the needed keys; requesting from primary device");

                                let mut message_sender = state.message_sender.clone();
                                tokio::task::spawn_local(async move {
                                    let result = message_sender
                                        .send_sync_message(SyncMessage {
                                            content: Some(SyncContent::Request(
                                                sync_message::Request {
                                                    r#type: Some(
                                                        sync_message::request::Type::Keys.into(),
                                                    ),
                                                },
                                            )),
                                            ..SyncMessage::with_padding(&mut rand::rng())
                                        })
                                        .await;

                                    if let Err(error) = result {
                                        warn!(%error, "Error requesting keys from primary device");
                                    }
                                });
                            }
                            return Some((Received::QueueEmpty, state));
                        }
                        Some(Ok(Incoming::Disconnected(reason))) => {
                            state.queue_progress.reading();
                            return Some((Received::Disconnected(reason), state));
                        }
                        Some(Err(error)) => {
                            error!(%error, "unexpected error in message receiving loop")
                        }
                        None => return None,
                    }
                }
            }
        });

        Ok(Box::pin(incoming_messages_stream.fuse()))
    }

    /// Uses Signal's SGX contact discovery service to resolve a phone number to its matching account identity
    #[cfg(feature = "cdsi")]
    pub async fn discover_contacts_by_phone_number<P: TryIntoE164>(
        &mut self,
        phone_numbers: impl IntoIterator<Item = P>,
    ) -> Result<Vec<(PhoneNumber, Option<ServiceId>)>, Error<S::Error>> {
        use libsignal_service::websocket::directory::LookupRequest;

        let mut ws = self.identified_websocket(false).await?;

        let lookup_request = LookupRequest {
            new_e164s: phone_numbers
                .into_iter()
                .filter_map(|p| p.try_into_e164().ok())
                .collect(),
            ..Default::default()
        };

        Ok(ws
            .discover_contacts(lookup_request)
            .await?
            .into_iter()
            .map(|(e164, service_id)| {
                use libsignal_service::utils::phonenumber_from_signal;
                (phonenumber_from_signal(&e164), service_id)
            })
            .collect())
    }

    /// Resolves a username (which has a text part and an additional random number) to its account identity
    /// for sending messages.
    pub async fn lookup_username(
        &mut self,
        username: &str,
    ) -> Result<Option<Aci>, Error<S::Error>> {
        let username = Username::new(username)?;
        let mut ws = self.unidentified_websocket().await?;
        let resolved_username = ws.look_up_username(&username).await?;
        Ok(resolved_username)
    }

    /// Ask a peer to repair what broke and resend a message we could not decrypt.
    ///
    /// One call for both failures: `original_type` tells libsignal whether to
    /// attach a ratchet key (1:1, so the peer archives that session) or not
    /// (sender key, so the peer redistributes it). Goes out as an unencrypted
    /// `PlaintextContent` envelope, which is both a necessity for the 1:1 case
    /// and a compatibility requirement for the sender-key one — see
    /// [`MessageSender::send_decryption_error_message`].
    pub async fn send_retry_receipt(
        &mut self,
        recipient: ServiceId,
        original_type: CiphertextMessageType,
        original_ciphertext: &[u8],
        failed_timestamp: u64,
        failed_device: DeviceId,
    ) -> Result<(), Error<S::Error>> {
        let mut sender = self.new_message_sender().await?;

        sender
            .send_decryption_error_message(
                &recipient,
                original_type,
                original_ciphertext,
                failed_timestamp,
                failed_device,
            )
            .await?;

        Ok(())
    }

    /// Sends a messages to the provided [ServiceId].
    /// The timestamp should be set to now and is used by Signal mobile apps
    /// to order messages later, and apply reactions.
    ///
    /// This method will automatically update the [DataMessage::expire_timer] if it is set to
    /// [None] such that the chat will keep the current expire timer. If the expire timer is set,
    /// it will be used as is, and the expire timer version will be incremented. It will also
    /// potentially attach link previews. The actually sent message is returned.
    pub async fn send_message(
        &mut self,
        recipient: impl Into<ServiceId>,
        message: impl Into<ContentBody>,
        timestamp: u64,
    ) -> Result<Content, Error<S::Error>> {
        let mut sender = self.new_message_sender().await?;
        let recipient = recipient.into();

        let online_only = false;
        // TODO: Populate this flag based on the recipient information
        //
        // Issue <https://github.com/whisperfish/presage/issues/252>
        let include_pni_signature = false;
        let thread = Thread::Contact(recipient);
        let mut content_body: ContentBody = message.into();

        self.restore_thread_timer(&thread, &mut content_body).await;

        let sender_certificate = self.sender_certificate().await?;
        let unidentified_access = self
            .store
            .profile_key(&recipient)
            .await?
            .map(|profile_key| UnidentifiedAccess {
                key: profile_key.derive_access_key().to_vec(),
                certificate: sender_certificate.clone(),
            });

        // we need to put our profile key in DataMessage
        if let ContentBody::DataMessage(message) = &mut content_body {
            message
                .profile_key
                .get_or_insert(self.state.profile_key().get_bytes().to_vec());
            message.required_protocol_version.get_or_insert(0);
        }

        let full_body = self
            .attach_long_text(&mut sender, &mut content_body)
            .await?;
        ensure_data_message_timestamp(&mut content_body, timestamp);

        let urgent = content_body.is_urgent();
        sender
            .send_message(
                &recipient,
                unidentified_access.as_ref(),
                content_body.clone(),
                timestamp,
                include_pni_signature,
                online_only,
                urgent,
            )
            .await?;

        // save the message
        if let (Some(body), Some(data_message)) = (full_body, data_message_mut(&mut content_body)) {
            data_message.body = Some(body);
        }

        let content = Content {
            metadata: Metadata {
                sender: self.state.data.service_ids.aci().into(),
                sender_device: self.state.device_id(),
                destination: recipient,
                server_guid: None,
                client_timestamp: chrono::Utc.timestamp_millis_opt(timestamp as i64).unwrap(),
                // Note: Currently no way to get the timestamp the server received the message; just use our timestamp as a fallback.
                server_timestamp: chrono::Utc.timestamp_millis_opt(timestamp as i64).unwrap(),
                server_delivered_timestamp: None,
                urgent,
                needs_receipt: false,
                unidentified_sender: false,
                was_plaintext: false,
                report_spam_token: None,
                pni_verified: None,
            },
            body: content_body,
        };

        let mut identified_websocket = self.identified_websocket(false).await?;
        save_message(
            &mut self.store,
            &mut identified_websocket,
            content.clone(),
            Some(thread),
        )
        .await?;

        Ok(content)
    }

    /// Block or unblock a recipient.
    ///
    /// As on Signal-Desktop, blocking also stops sharing our profile with them
    /// and unblocking accepts the chat, which shares it again.
    ///
    /// Persists the change locally and marks the contact as owing the storage
    /// service a write. A recipient not yet in the contact list is stored as a
    /// minimal record so the block still takes effect.
    ///
    /// Our other devices are told with a `MessageRequestResponse` about this one
    /// chat, never with a `Blocked` list. That list replaces the receiver's whole
    /// one, and Signal-Android ignores the GV2 ids in it, so even a complete list
    /// unblocks every blocked group on an Android phone.
    ///
    /// Deliberately touches no manifest. Publishing is
    /// [`push_pending_contact_records`](Self::push_pending_contact_records),
    /// driven by whoever owns storage-service serialisation, so a block takes
    /// effect immediately and offline instead of waiting on a network write.
    ///
    /// The local write and the mark are one step for the same reason Android
    /// rotates a recipient's storage id inside the same database write as the
    /// block: a change and the record that it is owed must not be able to
    /// disagree. If they did, a sync could revert the flag while nothing said a
    /// publish was outstanding.
    pub async fn set_blocked(
        &mut self,
        service_id: ServiceId,
        blocked: bool,
    ) -> Result<(), Error<S::Error>> {
        self.respond_to_chat(service_id, block_response(blocked))
            .await
    }

    /// Block or unblock a group, with the same effects as
    /// [`set_blocked`](Self::set_blocked). Published by
    /// [`push_pending_group_records`](Self::push_pending_group_records).
    ///
    /// The official clients also leave a group they block; that is
    /// [`leave_group`](Self::leave_group), the caller's to run. After an unblock,
    /// [`hydrate_groups`](Self::hydrate_groups) brings the group up to date.
    pub async fn set_group_blocked(
        &mut self,
        master_key: GroupMasterKeyBytes,
        blocked: bool,
    ) -> Result<(), Error<S::Error>> {
        let response = block_response(blocked);
        self.edit_group_for_publish(master_key, |group| {
            let (next, _) = respond(Standing::of_group(group), response, false);
            next.apply_to_group(group);
        })
        .await?;
        self.sync_chat_response(&Thread::Group(master_key), response)
            .await;
        Ok(())
    }

    async fn respond_to_chat(
        &mut self,
        service_id: ServiceId,
        response: MessageRequestResponseType,
    ) -> Result<(), Error<S::Error>> {
        self.edit_contact_for_publish(&service_id, |contact| {
            let (next, _) = respond(Standing::of(contact), response, false);
            next.apply_to(contact);
        })
        .await?;
        self.sync_chat_response(&Thread::Contact(service_id), response)
            .await;
        Ok(())
    }

    /// The message names a contact by ACI, so nothing is sent for a PNI.
    async fn sync_chat_response(&mut self, thread: &Thread, response: MessageRequestResponseType) {
        let message = match thread {
            Thread::Contact(ServiceId::Aci(aci)) => message_request_response(*aci, response),
            Thread::Contact(ServiceId::Pni(_)) => return,
            Thread::Group(master_key) => group_request_response(*master_key, response),
        };
        self.send_best_effort_sync(message, response).await;
    }

    /// Set a chat's mute expiry (ms since epoch; `0` unmutes, `i64::MAX` is
    /// "muted always").
    ///
    /// Same shape as [`set_blocked`](Self::set_blocked) — the local write and
    /// the storage-sync mark are one step, publishing is
    /// [`push_pending_contact_records`](Self::push_pending_contact_records) or
    /// [`push_pending_group_records`](Self::push_pending_group_records). The
    /// storage service is the only cross-device channel, and every successful
    /// manifest write already nudges the other devices via `FetchLatest`.
    pub async fn set_muted_until(
        &mut self,
        thread: &Thread,
        muted_until_timestamp: u64,
    ) -> Result<(), Error<S::Error>> {
        match thread {
            Thread::Contact(service_id) => {
                self.edit_contact_for_publish(service_id, |contact| {
                    contact.muted_until_timestamp = muted_until_timestamp
                })
                .await
            }
            Thread::Group(master_key) => {
                self.edit_group_for_publish(*master_key, |group| {
                    group.muted_until_timestamp = muted_until_timestamp
                })
                .await
            }
        }
    }

    /// Archive or unarchive a chat. Same shape as
    /// [`set_muted_until`](Self::set_muted_until), and for the same reason
    /// without a sync message: Signal has none for archive.
    ///
    /// Archiving also unpins the chat, as Signal-Desktop does. Note to Self has
    /// no `ContactRecord`, so its archive state goes to the account record's
    /// `noteToSelfArchived` instead.
    pub async fn set_archived(
        &mut self,
        thread: &Thread,
        archived: bool,
    ) -> Result<(), Error<S::Error>> {
        if let Thread::Contact(service_id) = thread {
            contact_record_aci(service_id)?;
        }
        if archived {
            self.edit_account_for_publish(|state| state.unpin(thread))
                .await?;
        }
        match thread {
            Thread::Contact(service_id) if self.is_note_to_self(service_id) => {
                self.edit_account_for_publish(|state| state.note_to_self_archived = archived)
                    .await
            }
            Thread::Contact(service_id) => {
                self.edit_contact_for_publish(service_id, |contact| contact.archived = archived)
                    .await
            }
            Thread::Group(master_key) => {
                self.edit_group_for_publish(*master_key, |group| group.archived = archived)
                    .await
            }
        }
    }

    /// Pin or unpin a chat on every device. Pins live in the account record's
    /// `pinnedConversations`, published by
    /// [`push_pending_account_record`](Self::push_pending_account_record).
    ///
    /// A pinned chat is never archived, so pinning an archived chat also
    /// unarchives it. Signal-Desktop does that locally only; here the unarchive
    /// is published with the chat's own record, so every device agrees.
    ///
    /// No limit is enforced: Signal-Desktop's four-pin cap is a rule of its UI,
    /// and a list pinned elsewhere is taken as it is.
    pub async fn set_pinned(
        &mut self,
        thread: &Thread,
        pinned: bool,
    ) -> Result<(), Error<S::Error>> {
        self.edit_account_for_publish(|state| {
            if pinned {
                state.pin(thread);
            } else {
                state.unpin(thread);
            }
        })
        .await?;
        if pinned && self.is_archived(thread).await? {
            self.set_archived(thread, false).await?;
        }
        Ok(())
    }

    fn is_note_to_self(&self, service_id: &ServiceId) -> bool {
        *service_id == ServiceId::from(self.state.data.service_ids.aci())
    }

    async fn is_archived(&self, thread: &Thread) -> Result<bool, Error<S::Error>> {
        Ok(match thread {
            Thread::Contact(service_id) if self.is_note_to_self(service_id) => {
                self.store.account_chat_state().await?.note_to_self_archived
            }
            Thread::Contact(service_id) => self
                .store
                .contact_by_id(service_id)
                .await?
                .is_some_and(|contact| contact.archived),
            Thread::Group(master_key) => self
                .store
                .group(*master_key)
                .await?
                .is_some_and(|group| group.archived),
        })
    }

    /// The account-record twin of
    /// [`edit_contact_for_publish`](Self::edit_contact_for_publish). An edit
    /// that changes nothing raises no flag, so archiving an unpinned chat costs
    /// no account-record write.
    async fn edit_account_for_publish(
        &mut self,
        edit: impl FnOnce(&mut AccountChatState),
    ) -> Result<(), Error<S::Error>> {
        let mut state = self.store.account_chat_state().await?;
        let before = state.clone();
        edit(&mut state);
        if state == before {
            return Ok(());
        }
        self.store.save_account_chat_state(&state).await?;
        self.store.set_account_needs_storage_sync(true).await?;
        Ok(())
    }

    /// The group twin of [`edit_contact_for_publish`](Self::edit_contact_for_publish):
    /// the local write and the storage-sync mark are one step.
    ///
    /// Unlike the contact path there is no `Group::minimal` to fall back on — a
    /// group has a title, members and a revision that cannot be invented — so a
    /// group we have never seen is [`Error::UnknownGroup`] rather than a stub.
    pub(super) async fn edit_group_for_publish(
        &mut self,
        master_key: GroupMasterKeyBytes,
        edit: impl FnOnce(&mut Group),
    ) -> Result<(), Error<S::Error>> {
        let _moving = self.state.queue_progress.moving(&master_key).await;
        let mut group = self.stored_group(&master_key).await?;
        edit(&mut group);
        self.store.save_group(master_key, group).await?;
        self.store
            .set_group_needs_storage_sync(master_key, true)
            .await?;
        Ok(())
    }

    /// Apply one local edit to a contact and mark it as owing the storage
    /// service a write. A recipient not yet in the contact list is stored as a
    /// minimal record so the edit still takes effect. The write and the mark
    /// are one step on purpose — a change and the record it is owed must not
    /// be able to disagree (see [`set_blocked`](Self::set_blocked)'s doc).
    ///
    /// Note to Self has no `ContactRecord`: Android flags one for its own
    /// account as invalid, so editing it is
    /// [`Error::NoteToSelfHasNoContactRecord`]. A PNI has none either:
    /// [`Error::PniHasNoContactRecord`].
    async fn edit_contact_for_publish(
        &mut self,
        service_id: &ServiceId,
        edit: impl FnOnce(&mut Contact),
    ) -> Result<(), Error<S::Error>> {
        if self.is_note_to_self(service_id) {
            return Err(Error::NoteToSelfHasNoContactRecord);
        }
        let aci = contact_record_aci(service_id)?;
        let mut contact = match self.store.contact_by_id(service_id).await? {
            Some(contact) => contact,
            None => Contact::minimal(aci.into()),
        };
        edit(&mut contact);
        self.store.save_contact(&contact).await?;
        self.store
            .set_contact_needs_storage_sync(service_id, true)
            .await?;
        Ok(())
    }

    /// Report a received message as spam to the Signal servers. `server_guid`
    /// identifies the offending message and `token` is its `report_spam_token`
    /// from the envelope, if any (see [`Metadata`]).
    ///
    /// With `also_block` the sender is then blocked as by
    /// [`set_blocked`](Self::set_blocked); without it the chat keeps its state,
    /// as on Signal-Desktop. Either way our other devices show the report, best
    /// effort, as no storage record carries one.
    pub async fn report_spam(
        &mut self,
        sender: ServiceId,
        server_guid: Uuid,
        token: Option<Vec<u8>>,
        also_block: bool,
    ) -> Result<(), Error<S::Error>> {
        self.identified_push_service()
            .report_spam(&sender, server_guid, token)
            .await?;
        if also_block {
            self.respond_to_chat(sender, MessageRequestResponseType::BlockAndSpam)
                .await
        } else {
            self.sync_chat_response(&Thread::Contact(sender), MessageRequestResponseType::Spam)
                .await;
            Ok(())
        }
    }

    /// Report a whole chat for the messages `sender` sent there: the contact
    /// themselves, or whoever added this account to the group. The chat keeps its
    /// state; blocking it as well is [`set_blocked`](Self::set_blocked) or
    /// [`set_group_blocked`](Self::set_group_blocked). Our other devices show the
    /// report in the chat, best effort.
    pub async fn report_chat_spam(
        &mut self,
        thread: &Thread,
        sender: Aci,
        messages: Vec<ReportedMessage>,
    ) -> Result<(), Error<S::Error>> {
        let service = self.identified_push_service();
        for ReportedMessage { server_guid, token } in messages {
            service
                .report_spam(&sender.into(), server_guid, token)
                .await?;
        }
        self.sync_chat_response(thread, MessageRequestResponseType::Spam)
            .await;
        Ok(())
    }

    /// Uploads one attachment prior to linking them in a message.
    pub async fn upload_attachment(
        &self,
        spec: AttachmentSpec,
        contents: Vec<u8>,
    ) -> Result<Result<AttachmentPointer, AttachmentUploadError>, Error<S::Error>> {
        Ok(self
            .new_message_sender()
            .await?
            .upload_attachment(spec, contents, &mut rng())
            .await)
    }

    /// Uploads attachments prior to linking them in a message.
    pub async fn upload_attachments(
        &self,
        attachments: Vec<(AttachmentSpec, Vec<u8>)>,
    ) -> Result<Vec<Result<AttachmentPointer, AttachmentUploadError>>, Error<S::Error>> {
        if attachments.is_empty() {
            return Ok(Vec::new());
        }
        let sender = self.new_message_sender().await?;
        let upload = future::join_all(attachments.into_iter().map(move |(spec, contents)| {
            let mut sender = sender.clone();
            async move { sender.upload_attachment(spec, contents, &mut rng()).await }
        }));
        Ok(upload.await)
    }

    /// Sends one message in a group (v2). The `master_key_bytes` is required to have 32 elements.
    ///
    /// This method will automatically update the [DataMessage::expire_timer] if it is set to
    /// [None] such that the chat will keep the current expire timer, as well as potentially attach
    /// link previews. The actually sent message is returned.
    ///
    /// A group that isn't loaded yet waits for the messages that arrived offline, like
    /// [`Self::update_group`], and can return [`Error::Timeout`].
    pub async fn send_message_to_group(
        &mut self,
        master_key_bytes: &[u8],
        message: impl Into<ContentBody>,
        timestamp: u64,
    ) -> Result<Content, Error<S::Error>> {
        let mut content_body = message.into();
        let master_key_bytes = master_key_bytes
            .try_into()
            .expect("Master key bytes to be of size 32.");
        let thread = Thread::Group(master_key_bytes);

        self.restore_thread_timer(&thread, &mut content_body).await;
        ensure_data_message_timestamp(&mut content_body, timestamp);

        let mut sender = self.new_message_sender().await?;
        let full_body = self
            .attach_long_text(&mut sender, &mut content_body)
            .await?;

        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        let self_aci = self.state.data.service_ids.aci();
        let group = match load_group(&self.store, master_key_bytes).await {
            Some(group) if !group.needs_hydration => group,
            _ => {
                // The messages still to be read may bring the group along.
                self.state.queue_progress.until_read_for_edit().await?;
                match load_group(&self.store, master_key_bytes).await {
                    Some(group) if !group.needs_hydration => group,
                    local => refresh_group(
                        &self.store,
                        &mut groups_manager,
                        &self.state.queue_progress,
                        master_key_bytes,
                        local,
                        self_aci,
                    )
                    .await?
                    .ok_or(Error::UnknownGroup)?,
                }
            }
        };

        stamp_group_context(&mut content_body, &master_key_bytes, group.revision);

        let sender_certificate = self.sender_certificate().await?;
        let self_id = ServiceId::from(self_aci);
        // Invitees rarely have a profile key on file, so they get an identified send.
        let mut recipients = Vec::new();
        for service_id in group_recipients(&group, self_id, signed_group_change(&content_body)) {
            let unidentified_access =
                self.store
                    .profile_key(&service_id)
                    .await?
                    .map(|profile_key| UnidentifiedAccess {
                        key: profile_key.derive_access_key().to_vec(),
                        certificate: sender_certificate.clone(),
                    });
            let include_pni_signature = false;
            recipients.push((service_id, unidentified_access, include_pni_signature));
        }

        let online_only = false;
        let urgent = content_body.is_urgent();
        let results = sender
            .send_message_to_group(
                &recipients,
                content_body.clone(),
                timestamp,
                online_only,
                urgent,
            )
            .await;

        // TODO: Handle the NotFound error in the future by removing all sessions to this UUID and marking it as unregistered, not sending any messages to this contact anymore.
        results
            .into_iter()
            .zip(recipients.iter().map(|(id, _, _)| *id))
            .find_map(|(res, service_id)| match res {
                Ok(_) => None,
                // Ignore any NotFound errors, those mean that e.g. some contact in a group deleted his account.
                Err(MessageSenderError::NotFound { service_id }) => {
                    debug!(service_id = %service_id.service_id_string(), "recipient not found, skipping sent message result");
                    None
                }
                // The group server still has the change for an invitee or a removed
                // member we could not reach; the members' delivery is what the caller
                // is owed.
                Err(error) if !service_id.aci().is_some_and(|aci| group.is_member(aci)) => {
                    debug!(%error, service_id = %service_id.service_id_string(), "could not deliver to someone who isn't a member");
                    None
                }
                Err(error) => Some(error),
            })
            .map_or(Ok(()), Err)?;

        if let (Some(body), Some(data_message)) = (full_body, data_message_mut(&mut content_body)) {
            data_message.body = Some(body);
        }

        let content = Content {
            metadata: Metadata {
                sender: self.state.data.service_ids.aci().into(),
                destination: self.state.data.service_ids.aci().into(),
                sender_device: self.state.device_id(),
                server_guid: None,
                client_timestamp: chrono::Utc.timestamp_millis_opt(timestamp as i64).unwrap(),
                // Note: Currently no way to get the timestamp the server received the message; just use our timestamp as a fallback.
                server_timestamp: chrono::Utc.timestamp_millis_opt(timestamp as i64).unwrap(),
                server_delivered_timestamp: None,
                urgent,
                needs_receipt: false, // TODO: this is just wrong
                unidentified_sender: false,
                was_plaintext: false,
                report_spam_token: None,
                pni_verified: None,
            },
            body: content_body,
        };

        let mut identified_websocket = self.identified_websocket(false).await?;
        save_message(
            &mut self.store,
            &mut identified_websocket,
            content.clone(),
            Some(thread),
        )
        .await?;

        Ok(content)
    }

    async fn attach_long_text(
        &self,
        sender: &mut MessageSender<S::AciStore>,
        content_body: &mut ContentBody,
    ) -> Result<Option<String>, Error<S::Error>> {
        let data_message = match content_body {
            ContentBody::DataMessage(m) => m,
            ContentBody::EditMessage(EditMessage {
                data_message: Some(m),
                ..
            }) => {
                // NB: An edit carries only its own long-text attachment
                strip_long_text_attachments(m);
                m
            }
            _ => return Ok(None),
        };

        let Some(body) = data_message.body.clone() else {
            return Ok(None);
        };

        if body.len() <= MAX_INLINE_BODY_SIZE_BYTES {
            return Ok(None);
        }

        let split = body.floor_char_boundary(MAX_INLINE_BODY_SIZE_BYTES);
        data_message.body = Some(body[..split].to_owned());

        let attachment = sender
            .upload_attachment(
                AttachmentSpec {
                    content_type: LONG_TEXT_CONTENT_TYPE.to_owned(),
                    length: body.len(),
                    file_name: None,
                    preview: None,
                    voice_note: None,
                    borderless: None,
                    width: None,
                    height: None,
                    caption: None,
                    blur_hash: None,
                },
                body.as_bytes().to_vec(),
                &mut rng(),
            )
            .await?;

        strip_long_text_attachments(data_message);
        data_message.attachments.insert(0, attachment);
        debug!("uploaded long body as long-text attachment");

        Ok(Some(body))
    }

    async fn restore_thread_timer(&mut self, thread: &Thread, content_body: &mut ContentBody) {
        let store_expire_timer = self.store.expire_timer(thread).await.unwrap_or_default();

        if let ContentBody::DataMessage(DataMessage {
            expire_timer: ref mut timer,
            expire_timer_version: ref mut version,
            ..
        }) = content_body
        {
            if timer.is_none() {
                *timer = store_expire_timer.and_then(|(t, _)| if t == 0 { None } else { Some(t) });
                *version = Some(store_expire_timer.map(|(_, v)| v).unwrap_or_default());
            } else {
                *version = Some(store_expire_timer.map(|(_, v)| v).unwrap_or_default() + 1);
            }
        }
    }

    /// Clears all sessions established with [recipient](ServiceId).
    pub async fn clear_sessions(&self, recipient: &ServiceId) -> Result<(), Error<S::Error>> {
        use libsignal_service::session_store::SessionStoreExt;
        self.store
            .aci_protocol_store()
            .delete_all_sessions(recipient)
            .await?;
        self.store
            .pni_protocol_store()
            .delete_all_sessions(recipient)
            .await?;
        Ok(())
    }

    /// Downloads and decrypts a single attachment.
    pub async fn get_attachment(
        &self,
        attachment_pointer: &AttachmentPointer,
    ) -> Result<Vec<u8>, Error<S::Error>> {
        self.get_attachment_with_progress(attachment_pointer, |_| {})
            .await
    }

    /// Downloads and decrypts a single attachment while reporting its progress.
    pub async fn get_attachment_with_progress<F>(
        &self,
        attachment_pointer: &AttachmentPointer,
        mut on_progress: F,
    ) -> Result<Vec<u8>, Error<S::Error>>
    where
        F: FnMut(AttachmentDownloadProgress) + Send,
    {
        let expected_digest = attachment_pointer.digest.as_ref();

        let mut service = self.identified_push_service();
        let attachment = service.get_attachment(attachment_pointer).await?;

        let plaintext_len = attachment_pointer.size.and_then(|len| len.try_into().ok());

        // We need the whole file for the crypto to check out
        let mut ciphertext = read_attachment_with_progress(
            attachment.stream,
            attachment.content_length,
            plaintext_len.unwrap_or(0),
            &mut on_progress,
        )
        .await?;
        let size_bytes = ciphertext.len();
        trace!(size_bytes, "downloaded encrypted attachment");

        // Verify ciphertext digest when present. Backup-imported attachments may carry only
        // a plaintextHash (no encryptedDigest), so digest can be absent — the HMAC inside
        // decrypt_in_place still provides integrity verification.
        if let Some(expected) = expected_digest {
            let digest = sha2::Sha256::digest(&ciphertext);
            if &digest[..] != expected {
                return Err(Error::UnexpectedAttachmentChecksum);
            }
        }

        let key: [u8; 64] = attachment_pointer.key().try_into()?;

        // Offload decryption of large attachments to another thread.
        // Chose arbitrary threshold here.
        const DECRYPT_IN_THREAD_THRESHOLD: usize = 100 * 1024;
        if ciphertext.len() > DECRYPT_IN_THREAD_THRESHOLD {
            ciphertext = tokio::task::spawn_blocking(move || {
                decrypt_in_place(key, &mut ciphertext).map(|_| ciphertext)
            })
            .await
            .expect("decryption in another thread")?;
        } else {
            decrypt_in_place(key, &mut ciphertext)?;
        };

        if let Some(len) = plaintext_len {
            if len < ciphertext.len() {
                // remove padding
                ciphertext.truncate(len);
            }
        }

        Ok(ciphertext)
    }

    /// Gets the metadata of a sticker
    pub async fn sticker_metadata(
        &mut self,
        pack_id: &[u8],
        sticker_id: u32,
    ) -> Result<Option<Sticker>, Error<S::Error>> {
        Ok(self.store.sticker_pack(pack_id).await?.and_then(|pack| {
            pack.manifest
                .stickers
                .iter()
                .find(|&x| x.id == sticker_id)
                .cloned()
        }))
    }

    /// Downloads and decrypts one sticker of a pack, without installing the pack.
    ///
    /// A sticker message's attachment expires on the attachment CDN; the pack's copy doesn't.
    pub async fn download_sticker(
        &self,
        pack_id: &[u8],
        pack_key: &[u8],
        sticker_id: u32,
    ) -> Result<Vec<u8>, Error<S::Error>> {
        let mut unidentified_websocket = self.unidentified_websocket().await?;
        download_sticker::<S>(&mut unidentified_websocket, pack_id, pack_key, sticker_id).await
    }

    /// Downloads and decrypts a sticker pack's manifest — its title, author,
    /// cover and the id and emoji of each sticker — without installing the
    /// pack, storing anything, or telling the account's other devices.
    pub async fn sticker_pack_manifest(
        &self,
        pack_id: &[u8],
        pack_key: &[u8],
    ) -> Result<StickerPackManifest, Error<S::Error>> {
        let mut unidentified_websocket = self.unidentified_websocket().await?;
        fetch_sticker_pack_manifest::<S>(&mut unidentified_websocket, pack_id, pack_key).await
    }

    /// Installs every pack the store has noted as installed on the account but
    /// holds no manifest for: packs learned from the storage service or from a
    /// backup, which name a pack without describing it.
    ///
    /// Neither of those touches the sticker CDN, so call this once they are
    /// done — after [`Self::sync_storage_service`] or
    /// [`Self::download_and_import_backup`]. A pack that cannot be fetched is
    /// logged and stays noted, so the next call tries it again.
    pub async fn download_pending_sticker_packs(&mut self) -> Result<(), Error<S::Error>> {
        let pending = self.store.pending_sticker_packs().await?;
        if pending.is_empty() {
            return Ok(());
        }
        let unidentified_websocket = self.unidentified_websocket().await?;
        for (pack_id, pack_key) in pending {
            let operation = StickerPackOperation {
                pack_id: Some(pack_id),
                pack_key: Some(pack_key),
                r#type: Some(sticker_pack_operation::Type::Install as i32),
            };
            if let Err(error) = download_sticker_pack(
                self.store.clone(),
                unidentified_websocket.clone(),
                &operation,
            )
            .await
            {
                warn!(pack_id = %hex::encode(operation.pack_id()), %error, "failed to install a pending sticker pack");
            }
        }
        Ok(())
    }

    /// Installs a sticker pack: locally at once, then on the account.
    ///
    /// A pack the store already holds — a default pack, or one removed earlier —
    /// is installed from that copy, so it needs no network. Otherwise only the
    /// manifest is fetched; a sticker's image is downloaded on demand with
    /// [`Self::download_sticker`].
    ///
    /// The install is staged for the storage service, which is what makes it
    /// last: the caller publishes it with
    /// [`Self::push_pending_sticker_pack_records`], and until that lands the
    /// flag keeps a storage sync from undoing it. The sync message to the other
    /// devices is a courtesy on top — they read the same record — so its
    /// failure is logged and not returned.
    pub async fn install_sticker_pack(
        &mut self,
        pack_id: &[u8],
        pack_key: &[u8],
    ) -> Result<(), Error<S::Error>> {
        let operation = pack_operation(pack_id, pack_key, sticker_pack_operation::Type::Install);

        match self.store.sticker_pack(pack_id).await? {
            Some(held) => self.store.add_sticker_pack(&held).await?,
            None => {
                let unidentified_websocket = self.unidentified_websocket().await?;
                download_sticker_pack(self.store.clone(), unidentified_websocket, &operation)
                    .await?;
            }
        }
        self.store
            .set_sticker_pack_needs_storage_sync(pack_id, true)
            .await?;

        self.send_sticker_pack_operation(operation).await;
        Ok(())
    }

    /// Removes an installed sticker pack: locally at once, then on the account.
    ///
    /// Staged and announced exactly as [`Self::install_sticker_pack`] is, which
    /// is why this works offline — the removal is already durable by the time
    /// anything is sent.
    pub async fn remove_sticker_pack(
        &mut self,
        pack_id: &[u8],
        pack_key: &[u8],
    ) -> Result<(), Error<S::Error>> {
        self.store.remove_sticker_pack(pack_id).await?;
        self.store
            .set_sticker_pack_needs_storage_sync(pack_id, true)
            .await?;

        self.send_sticker_pack_operation(pack_operation(
            pack_id,
            pack_key,
            sticker_pack_operation::Type::Remove,
        ))
        .await;
        Ok(())
    }

    /// Tell the account's other devices about an install or a removal.
    /// Best-effort: the storage-service record is what they converge on.
    async fn send_sticker_pack_operation(&mut self, operation: StickerPackOperation) {
        let mut sender = match self.new_message_sender().await {
            Ok(sender) => sender,
            Err(error) => {
                warn!(%error, "failed to build the sender for a sticker pack sync message");
                return;
            }
        };
        if let Err(error) = sender
            .send_sync_message(SyncMessage {
                sticker_pack_operation: vec![operation],
                ..SyncMessage::with_padding(&mut rand::rng())
            })
            .await
        {
            warn!(%error, "failed to send the sticker pack sync message");
        }
    }

    pub async fn send_session_reset(
        &mut self,
        recipient: &ServiceId,
        timestamp: u64,
    ) -> Result<(), Error<S::Error>> {
        trace!(recipient = %recipient.service_id_string(), "resetting session for address");

        let mut store = self.store.aci_protocol_store();

        // Archive all sessions with all receiver devices.
        // Note that the "get_sub_device_sessions" does not include the main device, therefore add it.
        // Note that deleting the session is not equivalent to archiving:
        // If we deleted the session, we would also delete the information on the list of devices the peer has, failing message sending.
        for device in store
            .get_sub_device_sessions(recipient)
            .await?
            .into_iter()
            .chain(vec![*DEFAULT_DEVICE_ID])
        {
            let address = recipient
                .aci()
                .expect("Recipient to be given as ACI")
                .to_protocol_address(device)
                .expect("Could not construct protocol address from recipient");
            if let Some(mut session) = store.load_session(&address).await? {
                session.archive_current_state()?;
                store.store_session(&address, &session).await?;
            }
        }

        // TODO: Signal Android also deletes entries in some sender_key_shared table; we don't have such a table yet.
        // Does not seem necessary though.

        // Send a null message.
        let message = NullMessage::generate(&mut rand::rng());
        self.send_message(*recipient, message, timestamp).await?;

        Ok(())
    }

    /// Records a finished call in the thread with the peer of `event` and tells our other
    /// devices about it, so their call logs agree. Returns the stored content.
    pub async fn send_call_event(
        &mut self,
        event: sync_message::CallEvent,
    ) -> Result<Content, Error<S::Error>> {
        let sync_message = SyncMessage {
            content: Some(SyncContent::CallEvent(event.clone())),
            ..SyncMessage::with_padding(&mut rand::rng())
        };
        self.new_message_sender()
            .await?
            .send_sync_message(sync_message.clone())
            .await?;

        let aci = self.state.data.service_ids.aci();
        // Filed under the start of the call.
        let timestamp = event
            .timestamp
            .and_then(|ts| chrono::Utc.timestamp_millis_opt(ts as i64).single())
            .unwrap_or_else(chrono::Utc::now);
        let content = Content {
            metadata: Metadata {
                sender: aci.into(),
                sender_device: self.state.device_id(),
                destination: aci.into(),
                server_guid: None,
                report_spam_token: None,
                client_timestamp: timestamp,
                server_timestamp: timestamp,
                server_delivered_timestamp: None,
                urgent: true,
                needs_receipt: false,
                unidentified_sender: false,
                was_plaintext: false,
                pni_verified: None,
            },
            body: ContentBody::SynchronizeMessage(sync_message),
        };

        let mut identified_websocket = self.identified_websocket(false).await?;
        save_message(
            &mut self.store,
            &mut identified_websocket,
            content.clone(),
            None,
        )
        .await?;
        Ok(content)
    }

    /// Sends live call signalling to every device of `recipient`. Unlike
    /// [`send_message`](Self::send_message) this stores nothing: a call message is
    /// transient, the call log comes from [`send_call_event`](Self::send_call_event).
    /// Sealed sender is used when the recipient's profile key is known, like any
    /// other send. `urgent` follows the official clients: offers and hangups wake
    /// the peer's phone, ICE updates do not.
    pub async fn send_call_message(
        &mut self,
        recipient: impl Into<ServiceId>,
        message: CallMessage,
        urgent: bool,
    ) -> Result<(), Error<S::Error>> {
        let recipient = recipient.into();
        let sender_certificate = self.sender_certificate().await?;
        let unidentified_access = self
            .store
            .profile_key(&recipient)
            .await?
            .map(|profile_key| UnidentifiedAccess {
                key: profile_key.derive_access_key().to_vec(),
                certificate: sender_certificate.clone(),
            });
        let timestamp = chrono::Utc::now().timestamp_millis() as u64;
        self.new_message_sender()
            .await?
            .send_message(
                &recipient,
                unidentified_access.as_ref(),
                ContentBody::CallMessage(message),
                timestamp,
                false,
                false,
                urgent,
            )
            .await?;
        Ok(())
    }

    /// Fetches short-lived TURN credentials for 1:1 calls.
    pub async fn calling_relays(&self) -> Result<Vec<TurnServer>, Error<S::Error>> {
        Ok(self
            .identified_websocket(false)
            .await?
            .get_calling_relays()
            .await?)
    }

    fn credentials(&self) -> ServiceCredentials {
        self.state.credentials()
    }

    /// Creates a new message sender.
    pub(super) async fn new_message_sender(
        &self,
    ) -> Result<MessageSender<S::AciStore>, Error<S::Error>> {
        let identified_websocket = self.identified_websocket(false).await?;
        let unidentified_websocket = self.unidentified_websocket().await?;

        let aci_protocol_store = self.store.aci_protocol_store();
        let aci_identity_keypair = aci_protocol_store.get_identity_key_pair().await?;
        let pni_identity_keypair = self
            .store
            .pni_protocol_store()
            .get_identity_key_pair()
            .await?;

        Ok(MessageSender::new(
            identified_websocket,
            unidentified_websocket,
            self.identified_push_service(),
            self.new_service_cipher_aci(),
            aci_protocol_store,
            self.state.data.service_ids.aci,
            self.state.data.service_ids.pni,
            aci_identity_keypair,
            Some(pni_identity_keypair),
            self.state.device_id(),
        ))
    }

    fn new_service_cipher_aci(&self) -> ServiceCipher<S::AciStore> {
        ServiceCipher::new(
            self.store.aci_protocol_store(),
            self.state
                .service_configuration()
                .unidentified_sender_trust_roots,
            ProtocolAddress::new(
                self.state.data.service_ids.aci().service_id_string(),
                self.state.device_id(),
            ),
            self.state.session_locks.clone(),
        )
    }

    fn new_service_cipher_pni(&self) -> ServiceCipher<S::PniStore> {
        ServiceCipher::new(
            self.store.pni_protocol_store(),
            self.state
                .service_configuration()
                .unidentified_sender_trust_roots,
            ProtocolAddress::new(
                self.state.data.service_ids.pni().service_id_string(),
                self.state.device_id(),
            ),
            self.state.session_locks.clone(),
        )
    }

    /// Returns the title of a thread (contact or group).
    pub async fn thread_title(&self, thread: &Thread) -> Result<String, Error<S::Error>> {
        match thread {
            Thread::Contact(service_id) => {
                let contact = match self.store.contact_by_id(service_id).await {
                    Ok(contact) => contact,
                    Err(error) => {
                        info!(%error, service_id =% service_id.service_id_string(), "error getting contact by id");
                        None
                    }
                };
                Ok(match contact {
                    Some(contact) => contact.name,
                    None => service_id.service_id_string(),
                })
            }
            Thread::Group(id) => match self.store.group(*id).await? {
                Some(group) => Ok(group.title.unwrap_or_default()),
                None => Ok("".to_string()),
            },
        }
    }

    /// Returns how this client was registered, either as a primary or secondary device.
    pub fn registration_type(&self) -> RegistrationType {
        if self.state.data.device_name.is_some() {
            RegistrationType::Secondary
        } else {
            RegistrationType::Primary
        }
    }

    /// As a primary device, link a secondary device.
    pub async fn link_secondary(&mut self, secondary: Url) -> Result<(), Error<S::Error>> {
        // XXX: What happens if secondary device? Possible to use static typing to make this method call impossible in that case?
        if self.registration_type() != RegistrationType::Primary {
            return Err(Error::NotPrimaryDevice);
        }

        let credentials = self.credentials();
        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            self.identified_websocket(false).await?,
            Some(self.state.profile_key()),
        );

        account_manager
            .link_device(
                &mut rand::rng(),
                secondary,
                &self.store.aci_protocol_store(),
                &self.store.pni_protocol_store(),
                ProvisioningSecrets {
                    credentials,
                    account_entropy_pool: self
                        .account_entropy_pool()
                        .await?
                        .expect("Primary device to always have an account entropy pool"),
                    ephemeral_backup_key: None,
                    media_root_backup_key: None,
                    read_receipts: None,
                },
            )
            .await?;
        Ok(())
    }

    /// Unlink a secondary device from the account.
    ///
    /// A primary device may unlink any secondary; a secondary may only unlink
    /// itself, which is also the server's rule.
    ///
    /// Unlinking this device ends with the server no longer knowing it, and
    /// the server disconnects a removed device before it answers the request,
    /// so that request can end with the connection dropping instead of a
    /// response: the socket closing, or the gRPC call failing as unavailable
    /// or cancelled. A fresh connection then settles it: the handshake is
    /// refused for a device that is gone, and a device that is still there
    /// sends the request again.
    pub async fn unlink_secondary(
        &self,
        device_id: impl TryInto<DeviceId>,
    ) -> Result<(), Error<S::Error>> {
        const SELF_UNLINK_ATTEMPTS: usize = 3;
        let device_id = device_id.try_into().map_err(|_| Error::InvalidDeviceId)?;
        let unlinking_self = device_id == self.state.device_id();
        if self.registration_type() != RegistrationType::Primary && !unlinking_self {
            return Err(Error::NotPrimaryDevice);
        }
        for attempt in 1..=SELF_UNLINK_ATTEMPTS {
            let mut websocket = match self.identified_websocket(false).await {
                Err(Error::ServiceError(ServiceError::Unauthorized)) if unlinking_self => {
                    return Ok(());
                }
                other => other?,
            };
            match websocket.unlink_device(device_id).await {
                Ok(()) => return Ok(()),
                Err(ServiceError::Unauthorized) if unlinking_self => return Ok(()),
                Err(error)
                    if unlinking_self
                        && attempt < SELF_UNLINK_ATTEMPTS
                        && connection_dropped(&error) =>
                {
                    debug!(
                        attempt,
                        %error,
                        "connection dropped before the unlink was answered, checking on a fresh one"
                    );
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(ServiceError::WsClosing {
            reason: "socket closed before every unlink attempt was answered",
        }
        .into())
    }

    /// As a primary device, list all the devices (including the current device).
    pub async fn devices(&self) -> Result<Vec<DeviceInfo>, Error<S::Error>> {
        let aci_protocol_store = self.store.aci_protocol_store();
        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            self.identified_websocket(false).await?,
            Some(self.state.profile_key()),
        );

        Ok(account_manager.linked_devices(&aci_protocol_store).await?)
    }

    /// Removes this linked device from the account, e.g. before linking again.
    pub async fn unlink_self(&self) -> Result<(), Error<S::Error>> {
        if self.registration_type() == RegistrationType::Primary {
            return Err(Error::NotSecondaryDevice);
        }
        self.unlink_secondary(self.device_id()).await
    }

    /// Update the name of this device.
    pub async fn update_device_name(&mut self, name: &str) -> Result<(), Error<S::Error>> {
        let aci = self.state.data.service_ids.aci;
        let aci_protocol_store = self.store.aci_protocol_store();
        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            self.identified_websocket(false).await?,
            Some(self.state.profile_key()),
        );
        account_manager
            .update_device_name(
                self.device_id(),
                name,
                aci.into(),
                &aci_protocol_store,
                &mut rng(),
            )
            .await?;
        Ok(())
    }

    /// Fetches the groups known only by their key, or restored from a backup.
    ///
    /// Waits, like [`Self::update_group`], for the messages that arrived offline to be
    /// read: until then each group is brought along by its own messages.
    pub async fn hydrate_groups(&mut self) -> Result<(), Error<S::Error>> {
        // Each worker owns a `GroupsManager` and fetches one credential, so this
        // bounds both — not the number of groups.
        const HYDRATION_WORKERS: usize = 5;

        let waiting: Vec<GroupMasterKeyBytes> = self
            .store
            .groups()
            .await?
            .filter_map(|r| {
                r.map_err(|e| warn!(%e, "failed to load group, skipping"))
                    .ok()
            })
            .filter(|(_, g)| g.needs_hydration)
            .map(|(mk, _)| mk)
            .collect();
        if waiting.is_empty() {
            return Ok(());
        }
        self.state.queue_progress.until_read().await?;

        // Messages may have brought some of them along meanwhile.
        let mut stubs = Vec::with_capacity(waiting.len());
        for master_key in waiting {
            if load_group(&self.store, master_key)
                .await
                .is_some_and(|group| group.needs_hydration)
            {
                stubs.push(master_key);
            }
        }

        info!(count = stubs.len(), "hydrating groups");
        let Some(&first) = stubs.first() else {
            return Ok(());
        };
        let self_aci = self.state.data.service_ids.aci();

        // One credential for the whole pass, fetched before any group is touched:
        // a refusal here is this account being unauthorised, not a group refusing
        // it — 401 and 403 both arrive as `ServiceError::Unauthorized` — and ends the
        // pass with nothing recorded as left.
        let mut credentials = GroupCredentials::default();
        {
            let mut primer = Box::pin(self.groups_manager_with(&mut credentials)).await?;
            let mut csprng = StdRng::from_os_rng();
            primer
                .get_authorization_for_today(
                    &mut csprng,
                    GroupSecretParams::derive_from_master_key(GroupMasterKey::new(first)),
                )
                .await?;
        }

        let per_chunk = stubs.len().div_ceil(HYDRATION_WORKERS).max(1);
        future::join_all(
            stubs
                .chunks(per_chunk)
                .map(|chunk| self.hydrate_chunk(chunk, credentials.clone(), self_aci)),
        )
        .await
        .into_iter()
        .collect()
    }

    /// One worker's share of a hydration pass, on its own `GroupsManager` seeded
    /// with the pass's credential. A group the server refuses is recorded as left
    /// inside `fetch_and_store_group`; a refused credential — only possible if the
    /// day rolled over mid-pass — is account-wide and ends the chunk.
    async fn hydrate_chunk(
        &self,
        chunk: &[GroupMasterKeyBytes],
        credentials: GroupCredentials,
        self_aci: Aci,
    ) -> Result<(), Error<S::Error>> {
        let mut groups_manager = Box::pin(self.groups_manager_with(credentials)).await?;
        for &master_key in chunk {
            let local = self.store.group(master_key).await.ok().flatten();
            match fetch_and_store_group(
                &self.store,
                &mut groups_manager,
                &self.state.queue_progress,
                master_key,
                local,
                self_aci,
            )
            .await
            {
                Ok(_) => {}
                Err(Error::ServiceError(ServiceError::Unauthorized)) => {
                    return Err(ServiceError::Unauthorized.into());
                }
                Err(e) => warn!(%e, "failed to hydrate group, continuing"),
            }
        }
        Ok(())
    }

    /// Fetches the stored `BackupKey` and derives the `MessageBackupKey` for this account.
    pub async fn backup_message_key(&self) -> Result<Option<MessageBackupKey>, Error<S::Error>> {
        let backup_key = match self.store.fetch_backup_key().await? {
            Some(k) => k,
            None => return Ok(None),
        };
        let aci = Aci::from_uuid_bytes(self.state.data.service_ids.aci.into_bytes());
        let backup_id = backup_key.derive_backup_id(&aci);
        Ok(Some(MessageBackupKey::derive(
            &backup_key,
            &backup_id,
            None,
        )))
    }

    /// Download and import a Signal backup after device linking (Link & Sync).
    ///
    /// Returns the edits the backup carried, or `None` when there was no
    /// history to import. A store holds an edited message's latest version
    /// only; its earlier versions come back here, once the archive has been
    /// consumed, for the caller to keep. The backup's sticker packs are only
    /// noted; follow with [`Self::download_pending_sticker_packs`] to install
    /// them. The archive's receipt and typing settings replace what
    /// [`Store::fetch_linked_privacy`](crate::store::StateStore::fetch_linked_privacy)
    /// held from the link, so read that after the import.
    pub async fn download_and_import_backup<F: Fn(BackupImportProgress)>(
        &mut self,
        ephemeral_key: Option<MessageBackupKey>,
        on_progress: F,
    ) -> Result<Option<Vec<BackupEdit>>, Error<S::Error>> {
        let aci = Aci::from_uuid_bytes(self.state.data.service_ids.aci.into_bytes());

        let (stream, total_bytes, path, download_offset, message_backup_key) = if let Some(
            message_backup_key,
        ) = ephemeral_key
        {
            let archive = match self.store.fetch_transfer_archive().await? {
                Some(cached) => {
                    info!(
                        cdn = cached.cdn,
                        "backup import: resuming a cached transfer archive"
                    );
                    cached
                }
                None => {
                    on_progress(BackupImportProgress::WaitingForUpload);
                    let mut svc = self.state.identified_push_service();
                    match svc
                        .get_transfer_archive(std::time::Duration::from_secs(3600))
                        .await?
                    {
                        TransferArchiveResult::Available { cdn, key } => {
                            info!(
                                cdn,
                                "backup import: the primary uploaded a transfer archive"
                            );
                            let archive = TransferArchive {
                                cdn,
                                key,
                                path: crate::backup::random_backup_path(),
                            };
                            self.store.store_transfer_archive(Some(&archive)).await?;
                            archive
                        }
                        TransferArchiveResult::Error {
                            error: TransferArchiveError::RelinkRequested,
                        } => return Err(Error::BackupRelinkRequested),
                        TransferArchiveResult::Error {
                            error: TransferArchiveError::ContinueWithoutUpload,
                        } => {
                            info!("backup import: the primary chose to continue without uploading history");
                            return Ok(None);
                        }
                    }
                }
            };
            let download_offset = match tokio::fs::metadata(&archive.path).await {
                Ok(m) => m.len(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
                Err(e) => return Err(e.into()),
            };
            let mut svc = self.state.identified_push_service();
            let (stream, total_bytes) = svc
                .download_transfer_archive(archive.cdn, &archive.key, download_offset)
                .await?;
            (
                stream,
                total_bytes,
                archive.path,
                download_offset,
                message_backup_key,
            )
        } else {
            // Regular backup restore needs a different download path — equivalent
            // to Signal Desktop's api.download() with ZKP credentials, not
            // api.downloadEphemeral() which is used for Link & Sync.
            warn!("regular (non-ephemeral) backup restore is not yet implemented");
            return Ok(None);
        };

        self.write_archive_to_file(&path, stream, total_bytes, download_offset, &on_progress)
            .await?;

        on_progress(BackupImportProgress::Processing);

        let import_result = self.import_from_file(&path, &message_backup_key, aci).await;
        if let Err(e) = tokio::fs::remove_file(&path).await {
            warn!(%e, path = %path.display(), "failed to remove backup temp file");
        }
        let edits = import_result?;

        self.store.store_transfer_archive(None).await?;
        on_progress(BackupImportProgress::Done);
        Ok(Some(edits))
    }

    /// Streams `stream` into `path` in 64 KB chunks, appending to resume interrupted downloads.
    /// Reports progress via `on_progress` after each chunk. Times out if a chunk stalls for 10s.
    async fn write_archive_to_file<R, F>(
        &self,
        path: &Path,
        mut stream: R,
        total_bytes: u64,
        download_offset: u64,
        on_progress: &F,
    ) -> Result<(), Error<S::Error>>
    where
        R: futures::io::AsyncRead + Unpin,
        F: Fn(BackupImportProgress),
    {
        // Matches Signal Desktop's GET_ATTACHMENT_CHUNK_TIMEOUT.
        const CHUNK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

        on_progress(BackupImportProgress::Downloading {
            bytes_received: download_offset,
            total: total_bytes,
        });

        let mut file = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .await?;

        let mut bytes_received = download_offset;
        let mut buf = vec![0u8; 65536];
        loop {
            let n = tokio::time::timeout(CHUNK_TIMEOUT, stream.read(&mut buf))
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "transfer archive download stalled",
                    )
                })??;
            if n == 0 {
                break;
            }
            file.write_all(&buf[..n]).await?;
            bytes_received += n as u64;
            on_progress(BackupImportProgress::Downloading {
                bytes_received,
                total: total_bytes,
            });
        }
        file.flush().await?;
        Ok(())
    }

    /// Decrypts and parses a Backups v2 file, saving each `ChatItem` frame as a `Content` message.
    async fn import_from_file(
        &mut self,
        path: &Path,
        message_backup_key: &MessageBackupKey,
        aci: libsignal_service::protocol::Aci,
    ) -> Result<Vec<BackupEdit>, Error<S::Error>> {
        let mut frames = crate::backup::open_frames(path, message_backup_key)
            .await
            .map_err(|e| Error::BackupImportFailed(e.to_string()))?;

        let mut recipients: HashMap<u64, RecipientInfo> = HashMap::new();
        let mut chats: HashMap<u64, Thread> = HashMap::new();
        let mut group_ops = HashMap::new();
        let mut pending_group_change: Option<ChatItem> = None;
        let mut chat_items = 0usize;
        let mut rows = 0usize;
        let mut edits = Vec::new();
        let mut own_avatar_url = None;
        let now_ms = unix_now_ms();

        while let Some(frame) = frames
            .next()
            .await
            .map_err(|e| Error::BackupImportFailed(e.to_string()))?
        {
            match frame.item {
                // Of AccountData only our own profile and the receipt and
                // typing settings are kept; the storage sync reads the rest.
                Some(FrameItem::Account(account)) => {
                    own_avatar_url = self.import_own_profile(&account, aci).await;
                    self.import_linked_privacy(&account).await;
                }
                Some(FrameItem::Recipient(r)) => {
                    if let Some((id, info)) = convert::recipient_info(&r, aci) {
                        recipients.insert(id, info);
                    }
                    // Persist the recipient's display data (contact name / group
                    // title) as we see it — Recipient frames precede the Chat and
                    // ChatItem frames that reference them, so by the time
                    // `save_message` runs the store can title the conversation
                    // immediately instead of falling back to the id until a later
                    // storage-service sync / group hydration completes.
                    if let Some(mut contact) = convert::recipient_to_contact(&r) {
                        // Same guard as the storage-sync path, for the same reason: a
                        // Recipient frame is a snapshot of what the exporting device
                        // knew, so an empty field in it must not wipe a populated row.
                        // Reachable when a contact already exists — a storage sync that
                        // beat the import, or a re-import over a live store.
                        let service_id = ServiceId::Aci(Aci::from(contact.uuid));
                        if let Some(existing) =
                            self.store.contact_by_id(&service_id).await.ok().flatten()
                        {
                            // A backup import replaces the whole store, so nothing can
                            // be waiting to publish — but ask rather than assume, so a
                            // re-import over a live store behaves like the sync path.
                            let has_pending_publish = self
                                .store
                                .contacts_needing_storage_sync()
                                .await
                                .map(|pending| pending.contains(&service_id))
                                .unwrap_or(false);
                            let pending = pending_publish_intent(
                                &self.store,
                                &service_id,
                                &existing,
                                has_pending_publish,
                            )
                            .await;
                            merge_contact_from_snapshot(&mut contact, existing, pending);
                        }
                        if let Err(e) = self.store.save_contact(&contact).await {
                            warn!(%e, "backup import: failed to save contact");
                        }
                        // Same reason as the storage-sync path: the backup carries the
                        // profile key, so record it where `profile_key()` will find it.
                        if let Some(profile_key) = contact_profile_key(&contact) {
                            if let Err(e) = self
                                .store
                                .upsert_profile_key(&contact.uuid, profile_key)
                                .await
                            {
                                warn!(%e, "backup import: failed to upsert profile key");
                            }
                        }
                    } else if let Some((master_key, group)) = convert::recipient_to_group(&r) {
                        if let Err(e) = self.store.save_group(master_key, group).await {
                            warn!(%e, "backup import: failed to save group");
                        }
                    }
                }
                Some(FrameItem::Chat(c)) => {
                    if let Some((id, thread)) = convert::chat_to_thread(&c, &recipients) {
                        if let Thread::Contact(service_id) = &thread {
                            self.import_chat_timer(service_id, &c).await;
                        }
                        chats.insert(id, thread);
                    }
                }
                Some(FrameItem::ChatItem(ci)) => {
                    chat_items += 1;
                    // A disappearing message that is already gone from the
                    // phone stores nothing: no row, and no state for one.
                    if convert::expired_before(&ci, now_ms) {
                        continue;
                    }
                    for item in convert::coalesce_group_changes(&mut pending_group_change, ci) {
                        rows += self
                            .import_chat_item(
                                item,
                                &recipients,
                                &chats,
                                &mut group_ops,
                                aci,
                                &mut edits,
                            )
                            .await?;
                    }
                }
                Some(FrameItem::StickerPack(pack)) => {
                    if !is_sticker_pack_pointer(&pack.pack_id, &pack.pack_key) {
                        warn!("backup import: skipping a malformed sticker pack frame");
                    } else if let Err(e) = self
                        .store
                        .note_installed_sticker_pack(&pack.pack_id, &pack.pack_key, None)
                        .await
                    {
                        warn!(%e, "backup import: failed to note a sticker pack");
                    }
                }
                _ => {}
            }
        }
        if let Some(item) = pending_group_change.take() {
            rows += self
                .import_chat_item(item, &recipients, &chats, &mut group_ops, aci, &mut edits)
                .await?;
        }
        info!(
            recipients = recipients.len(),
            chats = chats.len(),
            chat_items,
            rows,
            edits = edits.len(),
            "backup import: frames processed"
        );
        if let Some(avatar_url) = own_avatar_url {
            self.import_own_avatar(aci, &avatar_url).await;
        }
        Ok(edits)
    }

    /// Caches our own profile from the backup's `AccountData` where a profile
    /// fetch would cache it, so a linked device can show who it belongs to
    /// before its first profile fetch, and returns its avatar URL once saved.
    /// Not worth failing the import over.
    async fn import_own_profile(
        &mut self,
        account: &libsignal_service::proto::backup::AccountData,
        aci: libsignal_service::protocol::Aci,
    ) -> Option<String> {
        let profile = convert::account_profile(account);
        let avatar_url = profile.avatar.clone();
        match self
            .store
            .save_profile(Uuid::from(aci), self.state.profile_key(), profile)
            .await
        {
            Ok(()) => avatar_url,
            Err(e) => {
                warn!(%e, "backup import: failed to save our own profile");
                None
            }
        }
    }

    /// Keeps the archive's receipt and typing settings, which the primary
    /// wrote as it linked us, until the first storage sync reads the account
    /// record. Not worth failing the import over.
    async fn import_linked_privacy(&self, account: &libsignal_service::proto::backup::AccountData) {
        let Some(settings) = &account.account_settings else {
            return;
        };
        let privacy = LinkedPrivacy::from_backup(settings);
        if let Err(e) = self.store.store_linked_privacy(&privacy).await {
            warn!(%e, "backup import: failed to save the account's receipt settings");
        }
    }

    /// Gives a 1:1 chat's contact the chat's disappearing-message timer and
    /// version, saving the contact only when that changes it. Not through
    /// `update_expire_timer`, which keeps a stored version at or above the
    /// incoming one: nothing has set the contact's timer yet, so the version
    /// it holds is only a placeholder. A chat with no contact row, Note to
    /// Self, keeps nothing. Not worth failing the import over.
    async fn import_chat_timer(
        &mut self,
        service_id: &ServiceId,
        chat: &libsignal_service::proto::backup::Chat,
    ) {
        let mut contact = match self.store.contact_by_id(service_id).await {
            Ok(Some(contact)) => contact,
            Ok(None) => return,
            Err(e) => {
                warn!(%e, "backup import: failed to load a chat's contact");
                return;
            }
        };
        if !convert::restore_chat_timer(&mut contact, chat) {
            return;
        }
        if let Err(e) = self.store.save_contact(&contact).await {
            warn!(%e, "backup import: failed to restore a chat's disappearing timer");
        }
    }

    /// Downloads and caches our own avatar once the frames are imported, so
    /// the network never holds up the import itself.
    async fn import_own_avatar(&mut self, aci: libsignal_service::protocol::Aci, avatar_url: &str) {
        // Avatars are a few hundred KB; a stalled download must not hold up the link.
        const AVATAR_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

        match tokio::time::timeout(
            AVATAR_TIMEOUT,
            self.download_profile_avatar(Uuid::from(aci), self.state.profile_key(), avatar_url),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => warn!(%e, "backup import: failed to download our own avatar"),
            Err(_) => warn!("backup import: downloading our own avatar timed out"),
        }
    }

    /// Stores one backup chat item as the rows the live path would have
    /// stored for it, and returns how many rows that was. The item's edit,
    /// if any, goes onto `edits` for the caller.
    async fn import_chat_item(
        &mut self,
        item: ChatItem,
        recipients: &HashMap<u64, RecipientInfo>,
        chats: &HashMap<u64, Thread>,
        group_ops: &mut HashMap<[u8; 32], GroupOperations>,
        aci: libsignal_service::protocol::Aci,
        edits: &mut Vec<BackupEdit>,
    ) -> Result<usize, Error<S::Error>> {
        let mut rows = 0;
        let imported_at_ms = unix_now_ms();
        for convert::ImportedContent {
            content,
            thread,
            received_at_ms,
        } in
            convert::chat_item_to_contents(&item, recipients, chats, group_ops, aci, imported_at_ms)
        {
            // Synthesised sync `call_event` rows route through
            // `ingest_call_event` so the same load + state machine +
            // save pipeline runs for backup and live events alike.
            // The converter built this proto upstream from typed
            // backup data — `extract_call_event` reverses that to
            // hand the state machine its `CallEventInfo`.
            let call_info = extract_call_event(&content.body);
            let call_peer = CallPeer::from_thread(&thread);
            rows += 1;
            self.store
                .save_message_received_at(&thread, content, received_at_ms)
                .await?;
            if let (Some(info), Some(peer)) = (call_info, call_peer) {
                self.store.ingest_call_event(&info, &peer).await?;
            }
        }
        // Restore read / delivery state — neither of which the wire
        // `Content` can carry — so linked history shows correct
        // unread badges and outgoing ticks. Arrival time came in
        // with the row itself, above.
        for state in convert::chat_item_backup_states(&item, recipients, chats, imported_at_ms) {
            if let Err(e) = self
                .store
                .restore_backup_message_state(
                    &state.thread,
                    state.ts,
                    state.read,
                    state.viewed,
                    state.expire_started_ms,
                    &state.send_states,
                )
                .await
            {
                warn!(%e, "backup import: failed to restore message state");
            }
        }
        // Restore the edit the message was last given.
        if let Some(edit) = convert::chat_item_edit(&item, recipients, chats, aci) {
            if let Err(e) = self
                .store
                .restore_backup_edit(&edit.thread, edit.ts, &edit.author, edit.edited_at_ms)
                .await
            {
                warn!(%e, "backup import: failed to restore edit");
            }
            edits.push(edit);
        }
        // Restore the pin the primary holds on this message.
        if let Some(pin) = convert::chat_item_pin(&item, recipients, chats, aci) {
            if let Err(e) = self
                .store
                .restore_backup_pin(
                    &pin.thread,
                    pin.ts,
                    &pin.author,
                    pin.pinned_at_ms,
                    pin.expires_at_ms,
                )
                .await
            {
                warn!(%e, "backup import: failed to restore pin");
            }
        }
        // Restore a poll's votes and end.
        if let Some(poll) = convert::chat_item_poll(&item, recipients, chats, aci) {
            if let Err(e) = self
                .store
                .restore_backup_poll(
                    &poll.thread,
                    poll.ts,
                    &poll.author,
                    &poll.votes,
                    poll.ended_at_ms,
                )
                .await
            {
                warn!(%e, "backup import: failed to restore a poll's votes and end");
            }
        }
        if let Some(deletion) = convert::chat_item_deletion(&item, recipients, chats, aci) {
            if let Err(e) = self
                .store
                .restore_backup_deletion(
                    &deletion.thread,
                    deletion.ts,
                    &deletion.author,
                    deletion.admin.as_ref(),
                    deletion.deleted_at_ms,
                )
                .await
            {
                warn!(%e, "backup import: failed to restore a deleted message");
            }
        }
        Ok(rows)
    }
}

/// What a 1:1 retry receipt needs about an envelope we could not open.
///
/// The sender, the sending device, and the ciphertext we failed to decrypt
/// together with its type, from which [`Received::DecryptionError`] is built.
/// The ciphertext is what makes the receipt useful: the ratchet key is read back
/// out of it, and the peer only resets the session when the receipt names a
/// ratchet key it recognises.  `original` is absent when decryption failed
/// before the payload was reached, in which case no receipt can be built.
struct RetryContext {
    sender: ServiceId,
    sender_device: DeviceId,
    original: Option<(CiphertextMessageType, Vec<u8>)>,
}

/// The retry context of an envelope whose unsealed ciphertext we could not open.
///
/// `None` for every envelope that is not an unsealed 1:1 message.  A sealed
/// sender envelope hides its inner ciphertext behind a layer we did not open
/// either, and is reported as a sender-key failure instead; every other type is
/// not a 1:1 message at all.
fn session_retry_context(envelope: &libsignal_service::proto::Envelope) -> Option<RetryContext> {
    use libsignal_service::proto::envelope::Type;

    let original_type = match envelope.r#type() {
        Type::PrekeyMessage => CiphertextMessageType::PreKey,
        Type::DoubleRatchet => CiphertextMessageType::Whisper,
        _ => return None,
    };

    let sender = envelope.parse_source_service_id()?;
    let sender_device = DeviceId::try_from(envelope.source_device_id()).ok()?;
    let original_ciphertext = envelope.content.clone()?;

    Some(RetryContext {
        sender,
        sender_device,
        original: Some((original_type, original_ciphertext)),
    })
}

fn block_response(blocked: bool) -> MessageRequestResponseType {
    if blocked {
        MessageRequestResponseType::Block
    } else {
        MessageRequestResponseType::Accept
    }
}

fn group_request_response(
    master_key: GroupMasterKeyBytes,
    response: MessageRequestResponseType,
) -> sync_message::MessageRequestResponse {
    sync_message::MessageRequestResponse {
        group_id: Some(group_id(master_key)),
        r#type: Some(response.into()),
        ..Default::default()
    }
}

/// A group change of ours as our other devices are told of it, sent to nobody else.
fn sent_group_change(context: GroupContextV2, timestamp: u64) -> sync_message::Sent {
    sync_message::Sent {
        timestamp: Some(timestamp),
        message: Some(DataMessage {
            timestamp: Some(timestamp),
            group_v2: Some(context),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn message_request_response(
    aci: Aci,
    response: MessageRequestResponseType,
) -> sync_message::MessageRequestResponse {
    let uuid = Uuid::from(aci);
    sync_message::MessageRequestResponse {
        thread_aci: Some(uuid.to_string()),
        thread_aci_binary: Some(uuid.into_bytes().to_vec()),
        group_id: None,
        r#type: Some(response.into()),
    }
}

/// Everything blocked, as a `Blocked` sync message.
///
/// The receiver unblocks whatever the list leaves out, so any row that cannot
/// be read fails the whole list.
async fn blocked_list<S: Store>(store: &S) -> Result<sync_message::Blocked, S::ContentsStoreError> {
    build_blocked_list(store.contacts().await?, store.groups().await?)
}

fn build_blocked_list<E>(
    contacts: impl Iterator<Item = Result<Contact, E>>,
    groups: impl Iterator<Item = Result<(GroupMasterKeyBytes, Group), E>>,
) -> Result<sync_message::Blocked, E> {
    let mut list = sync_message::Blocked::default();
    for contact in contacts {
        let contact = contact?;
        if contact.blocked {
            list.numbers
                .extend(contact.phone_number.map(|number| number.to_string()));
            list.acis.push(contact.uuid.to_string());
            list.acis_binary.push(contact.uuid.as_bytes().to_vec());
        }
    }
    for group in groups {
        let (master_key, group) = group?;
        if group.blocked {
            list.group_ids.push(group_id(master_key));
        }
    }
    Ok(list)
}

const ATTACHMENT_DOWNLOAD_CHUNK_SIZE: usize = 64 * 1024;

async fn read_attachment_with_progress<R, F>(
    mut reader: R,
    mut total: Option<u64>,
    capacity: usize,
    on_progress: &mut F,
) -> std::io::Result<Vec<u8>>
where
    R: futures::AsyncRead + Unpin,
    F: FnMut(AttachmentDownloadProgress),
{
    on_progress(AttachmentDownloadProgress::Downloading {
        downloaded: 0,
        total,
    });

    let mut ciphertext = Vec::with_capacity(capacity);
    // Heap, not a stack array: this buffer is live across the read await, so an
    // array would put all 64 KiB of it in every future that downloads an
    // attachment (`clippy::large_futures`, which this crate warns on).
    let mut buffer = vec![0; ATTACHMENT_DOWNLOAD_CHUNK_SIZE];
    let mut downloaded = 0;

    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            break;
        }

        ciphertext.extend_from_slice(&buffer[..read]);
        downloaded += read as u64;
        if total.is_some_and(|total| downloaded > total) {
            total = None;
        }
        on_progress(AttachmentDownloadProgress::Downloading { downloaded, total });
    }

    on_progress(AttachmentDownloadProgress::Processing { downloaded, total });

    Ok(ciphertext)
}

// Signal-Android and Signal-iOS drop messages whose body exceeds this.
const MAX_INLINE_BODY_SIZE_BYTES: usize = 2048;

pub const LONG_TEXT_CONTENT_TYPE: &str = "text/x-signal-plain";

pub(super) fn data_message_mut(body: &mut ContentBody) -> Option<&mut DataMessage> {
    match body {
        ContentBody::DataMessage(m) => Some(m),
        ContentBody::EditMessage(EditMessage { data_message, .. }) => data_message.as_mut(),
        ContentBody::SynchronizeMessage(SyncMessage {
            content: Some(SyncContent::Sent(sent)),
            ..
        }) => match (&mut sent.message, &mut sent.edit_message) {
            (Some(m), _) => Some(m),
            (None, Some(edit)) => edit.data_message.as_mut(),
            (None, None) => None,
        },
        _ => None,
    }
}

fn strip_long_text_attachments(data_message: &mut DataMessage) {
    data_message
        .attachments
        .retain(|a| a.content_type() != LONG_TEXT_CONTENT_TYPE);
}

/// Set the timestamp in any DataMessage so it matches its envelope's
fn ensure_data_message_timestamp(content_body: &mut ContentBody, timestamp: u64) {
    if let Some(data_message) = data_message_mut(content_body) {
        data_message.timestamp = Some(timestamp);
    }
}

/// How many times `update_group` rebuilds a change the server refused as stale before
/// handing the conflict to the caller. Signal-Android allows five; a settings edit that
/// loses three races in a row is contending with something the user should see.
pub(super) const GROUP_UPDATE_CONFLICT_RETRIES: u32 = 3;

/// When an edit starts, for dating what it finds others changed before it. The client
/// dates the edit's own message itself, usually just before calling, so this is a little
/// earlier to keep them in order.
fn edit_time() -> u64 {
    (chrono::Utc::now() - chrono::Duration::seconds(1)).timestamp_millis() as u64
}

/// The server's current copy of a group, decrypted.
/// The day's group auth credentials, as libsignal caches them, but ours to keep: a
/// pass that runs several `GroupsManager`s fills one of these through a manager that
/// borrows it, then hands each worker a clone, so the credential is fetched once per
/// pass rather than once per manager. libsignal never clears the cache and writes it
/// only on a miss for today's key, so a seeded copy is never refetched.
#[derive(Clone, Default)]
pub(super) struct GroupCredentials(HashMap<u64, AuthCredentialWithPniResponse>);

impl CredentialsCache for GroupCredentials {
    fn clear(&mut self) -> Result<(), CredentialsCacheError> {
        self.0.clear();
        Ok(())
    }

    fn get(
        &self,
        key: &u64,
    ) -> Result<Option<&AuthCredentialWithPniResponse>, CredentialsCacheError> {
        Ok(self.0.get(key))
    }

    fn write(
        &mut self,
        map: HashMap<u64, AuthCredentialWithPniResponse>,
    ) -> Result<(), CredentialsCacheError> {
        self.0 = map;
        Ok(())
    }
}

async fn fetch_group<E: std::error::Error>(
    groups_manager: &mut GroupsManager<GroupCredentials>,
    csprng: &mut StdRng,
    master_key_bytes: &[u8],
) -> Result<libsignal_service::groups_v2::Group, Error<E>> {
    let encrypted = groups_manager
        .fetch_encrypted_group(csprng, master_key_bytes)
        .await?;
    Ok(decrypt_group(master_key_bytes, encrypted)?)
}

/// How many bans a group keeps: Signal-Android's default for the group size limit,
/// which it and Signal-Desktop also use for bans.
const MAX_BANNED_MEMBERS: usize = 1001;

/// The copy of a group a change is built against.
#[derive(Default)]
struct GroupBase {
    revision: u32,
    members: Vec<Aci>,
    requesting: Vec<Aci>,
    pending: Vec<ServiceId>,
    /// Empty for a stored group, which doesn't keep them.
    banned: Vec<BannedMember>,
    has_link_password: bool,
}

impl GroupBase {
    fn stored(group: &Group) -> Self {
        Self {
            revision: group.revision,
            members: group.members.iter().map(|m| m.aci).collect(),
            requesting: group.requesting_members.iter().map(|r| r.aci).collect(),
            pending: group
                .pending_members
                .iter()
                .map(|p| p.service_id())
                .collect(),
            banned: Vec::new(),
            has_link_password: !group.invite_link_password.is_empty(),
        }
    }

    fn server(group: &libsignal_service::groups_v2::Group) -> Self {
        Self {
            revision: group.version,
            members: group.members.iter().map(|m| m.aci).collect(),
            requesting: group
                .members_pending_admin_approval
                .iter()
                .map(|r| r.aci)
                .collect(),
            pending: group
                .members_pending_profile_key
                .iter()
                .map(|p| p.address)
                .collect(),
            banned: group.members_banned.clone(),
            has_link_password: !group.invite_link_password.is_empty(),
        }
    }

    fn is_banned(&self, service_id: ServiceId) -> bool {
        self.banned.iter().any(|m| m.user_id == service_id)
    }

    fn next_version(&self) -> u32 {
        self.revision + 1
    }
}

/// `avatar_path` stands for `update.avatar`, already uploaded: the CDN path of the
/// new photo, or empty to remove it.
fn group_update_actions<R: Rng + CryptoRng, E: std::error::Error>(
    operations: &GroupOperations,
    clearing_labels: &[Aci],
    update: &GroupUpdate,
    avatar_path: Option<&str>,
    base: &GroupBase,
    rng: &mut R,
) -> Result<group_change::Actions, Error<E>> {
    let creates_link = !base.has_link_password
        && update
            .link_access
            .is_some_and(|access| access != GroupLinkAccess::Off);
    Ok(group_change::Actions {
        version: base.next_version(),
        modify_title: update
            .title
            .as_deref()
            .map(|title| operations.build_modify_title_action(title, rng)),
        modify_description: update
            .description
            .as_deref()
            .map(|description| operations.build_modify_description_action(description, rng)),
        modify_avatar: avatar_path.map(|path| operations.build_modify_avatar_action(path.into())),
        modify_disappearing_message_timer: update.expire_timer_seconds.map(|duration| {
            operations.build_modify_disappearing_messages_timer_action(&Timer { duration }, rng)
        }),
        modify_attributes_access: update
            .attributes_access
            .map(|access| operations.build_modify_attributes_access_action(access.into())),
        modify_member_access: update
            .members_access
            .map(|access| operations.build_modify_members_access_action(access.into())),
        modify_member_label_access: update
            .member_label_access
            .map(|access| operations.build_modify_member_label_access_action(access.into())),
        modify_member_labels: clearing_labels
            .iter()
            .map(|aci| Ok(operations.build_modify_member_label_action(*aci, None, None, rng)?))
            .collect::<Result<_, Error<E>>>()?,
        modify_announcements_only: update
            .announcements_only
            .map(|only| operations.build_modify_announcements_only_action(only)),
        modify_add_from_invite_link_access: update
            .link_access
            .map(|access| operations.build_modify_invite_link_access_action(access.into())),
        modify_invite_link_password: (update.reset_link || creates_link).then(|| {
            operations.build_modify_invite_link_password_action(GroupInviteLink::new_password(rng))
        }),
        ..Default::default()
    })
}

/// Who a membership change bans, and whose ban it lifts: everyone it adds, and
/// the oldest bans when the new ones don't fit.
fn ban_changes(
    base: &GroupBase,
    self_aci: Aci,
    candidates: &[GroupMemberCandidate],
    removed: &[Aci],
) -> (Vec<ServiceId>, Vec<ServiceId>) {
    let to_ban: Vec<_> = removed
        .iter()
        .filter(|aci| **aci != self_aci)
        .map(|aci| ServiceId::from(*aci))
        .filter(|id| !base.is_banned(*id))
        .collect();
    let mut to_unban: Vec<_> = candidates
        .iter()
        .map(|candidate| candidate.service_id)
        .filter(|id| base.is_banned(*id))
        .collect();
    if !to_ban.is_empty() {
        let mut kept: Vec<_> = base
            .banned
            .iter()
            .filter(|m| !to_unban.contains(&m.user_id))
            .collect();
        kept.sort_by_key(|m| m.timestamp);
        let excess = (kept.len() + to_ban.len()).saturating_sub(MAX_BANNED_MEMBERS);
        to_unban.extend(kept.iter().take(excess).map(|m| m.user_id));
    }
    (to_ban, to_unban)
}

fn group_members_actions<E: std::error::Error>(
    operations: &GroupOperations,
    self_aci: Aci,
    candidates: &[GroupMemberCandidate],
    update: &GroupMembersUpdate,
    server_public_params: &ServerPublicParams,
    base: &GroupBase,
) -> Result<group_change::Actions, Error<E>> {
    let unchanged = group_change::Actions {
        version: base.next_version(),
        ..Default::default()
    };
    let mut actions = unchanged.clone();
    for candidate in candidates {
        match &candidate.credential {
            Some(credential) => {
                actions
                    .add_members
                    .push(operations.build_add_member_action_with_credential(
                        credential,
                        Role::Default,
                        server_public_params,
                    ))
            }
            None => actions.add_members_pending_profile_key.push(
                operations.build_add_pending_member_action(
                    candidate.service_id,
                    self_aci,
                    Role::Default,
                )?,
            ),
        }
    }
    let removed: Vec<_> = update
        .remove
        .iter()
        .copied()
        .filter(|aci| base.members.contains(aci))
        .collect();
    for aci in &removed {
        actions
            .delete_members
            .push(operations.build_remove_member_action(*aci)?);
    }
    let still_requesting = |acis: &[Aci]| -> Vec<Aci> {
        acis.iter()
            .copied()
            .filter(|aci| base.requesting.contains(aci))
            .collect()
    };
    for aci in still_requesting(&update.approve) {
        actions
            .promote_members_pending_admin_approval
            .push(operations.build_promote_requesting_member_action(aci, Role::Default)?);
    }
    let denied = still_requesting(&update.deny);
    for aci in &denied {
        actions
            .delete_members_pending_admin_approval
            .push(operations.build_remove_requesting_member_action(*aci)?);
    }
    let shut_out = [removed, denied].concat();
    let (to_ban, to_unban) = ban_changes(base, self_aci, candidates, &shut_out);
    for service_id in to_ban {
        actions
            .add_members_banned
            .push(operations.build_add_banned_member_action(service_id)?);
    }
    for service_id in to_unban {
        actions
            .delete_members_banned
            .push(operations.build_delete_banned_member_action(service_id)?);
    }
    let still_pending = |id: &&ServiceId| base.pending.contains(id);
    for service_id in update.remove_pending.iter().filter(still_pending) {
        actions
            .delete_members_pending_profile_key
            .push(operations.build_remove_pending_member_action(*service_id)?);
    }
    for aci in &update.promote {
        actions
            .modify_member_roles
            .push(operations.build_modify_member_role_action(*aci, Role::Administrator)?);
    }
    for aci in &update.demote {
        actions
            .modify_member_roles
            .push(operations.build_modify_member_role_action(*aci, Role::Default)?);
    }
    if actions == unchanged {
        return Err(Error::EmptyGroupMembersUpdate);
    }
    Ok(actions)
}

fn leave_actions<E: std::error::Error>(
    operations: &GroupOperations,
    self_aci: Aci,
    invitation: Option<ServiceId>,
    promote_to_admin: &[Aci],
    version: u32,
) -> Result<group_change::Actions, Error<E>> {
    let mut actions = group_change::Actions {
        version,
        ..Default::default()
    };
    if let Some(invitation) = invitation {
        actions
            .delete_members_pending_profile_key
            .push(operations.build_remove_pending_member_action(invitation)?);
        return Ok(actions);
    }
    for aci in promote_to_admin {
        actions
            .modify_member_roles
            .push(operations.build_modify_member_role_action(*aci, Role::Administrator)?);
    }
    actions
        .delete_members
        .push(operations.build_remove_member_action(self_aci)?);
    Ok(actions)
}

/// Whether leaving now would leave members behind with no administrator among them.
fn leave_orphans_the_group(group: &Group, self_aci: Aci, promote_to_admin: &[Aci]) -> bool {
    let mut others = group
        .members
        .iter()
        .filter(|m| m.aci != self_aci)
        .peekable();
    others.peek().is_some()
        && !others.any(|m| m.role == Role::Administrator || promote_to_admin.contains(&m.aci))
}

pub(super) async fn load_group<S: Store>(
    store: &S,
    master_key: GroupMasterKeyBytes,
) -> Option<Group> {
    match store.group(master_key).await {
        Ok(Some(group)) => {
            debug!(group_name =? group.title, "loaded group from local db");
            Some(group)
        }
        Ok(None) => None,
        Err(error) => {
            warn!(%error, "failed to retrieve group from local db");
            None
        }
    }
}

/// Fetches the group from the server over `local` and stores it; when the fetch
/// fails the stored copy, if any, is what the caller gets.
async fn refresh_group<S: Store>(
    store: &S,
    groups_manager: &mut GroupsManager<GroupCredentials>,
    progress: &QueueProgress,
    master_key: GroupMasterKeyBytes,
    local: Option<Group>,
    self_aci: Aci,
) -> Result<Option<Group>, Error<S::Error>> {
    debug!("fetching and saving group");
    match fetch_and_store_group(store, groups_manager, progress, master_key, local, self_aci).await
    {
        Ok(group) => Ok(group),
        Err(error) => {
            warn!(%error, "failed to fetch encrypted group");
            Ok(store.group(master_key).await?)
        }
    }
}

/// Fetches the newest state of a group and stores it, for hydration and for a send. The
/// caller must not hold [`QueueProgress::moving`]: this takes it, once it has the state.
pub(super) async fn fetch_and_store_group<S: Store>(
    store: &S,
    groups_manager: &mut GroupsManager<GroupCredentials>,
    progress: &QueueProgress,
    master_key: GroupMasterKeyBytes,
    local: Option<Group>,
    self_aci: Aci,
) -> Result<Option<Group>, Error<S::Error>> {
    let group = match fetch_newest_group(groups_manager, master_key, local, self_aci).await? {
        Newest::State(group) | Newest::Refused(Some(group)) => group,
        Newest::Refused(None) => {
            warn!("the group is no longer stored; nothing to record");
            return Ok(None);
        }
    };
    let _moving = progress.moving(&master_key).await;
    save_newest(store, progress, master_key, group)
        .await
        .map(Some)
}

/// What the server says of a group when asked for its newest state.
pub(super) enum Newest {
    State(Group),
    /// The server refuses the group (403, or 404 for one that no longer exists): what
    /// Signal-Desktop records as left. That is the local copy, if there is one, minus
    /// this account, and no longer waiting for a hydration that will never come.
    Refused(Option<Group>),
}

/// Fetches the newest state of a group, without storing it. The credential is checked
/// before the group so that an unauthorised account surfaces as `Unauthorized` from here
/// rather than as every group refusing it — 401 and 403 both arrive as that variant.
pub(super) async fn fetch_newest_group<E: std::error::Error>(
    groups_manager: &mut GroupsManager<GroupCredentials>,
    master_key: GroupMasterKeyBytes,
    local: Option<Group>,
    self_aci: Aci,
) -> Result<Newest, Error<E>> {
    // Seeded from the OS rather than `rand::rng()` so the future stays `Send`: a
    // `ThreadRng` temporary living across the awaits below would make this future,
    // and everything calling it, `!Send` for no reason.
    let mut csprng = StdRng::from_os_rng();
    groups_manager
        .get_authorization_for_today(
            &mut csprng,
            GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master_key)),
        )
        .await?;

    match fetch_group::<E>(groups_manager, &mut csprng, master_key.as_ref()).await {
        Ok(server) => Ok(Newest::State(Group::from_server(server, local.as_ref()))),
        Err(Error::ServiceError(ServiceError::Unauthorized | ServiceError::NotFoundError)) => {
            info!("the group server refused the group; it counts as left");
            Ok(Newest::Refused(local.map(|mut left| {
                left.mark_denied(self_aci);
                left
            })))
        }
        Err(e) => Err(e),
    }
}

/// The sync message body that tells the other devices about an install or a
/// removal.
fn pack_operation(
    pack_id: &[u8],
    pack_key: &[u8],
    operation: sticker_pack_operation::Type,
) -> StickerPackOperation {
    StickerPackOperation {
        pack_id: Some(pack_id.to_vec()),
        pack_key: Some(pack_key.to_vec()),
        r#type: Some(operation as i32),
    }
}

/// Fetches a sticker pack's manifest and saves the pack as installed. The
/// stickers' images are not downloaded; [`download_sticker`] fetches one when it
/// is needed.
async fn download_sticker_pack<C: ContentsStore>(
    mut store: C,
    mut unidentified_websocket: SignalWebSocket<websocket::Unidentified>,
    operation: &StickerPackOperation,
) -> Result<StickerPack, Error<C::ContentsStoreError>> {
    debug!("downloading sticker pack");
    let pack_key = operation.pack_key();
    let pack_id = operation.pack_id();
    let manifest =
        fetch_sticker_pack_manifest::<C>(&mut unidentified_websocket, pack_id, pack_key).await?;

    let sticker_pack = StickerPack {
        id: pack_id.to_vec(),
        key: pack_key.to_vec(),
        manifest,
    };

    store.add_sticker_pack(&sticker_pack).await?;

    Ok(sticker_pack)
}

/// Downloads and decrypts a sticker pack manifest
async fn fetch_sticker_pack_manifest<C: ContentsStore>(
    unidentified_websocket: &mut SignalWebSocket<websocket::Unidentified>,
    pack_id: &[u8],
    pack_key: &[u8],
) -> Result<StickerPackManifest, Error<C::ContentsStoreError>> {
    let key = derive_key(pack_key)?;

    let mut ciphertext = Vec::new();

    let size_bytes = unidentified_websocket
        .get_sticker_pack_manifest(&hex::encode(pack_id))
        .await?
        .read_to_end(&mut ciphertext)
        .await?;

    trace!(size_bytes, "downloaded encrypted sticker pack manifest");

    decrypt_in_place(key, &mut ciphertext)?;

    Ok(
        libsignal_service::proto::Pack::decode(ciphertext.as_slice())
            .map_err(ProvisioningError::from)?
            .into(),
    )
}

/// Downloads and decrypts a single sticker
async fn download_sticker<C: ContentsStore>(
    unidentified_websocket: &mut SignalWebSocket<websocket::Unidentified>,
    pack_id: &[u8],
    pack_key: &[u8],
    sticker_id: u32,
) -> Result<Vec<u8>, Error<C::ContentsStoreError>> {
    let key = derive_key(pack_key)?;

    let mut sticker_stream = unidentified_websocket
        .get_sticker(&hex::encode(pack_id), sticker_id)
        .await?;

    let mut ciphertext = Vec::new();
    let size_bytes = sticker_stream.read_to_end(&mut ciphertext).await?;

    trace!(size_bytes, "downloaded encrypted sticker");

    decrypt_in_place(key, &mut ciphertext)?;

    Ok(ciphertext)
}

/// Save a message into the store.
/// Note that `override_thread` can be used to specify the thread the message will be stored in.
/// This is required when storing outgoing messages, as in this case the appropriate storage place cannot be derived from the message itself.
/// Whether the receive loop drops this message because its sender, or the
/// group it belongs to, is blocked. The rules are [`ignores_blocked`]; this
/// looks up what they need.
///
/// Blocked state is the `blocked` flag on the contact and group rows, the
/// same flags the storage service publishes. The contact is looked up by the
/// sender's service id as the envelope names it.
async fn is_blocked_content<S: Store>(
    store: &S,
    content: &Content,
) -> Result<bool, S::ContentsStoreError> {
    if !matches!(
        content.body,
        ContentBody::DataMessage(_)
            | ContentBody::EditMessage(_)
            | ContentBody::CallMessage(_)
            | ContentBody::TypingMessage(_)
            | ContentBody::StoryMessage(_)
    ) {
        return Ok(false);
    }

    let sender_blocked = is_blocked_sender(store, &content.metadata.sender).await?;
    let group_blocked = match named_group(&content.body) {
        Some(GroupRef::MasterKey(key)) => group_by_master_key(store, Some(key))
            .await?
            .map(|group| group.blocked),
        Some(GroupRef::Id(id)) => group_by_id(store, id).await?.map(|group| group.blocked),
        None => None,
    };
    Ok(ignores_blocked(
        &content.body,
        sender_blocked,
        group_blocked,
    ))
}

/// The group a message belongs to, as the message names it: data, edit and
/// story messages carry the master key, typing messages only the group id.
#[derive(Debug, PartialEq, Eq)]
enum GroupRef<'a> {
    MasterKey(&'a [u8]),
    Id(&'a [u8]),
}

/// The context that carries a signed change to the group.
pub(super) fn group_context(
    master_key: &GroupMasterKeyBytes,
    revision: u32,
    change: &libsignal_service::proto::GroupChange,
) -> GroupContextV2 {
    GroupContextV2 {
        master_key: Some(master_key.to_vec()),
        revision: Some(revision),
        group_change: Some(change.encode_to_vec()),
    }
}

/// Put the group's context on a group message.
///
/// Signal-Android routes a data message without one to the sender's 1:1
/// chat, and a story without one becomes a personal story. A context that
/// carries a signed `group_change` is kept: that change is what the
/// recipients apply, and replacing the context would drop it. Any other
/// context is set to the group's own, so a missing key, another group's key
/// or a stale revision can't misroute the message. An edit carries its data
/// message inside; a typing message names the group by its id.
fn stamp_group_context(body: &mut ContentBody, master_key: &GroupMasterKeyBytes, revision: u32) {
    let context = || GroupContextV2 {
        master_key: Some(master_key.to_vec()),
        revision: Some(revision),
        group_change: None,
    };
    match body {
        ContentBody::DataMessage(message)
        | ContentBody::EditMessage(EditMessage {
            data_message: Some(message),
            ..
        }) => {
            if message
                .group_v2
                .as_ref()
                .is_none_or(|existing| existing.group_change.is_none())
            {
                message.group_v2 = Some(context());
            }
        }
        ContentBody::StoryMessage(story) => story.group = Some(context()),
        ContentBody::TypingMessage(typing) => {
            typing.group_id = Some(group_id(*master_key));
        }
        _ => {}
    }
}

/// The context of a group message that carries a signed group change, the only
/// group message that goes to people who aren't members.
pub(super) fn signed_group_change(body: &ContentBody) -> Option<&GroupContextV2> {
    match body {
        ContentBody::DataMessage(message) => message
            .group_v2
            .as_ref()
            .filter(|context| context.group_change.is_some()),
        _ => None,
    }
}

/// Who a group message goes to: every member but us. A group change also goes to
/// the pending invitees, who learn of the invitation and read the master key from
/// it, and to everyone it removes, who would otherwise still think they are in the
/// group. Signal-Android and Signal-Desktop do the same.
fn group_recipients(
    group: &Group,
    self_id: ServiceId,
    change: Option<&GroupContextV2>,
) -> Vec<ServiceId> {
    let mut recipients: Vec<_> = group
        .members
        .iter()
        .map(|member| ServiceId::from(member.aci))
        .collect();
    if let Some(change) = change {
        recipients.extend(group.pending_members.iter().map(|p| p.service_id()));
        for removed in removed_by(change) {
            if !recipients.contains(&removed) {
                recipients.push(removed);
            }
        }
    }
    recipients.retain(|id| *id != self_id);
    recipients
}

/// The members, invitees and people asking to join that a group change removes.
fn removed_by(change: &GroupContextV2) -> Vec<ServiceId> {
    let changes = match decrypt_group_context_changes(change) {
        Ok(changes) => changes,
        Err(error) => {
            warn!(%error, "can't read who a group change removes, so they won't be told");
            None
        }
    };
    changes
        .into_iter()
        .flat_map(|changes| changes.changes)
        .filter_map(|change| match change {
            GroupChange::DeleteMember(aci) | GroupChange::DeleteRequestingMember(aci) => {
                Some(aci.into())
            }
            GroupChange::DeletePendingMember(id) => Some(id),
            _ => None,
        })
        .collect()
}

fn named_group(body: &ContentBody) -> Option<GroupRef<'_>> {
    match body {
        ContentBody::DataMessage(message)
        | ContentBody::EditMessage(EditMessage {
            data_message: Some(message),
            ..
        }) => message
            .group_v2
            .as_ref()?
            .master_key
            .as_deref()
            .map(GroupRef::MasterKey),
        ContentBody::StoryMessage(story) => story
            .group
            .as_ref()?
            .master_key
            .as_deref()
            .map(GroupRef::MasterKey),
        ContentBody::TypingMessage(typing) => typing.group_id.as_deref().map(GroupRef::Id),
        _ => None,
    }
}

/// Signal-Android's `MessageContentProcessor.shouldIgnore`, on what we know
/// about the sender and the group. `group_blocked` is `None` when the message
/// names no group, or one we don't know.
///
/// - A data or edit message is dropped in a blocked group, and from a blocked
///   sender. The exception is a group update that carries a signed group
///   change: it is kept even from a member we blocked, so the group's
///   membership and settings stay current. In a group we don't know yet, only
///   the sender counts.
/// - A call message is dropped from a blocked sender.
/// - A typing message is dropped from a blocked sender, and in a blocked group.
/// - A story is dropped in a blocked group, and from a blocked sender.
/// - Everything else (sync messages, receipts, retry requests, sender key
///   distribution) is always processed.
fn ignores_blocked(body: &ContentBody, sender_blocked: bool, group_blocked: Option<bool>) -> bool {
    match body {
        ContentBody::DataMessage(message)
        | ContentBody::EditMessage(EditMessage {
            data_message: Some(message),
            ..
        }) => match group_blocked {
            Some(true) => true,
            Some(false) => {
                let signed_change = message
                    .group_v2
                    .as_ref()
                    .is_some_and(|context| context.group_change.is_some());
                sender_blocked && !signed_change
            }
            None => sender_blocked,
        },
        ContentBody::CallMessage(_) => sender_blocked,
        ContentBody::TypingMessage(_) | ContentBody::StoryMessage(_) => {
            sender_blocked || group_blocked == Some(true)
        }
        _ => false,
    }
}

/// Whether the receive loop drops this message because a member who isn't an
/// admin sent it to a group where only admins can send. `group` is the group
/// the message names, as it stands after the message's own group update.
///
/// A message is dropped when it posts something ([`posts_content`]), and so
/// is a typing message. Reactions, deletes, poll votes, group changes and
/// timer updates go through.
///
/// Edits are held to the same rule, which neither Signal-Android nor
/// Signal-Desktop does: they never show an edit of a message they don't
/// have, but a client may show one as a new message, and the edit of a
/// dropped post would bring it back. A sent transcript of our own message or
/// edit is held to it too, as Signal-Desktop does: the rest of the group
/// dropped that message, so our other devices must not show it as sent.
fn ignores_announcement_only(body: &ContentBody, group: &Group, sender: &ServiceId) -> bool {
    group.announcements_only
        && !sender.aci().is_some_and(|aci| group.is_admin(aci))
        && match body {
            ContentBody::TypingMessage(_) => true,
            _ => posted_message(body).is_some_and(posts_content),
        }
}

/// Whether a data message posts something to the chat: what Signal-Android
/// drops from a non-admin (`hasDisallowedAnnouncementOnlyContent`: a body,
/// attachments, a quote, a link preview, body ranges or a sticker), plus a
/// contact card and a new poll, which Signal-Desktop drops as well.
fn posts_content(message: &DataMessage) -> bool {
    message.body.is_some()
        || !message.attachments.is_empty()
        || message.quote.is_some()
        || !message.preview.is_empty()
        || !message.body_ranges.is_empty()
        || message.sticker.is_some()
        || !message.contact.is_empty()
        || message.poll_create.is_some()
}

async fn is_blocked_sender<S: Store>(
    store: &S,
    sender: &ServiceId,
) -> Result<bool, S::ContentsStoreError> {
    Ok(store
        .contact_by_id(sender)
        .await?
        .is_some_and(|contact| contact.blocked))
}

async fn group_by_master_key<S: Store>(
    store: &S,
    master_key: Option<&[u8]>,
) -> Result<Option<Group>, S::ContentsStoreError> {
    let Some(master_key) = master_key.and_then(|key| GroupMasterKeyBytes::try_from(key).ok())
    else {
        return Ok(None);
    };
    store.group(master_key).await
}

pub(super) async fn group_by_id<S: Store>(
    store: &S,
    id: &[u8],
) -> Result<Option<Group>, S::ContentsStoreError> {
    let Ok(id) = <&[u8; 32]>::try_from(id) else {
        return Ok(None);
    };
    match store.group_by_group_id(id).await? {
        Some(master_key) => store.group(master_key).await,
        None => Ok(None),
    }
}

pub(super) async fn save_message<S: Store>(
    store: &mut S,
    identified_websocket: &mut websocket::SignalWebSocket<websocket::Identified>,
    message: Content,
    override_thread: Option<Thread>,
) -> Result<(), Error<S::Error>> {
    // derive the thread from the message type. For sync group call_events,
    // the wire-format `conversation_id` is the 32-byte derived group_id; we
    // ask the store to translate it back to a Thread::Group via the master_key
    // index. Falls back to Thread::try_from for non-call content and for
    // unresolved/adhoc cases (which still land in sync-self for now).
    let received = override_thread.is_none();
    let thread = match override_thread {
        Some(t) => t,
        None => match crate::model::calls::resolve_call_thread(&message, store).await? {
            Some(t) => t,
            None => Thread::try_from(&message)?,
        },
    };

    // only save DataMessage and SynchronizeMessage (sent)
    let message = match message.body {
        ContentBody::DecryptionErrorMessage(e) => {
            warn!(error = ?e, "was asked to save a DecryptionErrorMessage; this should not happen");
            None
        }
        ContentBody::NullMessage(_) => Some(message),
        ContentBody::DataMessage(
            ref data_message @ DataMessage {
                ref profile_key, ..
            },
        )
        | ContentBody::SynchronizeMessage(SyncMessage {
            content:
                Some(SyncContent::Sent(sync_message::Sent {
                    message:
                        Some(
                            ref data_message @ DataMessage {
                                ref profile_key, ..
                            },
                        ),
                    ..
                })),
            ..
        }) => {
            // update recipient profile key if changed
            if let Some(profile_key_bytes) = profile_key.clone().and_then(|p| p.try_into().ok()) {
                let sender = message.metadata.sender;
                let profile_key = ProfileKey::create(profile_key_bytes);
                debug!(sender = %sender.service_id_string(), "inserting profile key for");

                // Either:
                // - insert a new contact with the profile information
                // - update the contact if the profile key has changed
                // TODO: mark this contact as "created by us" maybe to know whether we should update it or not
                // NOTE: this needs to happen in the background!
                let store_inner = store.clone();
                let websocket_inner = identified_websocket.clone();
                let timer = timer_for_sender(&thread, &sender, data_message);
                tokio::spawn(async move {
                    if let Err(error) = upsert_contact_from_profile(
                        store_inner,
                        websocket_inner,
                        sender,
                        profile_key,
                        timer,
                    )
                    .await
                    {
                        error!(%error, "failed to upsert newly seen contact!");
                    }
                });
            }

            // Note: The expire timer fields of data messages are only for contacts.
            // A group's timer is part of the group, which its messages keep up to date.
            if let Thread::Contact(_) = thread {
                let version = data_message.expire_timer_version.unwrap_or(1);
                store
                    .update_expire_timer(
                        &thread,
                        data_message.expire_timer.unwrap_or_default(),
                        version,
                    )
                    .await?;
            }

            match data_message {
                DataMessage {
                    delete:
                        Some(Delete {
                            target_sent_timestamp: Some(ts),
                        }),
                    ..
                } => {
                    // Soft-delete is handled by the app layer; preserve the original content.
                    if let Some(_existing_msg) = store.message(&thread, *ts).await? {
                        debug!(%thread, ts, "message in thread deleted (soft-delete handled by app)");
                        None
                    } else {
                        warn!(%thread, ts, "could not find message to delete in thread");
                        None
                    }
                }
                DataMessage {
                    admin_delete: Some(_),
                    ..
                } => {
                    // Whether the sender is a group admin, and what the delete
                    // does to the message, is up to the app layer.
                    debug!(%thread, "admin delete left to the app");
                    None
                }
                _ => Some(message),
            }
        }
        ContentBody::SynchronizeMessage(SyncMessage {
            content: Some(SyncContent::DeleteForMe(ref delete)),
            ..
        }) => {
            // The named messages are addressed by the time a peer knows them by,
            // which for an edited message is its latest edit; only the client can
            // map that back to the row it holds, so the client deletes. The sync
            // itself is not a message and is not stored.
            trace!(
                deletes = delete.message_deletes.len(),
                "delete-for-me left to the client"
            );
            None
        }
        ContentBody::EditMessage(EditMessage {
            target_sent_timestamp: Some(ts),
            data_message: Some(data_message),
        })
        | ContentBody::SynchronizeMessage(SyncMessage {
            content:
                Some(SyncContent::Sent(sync_message::Sent {
                    edit_message:
                        Some(EditMessage {
                            target_sent_timestamp: Some(ts),
                            data_message: Some(data_message),
                        }),
                    ..
                })),
            ..
        }) => {
            if let Some(mut existing_msg) = store.message(&thread, ts).await? {
                existing_msg.metadata = message.metadata;
                existing_msg.body = ContentBody::EditMessage(EditMessage {
                    target_sent_timestamp: Some(ts),
                    data_message: Some(data_message),
                });
                trace!(%thread, ts, "message in thread edited");
                Some(existing_msg)
            } else {
                warn!(%thread, ts, "could not find edited message");
                None
            }
        }
        // Received offers and hangups start and end a call; the rest of the signaling is transient.
        // Our own calls are recorded by `CallEvent`s.
        ContentBody::CallMessage(CallMessage { offer: Some(_), .. })
        | ContentBody::CallMessage(CallMessage {
            hangup: Some(_), ..
        }) if received => Some(message),
        ContentBody::CallMessage(_) => None,
        ContentBody::SynchronizeMessage(SyncMessage {
            content: Some(SyncContent::CallEvent(_)),
            ..
        }) => Some(message),
        ContentBody::SynchronizeMessage(msg) => {
            trace!(
                ?msg,
                "skipping saving sync message without interesting fields"
            );
            None
        }
        ContentBody::ReceiptMessage(_) => Some(message),
        ContentBody::TypingMessage(msg) => {
            debug!(?msg, "skipping saving typing message");
            None
        }
        ContentBody::StoryMessage(msg) => {
            debug!(?msg, "skipping story message");
            None
        }
        ContentBody::EditMessage(msg) => {
            debug!(?msg, "invalid edited");
            None
        }
    };

    if let Some(message) = message {
        store.save_message(&thread, message).await?;
    }

    Ok(())
}

/// The ACI a contact's storage record is kept under, which a PNI doesn't have.
fn contact_record_aci<E: std::error::Error>(service_id: &ServiceId) -> Result<Aci, Error<E>> {
    service_id.aci().ok_or(Error::PniHasNoContactRecord)
}

/// Keep the identity key of each PNI another device of ours wrote to, which later proves
/// that an ACI belongs to the same person. As on Signal-Desktop, a key we hold already stays.
async fn save_pni_identities(
    store: &mut impl IdentityKeyStore,
    body: &ContentBody,
) -> Result<(), SignalProtocolError> {
    let ContentBody::SynchronizeMessage(SyncMessage {
        content: Some(SyncContent::Sent(sent)),
        ..
    }) = body
    else {
        return Ok(());
    };
    for status in &sent.unidentified_status {
        let (Some(ServiceId::Pni(pni)), Some(key)) = (
            status.parse_destination_service_id(),
            status.destination_pni_identity_key.as_deref(),
        ) else {
            continue;
        };
        let key = match IdentityKey::decode(key) {
            Ok(key) => key,
            Err(error) => {
                warn!(%error, "ignoring an invalid PNI identity key");
                continue;
            }
        };
        let address =
            ProtocolAddress::new(ServiceId::Pni(pni).service_id_string(), *DEFAULT_DEVICE_ID);
        if store.get_identity(&address).await?.is_none() {
            store.save_identity(&address, &key).await?;
        }
    }
    Ok(())
}

async fn upsert_contact_from_profile<S: Store>(
    mut store: S,
    mut identified_websocket: SignalWebSocket<websocket::Identified>,
    sender: ServiceId,
    profile_key: ProfileKey,
    timer: Option<MessageTimer>,
) -> Result<(), Error<<S as Store>::Error>> {
    if store.contact_by_id(&sender).await?.is_none()
        || store
            .profile_key(&sender)
            .await?
            .is_none_or(|p| p.bytes != profile_key.bytes)
    {
        if let Some(aci) = sender.aci() {
            let sender_uuid: Uuid = aci.into();
            let fetch_name = async {
                let encrypted_profile = identified_websocket
                    .retrieve_profile_by_id(aci, Some(profile_key))
                    .await?;
                let profile = ProfileCipher::new(profile_key).decrypt(encrypted_profile)?;
                Ok::<_, Error<S::Error>>(profile.name.map(|name| name.to_string()))
            };
            let load = async { Ok(store.contact_by_id(&sender).await?) };
            let contact =
                contact_with_profile(sender_uuid, profile_key, timer, fetch_name, load).await?;

            info!(%sender_uuid, "saved contact on first sight");

            store.save_contact(&contact).await?;
            store.upsert_profile_key(&sender_uuid, profile_key).await?;
        } else {
            debug!("not storing profile for PNI contact");
        }
    }
    Ok(())
}

/// The disappearing-message timer a message carries.
#[derive(Debug, Clone, Copy, PartialEq)]
struct MessageTimer {
    seconds: u32,
    version: Option<u32>,
}

/// The timer a message sets for our 1:1 chat with its sender. One in a group, or one we
/// sent from another device, carries the timer of the chat it is in instead.
fn timer_for_sender(
    thread: &Thread,
    sender: &ServiceId,
    message: &DataMessage,
) -> Option<MessageTimer> {
    matches!(thread, Thread::Contact(contact) if contact == sender).then(|| MessageTimer {
        seconds: message.expire_timer.unwrap_or_default(),
        version: message.expire_timer_version,
    })
}

/// The contact to save once their profile is fetched. It is loaded after the fetch, never
/// before: a block, mute or archive made while we wait would be undone by the older copy.
/// Signal-Desktop and Signal-iOS also change only the profile's own fields.
async fn contact_with_profile<E>(
    uuid: Uuid,
    profile_key: ProfileKey,
    timer: Option<MessageTimer>,
    fetch_name: impl Future<Output = Result<Option<String>, E>>,
    load: impl Future<Output = Result<Option<Contact>, E>>,
) -> Result<Contact, E> {
    let fetched_name = fetch_name.await?.unwrap_or_default();
    let mut contact = load.await?.unwrap_or_else(|| Contact::minimal(uuid));

    // A profile with no name says nothing about what this contact is called:
    // the profile name proper lives in `signal_profiles` (written by
    // `save_profile` on the same fetch), and `Contact::name` is the weaker
    // fallback *below* it in display order. Blanking it on a nameless profile
    // dropped that fallback for nothing — the same reasoning as
    // `merge_contact_from_snapshot`, on the receive path instead of a sync.
    if !fetched_name.is_empty() {
        contact.name = fetched_name;
    }
    contact.profile_key = profile_key.bytes.to_vec();
    if let Some(timer) = timer {
        // A newer timer may have been set during the fetch. The version a contact starts at
        // says nothing about its timer, so it can't make the message's older: chats start at 1.
        let stored = contact.expire_timer_version;
        let version = timer.version.unwrap_or(stored);
        if version >= stored || stored == default_expire_timer_version() {
            contact.expire_timer = timer.seconds;
        }
        // Never lower: `Store::update_expire_timer` would let a stale update win later.
        contact.expire_timer_version = version.max(stored);
    }
    Ok(contact)
}

/// Whether a request failed because its connection went away rather than
/// because the server refused it.
fn connection_dropped(error: &ServiceError) -> bool {
    use libsignal_service::tonic::Code;
    match error {
        ServiceError::WsClosing { .. } => true,
        ServiceError::Grpc(status) => matches!(
            status.code(),
            Code::Unavailable | Code::Cancelled | Code::Unknown | Code::Internal
        ),
        _ => false,
    }
}

/// What this device can do, as the server records it for each device.
fn device_capabilities() -> DeviceCapabilities {
    DeviceCapabilities {
        storage: true,
        transfer: false,
        attachment_backfill: false,
        spqr: true,
        profiles_v2: false,
        username_change_sync_message: true,
    }
}

/// Tells the server about this device, on every connect.
///
/// A linked device sends only its capabilities, as Signal-Desktop does after each connect. The
/// account attributes also carry the registration lock, phone-number discoverability, sealed
/// sender access and the unidentified access key, which the server applies to the whole account
/// whichever device sends them: from a linked device they switched the registration lock off and
/// overrode the privacy settings the primary had set. Those belong to the primary, which also
/// sets the access key whenever it rotates the profile key.
async fn register_device<S: Store>(
    account_manager: &mut AccountManager,
    store: &S,
    data: &RegistrationData,
    registration_type: RegistrationType,
) -> Result<(), Error<S::Error>> {
    match registration_type {
        RegistrationType::Secondary => {
            trace!("setting device capabilities");
            account_manager
                .set_device_capabilities(&device_capabilities())
                .await?;
            Ok(())
        }
        RegistrationType::Primary => set_account_attributes(account_manager, store, data).await,
    }
}

async fn set_account_attributes<S: Store>(
    account_manager: &mut AccountManager,
    store: &S,
    data: &RegistrationData,
) -> Result<(), Error<S::Error>> {
    trace!("setting account attributes");

    let pni_registration_id = data.pni_registration_id.ok_or(Error::RelinkNecessary)?;

    let name = if let Some(device_name) = data.device_name() {
        let aci_key_pair = store.aci_protocol_store().get_identity_key_pair().await?;
        let mut rng = rng();
        Some(encrypt_device_name(
            &mut rng,
            device_name,
            aci_key_pair.identity_key(),
        )?)
    } else {
        None
    };

    account_manager
        .set_account_attributes(AccountAttributes {
            fetches_messages: true,
            registration_id: data.registration_id,
            pni_registration_id,
            name,
            registration_lock: None,
            unidentified_access_key: Some(data.profile_key.derive_access_key().to_vec()),
            unrestricted_unidentified_access: false,
            capabilities: Some(device_capabilities()),
            discoverable_by_phone_number: true,
            recovery_password: None,
            video: false,
            voice: false,
        })
        .await?;

    trace!("done setting account attributes");
    Ok(())
}

async fn register_pre_keys<S: Store>(
    store: &S,
    account_manager: &mut AccountManager,
) -> Result<(), Error<S::Error>> {
    trace!("registering pre keys");

    register_pre_keys_kind(
        account_manager,
        &mut store.aci_protocol_store(),
        ServiceIdKind::Aci,
    )
    .await
    .map_err(Error::ServiceError)?;
    register_pre_keys_kind(
        account_manager,
        &mut store.pni_protocol_store(),
        ServiceIdKind::Pni,
    )
    .await
    .map_err(Error::ServiceError)?;

    trace!("registered pre keys");
    Ok(())
}

async fn register_pre_keys_kind<S: PreKeysStore>(
    account_manager: &mut AccountManager,
    store: &mut S,
    kind: ServiceIdKind,
) -> Result<(), libsignal_service::push_service::ServiceError> {
    // Nothing to ask when the schedule rotates them anyway.
    let due = store.signed_pre_keys_due_for_rotation().await?;

    // The server hashes the keys we last published; a mismatch means it holds
    // something other than what the store marks active (a lost upload, a restore),
    // and only a fresh rotation brings the two back together.
    if !due && !account_manager.check_pre_keys(store, kind).await? {
        warn!(?kind, "active pre-keys do not match the server, rotating");
        account_manager.rotate_signed_pre_keys(store, kind).await?;

        if !account_manager.check_pre_keys(store, kind).await? {
            error!(
                ?kind,
                "active pre-keys do not match the server even after rotation"
            );
        }
    }

    account_manager.update_pre_key_bundle(store, kind).await?;

    trace!("registered pre keys");
    Ok(())
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("Time went backwards")
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::{
        io,
        pin::Pin,
        task::{Context, Poll},
    };

    use futures::io::{AsyncRead, Cursor};

    use crate::model::groups::GroupAccess;

    fn member(aci: Aci, role: Role) -> crate::model::groups::Member {
        crate::model::groups::Member {
            aci,
            role,
            profile_key: None,
            joined_at_revision: 0,
            label: None,
            label_emoji: None,
        }
    }

    fn text() -> DataMessage {
        DataMessage {
            body: Some("hi".into()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn changes_made_while_a_profile_is_fetched_are_kept() {
        let uuid = Uuid::from_u128(1);
        let key = ProfileKey::create([7; 32]);
        let stored = std::sync::Mutex::new(Some(Contact::minimal(uuid)));
        let fetch_name = async {
            tokio::task::yield_now().await;
            *stored.lock().unwrap() = Some(Contact {
                blocked: true,
                archived: true,
                muted_until_timestamp: 5,
                ..Contact::minimal(uuid)
            });
            Ok::<_, ()>(Some("Ana".to_string()))
        };
        let load = async { Ok(stored.lock().unwrap().take()) };

        let contact = contact_with_profile(uuid, key, None, fetch_name, load)
            .await
            .unwrap();

        assert!(contact.blocked && contact.archived);
        assert_eq!(contact.muted_until_timestamp, 5);
        assert_eq!(contact.name, "Ana");
        assert_eq!(contact.profile_key, key.bytes.to_vec());
    }

    fn edit(message: DataMessage) -> ContentBody {
        ContentBody::EditMessage(EditMessage {
            target_sent_timestamp: Some(1),
            data_message: Some(message),
        })
    }

    fn labelled(aci: Aci, role: Role) -> crate::model::groups::Member {
        crate::model::groups::Member {
            label: Some("Treasurer".into()),
            ..member(aci, role)
        }
    }

    fn group_with(members: Vec<crate::model::groups::Member>) -> Group {
        Group {
            title: None,
            avatar: None,
            disappearing_messages_timer: None,
            access_control: None,
            revision: 1,
            members,
            pending_members: vec![],
            requesting_members: vec![],
            invite_link_password: vec![],
            description: None,
            announcements_only: false,
            needs_hydration: false,
            blocked: false,
            whitelisted: false,
            archived: false,
            marked_unread: false,
            muted_until_timestamp: 0,
            dont_notify_for_mentions_if_muted: false,
            hide_story: false,
            story_send_mode: 0,
        }
    }

    fn group_with_member_label_access(
        access: AccessRequired,
        members: Vec<crate::model::groups::Member>,
    ) -> Group {
        Group {
            access_control: Some(crate::model::groups::AccessControl {
                attributes: AccessRequired::Member,
                members: AccessRequired::Member,
                add_from_invite_link: AccessRequired::Unsatisfiable,
                member_label: access,
            }),
            ..group_with(members)
        }
    }

    fn operations() -> GroupOperations {
        GroupOperations::new(GroupSecretParams::derive_from_master_key(
            GroupMasterKey::new([7u8; 32]),
        ))
    }

    fn update_actions(
        clearing_labels: &[Aci],
        update: &GroupUpdate,
        avatar_path: Option<&str>,
        version: u32,
    ) -> group_change::Actions {
        group_update_actions::<_, io::Error>(
            &operations(),
            clearing_labels,
            update,
            avatar_path,
            &GroupBase {
                revision: version - 1,
                ..Default::default()
            },
            &mut StdRng::from_os_rng(),
        )
        .unwrap()
    }

    #[test]
    fn the_last_admin_may_not_leave_members_behind_unpromoted() {
        let me = Aci::from(Uuid::from_u128(1));
        let other = Aci::from(Uuid::from_u128(2));
        let group = group_with(vec![
            member(me, Role::Administrator),
            member(other, Role::Default),
        ]);
        assert!(leave_orphans_the_group(&group, me, &[]));
        assert!(!leave_orphans_the_group(&group, me, &[other]));

        let with_another_admin = group_with(vec![
            member(me, Role::Administrator),
            member(other, Role::Administrator),
        ]);
        assert!(!leave_orphans_the_group(&with_another_admin, me, &[]));

        let alone = group_with(vec![member(me, Role::Administrator)]);
        assert!(!leave_orphans_the_group(&alone, me, &[]));
    }

    #[test]
    fn membership_actions_invite_without_a_credential_and_carry_the_rest() {
        let operations = GroupOperations::new(GroupSecretParams::derive_from_master_key(
            GroupMasterKey::new([7u8; 32]),
        ));
        let me = Aci::from(Uuid::from_u128(1));
        let invitee = ServiceId::from(Aci::from(Uuid::from_u128(2)));
        let removed = Aci::from(Uuid::from_u128(3));
        let promoted = Aci::from(Uuid::from_u128(4));
        let update = GroupMembersUpdate {
            add: vec![invitee],
            remove: vec![removed],
            promote: vec![promoted],
            ..Default::default()
        };
        let candidates = vec![GroupMemberCandidate {
            service_id: invitee,
            credential: None,
        }];
        let params =
            ServiceConfiguration::from(SignalServers::Staging).zkgroup_server_public_params;

        let actions = group_members_actions::<std::io::Error>(
            &operations,
            me,
            &candidates,
            &update,
            &params,
            &GroupBase {
                revision: 4,
                members: vec![me, removed, promoted],
                banned: vec![],
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(actions.version, 5);
        assert!(actions.add_members.is_empty());
        assert_eq!(actions.add_members_pending_profile_key.len(), 1);
        assert!(actions.delete_members_banned.is_empty());
        assert_eq!(actions.delete_members.len(), 1);
        assert_eq!(
            actions.add_members_banned,
            vec![operations
                .build_add_banned_member_action(removed.into())
                .unwrap()]
        );
        assert_eq!(actions.modify_member_roles.len(), 1);
        assert_eq!(
            actions.modify_member_roles[0].role,
            i32::from(Role::Administrator)
        );
    }

    fn banned(user_id: ServiceId, timestamp: u64) -> BannedMember {
        BannedMember { user_id, timestamp }
    }

    #[test]
    fn removing_a_member_bans_them_once_and_never_bans_us() {
        let me = Aci::from(Uuid::from_u128(1));
        let removed = Aci::from(Uuid::from_u128(2));
        let already_banned = Aci::from(Uuid::from_u128(3));
        let base = GroupBase {
            revision: 4,
            members: vec![],
            banned: vec![banned(already_banned.into(), 0)],
            ..Default::default()
        };

        let (to_ban, to_unban) = ban_changes(&base, me, &[], &[me, removed, already_banned]);

        assert_eq!(to_ban, vec![ServiceId::from(removed)]);
        assert!(to_unban.is_empty());
    }

    #[test]
    fn a_member_already_gone_is_neither_removed_nor_banned() {
        let operations = operations();
        let me = Aci::from(Uuid::from_u128(1));
        let removed = Aci::from(Uuid::from_u128(2));
        let gone = Aci::from(Uuid::from_u128(3));
        let params =
            ServiceConfiguration::from(SignalServers::Staging).zkgroup_server_public_params;
        let base = GroupBase {
            revision: 4,
            members: vec![me, removed],
            banned: vec![],
            ..Default::default()
        };
        let removing = |remove| {
            group_members_actions::<std::io::Error>(
                &operations,
                me,
                &[],
                &GroupMembersUpdate {
                    remove,
                    ..Default::default()
                },
                &params,
                &base,
            )
        };

        let actions = removing(vec![removed, gone]).unwrap();
        assert_eq!(
            actions.delete_members,
            vec![operations.build_remove_member_action(removed).unwrap()]
        );
        assert_eq!(actions.add_members_banned.len(), 1);

        assert!(matches!(
            removing(vec![gone]),
            Err(Error::EmptyGroupMembersUpdate)
        ));
    }

    #[test]
    fn an_invitation_already_answered_does_not_keep_the_others_from_being_revoked() {
        let operations = operations();
        let [me, pending, answered] =
            [1, 2, 3].map(|id| ServiceId::from(Aci::from(Uuid::from_u128(id))));
        let params =
            ServiceConfiguration::from(SignalServers::Staging).zkgroup_server_public_params;
        let base = GroupBase {
            revision: 4,
            pending: vec![pending],
            ..Default::default()
        };
        let revoking = |remove_pending| {
            group_members_actions::<std::io::Error>(
                &operations,
                me.aci().unwrap(),
                &[],
                &GroupMembersUpdate {
                    remove_pending,
                    ..Default::default()
                },
                &params,
                &base,
            )
        };

        assert_eq!(
            revoking(vec![answered, pending])
                .unwrap()
                .delete_members_pending_profile_key,
            vec![operations
                .build_remove_pending_member_action(pending)
                .unwrap()]
        );
        assert!(matches!(
            revoking(vec![answered]),
            Err(Error::EmptyGroupMembersUpdate)
        ));
    }

    #[test]
    fn answering_requests_lets_in_the_approved_and_bans_the_denied() {
        let operations = operations();
        let me = Aci::from(Uuid::from_u128(1));
        let approved = Aci::from(Uuid::from_u128(2));
        let denied = Aci::from(Uuid::from_u128(3));
        let withdrawn = Aci::from(Uuid::from_u128(4));
        let params =
            ServiceConfiguration::from(SignalServers::Staging).zkgroup_server_public_params;
        let base = GroupBase {
            revision: 4,
            members: vec![me],
            requesting: vec![approved, denied],
            ..Default::default()
        };
        let answering = |approve, deny| {
            group_members_actions::<std::io::Error>(
                &operations,
                me,
                &[],
                &GroupMembersUpdate {
                    approve,
                    deny,
                    ..Default::default()
                },
                &params,
                &base,
            )
        };

        let actions = answering(vec![approved], vec![denied, withdrawn]).unwrap();
        assert_eq!(
            actions.promote_members_pending_admin_approval,
            vec![operations
                .build_promote_requesting_member_action(approved, Role::Default)
                .unwrap()]
        );
        assert_eq!(
            actions.delete_members_pending_admin_approval,
            vec![operations
                .build_remove_requesting_member_action(denied)
                .unwrap()]
        );
        assert_eq!(
            actions.add_members_banned,
            vec![operations
                .build_add_banned_member_action(denied.into())
                .unwrap()]
        );
        assert!(actions.delete_members.is_empty());

        assert!(matches!(
            answering(vec![withdrawn], vec![withdrawn]),
            Err(Error::EmptyGroupMembersUpdate)
        ));
    }

    #[test]
    fn a_link_is_created_once_and_replaced_only_by_a_reset() {
        let actions = |has_link_password, link_access, reset_link| {
            group_update_actions::<_, io::Error>(
                &operations(),
                &[],
                &GroupUpdate {
                    link_access,
                    reset_link,
                    ..Default::default()
                },
                None,
                &GroupBase {
                    has_link_password,
                    ..Default::default()
                },
                &mut StdRng::from_os_rng(),
            )
            .unwrap()
        };
        let password = |actions: &group_change::Actions| {
            actions
                .modify_invite_link_password
                .as_ref()
                .map(|action| action.invite_link_password.len())
        };

        let created = actions(false, Some(GroupLinkAccess::Anyone), false);
        assert_eq!(password(&created), Some(16));
        assert_eq!(
            created
                .modify_add_from_invite_link_access
                .map(|a| a.add_from_invite_link_access),
            Some(i32::from(AccessRequired::Any))
        );
        let approval = actions(true, Some(GroupLinkAccess::AdminApproval), false);
        assert_eq!(password(&approval), None);
        assert_eq!(
            password(&actions(false, Some(GroupLinkAccess::Off), false)),
            None
        );

        let reset = actions(true, None, true);
        assert_eq!(password(&reset), Some(16));
        assert!(reset.modify_add_from_invite_link_access.is_none());
    }

    #[test]
    fn a_ban_that_does_not_fit_lifts_the_oldest() {
        let me = Aci::from(Uuid::from_u128(1));
        let removed = Aci::from(Uuid::from_u128(2));
        let id = |n: usize| ServiceId::from(Aci::from(Uuid::from_u128(n as u128 + 10)));
        // Newest first, so the order they come in isn't what picks the oldest.
        let mut base = GroupBase {
            revision: 4,
            members: vec![],
            banned: (0..MAX_BANNED_MEMBERS)
                .rev()
                .map(|n| banned(id(n), n as u64))
                .collect(),
            ..Default::default()
        };

        let (to_ban, to_unban) = ban_changes(&base, me, &[], &[removed]);
        assert_eq!(to_ban, vec![ServiceId::from(removed)]);
        assert_eq!(to_unban, vec![id(0)]);

        base.banned.pop();
        let (_, to_unban) = ban_changes(&base, me, &[], &[removed]);
        assert!(to_unban.is_empty());
    }

    #[test]
    fn adding_a_banned_member_lifts_only_their_ban() {
        let operations = operations();
        let me = Aci::from(Uuid::from_u128(1));
        let removed = ServiceId::from(Aci::from(Uuid::from_u128(2)));
        let newcomer = ServiceId::from(Aci::from(Uuid::from_u128(3)));
        let still_banned = ServiceId::from(Aci::from(Uuid::from_u128(4)));
        let base = GroupBase {
            revision: 4,
            members: vec![me],
            banned: vec![banned(removed, 0), banned(still_banned, 0)],
            ..Default::default()
        };
        let candidates = [removed, newcomer].map(|service_id| GroupMemberCandidate {
            service_id,
            credential: None,
        });
        let params =
            ServiceConfiguration::from(SignalServers::Staging).zkgroup_server_public_params;

        let actions = group_members_actions::<std::io::Error>(
            &operations,
            me,
            &candidates,
            &GroupMembersUpdate::default(),
            &params,
            &base,
        )
        .unwrap();
        assert_eq!(actions.version, 5);
        assert_eq!(actions.add_members_pending_profile_key.len(), 2);
        assert_eq!(
            actions.delete_members_banned,
            vec![operations
                .build_delete_banned_member_action(removed)
                .unwrap()]
        );
    }

    #[test]
    fn leaving_as_an_invitee_withdraws_the_invitation_instead() {
        let operations = GroupOperations::new(GroupSecretParams::derive_from_master_key(
            GroupMasterKey::new([7u8; 32]),
        ));
        let me = Aci::from(Uuid::from_u128(1));
        let pending =
            leave_actions::<std::io::Error>(&operations, me, Some(me.into()), &[], 2).unwrap();
        assert_eq!(pending.delete_members_pending_profile_key.len(), 1);
        assert!(pending.delete_members.is_empty());

        let heir = Aci::from(Uuid::from_u128(2));
        let full = leave_actions::<std::io::Error>(&operations, me, None, &[heir], 2).unwrap();
        assert_eq!(full.delete_members.len(), 1);
        assert_eq!(full.modify_member_roles.len(), 1);
    }

    #[test]
    fn group_update_actions_carry_only_what_was_set() {
        let update = GroupUpdate {
            title: Some("Renamed".into()),
            expire_timer_seconds: Some(0),
            members_access: Some(GroupAccess::Administrators),
            ..Default::default()
        };

        let actions = update_actions(&[], &update, None, 9);

        assert_eq!(actions.version, 9);
        assert!(actions.source_user_id.is_empty());
        assert!(actions.group_id.is_empty());
        assert!(actions.modify_title.is_some());
        assert!(actions.modify_description.is_none());
        assert!(actions.modify_avatar.is_none());
        assert!(actions.modify_disappearing_message_timer.is_some());
        assert!(actions.modify_attributes_access.is_none());
        assert!(actions.modify_announcements_only.is_none());
        assert!(actions.modify_member_label_access.is_none());
        assert_eq!(
            actions.modify_member_access.map(|a| a.members_access),
            Some(i32::from(AccessRequired::Administrator))
        );
    }

    #[test]
    fn an_uploaded_group_photo_is_named_by_its_path() {
        let actions = update_actions(&[], &GroupUpdate::default(), Some("groups/abc/def"), 4);

        assert_eq!(
            actions.modify_avatar.map(|a| a.avatar).as_deref(),
            Some("groups/abc/def")
        );
        assert!(actions.modify_title.is_none());
    }

    #[test]
    fn only_admins_may_send_is_a_flag_not_an_access_rule() {
        let update = GroupUpdate {
            announcements_only: Some(true),
            ..Default::default()
        };

        let actions = update_actions(&[], &update, None, 2);

        assert_eq!(
            actions
                .modify_announcements_only
                .map(|a| a.announcements_only),
            Some(true)
        );
    }

    #[test]
    fn restricting_member_labels_takes_away_only_the_labels_it_has_to() {
        let losing = Aci::from(Uuid::from_u128(2));
        let group = group_with_member_label_access(
            AccessRequired::Member,
            vec![
                labelled(Aci::from(Uuid::from_u128(1)), Role::Administrator),
                labelled(losing, Role::Default),
                member(Aci::from(Uuid::from_u128(3)), Role::Default),
            ],
        );

        // The administrator keeps their label, and the member without one has
        // nothing to take away.
        assert_eq!(
            group.members_losing_labels(GroupAccess::Administrators),
            vec![losing]
        );
    }

    #[test]
    fn member_labels_are_left_alone_when_the_rule_does_not_tighten() {
        let members = vec![labelled(Aci::from(Uuid::from_u128(2)), Role::Default)];
        let restricted =
            group_with_member_label_access(AccessRequired::Administrator, members.clone());

        assert!(restricted
            .members_losing_labels(GroupAccess::Members)
            .is_empty());
        assert!(restricted
            .members_losing_labels(GroupAccess::Administrators)
            .is_empty());
        assert!(
            group_with_member_label_access(AccessRequired::Member, members)
                .members_losing_labels(GroupAccess::Members)
                .is_empty()
        );
    }

    #[test]
    fn the_labels_a_tightening_takes_away_are_cleared_in_the_same_change() {
        let losing = Aci::from(Uuid::from_u128(2));
        let update = GroupUpdate {
            member_label_access: Some(GroupAccess::Administrators),
            ..Default::default()
        };

        let actions = update_actions(&[losing], &update, None, 2);

        assert_eq!(
            actions
                .modify_member_label_access
                .map(|a| a.member_label_access),
            Some(i32::from(AccessRequired::Administrator))
        );
        assert_eq!(actions.modify_member_labels.len(), 1);
        let cleared = &actions.modify_member_labels[0];
        assert!(cleared.label_string.is_empty());
        assert!(cleared.label_emoji.is_empty());
    }

    #[tokio::test]
    async fn a_message_only_sets_a_timer_that_is_not_older() {
        let uuid = Uuid::from_u128(1);
        let with_timer = |version| {
            Some(Contact {
                expire_timer: 30,
                expire_timer_version: version,
                ..Contact::minimal(uuid)
            })
        };
        for (stored, incoming, kept) in [
            (with_timer(7), Some(Some(9)), (60, 9)),
            (with_timer(7), Some(Some(7)), (60, 7)),
            (with_timer(7), Some(Some(2)), (30, 7)),
            (with_timer(7), Some(None), (60, 7)),
            // A message in another chat has none for this one.
            (with_timer(7), None, (30, 7)),
            (None, None, (0, 2)),
            // Nothing has set these contacts' timers yet, whatever version they start at.
            (Some(Contact::minimal(uuid)), Some(Some(1)), (60, 2)),
            (None, Some(Some(1)), (60, 2)),
            (None, Some(None), (60, 2)),
        ] {
            let timer = incoming.map(|version| MessageTimer {
                seconds: 60,
                version,
            });
            let key = ProfileKey::create([7; 32]);
            let fetch_name = async { Ok::<_, ()>(None) };
            let contact = contact_with_profile(uuid, key, timer, fetch_name, async { Ok(stored) })
                .await
                .unwrap();
            assert_eq!(
                (contact.expire_timer, contact.expire_timer_version),
                kept,
                "{incoming:?}"
            );
        }
    }

    #[test]
    fn only_a_message_in_our_chat_with_its_sender_sets_their_timer() {
        let us = ServiceId::Aci(Aci::from(Uuid::from_u128(1)));
        let them = ServiceId::Aci(Aci::from(Uuid::from_u128(2)));
        let message = DataMessage {
            expire_timer: Some(60),
            expire_timer_version: Some(3),
            ..text()
        };
        let timer = |thread, sender| timer_for_sender(&thread, &sender, &message);

        let direct = Some(MessageTimer {
            seconds: 60,
            version: Some(3),
        });
        assert_eq!(timer(Thread::Contact(them), them), direct);
        assert_eq!(timer(Thread::Group([7; 32]), them), None);
        // Sent by us from another device: to them, then to Note to Self.
        assert_eq!(timer(Thread::Contact(them), us), None);
        assert_eq!(timer(Thread::Contact(us), us), direct);
    }

    #[tokio::test]
    async fn attachment_download_progress_reports_chunked_known_length() {
        let contents = vec![0; ATTACHMENT_DOWNLOAD_CHUNK_SIZE * 2 + 7];
        let expected_total = contents.len() as u64;
        let mut progress = Vec::new();

        let ciphertext = read_attachment_with_progress(
            Cursor::new(contents.clone()),
            Some(expected_total),
            0,
            &mut |event| progress.push(event),
        )
        .await
        .unwrap();

        assert_eq!(ciphertext, contents);
        assert_eq!(
            progress.first(),
            Some(&AttachmentDownloadProgress::Downloading {
                downloaded: 0,
                total: Some(expected_total),
            })
        );

        let downloaded = progress
            .iter()
            .filter_map(|event| match event {
                AttachmentDownloadProgress::Downloading { downloaded, total } => {
                    assert_eq!(*total, Some(expected_total));
                    Some(*downloaded)
                }
                AttachmentDownloadProgress::Processing { .. } => None,
            })
            .collect::<Vec<_>>();
        assert!(downloaded.windows(2).all(|window| window[0] <= window[1]));
        assert_eq!(downloaded.last(), Some(&expected_total));
        assert_eq!(
            progress.last(),
            Some(&AttachmentDownloadProgress::Processing {
                downloaded: expected_total,
                total: Some(expected_total),
            })
        );
    }

    #[tokio::test]
    async fn attachment_download_progress_reports_missing_length() {
        let contents = vec![0; 7];
        let mut progress = Vec::new();

        read_attachment_with_progress(Cursor::new(contents.clone()), None, 0, &mut |event| {
            progress.push(event)
        })
        .await
        .unwrap();

        assert!(progress.iter().all(|event| match event {
            AttachmentDownloadProgress::Downloading { total, .. }
            | AttachmentDownloadProgress::Processing { total, .. } => total.is_none(),
        }));
        assert_eq!(
            progress.last(),
            Some(&AttachmentDownloadProgress::Processing {
                downloaded: contents.len() as u64,
                total: None,
            })
        );
    }

    #[tokio::test]
    async fn attachment_download_progress_discards_underreported_length() {
        let advertised_total = ATTACHMENT_DOWNLOAD_CHUNK_SIZE as u64;
        let contents = vec![0; ATTACHMENT_DOWNLOAD_CHUNK_SIZE * 2 + 7];
        let expected_downloaded = contents.len() as u64;
        let mut progress = Vec::new();

        let ciphertext = read_attachment_with_progress(
            Cursor::new(contents.clone()),
            Some(advertised_total),
            0,
            &mut |event| progress.push(event),
        )
        .await
        .unwrap();

        assert_eq!(ciphertext, contents);
        assert_eq!(
            progress,
            vec![
                AttachmentDownloadProgress::Downloading {
                    downloaded: 0,
                    total: Some(advertised_total),
                },
                AttachmentDownloadProgress::Downloading {
                    downloaded: advertised_total,
                    total: Some(advertised_total),
                },
                AttachmentDownloadProgress::Downloading {
                    downloaded: ATTACHMENT_DOWNLOAD_CHUNK_SIZE as u64 * 2,
                    total: None,
                },
                AttachmentDownloadProgress::Downloading {
                    downloaded: expected_downloaded,
                    total: None,
                },
                AttachmentDownloadProgress::Processing {
                    downloaded: expected_downloaded,
                    total: None,
                },
            ]
        );
    }

    struct FailingReader {
        bytes: Vec<u8>,
        read: bool,
    }

    impl AsyncRead for FailingReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buffer: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            if self.read {
                return Poll::Ready(Err(io::Error::other("read failed")));
            }

            let count = self.bytes.len();
            buffer[..count].copy_from_slice(&self.bytes);
            self.read = true;
            Poll::Ready(Ok(count))
        }
    }

    #[tokio::test]
    async fn attachment_download_progress_does_not_process_after_read_failure() {
        let mut progress = Vec::new();

        let error = read_attachment_with_progress(
            FailingReader {
                bytes: vec![0; 3],
                read: false,
            },
            Some(3),
            0,
            &mut |event| progress.push(event),
        )
        .await
        .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(
            progress,
            vec![
                AttachmentDownloadProgress::Downloading {
                    downloaded: 0,
                    total: Some(3),
                },
                AttachmentDownloadProgress::Downloading {
                    downloaded: 3,
                    total: Some(3),
                },
            ]
        );
    }

    #[test]
    fn a_denied_stub_stops_hydrating_and_is_inactive() {
        let me = Aci::from(Uuid::from_u128(9));
        let mut stub = Group {
            needs_hydration: true,
            muted_until_timestamp: 42,
            ..Default::default()
        };

        stub.mark_denied(me);

        assert!(!stub.needs_hydration);
        assert!(!stub.is_active(me));
        assert_eq!(
            stub.muted_until_timestamp, 42,
            "the storage-service flags are this device's and survive"
        );
    }

    #[test]
    fn a_denied_group_drops_only_this_account() {
        let me = Aci::from(Uuid::from_u128(9));
        let other = Aci::from(Uuid::from_u128(1));
        let mut group = group_with(vec![
            member(me, Role::Default),
            member(other, Role::Administrator),
        ]);
        group.revision = 7;
        group.title = Some("Book club".into());

        group.mark_denied(me);

        assert!(!group.is_member(me));
        assert!(group.is_member(other));
        assert_eq!(group.revision, 7);
        assert_eq!(group.title.as_deref(), Some("Book club"));
    }

    mod group_context {
        use super::*;

        const GROUP: GroupMasterKeyBytes = [7; 32];

        fn context(body: &ContentBody) -> Option<&GroupContextV2> {
            match body {
                ContentBody::DataMessage(message)
                | ContentBody::EditMessage(EditMessage {
                    data_message: Some(message),
                    ..
                }) => message.group_v2.as_ref(),
                _ => None,
            }
        }

        #[test]
        fn a_message_without_a_group_context_gets_the_group() {
            let mut body = ContentBody::DataMessage(DataMessage::default());
            stamp_group_context(&mut body, &GROUP, 5);
            assert_eq!(
                context(&body),
                Some(&GroupContextV2 {
                    master_key: Some(GROUP.to_vec()),
                    revision: Some(5),
                    group_change: None,
                })
            );
        }

        #[test]
        fn an_edit_gets_the_group_on_its_data_message() {
            let mut body = ContentBody::EditMessage(EditMessage {
                target_sent_timestamp: Some(1),
                data_message: Some(DataMessage::default()),
            });
            stamp_group_context(&mut body, &GROUP, 5);
            assert_eq!(context(&body).and_then(|c| c.revision), Some(5));
        }

        #[test]
        fn a_context_without_a_change_is_replaced_by_the_groups() {
            let mut body = ContentBody::DataMessage(DataMessage {
                group_v2: Some(GroupContextV2 {
                    master_key: None,
                    revision: Some(0),
                    group_change: None,
                }),
                ..Default::default()
            });
            stamp_group_context(&mut body, &GROUP, 5);
            assert_eq!(
                context(&body),
                Some(&GroupContextV2 {
                    master_key: Some(GROUP.to_vec()),
                    revision: Some(5),
                    group_change: None,
                })
            );
        }

        #[test]
        fn a_story_and_a_typing_message_name_the_group() {
            use libsignal_service::proto::{StoryMessage, TypingMessage};

            let mut story = ContentBody::StoryMessage(StoryMessage::default());
            stamp_group_context(&mut story, &GROUP, 5);
            let ContentBody::StoryMessage(story) = story else {
                unreachable!()
            };
            assert_eq!(
                story.group.and_then(|group| group.master_key),
                Some(GROUP.to_vec())
            );

            let mut typing = ContentBody::TypingMessage(TypingMessage::default());
            stamp_group_context(&mut typing, &GROUP, 5);
            let ContentBody::TypingMessage(typing) = typing else {
                unreachable!()
            };
            let id = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(GROUP))
                .get_group_identifier();
            assert_eq!(typing.group_id, Some(id.to_vec()));
        }

        #[test]
        fn invitees_receive_only_group_changes() {
            use crate::model::groups::PendingMember;
            use libsignal_service::groups_v2::Role;

            let own = Aci::from(Uuid::from_u128(1));
            let member_aci = Aci::from(Uuid::from_u128(2));
            let invitee = Uuid::from_u128(3);
            let mut group = group_with(vec![
                member(own, Role::Default),
                member(member_aci, Role::Default),
            ]);
            group.pending_members = vec![PendingMember {
                uuid: invitee,
                service_id_type: Default::default(),
                role: Role::Default,
                added_by_aci: own,
                timestamp: 0,
            }];
            let own = ServiceId::from(own);
            let change = ContentBody::DataMessage(DataMessage {
                group_v2: Some(GroupContextV2 {
                    master_key: Some(GROUP.to_vec()),
                    revision: Some(6),
                    group_change: Some(vec![]),
                }),
                ..Default::default()
            });

            assert_eq!(
                group_recipients(&group, own, None),
                vec![ServiceId::from(member_aci)]
            );
            assert_eq!(
                group_recipients(&group, own, signed_group_change(&change)),
                vec![
                    ServiceId::from(member_aci),
                    ServiceId::from(Aci::from(invitee))
                ]
            );
            assert!(
                signed_group_change(&ContentBody::DataMessage(DataMessage::default())).is_none()
            );
        }

        #[test]
        fn a_group_change_reaches_everyone_it_removes_once() {
            let [me, member_aci, removed, asked, readded] =
                [1, 2, 3, 4, 5].map(|id| Aci::from(Uuid::from_u128(id)));
            let invitee = ServiceId::from(Aci::from(Uuid::from_u128(6)));
            let group = group_with(
                [me, member_aci, readded]
                    .map(|aci| member(aci, Role::Default))
                    .to_vec(),
            );
            let operations = GroupOperations::new(GroupSecretParams::derive_from_master_key(
                GroupMasterKey::new(GROUP),
            ));
            let actions = group_change::Actions {
                delete_members: [me, removed, readded]
                    .map(|aci| operations.build_remove_member_action(aci).unwrap())
                    .to_vec(),
                delete_members_pending_profile_key: vec![operations
                    .build_remove_pending_member_action(invitee)
                    .unwrap()],
                delete_members_pending_admin_approval: vec![operations
                    .build_remove_requesting_member_action(asked)
                    .unwrap()],
                ..Default::default()
            };
            let change = GroupContextV2 {
                master_key: Some(GROUP.to_vec()),
                revision: Some(6),
                group_change: Some(
                    operations
                        .encrypt_group_change(me, actions)
                        .unwrap()
                        .encode_to_vec(),
                ),
            };

            let recipients = group_recipients(&group, me.into(), Some(&change));
            assert_eq!(recipients.len(), 5);
            for id in [member_aci, readded, removed, asked].map(ServiceId::from) {
                assert!(recipients.contains(&id));
            }
            assert!(recipients.contains(&invitee));
        }

        #[test]
        fn a_group_change_keeps_its_signed_change() {
            let change = GroupContextV2 {
                master_key: Some(GROUP.to_vec()),
                revision: Some(6),
                group_change: Some(vec![1, 2, 3]),
            };
            let mut body = ContentBody::DataMessage(DataMessage {
                group_v2: Some(change.clone()),
                ..Default::default()
            });
            stamp_group_context(&mut body, &GROUP, 5);
            assert_eq!(context(&body), Some(&change));
        }
    }

    mod pni_identities {
        use super::*;
        use libsignal_service::protocol::{IdentityKeyPair, InMemIdentityKeyStore};
        use sync_message::sent::UnidentifiedDeliveryStatus;

        fn key() -> IdentityKey {
            *IdentityKeyPair::generate(&mut rng()).identity_key()
        }

        fn sent_to(recipient: ServiceId, key: Vec<u8>) -> ContentBody {
            ContentBody::SynchronizeMessage(SyncMessage {
                content: Some(SyncContent::Sent(sync_message::Sent {
                    unidentified_status: vec![UnidentifiedDeliveryStatus {
                        destination_service_id_binary: Some(recipient.service_id_binary()),
                        destination_pni_identity_key: Some(key),
                        ..Default::default()
                    }],
                    ..Default::default()
                })),
                ..Default::default()
            })
        }

        async fn stored(store: &InMemIdentityKeyStore, id: ServiceId) -> Option<IdentityKey> {
            let address = ProtocolAddress::new(id.service_id_string(), *DEFAULT_DEVICE_ID);
            store.get_identity(&address).await.unwrap()
        }

        #[test]
        fn a_pni_has_no_contact_record_to_mute_block_or_archive() {
            let uuid = Uuid::from_u128(1);
            let aci = Aci::from(uuid);
            let found = contact_record_aci::<std::io::Error>(&aci.into());
            assert!(matches!(found, Ok(found) if found == aci));
            let refused = contact_record_aci::<std::io::Error>(&ServiceId::Pni(uuid.into()));
            assert!(matches!(refused, Err(Error::PniHasNoContactRecord)));
        }

        #[tokio::test]
        async fn the_first_key_of_a_pni_is_kept_and_nothing_else_is() {
            let mut store = InMemIdentityKeyStore::new(IdentityKeyPair::generate(&mut rng()), 1);
            let uuid = Uuid::from_u128(1);
            let pni = ServiceId::Pni(uuid.into());
            let aci = ServiceId::Aci(uuid.into());
            let (first, second) = (key(), key());

            for body in [
                sent_to(aci, first.serialize().into()),
                sent_to(pni, vec![1, 2, 3]),
            ] {
                save_pni_identities(&mut store, &body).await.unwrap();
            }
            assert_eq!(stored(&store, aci).await, None);
            assert_eq!(stored(&store, pni).await, None);

            for key in [first, second] {
                save_pni_identities(&mut store, &sent_to(pni, key.serialize().into()))
                    .await
                    .unwrap();
            }
            assert_eq!(stored(&store, pni).await, Some(first));
            assert_eq!(stored(&store, aci).await, None);
        }
    }

    mod self_unlink {
        use super::*;
        use libsignal_service::tonic::Status;

        #[test]
        fn a_dropped_connection_is_checked_again_and_a_refusal_is_not() {
            assert!(connection_dropped(&ServiceError::WsClosing {
                reason: "closed"
            }));
            assert!(connection_dropped(&ServiceError::from(
                Status::unavailable("connection reset")
            )));
            assert!(connection_dropped(&ServiceError::from(Status::cancelled(
                "stream closed"
            ))));
            assert!(!connection_dropped(&ServiceError::from(
                Status::invalid_argument("bad device id")
            )));
            assert!(!connection_dropped(&ServiceError::Unauthorized));
        }
    }

    mod blocked {
        use super::*;

        use libsignal_service::proto::{ReceiptMessage, StoryMessage, TypingMessage};

        const GROUP: [u8; 32] = [7; 32];

        fn in_group(signed_change: bool) -> ContentBody {
            ContentBody::DataMessage(DataMessage {
                group_v2: Some(GroupContextV2 {
                    master_key: Some(GROUP.to_vec()),
                    revision: Some(2),
                    group_change: signed_change.then(|| vec![1]),
                }),
                ..text()
            })
        }

        fn typing_in_group() -> ContentBody {
            ContentBody::TypingMessage(TypingMessage {
                group_id: Some(GROUP.to_vec()),
                ..Default::default()
            })
        }

        fn story_in_group() -> ContentBody {
            ContentBody::StoryMessage(StoryMessage {
                group: Some(GroupContextV2 {
                    master_key: Some(GROUP.to_vec()),
                    ..Default::default()
                }),
                ..Default::default()
            })
        }

        fn contact(id: u128, blocked: bool) -> Contact {
            Contact {
                blocked,
                ..Contact::minimal(Uuid::from_u128(id))
            }
        }

        fn group(blocked: bool) -> Group {
            Group {
                blocked,
                ..Default::default()
            }
        }

        #[test]
        fn a_block_names_only_its_own_chat() {
            let uuid = Uuid::from_u128(1);
            let message =
                message_request_response(uuid.into(), MessageRequestResponseType::BlockAndSpam);
            assert_eq!(message.r#type(), MessageRequestResponseType::BlockAndSpam);
            assert_eq!(message.thread_aci, Some(uuid.to_string()));
            assert_eq!(message.thread_aci_binary, Some(uuid.as_bytes().to_vec()));
            assert_eq!(message.group_id, None);
        }

        #[test]
        fn a_group_block_names_only_the_group() {
            let message = group_request_response(GROUP, block_response(true));
            assert_eq!(message.r#type(), MessageRequestResponseType::Block);
            assert_eq!(message.group_id, Some(group_id(GROUP)));
            assert_eq!(
                (message.thread_aci, message.thread_aci_binary),
                (None, None)
            );
        }

        #[test]
        fn the_blocked_list_has_every_blocked_contact_and_group() {
            let with_number = Contact {
                phone_number: Some("+14155550123".parse().unwrap()),
                ..contact(1, true)
            };
            let list = build_blocked_list::<()>(
                [with_number, contact(2, true), contact(3, false)]
                    .into_iter()
                    .map(Ok),
                [(GROUP, group(true)), ([8; 32], group(false))]
                    .into_iter()
                    .map(Ok),
            )
            .unwrap();

            let blocked = [Uuid::from_u128(1), Uuid::from_u128(2)];
            let group_id = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(GROUP))
                .get_group_identifier();
            assert_eq!(list.numbers, ["+14155550123"]);
            assert_eq!(list.acis, blocked.map(|aci| aci.to_string()));
            assert_eq!(list.acis_binary, blocked.map(|aci| aci.as_bytes().to_vec()));
            assert_eq!(list.group_ids, [group_id.to_vec()]);
        }

        #[test]
        fn an_unreadable_row_fails_the_blocked_list() {
            assert!(build_blocked_list(
                [Ok(contact(1, true)), Err("contact")].into_iter(),
                std::iter::empty(),
            )
            .is_err());
            assert!(build_blocked_list(
                [Ok(contact(1, true))].into_iter(),
                [Err("group")].into_iter(),
            )
            .is_err());
        }

        #[test]
        fn everything_a_blocked_contact_sends_directly_is_dropped() {
            for body in [
                ContentBody::DataMessage(text()),
                edit(text()),
                ContentBody::CallMessage(Default::default()),
                ContentBody::TypingMessage(Default::default()),
                ContentBody::StoryMessage(Default::default()),
            ] {
                assert!(ignores_blocked(&body, true, None), "{body:?}");
                assert!(!ignores_blocked(&body, false, None), "{body:?}");
            }
        }

        #[test]
        fn a_blocked_group_is_dropped_whoever_writes_in_it() {
            for body in [
                in_group(false),
                in_group(true),
                edit(DataMessage {
                    group_v2: Some(GroupContextV2 {
                        master_key: Some(GROUP.to_vec()),
                        ..Default::default()
                    }),
                    ..text()
                }),
                typing_in_group(),
                story_in_group(),
            ] {
                assert!(ignores_blocked(&body, false, Some(true)), "{body:?}");
                assert!(!ignores_blocked(&body, false, Some(false)), "{body:?}");
            }
        }

        #[test]
        fn a_blocked_members_group_change_is_kept_and_the_rest_is_not() {
            assert!(
                !ignores_blocked(&in_group(true), true, Some(false)),
                "dropping a signed group change leaves the group's state stale"
            );
            assert!(ignores_blocked(&in_group(false), true, Some(false)));
            assert!(ignores_blocked(&typing_in_group(), true, Some(false)));
            assert!(ignores_blocked(&story_in_group(), true, Some(false)));
        }

        #[test]
        fn in_a_group_we_do_not_know_only_the_sender_counts() {
            assert!(ignores_blocked(&in_group(true), true, None));
            assert!(!ignores_blocked(&in_group(true), false, None));
        }

        #[test]
        fn sync_messages_receipts_and_retry_requests_are_never_dropped() {
            for body in [
                ContentBody::ReceiptMessage(ReceiptMessage::default()),
                ContentBody::SynchronizeMessage(SyncMessage::default()),
                ContentBody::NullMessage(NullMessage::default()),
            ] {
                assert!(!ignores_blocked(&body, true, Some(true)), "{body:?}");
            }
        }

        #[test]
        fn the_group_is_named_by_master_key_or_by_id_as_the_message_carries_it() {
            assert_eq!(
                named_group(&in_group(false)),
                Some(GroupRef::MasterKey(&GROUP))
            );
            assert_eq!(
                named_group(&story_in_group()),
                Some(GroupRef::MasterKey(&GROUP))
            );
            assert_eq!(named_group(&typing_in_group()), Some(GroupRef::Id(&GROUP)));
            assert_eq!(named_group(&ContentBody::DataMessage(text())), None);
            assert_eq!(
                named_group(&ContentBody::CallMessage(Default::default())),
                None
            );
        }
    }

    mod announcement_only {
        use super::*;

        use libsignal_service::proto::TypingMessage;
        use libsignal_service::protocol::Pni;

        fn admin() -> Aci {
            Aci::from(Uuid::from_u128(1))
        }

        fn non_admin() -> Aci {
            Aci::from(Uuid::from_u128(2))
        }

        fn announcement_group() -> Group {
            Group {
                announcements_only: true,
                ..group_with(vec![
                    member(admin(), Role::Administrator),
                    member(non_admin(), Role::Default),
                ])
            }
        }

        fn posts() -> Vec<DataMessage> {
            vec![
                text(),
                DataMessage {
                    attachments: vec![AttachmentPointer::default()],
                    ..Default::default()
                },
                DataMessage {
                    quote: Some(Default::default()),
                    ..Default::default()
                },
                DataMessage {
                    preview: vec![Default::default()],
                    ..Default::default()
                },
                DataMessage {
                    body_ranges: vec![Default::default()],
                    ..Default::default()
                },
                DataMessage {
                    sticker: Some(Default::default()),
                    ..Default::default()
                },
                DataMessage {
                    contact: vec![Default::default()],
                    ..Default::default()
                },
                DataMessage {
                    poll_create: Some(Default::default()),
                    ..Default::default()
                },
            ]
        }

        fn not_posts() -> Vec<DataMessage> {
            vec![
                DataMessage {
                    reaction: Some(Default::default()),
                    ..Default::default()
                },
                DataMessage {
                    delete: Some(Default::default()),
                    ..Default::default()
                },
                DataMessage {
                    poll_vote: Some(Default::default()),
                    ..Default::default()
                },
                DataMessage {
                    group_v2: Some(GroupContextV2 {
                        group_change: Some(vec![1]),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                DataMessage {
                    flags: Some(2),
                    ..Default::default()
                },
            ]
        }

        /// The message as another member sends it or edits it in, and as our
        /// own other device reports sending or editing it.
        fn every_way(message: DataMessage) -> [ContentBody; 4] {
            let synced = |sent: sync_message::Sent| {
                ContentBody::SynchronizeMessage(SyncMessage {
                    content: Some(SyncContent::Sent(sent)),
                    ..Default::default()
                })
            };
            let edit_message = EditMessage {
                target_sent_timestamp: Some(1),
                data_message: Some(message.clone()),
            };
            [
                ContentBody::DataMessage(message.clone()),
                ContentBody::EditMessage(edit_message.clone()),
                synced(sync_message::Sent {
                    message: Some(message),
                    ..Default::default()
                }),
                synced(sync_message::Sent {
                    edit_message: Some(edit_message),
                    ..Default::default()
                }),
            ]
        }

        fn ignored(body: &ContentBody, group: &Group, sender: impl Into<ServiceId>) -> bool {
            ignores_announcement_only(body, group, &sender.into())
        }

        #[test]
        fn what_a_non_admin_posts_is_dropped_and_an_admins_is_kept() {
            let group = announcement_group();
            for body in posts().into_iter().flat_map(every_way) {
                assert!(ignored(&body, &group, non_admin()), "{body:?}");
                assert!(!ignored(&body, &group, admin()), "{body:?}");
            }
        }

        #[test]
        fn a_non_admins_reaction_delete_vote_group_change_and_timer_go_through() {
            let group = announcement_group();
            for body in not_posts().into_iter().flat_map(every_way) {
                assert!(!ignored(&body, &group, non_admin()), "{body:?}");
            }
        }

        #[test]
        fn a_non_admin_typing_is_dropped() {
            let typing = ContentBody::TypingMessage(TypingMessage::default());
            let group = announcement_group();
            assert!(ignored(&typing, &group, non_admin()));
            assert!(!ignored(&typing, &group, admin()));
        }

        #[test]
        fn the_group_is_named_by_whatever_the_message_posts() {
            let in_group = DataMessage {
                group_v2: Some(GroupContextV2 {
                    master_key: Some(vec![7; 32]),
                    revision: Some(3),
                    group_change: None,
                }),
                ..text()
            };
            for body in every_way(in_group) {
                let context = posted_message(&body).and_then(|m| m.group_v2.as_ref());
                assert_eq!(context.and_then(|c| c.revision), Some(3), "{body:?}");
            }
            assert!(
                posted_message(&ContentBody::TypingMessage(TypingMessage::default())).is_none()
            );
        }

        #[test]
        fn a_group_where_everyone_can_send_drops_nothing() {
            let group = Group {
                announcements_only: false,
                ..announcement_group()
            };
            for body in posts().into_iter().flat_map(every_way) {
                assert!(!ignored(&body, &group, non_admin()), "{body:?}");
            }
        }

        #[test]
        fn a_sender_named_by_pni_is_no_admin() {
            let pni = Pni::from(Uuid::from_u128(1));
            let body = ContentBody::DataMessage(text());
            assert!(ignored(&body, &announcement_group(), pni));
        }
    }
}
