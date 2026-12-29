use base64::Engine;
use libsignal_service::{
    groups_v2::{AccessRequired, GroupChange, GroupChanges, GroupInviteLink, Role},
    prelude::{ProfileKey, Timer, Uuid},
    proto::GroupContextV2,
    protocol::{Aci, Pni, ServiceId},
    zkgroup::GroupMasterKeyBytes,
    ServiceIdExt,
};
use serde::{Deserialize, Serialize};

use super::ServiceIdType;
use libsignal_service::utils::{serde_aci, BASE64_RELAXED};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessControl {
    pub attributes: AccessRequired,
    pub members: AccessRequired,
    pub add_from_invite_link: AccessRequired,
    #[serde(default = "default_access_required")]
    pub member_label: AccessRequired,
}

/// According to https://github.com/signalapp/Signal-Desktop/blob/9c246150585a65b6c3be324e2c214cb4f62c6102/ts/groups.preload.ts#L503.
pub(crate) fn default_access_required() -> AccessRequired {
    AccessRequired::Member
}

/// Who a group lets do something: any member, or only its administrators.
///
/// The narrow form of [`AccessRequired`] for the attribute and membership rules; the
/// other variants belong to the invite-link rule, and the server rejects them here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupAccess {
    Members,
    Administrators,
}

impl From<GroupAccess> for AccessRequired {
    fn from(access: GroupAccess) -> Self {
        match access {
            GroupAccess::Members => AccessRequired::Member,
            GroupAccess::Administrators => AccessRequired::Administrator,
        }
    }
}

/// Who a group's invite link lets in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupLinkAccess {
    Off,
    Anyone,
    /// Whoever opens the link asks to join, and an administrator decides.
    AdminApproval,
}

impl From<GroupLinkAccess> for AccessRequired {
    fn from(access: GroupLinkAccess) -> Self {
        match access {
            GroupLinkAccess::Off => AccessRequired::Unsatisfiable,
            GroupLinkAccess::Anyone => AccessRequired::Any,
            GroupLinkAccess::AdminApproval => AccessRequired::Administrator,
        }
    }
}

impl From<AccessRequired> for GroupLinkAccess {
    fn from(access: AccessRequired) -> Self {
        match access {
            AccessRequired::Any => GroupLinkAccess::Anyone,
            AccessRequired::Administrator => GroupLinkAccess::AdminApproval,
            AccessRequired::Unknown | AccessRequired::Member | AccessRequired::Unsatisfiable => {
                GroupLinkAccess::Off
            }
        }
    }
}

/// What came of opening a group's invite link, from
/// [`Manager::join_group_by_link`](crate::Manager::join_group_by_link).
#[derive(Debug, Clone, PartialEq)]
pub enum GroupJoin {
    /// The context carries the signed change, to send to the group.
    Joined(GroupContextV2),
    /// As for `Joined`. The members can't be told, so only our own devices are.
    Requested(GroupContextV2),
    AlreadyMember,
    AlreadyRequested,
}

/// A new photo for a group, or none: [`GroupUpdate::avatar`].
#[derive(Clone, PartialEq, Eq)]
pub enum GroupAvatarEdit {
    Remove,
    /// The image to show, as Signal's clients send one: the caller sizes and encodes
    /// it, as a JPEG. It is encrypted padded, so it comes back byte for byte.
    Set(Vec<u8>),
}

impl std::fmt::Debug for GroupAvatarEdit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Remove => f.write_str("Remove"),
            Self::Set(bytes) => write!(f, "Set({} bytes)", bytes.len()),
        }
    }
}

/// The attributes a group change can carry, for [`Manager::update_group`](crate::Manager::update_group).
///
/// `None` leaves a field as it is. An empty description clears it; a zero timer turns
/// disappearing messages off. `announcements_only` is the membership rule for sending:
/// set, only administrators may send to the group.
///
/// Turning on the link of a group that never had one creates it. `reset_link` replaces
/// it, so that the old one stops working. Both are for administrators.
///
/// Setting `member_label_access` to [`GroupAccess::Administrators`] is not only a
/// rule change: it also clears the labels that rule takes away, in the same change —
/// see [`Group::members_losing_labels`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupUpdate {
    pub title: Option<String>,
    pub description: Option<String>,
    pub avatar: Option<GroupAvatarEdit>,
    pub expire_timer_seconds: Option<u32>,
    pub attributes_access: Option<GroupAccess>,
    pub members_access: Option<GroupAccess>,
    pub member_label_access: Option<GroupAccess>,
    pub announcements_only: Option<bool>,
    pub link_access: Option<GroupLinkAccess>,
    pub reset_link: bool,
}

impl GroupUpdate {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// The membership changes one group change can carry, for
/// [`Manager::update_group_members`](crate::Manager::update_group_members).
///
/// `add` takes any service id: someone whose profile key this account holds joins
/// outright, anyone else — a PNI-only contact included — is invited and joins when
/// they accept. `remove` and the role changes are for full members; an invitation
/// is withdrawn with `remove_pending`. `approve` and `deny` answer requests to join.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupMembersUpdate {
    pub add: Vec<ServiceId>,
    pub remove: Vec<Aci>,
    pub remove_pending: Vec<ServiceId>,
    pub promote: Vec<Aci>,
    pub demote: Vec<Aci>,
    pub approve: Vec<Aci>,
    pub deny: Vec<Aci>,
}

impl GroupMembersUpdate {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Group {
    pub title: Option<String>,
    pub avatar: Option<String>,
    pub disappearing_messages_timer: Option<Timer>,
    pub access_control: Option<AccessControl>,
    pub revision: u32,
    pub members: Vec<Member>,
    pub pending_members: Vec<PendingMember>,
    pub requesting_members: Vec<RequestingMember>,
    pub invite_link_password: Vec<u8>,
    pub description: Option<String>,
    #[serde(default)]
    pub announcements_only: bool,
    #[serde(default)]
    pub needs_hydration: bool,
    // storage service fields
    #[serde(default)]
    pub blocked: bool,
    #[serde(default)]
    pub whitelisted: bool,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub marked_unread: bool,
    #[serde(default)]
    pub muted_until_timestamp: u64,
    #[serde(default)]
    pub dont_notify_for_mentions_if_muted: bool,
    #[serde(default)]
    pub hide_story: bool,
    #[serde(default)]
    pub story_send_mode: i64, // 0=Default, 1=Disabled, 2=Enabled
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Member {
    #[serde(alias = "uuid", with = "serde_aci")]
    pub aci: Aci,
    pub role: Role,
    /// `None` until the group server says: a backup leaves members' profile keys
    /// to their contact records, as Signal-Android's export does.
    pub profile_key: Option<ProfileKey>,
    pub joined_at_revision: u32,
    pub label: Option<String>,
    pub label_emoji: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PendingMember {
    // for backwards compatibility
    pub uuid: Uuid,
    #[serde(default)]
    pub service_id_type: ServiceIdType,
    pub role: Role,
    #[serde(alias = "added_by_uuid", with = "serde_aci")]
    pub added_by_aci: Aci,
    pub timestamp: u64,
}

impl PendingMember {
    pub fn service_id(&self) -> ServiceId {
        match self.service_id_type {
            ServiceIdType::AccountIdentity => ServiceId::from(Aci::from(self.uuid)),
            ServiceIdType::PhoneNumberIdentity => ServiceId::from(Pni::from(self.uuid)),
        }
    }
}

#[derive(derive_more::Debug, Clone, Deserialize, Serialize)]
pub struct RequestingMember {
    #[serde(alias = "uuid", with = "serde_aci")]
    pub aci: Aci,
    /// `None` until the group server says, as for [`Member::profile_key`].
    #[debug(ignore)]
    pub profile_key: Option<ProfileKey>,
    pub timestamp: u64,
}

impl Group {
    pub fn is_member(&self, aci: Aci) -> bool {
        self.members.iter().any(|m| m.aci == aci)
    }

    pub fn is_admin(&self, aci: Aci) -> bool {
        self.members
            .iter()
            .any(|m| m.aci == aci && m.role == Role::Administrator)
    }

    pub fn is_pending(&self, service_id: ServiceId) -> bool {
        self.pending_members
            .iter()
            .any(|p| p.service_id() == service_id)
    }

    pub fn is_requesting(&self, aci: Aci) -> bool {
        self.requesting_members.iter().any(|r| r.aci == aci)
    }

    pub fn link_access(&self) -> GroupLinkAccess {
        self.access_control
            .as_ref()
            .map_or(GroupLinkAccess::Off, |ac| ac.add_from_invite_link.into())
    }

    /// `None` while the link is off, even though the group keeps its password.
    pub fn invite_link(&self, master_key: GroupMasterKeyBytes) -> Option<GroupInviteLink> {
        let on =
            self.link_access() != GroupLinkAccess::Off && !self.invite_link_password.is_empty();
        on.then(|| GroupInviteLink {
            master_key,
            password: self.invite_link_password.clone(),
        })
    }

    /// Changes from a blocked group are dropped, so after an unblock the stored
    /// copy may be behind and has to be fetched again.
    pub(crate) fn set_blocked(&mut self, blocked: bool) {
        self.needs_hydration |= self.blocked && !blocked;
        self.blocked = blocked;
    }

    /// The invitation leaving would withdraw. As on Signal-Desktop, a member
    /// leaves as one, whatever else their phone number was invited by.
    pub(crate) fn own_invitation(&self, self_aci: Aci, self_pni: Pni) -> Option<ServiceId> {
        let (aci, pni) = (ServiceId::from(self_aci), ServiceId::from(self_pni));
        if self.is_pending(aci) {
            Some(aci)
        } else {
            (!self.is_member(self_aci) && self.is_pending(pni)).then_some(pni)
        }
    }

    /// Whether this account is still in the group, as a member or an invitee.
    /// Leaving, or being removed, is what makes this false — there is no flag.
    pub fn is_active(&self, self_aci: Aci) -> bool {
        self.is_member(self_aci) || self.is_pending(ServiceId::from(self_aci))
    }

    /// Whether this copy already holds the group at `revision`, so the group
    /// server need not be asked. A copy still waiting for the server never
    /// does, whatever revision it carries: one restored from a backup has the
    /// snapshot's revision but neither profile keys nor an avatar download.
    pub fn is_current_at(&self, revision: u32) -> bool {
        !self.needs_hydration && self.revision >= revision
    }

    /// The members whose labels handing member labels to administrators takes
    /// away. Signal-Desktop's `buildAccessControlMemberLabelChange` and
    /// Signal-Android's `updateMemberLabelRights` clear these in the same change;
    /// a label a member may no longer set would otherwise stay on the group forever.
    ///
    /// Empty unless the rule is actually tightening — loosening it, or restating a
    /// restriction already in force, takes nothing away.
    pub fn members_losing_labels(&self, new_access: GroupAccess) -> Vec<Aci> {
        let already_restricted = self
            .access_control
            .as_ref()
            .is_some_and(|ac| ac.member_label == AccessRequired::Administrator);
        if new_access != GroupAccess::Administrators || already_restricted {
            return Vec::new();
        }
        self.members
            .iter()
            .filter(|m| m.role != Role::Administrator)
            .filter(|m| m.label.is_some() || m.label_emoji.is_some())
            .map(|m| m.aci)
            .collect()
    }

    /// What the stored copy becomes once this account has left, at `revision`
    /// when the server named one, with `promoted` made administrators on the way
    /// out — the server will not tell this account any more, so the change is
    /// applied by hand, and the copy stops waiting for a hydration the server
    /// will never grant.
    pub(crate) fn mark_left(&mut self, self_aci: Aci, promoted: &[Aci], revision: Option<u32>) {
        self.needs_hydration = false;
        self.members.retain(|m| m.aci != self_aci);
        self.pending_members
            .retain(|p| p.service_id() != ServiceId::from(self_aci));
        for member in &mut self.members {
            if promoted.contains(&member.aci) {
                member.role = Role::Administrator;
            }
        }
        if let Some(revision) = revision {
            self.revision = revision;
        }
    }

    /// What the stored copy becomes once the group server refuses to show the
    /// group to this account: as last known, minus this account, and no longer
    /// waiting for a hydration the server will never grant. Signal-Desktop does
    /// the same on a 403 or 404 from the state endpoint
    /// (`generateLeftGroupChanges`). The revision stays as it was — the server
    /// will not say what the current one is.
    pub(crate) fn mark_denied(&mut self, self_aci: Aci) {
        self.mark_left(self_aci, &[], None);
    }

    /// The server's copy of a group, keeping what only this device knows.
    ///
    /// The storage-service flags — blocked, muted, archived and the rest — never come
    /// from the group server, so `From<libsignal_service::groups_v2::Group>` has to zero
    /// them. Saving that over a stored group would silently un-mute or un-block it;
    /// this carries them across from `local` instead.
    pub fn from_server(server: libsignal_service::groups_v2::Group, local: Option<&Group>) -> Self {
        let mut group: Group = server.into();
        if let Some(local) = local {
            group.keep_device_settings(local);
        }
        group
    }

    /// Takes over what only this device knows from the copy this one replaces.
    pub(crate) fn keep_device_settings(&mut self, local: &Group) {
        self.blocked = local.blocked;
        self.whitelisted = local.whitelisted;
        self.archived = local.archived;
        self.marked_unread = local.marked_unread;
        self.muted_until_timestamp = local.muted_until_timestamp;
        self.dont_notify_for_mentions_if_muted = local.dont_notify_for_mentions_if_muted;
        self.hide_story = local.hide_story;
        self.story_send_mode = local.story_send_mode;
    }

    /// The group after the change that follows this copy's revision, as
    /// Signal-Desktop's `applyGroupChange` works it out.
    ///
    /// `None` when the change doesn't fit this copy — it promotes or edits someone
    /// who isn't here — which means that the copy is wrong and the server has to be
    /// asked. Adding who is already in, or removing who is already out, changes
    /// nothing. Bans aren't stored, and neither is a group having been ended.
    pub(crate) fn changed_by(&self, changes: &GroupChanges) -> Option<Group> {
        let mut group = self.clone();
        group.revision = changes.version;
        for change in &changes.changes {
            group.apply(change)?;
        }
        Some(group)
    }

    fn apply(&mut self, change: &GroupChange) -> Option<()> {
        match change {
            GroupChange::NewMember(member) => self.join(Member {
                joined_at_revision: self.revision,
                ..member.clone().into()
            }),
            GroupChange::DeleteMember(aci) => self.members.retain(|m| m.aci != *aci),
            GroupChange::ModifyMemberRole { aci, role } => self.member_mut(*aci)?.role = *role,
            GroupChange::ModifyMemberProfileKey { aci, profile_key } => {
                self.member_mut(*aci)?.profile_key = Some(*profile_key)
            }
            GroupChange::MemberLabel {
                user_id,
                label_emoji,
                label_string,
            } => {
                let member = self.member_mut(user_id.aci()?)?;
                member.label = label_string.clone();
                member.label_emoji = label_emoji.clone();
            }
            GroupChange::NewPendingMember(pending) => {
                let known = self.is_pending(pending.address)
                    || pending.address.aci().is_some_and(|aci| self.is_member(aci));
                if !known {
                    self.pending_members.push(pending.clone().into());
                }
            }
            GroupChange::DeletePendingMember(id) => {
                self.take_pending(*id);
            }
            GroupChange::PromotePendingMember {
                address,
                profile_key,
            } => {
                let role = self.take_pending(*address)?.role;
                self.join_as(address.aci()?, role, Some(*profile_key));
            }
            GroupChange::PromotePendingPniAciMemberProfileKey(promoted) => {
                let role = self.take_pending(promoted.pni.into())?.role;
                self.join_as(promoted.aci, role, Some(promoted.profile_key));
            }
            GroupChange::NewRequestingMember(requesting) => {
                let known = self.is_member(requesting.aci)
                    || self.is_pending(requesting.aci.into())
                    || self.is_requesting(requesting.aci);
                if !known {
                    self.requesting_members.push(requesting.clone().into());
                }
            }
            GroupChange::DeleteRequestingMember(aci) => {
                self.requesting_members.retain(|r| r.aci != *aci)
            }
            GroupChange::PromoteRequestingMember { aci, role } => {
                let requesting = self.requesting_members.iter().find(|r| r.aci == *aci)?;
                self.join_as(*aci, *role, requesting.profile_key);
            }
            GroupChange::Title(title) => self.title = Some(title.clone()),
            GroupChange::Avatar(url) => {
                self.avatar = Some(url.clone()).filter(|url| !url.is_empty())
            }
            GroupChange::Timer(timer) => self.disappearing_messages_timer = timer.clone(),
            GroupChange::Description(description) => self.description = description.clone(),
            GroupChange::AnnouncementOnly(only) => self.announcements_only = *only,
            GroupChange::AttributeAccess(access) => {
                self.access_control.as_mut()?.attributes = *access
            }
            GroupChange::MemberAccess(access) => self.access_control.as_mut()?.members = *access,
            GroupChange::InviteLinkAccess(access) => {
                self.access_control.as_mut()?.add_from_invite_link = *access
            }
            GroupChange::MemberLabelAccess(access) => {
                self.access_control.as_mut()?.member_label = *access
            }
            GroupChange::InviteLinkPassword(password) => {
                self.invite_link_password = BASE64_RELAXED.decode(password).ok()?
            }
            GroupChange::AddBannedMember(_)
            | GroupChange::DeleteBannedMember(_)
            | GroupChange::TerminateGroup => {}
        }
        Some(())
    }

    fn member_mut(&mut self, aci: Aci) -> Option<&mut Member> {
        self.members.iter_mut().find(|m| m.aci == aci)
    }

    fn take_pending(&mut self, id: ServiceId) -> Option<PendingMember> {
        let index = self
            .pending_members
            .iter()
            .position(|p| p.service_id() == id)?;
        Some(self.pending_members.remove(index))
    }

    fn join_as(&mut self, aci: Aci, role: Role, profile_key: Option<ProfileKey>) {
        self.join(Member {
            aci,
            role,
            profile_key,
            joined_at_revision: self.revision,
            label: None,
            label_emoji: None,
        });
    }

    /// A member is neither invited nor asking to join.
    fn join(&mut self, member: Member) {
        self.take_pending(member.aci.into());
        self.requesting_members.retain(|r| r.aci != member.aci);
        if !self.is_member(member.aci) {
            self.members.push(member);
        }
    }

    /// Build a `GroupV2Record` for a group the account has no storage-service
    /// record for yet.
    ///
    /// Lossy, and only sound because of where it is used. `Group` carries no
    /// `avatar_color` and no `verified_name_hash`, so both come out unset — and
    /// `avatarColor` has explicit presence, meaning "unset" is a value another
    /// client can tell apart from the default. Appending a record where none
    /// exists cannot clobber anything, which is what makes this narrow use safe;
    /// an *edit* must go through [`crate::storage_record`] instead.
    pub fn to_new_storage_record(
        &self,
        master_key: GroupMasterKeyBytes,
    ) -> libsignal_service::proto::GroupV2Record {
        libsignal_service::proto::GroupV2Record {
            master_key: master_key.to_vec(),
            blocked: self.blocked,
            whitelisted: self.whitelisted,
            archived: self.archived,
            marked_unread: self.marked_unread,
            muted_until_timestamp: self.muted_until_timestamp,
            dont_notify_for_mentions_if_muted: self.dont_notify_for_mentions_if_muted,
            hide_story: self.hide_story,
            story_send_mode: self.story_send_mode as i32,
            ..Default::default()
        }
    }
}

impl From<libsignal_service::groups_v2::Group> for Group {
    fn from(val: libsignal_service::groups_v2::Group) -> Self {
        Group {
            title: Some(val.title),
            avatar: if val.avatar.is_empty() {
                None
            } else {
                Some(val.avatar)
            },
            disappearing_messages_timer: val.disappearing_messages_timer,
            access_control: val.access_control.map(Into::into),
            revision: val.version,
            members: val.members.into_iter().map(Into::into).collect(),
            pending_members: val
                .members_pending_profile_key
                .into_iter()
                .map(Into::into)
                .collect(),
            requesting_members: val
                .members_pending_admin_approval
                .into_iter()
                .map(Into::into)
                .collect(),
            invite_link_password: val.invite_link_password,
            description: val.description_text,
            announcements_only: val.announcements_only,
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
}

impl From<libsignal_service::groups_v2::Member> for Member {
    fn from(val: libsignal_service::groups_v2::Member) -> Self {
        Member {
            aci: val.aci,
            role: val.role,
            profile_key: Some(val.profile_key),
            joined_at_revision: val.joined_at_version,
            label: val.label,
            label_emoji: val.label_emoji,
        }
    }
}

impl From<libsignal_service::groups_v2::PendingMember> for PendingMember {
    fn from(val: libsignal_service::groups_v2::PendingMember) -> Self {
        PendingMember {
            uuid: val.address.raw_uuid(),
            service_id_type: val.address.kind().into(),
            role: val.role,
            added_by_aci: val.added_by_aci,
            timestamp: val.timestamp,
        }
    }
}

impl From<libsignal_service::groups_v2::RequestingMember> for RequestingMember {
    fn from(val: libsignal_service::groups_v2::RequestingMember) -> Self {
        RequestingMember {
            aci: val.aci,
            profile_key: Some(val.profile_key),
            timestamp: val.timestamp,
        }
    }
}

impl From<libsignal_service::groups_v2::AccessControl> for AccessControl {
    fn from(val: libsignal_service::groups_v2::AccessControl) -> Self {
        Self {
            attributes: val.attributes,
            members: val.members,
            add_from_invite_link: val.add_from_invite_link,
            member_label: val.member_label,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn server_group(version: u32) -> libsignal_service::groups_v2::Group {
        libsignal_service::groups_v2::Group {
            title: "Renamed".into(),
            avatar: String::new(),
            disappearing_messages_timer: None,
            access_control: None,
            version,
            members: vec![],
            members_pending_profile_key: vec![],
            members_pending_admin_approval: vec![],
            invite_link_password: vec![],
            description_text: None,
            announcements_only: false,
            members_banned: vec![],
            terminated: false,
        }
    }

    #[test]
    fn from_server_keeps_the_flags_only_this_device_knows() {
        let mut local: Group = server_group(3).into();
        local.needs_hydration = true;
        local.blocked = true;
        local.archived = true;
        local.muted_until_timestamp = 1_700_000_000_000;

        let merged = Group::from_server(server_group(4), Some(&local));

        assert_eq!(merged.revision, 4);
        assert_eq!(merged.title.as_deref(), Some("Renamed"));
        assert!(!merged.needs_hydration);
        assert!(merged.blocked);
        assert!(merged.archived);
        assert_eq!(merged.muted_until_timestamp, 1_700_000_000_000);
    }

    #[test]
    fn from_server_without_a_local_copy_is_the_plain_conversion() {
        let merged = Group::from_server(server_group(1), None);
        assert!(!merged.blocked);
        assert_eq!(merged.muted_until_timestamp, 0);
    }

    #[test]
    fn a_pending_member_addresses_by_its_identity_kind() {
        let uuid = Uuid::from_u128(7);
        let aci_pending = PendingMember {
            uuid,
            service_id_type: ServiceIdType::AccountIdentity,
            role: Role::Default,
            added_by_aci: Aci::from(Uuid::from_u128(1)),
            timestamp: 0,
        };
        let pni_pending = PendingMember {
            service_id_type: ServiceIdType::PhoneNumberIdentity,
            ..PendingMember {
                uuid,
                service_id_type: ServiceIdType::AccountIdentity,
                role: Role::Default,
                added_by_aci: Aci::from(Uuid::from_u128(1)),
                timestamp: 0,
            }
        };
        assert_eq!(aci_pending.service_id(), ServiceId::from(Aci::from(uuid)));
        assert_eq!(pni_pending.service_id(), ServiceId::from(Pni::from(uuid)));
    }

    #[test]
    fn active_means_member_or_invitee() {
        let me = Aci::from(Uuid::from_u128(9));
        let mut group: Group = server_group(1).into();
        assert!(!group.is_active(me));
        group.pending_members.push(PendingMember {
            uuid: me.into(),
            service_id_type: ServiceIdType::AccountIdentity,
            role: Role::Default,
            added_by_aci: Aci::from(Uuid::from_u128(1)),
            timestamp: 0,
        });
        assert!(group.is_active(me));
        assert!(!group.is_member(me));
    }

    #[test]
    fn a_member_leaves_as_one_and_an_invitee_as_whoever_was_invited() {
        let (me, number) = (
            Aci::from(Uuid::from_u128(9)),
            Pni::from(Uuid::from_u128(10)),
        );
        let invited = |uuid, service_id_type| PendingMember {
            uuid,
            service_id_type,
            role: Role::Default,
            added_by_aci: Aci::from(Uuid::from_u128(1)),
            timestamp: 0,
        };
        let mut group: Group = server_group(1).into();
        assert_eq!(group.own_invitation(me, number), None);

        group
            .pending_members
            .push(invited(number.into(), ServiceIdType::PhoneNumberIdentity));
        assert_eq!(group.own_invitation(me, number), Some(number.into()));

        group
            .pending_members
            .push(invited(me.into(), ServiceIdType::AccountIdentity));
        assert_eq!(group.own_invitation(me, number), Some(me.into()));
    }

    #[test]
    fn only_an_unblock_asks_for_the_group_again() {
        let mut group: Group = server_group(1).into();
        for (blocked, stale) in [(false, false), (true, false), (false, true)] {
            group.set_blocked(blocked);
            assert_eq!((group.blocked, group.needs_hydration), (blocked, stale));
        }
    }

    #[test]
    fn the_link_is_there_only_while_it_is_on() {
        let mut group: Group = server_group(1).into();
        group.invite_link_password = vec![1; 16];
        assert_eq!(group.invite_link([7; 32]), None);

        for (access, on) in [
            (GroupLinkAccess::Off, false),
            (GroupLinkAccess::Anyone, true),
            (GroupLinkAccess::AdminApproval, true),
        ] {
            group.access_control = Some(AccessControl {
                attributes: AccessRequired::Member,
                members: AccessRequired::Member,
                add_from_invite_link: access.into(),
                member_label: AccessRequired::Member,
            });
            assert_eq!(group.link_access(), access);
            assert_eq!(group.invite_link([7; 32]).is_some(), on);
        }

        group.invite_link_password.clear();
        assert_eq!(group.invite_link([7; 32]), None);
    }

    #[test]
    fn a_members_update_with_nothing_set_is_empty() {
        assert!(GroupMembersUpdate::default().is_empty());
        assert!(!GroupMembersUpdate {
            remove: vec![Aci::from(Uuid::from_u128(2))],
            ..Default::default()
        }
        .is_empty());
    }

    #[test]
    fn an_update_with_nothing_set_is_empty() {
        assert!(GroupUpdate::default().is_empty());
        assert!(!GroupUpdate {
            expire_timer_seconds: Some(0),
            ..Default::default()
        }
        .is_empty());
        assert!(!GroupUpdate {
            avatar: Some(GroupAvatarEdit::Remove),
            ..Default::default()
        }
        .is_empty());
    }

    #[test]
    fn a_group_photo_is_logged_by_its_size_not_its_bytes() {
        let update = GroupUpdate {
            avatar: Some(GroupAvatarEdit::Set(vec![7; 4096])),
            ..Default::default()
        };

        assert!(format!("{update:?}").contains("Set(4096 bytes)"));
    }

    fn restored_with(members: &[Aci]) -> Group {
        Group {
            revision: 17,
            members: members
                .iter()
                .map(|&aci| Member {
                    aci,
                    role: Role::Default,
                    profile_key: None,
                    joined_at_revision: 0,
                    label: None,
                    label_emoji: None,
                })
                .collect(),
            needs_hydration: true,
            ..Default::default()
        }
    }

    #[test]
    fn a_copy_waiting_for_the_server_is_never_current() {
        let mut group = restored_with(&[]);
        assert!(!group.is_current_at(0));
        assert!(!group.is_current_at(17));

        group.needs_hydration = false;
        assert!(group.is_current_at(17));
        assert!(!group.is_current_at(18));
    }

    #[test]
    fn leaving_a_restored_group_stops_waiting_for_the_server() {
        let me = Aci::from(Uuid::from_u128(1));
        let other = Aci::from(Uuid::from_u128(2));
        let mut group = restored_with(&[me, other]);

        group.mark_left(me, &[], Some(18));

        assert!(!group.needs_hydration);
        assert!(!group.is_active(me));
        assert!(group.is_member(other));
        assert_eq!(group.revision, 18);
    }

    /// Members and requests saved while `profile_key` was a bare `ProfileKey`.
    #[test]
    fn a_stored_profile_key_reads_back() {
        /// `row` as saved with a bare key, read back from bytes as the store
        /// reads it: `serde_aci` borrows, so `from_value` would refuse it.
        fn stored_with_bare_key<T>(row: T) -> T
        where
            T: serde::Serialize + serde::de::DeserializeOwned,
        {
            let mut json = serde_json::to_value(row).unwrap();
            json["profile_key"] = serde_json::to_value(ProfileKey::create([7; 32])).unwrap();
            serde_json::from_slice(&serde_json::to_vec(&json).unwrap()).unwrap()
        }

        let member = stored_with_bare_key(Member {
            aci: Aci::from(Uuid::from_u128(1)),
            role: Role::Default,
            profile_key: None,
            joined_at_revision: 0,
            label: None,
            label_emoji: None,
        });
        let request = stored_with_bare_key(RequestingMember {
            aci: Aci::from(Uuid::from_u128(2)),
            profile_key: None,
            timestamp: 0,
        });

        assert_eq!(member.profile_key.map(|k| k.get_bytes()), Some([7; 32]));
        assert_eq!(request.profile_key.map(|k| k.get_bytes()), Some([7; 32]));
    }

    mod changes {
        use libsignal_service::groups_v2 as server;

        use super::*;

        fn aci(n: u128) -> Aci {
            Aci::from(Uuid::from_u128(n))
        }

        fn key(n: u8) -> ProfileKey {
            ProfileKey::create([n; 32])
        }

        fn joining(n: u128) -> server::Member {
            server::Member {
                aci: aci(n),
                role: Role::Default,
                profile_key: key(1),
                joined_at_version: 0,
                label: None,
                label_emoji: None,
            }
        }

        fn invited(id: impl Into<ServiceId>) -> server::PendingMember {
            server::PendingMember {
                address: id.into(),
                role: Role::Administrator,
                added_by_aci: aci(1),
                timestamp: 5,
            }
        }

        fn asking(n: u128) -> server::RequestingMember {
            server::RequestingMember {
                aci: aci(n),
                profile_key: key(2),
                timestamp: 5,
            }
        }

        fn group() -> Group {
            Group {
                muted_until_timestamp: 99,
                members: vec![joining(1).into()],
                access_control: Some(AccessControl {
                    attributes: AccessRequired::Member,
                    members: AccessRequired::Member,
                    add_from_invite_link: AccessRequired::Unsatisfiable,
                    member_label: AccessRequired::Member,
                }),
                revision: 3,
                ..Default::default()
            }
        }

        fn after(group: &Group, changes: Vec<GroupChange>) -> Option<Group> {
            group.changed_by(&GroupChanges {
                group_id: [0; 32],
                editor: aci(1),
                version: 4,
                changes,
                change_epoch: 0,
            })
        }

        #[test]
        fn members_come_and_go() {
            let joined = after(&group(), vec![GroupChange::NewMember(joining(2))]).unwrap();
            assert!(joined.is_member(aci(2)));
            assert_eq!(joined.revision, 4);
            assert_eq!(joined.members[1].joined_at_revision, 4);
            assert_eq!(joined.muted_until_timestamp, 99);

            let left = after(&joined, vec![GroupChange::DeleteMember(aci(2))]).unwrap();
            assert!(!left.is_member(aci(2)));
            assert!(left.is_member(aci(1)));
        }

        #[test]
        fn an_invitation_or_a_request_becomes_a_membership() {
            let pni = Pni::from(Uuid::from_u128(30));
            let waiting = after(
                &group(),
                vec![
                    GroupChange::NewPendingMember(invited(aci(2))),
                    GroupChange::NewPendingMember(invited(pni)),
                    GroupChange::NewRequestingMember(asking(4)),
                ],
            )
            .unwrap();
            assert_eq!(waiting.members.len(), 1);

            let joined = after(
                &waiting,
                vec![
                    GroupChange::PromotePendingMember {
                        address: aci(2).into(),
                        profile_key: key(7),
                    },
                    GroupChange::PromoteRequestingMember {
                        aci: aci(4),
                        role: Role::Default,
                    },
                ],
            )
            .unwrap();
            assert!(
                joined.is_admin(aci(2)),
                "keeps the role they were invited with"
            );
            assert!(joined.is_member(aci(4)) && !joined.is_admin(aci(4)));
            assert_eq!(joined.members[2].profile_key, Some(key(2)));
            assert!(joined.requesting_members.is_empty());
            assert_eq!(
                joined.pending_members.len(),
                1,
                "the other invitation stays"
            );
        }

        #[test]
        fn adding_someone_directly_settles_their_invitation_and_request() {
            let waiting = Group {
                pending_members: vec![invited(aci(2)).into()],
                requesting_members: vec![asking(2).into()],
                ..group()
            };
            let joined = after(&waiting, vec![GroupChange::NewMember(joining(2))]).unwrap();
            assert!(joined.is_member(aci(2)));
            assert!(joined.pending_members.is_empty() && joined.requesting_members.is_empty());
        }

        #[test]
        fn settings_change() {
            let changed = after(
                &group(),
                vec![
                    GroupChange::Title("New".into()),
                    GroupChange::Avatar(String::new()),
                    GroupChange::Timer(Some(Timer { duration: 60 })),
                    GroupChange::Description(Some("About".into())),
                    GroupChange::AnnouncementOnly(true),
                    GroupChange::MemberAccess(AccessRequired::Administrator),
                    GroupChange::InviteLinkPassword("AQID".into()),
                    GroupChange::ModifyMemberRole {
                        aci: aci(1),
                        role: Role::Administrator,
                    },
                ],
            )
            .unwrap();
            assert_eq!(changed.title.as_deref(), Some("New"));
            assert_eq!(changed.avatar, None);
            assert_eq!(changed.disappearing_messages_timer.unwrap().duration, 60);
            assert_eq!(changed.description.as_deref(), Some("About"));
            assert!(changed.announcements_only);
            let access = changed.access_control.unwrap();
            assert_eq!(access.members, AccessRequired::Administrator);
            assert_eq!(access.attributes, AccessRequired::Member);
            assert_eq!(changed.invite_link_password, [1, 2, 3]);
            assert_eq!(changed.members[0].role, Role::Administrator);
        }

        #[test]
        fn a_change_about_someone_unknown_does_not_fit() {
            for change in [
                GroupChange::ModifyMemberRole {
                    aci: aci(9),
                    role: Role::Default,
                },
                GroupChange::PromotePendingMember {
                    address: aci(9).into(),
                    profile_key: key(1),
                },
                GroupChange::PromoteRequestingMember {
                    aci: aci(9),
                    role: Role::Default,
                },
            ] {
                assert!(
                    after(&group(), vec![change.clone()]).is_none(),
                    "{change:?}"
                );
            }
        }
    }
}
