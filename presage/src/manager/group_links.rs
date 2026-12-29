//! Joining groups through their invite links.

use libsignal_service::{
    groups_v2::{
        AccessRequired, GroupInviteLink, GroupJoinInfo, GroupOperations, GroupsManager, Role,
    },
    prelude::ServiceError,
    proto::{group_change, GroupChange, GroupContextV2},
    protocol::Aci,
    zkgroup::{
        groups::{GroupMasterKey, GroupSecretParams},
        GroupMasterKeyBytes,
    },
};
use rand::{rngs::StdRng, SeedableRng};
use tracing::{debug, warn};

use super::{
    group_updates::save_newest,
    registered::{
        fetch_newest_group, group_context, load_group, GroupCredentials, Newest,
        GROUP_UPDATE_CONFLICT_RETRIES,
    },
    Registered,
};
use crate::{
    model::groups::{AccessControl, Group, GroupJoin, GroupLinkAccess, Member, RequestingMember},
    store::Store,
    AvatarBytes, Error, Manager,
};

impl<S: Store> Manager<S, Registered> {
    /// What a group's invite link shows before joining.
    ///
    /// [`Error::GroupLinkNotActive`] when the link doesn't work, or not for this account.
    pub async fn group_join_info(
        &self,
        link: &GroupInviteLink,
    ) -> Result<GroupJoinInfo, Error<S::Error>> {
        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        join_info(&mut groups_manager, link).await
    }

    /// The photo of a group this account may not be in, by its
    /// [`GroupJoinInfo::avatar`]. It isn't stored.
    pub async fn group_join_avatar(
        &self,
        link: &GroupInviteLink,
        info: &GroupJoinInfo,
    ) -> Result<Option<AvatarBytes>, Error<S::Error>> {
        if info.avatar.is_empty() {
            return Ok(None);
        }
        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        Ok(groups_manager
            .retrieve_avatar(&info.avatar, secret_params(link))
            .await?)
    }

    /// Join a group through its invite link, or ask to when an administrator has to
    /// approve.
    ///
    /// Either way the group is stored, and its message request counts as accepted. While
    /// a request waits, the stored group has what the link shows and only this account,
    /// among the requesting members. As with [`update_group`](Self::update_group), the
    /// returned context is the caller's to send to the group.
    pub async fn join_group_by_link(
        &mut self,
        link: &GroupInviteLink,
    ) -> Result<GroupJoin, Error<S::Error>> {
        let progress = self.state.queue_progress.clone();
        progress.until_read_for_edit().await?;
        let self_aci = self.state.data.service_ids.aci();
        let master_key = link.master_key;

        let moving = progress.moving(&master_key).await;
        let stored = load_group(&self.store, master_key).await;
        if stored.as_ref().is_some_and(|g| g.is_member(self_aci)) {
            return Ok(GroupJoin::AlreadyMember);
        }

        let credential = self.own_profile_key_credential().await?;
        let server_public_params = self
            .state
            .service_configuration()
            .zkgroup_server_public_params;
        let operations = GroupOperations::new(secret_params(link));
        let mut groups_manager = Box::pin(self.groups_manager()).await?;

        let landed = change_through_link(&mut groups_manager, link, |info| {
            let mut actions = group_change::Actions {
                version: info.version + 1,
                ..Default::default()
            };
            match GroupLinkAccess::from(info.add_from_invite_link) {
                _ if info.pending_admin_approval => return Ok(None),
                GroupLinkAccess::Anyone => actions.add_members.push(
                    operations
                        .build_join_from_invite_link_action(&credential, &server_public_params),
                ),
                GroupLinkAccess::AdminApproval => actions.add_members_pending_admin_approval.push(
                    operations.build_request_to_join_action(&credential, &server_public_params),
                ),
                GroupLinkAccess::Off => return Err(Error::GroupLinkNotActive),
            }
            Ok(Some(actions))
        })
        .await;

        let (joined, group) = match landed {
            Ok((info, None)) => (
                GroupJoin::AlreadyRequested,
                placeholder(link, &info, info.version, self_aci),
            ),
            Ok((info, Some(change))) => {
                let version = info.version + 1;
                let context = group_context(&master_key, version, &change);
                let known = placeholder(link, &info, version, self_aci);
                if info.add_from_invite_link == AccessRequired::Administrator {
                    (GroupJoin::Requested(context), known)
                } else {
                    let group = match fetch_newest_group::<S::Error>(
                        &mut groups_manager,
                        master_key,
                        stored,
                        self_aci,
                    )
                    .await
                    {
                        Ok(Newest::State(group)) => group,
                        // We are in: failing now would invite joining again.
                        Ok(Newest::Refused(_)) | Err(_) => {
                            warn!("joined the group but could not load it yet");
                            awaiting_hydration(known, self_aci)
                        }
                    };
                    (GroupJoin::Joined(context), group)
                }
            }
            // Another device may have joined, which the server refuses to do twice.
            Err(Error::ServiceError(ServiceError::GroupChangeRejected { message })) => {
                match fetch_newest_group::<S::Error>(
                    &mut groups_manager,
                    master_key,
                    stored,
                    self_aci,
                )
                .await?
                {
                    Newest::State(group) if group.is_member(self_aci) => {
                        (GroupJoin::AlreadyMember, group)
                    }
                    _ => return Err(ServiceError::GroupChangeRejected { message }.into()),
                }
            }
            Err(error) => return Err(error),
        };

        save_newest(&self.store, &progress, master_key, group).await?;
        drop(moving);
        self.edit_group_for_publish(master_key, |group| {
            group.blocked = false;
            group.whitelisted = true;
        })
        .await?;
        Ok(joined)
    }

    /// Withdraw a request to join a group.
    ///
    /// `None` when there was none any more; otherwise the context is the caller's to
    /// send, as for [`join_group_by_link`](Self::join_group_by_link).
    pub async fn cancel_group_join_request(
        &mut self,
        master_key_bytes: &GroupMasterKeyBytes,
    ) -> Result<Option<GroupContextV2>, Error<S::Error>> {
        let progress = self.state.queue_progress.clone();
        progress.until_read_for_edit().await?;
        let self_aci = self.state.data.service_ids.aci();
        let link = &GroupInviteLink {
            master_key: *master_key_bytes,
            password: self
                .stored_group(master_key_bytes)
                .await?
                .invite_link_password,
        };
        let operations = GroupOperations::new(secret_params(link));
        let mut groups_manager = Box::pin(self.groups_manager()).await?;

        let _moving = progress.moving(master_key_bytes).await;
        let (info, change) = change_through_link(&mut groups_manager, link, |info| {
            if !info.pending_admin_approval {
                return Ok(None);
            }
            Ok(Some(group_change::Actions {
                version: info.version + 1,
                delete_members_pending_admin_approval: vec![
                    operations.build_remove_requesting_member_action(self_aci)?
                ],
                ..Default::default()
            }))
        })
        .await?;

        let context =
            change.map(|change| group_context(master_key_bytes, info.version + 1, &change));
        if let Some(mut group) = load_group(&self.store, *master_key_bytes).await {
            group.requesting_members.retain(|r| r.aci != self_aci);
            if let Some(revision) = context.as_ref().and_then(|context| context.revision) {
                group.revision = group.revision.max(revision);
            }
            self.store.save_group(*master_key_bytes, group).await?;
        }
        Ok(context)
    }
}

fn secret_params(link: &GroupInviteLink) -> GroupSecretParams {
    GroupSecretParams::derive_from_master_key(GroupMasterKey::new(link.master_key))
}

async fn join_info<E: std::error::Error>(
    groups_manager: &mut GroupsManager<GroupCredentials>,
    link: &GroupInviteLink,
) -> Result<GroupJoinInfo, Error<E>> {
    let mut csprng = StdRng::from_os_rng();
    // First, so that an account the server refuses isn't taken for a link it refuses.
    groups_manager
        .get_authorization_for_today(&mut csprng, secret_params(link))
        .await?;
    match groups_manager.group_join_info(&mut csprng, link).await {
        Ok(info) => Ok(info),
        Err(ServiceError::Unauthorized | ServiceError::NotFoundError) => {
            Err(Error::GroupLinkNotActive)
        }
        Err(error) => Err(error.into()),
    }
}

/// Makes the change `build` wants for the group as the link shows it, again whenever
/// another client gets there first. No change when `build` wants none.
async fn change_through_link<E: std::error::Error>(
    groups_manager: &mut GroupsManager<GroupCredentials>,
    link: &GroupInviteLink,
    build: impl Fn(&GroupJoinInfo) -> Result<Option<group_change::Actions>, Error<E>>,
) -> Result<(GroupJoinInfo, Option<GroupChange>), Error<E>> {
    let mut csprng = StdRng::from_os_rng();
    let mut conflicts = 0;
    loop {
        let info = join_info(groups_manager, link).await?;
        let Some(actions) = build(&info)? else {
            return Ok((info, None));
        };
        match groups_manager
            .modify_group_from_invite_link(&mut csprng, link, actions)
            .await
        {
            Ok(change) => return Ok((info, Some(change))),
            Err(ServiceError::GroupChangeConflict) if conflicts < GROUP_UPDATE_CONFLICT_RETRIES => {
                conflicts += 1;
                debug!("the group moved under a change through its link; rebuilding it");
            }
            Err(ServiceError::GroupChangeForbidden) => return Err(Error::GroupLinkNotActive),
            Err(error) => return Err(error.into()),
        }
    }
}

/// The group as its link shows it, with this account asking to join: all the server
/// tells until an administrator approves.
fn placeholder(
    link: &GroupInviteLink,
    info: &GroupJoinInfo,
    revision: u32,
    self_aci: Aci,
) -> Group {
    Group {
        title: Some(info.title.clone()),
        avatar: Some(info.avatar.clone()).filter(|avatar| !avatar.is_empty()),
        description: info.description_text.clone(),
        revision,
        access_control: Some(AccessControl {
            attributes: AccessRequired::Unknown,
            members: AccessRequired::Unknown,
            add_from_invite_link: info.add_from_invite_link,
            member_label: AccessRequired::Unknown,
        }),
        invite_link_password: link.password.clone(),
        requesting_members: vec![RequestingMember {
            aci: self_aci,
            profile_key: None,
            timestamp: chrono::Utc::now().timestamp_millis() as u64,
        }],
        ..Default::default()
    }
}

fn awaiting_hydration(placeholder: Group, self_aci: Aci) -> Group {
    Group {
        needs_hydration: true,
        requesting_members: vec![],
        members: vec![Member {
            aci: self_aci,
            role: Role::Default,
            profile_key: None,
            joined_at_revision: placeholder.revision,
            label: None,
            label_emoji: None,
        }],
        ..placeholder
    }
}

#[cfg(test)]
mod tests {
    use libsignal_service::prelude::Uuid;

    use super::*;

    #[test]
    fn a_group_asked_to_join_shows_what_the_link_does_and_waits() {
        let me = Aci::from(Uuid::from_u128(1));
        let link = GroupInviteLink {
            master_key: [7; 32],
            password: vec![1; 16],
        };
        let info = GroupJoinInfo {
            title: "Book club".into(),
            description_text: Some("Mondays".into()),
            avatar: String::new(),
            member_count: 12,
            add_from_invite_link: AccessRequired::Administrator,
            version: 4,
            pending_admin_approval: false,
        };

        let waiting = placeholder(&link, &info, 5, me);
        assert_eq!(waiting.title.as_deref(), Some("Book club"));
        assert_eq!(waiting.avatar, None);
        assert_eq!(waiting.revision, 5);
        assert!(waiting.is_requesting(me));
        assert!(!waiting.is_active(me));
        assert_eq!(waiting.link_access(), GroupLinkAccess::AdminApproval);
        assert_eq!(waiting.invite_link(link.master_key), Some(link));

        let joined = awaiting_hydration(waiting, me);
        assert!(joined.is_member(me) && !joined.is_requesting(me));
        assert!(joined.needs_hydration);
    }
}
