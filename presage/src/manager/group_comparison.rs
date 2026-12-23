//! Works out what happened to a group from two copies of it, for when its change log
//! can't be read: Signal-Desktop's `extractDiffs`.

use libsignal_service::{
    groups_v2::{AccessRequired, GroupOperations, Timer},
    proto::group_change::Actions,
    protocol::{Aci, ServiceId},
    ServiceIdExt,
};
use rand::{CryptoRng, Rng};

use crate::{
    backup::group_change::{
        add_member, add_pending_member, add_requesting_member, invite_link_access, merge_actions,
        promote_pending_member, promote_requesting_member, remove_member, remove_pending_member,
        remove_requesting_member,
    },
    model::groups::Group,
};

/// The change that leads from `before` to `after`. Changes that undid each other in
/// between can't be seen. Labels, profile keys and bans are left out, since clients show
/// no line for them. `None` when a member's id can't be encrypted.
pub(super) fn actions_between<R: Rng + CryptoRng>(
    operations: &GroupOperations,
    before: &Group,
    after: &Group,
    rng: &mut R,
) -> Option<Actions> {
    let mut all = Actions::default();
    attributes(&mut all, operations, before, after, rng);
    access(&mut all, operations, before, after);
    people(&mut all, operations, before, after)?;
    Some(all)
}

fn attributes<R: Rng + CryptoRng>(
    all: &mut Actions,
    operations: &GroupOperations,
    before: &Group,
    after: &Group,
    rng: &mut R,
) {
    let text = |field: &Option<String>| field.as_deref().unwrap_or("").trim().to_owned();
    let seconds = |timer: &Option<Timer>| timer.as_ref().map_or(0, |timer| timer.duration);

    let title = text(&after.title);
    if text(&before.title) != title {
        all.modify_title = Some(operations.build_modify_title_action(&title, rng));
    }
    let description = text(&after.description);
    if text(&before.description) != description {
        all.modify_description =
            Some(operations.build_modify_description_action(&description, rng));
    }
    let avatar = text(&after.avatar);
    if text(&before.avatar) != avatar {
        all.modify_avatar = Some(operations.build_modify_avatar_action(avatar));
    }
    let duration = seconds(&after.disappearing_messages_timer);
    if seconds(&before.disappearing_messages_timer) != duration {
        all.modify_disappearing_message_timer = Some(
            operations.build_modify_disappearing_messages_timer_action(&Timer { duration }, rng),
        );
    }
    if before.announcements_only != after.announcements_only {
        all.modify_announcements_only =
            Some(operations.build_modify_announcements_only_action(after.announcements_only));
    }
}

fn access(all: &mut Actions, operations: &GroupOperations, before: &Group, after: &Group) {
    let (Some(old), Some(new)) = (&before.access_control, &after.access_control) else {
        return;
    };
    if old.attributes != new.attributes {
        all.modify_attributes_access =
            Some(operations.build_modify_attributes_access_action(new.attributes));
    }
    if old.members != new.members {
        all.modify_member_access = Some(operations.build_modify_members_access_action(new.members));
    }
    if old.member_label != AccessRequired::Unknown && old.member_label != new.member_label {
        all.modify_member_label_access =
            Some(operations.build_modify_member_label_access_action(new.member_label));
    }

    let is_on = |access| matches!(access, AccessRequired::Any | AccessRequired::Administrator);
    let was = old.add_from_invite_link;
    let is = new.add_from_invite_link;
    if was != is && (is_on(was) || is_on(is)) {
        merge_actions(all, invite_link_access(operations, is));
    }
    // A link that was off has no password to reset.
    if is_on(was)
        && is_on(is)
        && !before.invite_link_password.is_empty()
        && !after.invite_link_password.is_empty()
        && before.invite_link_password != after.invite_link_password
    {
        all.modify_invite_link_password = Some(
            operations.build_modify_invite_link_password_action(after.invite_link_password.clone()),
        );
    }
}

fn people(
    all: &mut Actions,
    operations: &GroupOperations,
    before: &Group,
    after: &Group,
) -> Option<()> {
    for member in &after.members {
        let aci = member.aci;
        let actions = match before.members.iter().find(|m| m.aci == aci) {
            Some(old) if old.role == member.role => continue,
            Some(_) => Actions {
                modify_member_roles: vec![operations
                    .build_modify_member_role_action(aci, member.role)
                    .ok()?],
                ..Default::default()
            },
            None if before.is_pending(aci.into()) => promote_pending_member(operations, aci)?,
            None if before.is_requesting(aci) => promote_requesting_member(operations, aci)?,
            None => add_member(operations, aci, false)?,
        };
        merge_actions(all, actions);
    }
    for member in before.members.iter().filter(|m| !after.is_member(m.aci)) {
        merge_actions(all, remove_member(operations, member.aci)?);
    }

    let joined = |id: ServiceId| id.aci().is_some_and(|aci: Aci| after.is_member(aci));
    for pending in &after.pending_members {
        let id = pending.service_id();
        if !before.is_pending(id) {
            merge_actions(
                all,
                add_pending_member(operations, id, pending.added_by_aci)?,
            );
        }
    }
    for pending in &before.pending_members {
        let id = pending.service_id();
        if !after.is_pending(id) && !joined(id) {
            merge_actions(all, remove_pending_member(operations, id)?);
        }
    }
    for requesting in &after.requesting_members {
        if !before.is_requesting(requesting.aci) {
            merge_actions(all, add_requesting_member(operations, requesting.aci)?);
        }
    }
    for requesting in &before.requesting_members {
        let aci = requesting.aci;
        if !after.is_requesting(aci) && !after.is_member(aci) {
            merge_actions(all, remove_requesting_member(operations, aci)?);
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use libsignal_service::{
        groups_v2::{AccessControl, GroupChange, Role},
        prelude::Uuid,
    };
    use rand::{rngs::StdRng, SeedableRng};

    use super::*;
    use crate::{
        backup::group_change::group_operations,
        model::groups::{tests::server_group, Member, PendingMember, RequestingMember},
    };

    fn aci(id: u128) -> Aci {
        Uuid::from_u128(id).into()
    }

    fn member(id: u128, role: Role) -> Member {
        Member {
            aci: aci(id),
            role,
            profile_key: None,
            joined_at_revision: 0,
            label: None,
            label_emoji: None,
        }
    }

    fn pending(id: u128) -> PendingMember {
        PendingMember {
            uuid: Uuid::from_u128(id),
            service_id_type: Default::default(),
            role: Role::Default,
            added_by_aci: aci(1),
            timestamp: 0,
        }
    }

    fn requesting(id: u128) -> RequestingMember {
        RequestingMember {
            aci: aci(id),
            profile_key: None,
            timestamp: 0,
        }
    }

    fn group() -> Group {
        let mut group: Group = server_group(4).into();
        group.members = vec![member(1, Role::Administrator), member(2, Role::Default)];
        group.pending_members = vec![pending(3), pending(4)];
        group.requesting_members = vec![requesting(5), requesting(6)];
        group.invite_link_password = vec![1];
        group.access_control = Some(
            AccessControl {
                attributes: AccessRequired::Member,
                members: AccessRequired::Member,
                add_from_invite_link: AccessRequired::Any,
                member_label: AccessRequired::Member,
            }
            .into(),
        );
        group
    }

    /// The changes as a client reads them back from the message.
    fn changes(before: &Group, after: &Group) -> Vec<GroupChange> {
        let operations = group_operations([7; 32]);
        let actions =
            actions_between(&operations, before, after, &mut StdRng::from_os_rng()).unwrap();
        let change = operations.encrypt_group_change(aci(0), actions).unwrap();
        operations.decrypt_group_change(change).unwrap().changes
    }

    #[test]
    fn a_group_that_did_not_change_has_nothing_to_tell() {
        let mut later = group();
        later.revision = 9;
        later.description = Some(String::new());
        later.disappearing_messages_timer = Some(Timer { duration: 0 });
        later.members[1].label = Some("label".into());
        assert!(changes(&group(), &later).is_empty());
    }

    #[test]
    fn people_are_told_by_how_they_came_and_went() {
        let mut after = group();
        after.members = vec![
            member(1, Role::Default),
            member(3, Role::Default),
            member(5, Role::Default),
            member(7, Role::Default),
        ];
        after.pending_members = vec![pending(8)];
        after.requesting_members = vec![requesting(9)];

        let changes = changes(&group(), &after);
        let has = |wanted: &dyn Fn(&GroupChange) -> bool| changes.iter().any(wanted);
        use GroupChange::*;
        assert!(has(
            &|c| matches!(c, ModifyMemberRole { aci: a, role: Role::Default } if *a == aci(1))
        ));
        assert!(has(&|c| matches!(c, DeleteMember(a) if *a == aci(2))));
        assert!(has(
            &|c| matches!(c, PromotePendingMember { address, .. } if *address == ServiceId::from(aci(3)))
        ));
        assert!(has(
            &|c| matches!(c, DeletePendingMember(a) if *a == ServiceId::from(aci(4)))
        ));
        assert!(has(
            &|c| matches!(c, PromoteRequestingMember { aci: a, .. } if *a == aci(5))
        ));
        assert!(has(
            &|c| matches!(c, DeleteRequestingMember(a) if *a == aci(6))
        ));
        assert!(has(&|c| matches!(c, NewMember(m) if m.aci == aci(7))));
        assert!(has(
            &|c| matches!(c, NewPendingMember(p) if p.address == ServiceId::from(aci(8)))
        ));
        assert!(has(
            &|c| matches!(c, NewRequestingMember(r) if r.aci == aci(9))
        ));
        assert_eq!(changes.len(), 9, "nobody is told twice: {changes:?}");
    }

    #[test]
    fn attributes_and_rules_are_told() {
        let mut after = group();
        after.title = Some("New".into());
        after.description = Some("About".into());
        after.avatar = Some("path".into());
        after.announcements_only = true;
        after.disappearing_messages_timer = Some(super::Timer { duration: 60 });
        after.invite_link_password = vec![2];
        let access = after.access_control.as_mut().unwrap();
        access.attributes = AccessRequired::Administrator;
        access.members = AccessRequired::Administrator;
        access.member_label = AccessRequired::Administrator;
        access.add_from_invite_link = AccessRequired::Administrator;

        let changes = changes(&group(), &after);
        use GroupChange::*;
        assert!(changes
            .iter()
            .any(|c| matches!(c, Title(title) if title == "New")));
        assert!(changes
            .iter()
            .any(|c| matches!(c, GroupChange::Avatar(path) if path == "path")));
        assert!(changes
            .iter()
            .any(|c| matches!(c, GroupChange::InviteLinkPassword(_))));
        assert_eq!(changes.len(), 10, "{changes:?}");
    }

    #[test]
    fn turning_the_link_off_is_not_also_a_reset() {
        let mut after = group();
        after.invite_link_password = vec![2];
        after.access_control.as_mut().unwrap().add_from_invite_link = AccessRequired::Unsatisfiable;
        let changes = changes(&group(), &after);
        assert!(matches!(
            changes[..],
            [GroupChange::InviteLinkAccess(AccessRequired::Unsatisfiable)]
        ));
    }
}
