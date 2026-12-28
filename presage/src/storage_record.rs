//! Editing storage-service records without re-encoding them.
//!
//! A storage-service record must be republished byte-for-byte apart from the
//! field being changed. Decoding one into a prost struct and encoding it back
//! would drop every field prost does not model, deleting whatever a newer iOS or
//! Android client wrote. Signal-Desktop avoids this by stashing the unknown
//! fields separately and rebuilding the known ones from its conversation model —
//! which only works because its model is a faithful superset of the record.
//! presage's [`Contact`](crate::model::contacts::Contact) is not, so we edit the
//! bytes the server gave us instead.
//!
//! The operations here are therefore deliberately dumb: walk the wire format,
//! copy every field through verbatim, and touch exactly one.

use std::ops::Range;

use crate::model::account::PinnedConversation;

/// `StorageRecord.contact`, from `StorageService.proto`.
const STORAGE_RECORD_CONTACT: u32 = 1;
/// `StorageRecord.groupV2`, from `StorageService.proto`.
const STORAGE_RECORD_GROUP_V2: u32 = 3;
/// `StorageRecord.chatFolder`, from `StorageService.proto`.
const STORAGE_RECORD_CHAT_FOLDER: u32 = 8;
/// `StorageRecord.stickerPack`, from `StorageService.proto`.
const STORAGE_RECORD_STICKER_PACK: u32 = 6;
/// `StorageRecord.account`, from `StorageService.proto`.
const STORAGE_RECORD_ACCOUNT: u32 = 4;
/// `AccountRecord.profileKey`.
const ACCOUNT_RECORD_PROFILE_KEY: u32 = 1;
/// `AccountRecord.givenName`.
const ACCOUNT_RECORD_GIVEN_NAME: u32 = 2;
/// `AccountRecord.familyName`.
const ACCOUNT_RECORD_FAMILY_NAME: u32 = 3;
/// `AccountRecord.avatarUrlPath`.
const ACCOUNT_RECORD_AVATAR_URL_PATH: u32 = 4;
/// `AccountRecord.noteToSelfArchived`.
const ACCOUNT_RECORD_NOTE_TO_SELF_ARCHIVED: u32 = 5;
/// `AccountRecord.readReceipts`.
const ACCOUNT_RECORD_READ_RECEIPTS: u32 = 6;
/// `AccountRecord.typingIndicators`.
const ACCOUNT_RECORD_TYPING_INDICATORS: u32 = 8;
/// `AccountRecord.phoneNumberSharingMode`.
const ACCOUNT_RECORD_PHONE_NUMBER_SHARING_MODE: u32 = 12;
/// `AccountRecord.unlistedPhoneNumber`.
const ACCOUNT_RECORD_UNLISTED_PHONE_NUMBER: u32 = 13;
/// `AccountRecord.storiesDisabled`.
const ACCOUNT_RECORD_STORIES_DISABLED: u32 = 29;
/// `AccountRecord.storyViewReceiptsEnabled`.
const ACCOUNT_RECORD_STORY_VIEW_RECEIPTS: u32 = 30;
/// `OptionalBool.ENABLED`.
const OPTIONAL_BOOL_ENABLED: u64 = 1;
/// `OptionalBool.DISABLED`.
const OPTIONAL_BOOL_DISABLED: u64 = 2;
/// `AccountRecord.PhoneNumberSharingMode.EVERYBODY`.
const PHONE_NUMBER_SHARING_EVERYBODY: u64 = 1;
/// `AccountRecord.PhoneNumberSharingMode.NOBODY`.
const PHONE_NUMBER_SHARING_NOBODY: u64 = 2;
/// `AccountRecord.pinnedConversations`.
const ACCOUNT_RECORD_PINNED_CONVERSATIONS: u32 = 14;
/// `AccountRecord.keepMutedChatsArchived`.
const ACCOUNT_RECORD_KEEP_MUTED_CHATS_ARCHIVED: u32 = 25;
/// Every `ChatFolderRecord` field presage models, `identifier` through
/// `deletedAtTimestampMs`. Anything outside is carried through verbatim.
const CHAT_FOLDER_RECORD_KNOWN_FIELDS: std::ops::RangeInclusive<u32> = 1..=11;
/// `ContactRecord.blocked`.
const CONTACT_RECORD_BLOCKED: u32 = 9;
/// `ContactRecord.whitelisted`.
const CONTACT_RECORD_WHITELISTED: u32 = 10;
/// `ContactRecord.archived`.
const CONTACT_RECORD_ARCHIVED: u32 = 11;
/// `ContactRecord.mutedUntilTimestamp`.
const CONTACT_RECORD_MUTED_UNTIL: u32 = 13;
/// `ContactRecord.blockedAtTimestamp`, newer than the proto we compile against.
const CONTACT_RECORD_BLOCKED_AT: u32 = 27;
/// `GroupV2Record.blocked`.
const GROUP_V2_RECORD_BLOCKED: u32 = 2;
/// `GroupV2Record.whitelisted`.
const GROUP_V2_RECORD_WHITELISTED: u32 = 3;
/// `GroupV2Record.archived`.
const GROUP_V2_RECORD_ARCHIVED: u32 = 4;
/// `GroupV2Record.mutedUntilTimestamp`.
const GROUP_V2_RECORD_MUTED_UNTIL: u32 = 6;
/// `GroupV2Record.blockedAtTimestamp`, newer than the proto we compile against.
const GROUP_V2_RECORD_BLOCKED_AT: u32 = 13;
/// `StickerPackRecord.packKey`.
const STICKER_PACK_RECORD_KEY: u32 = 2;
/// `StickerPackRecord.position`.
const STICKER_PACK_RECORD_POSITION: u32 = 3;
/// `StickerPackRecord.deletedAtTimestamp`.
const STICKER_PACK_RECORD_DELETED_AT: u32 = 4;

const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;
const WIRE_LEN: u8 = 2;
const WIRE_I32: u8 = 5;

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum StorageRecordEditError {
    #[error("malformed protobuf in stored storage record")]
    Malformed,
    #[error("stored storage record does not hold the expected record type")]
    WrongRecordType,
    /// Signal never emits a record with the same submessage twice, and picking
    /// one would silently discard the other, so refuse rather than guess.
    #[error("stored storage record holds more than one record of a type")]
    AmbiguousRecord,
}

use StorageRecordEditError as EditError;

/// One field as it appears on the wire.
struct FieldSpan {
    number: u32,
    wire_type: u8,
    /// Tag and payload together — what gets copied through verbatim.
    whole: Range<usize>,
    /// Payload only; for length-delimited fields this excludes the length prefix.
    payload: Range<usize>,
}

fn read_varint(msg: &[u8], pos: &mut usize) -> Result<u64, EditError> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *msg.get(*pos).ok_or(EditError::Malformed)?;
        *pos += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(EditError::Malformed)
}

fn advance(pos: &mut usize, by: usize, len: usize) -> Result<usize, EditError> {
    let end = pos.checked_add(by).ok_or(EditError::Malformed)?;
    if end > len {
        return Err(EditError::Malformed);
    }
    let start = *pos;
    *pos = end;
    Ok(start)
}

/// Split a message into its fields, in wire order.
fn scan(msg: &[u8]) -> Result<Vec<FieldSpan>, EditError> {
    let mut spans = Vec::new();
    let mut pos = 0;

    while pos < msg.len() {
        let start = pos;
        let tag = read_varint(msg, &mut pos)?;
        let number = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        if number == 0 {
            return Err(EditError::Malformed);
        }

        let payload = match wire_type {
            WIRE_VARINT => {
                let from = pos;
                read_varint(msg, &mut pos)?;
                from..pos
            }
            WIRE_I64 => {
                let from = advance(&mut pos, 8, msg.len())?;
                from..pos
            }
            WIRE_LEN => {
                let len = read_varint(msg, &mut pos)? as usize;
                let from = advance(&mut pos, len, msg.len())?;
                from..pos
            }
            WIRE_I32 => {
                let from = advance(&mut pos, 4, msg.len())?;
                from..pos
            }
            // Groups (3, 4) were removed in proto3 and Signal never emits them.
            _ => return Err(EditError::Malformed),
        };

        spans.push(FieldSpan {
            number,
            wire_type,
            whole: start..pos,
            payload,
        });
    }

    Ok(spans)
}

/// Rewrite `msg` so that field `number` occurs exactly as `replacement` says:
/// once, in the position the first existing occurrence held, or not at all.
///
/// Every other field keeps its bytes and its position. A field that was absent
/// is appended, which is where a protobuf encoder would have put it anyway.
///
/// `replacement` is written as one block, so for a repeated field it may hold
/// several encoded occurrences: they land together, in the order given.
fn set_field(msg: &[u8], number: u32, replacement: Option<&[u8]>) -> Result<Vec<u8>, EditError> {
    let spans = scan(msg)?;
    let mut out = Vec::with_capacity(msg.len() + replacement.map_or(0, <[u8]>::len));
    let mut placed = false;

    for span in &spans {
        if span.number == number {
            // Duplicates of a scalar are legal and last-wins, so collapsing them
            // to the single value we are writing is the correct reading.
            if let Some(bytes) = replacement {
                if !placed {
                    out.extend_from_slice(bytes);
                    placed = true;
                }
            }
        } else {
            out.extend_from_slice(&msg[span.whole.clone()]);
        }
    }

    if !placed {
        if let Some(bytes) = replacement {
            out.extend_from_slice(bytes);
        }
    }

    Ok(out)
}

fn encode_varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn encode_tag(number: u32, wire_type: u8, out: &mut Vec<u8>) {
    encode_varint((u64::from(number) << 3) | u64::from(wire_type), out);
}

fn encode_varint_field(number: u32, value: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(11);
    encode_tag(number, WIRE_VARINT, &mut out);
    encode_varint(value, &mut out);
    out
}

fn encode_len_delimited(number: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    encode_tag(number, WIRE_LEN, &mut out);
    encode_varint(payload.len() as u64, &mut out);
    out.extend_from_slice(payload);
    out
}

/// The single payload of `StorageRecord` field `record_field`, or an error
/// saying why not. `record_field` picks the arm of the oneof: contact, group,
/// account.
fn record_payload(record: &[u8], record_field: u32) -> Result<Range<usize>, EditError> {
    let spans = scan(record)?;
    let mut found = spans.iter().filter(|s| s.number == record_field);
    let first = found.next().ok_or(EditError::WrongRecordType)?;
    if found.next().is_some() {
        return Err(EditError::AmbiguousRecord);
    }
    Ok(first.payload.clone())
}

/// The last-wins varint value of field `number` inside the `record_field`
/// payload, or `0` when the field is absent (proto3 implicit presence).
fn record_varint_field(record: &[u8], record_field: u32, number: u32) -> Result<u64, EditError> {
    let payload = record_payload(record, record_field)?;
    let inner = &record[payload];
    let spans = scan(inner)?;

    // Repeated scalars are last-wins.
    let Some(span) = spans.iter().rev().find(|s| s.number == number) else {
        return Ok(0);
    };

    if span.wire_type != WIRE_VARINT {
        // Field numbers are stable, so this is not a newer client's copy of
        // the field — it is a record we should not be drawing conclusions
        // from.
        return Err(EditError::Malformed);
    }

    // Decode rather than look for a non-zero byte: `0x80 0x00` is a legal,
    // non-canonical encoding of zero, and its continuation bit would otherwise
    // read as a value.
    let mut pos = span.payload.start;
    read_varint(inner, &mut pos)
}

/// The last-wins bytes of length-delimited field `number` inside the
/// `record_field` payload, or `None` when the field is absent.
fn record_bytes_field(
    record: &[u8],
    record_field: u32,
    number: u32,
) -> Result<Option<&[u8]>, EditError> {
    let payload = record_payload(record, record_field)?;
    let inner = &record[payload];
    let spans = scan(inner)?;

    let Some(span) = spans.iter().rev().find(|s| s.number == number) else {
        return Ok(None);
    };
    if span.wire_type != WIRE_LEN {
        return Err(EditError::Malformed);
    }
    Ok(Some(&inner[span.payload.clone()]))
}

/// Replace — or, with `None`, remove — one field inside the `record_field`
/// payload, preserving every other byte of both messages.
fn set_record_field(
    record: &[u8],
    record_field: u32,
    number: u32,
    replacement: Option<&[u8]>,
) -> Result<Vec<u8>, EditError> {
    let payload = record_payload(record, record_field)?;
    let inner = &record[payload];
    let new_inner = set_field(inner, number, replacement)?;

    // Splice the wrapper rather than rebuilding it. `StorageRecord` is a oneof,
    // so there is nothing else in there today — but reconstructing it would drop
    // any field a future client adds, which is the whole failure this module
    // exists to prevent.
    set_field(
        record,
        record_field,
        Some(&encode_len_delimited(record_field, &new_inner)),
    )
}

/// A bool field inside the `record_field` payload; absent reads as `false`.
fn record_bool_field(record: &[u8], record_field: u32, number: u32) -> Result<bool, EditError> {
    Ok(record_varint_field(record, record_field, number)? != 0)
}

/// Set a bool field inside the `record_field` payload, preserving every other
/// byte of both messages.
///
/// `false` **removes** the field rather than writing an explicit zero. These
/// fields have proto3 implicit presence, so their default is their absence; an
/// explicit zero is wire-legal and decodes identically. For `blocked`, removal
/// is what Signal-Desktop and Signal-Android emit.
fn set_bool_field(
    record: &[u8],
    record_field: u32,
    number: u32,
    value: bool,
) -> Result<Vec<u8>, EditError> {
    let replacement = value.then(|| encode_varint_field(number, 1));
    set_record_field(record, record_field, number, replacement.as_deref())
}

/// Set `blocked`, dropping the time of an earlier block when it changes. Without
/// one the block time is unknown, which beats a wrong one.
fn set_blocked_field(
    record: &[u8],
    record_field: u32,
    number: u32,
    blocked_at: u32,
    blocked: bool,
) -> Result<Vec<u8>, EditError> {
    let changes = record_bool_field(record, record_field, number)? != blocked;
    let edited = set_bool_field(record, record_field, number, blocked)?;
    if changes {
        set_record_field(&edited, record_field, blocked_at, None)
    } else {
        Ok(edited)
    }
}

/// Read `ContactRecord.blocked` out of an encoded `StorageRecord`.
pub fn contact_blocked(record: &[u8]) -> Result<bool, EditError> {
    record_bool_field(record, STORAGE_RECORD_CONTACT, CONTACT_RECORD_BLOCKED)
}

/// Set `ContactRecord.blocked` on an encoded `StorageRecord`. See
/// [`set_bool_field`] for the unblock convention.
pub fn set_contact_blocked(record: &[u8], blocked: bool) -> Result<Vec<u8>, EditError> {
    set_blocked_field(
        record,
        STORAGE_RECORD_CONTACT,
        CONTACT_RECORD_BLOCKED,
        CONTACT_RECORD_BLOCKED_AT,
        blocked,
    )
}

/// Read `ContactRecord.whitelisted` out of an encoded `StorageRecord`.
pub fn contact_whitelisted(record: &[u8]) -> Result<bool, EditError> {
    record_bool_field(record, STORAGE_RECORD_CONTACT, CONTACT_RECORD_WHITELISTED)
}

/// Set `ContactRecord.whitelisted` on an encoded `StorageRecord`. See
/// [`set_bool_field`] for the `false` convention.
pub fn set_contact_whitelisted(record: &[u8], whitelisted: bool) -> Result<Vec<u8>, EditError> {
    set_bool_field(
        record,
        STORAGE_RECORD_CONTACT,
        CONTACT_RECORD_WHITELISTED,
        whitelisted,
    )
}

/// Read `ContactRecord.mutedUntilTimestamp` out of an encoded `StorageRecord`.
/// Absent means not muted and reads as 0.
pub fn contact_muted_until(record: &[u8]) -> Result<u64, EditError> {
    record_varint_field(record, STORAGE_RECORD_CONTACT, CONTACT_RECORD_MUTED_UNTIL)
}

/// Set `ContactRecord.mutedUntilTimestamp` on an encoded `StorageRecord`,
/// preserving every other byte of both messages. See
/// [`set_varint_field_or_remove`] for the unmute convention.
pub fn set_contact_muted_until(record: &[u8], muted_until: u64) -> Result<Vec<u8>, EditError> {
    set_varint_field_or_remove(
        record,
        STORAGE_RECORD_CONTACT,
        CONTACT_RECORD_MUTED_UNTIL,
        muted_until,
    )
}

/// Read `GroupV2Record.blocked` out of an encoded `StorageRecord`.
pub fn group_blocked(record: &[u8]) -> Result<bool, EditError> {
    record_bool_field(record, STORAGE_RECORD_GROUP_V2, GROUP_V2_RECORD_BLOCKED)
}

/// Set `GroupV2Record.blocked` on an encoded `StorageRecord`. See
/// [`set_bool_field`] for the unblock convention.
pub fn set_group_blocked(record: &[u8], blocked: bool) -> Result<Vec<u8>, EditError> {
    set_blocked_field(
        record,
        STORAGE_RECORD_GROUP_V2,
        GROUP_V2_RECORD_BLOCKED,
        GROUP_V2_RECORD_BLOCKED_AT,
        blocked,
    )
}

/// Read `GroupV2Record.whitelisted` out of an encoded `StorageRecord`.
pub fn group_whitelisted(record: &[u8]) -> Result<bool, EditError> {
    record_bool_field(record, STORAGE_RECORD_GROUP_V2, GROUP_V2_RECORD_WHITELISTED)
}

/// Set `GroupV2Record.whitelisted` on an encoded `StorageRecord`. See
/// [`set_bool_field`] for the `false` convention.
pub fn set_group_whitelisted(record: &[u8], whitelisted: bool) -> Result<Vec<u8>, EditError> {
    set_bool_field(
        record,
        STORAGE_RECORD_GROUP_V2,
        GROUP_V2_RECORD_WHITELISTED,
        whitelisted,
    )
}

/// Read `GroupV2Record.mutedUntilTimestamp` out of an encoded `StorageRecord`.
/// Absent means not muted and reads as 0.
pub fn group_muted_until(record: &[u8]) -> Result<u64, EditError> {
    record_varint_field(record, STORAGE_RECORD_GROUP_V2, GROUP_V2_RECORD_MUTED_UNTIL)
}

/// Set `GroupV2Record.mutedUntilTimestamp` on an encoded `StorageRecord`,
/// preserving every other byte of both messages — `dontNotifyForMentionsIfMuted`
/// and `avatarColor` included, neither of which presage models, and the latter
/// of which has explicit presence so a re-encode could not restore it. See
/// [`set_varint_field_or_remove`] for the unmute convention.
pub fn set_group_muted_until(record: &[u8], muted_until: u64) -> Result<Vec<u8>, EditError> {
    set_varint_field_or_remove(
        record,
        STORAGE_RECORD_GROUP_V2,
        GROUP_V2_RECORD_MUTED_UNTIL,
        muted_until,
    )
}

/// Read `ContactRecord.archived` out of an encoded `StorageRecord`.
pub fn contact_archived(record: &[u8]) -> Result<bool, EditError> {
    record_bool_field(record, STORAGE_RECORD_CONTACT, CONTACT_RECORD_ARCHIVED)
}

/// Set `ContactRecord.archived` on an encoded `StorageRecord`. See
/// [`set_bool_field`] for the unarchive convention.
pub fn set_contact_archived(record: &[u8], archived: bool) -> Result<Vec<u8>, EditError> {
    set_bool_field(
        record,
        STORAGE_RECORD_CONTACT,
        CONTACT_RECORD_ARCHIVED,
        archived,
    )
}

/// Read `GroupV2Record.archived` out of an encoded `StorageRecord`.
pub fn group_archived(record: &[u8]) -> Result<bool, EditError> {
    record_bool_field(record, STORAGE_RECORD_GROUP_V2, GROUP_V2_RECORD_ARCHIVED)
}

/// Set `GroupV2Record.archived` on an encoded `StorageRecord`. See
/// [`set_bool_field`] for the unarchive convention.
pub fn set_group_archived(record: &[u8], archived: bool) -> Result<Vec<u8>, EditError> {
    set_bool_field(
        record,
        STORAGE_RECORD_GROUP_V2,
        GROUP_V2_RECORD_ARCHIVED,
        archived,
    )
}

/// Read `AccountRecord.noteToSelfArchived` out of an encoded `StorageRecord`.
pub fn account_note_to_self_archived(record: &[u8]) -> Result<bool, EditError> {
    record_bool_field(
        record,
        STORAGE_RECORD_ACCOUNT,
        ACCOUNT_RECORD_NOTE_TO_SELF_ARCHIVED,
    )
}

/// Set `AccountRecord.noteToSelfArchived` on an encoded `StorageRecord`. See
/// [`set_bool_field`] for the unarchive convention.
pub fn set_account_note_to_self_archived(
    record: &[u8],
    archived: bool,
) -> Result<Vec<u8>, EditError> {
    set_bool_field(
        record,
        STORAGE_RECORD_ACCOUNT,
        ACCOUNT_RECORD_NOTE_TO_SELF_ARCHIVED,
        archived,
    )
}

/// Read `AccountRecord.keepMutedChatsArchived` out of an encoded
/// `StorageRecord`. Absent reads as `false`, which is also Signal-Desktop's
/// default for an account that never set it.
pub fn account_keep_muted_chats_archived(record: &[u8]) -> Result<bool, EditError> {
    record_bool_field(
        record,
        STORAGE_RECORD_ACCOUNT,
        ACCOUNT_RECORD_KEEP_MUTED_CHATS_ARCHIVED,
    )
}

/// Read `AccountRecord.readReceipts` out of an encoded `StorageRecord`.
pub fn account_read_receipts(record: &[u8]) -> Result<bool, EditError> {
    record_bool_field(record, STORAGE_RECORD_ACCOUNT, ACCOUNT_RECORD_READ_RECEIPTS)
}

/// Set `AccountRecord.readReceipts` on an encoded `StorageRecord`. See
/// [`set_bool_field`] for how `false` is written.
pub fn set_account_read_receipts(record: &[u8], on: bool) -> Result<Vec<u8>, EditError> {
    set_bool_field(
        record,
        STORAGE_RECORD_ACCOUNT,
        ACCOUNT_RECORD_READ_RECEIPTS,
        on,
    )
}

/// Read `AccountRecord.typingIndicators` out of an encoded `StorageRecord`.
pub fn account_typing_indicators(record: &[u8]) -> Result<bool, EditError> {
    record_bool_field(
        record,
        STORAGE_RECORD_ACCOUNT,
        ACCOUNT_RECORD_TYPING_INDICATORS,
    )
}

/// Set `AccountRecord.typingIndicators` on an encoded `StorageRecord`. See
/// [`set_bool_field`] for how `false` is written.
pub fn set_account_typing_indicators(record: &[u8], on: bool) -> Result<Vec<u8>, EditError> {
    set_bool_field(
        record,
        STORAGE_RECORD_ACCOUNT,
        ACCOUNT_RECORD_TYPING_INDICATORS,
        on,
    )
}

/// Whether `AccountRecord.phoneNumberSharingMode` shares the number with
/// everybody. `UNKNOWN`, which an account that never chose carries, reads as
/// not sharing, as Signal-Android's `isPhoneNumberSharingEnabled` reads it.
pub fn account_phone_number_sharing(record: &[u8]) -> Result<bool, EditError> {
    Ok(record_varint_field(
        record,
        STORAGE_RECORD_ACCOUNT,
        ACCOUNT_RECORD_PHONE_NUMBER_SHARING_MODE,
    )? == PHONE_NUMBER_SHARING_EVERYBODY)
}

/// Set `AccountRecord.phoneNumberSharingMode` to `EVERYBODY` or `NOBODY`,
/// both written explicitly as Signal-Desktop writes them: once chosen, the
/// mode is no longer `UNKNOWN`.
pub fn set_account_phone_number_sharing(
    record: &[u8],
    everybody: bool,
) -> Result<Vec<u8>, EditError> {
    let mode = if everybody {
        PHONE_NUMBER_SHARING_EVERYBODY
    } else {
        PHONE_NUMBER_SHARING_NOBODY
    };
    set_varint_field_or_remove(
        record,
        STORAGE_RECORD_ACCOUNT,
        ACCOUNT_RECORD_PHONE_NUMBER_SHARING_MODE,
        mode,
    )
}

/// Read `AccountRecord.unlistedPhoneNumber`: `true` when nobody can find the
/// account by its number.
pub fn account_unlisted_phone_number(record: &[u8]) -> Result<bool, EditError> {
    record_bool_field(
        record,
        STORAGE_RECORD_ACCOUNT,
        ACCOUNT_RECORD_UNLISTED_PHONE_NUMBER,
    )
}

/// Set `AccountRecord.unlistedPhoneNumber` on an encoded `StorageRecord`. See
/// [`set_bool_field`] for how `false` is written.
pub fn set_account_unlisted_phone_number(
    record: &[u8],
    unlisted: bool,
) -> Result<Vec<u8>, EditError> {
    set_bool_field(
        record,
        STORAGE_RECORD_ACCOUNT,
        ACCOUNT_RECORD_UNLISTED_PHONE_NUMBER,
        unlisted,
    )
}

/// Read `AccountRecord.storyViewReceiptsEnabled`: `None` while it is
/// `UNSET`, which is how an account that never touched the story setting
/// reads.
pub fn account_story_view_receipts(record: &[u8]) -> Result<Option<bool>, EditError> {
    Ok(
        match record_varint_field(
            record,
            STORAGE_RECORD_ACCOUNT,
            ACCOUNT_RECORD_STORY_VIEW_RECEIPTS,
        )? {
            OPTIONAL_BOOL_ENABLED => Some(true),
            OPTIONAL_BOOL_DISABLED => Some(false),
            _ => None,
        },
    )
}

/// Read `AccountRecord.storiesDisabled` out of an encoded `StorageRecord`.
pub fn account_stories_disabled(record: &[u8]) -> Result<bool, EditError> {
    record_bool_field(
        record,
        STORAGE_RECORD_ACCOUNT,
        ACCOUNT_RECORD_STORIES_DISABLED,
    )
}

/// Read `AccountRecord.profileKey` out of an encoded `StorageRecord`: the key
/// the primary publishes, rotated or not. `None` unless it is 32 bytes.
pub fn account_profile_key(record: &[u8]) -> Result<Option<[u8; 32]>, EditError> {
    Ok(
        record_bytes_field(record, STORAGE_RECORD_ACCOUNT, ACCOUNT_RECORD_PROFILE_KEY)?
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok()),
    )
}

/// Set `AccountRecord.givenName`, `familyName` and `avatarUrlPath` on an
/// encoded `StorageRecord`, preserving every other byte of both messages.
///
/// An empty string removes its field: proto3 strings default to absent.
pub fn set_account_profile(
    record: &[u8],
    given_name: &str,
    family_name: &str,
    avatar_url_path: &str,
) -> Result<Vec<u8>, EditError> {
    [
        (ACCOUNT_RECORD_GIVEN_NAME, given_name),
        (ACCOUNT_RECORD_FAMILY_NAME, family_name),
        (ACCOUNT_RECORD_AVATAR_URL_PATH, avatar_url_path),
    ]
    .into_iter()
    .try_fold(record.to_vec(), |edited, (number, value)| {
        let field = (!value.is_empty()).then(|| encode_len_delimited(number, value.as_bytes()));
        set_record_field(&edited, STORAGE_RECORD_ACCOUNT, number, field.as_deref())
    })
}

/// Read `AccountRecord.pinnedConversations` out of an encoded `StorageRecord`,
/// each entry exactly as the record carries it, in pin order.
pub fn account_pinned_conversations(record: &[u8]) -> Result<Vec<PinnedConversation>, EditError> {
    let payload = record_payload(record, STORAGE_RECORD_ACCOUNT)?;
    decode_pinned_conversations(&record[payload])
}

/// Make an encoded `StorageRecord { account }` pin exactly `pinned`, in order,
/// preserving every other byte of both messages.
///
/// The entries are written as one block where the first old one was. An entry
/// that was already pinned keeps its bytes, so a pin this build cannot read
/// (see [`PinnedConversation`]) survives every edit made around it.
pub fn set_account_pinned_conversations(
    record: &[u8],
    pinned: &[PinnedConversation],
) -> Result<Vec<u8>, EditError> {
    let entries = encode_pinned_conversations(pinned);
    set_record_field(
        record,
        STORAGE_RECORD_ACCOUNT,
        ACCOUNT_RECORD_PINNED_CONVERSATIONS,
        (!pinned.is_empty()).then_some(entries.as_slice()),
    )
}

/// `pinned` in the wire form `AccountRecord.pinnedConversations` takes, for a
/// store to keep the list as one value.
pub fn encode_pinned_conversations(pinned: &[PinnedConversation]) -> Vec<u8> {
    pinned
        .iter()
        .flat_map(|pin| encode_len_delimited(ACCOUNT_RECORD_PINNED_CONVERSATIONS, pin.as_bytes()))
        .collect()
}

/// The inverse of [`encode_pinned_conversations`], and how an `AccountRecord`
/// payload is read: every occurrence of field 14, in wire order.
pub fn decode_pinned_conversations(bytes: &[u8]) -> Result<Vec<PinnedConversation>, EditError> {
    scan(bytes)?
        .into_iter()
        .filter(|span| span.number == ACCOUNT_RECORD_PINNED_CONVERSATIONS)
        .map(|span| match span.wire_type {
            WIRE_LEN => Ok(PinnedConversation::from_bytes(bytes[span.payload].to_vec())),
            _ => Err(EditError::Malformed),
        })
        .collect()
}

/// The raw bytes of every `ChatFolderRecord` field presage does not model,
/// concatenated in wire order — Signal-Desktop's `storageUnknownFields`.
///
/// A folder is the one record presage rebuilds from its model rather than
/// editing in place: its recipient lists are repeated fields, and the model is
/// a faithful superset of every known field. What the model cannot carry is
/// preserved this way and re-appended by [`encode_chat_folder_record`].
pub fn chat_folder_unknown_fields(record: &[u8]) -> Result<Vec<u8>, EditError> {
    let payload = record_payload(record, STORAGE_RECORD_CHAT_FOLDER)?;
    let inner = &record[payload];
    let mut out = Vec::new();
    for span in scan(inner)? {
        if !CHAT_FOLDER_RECORD_KNOWN_FIELDS.contains(&span.number) {
            out.extend_from_slice(&inner[span.whole]);
        }
    }
    Ok(out)
}

/// Encode a whole `StorageRecord { chatFolder }` from a model plus the
/// unknown-field bytes a previous read preserved. Field order inside a message
/// is not significant on the wire, so appending is sound; a decoder that knows
/// those fields reads them exactly as it would have from the original.
pub fn encode_chat_folder_record(
    folder: &crate::model::chat_folders::ChatFolder,
    unknown_fields: &[u8],
) -> Vec<u8> {
    use libsignal_service::prelude::ProtobufMessage;
    let mut inner = folder.to_record().encode_to_vec();
    inner.extend_from_slice(unknown_fields);
    encode_len_delimited(STORAGE_RECORD_CHAT_FOLDER, &inner)
}

/// What an encoded `StorageRecord { stickerPack }` says about its pack.
///
/// Decoded through prost rather than walked: reading drops nothing, and the
/// fields a decode ignores are exactly the ones [`set_sticker_pack_state`]
/// leaves alone.
pub fn sticker_pack_state(
    record: &[u8],
) -> Result<crate::store::StickerPackRecordState, EditError> {
    use libsignal_service::prelude::ProtobufMessage;

    let payload = record_payload(record, STORAGE_RECORD_STICKER_PACK)?;
    let pack = libsignal_service::proto::StickerPackRecord::decode(&record[payload])
        .map_err(|_| EditError::Malformed)?;
    Ok(pack.into())
}

/// Make an encoded `StorageRecord { stickerPack }` say `state`, preserving the
/// pack id and every field presage does not model.
///
/// The two states are exclusive on the wire. An installed pack carries its key
/// and position and no deletion time; a removed one carries the deletion time
/// and neither of the others — `StorageService.proto` says a tombstone has
/// them "not set", and Signal-Desktop's `toStickerPackRecord` writes it so.
pub fn set_sticker_pack_state(
    record: &[u8],
    state: &crate::store::StickerPackRecordState,
) -> Result<Vec<u8>, EditError> {
    use crate::store::StickerPackRecordState;

    let (key, position, deleted_at) = match state {
        StickerPackRecordState::Installed { key, position } => (
            Some(encode_len_delimited(STICKER_PACK_RECORD_KEY, key)),
            u64::from(*position),
            0,
        ),
        StickerPackRecordState::Removed { deleted_at_ms } => (None, 0, *deleted_at_ms),
    };
    let record = set_record_field(
        record,
        STORAGE_RECORD_STICKER_PACK,
        STICKER_PACK_RECORD_KEY,
        key.as_deref(),
    )?;
    let record = set_varint_field_or_remove(
        &record,
        STORAGE_RECORD_STICKER_PACK,
        STICKER_PACK_RECORD_POSITION,
        position,
    )?;
    set_varint_field_or_remove(
        &record,
        STORAGE_RECORD_STICKER_PACK,
        STICKER_PACK_RECORD_DELETED_AT,
        deleted_at,
    )
}

/// Write a varint into whichever record holds one, where `0` means absent:
/// a mute expiry, a sticker pack's position or deletion time.
///
/// `0` **removes** the field rather than writing an explicit zero.
/// Signal-Desktop, -Android and -iOS all write an explicit `0`; under proto3
/// implicit presence the two are indistinguishable on decode, so this is
/// equivalent rather than identical. "Muted forever" is `i64::MAX`, a ten-byte
/// varint.
fn set_varint_field_or_remove(
    record: &[u8],
    record_field: u32,
    number: u32,
    value: u64,
) -> Result<Vec<u8>, EditError> {
    let replacement = (value != 0).then(|| encode_varint_field(number, value));
    set_record_field(record, record_field, number, replacement.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `ContactRecord` with an ACI (field 1), a name (field 6), and a field
    /// number no version of the proto we compile against defines.
    fn contact_with_unknown_field() -> Vec<u8> {
        let mut contact = Vec::new();
        contact.extend_from_slice(&encode_len_delimited(1, b"aci-bytes"));
        contact.extend_from_slice(&encode_len_delimited(6, b"Ada"));
        contact.extend_from_slice(&encode_len_delimited(250, b"from the future"));
        contact
    }

    fn storage_record(contact: &[u8]) -> Vec<u8> {
        encode_len_delimited(STORAGE_RECORD_CONTACT, contact)
    }

    /// A `GroupV2Record` with a master key (field 1), `whitelisted` (field 3),
    /// `dontNotifyForMentionsIfMuted` (field 7) — which presage models but never
    /// writes — and a field number no version of the proto we compile against
    /// defines.
    fn group_with_unknown_field() -> Vec<u8> {
        let mut group = Vec::new();
        group.extend_from_slice(&encode_len_delimited(1, &[7u8; 32]));
        group.extend_from_slice(&encode_varint_field(3, 1));
        group.extend_from_slice(&encode_varint_field(7, 1));
        group.extend_from_slice(&encode_len_delimited(251, b"from the future"));
        group
    }

    fn group_record(group: &[u8]) -> Vec<u8> {
        encode_len_delimited(STORAGE_RECORD_GROUP_V2, group)
    }

    #[test]
    fn blocking_preserves_every_other_field() {
        let record = storage_record(&contact_with_unknown_field());
        let blocked = set_contact_blocked(&record, true).unwrap();

        assert!(contact_blocked(&blocked).unwrap());

        let payload = record_payload(&blocked, STORAGE_RECORD_CONTACT).unwrap();
        let contact = &blocked[payload];
        assert!(
            contact.windows(15).any(|w| w == b"from the future"),
            "unknown field was dropped"
        );
        assert!(contact.windows(9).any(|w| w == b"aci-bytes"));
        assert!(contact.windows(3).any(|w| w == b"Ada"));
    }

    #[test]
    fn block_then_unblock_restores_the_original_bytes() {
        let record = storage_record(&contact_with_unknown_field());

        let blocked = set_contact_blocked(&record, true).unwrap();
        assert_ne!(blocked, record);

        let unblocked = set_contact_blocked(&blocked, false).unwrap();
        assert_eq!(
            unblocked, record,
            "toggling must not accumulate bytes or reorder fields"
        );
    }

    #[test]
    fn a_changed_block_forgets_when_the_last_one_was_made() {
        for (record_field, blocked, blocked_at, set) in [
            (
                STORAGE_RECORD_CONTACT,
                CONTACT_RECORD_BLOCKED,
                CONTACT_RECORD_BLOCKED_AT,
                set_contact_blocked as fn(&[u8], bool) -> Result<Vec<u8>, EditError>,
            ),
            (
                STORAGE_RECORD_GROUP_V2,
                GROUP_V2_RECORD_BLOCKED,
                GROUP_V2_RECORD_BLOCKED_AT,
                set_group_blocked,
            ),
        ] {
            let mut payload = encode_varint_field(blocked, 1);
            payload.extend_from_slice(&encode_varint_field(blocked_at, 1_700_000_000_000));
            let record = encode_len_delimited(record_field, &payload);
            let time = |record: &[u8]| record_varint_field(record, record_field, blocked_at);

            assert_eq!(set(&record, true).unwrap(), record);
            let unblocked = set(&record, false).unwrap();
            assert_eq!(time(&unblocked).unwrap(), 0);
            assert_eq!(time(&set(&unblocked, true).unwrap()).unwrap(), 0);
        }
    }

    #[test]
    fn unblocking_removes_the_field_rather_than_zeroing_it() {
        let mut contact = contact_with_unknown_field();
        contact.extend_from_slice(&encode_varint_field(CONTACT_RECORD_BLOCKED, 1));
        let record = storage_record(&contact);

        let unblocked = set_contact_blocked(&record, false).unwrap();
        let payload = record_payload(&unblocked, STORAGE_RECORD_CONTACT).unwrap();
        let inner = scan(&unblocked[payload]).unwrap();

        assert!(
            !inner.iter().any(|s| s.number == CONTACT_RECORD_BLOCKED),
            "field 9 should be absent, not present-and-false"
        );
        assert!(!contact_blocked(&unblocked).unwrap());
    }

    #[test]
    fn duplicate_blocked_fields_collapse_to_one() {
        let mut contact = contact_with_unknown_field();
        contact.extend_from_slice(&encode_varint_field(CONTACT_RECORD_BLOCKED, 0));
        contact.extend_from_slice(&encode_varint_field(CONTACT_RECORD_BLOCKED, 1));
        let record = storage_record(&contact);

        // Last-wins, so the record currently reads as blocked.
        assert!(contact_blocked(&record).unwrap());

        let blocked = set_contact_blocked(&record, true).unwrap();
        let payload = record_payload(&blocked, STORAGE_RECORD_CONTACT).unwrap();
        let inner = scan(&blocked[payload]).unwrap();
        assert_eq!(
            inner
                .iter()
                .filter(|s| s.number == CONTACT_RECORD_BLOCKED)
                .count(),
            1
        );
        assert!(contact_blocked(&blocked).unwrap());
    }

    #[test]
    fn setting_blocked_on_a_record_without_it_appends() {
        let record = storage_record(&contact_with_unknown_field());
        assert!(!contact_blocked(&record).unwrap());

        let blocked = set_contact_blocked(&record, true).unwrap();
        assert!(contact_blocked(&blocked).unwrap());
    }

    #[test]
    fn unblocking_an_already_unblocked_record_is_a_no_op() {
        let record = storage_record(&contact_with_unknown_field());
        assert_eq!(set_contact_blocked(&record, false).unwrap(), record);
    }

    /// "Muted forever" is `i64::MAX` — a ten-byte varint, the encoder's and
    /// decoder's worst case.
    #[test]
    fn mute_round_trips_including_forever() {
        let record = storage_record(&contact_with_unknown_field());
        assert_eq!(contact_muted_until(&record).unwrap(), 0);

        let muted = set_contact_muted_until(&record, i64::MAX as u64).unwrap();
        assert_eq!(contact_muted_until(&muted).unwrap(), i64::MAX as u64);

        let payload = record_payload(&muted, STORAGE_RECORD_CONTACT).unwrap();
        let contact = &muted[payload];
        assert!(
            contact.windows(15).any(|w| w == b"from the future"),
            "unknown field was dropped"
        );
    }

    #[test]
    fn mute_then_unmute_restores_the_original_bytes() {
        let record = storage_record(&contact_with_unknown_field());

        let muted = set_contact_muted_until(&record, 1_700_000_000_000).unwrap();
        assert_ne!(muted, record);

        let unmuted = set_contact_muted_until(&muted, 0).unwrap();
        assert_eq!(
            unmuted, record,
            "toggling must not accumulate bytes or reorder fields"
        );
    }

    #[test]
    fn unmuting_removes_the_field_rather_than_zeroing_it() {
        let mut contact = contact_with_unknown_field();
        contact.extend_from_slice(&encode_varint_field(
            CONTACT_RECORD_MUTED_UNTIL,
            1_700_000_000_000,
        ));
        let record = storage_record(&contact);

        let unmuted = set_contact_muted_until(&record, 0).unwrap();
        let payload = record_payload(&unmuted, STORAGE_RECORD_CONTACT).unwrap();
        let inner = scan(&unmuted[payload]).unwrap();

        assert!(
            !inner.iter().any(|s| s.number == CONTACT_RECORD_MUTED_UNTIL),
            "field 13 should be absent, not present-and-zero"
        );
        assert_eq!(contact_muted_until(&unmuted).unwrap(), 0);
    }

    #[test]
    fn mute_with_the_wrong_wire_type_is_rejected() {
        let mut contact = contact_with_unknown_field();
        contact.extend_from_slice(&encode_len_delimited(
            CONTACT_RECORD_MUTED_UNTIL,
            b"not a varint",
        ));
        let record = storage_record(&contact);

        assert_eq!(contact_muted_until(&record), Err(EditError::Malformed));
    }

    /// Editing one field must not disturb another — block, mute and archive
    /// share the record and the publish path settles them in one write.
    #[test]
    fn contact_edits_compose() {
        let record = storage_record(&contact_with_unknown_field());

        let blocked = set_contact_blocked(&record, true).unwrap();
        let muted = set_contact_muted_until(&blocked, 42).unwrap();
        let all = set_contact_archived(&muted, true).unwrap();

        assert!(contact_blocked(&all).unwrap());
        assert_eq!(contact_muted_until(&all).unwrap(), 42);
        assert!(contact_archived(&all).unwrap());
    }

    #[test]
    fn outer_unknown_fields_survive() {
        let mut record = storage_record(&contact_with_unknown_field());
        record.extend_from_slice(&encode_len_delimited(99, b"outer"));

        let blocked = set_contact_blocked(&record, true).unwrap();
        assert!(
            blocked.windows(5).any(|w| w == b"outer"),
            "a field outside the oneof was dropped"
        );
    }

    /// `0x80 0x00` is zero written the long way. Testing for a non-zero byte
    /// would see the continuation bit and call it `true`.
    #[test]
    fn a_non_canonical_zero_reads_as_unblocked() {
        let mut contact = contact_with_unknown_field();
        encode_tag(CONTACT_RECORD_BLOCKED, WIRE_VARINT, &mut contact);
        contact.extend_from_slice(&[0x80, 0x00]);
        let record = storage_record(&contact);

        assert!(!contact_blocked(&record).unwrap());
    }

    /// The same encoding applied to a one: still `true`, decoded properly.
    #[test]
    fn a_non_canonical_one_reads_as_blocked() {
        let mut contact = contact_with_unknown_field();
        encode_tag(CONTACT_RECORD_BLOCKED, WIRE_VARINT, &mut contact);
        contact.extend_from_slice(&[0x81, 0x00]);
        let record = storage_record(&contact);

        assert!(contact_blocked(&record).unwrap());
    }

    #[test]
    fn blocked_with_the_wrong_wire_type_is_rejected() {
        let mut contact = contact_with_unknown_field();
        contact.extend_from_slice(&encode_len_delimited(
            CONTACT_RECORD_BLOCKED,
            b"not a varint",
        ));
        let record = storage_record(&contact);

        assert_eq!(contact_blocked(&record), Err(EditError::Malformed));
    }

    /// The group half of the mute wire tests. `GroupV2Record.mutedUntilTimestamp`
    /// is field 6 inside `StorageRecord` field 3 — a different pair of numbers
    /// from the contact case, and the reason these are not one parametrised test.
    #[test]
    fn group_mute_round_trips_including_forever() {
        let record = group_record(&group_with_unknown_field());
        assert_eq!(group_muted_until(&record).unwrap(), 0);

        let muted = set_group_muted_until(&record, i64::MAX as u64).unwrap();
        assert_eq!(group_muted_until(&muted).unwrap(), i64::MAX as u64);

        let payload = record_payload(&muted, STORAGE_RECORD_GROUP_V2).unwrap();
        let group = &muted[payload];
        assert!(
            group.windows(15).any(|w| w == b"from the future"),
            "unknown field was dropped"
        );
    }

    #[test]
    fn group_mute_then_unmute_restores_the_original_bytes() {
        let record = group_record(&group_with_unknown_field());

        let muted = set_group_muted_until(&record, 1_700_000_000_000).unwrap();
        assert_ne!(muted, record);

        let unmuted = set_group_muted_until(&muted, 0).unwrap();
        assert_eq!(
            unmuted, record,
            "toggling must not accumulate bytes or reorder fields"
        );
    }

    #[test]
    fn unmuting_a_group_removes_the_field_rather_than_zeroing_it() {
        let mut group = group_with_unknown_field();
        group.extend_from_slice(&encode_varint_field(
            GROUP_V2_RECORD_MUTED_UNTIL,
            1_700_000_000_000,
        ));
        let record = group_record(&group);

        let unmuted = set_group_muted_until(&record, 0).unwrap();
        let payload = record_payload(&unmuted, STORAGE_RECORD_GROUP_V2).unwrap();
        let inner = scan(&unmuted[payload]).unwrap();

        assert!(
            !inner
                .iter()
                .any(|s| s.number == GROUP_V2_RECORD_MUTED_UNTIL),
            "field 6 should be absent, not present-and-zero"
        );
        assert_eq!(group_muted_until(&unmuted).unwrap(), 0);
    }

    #[test]
    fn group_mute_with_the_wrong_wire_type_is_rejected() {
        let mut group = group_with_unknown_field();
        group.extend_from_slice(&encode_len_delimited(
            GROUP_V2_RECORD_MUTED_UNTIL,
            b"not a varint",
        ));
        let record = group_record(&group);

        assert_eq!(group_muted_until(&record), Err(EditError::Malformed));
    }

    /// `0x80 0x00` is a legal, non-canonical encoding of zero. Reading it as a
    /// byte pattern rather than decoding it would see the continuation bit and
    /// call the group muted.
    #[test]
    fn a_non_canonical_zero_group_mute_reads_as_unmuted() {
        let mut group = group_with_unknown_field();
        group.extend_from_slice(&[(GROUP_V2_RECORD_MUTED_UNTIL << 3) as u8, 0x80, 0x00]);
        let record = group_record(&group);

        assert_eq!(group_muted_until(&record).unwrap(), 0);
    }

    /// Field 7 is `dontNotifyForMentionsIfMuted`. No official client couples it
    /// to a mute change, and presage never writes it — so a mute edit must carry
    /// whatever the account already had.
    #[test]
    fn muting_a_group_preserves_dont_notify_for_mentions() {
        let record = group_record(&group_with_unknown_field());
        let muted = set_group_muted_until(&record, 1_700_000_000_000).unwrap();

        let payload = record_payload(&muted, STORAGE_RECORD_GROUP_V2).unwrap();
        let inner = scan(&muted[payload]).unwrap();
        let mentions = inner
            .iter()
            .find(|s| s.number == 7)
            .expect("dontNotifyForMentionsIfMuted was dropped");

        assert_eq!(mentions.wire_type, WIRE_VARINT);
    }

    #[test]
    fn archive_then_unarchive_restores_the_original_bytes() {
        let record = storage_record(&contact_with_unknown_field());

        let archived = set_contact_archived(&record, true).unwrap();
        assert!(contact_archived(&archived).unwrap());

        let unarchived = set_contact_archived(&archived, false).unwrap();
        assert_eq!(
            unarchived, record,
            "toggling must not accumulate bytes or reorder fields"
        );
    }

    #[test]
    fn unarchiving_removes_the_field_rather_than_zeroing_it() {
        let mut contact = contact_with_unknown_field();
        contact.extend_from_slice(&encode_varint_field(CONTACT_RECORD_ARCHIVED, 1));
        let record = storage_record(&contact);

        let unarchived = set_contact_archived(&record, false).unwrap();
        let payload = record_payload(&unarchived, STORAGE_RECORD_CONTACT).unwrap();
        let inner = scan(&unarchived[payload]).unwrap();

        assert!(
            !inner.iter().any(|s| s.number == CONTACT_RECORD_ARCHIVED),
            "field 11 should be absent, not present-and-false"
        );
        assert!(!contact_archived(&unarchived).unwrap());
    }

    #[test]
    fn group_archive_then_unarchive_restores_the_original_bytes() {
        let record = group_record(&group_with_unknown_field());

        let archived = set_group_archived(&record, true).unwrap();
        assert!(group_archived(&archived).unwrap());

        let unarchived = set_group_archived(&archived, false).unwrap();
        assert_eq!(
            unarchived, record,
            "toggling must not accumulate bytes or reorder fields"
        );
    }

    /// A writer and a reader that share a wrong constant agree with each other,
    /// so only the generated types can pin `archived` to fields 11 and 4.
    #[test]
    fn archived_lands_in_the_generated_records_field() {
        use libsignal_service::prelude::ProtobufMessage;
        use libsignal_service::proto::{
            storage_record::Record, ContactRecord, GroupV2Record, StorageRecord,
        };

        let encode = |record| {
            StorageRecord {
                record: Some(record),
            }
            .encode_to_vec()
        };
        let contact =
            set_contact_archived(&encode(Record::Contact(ContactRecord::default())), true).unwrap();
        let group =
            set_group_archived(&encode(Record::GroupV2(GroupV2Record::default())), true).unwrap();

        match StorageRecord::decode(contact.as_slice()).unwrap().record {
            Some(Record::Contact(contact)) => assert!(contact.archived),
            other => panic!("not a contact: {other:?}"),
        }
        match StorageRecord::decode(group.as_slice()).unwrap().record {
            Some(Record::GroupV2(group)) => assert!(group.archived),
            other => panic!("not a group: {other:?}"),
        }
    }

    #[test]
    fn whitelisted_lands_in_the_generated_records_field() {
        use libsignal_service::prelude::ProtobufMessage;
        use libsignal_service::proto::{storage_record::Record, ContactRecord, StorageRecord};

        let record = StorageRecord {
            record: Some(Record::Contact(ContactRecord::default())),
        }
        .encode_to_vec();
        let edited = set_contact_whitelisted(&record, true).unwrap();

        assert!(contact_whitelisted(&edited).unwrap());
        match StorageRecord::decode(edited.as_slice()).unwrap().record {
            Some(Record::Contact(contact)) => assert!(contact.whitelisted),
            other => panic!("not a contact: {other:?}"),
        }
    }

    #[test]
    fn group_archive_and_mute_edits_compose() {
        let record = group_record(&group_with_unknown_field());

        let muted = set_group_muted_until(&record, 42).unwrap();
        let both = set_group_archived(&muted, true).unwrap();

        assert_eq!(group_muted_until(&both).unwrap(), 42);
        assert!(group_archived(&both).unwrap());
    }

    #[test]
    fn a_record_of_another_type_is_rejected() {
        let group = group_record(&group_with_unknown_field());
        assert_eq!(
            set_contact_blocked(&group, true),
            Err(EditError::WrongRecordType)
        );

        let contact = storage_record(&contact_with_unknown_field());
        assert_eq!(
            set_group_muted_until(&contact, 42),
            Err(EditError::WrongRecordType)
        );
    }

    #[test]
    fn two_contacts_are_rejected_rather_than_guessed() {
        let mut record = storage_record(&contact_with_unknown_field());
        record.extend_from_slice(&storage_record(&contact_with_unknown_field()));
        assert_eq!(
            set_contact_blocked(&record, true),
            Err(EditError::AmbiguousRecord)
        );
    }

    #[test]
    fn two_groups_are_rejected_rather_than_guessed() {
        let mut record = group_record(&group_with_unknown_field());
        record.extend_from_slice(&group_record(&group_with_unknown_field()));
        assert_eq!(
            set_group_muted_until(&record, 42),
            Err(EditError::AmbiguousRecord)
        );
    }

    #[test]
    fn truncated_input_is_rejected() {
        let record = storage_record(&contact_with_unknown_field());
        for cut in 1..record.len() {
            let _ = set_contact_blocked(&record[..cut], true);
        }
        // A length prefix that runs past the end must not panic or over-read.
        let mut lying = Vec::new();
        encode_tag(STORAGE_RECORD_CONTACT, WIRE_LEN, &mut lying);
        encode_varint(200, &mut lying);
        lying.extend_from_slice(b"short");
        assert_eq!(set_contact_blocked(&lying, true), Err(EditError::Malformed));
    }

    #[test]
    fn every_wire_type_round_trips_untouched() {
        let mut contact = Vec::new();
        contact.extend_from_slice(&encode_varint_field(2, 1)); // varint
        contact.push(0x11); // field 2, wire type 1 (i64)
        contact.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        contact.extend_from_slice(&encode_len_delimited(6, b"Ada"));
        contact.push(0x25); // field 4, wire type 5 (i32)
        contact.extend_from_slice(&[9, 9, 9, 9]);
        let record = storage_record(&contact);

        let blocked = set_contact_blocked(&record, true).unwrap();
        let unblocked = set_contact_blocked(&blocked, false).unwrap();
        assert_eq!(unblocked, record);
    }
}

#[cfg(test)]
mod chat_folder_tests {
    use super::*;
    use crate::model::chat_folders::ChatFolder;
    use libsignal_service::prelude::{ProtobufMessage, Uuid};

    fn folder() -> ChatFolder {
        let mut f = ChatFolder::custom(Uuid::from_u128(1), "Work");
        f.position = 2;
        f.include_all_group_chats = true;
        f
    }

    /// A record as a newer client wrote it: our fields plus one we do not know.
    fn record_with_unknown_field() -> Vec<u8> {
        let mut inner = folder().to_record().encode_to_vec();
        inner.extend_from_slice(&encode_len_delimited(250, b"from the future"));
        encode_len_delimited(STORAGE_RECORD_CHAT_FOLDER, &inner)
    }

    #[test]
    fn unknown_fields_are_what_the_model_does_not_carry() {
        let unknown =
            chat_folder_unknown_fields(&record_with_unknown_field()).expect("well-formed");
        assert_eq!(unknown, encode_len_delimited(250, b"from the future"));
    }

    #[test]
    fn a_rebuilt_record_keeps_the_unknown_field_and_the_edit() {
        let original = record_with_unknown_field();
        let unknown = chat_folder_unknown_fields(&original).expect("well-formed");
        let mut edited = folder();
        edited.name = "Play".into();
        let rebuilt = encode_chat_folder_record(&edited, &unknown);

        let decoded =
            libsignal_service::proto::StorageRecord::decode(rebuilt.as_slice()).expect("decodes");
        let Some(libsignal_service::proto::storage_record::Record::ChatFolder(r)) = decoded.record
        else {
            panic!("not a chat folder");
        };
        assert_eq!(r.name, "Play");
        assert_eq!(r.position, 2);
        assert!(r.include_all_group_chats);
        assert_eq!(
            chat_folder_unknown_fields(&rebuilt).expect("well-formed"),
            unknown,
            "the unknown field did not survive the rebuild"
        );
    }

    #[test]
    fn a_contact_record_is_not_a_chat_folder() {
        let record = encode_len_delimited(STORAGE_RECORD_CONTACT, b"");
        assert_eq!(
            chat_folder_unknown_fields(&record),
            Err(EditError::WrongRecordType)
        );
    }
}

#[cfg(test)]
mod sticker_pack_tests {
    use super::*;
    use crate::store::StickerPackRecordState;
    use libsignal_service::prelude::ProtobufMessage;
    use libsignal_service::proto::{storage_record::Record, StickerPackRecord, StorageRecord};

    const UNKNOWN: &[u8] = b"from the future";

    fn installed() -> StickerPackRecordState {
        StickerPackRecordState::Installed {
            key: vec![9; 32],
            position: 4,
        }
    }

    fn removed() -> StickerPackRecordState {
        StickerPackRecordState::Removed {
            deleted_at_ms: 1_700_000_000_000,
        }
    }

    /// An installed pack as a newer client wrote it: our fields plus one we do
    /// not know.
    fn installed_record() -> Vec<u8> {
        let mut inner = installed().to_record(&[3; 16]).encode_to_vec();
        inner.extend_from_slice(&encode_len_delimited(250, UNKNOWN));
        encode_len_delimited(STORAGE_RECORD_STICKER_PACK, &inner)
    }

    fn decode(record: &[u8]) -> StickerPackRecord {
        match StorageRecord::decode(record).expect("decodes").record {
            Some(Record::StickerPack(pack)) => pack,
            other => panic!("not a sticker pack: {other:?}"),
        }
    }

    fn unknown_field_survived(record: &[u8]) -> bool {
        let payload = record_payload(record, STORAGE_RECORD_STICKER_PACK).expect("well-formed");
        record[payload]
            .windows(UNKNOWN.len())
            .any(|window| window == UNKNOWN)
    }

    #[test]
    fn a_record_reads_as_the_state_it_was_written_with() {
        assert_eq!(sticker_pack_state(&installed_record()), Ok(installed()));
    }

    #[test]
    fn a_tombstone_keeps_the_id_and_carries_no_key_or_position() {
        let tombstone = set_sticker_pack_state(&installed_record(), &removed()).unwrap();

        assert_eq!(
            decode(&tombstone),
            StickerPackRecord {
                pack_id: vec![3; 16],
                pack_key: Vec::new(),
                position: 0,
                deleted_at_timestamp: 1_700_000_000_000,
            }
        );
        assert_eq!(sticker_pack_state(&tombstone), Ok(removed()));
        assert!(unknown_field_survived(&tombstone));
    }

    #[test]
    fn reinstalling_a_tombstone_clears_the_deletion_time() {
        let tombstone = set_sticker_pack_state(&installed_record(), &removed()).unwrap();
        let reinstalled = set_sticker_pack_state(&tombstone, &installed()).unwrap();

        assert_eq!(decode(&reinstalled), decode(&installed_record()));
        assert!(unknown_field_survived(&reinstalled));
    }

    #[test]
    fn writing_the_state_a_record_already_holds_changes_nothing() {
        let record = installed_record();
        assert_eq!(set_sticker_pack_state(&record, &installed()), Ok(record));
    }

    #[test]
    fn a_state_survives_the_record_it_is_written_as() {
        for state in [installed(), removed()] {
            let record = state.to_record(&[3; 16]);
            assert_eq!(record.pack_id, vec![3; 16]);
            assert_eq!(StickerPackRecordState::from(record), state);
        }
    }

    #[test]
    fn tombstones_agree_whatever_their_times_and_installs_only_when_equal() {
        let earlier = StickerPackRecordState::Removed { deleted_at_ms: 1 };
        assert!(removed().published_as(&earlier));
        assert!(installed().published_as(&installed()));
        assert!(!installed().published_as(&removed()));
        assert!(!removed().published_as(&installed()));
        assert!(
            !installed().published_as(&StickerPackRecordState::Installed {
                key: vec![9; 32],
                position: 5,
            })
        );
    }

    #[test]
    fn a_contact_record_is_not_a_sticker_pack() {
        let record = encode_len_delimited(STORAGE_RECORD_CONTACT, b"");
        assert_eq!(sticker_pack_state(&record), Err(EditError::WrongRecordType));
        assert_eq!(
            set_sticker_pack_state(&record, &removed()),
            Err(EditError::WrongRecordType)
        );
    }
}

#[cfg(test)]
mod account_tests {
    use super::*;

    /// An `AccountRecord` with a given name (field 2), a pinned release-notes
    /// chat (field 14), `readReceipts` (field 6) and a field number no version
    /// of the proto we compile against defines.
    fn account_with_unknown_field() -> Vec<u8> {
        let mut account = Vec::new();
        account.extend_from_slice(&encode_len_delimited(2, b"Ada"));
        account.extend_from_slice(&encode_len_delimited(
            ACCOUNT_RECORD_PINNED_CONVERSATIONS,
            &release_notes_pin(),
        ));
        account.extend_from_slice(&encode_varint_field(6, 1));
        account.extend_from_slice(&encode_len_delimited(252, b"from the future"));
        account
    }

    fn account_record(account: &[u8]) -> Vec<u8> {
        encode_len_delimited(STORAGE_RECORD_ACCOUNT, account)
    }

    /// `PinnedConversation { releaseNotes {} }`, which presage has no thread for.
    fn release_notes_pin() -> Vec<u8> {
        encode_len_delimited(5, &[])
    }

    fn contact_pin(n: u128) -> PinnedConversation {
        use libsignal_service::prelude::Uuid;
        use libsignal_service::protocol::{Aci, ServiceId};

        PinnedConversation::for_thread(&crate::store::Thread::Contact(ServiceId::Aci(Aci::from(
            Uuid::from_u128(n),
        ))))
    }

    #[test]
    fn note_to_self_archive_then_unarchive_restores_the_original_bytes() {
        let record = account_record(&account_with_unknown_field());

        let archived = set_account_note_to_self_archived(&record, true).unwrap();
        assert!(account_note_to_self_archived(&archived).unwrap());

        let unarchived = set_account_note_to_self_archived(&archived, false).unwrap();
        assert_eq!(unarchived, record);
    }

    #[test]
    fn pinning_and_unpinning_keep_every_other_field_and_the_pin_it_cannot_read() {
        let record = account_record(&account_with_unknown_field());
        let original = account_pinned_conversations(&record).unwrap();
        assert_eq!(
            original,
            vec![PinnedConversation::from_bytes(release_notes_pin())]
        );

        let mut pinned = original.clone();
        pinned.push(contact_pin(1));
        let edited = set_account_pinned_conversations(&record, &pinned).unwrap();
        assert_eq!(account_pinned_conversations(&edited).unwrap(), pinned);

        let restored = set_account_pinned_conversations(&edited, &original).unwrap();
        assert_eq!(
            restored, record,
            "pinning and unpinning must not accumulate bytes or reorder fields"
        );
    }

    #[test]
    fn unpinning_everything_removes_the_field() {
        let record = account_record(&account_with_unknown_field());

        let cleared = set_account_pinned_conversations(&record, &[]).unwrap();
        assert!(account_pinned_conversations(&cleared).unwrap().is_empty());
        let mut expected = Vec::new();
        expected.extend_from_slice(&encode_len_delimited(2, b"Ada"));
        expected.extend_from_slice(&encode_varint_field(6, 1));
        expected.extend_from_slice(&encode_len_delimited(252, b"from the future"));
        assert_eq!(cleared, account_record(&expected));
    }

    #[test]
    fn a_stored_pin_list_round_trips() {
        let pinned = vec![
            PinnedConversation::from_bytes(release_notes_pin()),
            contact_pin(2),
        ];
        assert_eq!(
            decode_pinned_conversations(&encode_pinned_conversations(&pinned)).unwrap(),
            pinned
        );
        assert!(decode_pinned_conversations(&[]).unwrap().is_empty());
    }

    /// As for `archived`: only the generated types can pin the account fields
    /// to their numbers.
    #[test]
    fn account_fields_land_in_the_generated_records_fields() {
        use libsignal_service::prelude::ProtobufMessage;
        use libsignal_service::proto::{storage_record::Record, AccountRecord, StorageRecord};

        let encode = |account| {
            StorageRecord {
                record: Some(Record::Account(account)),
            }
            .encode_to_vec()
        };
        let record = set_account_note_to_self_archived(&encode(AccountRecord::default()), true)
            .and_then(|record| set_account_pinned_conversations(&record, &[contact_pin(3)]))
            .unwrap();

        match StorageRecord::decode(record.as_slice()).unwrap().record {
            Some(Record::Account(account)) => {
                assert!(account.note_to_self_archived);
                assert_eq!(account.pinned_conversations.len(), 1);
            }
            other => panic!("not an account: {other:?}"),
        }

        let keep_muted = encode(AccountRecord {
            keep_muted_chats_archived: true,
            ..Default::default()
        });
        assert!(account_keep_muted_chats_archived(&keep_muted).unwrap());

        let stories_off = encode(AccountRecord {
            stories_disabled: true,
            ..Default::default()
        });
        assert!(account_stories_disabled(&stories_off).unwrap());
        assert!(!account_stories_disabled(&encode(AccountRecord::default())).unwrap());

        let profile = set_account_profile(
            &encode(AccountRecord::default()),
            "Grace",
            "Hopper",
            "profiles/abc",
        )
        .unwrap();
        match StorageRecord::decode(profile.as_slice()).unwrap().record {
            Some(Record::Account(account)) => {
                assert_eq!(account.given_name, "Grace");
                assert_eq!(account.family_name, "Hopper");
                assert_eq!(account.avatar_url_path, "profiles/abc");
            }
            other => panic!("not an account: {other:?}"),
        }

        let key = encode(AccountRecord {
            profile_key: vec![7; 32],
            ..Default::default()
        });
        assert_eq!(account_profile_key(&key).unwrap(), Some([7; 32]));
    }

    #[test]
    fn setting_the_profile_keeps_every_other_field() {
        let record = account_record(&account_with_unknown_field());

        let edited = set_account_profile(&record, "Grace", "Hopper", "profiles/abc").unwrap();

        let mut expected = Vec::new();
        expected.extend_from_slice(&encode_len_delimited(2, b"Grace"));
        expected.extend_from_slice(&encode_len_delimited(
            ACCOUNT_RECORD_PINNED_CONVERSATIONS,
            &release_notes_pin(),
        ));
        expected.extend_from_slice(&encode_varint_field(6, 1));
        expected.extend_from_slice(&encode_len_delimited(252, b"from the future"));
        expected.extend_from_slice(&encode_len_delimited(3, b"Hopper"));
        expected.extend_from_slice(&encode_len_delimited(4, b"profiles/abc"));
        assert_eq!(edited, account_record(&expected));
    }

    #[test]
    fn an_empty_profile_field_is_removed() {
        let record = account_record(&account_with_unknown_field());

        let cleared = set_account_profile(&record, "", "", "").unwrap();

        let mut expected = Vec::new();
        expected.extend_from_slice(&encode_len_delimited(
            ACCOUNT_RECORD_PINNED_CONVERSATIONS,
            &release_notes_pin(),
        ));
        expected.extend_from_slice(&encode_varint_field(6, 1));
        expected.extend_from_slice(&encode_len_delimited(252, b"from the future"));
        assert_eq!(cleared, account_record(&expected));
    }

    #[test]
    fn privacy_settings_round_trip_and_keep_every_other_field() {
        let record = account_record(&account_with_unknown_field());
        assert!(account_read_receipts(&record).unwrap());
        assert!(!account_typing_indicators(&record).unwrap());
        assert!(!account_unlisted_phone_number(&record).unwrap());

        let edited = set_account_read_receipts(&record, false)
            .and_then(|r| set_account_typing_indicators(&r, true))
            .and_then(|r| set_account_unlisted_phone_number(&r, true))
            .unwrap();
        assert!(!account_read_receipts(&edited).unwrap());
        assert!(account_typing_indicators(&edited).unwrap());
        assert!(account_unlisted_phone_number(&edited).unwrap());

        let mut expected = Vec::new();
        expected.extend_from_slice(&encode_len_delimited(2, b"Ada"));
        expected.extend_from_slice(&encode_len_delimited(
            ACCOUNT_RECORD_PINNED_CONVERSATIONS,
            &release_notes_pin(),
        ));
        expected.extend_from_slice(&encode_len_delimited(252, b"from the future"));
        expected.extend_from_slice(&encode_varint_field(ACCOUNT_RECORD_TYPING_INDICATORS, 1));
        expected.extend_from_slice(&encode_varint_field(
            ACCOUNT_RECORD_UNLISTED_PHONE_NUMBER,
            1,
        ));
        assert_eq!(edited, account_record(&expected));

        let restored = set_account_read_receipts(&edited, true)
            .and_then(|r| set_account_typing_indicators(&r, false))
            .and_then(|r| set_account_unlisted_phone_number(&r, false))
            .unwrap();
        assert!(account_read_receipts(&restored).unwrap());
        assert!(!account_typing_indicators(&restored).unwrap());
        assert!(!account_unlisted_phone_number(&restored).unwrap());
    }

    #[test]
    fn only_everybody_shares_the_phone_number() {
        let unknown = account_record(&account_with_unknown_field());
        assert!(!account_phone_number_sharing(&unknown).unwrap());

        let everybody = set_account_phone_number_sharing(&unknown, true).unwrap();
        assert!(account_phone_number_sharing(&everybody).unwrap());

        let nobody = set_account_phone_number_sharing(&everybody, false).unwrap();
        assert!(!account_phone_number_sharing(&nobody).unwrap());
        assert_eq!(
            record_varint_field(
                &nobody,
                STORAGE_RECORD_ACCOUNT,
                ACCOUNT_RECORD_PHONE_NUMBER_SHARING_MODE
            )
            .unwrap(),
            PHONE_NUMBER_SHARING_NOBODY,
            "a chosen Nobody is written, not left as UNKNOWN"
        );
    }

    /// As for `archived`: only the generated types can pin the privacy fields
    /// and the sharing mode's values to their numbers.
    #[test]
    fn privacy_fields_land_in_the_generated_records_fields() {
        use libsignal_service::prelude::ProtobufMessage;
        use libsignal_service::proto::account_record::PhoneNumberSharingMode;
        use libsignal_service::proto::{
            storage_record::Record, AccountRecord, OptionalBool, StorageRecord,
        };

        let decode =
            |record: Vec<u8>| match StorageRecord::decode(record.as_slice()).unwrap().record {
                Some(Record::Account(account)) => account,
                other => panic!("not an account: {other:?}"),
            };
        let empty = StorageRecord {
            record: Some(Record::Account(AccountRecord::default())),
        }
        .encode_to_vec();

        let on = set_account_read_receipts(&empty, true)
            .and_then(|r| set_account_typing_indicators(&r, true))
            .and_then(|r| set_account_unlisted_phone_number(&r, true))
            .and_then(|r| set_account_phone_number_sharing(&r, true))
            .unwrap();
        let account = decode(on.clone());
        assert!(account.read_receipts);
        assert!(account.typing_indicators);
        assert!(account.unlisted_phone_number);
        assert_eq!(
            account.phone_number_sharing_mode(),
            PhoneNumberSharingMode::Everybody
        );

        let nobody = set_account_phone_number_sharing(&on, false).unwrap();
        assert_eq!(
            decode(nobody).phone_number_sharing_mode(),
            PhoneNumberSharingMode::Nobody
        );

        let story = |value: OptionalBool| {
            StorageRecord {
                record: Some(Record::Account(AccountRecord {
                    story_view_receipts_enabled: value.into(),
                    ..Default::default()
                })),
            }
            .encode_to_vec()
        };
        assert_eq!(account_story_view_receipts(&empty).unwrap(), None);
        assert_eq!(
            account_story_view_receipts(&story(OptionalBool::Enabled)).unwrap(),
            Some(true)
        );
        assert_eq!(
            account_story_view_receipts(&story(OptionalBool::Disabled)).unwrap(),
            Some(false)
        );
    }

    #[test]
    fn a_profile_key_that_is_not_32_bytes_reads_as_absent() {
        let short = account_record(&encode_len_delimited(ACCOUNT_RECORD_PROFILE_KEY, &[7; 31]));
        assert_eq!(account_profile_key(&short).unwrap(), None);
        assert_eq!(
            account_profile_key(&account_record(&account_with_unknown_field())).unwrap(),
            None
        );
    }
}
