use std::path::Path;
use std::sync::Arc;

use super::*;
use crate::storage::{NoopPublisher, RocksDbStorage, StorageConfig};
use crate::types::GroupId;

const LINEAGE: ShardLineage = ShardLineage {
    group: GroupId(17),
    generation: 2,
};
const MEMBERS: [u64; 3] = [1, 2, 3];
const KEYS: [(&str, &[u8]); 2] = [("docs", b"a"), ("docs", b"b")];

fn storage(root: &Path, voter: u64) -> RocksDbStorage {
    RocksDbStorage::open(
        &root.join(voter.to_string()),
        StorageConfig::default(),
        Arc::new(NoopPublisher),
    )
    .unwrap()
}

fn replica(storage: &RocksDbStorage, voter: u64) -> ShardReplica<'_> {
    ShardReplica::open(storage, LINEAGE, voter, MEMBERS).unwrap()
}

fn elect(candidate: &ShardReplica<'_>, voter: &ShardReplica<'_>) -> ShardLeadership {
    let request = candidate.campaign().unwrap();
    request
        .elect(&[
            candidate.vote(&request).unwrap().unwrap(),
            voter.vote(&request).unwrap().unwrap(),
        ])
        .unwrap()
}

fn tx(id: &str, value: u8, expected: ExpectedVersion) -> ShardTransaction {
    ShardTransaction {
        principal: "test-client".into(),
        operation_id: id.into(),
        guards: KEYS
            .iter()
            .map(|(namespace, key)| VersionGuard {
                namespace: (*namespace).into(),
                key: key.to_vec(),
                expected,
            })
            .collect(),
        mutations: KEYS
            .iter()
            .map(|(namespace, key)| WriteMutation {
                namespace: (*namespace).into(),
                key: key.to_vec(),
                op: MutationOp::Put { value: vec![value] },
            })
            .collect(),
    }
}

fn expect_values(replica: &ShardReplica<'_>, index: u64, value: u8) {
    let view = replica.read_local(&KEYS).unwrap();
    let expected = Some(ShardValue {
        version: index,
        value: vec![value],
    });
    assert_eq!(view.records, vec![expected.clone(), expected]);
}

fn commit(
    leader: &ShardReplica<'_>,
    other: &ShardReplica<'_>,
    append: &ShardAppend,
) -> (ShardCommit, Option<ShardOutcome>) {
    let ack = other.append(append).unwrap();
    leader.commit(append, &[ack]).unwrap()
}

#[test]
fn every_singleton_refuses_and_a_new_leader_replaces_its_partial_append() {
    for (isolated, majority_a, majority_b) in [(1, 2, 3), (2, 3, 1), (3, 1, 2)] {
        let root = tempfile::tempdir().unwrap();
        let disk_a = storage(root.path(), isolated);
        let disk_b = storage(root.path(), majority_a);
        let disk_c = storage(root.path(), majority_b);
        let a = replica(&disk_a, isolated);
        let b = replica(&disk_b, majority_a);
        let c = replica(&disk_c, majority_b);
        let leader = elect(&a, &b);
        let request = tx("pending", 12, ExpectedVersion::Absent);
        let pending = a.propose(&leader, Some(request.clone())).unwrap();
        let local = a.append(&pending).unwrap();
        assert!(a.commit(&pending, &[local.clone(), local]).is_err());
        assert_eq!(a.read_local(&KEYS).unwrap().records, vec![None, None]);

        let new_leader = elect(&b, &c);
        let barrier = b.propose(&new_leader, None).unwrap();
        let (cut, _) = commit(&b, &c, &barrier);
        assert_eq!(cut.position().index, 1);
        assert_eq!(b.read_local(&KEYS).unwrap().records, vec![None, None]);

        a.append(&barrier).unwrap();
        a.apply(&cut).unwrap();
        assert!(a.propose(&leader, Some(request.clone())).is_err());
        assert!(a.append(&pending).is_err());

        let retry = b.propose(&new_leader, Some(request)).unwrap();
        let (cut, outcome) = commit(&b, &c, &retry);
        c.apply(&cut).unwrap();
        assert_eq!(outcome.unwrap().position.index, 2);
        expect_values(&b, 2, 12);
        expect_values(&c, 2, 12);
    }
}

#[test]
fn durable_majority_preserves_unobserved_receipt_and_both_keys_on_failover() {
    let root = tempfile::tempdir().unwrap();
    let disk_a = storage(root.path(), 1);
    let disk_b = storage(root.path(), 2);
    let disk_c = storage(root.path(), 3);
    let a = replica(&disk_a, 1);
    let b = replica(&disk_b, 2);
    let c = replica(&disk_c, 3);
    let leader = elect(&a, &b);
    let request = tx("batch", 17, ExpectedVersion::Absent);
    let first = a.propose(&leader, Some(request.clone())).unwrap();
    let (_, original) = commit(&a, &b, &first);
    let original = original.unwrap();
    assert_eq!(original.result, ShardResult::Applied);
    assert_eq!(b.read_local(&KEYS).unwrap().records, vec![None, None]);

    let stale = c.campaign().unwrap();
    assert!(b.vote(&stale).unwrap().is_none());
    let successor = elect(&b, &c);
    let inherited = b.replication_entry(&successor, 1).unwrap();
    let inherited_ack = c.append(&inherited).unwrap();
    assert!(b
        .commit(&inherited, std::slice::from_ref(&inherited_ack))
        .is_err());
    let barrier = b.propose(&successor, None).unwrap();
    assert!(b.commit(&barrier, &[inherited_ack]).is_err());
    let (cut, _) = commit(&b, &c, &barrier);
    c.apply(&cut).unwrap();
    expect_values(&b, 1, 17);
    expect_values(&c, 1, 17);

    let retry = b.propose(&successor, Some(request)).unwrap();
    let (cut, replay) = commit(&b, &c, &retry);
    assert_eq!(replay.unwrap(), original);
    c.apply(&cut).unwrap();

    let changed = b
        .propose(&successor, Some(tx("batch", 31, ExpectedVersion::Any)))
        .unwrap();
    let (cut, mismatch) = commit(&b, &c, &changed);
    assert_eq!(mismatch.unwrap().result, ShardResult::ReusedOperationId);
    c.apply(&cut).unwrap();
    expect_values(&b, 1, 17);
    expect_values(&c, 1, 17);

    drop(disk_c);
    let disk_c = storage(root.path(), 3);
    let c = replica(&disk_c, 3);
    let next_leader = elect(&c, &b);
    let retry = c
        .propose(&next_leader, Some(tx("batch", 17, ExpectedVersion::Absent)))
        .unwrap();
    assert_eq!(commit(&c, &b, &retry).1.unwrap(), original);
    expect_values(&c, 1, 17);
}

#[test]
fn recovery_replays_committed_unapplied_entry_and_persists_guard_refusal() {
    let root = tempfile::tempdir().unwrap();
    let disk_b = storage(root.path(), 2);
    let b = replica(&disk_b, 2);
    {
        let disk_a = storage(root.path(), 1);
        let a = replica(&disk_a, 1);
        let leader = elect(&a, &b);
        let append = a
            .propose(&leader, Some(tx("first", 3, ExpectedVersion::Absent)))
            .unwrap();
        b.append(&append).unwrap();
        let (raw, mut hard_state) = a.load().unwrap();
        // Crash boundary after majority append and durable commit index, before apply.
        a.mark_committed(raw, &mut hard_state, append.point)
            .unwrap();
        assert_eq!(a.read_local(&KEYS).unwrap().records, vec![None, None]);
    }
    let disk_a = storage(root.path(), 1);
    let a = replica(&disk_a, 1);
    expect_values(&a, 1, 3);
    let leader = elect(&a, &b);
    let request = tx("guard-miss", 4, ExpectedVersion::Absent);
    let append = a.propose(&leader, Some(request.clone())).unwrap();
    let (cut, outcome) = commit(&a, &b, &append);
    b.apply(&cut).unwrap();
    let outcome = outcome.unwrap();
    assert!(matches!(
        outcome.result,
        ShardResult::GuardConflict {
            actual: Some(1),
            ..
        }
    ));

    let new_leader = elect(&b, &a);
    let retry = b.propose(&new_leader, Some(request)).unwrap();
    assert_eq!(commit(&b, &a, &retry).1.unwrap(), outcome);
    expect_values(&a, 1, 3);
    expect_values(&b, 1, 3);
}

#[test]
fn voter_and_lineage_cannot_be_rebound_or_used_as_quorum() {
    let root = tempfile::tempdir().unwrap();
    let disk_a = storage(root.path(), 1);
    let disk_b = storage(root.path(), 2);
    let disk_c = storage(root.path(), 3);
    let a = replica(&disk_a, 1);
    let b = replica(&disk_b, 2);
    let foreign = ShardReplica::open(
        &disk_c,
        ShardLineage {
            generation: 3,
            ..LINEAGE
        },
        3,
        MEMBERS,
    )
    .unwrap();
    assert!(ShardReplica::open(&disk_a, LINEAGE, 2, MEMBERS).is_err());
    assert!(ShardReplica::open(&disk_a, LINEAGE, 1, [1, 2, 4]).is_err());
    let leader = elect(&a, &b);
    let append = a.propose(&leader, None).unwrap();
    assert!(foreign.append(&append).is_err());
    let (committed, _) = commit(&a, &b, &append);
    assert!(foreign.apply(&committed).is_err());
}

#[test]
fn restored_voter_cannot_grant_second_vote_or_elect_without_acked_commit() {
    let root = tempfile::tempdir().unwrap();
    let disk_a = storage(root.path(), 1);
    let disk_b = storage(root.path(), 2);
    let disk_c = storage(root.path(), 3);
    let a = replica(&disk_a, 1);
    let b = replica(&disk_b, 2);
    let c = replica(&disk_c, 3);

    // Back up voter B BEFORE A commits X with B's durable ack.
    let backup_b = root.path().join("backup_b");
    crate::backup::create_full_backup(&disk_b, &backup_b).unwrap();

    // A wins election with B, proposes and commits X using B's ack.
    let leader_a = elect(&a, &b);
    let append_x = a
        .propose(
            &leader_a,
            Some(tx("committed-x", 99, ExpectedVersion::Absent)),
        )
        .unwrap();
    let (_, outcome) = commit(&a, &b, &append_x);
    assert_eq!(outcome.unwrap().result, ShardResult::Applied);

    // Restore voter B from the pre-commit backup (clean-room restore rotates db_epoch).
    let restored_b_dir = root.path().join("restored_b");
    let report = crate::backup::restore_clean_room(&backup_b, &[], &restored_b_dir).unwrap();
    assert_ne!(report.db_epoch, disk_b.epoch());
    let disk_b_restored = RocksDbStorage::open(
        &restored_b_dir,
        StorageConfig::default(),
        Arc::new(NoopPublisher),
    )
    .unwrap();
    let b_restored = ShardReplica::open(&disk_b_restored, LINEAGE, 2, MEMBERS).unwrap();
    assert!(b_restored.is_quarantined());

    // A fails; C campaigns without X; restored B MUST refuse to vote, append, or campaign.
    let c_req = c.campaign().unwrap();
    let vote_err = b_restored.vote(&c_req).unwrap_err();
    assert!(matches!(
        vote_err,
        MembusError::ShardRefused {
            class: ShardRefusal::Quarantined,
            ..
        }
    ));
    assert!(matches!(
        b_restored.campaign().unwrap_err(),
        MembusError::ShardRefused {
            class: ShardRefusal::Quarantined,
            ..
        }
    ));
    assert!(matches!(
        b_restored.append(&append_x).unwrap_err(),
        MembusError::ShardRefused {
            class: ShardRefusal::Quarantined,
            ..
        }
    ));
    assert!(matches!(
        b_restored.propose(&leader_a, None).unwrap_err(),
        MembusError::ShardRefused {
            class: ShardRefusal::Quarantined,
            ..
        }
    ));

    // Rejoining under a fresh generation (> max_shard_generation_at_cut) succeeds cleanly.
    let fresh_lineage = ShardLineage {
        group: LINEAGE.group,
        generation: LINEAGE.generation + 1,
    };
    let b_rejoined = ShardReplica::open(&disk_b_restored, fresh_lineage, 2, MEMBERS).unwrap();
    assert!(!b_rejoined.is_quarantined());
    assert!(b_rejoined.campaign().is_ok());
}

#[test]
fn legacy_hard_state_without_incarnation_is_stamped_once() {
    let root = tempfile::tempdir().unwrap();
    let disk = storage(root.path(), 1);
    let mut key = b"sys:shard-raft:v1:".to_vec();
    key.extend_from_slice(&LINEAGE.group.0.to_be_bytes());
    key.extend_from_slice(&LINEAGE.generation.to_be_bytes());
    key.push(b'H');

    // Write a legacy pre-fence HardState JSON omitting the `incarnation` field.
    let zero_hash = [0u8; 32];
    let legacy_json = serde_json::json!({
        "voter": 1,
        "members": MEMBERS,
        "term": 4,
        "voted_for": 1,
        "tail": { "index": 0, "term": 0, "sha256": zero_hash },
        "committed": { "index": 0, "term": 0, "sha256": zero_hash },
        "applied": { "index": 0, "term": 0, "sha256": zero_hash }
    });
    disk.meta_put(&key, &serde_json::to_vec(&legacy_json).unwrap(), true)
        .unwrap();

    let rep = ShardReplica::open(&disk, LINEAGE, 1, MEMBERS).unwrap();
    assert!(!rep.is_quarantined());

    // Confirm the persisted HardState now carries the store's current db_epoch incarnation.
    let raw = disk.meta_get(&key).unwrap().unwrap();
    let persisted: HardState = serde_json::from_slice(&raw).unwrap();
    assert_eq!(persisted.incarnation, disk.epoch());
    assert_eq!(persisted.term, 4);

    // Reopening in the same incarnation stays unfenced and retains the exact same stamp.
    let rep2 = ShardReplica::open(&disk, LINEAGE, 1, MEMBERS).unwrap();
    assert!(!rep2.is_quarantined());
    assert!(rep2.campaign().is_ok());
}
