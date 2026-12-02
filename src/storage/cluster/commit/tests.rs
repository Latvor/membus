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
