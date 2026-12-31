//! Linearizable ReadIndex + apply barrier and bounded-staleness read tokens.

use std::collections::BTreeMap;

use membus::{
    read_cut_at_timestamp, ClockReading, GroupId, LeaderLease, LeaseContract, LeaseReadDecision,
    MembusError, QuorumAck, ReplicaRole, ReplicaState, SessionFloor, ShardLineage, StalenessToken,
    READ_CUT_CONTRACT_VERSION,
};

const LINEAGE: ShardLineage = ShardLineage {
    group: GroupId(1),
    generation: 4,
};
const VOTERS: [u64; 3] = [1, 2, 3];

fn replica(node_id: u64, role: ReplicaRole, term: u64, applied: u64) -> ReplicaState {
    ReplicaState {
        node_id,
        lineage: LINEAGE,
        role,
        term,
        commit_index: applied,
        applied_index: applied,
        term_start_index: 1,
        closed_time_ms: 0,
    }
}

fn clock(now_ms: u64, uncertainty_ms: u64) -> ClockReading {
    ClockReading {
        now_ms,
        uncertainty_ms: Some(uncertainty_ms),
    }
}

fn token(min_index: u64, max_staleness_ms: u64) -> StalenessToken {
    StalenessToken {
        contract_version: READ_CUT_CONTRACT_VERSION,
        lineage: LINEAGE,
        min_index,
        max_staleness_ms,
        uncertainty_ms: 0,
    }
}

fn refused<T: std::fmt::Debug>(res: Result<T, MembusError>) -> String {
    match res {
        Err(MembusError::ReadRefused(msg)) => msg,
        other => panic!("expected ReadRefused, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// Bounded staleness
// ---------------------------------------------------------------------------------------------

#[test]
fn follower_behind_session_minimum_refuses_even_with_fresh_heartbeat() {
    let mut follower = replica(2, ReplicaRole::Follower, 3, 8);
    follower.closed_time_ms = 1_000; // a heartbeat just arrived
    let msg = refused(follower.serve_bounded(&token(9, 5_000), clock(1_000, 1)));
    assert!(msg.contains("session minimum 9"), "{msg}");

    follower.applied_index = 9;
    let read = follower
        .serve_bounded(&token(9, 5_000), clock(1_000, 1))
        .expect("caught up");
    assert_eq!(read.position.index, 9);
    assert_eq!(read.position.group, GroupId(1));
    assert_eq!(read.position.generation, 4);
}

#[test]
fn follower_behind_closed_time_bound_refuses() {
    let mut follower = replica(2, ReplicaRole::Follower, 3, 20);
    follower.closed_time_ms = 10_000;
    // now 10_400 + 50 uncertainty: 450ms behind a 500ms bound -> admitted.
    let ok = follower
        .serve_bounded(&token(0, 500), clock(10_400, 50))
        .expect("within bound");
    assert_eq!(ok.staleness_bound_ms, 450);
    // Uncertainty pushes the same reading past the bound.
    let msg = refused(follower.serve_bounded(&token(0, 500), clock(10_400, 150)));
    assert!(msg.contains("closed time"), "{msg}");
    // Issuer uncertainty is honored too.
    let mut t = token(0, 500);
    t.uncertainty_ms = 100;
    refused(follower.serve_bounded(&t, clock(10_400, 50)));
    // Unknown clock bound refuses instead of guessing.
    refused(follower.serve_bounded(
        &token(0, 500),
        ClockReading {
            now_ms: 10_000,
            uncertainty_ms: None,
        },
    ));
}

#[test]
fn staleness_tokens_do_not_cross_lineages() {
    let mut follower = replica(2, ReplicaRole::Follower, 3, 50);
    follower.closed_time_ms = 1_000;
    follower.lineage.generation = 5; // e.g. restored or re-split log
    let msg = refused(follower.serve_bounded(&token(9, 5_000), clock(1_000, 0)));
    assert!(msg.contains("lineage mismatch"), "{msg}");
    let mut future = token(9, 5_000);
    future.contract_version = READ_CUT_CONTRACT_VERSION + 1;
    assert!(matches!(
        follower.serve_bounded(&future, clock(1_000, 0)),
        Err(MembusError::InvalidArgument(_))
    ));
}

#[test]
fn session_floor_tracks_read_your_writes_per_lineage() {
    let mut session = SessionFloor::default();
    let leader = replica(1, ReplicaRole::Leader, 3, 12);
    session.observe(&leader.position());
    session.observe(&replica(1, ReplicaRole::Leader, 3, 7).position());
    assert_eq!(
        session.floor(GroupId(1)),
        Some((4, 12)),
        "floors never regress"
    );
    let t = session.token(GroupId(1), 1_000, 5).expect("token");
    assert_eq!((t.min_index, t.lineage), (12, LINEAGE));
    assert!(session.token(GroupId(2), 1_000, 5).is_none());

    let mut moved = replica(1, ReplicaRole::Leader, 1, 3).position();
    moved.generation = 5;
    session.observe(&moved);
    assert_eq!(
        session.floor(GroupId(1)),
        Some((5, 3)),
        "a new lineage restarts the floor"
    );
}

// ---------------------------------------------------------------------------------------------
// Linearizable ReadIndex + apply barrier
// ---------------------------------------------------------------------------------------------

#[test]
fn read_index_requires_quorum_and_apply_barrier() {
    let mut leader = replica(1, ReplicaRole::Leader, 6, 30);
    leader.term_start_index = 31;
    let msg = refused(leader.begin_read_index(1));
    assert!(
        msg.contains("has not committed an entry in term 6"),
        "{msg}"
    );

    leader.commit_index = 31;
    leader.applied_index = 31;
    let round = leader.begin_read_index(2).expect("round");
    let ack = |node_id| QuorumAck {
        node_id,
        term: 6,
        round: 2,
    };
    refused(round.confirm(&VOTERS, &[]));
    refused(round.confirm(&VOTERS, &[ack(9)])); // not a voter
    let barrier = round.confirm(&VOTERS, &[ack(2)]).expect("majority");
    assert_eq!(barrier.read_index, 31);

    // A follower may serve the barrier only after applying through it.
    let mut follower = replica(3, ReplicaRole::Follower, 6, 29);
    let msg = refused(follower.serve_linearizable(&barrier));
    assert!(msg.contains("behind read barrier 31"), "{msg}");
    follower.applied_index = 31;
    assert_eq!(
        follower
            .serve_linearizable(&barrier)
            .expect("applied")
            .index,
        31
    );

    refused(replica(3, ReplicaRole::Follower, 6, 40).begin_read_index(3));
}

#[test]
fn paused_old_leader_cannot_serve_a_linearizable_read() {
    // Old leader (term 3) paused; its clock still reads 4 while real time is 15 and a new
    // majority elected term 4 after the lease ended at 10.
    let old = replica(1, ReplicaRole::Leader, 3, 20);
    let lease = LeaderLease {
        lineage: LINEAGE,
        term: 3,
        expires_at_ms: 10,
    };
    let contract = LeaseContract {
        max_uncertainty_ms: 2,
        max_drift_ms: 1,
    };

    // Control: an unchecked local-clock test accepts the stale read.
    let local_clock_ms = 4;
    assert!(
        local_clock_ms < lease.expires_at_ms,
        "naive check would serve"
    );

    // The contract refuses to trust a clock whose uncertainty is unknown or out of bounds.
    for reading in [
        ClockReading {
            now_ms: local_clock_ms,
            uncertainty_ms: None,
        },
        clock(local_clock_ms, 11),
    ] {
        match old.try_lease_read(&lease, reading, &contract) {
            LeaseReadDecision::UseReadIndex(_) => {}
            other => panic!("lease path must be disabled, got {other:?}"),
        }
    }

    // Falling back to ReadIndex: the new majority answers with term 4 and deposes it.
    let round = old.begin_read_index(77).expect("still believes it leads");
    let newer = [
        QuorumAck {
            node_id: 2,
            term: 4,
            round: 77,
        },
        QuorumAck {
            node_id: 3,
            term: 4,
            round: 77,
        },
    ];
    let msg = refused(round.confirm(&VOTERS, &newer));
    assert!(msg.contains("leader deposed"), "{msg}");
    // Even a lone same-term ack plus a newer-term ack never yields a barrier.
    let mixed = [
        QuorumAck {
            node_id: 2,
            term: 3,
            round: 77,
        },
        newer[1],
    ];
    refused(round.confirm(&VOTERS, &mixed));
    // No acks at all (partitioned) is refused too.
    refused(round.confirm(&VOTERS, &[]));

    // The new leader confirms with its quorum.
    let new_leader = replica(2, ReplicaRole::Leader, 4, 25);
    let barrier = new_leader
        .begin_read_index(1)
        .and_then(|r| {
            r.confirm(
                &VOTERS,
                &[QuorumAck {
                    node_id: 3,
                    term: 4,
                    round: 1,
                }],
            )
        })
        .expect("new quorum");
    assert_eq!((barrier.term, barrier.read_index), (4, 25));
    refused(old.serve_linearizable(&barrier)); // applied 20 < 25
}

#[test]
fn lease_fast_path_only_inside_the_measured_contract() {
    let leader = replica(1, ReplicaRole::Leader, 5, 40);
    let lease = LeaderLease {
        lineage: LINEAGE,
        term: 5,
        expires_at_ms: 1_000,
    };
    let contract = LeaseContract {
        max_uncertainty_ms: 10,
        max_drift_ms: 5,
    };
    match leader.try_lease_read(&lease, clock(900, 10), &contract) {
        LeaseReadDecision::Granted(barrier) => assert_eq!(barrier.read_index, 40),
        other => panic!("expected grant, got {other:?}"),
    }
    // 985 + 10 + 5 reaches the lease end.
    assert!(matches!(
        leader.try_lease_read(&lease, clock(985, 10), &contract),
        LeaseReadDecision::UseReadIndex(_)
    ));
    assert!(matches!(
        leader.try_lease_read(&lease, clock(100, 11), &contract),
        LeaseReadDecision::UseReadIndex(_)
    ));
    let other_term = LeaderLease { term: 4, ..lease };
    assert!(matches!(
        leader.try_lease_read(&other_term, clock(100, 1), &contract),
        LeaseReadDecision::UseReadIndex(_)
    ));
    let follower = replica(2, ReplicaRole::Follower, 5, 40);
    assert!(matches!(
        follower.try_lease_read(&lease, clock(100, 1), &contract),
        LeaseReadDecision::UseReadIndex(_)
    ));
}

// ---------------------------------------------------------------------------------------------
// Cross-shard fractured-read control
// ---------------------------------------------------------------------------------------------

/// Minimal MVCC shard: versions by commit timestamp plus its replica state.
struct Shard {
    state: ReplicaState,
    versions: BTreeMap<&'static str, Vec<(u64, &'static str)>>,
}

impl Shard {
    fn new(group: u32, key: &'static str) -> Self {
        let mut state = replica(1, ReplicaRole::Leader, 1, 1);
        state.lineage = ShardLineage {
            group: GroupId(group),
            generation: 1,
        };
        state.closed_time_ms = 5;
        let mut versions = BTreeMap::new();
        versions.insert(key, vec![(1, "old")]);
        Self { state, versions }
    }

    fn apply(&mut self, key: &'static str, ts: u64, value: &'static str) {
        self.versions.entry(key).or_default().push((ts, value));
        self.state.applied_index += 1;
        self.state.commit_index = self.state.applied_index;
    }

    fn read_latest(&self, key: &str) -> &'static str {
        self.versions[key].last().expect("value").1
    }

    fn read_at(&self, key: &str, ts: u64) -> &'static str {
        self.versions[key]
            .iter()
            .rev()
            .find(|(v, _)| *v <= ts)
            .expect("value")
            .1
    }
}

#[test]
fn cross_shard_cut_prevents_fractured_reads() {
    let mut a = Shard::new(1, "x");
    let mut b = Shard::new(2, "y");
    // A cross-shard transaction commits x and y at ts 10. Shard A applied it, B lags.
    a.apply("x", 10, "new");
    a.state.closed_time_ms = 12;
    b.state.closed_time_ms = 8;

    // Control: per-shard "latest applied" reads are fractured, and their scalar indexes cannot
    // reveal it because the two logs are unrelated.
    let fractured = (a.read_latest("x"), b.read_latest("y"));
    assert_eq!(
        fractured,
        ("new", "old"),
        "naive reads observe half a transaction"
    );
    assert!(a.state.position().index > b.state.position().index);

    // A cut at the commit timestamp is refused until every shard closes it.
    let msg = refused(read_cut_at_timestamp(1, 10, &[a.state, b.state]));
    assert!(msg.contains("g2"), "{msg}");

    // A cut both shards closed is consistent: neither write is visible.
    let early = read_cut_at_timestamp(1, 8, &[a.state, b.state]).expect("closed at 8");
    let ts = early.cut_ts_ms.expect("ts");
    assert_eq!((a.read_at("x", ts), b.read_at("y", ts)), ("old", "old"));
    assert_eq!(early.members.len(), 2);
    assert!(early.member(GroupId(1)).is_some() && early.member(GroupId(2)).is_some());

    // Once B applies and closes ts 10, the cut admits both writes together.
    b.apply("y", 10, "new");
    b.state.closed_time_ms = 12;
    let cut = read_cut_at_timestamp(1, 10, &[a.state, b.state]).expect("closed at 10");
    let ts = cut.cut_ts_ms.expect("ts");
    assert_eq!((a.read_at("x", ts), b.read_at("y", ts)), ("new", "new"));
}

#[test]
fn read_cut_errors_round_trip_the_binary_wire() {
    use membus::protocol::{decode_stream_end, encode_stream_end};
    for err in [
        MembusError::StaleRoute {
            client_epoch: 3,
            map_epoch: 4,
        },
        MembusError::CutExpired("pin 7 released".to_owned()),
        MembusError::ReadRefused("applied index 8 is below session minimum 9".to_owned()),
    ] {
        let wire = encode_stream_end(Some(&err));
        assert_eq!(decode_stream_end(&wire).expect("decode"), Some(err));
    }
}
