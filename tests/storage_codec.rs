use membus::storage::codec::{
    decode_log_entry, decode_log_entry_delta, decode_log_entry_full, decode_record_parts,
    encode_log_entry, encode_log_entry_v4, encode_log_entry_v5, encode_log_entry_with_search,
    encode_record,
};
use membus::types::{
    GraphEdgeEntry, IndexMutations, LogMutationDelta, MembusError, MutationOp, OrderedIndexEntry,
    ReplicationStamp, SearchDocument, SearchLogOp, SearchVisibility, SignalEvent, SignalKind,
};

const VERSION: u64 = 0x0102_0304_0506_0708;
const TIMESTAMP: u64 = 0x1112_1314_1516_1718;
const EMPTY_RECORD: &str = "4d020000521dc93201020304050607081112131415161718";
const FLAGGED_RECORD: &str = "4d02a5001aae39d80102030405060708111213141516171800ffdead";
const V2: &str = "4c026ece0989000000000000000300000000000000070000000201000000000000000b00076669787475726500000004002f6bff010000000002000000000000000c000766697874757265000000036f6c6400";
const V3: &str = "4c03200c2f9a000000000000000300000000000000070000000201000000000000000b00076669787475726500000004002f6bff010000000002000000000000000c000766697874757265000000036f6c64000000000301000000076669787475726500000003646f63000000046b696e64000000055469746c6500000002000000017800000002c3a900000004626f64790102000000076669787475726500000003646f63030000000766697874757265000000046f6c642f";
const V4: &str = "4c04e4b66a47000000000000000300000000000000070000000201000000000000000b00076669787475726500000004002f6bff010000000002000000000000000c000766697874757265000000036f6c64000000000301000000076669787475726500000003646f63000000046b696e64000000055469746c6500000002000000017800000002c3a900000004626f64790102000000076669787475726500000003646f63030000000766697874757265000000046f6c642f0100000000000000250000000201a50300076669787475726500000004002f6bff000000030100ff01000000947b226f726465726564223a5b7b22696e6465785f6964223a22736f7274222c22736f72745f6b6579223a5b392c305d2c2273756d6d617279223a5b385d7d5d2c226564676573223a5b7b22696e6465785f6964223a226564676573222c227372635f6964223a5b315d2c2272656c5f6c6162656c223a5b325d2c226473745f6964223a5b335d2c226d657461223a5b345d7d5d7d010200000007666978747572650000000670616972656401000000000000001d00066e6f64652d61000000000000001fa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1020000000766697874757265000000036f6c6400000001000000000000002900066e6f64652d62000000000000002bb2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";

fn wire(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn events() -> [SignalEvent; 2] {
    [
        SignalEvent {
            seq: 7,
            epoch: 3,
            namespace: "fixture".into(),
            key: b"\0/k\xff".to_vec(),
            version: 11,
            kind: SignalKind::Put,
            value_hint: Some(Vec::new()),
        },
        SignalEvent {
            seq: 7,
            epoch: 3,
            namespace: "fixture".into(),
            key: b"old".to_vec(),
            version: 12,
            kind: SignalKind::Delete,
            value_hint: None,
        },
    ]
}

fn delete(doc_id: &str) -> SearchLogOp {
    SearchLogOp::Delete {
        namespace: "fixture".into(),
        doc_id: doc_id.into(),
    }
}

fn search_ops() -> [SearchLogOp; 3] {
    [
        SearchLogOp::Index(SearchDocument {
            namespace: "fixture".into(),
            doc_id: "doc".into(),
            kind: "kind".into(),
            title: "Title".into(),
            tags: vec!["x".into(), "é".into()],
            body: "body".into(),
            visibility: SearchVisibility::MetadataOnly,
        }),
        delete("doc"),
        SearchLogOp::RevokePrefix {
            namespace: "fixture".into(),
            prefix: "old/".into(),
        },
    ]
}

fn stamp(timestamp_ms: u64, node: &str, origin_seq: u64, digest: u8) -> ReplicationStamp {
    ReplicationStamp {
        timestamp_ms,
        origin_node_id: node.into(),
        origin_seq,
        value_sha256: [digest; 32],
    }
}

fn mutations() -> [LogMutationDelta; 2] {
    [
        LogMutationDelta {
            namespace: "fixture".into(),
            key: b"\0/k\xff".to_vec(),
            op: MutationOp::Put {
                value: vec![1, 0, 255],
            },
            flags: 0xa5,
            preserve_indexes: true,
            is_tier_swap: true,
            indexes: Some(IndexMutations {
                ordered: vec![OrderedIndexEntry {
                    index_id: "sort".into(),
                    sort_key: vec![9, 0],
                    summary: vec![8],
                }],
                edges: vec![GraphEdgeEntry {
                    index_id: "edges".into(),
                    src_id: vec![1],
                    rel_label: vec![2],
                    dst_id: vec![3],
                    meta: vec![4],
                }],
            }),
            search_op: Some(delete("paired")),
            origin_stamp: Some(stamp(29, "node-a", 31, 0xa1)),
        },
        LogMutationDelta {
            namespace: "fixture".into(),
            key: b"old".to_vec(),
            op: MutationOp::Remove,
            flags: 0,
            preserve_indexes: false,
            is_tier_swap: false,
            indexes: None,
            search_op: None,
            origin_stamp: None,
        },
    ]
}

#[test]
fn record_wire_bytes_and_metadata() {
    for (flags, value, fixture) in [
        (0, b"".as_slice(), EMPTY_RECORD),
        (0xa5, b"\0\xff\xde\xad".as_slice(), FLAGGED_RECORD),
    ] {
        let raw = wire(fixture);
        assert_eq!(encode_record(VERSION, flags, TIMESTAMP, value), raw);
        let (metadata, decoded) = decode_record_parts(&raw).unwrap();
        assert_eq!(decoded, value);
        assert_eq!(metadata.version, VERSION);
        assert_eq!(metadata.flags, flags);
        assert_eq!(metadata.ts_ms, TIMESTAMP);
        assert_eq!(metadata.crc32.to_be_bytes(), raw[4..8]);
        for end in 0..raw.len() {
            assert!(
                matches!(
                    decode_record_parts(&raw[..end]),
                    Err(MembusError::Corruption(_))
                ),
                "record prefix {end}"
            );
        }
    }
}

#[test]
fn log_wire_bytes_and_all_projections() {
    let events = events();
    let search = search_ops();
    for (fixture, encoded, expected_ops) in [
        (V2, encode_log_entry(3, 7, &events), [].as_slice()),
        (
            V3,
            encode_log_entry_with_search(3, 7, &events, &search),
            search.as_slice(),
        ),
    ] {
        let raw = wire(fixture);
        assert_eq!(encoded, raw);
        assert_eq!(decode_log_entry(&raw).unwrap(), events);
        assert_eq!(
            decode_log_entry_full(&raw).unwrap(),
            (3, 7, events.to_vec(), expected_ops.to_vec())
        );
        let delta = decode_log_entry_delta(&raw).unwrap();
        assert_eq!(
            (delta.epoch, delta.seq, delta.ts_ms, delta.replicated),
            (3, 7, 0, false)
        );
        assert_eq!(delta.search_ops, expected_ops);
        assert!(delta.mutations.is_empty());
        assert!(delta.standalone_origin.is_none());
    }

    let raw = wire(V4);
    let changes = mutations();
    let origin = stamp(41, "node-b", 43, 0xb2);
    assert_eq!(
        encode_log_entry_v4(3, 7, 37, true, &events, &search, &changes, Some(&origin)),
        raw
    );
    assert_eq!(decode_log_entry(&raw).unwrap(), events);
    let (epoch, seq, decoded, ordered_search) = decode_log_entry_full(&raw).unwrap();
    assert_eq!((epoch, seq, decoded), (3, 7, events.to_vec()));
    assert_eq!(
        ordered_search,
        [vec![delete("paired")], search.to_vec()].concat()
    );
    let delta = decode_log_entry_delta(&raw).unwrap();
    assert_eq!(
        (delta.epoch, delta.seq, delta.ts_ms, delta.replicated),
        (3, 7, 37, true)
    );
    assert_eq!(delta.mutations, changes);
    assert_eq!(delta.search_ops, search);
    assert_eq!(delta.standalone_origin, Some(origin));
}

fn refresh_log_crc(raw: &mut [u8]) {
    let mut crc = crc32fast::Hasher::new();
    crc.update(&raw[..2]);
    crc.update(&raw[6..]);
    raw[2..6].copy_from_slice(&crc.finalize().to_be_bytes());
}

fn assert_corrupt_log(raw: &[u8]) {
    assert!(matches!(
        decode_log_entry(raw),
        Err(MembusError::Corruption(_))
    ));
    assert!(matches!(
        decode_log_entry_full(raw),
        Err(MembusError::Corruption(_))
    ));
    assert!(matches!(
        decode_log_entry_delta(raw),
        Err(MembusError::Corruption(_))
    ));
}

#[test]
fn log_boundaries_reject_incomplete_and_extra_input() {
    for fixture in [V2, V3, V4] {
        let raw = wire(fixture);
        for end in 0..raw.len() {
            assert_corrupt_log(&raw[..end]);
            if end >= 26 {
                let mut resigned = raw[..end].to_vec();
                refresh_log_crc(&mut resigned);
                assert_corrupt_log(&resigned);
            }
        }
        let mut bad_crc = raw.clone();
        bad_crc[2] ^= 1;
        assert_corrupt_log(&bad_crc);
        let mut extra = raw;
        extra.push(0);
        refresh_log_crc(&mut extra);
        assert_corrupt_log(&extra);
        extra[1] = 6;
        refresh_log_crc(&mut extra);
        assert_corrupt_log(&extra);
    }

    // LOG_FORMAT_V5 round-trip with ReplicatedIdempotencyReceipt + truncation/bad-flag rejection.
    let receipt = membus::ReplicatedIdempotencyReceipt {
        lookup_key: [b"idem:k:".as_slice(), &[1, 0, 0, 0, 0, 0]].concat(),
        request_fingerprint_sha256: [0xAB; 32],
        committed_seq: 9,
        committed_epoch: 3,
        committed_version: 9,
        committed_versions: vec![9],
        atomic_result: None,
    };
    let v5 = encode_log_entry_v5(3, 9, 99, false, &[], &[], &[], None, Some(&receipt));
    assert_eq!(v5[1], 5);
    let dec = decode_log_entry_delta(&v5).expect("decode v5");
    assert_eq!(dec.idempotency_receipt.as_ref(), Some(&receipt));
    let mut bad_flag = v5.clone();
    let idx = bad_flag.len() - 1;
    bad_flag[idx] ^= 0xFF;
    refresh_log_crc(&mut bad_flag);
    assert_corrupt_log(&bad_flag);
}
