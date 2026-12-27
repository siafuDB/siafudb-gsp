//! BL-001: deterministic synthetic offline convergence baseline.
//! This is an in-memory relay fixture, not a network or durable relay test.

mod common;
use common::*;
use gsp_sync::{IngestStatus, Replica};

fn push(replica: &mut Replica, relay: &mut Vec<Vec<u8>>) {
    let items: Vec<_> = replica
        .outbox_peek(usize::MAX)
        .into_iter()
        .map(<[u8]>::to_vec)
        .collect();
    let count = items.len();
    relay.extend(items);
    assert_eq!(replica.outbox_ack(count), count);
}

fn pull(dev: &mut Dev, relay: &[Vec<u8>], now: u64, expected: &[IngestStatus]) {
    let mut statuses = Vec::new();
    for (index, item) in relay.iter().enumerate() {
        let seq = index as u64 + 1;
        if seq > dev.r.cursor() {
            statuses.push(dev.ingest(item, seq, now).status);
        }
    }
    assert_eq!(statuses, expected);
}

#[test]
fn offline_restart_and_duplicate_replay_converge() {
    // Dev selects the hybrid default for online-profile tests. Its existing
    // classical configuration is only an explicitly isolated debug fixture.
    let mut a = Dev::new(1);
    let mut b = Dev::new(2);
    let mut relay = Vec::new();
    push(&mut a.r, &mut relay);
    push(&mut b.r, &mut relay);
    pull(
        &mut a,
        &relay,
        T0,
        &[IngestStatus::Duplicate, IngestStatus::KeyLog],
    );
    pull(
        &mut b,
        &relay,
        T0,
        &[IngestStatus::KeyLog, IngestStatus::Duplicate],
    );

    a.commit(&[node(10, &[], &[])], T0 + 100);
    b.commit(&[node(20, &[], &[])], T0 + 200);
    assert!(a.r.node(&gid(20)).is_none());
    assert!(b.r.node(&gid(10)).is_none());
    assert_eq!(a.r.outbox_len(), 1);
    assert_eq!(b.r.outbox_len(), 1);

    b.restore();
    assert_eq!(b.r.outbox_len(), 1);
    assert_eq!(b.r.cursor(), 2);
    push(&mut a.r, &mut relay);
    push(&mut b.r, &mut relay);
    pull(
        &mut a,
        &relay,
        T0 + 300,
        &[IngestStatus::Duplicate, IngestStatus::Applied],
    );
    pull(
        &mut b,
        &relay,
        T0 + 300,
        &[IngestStatus::Applied, IngestStatus::Duplicate],
    );

    for dev in [&mut a, &mut b] {
        dev.restore();
        assert_eq!(dev.r.nodes().len(), 2);
        assert!(dev.r.node(&gid(10)).is_some());
        assert!(dev.r.node(&gid(20)).is_some());
        let before = dev.r.snapshot();
        let applied = dev.r.stats().applied;
        for (index, item) in relay.iter().enumerate() {
            let result = dev.ingest(item, index as u64 + 1, T0 + 400);
            assert_eq!(result.status, IngestStatus::Duplicate);
            assert!(result.effects.is_empty());
        }
        assert_eq!(dev.r.snapshot(), before);
        assert_eq!(dev.r.stats().applied, applied);
        assert_eq!(dev.r.cursor(), relay.len() as u64);
        let stats = dev.r.stats();
        assert_eq!(stats.pending, 0);
        assert_eq!(stats.outbox, 0);
        assert_eq!(stats.unechoed, 0);
        assert_eq!(stats.invalid, 0);
        assert_eq!(stats.undecryptable, 0);
        assert_eq!(stats.unsupported, 0);
        assert_eq!(stats.equivocations, 0);
        assert_eq!(stats.refused, 0);
        assert_eq!(stats.clock_rejected, 0);
        assert_eq!(stats.authors_refused, 0);
        assert!(!stats.forked);
    }
    assert_eq!(a.r.snapshot(), b.r.snapshot());
}
