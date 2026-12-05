//! BL-001: deterministic synthetic offline convergence baseline.
//! Fixed secrets are test fixtures only, never production credentials.

use gsp_sync::{Change, Config, Replica};

fn push(replica: &mut Replica, relay: &mut Vec<Vec<u8>>) {
    let items: Vec<_> = replica.outbox_peek(usize::MAX).into_iter().map(<[u8]>::to_vec).collect();
    let count = items.len();
    relay.extend(items);
    assert_eq!(replica.outbox_ack(count), count);
}

fn pull(replica: &mut Replica, relay: &[Vec<u8>], now: u64) {
    for (index, item) in relay.iter().enumerate() {
        let seq = index as u64 + 1;
        if seq > replica.cursor() {
            replica.ingest(item, seq, now);
        }
    }
}

#[test]
fn offline_restart_and_duplicate_replay_converge() {
    let mut a = Replica::create([1; 32], [2; 32], [3; 24], Config::default()).unwrap();
    let mut b = Replica::create([1; 32], [4; 32], [5; 24], Config::default()).unwrap();
    let mut relay = Vec::new();
    push(&mut a, &mut relay);
    push(&mut b, &mut relay);
    pull(&mut a, &relay, 1000);
    pull(&mut b, &relay, 1000);

    a.local_commit(&[Change::node([10; 16])], 1100, [6; 24]).unwrap();
    b.local_commit(&[Change::node([20; 16])], 1200, [7; 24]).unwrap();
    assert!(a.node(&[20; 16]).is_none());
    assert!(b.node(&[10; 16]).is_none());

    let saved = b.to_bytes().unwrap();
    let mut b = Replica::from_bytes(&saved, Config::default()).unwrap();
    push(&mut a, &mut relay);
    push(&mut b, &mut relay);
    pull(&mut a, &relay, 1300);
    pull(&mut b, &relay, 1300);

    for replica in [&mut a, &mut b] {
        assert_eq!(replica.nodes().len(), 2);
        assert!(replica.node(&[10; 16]).is_some());
        assert!(replica.node(&[20; 16]).is_some());
        let before = replica.snapshot();
        for (index, item) in relay.iter().enumerate() {
            replica.ingest(item, index as u64 + 1, 1400);
        }
        assert_eq!(replica.snapshot(), before);
        assert_eq!(replica.cursor(), relay.len() as u64);
        assert!(!replica.forked());
    }
    assert_eq!(a.snapshot(), b.snapshot());
}
