use capri::routing::{forward, Envelope, INITIAL_HOPS};
use capri::wire::{Frame, Message, ResourceName};

const CLIENT: [u8; 6] = [2, 0, 0, 0, 0, 1];
const PROVIDER: [u8; 6] = [2, 0, 0, 0, 0, 2];
const WEST: [u8; 6] = [2, 0, 0, 0, 0, 3];
const EAST: [u8; 6] = [2, 0, 0, 0, 0, 4];

fn intent() -> Vec<u8> {
    Frame {
        source: CLIENT,
        destination: PROVIDER,
        request_id: [1; 16],
        message: Message::ReadIntent(ResourceName::parse("demo/shared").unwrap()),
    }
    .encode()
    .unwrap()
}

#[test]
fn rewrites_outer_addresses_and_preserves_inner_bytes() {
    let inner = intent();
    let encoded = Envelope {
        hops: INITIAL_HOPS,
        inner: &inner,
    }
    .encode(CLIENT, WEST)
    .unwrap();
    let routed = forward(&encoded, CLIENT, EAST, PROVIDER).unwrap();
    assert_eq!(&routed[..6], &PROVIDER);
    assert_eq!(&routed[6..12], &EAST);
    let envelope = Envelope::decode(&routed).unwrap();
    assert_eq!(envelope.hops, 1);
    assert_eq!(envelope.inner, inner);
}

#[test]
fn rejects_wrong_link_destination_exhaustion_and_invalid_length() {
    let inner = intent();
    let mut encoded = Envelope {
        hops: INITIAL_HOPS,
        inner: &inner,
    }
    .encode(CLIENT, WEST)
    .unwrap();
    assert!(forward(&encoded, PROVIDER, EAST, PROVIDER).is_none());
    assert!(forward(&encoded, CLIENT, EAST, CLIENT).is_none());
    encoded[19] = 1;
    assert!(forward(&encoded, CLIENT, EAST, PROVIDER).is_none());
    encoded[19] = INITIAL_HOPS;
    encoded[21] ^= 1;
    assert!(forward(&encoded, CLIENT, EAST, PROVIDER).is_none());
    encoded[21] ^= 1;
    encoded[22 + 18] = 255;
    assert!(forward(&encoded, CLIENT, EAST, PROVIDER).is_none());
}
