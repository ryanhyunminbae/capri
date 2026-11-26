use crate::wire::{Frame, MacAddress, ETHERTYPE, MAX_FRAME_SIZE};

const HEADER_SIZE: usize = 22;
const MAGIC: &[u8; 4] = b"CAPF";
const VERSION: u8 = 0;
pub const INITIAL_HOPS: u8 = 2;
pub const MAX_ROUTE_FRAME_SIZE: usize = HEADER_SIZE + MAX_FRAME_SIZE;

pub struct Envelope<'a> {
    pub hops: u8,
    pub inner: &'a [u8],
}

impl<'a> Envelope<'a> {
    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        if !(HEADER_SIZE..=MAX_ROUTE_FRAME_SIZE).contains(&bytes.len())
            || bytes[12..14] != ETHERTYPE.to_be_bytes()
            || &bytes[14..18] != MAGIC
            || bytes[18] != VERSION
            || !(1..=INITIAL_HOPS).contains(&bytes[19])
        {
            return None;
        }
        let inner_length = usize::from(u16::from_be_bytes([bytes[20], bytes[21]]));
        let inner = &bytes[HEADER_SIZE..];
        (inner.len() == inner_length).then_some(Self {
            hops: bytes[19],
            inner,
        })
    }

    pub fn encode(&self, source: MacAddress, destination: MacAddress) -> Option<Vec<u8>> {
        if !(1..=INITIAL_HOPS).contains(&self.hops) || self.inner.len() > MAX_FRAME_SIZE {
            return None;
        }
        let mut frame = Vec::with_capacity(HEADER_SIZE + self.inner.len());
        frame.extend_from_slice(&destination);
        frame.extend_from_slice(&source);
        frame.extend_from_slice(&ETHERTYPE.to_be_bytes());
        frame.extend_from_slice(MAGIC);
        frame.extend_from_slice(&[VERSION, self.hops]);
        frame.extend_from_slice(&(self.inner.len() as u16).to_be_bytes());
        frame.extend_from_slice(self.inner);
        Some(frame)
    }
}

pub fn forward(
    bytes: &[u8],
    expected_source: MacAddress,
    egress_source: MacAddress,
    destination: MacAddress,
) -> Option<Vec<u8>> {
    let envelope = Envelope::decode(bytes)?;
    if envelope.hops != INITIAL_HOPS {
        return None;
    }
    let inner = Frame::decode(envelope.inner).ok()?;
    if inner.source != expected_source || inner.destination != destination {
        return None;
    }
    Envelope {
        hops: envelope.hops - 1,
        inner: envelope.inner,
    }
    .encode(egress_source, destination)
}
