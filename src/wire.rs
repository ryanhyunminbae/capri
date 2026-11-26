use std::{error::Error, fmt};

pub const ETHERTYPE: u16 = 0x88b5;
pub const VERSION: u8 = 0;
pub const MAX_RECORD_SIZE: usize = 1024;
pub const MAX_FRAME_SIZE: usize =
    ETHERNET_HEADER_SIZE + CAPRI_HEADER_SIZE + 3 + MAX_RECORD_SIZE + 64;
const ETHERNET_HEADER_SIZE: usize = 14;
const CAPRI_HEADER_SIZE: usize = 24;
const MIN_FRAME_SIZE: usize = 60;

pub type MacAddress = [u8; 6];
pub type RequestId = [u8; 16];
pub type Nonce = [u8; 32];
pub type SignatureBytes = [u8; 64];

#[derive(Debug, PartialEq, Eq)]
pub struct WireError(&'static str);

impl fmt::Display for WireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl Error for WireError {}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ResourceName(String);

impl ResourceName {
    pub fn parse(name: &str) -> Result<Self, WireError> {
        let starts_segment = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
        let valid = (1..=64).contains(&name.len())
            && name.as_bytes().split(|byte| *byte == b'/').all(|segment| {
                segment.first().is_some_and(starts_segment)
                    && segment
                        .iter()
                        .all(|byte| starts_segment(byte) || matches!(byte, b'_' | b'-'))
            });
        if !valid {
            return Err(WireError("invalid resource name"));
        }
        Ok(Self(name.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn encode(&self, output: &mut Vec<u8>) {
        output.push(self.0.len() as u8);
        output.extend_from_slice(self.0.as_bytes());
    }

    fn decode(body: &[u8]) -> Result<Self, WireError> {
        let (&len, name) = body.split_first().ok_or(WireError("missing name length"))?;
        if name.len() != usize::from(len) {
            return Err(WireError("name length does not match body"));
        }
        let name = std::str::from_utf8(name).map_err(|_| WireError("invalid resource name"))?;
        Self::parse(name)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Allowed(Vec<u8>),
    Denied,
}

impl Outcome {
    pub(crate) fn encode(&self, output: &mut Vec<u8>) -> Result<(), WireError> {
        let (status, record): (u8, &[u8]) = match self {
            Self::Allowed(record) => (0, record),
            Self::Denied => (1, &[]),
        };
        if record.len() > MAX_RECORD_SIZE {
            return Err(WireError("record exceeds the maximum size"));
        }
        output.push(status);
        output.extend_from_slice(&(record.len() as u16).to_be_bytes());
        output.extend_from_slice(record);
        Ok(())
    }

    fn decode(body: &[u8]) -> Result<Self, WireError> {
        let [status, high, low, record @ ..] = body else {
            return Err(WireError("missing result status or length"));
        };
        if record.len() != usize::from(u16::from_be_bytes([*high, *low])) {
            return Err(WireError("record length does not match body"));
        }
        match status {
            0 if record.len() <= MAX_RECORD_SIZE => Ok(Self::Allowed(record.to_vec())),
            1 if record.is_empty() => Ok(Self::Denied),
            _ => Err(WireError("invalid read outcome")),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Message {
    ReadIntent(ResourceName),
    Challenge(Nonce),
    ReadProof(SignatureBytes),
    ReadResult {
        outcome: Outcome,
        signature: SignatureBytes,
    },
}

impl Message {
    fn encode(&self, output: &mut Vec<u8>) -> Result<u8, WireError> {
        match self {
            Self::ReadIntent(name) => {
                name.encode(output);
                Ok(1)
            }
            Self::Challenge(nonce) => {
                output.extend_from_slice(nonce);
                Ok(2)
            }
            Self::ReadProof(signature) => {
                output.extend_from_slice(signature);
                Ok(3)
            }
            Self::ReadResult { outcome, signature } => {
                outcome.encode(output)?;
                output.extend_from_slice(signature);
                Ok(4)
            }
        }
    }

    fn decode(kind: u8, body: &[u8]) -> Result<Self, WireError> {
        match kind {
            1 => Ok(Self::ReadIntent(ResourceName::decode(body)?)),
            2 => Ok(Self::Challenge(
                body.try_into()
                    .map_err(|_| WireError("invalid nonce size"))?,
            )),
            3 => Ok(Self::ReadProof(
                body.try_into()
                    .map_err(|_| WireError("invalid signature size"))?,
            )),
            4 if body.len() >= 64 => {
                let (result, signature) = body.split_at(body.len() - 64);
                Ok(Self::ReadResult {
                    outcome: Outcome::decode(result)?,
                    signature: signature.try_into().expect("64-byte signature suffix"),
                })
            }
            _ => Err(WireError("invalid message type or body")),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Frame {
    pub source: MacAddress,
    pub destination: MacAddress,
    pub request_id: RequestId,
    pub message: Message,
}

impl Frame {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut output = Vec::with_capacity(MIN_FRAME_SIZE);
        output.extend_from_slice(&self.destination);
        output.extend_from_slice(&self.source);
        output.extend_from_slice(&ETHERTYPE.to_be_bytes());
        output.extend_from_slice(b"CAPR");
        output.extend_from_slice(&[VERSION, 0, 0, 0]);
        output.extend_from_slice(&self.request_id);

        let header_end = output.len();
        let kind = self.message.encode(&mut output)?;
        let body_len = ((output.len() - header_end) as u16).to_be_bytes();
        output[19] = kind;
        output[20..22].copy_from_slice(&body_len);
        output.resize(output.len().max(MIN_FRAME_SIZE), 0);
        Ok(output)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let header_size = ETHERNET_HEADER_SIZE + CAPRI_HEADER_SIZE;
        if !(header_size..=MAX_FRAME_SIZE).contains(&bytes.len()) {
            return Err(WireError("invalid frame size"));
        }
        if bytes[12..14] != ETHERTYPE.to_be_bytes()
            || &bytes[14..18] != b"CAPR"
            || bytes[18] != VERSION
        {
            return Err(WireError("unrecognized EtherType, magic, or version"));
        }

        let body_len = u16::from_be_bytes([bytes[20], bytes[21]]);
        let body_end = header_size + usize::from(body_len);
        if bytes.len() != body_end && bytes.len() != body_end.max(MIN_FRAME_SIZE) {
            return Err(WireError("frame size does not match declared body length"));
        }
        if bytes[body_end..].iter().any(|byte| *byte != 0) {
            return Err(WireError("nonzero frame padding"));
        }

        Ok(Self {
            destination: bytes[..6].try_into().expect("destination field"),
            source: bytes[6..12].try_into().expect("source field"),
            request_id: bytes[22..38].try_into().expect("request ID field"),
            message: Message::decode(bytes[19], &bytes[header_size..body_end])?,
        })
    }
}
