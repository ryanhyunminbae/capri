use std::collections::HashMap;
use std::time::Instant;

use capri::exchange::{Provider, ReadExchange, TIMEOUT};
use capri::wire::{Frame, Message, Outcome, ResourceName, MAX_FRAME_SIZE, MAX_RECORD_SIZE};
use ed25519_dalek::SigningKey;
use serde_json::Value;

fn fixture() -> Value {
    serde_json::from_str(include_str!("../docs/fixtures/wire-v0.json")).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

#[test]
fn wire_fixtures_round_trip_and_signatures_match() {
    let fixture = fixture();
    let client = SigningKey::from_bytes(
        &bytes(&fixture["test_keys"]["client"]["seed_hex"])
            .try_into()
            .unwrap(),
    );
    let provider = SigningKey::from_bytes(
        &bytes(&fixture["test_keys"]["provider"]["seed_hex"])
            .try_into()
            .unwrap(),
    );
    assert_eq!(
        client.verifying_key().to_bytes().as_slice(),
        bytes(&fixture["test_keys"]["client"]["public_key_hex"])
    );
    assert_eq!(
        provider.verifying_key().to_bytes().as_slice(),
        bytes(&fixture["test_keys"]["provider"]["public_key_hex"])
    );
    let exchange = ReadExchange {
        request_id: bytes(&fixture["request_id_hex"]).try_into().unwrap(),
        nonce: bytes(&fixture["nonce_hex"]).try_into().unwrap(),
        name: ResourceName::parse(fixture["resource_name"].as_str().unwrap()).unwrap(),
    };

    for (label, encoded) in fixture["valid_frames_hex"].as_object().unwrap() {
        let original = bytes(encoded);
        let decoded = Frame::decode(&original).unwrap();
        assert_eq!(decoded.request_id, exchange.request_id);
        assert_eq!(decoded.encode().unwrap(), original);
        match (label.as_str(), decoded.message) {
            ("read_intent", Message::ReadIntent(name)) => assert_eq!(name, exchange.name),
            ("challenge", Message::Challenge(nonce)) => assert_eq!(nonce, exchange.nonce),
            ("read_proof", Message::ReadProof(signature)) => {
                assert_eq!(
                    signature,
                    exchange.sign_proof(&client, &provider.verifying_key())
                );
            }
            (
                "allowed_read_result" | "denied_read_result",
                Message::ReadResult { outcome, signature },
            ) => {
                let expected = if label == "allowed_read_result" {
                    Outcome::Allowed(bytes(&fixture["allowed_record_hex"]))
                } else {
                    Outcome::Denied
                };
                assert_eq!(outcome, expected);
                assert!(exchange
                    .verify_result(
                        &client.verifying_key(),
                        &provider.verifying_key(),
                        &outcome,
                        &signature
                    )
                    .unwrap());
                assert!(!exchange
                    .verify_result(
                        &client.verifying_key(),
                        &provider.verifying_key(),
                        &Outcome::Allowed(vec![1]),
                        &signature
                    )
                    .unwrap());
            }
            _ => panic!("unexpected message for {label}"),
        }
    }
}

#[test]
fn rejects_invalid_fixtures_and_nonzero_padding() {
    let fixture = fixture();
    for encoded in fixture["invalid_frames_hex"].as_object().unwrap().values() {
        assert!(Frame::decode(&bytes(encoded)).is_err());
    }
    let mut original = bytes(&fixture["valid_frames_hex"]["read_intent"]);
    let frame = Frame::decode(&original).unwrap();
    *original.last_mut().unwrap() = 1;
    assert!(Frame::decode(&original).is_err());
    original.truncate(38 + 1 + "demo/shared".len());
    assert_eq!(Frame::decode(&original).unwrap(), frame);
}

#[test]
fn enforces_name_and_record_boundaries() {
    for invalid in [
        "",
        "demo/",
        "/demo",
        "demo//record",
        "demo/../record",
        "Demo",
        "é",
        "-demo",
    ] {
        assert!(
            ResourceName::parse(invalid).is_err(),
            "accepted {invalid:?}"
        );
    }
    assert!(ResourceName::parse(&"a".repeat(64)).is_ok());
    assert!(ResourceName::parse(&"a".repeat(65)).is_err());
    let result = |length| Frame {
        source: [2; 6],
        destination: [3; 6],
        request_id: [1; 16],
        message: Message::ReadResult {
            outcome: Outcome::Allowed(vec![0; length]),
            signature: [0; 64],
        },
    };
    let maximum = result(MAX_RECORD_SIZE);
    let encoded = maximum.encode().unwrap();
    assert_eq!(encoded.len(), MAX_FRAME_SIZE);
    assert_eq!(Frame::decode(&encoded).unwrap(), maximum);
    assert!(result(MAX_RECORD_SIZE + 1).encode().is_err());
    let key = SigningKey::from_bytes(&[1; 32]);
    let peer = SigningKey::from_bytes(&[2; 32]).verifying_key();
    let oversized = HashMap::from([(
        ResourceName::parse("demo/shared").unwrap(),
        vec![0; MAX_RECORD_SIZE + 1],
    )]);
    assert!(Provider::new(key, peer, oversized).is_err());
}

struct Lab {
    client: SigningKey,
    provider_key: SigningKey,
    provider: Provider,
    target: ResourceName,
    now: Instant,
}

impl Lab {
    fn new() -> Self {
        let client = SigningKey::from_bytes(&[1; 32]);
        let provider_key = SigningKey::from_bytes(&[2; 32]);
        let target = ResourceName::parse("demo/shared").unwrap();
        let provider = Provider::new(
            provider_key.clone(),
            client.verifying_key(),
            HashMap::from([(target.clone(), b"record".to_vec())]),
        )
        .unwrap();
        Self {
            client,
            provider_key,
            provider,
            target,
            now: Instant::now(),
        }
    }

    fn begin(&mut self, id: u8) -> ReadExchange {
        let request_id = [id; 16];
        let name = self.target.clone();
        let Some(Message::Challenge(nonce)) = self
            .provider
            .handle(request_id, Message::ReadIntent(name.clone()), self.now)
            .unwrap()
        else {
            panic!("expected challenge");
        };
        ReadExchange {
            request_id,
            nonce,
            name,
        }
    }

    fn finish(&mut self, exchange: &ReadExchange) -> Option<Outcome> {
        let proof = exchange.sign_proof(&self.client, &self.provider_key.verifying_key());
        self.provider
            .handle(exchange.request_id, Message::ReadProof(proof), self.now)
            .unwrap()
            .map(|message| {
                let Message::ReadResult { outcome, signature } = message else {
                    panic!("expected read result");
                };
                assert!(exchange
                    .verify_result(
                        &self.client.verifying_key(),
                        &self.provider_key.verifying_key(),
                        &outcome,
                        &signature
                    )
                    .unwrap());
                outcome
            })
    }
}

#[test]
fn grant_and_revocation_apply_when_proof_arrives() {
    let mut lab = Lab::new();
    let ungranted = lab.begin(1);
    assert_eq!(lab.finish(&ungranted), Some(Outcome::Denied));
    assert!(lab.provider.grant(lab.target.clone()));
    let granted = lab.begin(2);
    assert_eq!(
        lab.finish(&granted),
        Some(Outcome::Allowed(b"record".to_vec()))
    );
    let pending = lab.begin(3);
    lab.provider.revoke(&lab.target);
    assert_eq!(lab.finish(&pending), Some(Outcome::Denied));
    let fresh = lab.begin(4);
    assert_eq!(lab.finish(&fresh), Some(Outcome::Denied));
}

#[test]
fn wrong_key_expired_challenge_and_replay_release_no_record() {
    let mut lab = Lab::new();
    assert!(lab.provider.grant(lab.target.clone()));
    let first = lab.begin(1);
    let wrong_proof = first.sign_proof(
        &SigningKey::from_bytes(&[3; 32]),
        &lab.provider_key.verifying_key(),
    );
    assert!(lab
        .provider
        .handle(first.request_id, Message::ReadProof(wrong_proof), lab.now)
        .unwrap()
        .is_none());
    assert!(lab
        .provider
        .handle([9; 16], Message::ReadIntent(lab.target.clone()), lab.now)
        .unwrap()
        .is_none());
    assert!(matches!(lab.finish(&first), Some(Outcome::Allowed(_))));
    assert_eq!(lab.finish(&first), None);
    let expired = lab.begin(2);
    lab.now += TIMEOUT;
    assert_eq!(lab.finish(&expired), None);
    let retry = lab.begin(3);
    assert!(matches!(lab.finish(&retry), Some(Outcome::Allowed(_))));
}
