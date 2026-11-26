use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::io;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::wire::{
    Message, Nonce, Outcome, RequestId, ResourceName, SignatureBytes, WireError, MAX_RECORD_SIZE,
    VERSION,
};

pub const TIMEOUT: Duration = Duration::from_secs(5);
const PROOF_DOMAIN: &[u8] = b"capri-v0/proof\0";
const RESULT_DOMAIN: &[u8] = b"capri-v0/result\0";

pub struct ReadExchange {
    pub request_id: RequestId,
    pub nonce: Nonce,
    pub name: ResourceName,
}

impl ReadExchange {
    fn transcript(&self, domain: &[u8], client: &VerifyingKey, provider: &VerifyingKey) -> Vec<u8> {
        let mut bytes = domain.to_vec();
        bytes.push(VERSION);
        bytes.extend_from_slice(&self.request_id);
        bytes.extend_from_slice(client.as_bytes());
        bytes.extend_from_slice(provider.as_bytes());
        bytes.extend_from_slice(&self.nonce);
        self.name.encode(&mut bytes);
        bytes
    }

    pub fn sign_proof(&self, client: &SigningKey, provider: &VerifyingKey) -> SignatureBytes {
        let bytes = self.transcript(PROOF_DOMAIN, &client.verifying_key(), provider);
        client.sign(&bytes).to_bytes()
    }

    fn verify_proof(
        &self,
        client: &VerifyingKey,
        provider: &VerifyingKey,
        proof: &SignatureBytes,
    ) -> bool {
        let bytes = self.transcript(PROOF_DOMAIN, client, provider);
        client
            .verify_strict(&bytes, &Signature::from_bytes(proof))
            .is_ok()
    }

    fn result_transcript(
        &self,
        client: &VerifyingKey,
        provider: &VerifyingKey,
        outcome: &Outcome,
    ) -> Result<Vec<u8>, WireError> {
        let mut bytes = self.transcript(RESULT_DOMAIN, client, provider);
        outcome.encode(&mut bytes)?;
        Ok(bytes)
    }

    fn sign_result(
        &self,
        client: &VerifyingKey,
        provider: &SigningKey,
        outcome: &Outcome,
    ) -> Result<SignatureBytes, WireError> {
        let bytes = self.result_transcript(client, &provider.verifying_key(), outcome)?;
        Ok(provider.sign(&bytes).to_bytes())
    }

    pub fn verify_result(
        &self,
        client: &VerifyingKey,
        provider: &VerifyingKey,
        outcome: &Outcome,
        signature: &SignatureBytes,
    ) -> Result<bool, WireError> {
        let bytes = self.result_transcript(client, provider, outcome)?;
        Ok(provider
            .verify_strict(&bytes, &Signature::from_bytes(signature))
            .is_ok())
    }
}

struct PendingChallenge {
    exchange: ReadExchange,
    expires_at: Instant,
}

pub struct Provider {
    key: SigningKey,
    client: VerifyingKey,
    records: HashMap<ResourceName, Vec<u8>>,
    grants: HashSet<ResourceName>,
    pending: Option<PendingChallenge>,
}

impl Provider {
    pub fn new(
        key: SigningKey,
        client: VerifyingKey,
        records: HashMap<ResourceName, Vec<u8>>,
    ) -> io::Result<Self> {
        if records
            .values()
            .any(|record| record.len() > MAX_RECORD_SIZE)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "provider record exceeds the maximum size",
            ));
        }
        Ok(Self {
            key,
            client,
            records,
            grants: HashSet::new(),
            pending: None,
        })
    }

    pub fn grant(&mut self, name: ResourceName) -> bool {
        if !self.records.contains_key(&name) {
            return false;
        }
        self.grants.insert(name);
        true
    }

    pub fn revoke(&mut self, name: &ResourceName) {
        self.grants.remove(name);
    }

    pub fn handle(
        &mut self,
        request_id: RequestId,
        message: Message,
        now: Instant,
    ) -> Result<Option<Message>, Box<dyn Error>> {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| now >= pending.expires_at)
        {
            self.pending = None;
        }

        match message {
            Message::ReadIntent(name) if self.pending.is_none() => {
                let mut nonce = [0; 32];
                getrandom::getrandom(&mut nonce)?;
                self.pending = Some(PendingChallenge {
                    exchange: ReadExchange {
                        request_id,
                        nonce,
                        name,
                    },
                    expires_at: now + TIMEOUT,
                });
                Ok(Some(Message::Challenge(nonce)))
            }
            Message::ReadProof(proof) => self.handle_proof(request_id, &proof),
            _ => Ok(None),
        }
    }

    fn handle_proof(
        &mut self,
        request_id: RequestId,
        proof: &SignatureBytes,
    ) -> Result<Option<Message>, Box<dyn Error>> {
        let Some(pending) = &self.pending else {
            return Ok(None);
        };
        if pending.exchange.request_id != request_id
            || !pending
                .exchange
                .verify_proof(&self.client, &self.key.verifying_key(), proof)
        {
            return Ok(None);
        }

        let exchange = self
            .pending
            .take()
            .expect("verified outstanding challenge")
            .exchange;
        let record = self
            .records
            .get(&exchange.name)
            .filter(|_| self.grants.contains(&exchange.name));
        let outcome = record.map_or(Outcome::Denied, |record| Outcome::Allowed(record.clone()));
        let signature = exchange.sign_result(&self.client, &self.key, &outcome)?;
        Ok(Some(Message::ReadResult { outcome, signature }))
    }
}
