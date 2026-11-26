# Capri wire protocol v0

**Status** · Prototype draft for the [first milestone](FIRST_MILESTONE_PLAN.md).

This protocol supports one operation. A paired client asks a provider to read a named record over a direct Ethernet link. The provider identifies the client by its Ed25519 key and authorizes the read against its current grants. Pairing is manual. Each peer is configured with the other’s MAC address and public key. The link carries synthetic records in plaintext. [Ed25519 specification](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1)

## Frames

Use one untagged Ethernet frame per message on the controlled lab link, with EtherType `0x88B5`. The Capri header starts immediately after the 14-byte Ethernet header. Integers wider than one byte use big-endian order. All sizes below are in bytes. [Local experimental EtherTypes](https://www.rfc-editor.org/rfc/rfc9542.html#section-3)

| Header field | Size | Value |
| --- | --- | --- |
| Magic | 4 | ASCII `CAPR` |
| Version | 1 | `0x00` |
| Message type | 1 | `0x01`–`0x04` as defined below |
| Body length | 2 | Exact number of body bytes, excluding padding |
| Request ID | 16 | Random bytes chosen by the client and echoed in every message for that read |

The body follows the 24-byte header. The sender adds zero padding if needed to reach the 46-byte minimum Ethernet payload. Accept the exact Capri header and body, with or without that minimum-length zero padding. Frame sizes in this document exclude the Ethernet frame check sequence. Ignore frames with invalid sizes, fields, addresses, or versions. Ethernet addresses are used for delivery and filtering. The signature determines peer identity.

## Messages

| Type | Direction | Body fields in order |
| --- | --- | --- |
| `0x01` Read intent | Client → provider | `name_len` (1), `name` (`name_len`) |
| `0x02` Challenge | Provider → client | Cryptographically random `nonce` (32) |
| `0x03` Read proof | Client → provider | Client signature (64) |
| `0x04` Read result | Provider → client | `status` (1), `record_len` (2), `record` (`record_len`), provider signature (64) |

Names are 1–64 ASCII bytes and may contain lowercase letters, digits, `_`, `-`, and `/`. Each slash-separated segment begins with a lowercase letter or digit. Compare names byte for byte. A result status of `0x00` means allowed and carries 0–1,024 record bytes. A status of `0x01` means denied and has `record_len` zero. Unknown resources receive the same denial as ungranted resources.

## Signatures and state

The shared signature context concatenates these byte strings in order. The keys are the raw 32-byte public keys from the pairing configuration.

```text
version || request_id || client_key || provider_key || nonce || name_len || name
```

- The proof signs the ASCII string `capri-v0/proof`, one `0x00` byte, and the shared context.
- The result signs the ASCII string `capri-v0/result`, one `0x00` byte, the shared context, and the result fields `status || record_len || record` as transmitted.

Use ordinary Ed25519 with these exact bytes. In v0 the proof and result domains are specific to the read operation. The client uses the first well-formed challenge matching its outstanding request ID and sends one proof. It accepts a result only after matching the request ID and verifying the provider signature against the nonce and name it used for that proof. It waits up to five seconds from the intent and uses a new request ID on retry.

The provider holds one outstanding challenge for the paired client and expires it five seconds after issuing it using a monotonic clock. It ignores new intents while that challenge is outstanding. The provider verifies a proof against the stored name and nonce, consumes the challenge on successful verification, and checks whether the authenticated client has a current read grant for that name. Grant changes and authorization checks use the same serialized provider state. Once the provider acknowledges a revocation, a later authorization check denies access under that grant, including for a challenge issued earlier. A restart discards all challenges and grants.

## Test fixtures

The [wire fixtures](fixtures/wire-v0.json) give complete Ethernet frames for all four types, an allowed and a denied result, and examples with an invalid length or unsupported version. The listed deterministic keys are for tests. The [milestone acceptance checks](FIRST_MILESTONE_PLAN.md#acceptance-checks) cover the exchange through revocation.
