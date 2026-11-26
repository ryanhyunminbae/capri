# Project Capri First Milestone Plan

**Status** · Proposed implementation plan, 2026-11-26  
**Project direction** · [Project Capri Living Contract](PROJECT_CAPRI_CONTRACT.md)

## What we will demonstrate

Two Linux nodes communicate over Ethernet with IPv4 and IPv6 disabled on their test interfaces and no public internet connection. A client requests a record by its Capri name. The provider denies the read before a grant, serves the record after the grant, denies a second record under the same grant, then denies a fresh read after acknowledging revocation.

## Proposed technical choices

| Area | First implementation |
| --- | --- |
| Node programs | One Rust command-line program with client and provider modes. The provider exposes a trusted local operator console for granting and revoking access. |
| Link | Linux `AF_PACKET` bound to the test interface. Use local experimental EtherType `0x88B5` on the isolated lab link. [Linux packet sockets](https://man7.org/linux/man-pages/man7/packet.7.html), [Experimental EtherTypes](https://www.rfc-editor.org/rfc/rfc9542.html#section-3) |
| Peer setup | Configure the peer’s MAC address and verification key ahead of the test. The MAC address delivers the frame. The key establishes peer identity. |
| Records and grants | Two small synthetic records with distinct provider-local names, such as `demo/shared` and `demo/private`. The provider grants `read` on one name to one authenticated client. Grants live in memory and default to denied on restart. |
| Development | Use a dedicated Linux VM on the Mac and two Linux network namespaces joined only by a virtual Ethernet pair. Use the same program on physical Linux machines for the final test. |

## Minimal exchange

1. The client sends a read intent with a request identifier and the resource name. The provider returns a short-lived, single-use challenge tied to that request.
2. The client signs the challenge and the context of the read. The signed data binds the protocol version, operation, client and provider identities, request identifier, and exact resource name. Use an existing Ed25519 library. [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html)
3. The provider verifies the proof and consumes the challenge. It checks the current grant immediately before preparing a response. It returns a signed result bound to the same exchange. The client verifies the provider’s signature before accepting the result.
4. Grant changes and reads use the same provider state. After revocation acknowledgement, any later authorization check denies access under the revoked grant. A newly issued challenge carries no authority on its own.

Use one Ethernet frame per message. Specify a versioned binary header, explicit lengths, a bounded payload, the exact bytes each side signs, timeout behavior, and how malformed or unsupported messages are handled before writing the encoder and decoder. The lab link carries synthetic records in plaintext. Signatures authenticate the exchange and protect message integrity. Confidential transport, automatic discovery, forwarding, and installed-app isolation each need later milestones.

## Build order

1. **Validate the lab link.** Set up the dedicated Linux guest, isolate the two network namespaces, and send one test frame in each direction with a temporary probe. Capture the exchange to verify the chosen EtherType and confirm the test interfaces have no IP traffic. This validates the environment before Capri protocol implementation.
2. **Write the wire format and fixtures.** Specify the four messages for intent, challenge, proof, and result. Include one known-good frame for each message type and fixtures for invalid lengths and unsupported versions. Keep the wire format readable by someone writing a second implementation.
3. **Build the permissioned exchange.** Add peer authentication, two named records, and grant and revoke controls. Exercise the full flow on the virtual link. Confirm that invalid credentials and reuse of a consumed challenge cannot authorize a read. Confirm that a restart starts with an empty grant table.
4. **Run the hardware test.** Put the client and provider on separate Linux machines connected by a direct Ethernet cable. Disable IPv4 and IPv6 on the test interfaces, disconnect all other network connections, and repeat the scripted cases. Capture the frames, interface configuration, software versions, and expected versus actual results. Record the outcome in the living contract and link to the wire format and test setup, including how the peers exchanged verification keys and who controlled the provider console.

## Acceptance checks

| Case | Expected result |
| --- | --- |
| Test link with IP disabled | Capri frames travel in both directions. The capture and interface configuration show that the exchange uses the direct link. |
| Authenticated read before a grant | The provider returns a denial with no record data. |
| Read of the granted name | The client verifies the result and receives the exact sample record. |
| Read of the second name | The provider denies the read under the existing grant. |
| Read started after revocation acknowledgement | The provider denies the read. |
| Proof sent after revocation for an earlier challenge | The provider checks the current grant and denies the read. |
| Wrong key or repeated proof | The provider returns no record data. |

## Virtual link result

**Passed on 2026-11-26.** The dedicated `capri-proof` Colima guest ran Linux `6.8.0-117-generic` on arm64. The probe created two network namespaces joined by a single virtual Ethernet pair. Both endpoints had IPv4 unconfigured and IPv6 disabled, with no default route or uplink.

Each endpoint received and validated the other’s 60-byte Ethernet frame. A capture of all traffic at one endpoint recorded exactly two frames of EtherType `0x88B5`, one in each direction. [Guest output](evidence/capri-virtual-link-results.txt) · [Packet capture](evidence/capri-virtual-link.pcap) · [Probe source](evidence/capri-virtual-link-probe.py)

## Permissioned exchange result

**Passed in the virtual lab on 2026-11-26.** The Rust client read the granted record and was denied before grant, on a separate record, and after revocation. The provider also denied a valid proof for a challenge issued before revocation, ignored the replay of a consumed proof, started with empty grants after restart, and released no data to the wrong client key. The unfiltered capture contained 28 Ethernet frames, all of EtherType `0x88B5`. [Guest output](evidence/capri-permissioned-exchange-results.txt) · [Packet capture](evidence/capri-permissioned-exchange.pcap)

## Two-VM software acceptance

**Passed on 2026-11-26.** The same Rust binary ran in two arm64 QEMU guests on the Mac. The guests reported different Linux boot IDs. Each had one virtual Ethernet interface and no IP addresses or routes on the test link. A local Unix-socket relay forwarded the Ethernet frames and held one proof until the provider acknowledged revocation. All grant, revocation, replay, restart, and wrong-key checks passed. The relay captured 28 Capri Ethernet frames and zero IP frames. [Guest output](evidence/capri-two-vm-results.txt) · [Packet capture](evidence/capri-two-vm.pcap)

To repeat this test, use an arm64 Linux host or Colima guest with QEMU, Python 3, BusyBox static, cpio, zstd, and the running kernel’s image and modules. Inside that Linux environment, build the Capri binary and run the harness. The harness runs both QEMU guests in software and uses `sudo` only if it needs read access to the kernel image.

```sh
cargo build --locked
python3 scripts/check_two_vm_exchange.py --binary target/debug/capri --capture /tmp/capri-two-vm.pcap
```

## Physical test

The Ethernet hardware check needs two separate Linux machines and a direct cable. Run `cargo build --locked --release` on each machine before isolation. Set `CAPRI` to the absolute path to `target/release/capri` and `LAB` to a private scratch directory. Use synthetic records and a dedicated wired interface on each device. Disconnect other network connections, leave IPv4 unconfigured, and disable IPv6 on each test interface. Save the interface and route state, and start an unfiltered capture on the provider interface with `sudo tcpdump -U -i "$INTERFACE" -w capri-physical.pcap`.

On each machine, write a local seed with `"$CAPRI" keygen "$LAB/client.seed"` or `"$CAPRI" keygen "$LAB/provider.seed"`. Exchange the printed public keys and the test interface MAC addresses through a trusted local channel. Keep the seed files on their original machines. Use the recorded peer MAC and public key in these commands.

```sh
# Provider console
sudo "$CAPRI" serve "$INTERFACE" "$CLIENT_MAC" "$LAB/provider.seed" "$CLIENT_KEY"

# Client terminal
sudo "$CAPRI" read "$INTERFACE" "$PROVIDER_MAC" "$LAB/client.seed" "$PROVIDER_KEY" demo/shared
```

Confirm the first read is denied. Type `grant demo/shared` in the provider console and wait for acknowledgement. Repeat the read for `demo/shared` and `demo/private`. Expect the exact sample record for the first and a denial for the second.

Use the held-read probe from the client for the revocation case. It reads `client.seed` from the supplied directory and prints `challenge` once the provider has issued one.

```sh
sudo python3 scripts/check_virtual_exchange.py --hold "$LAB" "$CLIENT_KEY" "$PROVIDER_KEY" \
  --interface "$INTERFACE" --client-mac "$CLIENT_MAC" --provider-mac "$PROVIDER_MAC"
```

Revoke `demo/shared` at the provider and wait for acknowledgement. Submit `prove` at the client within the challenge’s five-second lifetime and expect a signed denial. Repeat a normal read and confirm denial. Grant the resource again, submit `replay` in the held-read probe, and verify that the provider sends no result. Restart the provider while the grant is active and confirm the grant is gone. Grant access again and confirm that a client with a fresh, unpaired key receives no result.

Record the Linux and binary versions, both interface configurations, pairing procedure, acknowledgements, outcomes, and packet capture. The capture should show Capri frames in both directions and no IP traffic.
