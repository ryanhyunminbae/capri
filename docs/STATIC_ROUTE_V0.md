# Capri static forwarding v0

The first routing experiment connects a client to a provider through one Capri forwarder on two distinct Ethernet links. Each endpoint’s Ethernet MAC serves as its temporary node address. The forwarder has two fixed routes, one to each endpoint. All links run with IPv4 unconfigured, IPv6 disabled, and no uplink.

## Ethernet envelope

The outer Ethernet header addresses the current link peer and uses experimental EtherType `0x88B5`. The following fields begin after the outer Ethernet header.

| Field | Bytes | Value |
| --- | --- | --- |
| Magic | 4 | ASCII `CAPF` |
| Version | 1 | `0x00` |
| Hops remaining | 1 | `2` at the sending endpoint, `1` after forwarding |
| Inner length | 2 | Big-endian byte count of the inner frame |
| Inner frame | Variable | Complete [v0 Capri frame](WIRE_PROTOCOL_V0.md) excluding Ethernet FCS |

The inner source and destination carry the endpoint node addresses for the entire exchange. The forwarder checks that the frame came from the configured link peer and that the inner source belongs to that ingress link. The destination must belong to the other link. If the hop count is `2`, the forwarder rewrites the outer Ethernet addresses, changes the hop count to `1`, and preserves the inner frame byte for byte. It drops malformed packets, frames with unknown or wrong-link addresses, and packets with an exhausted hop count.

An endpoint checks the configured outer peer and the inner source and destination before passing a frame to the existing Capri exchange. The client and provider still sign and verify their v0 messages and the provider checks grants. Routing headers carry delivery information. They provide no additional identity proof or confidentiality.

## Acceptance

Connect three Linux nodes in a line using two private Ethernet links. With the provider available and a grant active, a read times out while the forwarder is stopped. Start it and verify the client receives the expected named record. Verify a denied read before grant, a denial for a second record, and denial after revocation. Capture both links and compare their inner frames, outer addresses, and hop counts. Check that both captures contain only Capri frames. Discovery and dynamic route selection remain later experiments.

**Passed on 2026-11-26.** Three Linux namespaces exchanged traffic over two isolated virtual Ethernet links. The capture on the client side included the unanswered request sent with the forwarder stopped. The two captures matched all 16 forwarded inner frames byte for byte and showed the hop count dropping from `2` to `1` in both directions. Both captures contained zero IP frames. [Test output](evidence/capri-static-route-results.txt) · [Client link capture](evidence/capri-static-route-client.pcap) · [Provider link capture](evidence/capri-static-route-provider.pcap)

To repeat on Linux, use the same prerequisites as the [virtual exchange test](../README.md#run-the-virtual-test).

```sh
cargo test --locked --all-targets
cargo build --locked
sudo python3 scripts/check_virtual_route.py target/debug/capri --capture-directory /tmp/capri-route
```
