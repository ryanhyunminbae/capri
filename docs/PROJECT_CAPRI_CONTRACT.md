# Project Capri Living Contract

- **Last updated** · 2026-11-26
- **Current milestone** · Demonstrate interoperability with independent apps and storage providers.
- **Project direction** · Ryan Bae approves changes to the mission and commitments.

## Mission

Build an open, general-purpose successor to today’s web with its own application and network protocols. People should be able to discover and use independently built apps, carry their data between apps and providers, and decide which resources and actions each app can access. A Capri network must be able to operate independently of the public internet.

The long-term goal is an ecosystem where people can publish, discover, communicate, and collaborate through networks operated by different people and organizations. Capri develops the protocols and a reference implementation. Independent clients, apps, and network operators should be able to interoperate from public specifications without relying on a service we run.

## Commitments

1. **Native operation.** A Capri node can find a peer or resource and exchange data over a Capri link while disconnected from the public internet. Its native mode must work without IP, DNS, HTTP, or a central registry. A future gateway can provide optional access to the existing internet.
2. **User-controlled authority.** The client presents trusted controls for granting and revoking app access. Apps start with limited authority. The system checks the caller, resource, and action on protected operations, including outbound communication.
3. **Portable data.** People can switch apps or storage providers and keep supported data, record identities, and relationships. Document the formats and interfaces required to preserve their meaning.
4. **Open participation.** Publish the protocols and compatibility checks needed for independent implementations and self-hosted nodes. Operators can run their own networks and decide which peers to admit.
5. **Usability and recovery.** Design for accessible permission controls, understandable failures, and recovery after losing a device. Renewal and restoration must preserve revocation. Expand the security claims as the project earns evidence for them.

## What Capri defines and what it runs on

| Layer | Initial direction |
| --- | --- |
| Applications | Capri defines resource naming, data formats, app interfaces, and permissions. The reference client and a small test app exercise those rules. |
| Network | The v0 prototype defines native messages and forwards them across two links using a static route. Peer discovery and dynamic routing remain open. |
| Operating system | Use Linux for the first exchange. A Capri distribution or a custom kernel can become its own project if we decide that control over boot, device isolation, updates, or another OS responsibility is necessary. |
| Physical links | Software acceptance uses private virtual Ethernet. Deployment validation will repeat the exchange over a direct Ethernet cable between two machines. |

Linux and Ethernet are prototype foundations. The protocol specification should describe the behavior a compatible node must implement so future implementations can use other operating systems or links.

## First milestone · Two nodes on a disconnected link

The [first milestone plan](FIRST_MILESTONE_PLAN.md) tracks the proposed protocol, build order, and acceptance checks.

1. Connect two Linux nodes by Ethernet, with IP disabled on that link and no connection to the public internet.
2. Run a provider on one node and a client on the other. Configure the peer manually for this test. The client requests a sample resource by its Capri name. A request without a grant is denied.
3. Use a trusted control hosted by the prototype provider to grant the client read access to that one resource. The next request returns the expected record. A second resource stays inaccessible under the same grant.
4. Revoke the grant on the provider. After the provider confirms revocation, a new request from that client is denied. A recipient may retain data it already received.
5. Record the setup, wire format, and results so the experiment can be repeated. Document how the prototype identifies the requester, where it checks authorization, and what trust assumptions the demonstration makes.

The [v0 protocol](WIRE_PROTOCOL_V0.md) defines peer pairing, resource naming, requester authentication, and read outcomes. The first milestone demonstrated direct communication and authorization using synthetic records.

## Next proofs

| Proposed proof | Evidence |
| --- | --- |
| Forwarding between links | [Passed with one static forwarder](STATIC_ROUTE_V0.md#acceptance). A request reached the provider through a third node between two links and the response returned over the same path. |
| App and provider interoperability | An independently built app can use the same records with a grant. The user moves the records to a second provider and retains their identities and relationships. |
| Operation and recovery | An independent operator brings up a compatible node from the documentation. A lost-device drill restores access while revoked credentials stay revoked. |

### Interoperability acceptance

Start with a client built from the written spec and fixtures without reusing the reference Rust implementation. It must read the exact granted record from the reference provider and recognize a signed denial after revocation. Then move a sample dataset to a second provider and check that independently built clients retain the supported record identities and relationships. Record the implementations used and any ambiguities the authors found in the public spec.

## Decisions and evidence

| Date | State | Decision or question |
| --- | --- | --- |
| 2026-11-26 | Agreed | Make native operation part of the general-purpose web mission so a Capri network can run when the public internet is unavailable. |
| 2026-11-26 | Prototype baseline | Start with a direct Ethernet link and Linux nodes so we can test Capri messages on hardware with existing drivers. |
| 2026-11-26 | Prototype baseline | Build the reference implementation in Rust. Use provider-local resource names, manually paired keys, and Ed25519 signatures for the [v0 exchange](WIRE_PROTOCOL_V0.md). |
| 2026-11-26 | Verified | Use two independently booted Linux VMs to verify software acceptance. The physical adapter and cable check remains open for deployment validation. |
| 2026-11-26 | Verified | Use a [static two-link route](STATIC_ROUTE_V0.md) with temporary MAC-based node addresses to test forwarding. |
| 2026-11-26 | Open | Decide how nodes discover one another and establish dynamic routes, and whether Capri needs a dedicated OS or its own physical network deployments. |

The [v0 permissioned exchange](WIRE_PROTOCOL_V0.md) passed its [two-VM software acceptance test](FIRST_MILESTONE_PLAN.md#two-vm-software-acceptance) on 2026-11-26. The client and provider used separate Linux kernels with no IP traffic on the private Ethernet link. The physical adapter and cable check remains open for deployment validation.

The [first routed exchange](STATIC_ROUTE_V0.md) also passed. The forwarder used statically configured links, changed each outer Ethernet header, and preserved the signed inner frames. Authorization and revocation held across the route.

## Keeping this contract current

Use this file as the source of truth for project direction. When a decision is made, update the affected section and record the date and reason in the decision log. When an experiment changes what we know, record what ran, what happened, and which decision or claim it affects. Update the current milestone and the date at the top as the work changes. Keep detailed protocol specs alongside this contract once they exist and link to them from the relevant sections.
