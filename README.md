# Project Capri

Capri is an experiment in building an open successor to the web that can run independently of the public internet. The project aims to define application and network protocols that let people carry their data between apps and providers, grant apps limited access, and run interoperable nodes of their own.

## Current status

The Rust prototype passed the [software acceptance test](docs/FIRST_MILESTONE_PLAN.md#two-vm-software-acceptance) across two separate Linux VMs on one Mac. It also passed a [three-node test](docs/STATIC_ROUTE_V0.md#acceptance) with a static forwarder between two virtual Ethernet links. The provider served the granted record and denied access after revocation, with zero IP traffic in either test. Validation with physical Ethernet adapters and a cable remains open.

## Run the virtual test

On Linux, install Rust, Python 3, iproute2, OpenSSL, and tcpdump. The virtual test uses `sudo` to create two disposable network namespaces and open Ethernet sockets.

```sh
cargo test --locked --all-targets
cargo build --locked
sudo python3 scripts/check_virtual_exchange.py target/debug/capri --capture /tmp/capri-exchange.pcap
```

## Project documents

- [Living contract](docs/PROJECT_CAPRI_CONTRACT.md) describes Capri’s mission, commitments, and open decisions.
- [First milestone plan](docs/FIRST_MILESTONE_PLAN.md) covers the protocol proposal, acceptance checks, and virtual link result.
- [Wire protocol v0](docs/WIRE_PROTOCOL_V0.md) defines the prototype messages and signatures.
- [Static forwarding v0](docs/STATIC_ROUTE_V0.md) defines the routing envelope and records the two-link test.
- [Test evidence](docs/evidence/) contains the probe output and packet captures.
