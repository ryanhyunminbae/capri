# Project Capri

Capri is an experiment in building an open successor to the web that can run independently of the public internet. The project aims to define application and network protocols that let people carry their data between apps and providers, grant apps limited access, and run interoperable nodes of their own.

## Current status

Two isolated Linux nodes have exchanged Ethernet frames in both directions over a virtual link with no IP traffic. The next milestone is a permissioned read over that link. A client will request a record by its Capri name, receive it after the provider grants access, and be denied on its next request after revocation.

## Project documents

- [Living contract](docs/PROJECT_CAPRI_CONTRACT.md) describes Capri’s mission, commitments, and open decisions.
- [First milestone plan](docs/FIRST_MILESTONE_PLAN.md) covers the protocol proposal, acceptance checks, and virtual link result.
- [Virtual link evidence](docs/evidence/) contains the probe, test output, and packet capture.
