#!/usr/bin/env python3
"""Verify one Capri forwarder between two isolated Linux Ethernet links."""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import subprocess
import tempfile

from check_virtual_exchange import (
    CLIENT_MAC, PROVIDER_MAC, RESOURCE, OTHER_RESOURCE, ETHER_TYPE,
    attach_interface, captured_frames, check_read, checked, command,
    line_from, node, start_capture, start_provider, stop,
)


WEST = "02:00:00:00:00:03"
EAST = "02:00:00:00:00:04"


def configure(cleanup):
    pid = os.getpid()
    client, router, provider = (f"capri-{role}-{pid}" for role in ("client", "router", "provider"))
    for namespace in (client, router, provider):
        checked("ip", "netns", "add", namespace)
        cleanup.callback(checked, "ip", "netns", "del", namespace)
    ports = (
        ((client, f"ca{pid}", "capri0", CLIENT_MAC), (router, f"cw{pid}", "west", WEST)),
        ((router, f"ce{pid}", "east", EAST), (provider, f"cb{pid}", "capri0", PROVIDER_MAC)),
    )
    for left, right in ports:
        checked("ip", "link", "add", left[1], "type", "veth", "peer", "name", right[1])
        attach_interface(*left)
        attach_interface(*right)
    for namespace, count in ((client, 2), (router, 3), (provider, 2)):
        assert len(checked(*node(namespace), "ip", "-o", "link", "show").splitlines()) == count
    print("Three nodes, two isolated veth links, no addresses or default routes on any test interface")
    return client, router, provider


def mac(text):
    return bytes.fromhex(text.replace(":", ""))


def envelope(frame):
    assert frame[12:19] == ETHER_TYPE + b"CAPF\x00"
    body = frame[22:]
    assert len(body) == int.from_bytes(frame[20:22], "big")
    assert body[12:19] == ETHER_TYPE + b"CAPR\x00"
    return frame[:12], frame[19], body


def verify_routes(west, east):
    left = [envelope(frame) for frame in captured_frames(west)]
    right = [envelope(frame) for frame in captured_frames(east)]
    assert (len(left), len(right)) == (17, 16), (len(left), len(right))
    client, provider, west_mac, east_mac = map(mac, (CLIENT_MAC, PROVIDER_MAC, WEST, EAST))
    addresses, hops, dropped = left[0]
    assert addresses == west_mac + client and hops == 2 and dropped[19] == 1
    assert all(frame[2][22:38] != dropped[22:38] for frame in right)

    message_types = []
    for (left_outer, left_hops, inner), (right_outer, right_hops, other) in zip(left[1:], right):
        assert inner == other, "forwarder changed the inner frame"
        message_types.append(inner[19])
        if inner[6:12] == client:
            assert inner[:6] == provider
            assert (left_outer, left_hops) == (west_mac + client, 2)
            assert (right_outer, right_hops) == (provider + east_mac, 1)
        else:
            assert inner[:12] == client + provider
            assert (left_outer, left_hops) == (client + west_mac, 1)
            assert (right_outer, right_hops) == (east_mac + provider, 2)
    assert message_types == [1, 2, 3, 4] * 4
    print("PASS two captures match all 16 forwarded inner frames and hops 2 -> 1 in both directions")
    print("PASS client link 17 Capri frames, provider link 16 Capri frames, zero IP frames")


def check_route(binary, capture_directory):
    print(checked("uname", "-smr").strip())
    capture_directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="capri-route-") as temp, ExitStack() as cleanup:
        client, router, provider = configure(cleanup)
        west_capture = capture_directory / "client.pcap"
        east_capture = capture_directory / "provider.pcap"
        west_dump = start_capture(cleanup, router, west_capture, "west", packet_count=17)
        east_dump = start_capture(cleanup, router, east_capture, "east", packet_count=16)
        client_seed, provider_seed = (Path(temp) / f"{role}.seed" for role in ("client", "provider"))
        client_key = checked(binary, "keygen", client_seed).strip()
        provider_key = checked(binary, "keygen", provider_seed).strip()
        service = start_provider(cleanup, provider, binary, provider_seed, client_key, via=EAST)

        def read(resource, status, record=b""):
            check_read(client, binary, client_seed, provider_key, resource, status, record, via=WEST)

        command(service, f"grant {RESOURCE}", f"granted {RESOURCE}")
        read(RESOURCE, 1)
        print("PASS granted read times out with the forwarder stopped")
        command(service, f"revoke {RESOURCE}", f"revoked {RESOURCE}")

        forwarding = subprocess.Popen(
            [*node(router), binary, "forward", "west", CLIENT_MAC, "east", PROVIDER_MAC],
            stdout=subprocess.PIPE, text=True,
        )
        cleanup.callback(stop, forwarding)
        assert line_from(forwarding.stdout) == "ready"
        read(RESOURCE, 2)
        command(service, f"grant {RESOURCE}", f"granted {RESOURCE}")
        read(RESOURCE, 0, b"Capri lab record")
        read(OTHER_RESOURCE, 2)
        command(service, f"revoke {RESOURCE}", f"revoked {RESOURCE}")
        read(RESOURCE, 2)
        print("PASS routed read returns the granted record and preserves ungranted and revoked denials")

        assert west_dump.wait(timeout=5) == east_dump.wait(timeout=5) == 0
        verify_routes(west_capture, east_capture)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--capture-directory", type=Path, required=True)
    args = parser.parse_args()
    check_route(args.binary.resolve(), args.capture_directory.resolve())
