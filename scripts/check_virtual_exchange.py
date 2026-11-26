#!/usr/bin/env python3
"""Exercise the Capri binary on a disposable Linux virtual Ethernet link."""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


CLIENT_MAC = "02:00:00:00:00:01"
PROVIDER_MAC = "02:00:00:00:00:02"
RESOURCE = "demo/shared"
OTHER_RESOURCE = "demo/private"
ETHER_TYPE = bytes.fromhex("88b5")
INTENT = 1
CHALLENGE = 2
PROOF = 3
RESULT = 4


def checked(*args):
    return subprocess.check_output(args, text=True, timeout=10)


def line_from(stream, timeout=5):
    ready, _, _ = select.select([stream], [], [], timeout)
    if not ready:
        raise TimeoutError("process did not respond")
    line = stream.readline()
    if not line:
        raise RuntimeError("process exited before responding")
    return line.rstrip("\n")


def stop(process, sig=signal.SIGTERM):
    if process.poll() is None:
        process.send_signal(sig)
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def node(namespace):
    return ["ip", "netns", "exec", namespace]


def attach_interface(namespace, interface, name, mac):
    checked("ip", "link", "set", interface, "netns", namespace)
    checked(*node(namespace), "ip", "link", "set", interface, "name", name, "address", mac)
    checked(*node(namespace), "sysctl", "-w", f"net.ipv6.conf.{name}.disable_ipv6=1")
    checked(*node(namespace), "ip", "-4", "address", "flush", "dev", name)
    checked(*node(namespace), "ip", "link", "set", name, "up")
    for family in ("-4", "-6"):
        assert not checked(*node(namespace), "ip", "-o", family, "addr", "show", "dev", name)
        assert not checked(*node(namespace), "ip", family, "route", "show", "default")


def configure_link(cleanup):
    names = (f"capri-a-{os.getpid()}", f"capri-b-{os.getpid()}")
    interfaces = (f"cpa{os.getpid()}", f"cpb{os.getpid()}")
    for name in names:
        checked("ip", "netns", "add", name)
        cleanup.callback(checked, "ip", "netns", "del", name)
    checked("ip", "link", "add", interfaces[0], "type", "veth", "peer", "name", interfaces[1])
    for name, interface, mac in zip(names, interfaces, (CLIENT_MAC, PROVIDER_MAC)):
        attach_interface(name, interface, "capri0", mac)
        assert len(checked(*node(name), "ip", "-o", "link", "show").splitlines()) == 2
        print(f"{name} {mac}: IPv4 unconfigured, IPv6 disabled, no uplink or default route")
    return names


def start_capture(cleanup, namespace, path, interface="capri0", packet_count=None):
    limit = ["-c", str(packet_count)] if packet_count is not None else []
    process = subprocess.Popen(
        [*node(namespace), "tcpdump", "-Z", "root", "-i", interface,
         "--immediate-mode", "-U", *limit, "-w", str(path)],
        stderr=subprocess.PIPE, text=True,
    )
    cleanup.callback(stop, process, signal.SIGINT)
    deadline = time.monotonic() + 5
    output = b""
    while time.monotonic() < deadline:
        if select.select([process.stderr], [], [], max(0, deadline - time.monotonic()))[0]:
            block = os.read(process.stderr.fileno(), 4096)
            if not block:
                break
            output += block
            if f"listening on {interface}".encode() in output:
                return process
    raise RuntimeError(f"tcpdump did not start: {output.decode(errors='replace')}")


def start_provider(cleanup, namespace, binary, seed, client_key, via=None):
    route = ["--via", via] if via else []
    process = subprocess.Popen(
        [*node(namespace), binary, "serve", "capri0", CLIENT_MAC, seed, client_key, *route],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    cleanup.callback(stop, process)
    assert line_from(process.stdout) == "ready"
    return process


def command(provider, text, acknowledgement):
    provider.stdin.write(text + "\n")
    provider.stdin.flush()
    assert line_from(provider.stdout) == acknowledgement


def check_read(namespace, binary, seed, provider_key, name, status, text, via=None):
    route = ["--via", via] if via else []
    result = subprocess.run(
        [*node(namespace), binary, "read", "capri0", PROVIDER_MAC, seed, provider_key, name, *route],
        capture_output=True, timeout=8,
    )
    assert result.returncode == status and result.stdout == text, result
    assert status != 2 or result.stderr == b"denied\n", result
    assert status != 1 or b"no verified read result before deadline" in result.stderr, result


def prepare_signing_material(directory, seed, provider_key):
    key = directory / "client.der"
    key.write_bytes(bytes.fromhex("302e020100300506032b657004220420") + seed.read_bytes())
    public = directory / "provider.der"
    public.write_bytes(bytes.fromhex("302a300506032b6570032100") + bytes.fromhex(provider_key))
    return key, public


def openssl(directory, key, message, signature=None):
    data = directory / "message"
    data.write_bytes(message)
    if signature is None:
        return subprocess.check_output(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-keyform", "DER", "-inkey", key, "-in", data], timeout=3,
        )
    signature_path = directory / "signature"
    signature_path.write_bytes(signature)
    checked("openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", key,
            "-in", data, "-sigfile", signature_path)


def hold_read(directory, client_key, provider_key, interface, client_address, provider_address):
    """Pause a lab read after its challenge so the parent can revoke the grant."""
    client_mac, provider_mac = (bytes.fromhex(mac.replace(":", "")) for mac in (client_address, provider_address))
    request_id = os.urandom(16)
    name = RESOURCE.encode("ascii")
    name_field = bytes([len(name)]) + name

    def make_frame(kind, body):
        payload = struct.pack("!4sBBH16s", b"CAPR", 0, kind, len(body), request_id) + body
        return provider_mac + client_mac + ETHER_TYPE + payload.ljust(46, b"\x00")

    def receive(link, kind, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            link.settimeout(max(0.001, deadline - time.monotonic()))
            frame = link.recv(2048)
            if frame[:14] != client_mac + provider_mac + ETHER_TYPE or frame[22:38] != request_id:
                continue
            magic, version, found_kind, size, _ = struct.unpack("!4sBBH16s", frame[14:38])
            assert magic == b"CAPR" and version == 0 and found_kind == kind and len(frame) == 38 + size
            return frame[38:]
        raise TimeoutError("no matching lab frame")

    private_der, public_der = prepare_signing_material(directory, directory / "client.seed", provider_key)
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x88B5)) as link:
        link.bind((interface, 0x88B5))
        link.send(make_frame(INTENT, name_field))
        nonce = receive(link, CHALLENGE, 2)
        assert len(nonce) == 32
        print("challenge", flush=True)
        assert sys.stdin.readline().strip() == "prove"

        transcript = b"\x00" + request_id + bytes.fromhex(client_key + provider_key) + nonce + name_field
        proof = make_frame(PROOF, openssl(directory, private_der, b"capri-v0/proof\x00" + transcript))
        link.send(proof)
        result = receive(link, RESULT, 2)
        assert result[:-64] == b"\x01\x00\x00", "outstanding proof received record data after revocation"
        openssl(directory, public_der, b"capri-v0/result\x00" + transcript + result[:-64], result[-64:])
        print("denied", flush=True)
        assert sys.stdin.readline().strip() == "replay"
        link.send(proof)
        try:
            receive(link, RESULT, 0.5)
        except TimeoutError:
            print("replay ignored", flush=True)
        else:
            raise AssertionError("provider replied to a consumed proof")


def captured_frames(path):
    raw = path.read_bytes()
    byte_order = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}[raw[:4]]
    assert struct.unpack_from(byte_order + "I", raw, 20)[0] == 1, "expected Ethernet capture"
    position = 24
    while position < len(raw):
        _, _, saved_length, wire_length = struct.unpack_from(byte_order + "IIII", raw, position)
        position += 16
        frame = raw[position:position + saved_length]
        assert len(frame) == saved_length == wire_length
        yield frame
        position += saved_length


def verify_capture(path):
    frames = list(captured_frames(path))
    assert all(frame[12:14] == ETHER_TYPE for frame in frames)
    directions = {(frame[:6], frame[6:12]) for frame in frames}
    assert len(frames) >= 28 and len(directions) == 2
    print(f"Captured {len(frames)} Ethernet frames, all EtherType 0x88b5, in both directions")


def check_virtual_exchange(binary, capture_path):
    print(checked("uname", "-smr").strip())
    with tempfile.TemporaryDirectory(prefix="capri-exchange-") as temp, ExitStack() as cleanup:
        directory = Path(temp)
        client, provider = configure_link(cleanup)
        capture = start_capture(cleanup, provider, capture_path)
        client_seed, provider_seed, wrong_seed = (directory / f"{role}.seed" for role in ("client", "provider", "wrong"))
        client_key = checked(binary, "keygen", client_seed).strip()
        provider_key = checked(binary, "keygen", provider_seed).strip()
        checked(binary, "keygen", wrong_seed)
        service = start_provider(cleanup, provider, binary, provider_seed, client_key)

        def read(name, status, record=b"", seed=client_seed):
            check_read(client, binary, seed, provider_key, name, status, record)

        read(RESOURCE, 2)
        print("PASS read before grant denied")
        command(service, f"grant {RESOURCE}", f"granted {RESOURCE}")
        read(RESOURCE, 0, b"Capri lab record")
        read(OTHER_RESOURCE, 2)
        print("PASS granted record matches and second record stays inaccessible")

        held = subprocess.Popen(
            [*node(client), sys.executable, __file__, "--hold", str(directory), client_key, provider_key],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        cleanup.callback(stop, held)
        assert line_from(held.stdout) == "challenge"
        command(service, f"revoke {RESOURCE}", f"revoked {RESOURCE}")
        command(held, "prove", "denied")
        read(RESOURCE, 2)
        print("PASS revocation denies both a pending proof and a fresh read")
        command(service, f"grant {RESOURCE}", f"granted {RESOURCE}")
        command(held, "replay", "replay ignored")
        assert held.wait(timeout=3) == 0
        print("PASS replay produces no reply after regranting access")

        service.stdin.write("quit\n")
        service.stdin.flush()
        assert service.wait(timeout=3) == 0
        service = start_provider(cleanup, provider, binary, provider_seed, client_key)
        read(RESOURCE, 2)
        print("PASS restart starts with empty grants")
        command(service, f"grant {RESOURCE}", f"granted {RESOURCE}")
        read(RESOURCE, 1, seed=wrong_seed)
        print("PASS wrong key receives no verified result even with an active grant")
        stop(capture, signal.SIGINT)
        verify_capture(capture_path)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--hold"]:
        parser = argparse.ArgumentParser(description=hold_read.__doc__)
        parser.add_argument("directory", type=Path)
        parser.add_argument("client_key")
        parser.add_argument("provider_key")
        parser.add_argument("--interface", default="capri0")
        parser.add_argument("--client-mac", default=CLIENT_MAC)
        parser.add_argument("--provider-mac", default=PROVIDER_MAC)
        args = parser.parse_args(sys.argv[2:])
        hold_read(args.directory, args.client_key, args.provider_key, args.interface, args.client_mac, args.provider_mac)
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("binary", type=Path, help="path to the compiled Linux capri binary")
        parser.add_argument("--capture", type=Path, required=True)
        args = parser.parse_args()
        check_virtual_exchange(args.binary.resolve(), args.capture.resolve())
