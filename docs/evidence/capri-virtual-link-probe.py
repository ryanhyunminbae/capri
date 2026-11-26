import os
import socket
import struct
import subprocess
import sys
import time

ETHERTYPE = b"\x88\xb5"
LEFT = bytes.fromhex("020000000001")
RIGHT = bytes.fromhex("020000000002")
REQUEST = RIGHT + LEFT + ETHERTYPE + b"CAPRI-LINK-A".ljust(46, b"\x00")
REPLY = LEFT + RIGHT + ETHERTYPE + b"CAPRI-LINK-B".ljust(46, b"\x00")


def packet_socket():
    packet = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    packet.bind(("capri0", 3))
    packet.settimeout(3)
    return packet


def receive(packet, expected):
    deadline = time.monotonic() + 3
    while True:
        packet.settimeout(max(0.001, deadline - time.monotonic()))
        if packet.recv(2048) == expected:
            return
        if time.monotonic() >= deadline:
            raise TimeoutError("Expected frame did not arrive")


def capture():
    frames = []
    with packet_socket() as packet:
        print("ready", flush=True)
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            packet.settimeout(max(0.001, deadline - time.monotonic()))
            try:
                frame = packet.recv(2048)
            except socket.timeout:
                break
            frames.append((time.time_ns(), frame))
    assert [frame for _, frame in frames] == [REQUEST, REPLY], frames
    with open("/tmp/capri-virtual-link.pcap", "wb") as out:
        out.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 2048, 1))
        for stamp, frame in frames:
            secs, nanos = divmod(stamp, 1_000_000_000)
            out.write(struct.pack("<IIII", secs, nanos // 1000, len(frame), len(frame)))
            out.write(frame)
    print("Captured exactly two Ethernet 0x88b5 frames and zero other frames.")


def run(*args):
    return subprocess.check_output(args, text=True)


def node(namespace, command, *args):
    return run("ip", "netns", "exec", namespace, command, *args)


def main():
    names = [f"capri-a-{os.getpid()}", f"capri-b-{os.getpid()}"]
    links = [f"cpa{os.getpid()}", f"cpb{os.getpid()}"]
    processes = []
    created = []
    try:
        for name in names:
            run("ip", "netns", "add", name)
            created.append(name)
        run("ip", "link", "add", links[0], "type", "veth", "peer", "name", links[1])
        for name, link, mac in zip(names, links, ["02:00:00:00:00:01", "02:00:00:00:00:02"]):
            run("ip", "link", "set", link, "netns", name)
            node(name, "ip", "link", "set", link, "name", "capri0", "address", mac)
            node(name, "sysctl", "-w", "net.ipv6.conf.capri0.disable_ipv6=1")
            node(name, "ip", "-4", "address", "flush", "dev", "capri0")
            node(name, "ip", "link", "set", "capri0", "up")
            for family in ("-4", "-6"):
                assert not node(name, "ip", "-o", family, "address", "show", "dev", "capri0")
                assert not node(name, "ip", family, "route", "show", "default")
            assert len(node(name, "ip", "-o", "link", "show").splitlines()) == 2
            print(f"{name}: {mac}, IPv4/IPv6 addresses absent, no default routes or uplink")
        for role in ("capture", "reply"):
            process = subprocess.Popen(
                ["ip", "netns", "exec", names[1], sys.executable, __file__, role],
                stdout=subprocess.PIPE, text=True,
            )
            processes.append(process)
            assert process.stdout.readline().strip() == "ready", role
        print(node(names[0], sys.executable, __file__, "send").strip())
        for process in processes:
            output, _ = process.communicate(timeout=5)
            assert process.returncode == 0
            print(output.strip())
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.wait()
        for name in reversed(created):
            subprocess.run(["ip", "netns", "del", name], check=False)


if __name__ == "__main__":
    role = sys.argv[1] if len(sys.argv) > 1 else "main"
    if role == "main":
        main()
    elif role == "capture":
        capture()
    else:
        with packet_socket() as packet:
            if role == "reply":
                print("ready", flush=True)
                receive(packet, REQUEST)
                assert packet.send(REPLY) == len(REPLY)
                print("Node B received and validated the request frame.")
            elif role == "send":
                assert packet.send(REQUEST) == len(REQUEST)
                receive(packet, REPLY)
                print("Node A received and validated the reply frame.")
            else:
                raise ValueError(role)
