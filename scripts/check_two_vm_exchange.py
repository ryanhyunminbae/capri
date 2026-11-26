#!/usr/bin/env python3
"""Run Capri's acceptance exchange on separate arm64 Linux kernels in QEMU."""

import argparse
from collections import Counter
from contextlib import ExitStack
import gzip
import lzma
import os
from pathlib import Path
import re
import select
import shlex
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time


CLIENT_MAC = "02:00:00:00:00:01"
PROVIDER_MAC = "02:00:00:00:00:02"
RESOURCE = "demo/shared"
ETHERNET_PREFIX = bytes.fromhex("88b5") + b"CAPR\x00"
READY_MARKER = re.compile(rb"CAPRI_READY ([0-9a-f-]+) ([^\r\n]+)\r?\n")
EXIT_MARKER = re.compile(rb"CAPRI_EXIT (\d+)\r?\n")


def output(*command):
    return subprocess.check_output(command, stderr=subprocess.PIPE, timeout=20)


def copy_dependencies(binary, root):
    libraries = output("ldd", binary).decode()
    for line in libraries.splitlines():
        path = re.search(r"(/\S+)\s+\(0x", line)
        if path:
            source = Path(path[1])
            destination = root / source.relative_to("/")
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)


def copy_modules(root):
    ordered = {}
    for name in ("virtio_pci", "virtio_net", "virtio_rng"):
        for line in output("modprobe", "--show-depends", name).decode().splitlines():
            if line.startswith("insmod "):
                path = Path(shlex.split(line)[1])
                ordered.setdefault(path, None)
    commands = []
    for index, source in enumerate(ordered):
        data = source.read_bytes()
        if source.suffix == ".zst":
            data = output("zstd", "-dc", source)
        elif source.suffix == ".xz":
            data = lzma.decompress(data)
        elif source.suffix == ".gz":
            data = gzip.decompress(data)
        name = f"/modules/{index}.ko"
        (root / name.lstrip("/")).write_bytes(data)
        commands.append(f"busybox insmod {name}")
    return "\n".join(commands)


def make_images(binary, kernel, work):
    root = work / "root"
    for path in ("bin", "dev", "sys", "proc", "tmp", "modules"):
        (root / path).mkdir(parents=True)
    shutil.copy2(shutil.which("busybox"), root / "bin/busybox")
    shutil.copy2(binary, root / "bin/capri")
    (root / "bin/sh").symlink_to("busybox")
    copy_dependencies(binary, root)
    modules = copy_modules(root)

    init = root / "init"
    init.write_text(f"""#!/bin/sh
set -eu
export PATH=/bin
busybox mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
busybox stty -echo
busybox mount -t proc proc /proc
busybox mount -t sysfs sysfs /sys
{modules}
busybox ip link set eth0 up
test -z "$(busybox ip -4 addr show dev eth0 | busybox grep 'inet ')"
test -z "$(busybox ip -6 addr show dev eth0 | busybox grep 'inet6 ')"
test -z "$(busybox ip -4 route show)"
test -z "$(busybox ip -6 route show)"
test "$(busybox ls /sys/class/net | busybox sort | busybox tr '\\n' ' ')" = 'eth0 lo '
busybox grep -Fq 'ipv6.disable=1' /proc/cmdline
echo "CAPRI_READY $(busybox cat /proc/sys/kernel/random/boot_id) $(busybox uname -rm)"
while IFS= read -r command; do
  result=0
  /bin/sh -c "$command" || result=$?
  printf '\\nCAPRI_EXIT %s\\n' "$result"
done
while :; do busybox sleep 30; done
""")
    init.chmod(0o755)

    files = b".\0" + b"\0".join(os.fsencode(path.relative_to(root)) for path in sorted(root.rglob("*"))) + b"\0"
    archive = subprocess.run(["cpio", "--null", "-o", "-H", "newc", "--owner=0:0"], cwd=root,
                             input=files, capture_output=True, check=True, timeout=20).stdout
    initramfs = work / "initramfs.cpio.gz"
    initramfs.write_bytes(gzip.compress(archive))

    try:
        kernel_data = kernel.read_bytes()
    except PermissionError:
        kernel_data = output("sudo", "-n", "cat", kernel)
    if kernel_data[:2] == b"\x1f\x8b":
        kernel_data = gzip.decompress(kernel_data)
    image = work / "Image"
    image.write_bytes(kernel_data)
    return image, initramfs


class Guest:
    def __init__(self, name, mac, endpoint, image, initramfs):
        self.name = name
        self.pending = bytearray()
        self.process = subprocess.Popen([
            "qemu-system-aarch64", "-machine", "virt,gic-version=3", "-cpu", "cortex-a57",
            "-accel", "tcg", "-m", "384", "-smp", "1", "-nodefaults", "-no-reboot",
            "-display", "none", "-monitor", "none", "-serial", "stdio",
            "-kernel", image, "-initrd", initramfs,
            "-append", "console=ttyAMA0 rdinit=/init ipv6.disable=1 loglevel=3",
            "-netdev", f"stream,id=link,server=off,addr.type=unix,addr.path={endpoint}",
            "-device", f"virtio-net-pci,netdev=link,mac={mac},romfile=",
            "-object", "rng-random,id=lab-rng,filename=/dev/urandom",
            "-device", "virtio-rng-pci,rng=lab-rng",
        ], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.process.stdin.close()
        self.process.stdout.close()

    def read_until(self, marker, timeout):
        deadline = time.monotonic() + timeout
        match = marker.search(self.pending)
        while not match:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.process.stdout], [], [], remaining)[0]:
                raise TimeoutError(f"{self.name} console stalled: {bytes(self.pending)[-1600:]!r}")
            block = os.read(self.process.stdout.fileno(), 4096)
            if not block:
                raise RuntimeError(f"{self.name} exited: {bytes(self.pending)[-1600:]!r}")
            self.pending.extend(block)
            match = marker.search(self.pending)
        previous = bytes(self.pending[:match.start()]).decode(errors="replace").strip()
        fields = match.groups()
        del self.pending[:match.end()]
        return previous, fields

    def boot_id(self):
        _, (identity, kernel) = self.read_until(READY_MARKER, 55)
        print(f"{self.name} Linux {kernel.decode()}, boot ID {identity.decode()}, eth0 only, no IP addresses or routes")
        return identity

    def begin(self, command):
        self.process.stdin.write((command + "\n").encode())
        self.process.stdin.flush()

    def finish(self):
        previous, (status,) = self.read_until(EXIT_MARKER, 12)
        return int(status), previous

    def run(self, command, expected=0):
        self.begin(command)
        status, output_text = self.finish()
        assert status == expected, (self.name, command, status, output_text)
        return output_text


def listening_socket(path):
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(os.fspath(path))
    listener.listen(1)
    listener.settimeout(10)
    return listener


class LabLink:
    """A private QEMU Ethernet link that can hold and replay a single test frame."""

    def __init__(self, client, provider):
        self.client = client
        self.provider = provider
        self.condition = threading.Condition()
        self.forward_lock = threading.Lock()
        self.frames = []
        self.hold_next_proof = False
        self.held = None
        self.stopping = False
        self.errors = []
        self.threads = [
            threading.Thread(target=self.forward, args=(client, provider)),
            threading.Thread(target=self.forward, args=(provider, client)),
        ]
        for thread in self.threads:
            thread.start()

    def close(self):
        self.stopping = True
        for connection in (self.client, self.provider):
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            connection.close()
        for thread in self.threads:
            thread.join(timeout=3)

    def forward(self, source, destination):
        try:
            with source.makefile("rb") as stream:
                while prefix := stream.read(4):
                    length, = struct.unpack("!I", prefix)
                    assert 14 <= length <= 2048, f"invalid QEMU frame size {length}"
                    frame = stream.read(length)
                    assert len(frame) == length
                    with self.condition:
                        if self.hold_next_proof and source is self.client and frame[12:20] == ETHERNET_PREFIX + b"\x03":
                            self.hold_next_proof = False
                            self.held = frame
                            self.condition.notify_all()
                            continue
                    self.send(destination, frame)
        except (OSError, AssertionError, struct.error) as error:
            with self.condition:
                if not self.stopping:
                    self.errors.append(error)
                    self.condition.notify_all()

    def send(self, destination, frame):
        with self.forward_lock:
            with self.condition:
                self.frames.append((time.time_ns(), frame))
                self.condition.notify_all()
            destination.sendall(struct.pack("!I", len(frame)) + frame)

    def arm_hold(self):
        with self.condition:
            self.hold_next_proof = True

    def await_proof(self):
        with self.condition:
            assert self.condition.wait_for(lambda: self.held is not None or self.errors, timeout=4), "no proof reached the private link"
            assert not self.errors, self.errors
            return self.held

    def capture(self, path):
        with self.condition:
            assert not self.errors, self.errors
            frames = list(self.frames)
        kinds = Counter(frame[19] for _, frame in frames if frame[12:19] == ETHERNET_PREFIX)
        assert len(frames) == 28 and kinds == {1: 7, 2: 7, 3: 8, 4: 6}, (len(frames), kinds)
        client, provider = (bytes.fromhex(mac.replace(":", "")) for mac in (CLIENT_MAC, PROVIDER_MAC))
        directions = {frame[:12] for _, frame in frames}
        assert directions == {client + provider, provider + client}, directions
        with path.open("wb") as file:
            file.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 2048, 1))
            for timestamp, frame in frames:
                seconds, nanos = divmod(timestamp, 1_000_000_000)
                file.write(struct.pack("<IIII", seconds, nanos // 1000, len(frame), len(frame)))
                file.write(frame)
        print("Captured 28 Ethernet frames in both directions, all EtherType 0x88b5, with zero IP frames")


def run_exchange(client, provider, link):
    client_key = client.run("capri keygen /tmp/client.seed")
    provider_key = provider.run("capri keygen /tmp/provider.seed")
    client.run("capri keygen /tmp/wrong.seed")
    assert all(re.fullmatch(r"[0-9a-f]{64}", key) for key in (client_key, provider_key))

    def start_provider():
        provider.run(
            "busybox mkfifo /tmp/provider-input; exec 3<>/tmp/provider-input; "
            f"capri serve eth0 {CLIENT_MAC} /tmp/provider.seed {client_key} "
            "<&3 >/tmp/provider-log 2>&1 & echo $! >/tmp/provider-pid; "
            "while ! busybox grep -qx ready /tmp/provider-log; do "
            "busybox kill -0 $(busybox cat /tmp/provider-pid) || { busybox cat /tmp/provider-log; exit 1; }; "
            "busybox sleep 0.05; done"
        )

    def control(command, acknowledgement):
        provider.run(
            f"echo {shlex.quote(command)} >/tmp/provider-input; "
            f"while test \"$(busybox tail -n1 /tmp/provider-log)\" != {shlex.quote(acknowledgement)}; "
            "do busybox sleep 0.03; done"
        )

    def read_frame(name=RESOURCE, seed="client"):
        return f"capri read eth0 {PROVIDER_MAC} /tmp/{seed}.seed {provider_key} {name}"

    start_provider()
    assert client.run(read_frame(), 2) == "denied"
    print("PASS read before grant denied")
    control(f"grant {RESOURCE}", f"granted {RESOURCE}")
    assert client.run(read_frame()) == "Capri lab record"
    assert client.run(read_frame("demo/private"), 2) == "denied"
    print("PASS granted record matches and second record stays inaccessible")

    link.arm_hold()
    client.begin(read_frame())
    proof = link.await_proof()
    control(f"revoke {RESOURCE}", f"revoked {RESOURCE}")
    link.send(link.provider, proof)
    assert client.finish() == (2, "denied")
    assert client.run(read_frame(), 2) == "denied"
    print("PASS revoked grant denies a pending proof and a fresh read")

    control(f"grant {RESOURCE}", f"granted {RESOURCE}")
    with link.condition:
        replay_start = len(link.frames)
    link.send(link.provider, proof)
    with link.condition:
        def replay_result():
            return any(frame[12:20] == ETHERNET_PREFIX + b"\x04" and frame[22:38] == proof[22:38]
                       for _, frame in link.frames[replay_start:])

        assert not link.condition.wait_for(replay_result, timeout=0.65), "provider replied to a consumed proof"
    print("PASS replay ignored after regranting access")

    provider.run("echo quit >/tmp/provider-input; pid=$(busybox cat /tmp/provider-pid); "
                 "while busybox kill -0 \"$pid\" 2>/dev/null; do "
                 "test \"$(busybox awk '{print $3}' /proc/$pid/stat 2>/dev/null)\" = Z && break; "
                 "busybox sleep 0.05; done; busybox rm /tmp/provider-input")
    start_provider()
    assert client.run(read_frame(), 2) == "denied"
    print("PASS provider restart starts with empty grants")
    control(f"grant {RESOURCE}", f"granted {RESOURCE}")
    assert "no verified read result before deadline" in client.run(read_frame(seed="wrong"), 1)
    print("PASS wrong key receives no verified result even with an active grant")


def main(binary, kernel, capture):
    print(output("qemu-system-aarch64", "--version").decode().splitlines()[0])
    with tempfile.TemporaryDirectory(prefix="capri-vm-") as directory, ExitStack() as resources:
        work = Path(directory)
        image, initramfs = make_images(binary, kernel, work)
        client_path, provider_path = work / "client.sock", work / "provider.sock"
        client_listener = resources.enter_context(listening_socket(client_path))
        provider_listener = resources.enter_context(listening_socket(provider_path))
        client = Guest("client", CLIENT_MAC, client_path, image, initramfs)
        resources.callback(client.close)
        provider = Guest("provider", PROVIDER_MAC, provider_path, image, initramfs)
        resources.callback(provider.close)
        client_socket = resources.enter_context(client_listener.accept()[0])
        provider_socket = resources.enter_context(provider_listener.accept()[0])
        link = LabLink(client_socket, provider_socket)
        resources.callback(link.close)
        assert client.boot_id() != provider.boot_id(), "expected separate Linux boots"
        run_exchange(client, provider, link)
        link.capture(capture)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--kernel", type=Path, default=Path(f"/boot/vmlinuz-{os.uname().release}"))
    parser.add_argument("--capture", required=True, type=Path)
    arguments = parser.parse_args()
    main(arguments.binary.resolve(), arguments.kernel.resolve(), arguments.capture.resolve())
