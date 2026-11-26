use std::ffi::CString;
use std::fs;
use std::io::{self, Write};
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use capri::routing::{self, Envelope, INITIAL_HOPS, MAX_ROUTE_FRAME_SIZE};
use capri::wire::{Frame, MacAddress, Message, RequestId, ETHERTYPE};

fn packet_address(interface_index: libc::c_int, mac: &MacAddress) -> libc::sockaddr_ll {
    let mut address = [0; 8];
    address[..mac.len()].copy_from_slice(mac);
    libc::sockaddr_ll {
        sll_family: libc::AF_PACKET as u16,
        sll_protocol: ETHERTYPE.to_be(),
        sll_ifindex: interface_index,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: mac.len() as u8,
        sll_addr: address,
    }
}

pub fn parse_mac(value: &str) -> io::Result<MacAddress> {
    let parts: Vec<_> = value.split(':').collect();
    let mut mac = [0; 6];
    if parts.len() != mac.len() || parts.iter().any(|part| part.len() != 2) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected MAC address aa:bb:cc:dd:ee:ff",
        ));
    }
    for (byte, part) in mac.iter_mut().zip(parts) {
        *byte = u8::from_str_radix(part, 16).map_err(io::Error::other)?;
    }
    Ok(mac)
}

fn unicast(mac: MacAddress) -> bool {
    mac[0] & 1 == 0 && mac != [0; 6]
}

struct EthernetLink {
    socket: OwnedFd,
    local_mac: MacAddress,
    peer_mac: MacAddress,
    destination: libc::sockaddr_ll,
}

impl EthernetLink {
    fn open(interface: &str, peer_mac: MacAddress) -> io::Result<Self> {
        if interface.is_empty() || interface.contains('/') || interface == "." || interface == ".."
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid interface name",
            ));
        }
        let interface_name = CString::new(interface)?;
        // The CString keeps the NUL-terminated name alive for the lookup.
        let interface_index = unsafe { libc::if_nametoindex(interface_name.as_ptr()) };
        if interface_index == 0 {
            return Err(io::Error::last_os_error());
        }
        let address = fs::read_to_string(format!("/sys/class/net/{interface}/address"))?;
        let local_mac = parse_mac(address.trim())?;
        if local_mac == peer_mac || !unicast(peer_mac) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a distinct unicast peer MAC address",
            ));
        }

        let raw = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                i32::from(ETHERTYPE.to_be()),
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // The successful socket call gives ownership of a new descriptor.
        let socket = unsafe { OwnedFd::from_raw_fd(raw) };
        let local = packet_address(interface_index as libc::c_int, &local_mac);
        // The sockaddr_ll is initialized and valid for the size passed to bind.
        let result = unsafe {
            libc::bind(
                socket.as_raw_fd(),
                std::ptr::from_ref(&local).cast(),
                size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            socket,
            local_mac,
            peer_mac,
            destination: packet_address(interface_index as libc::c_int, &peer_mac),
        })
    }

    fn send(&self, bytes: &[u8]) -> io::Result<()> {
        // The frame bytes and destination address are valid for the supplied lengths.
        let sent = unsafe {
            libc::sendto(
                self.socket.as_raw_fd(),
                bytes.as_ptr().cast(),
                bytes.len(),
                0,
                std::ptr::from_ref(&self.destination).cast(),
                size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        if sent as usize != bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "incomplete Ethernet send",
            ));
        }
        Ok(())
    }

    fn receive(&self, deadline: Instant) -> io::Result<Option<Vec<u8>>> {
        let mut poll = libc::pollfd {
            fd: self.socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let mut bytes = [0; MAX_ROUTE_FRAME_SIZE];
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            let timeout = remaining.as_millis().clamp(1, libc::c_int::MAX as u128) as libc::c_int;
            // The stack-allocated poll entry is writable and we pass exactly one entry.
            let ready = unsafe { libc::poll(&mut poll, 1, timeout) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if ready == 0 {
                continue;
            }
            if poll.revents & libc::POLLIN == 0 {
                return Err(io::Error::other("Ethernet socket stopped receiving"));
            }

            // MSG_TRUNC reports the full packet length so an oversized frame cannot look valid.
            let length = unsafe {
                libc::recv(
                    self.socket.as_raw_fd(),
                    bytes.as_mut_ptr().cast(),
                    bytes.len(),
                    libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                )
            };
            if length < 0 {
                let error = io::Error::last_os_error();
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) {
                    continue;
                }
                return Err(error);
            }
            return Ok(bytes
                .get(..length as usize)
                .filter(|frame| {
                    frame.len() >= 14
                        && frame[..6] == self.local_mac
                        && frame[6..12] == self.peer_mac
                })
                .map(<[u8]>::to_vec));
        }
        Ok(None)
    }
}

pub struct EndpointLink {
    link: EthernetLink,
    peer_node: MacAddress,
    routed: bool,
}

impl EndpointLink {
    pub fn open(
        interface: &str,
        peer_node: MacAddress,
        via: Option<MacAddress>,
    ) -> io::Result<Self> {
        let link = EthernetLink::open(interface, via.unwrap_or(peer_node))?;
        if !unicast(peer_node) || link.local_mac == peer_node || via == Some(peer_node) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected distinct local, peer and router addresses",
            ));
        }
        Ok(Self {
            link,
            peer_node,
            routed: via.is_some(),
        })
    }

    pub fn send(&self, request_id: RequestId, message: Message) -> io::Result<()> {
        let frame = Frame {
            source: self.link.local_mac,
            destination: self.peer_node,
            request_id,
            message,
        }
        .encode()
        .map_err(io::Error::other)?;
        if self.routed {
            let bytes = Envelope {
                hops: INITIAL_HOPS,
                inner: &frame,
            }
            .encode(self.link.local_mac, self.link.peer_mac)
            .ok_or_else(|| io::Error::other("unable to encode routed Ethernet frame"))?;
            self.link.send(&bytes)
        } else {
            self.link.send(&frame)
        }
    }

    pub fn receive(&self, deadline: Instant) -> io::Result<Option<Frame>> {
        let Some(bytes) = self.link.receive(deadline)? else {
            return Ok(None);
        };
        let inner = if self.routed {
            let Some(envelope) = Envelope::decode(&bytes).filter(|envelope| envelope.hops == 1)
            else {
                return Ok(None);
            };
            envelope.inner
        } else {
            &bytes
        };
        Ok(Frame::decode(inner).ok().filter(|frame| {
            frame.source == self.peer_node && frame.destination == self.link.local_mac
        }))
    }
}

pub fn forward(
    interface_a: &str,
    node_a: MacAddress,
    interface_b: &str,
    node_b: MacAddress,
) -> io::Result<()> {
    if interface_a == interface_b || node_a == node_b {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected two distinct interfaces and endpoint addresses",
        ));
    }
    let link_a = EthernetLink::open(interface_a, node_a)?;
    let link_b = EthernetLink::open(interface_b, node_b)?;
    {
        let mut output = io::stdout().lock();
        writeln!(output, "ready")?;
        output.flush()?;
    }
    loop {
        for (ingress, egress) in [(&link_a, &link_b), (&link_b, &link_a)] {
            let Some(frame) = ingress.receive(Instant::now() + Duration::from_millis(20))? else {
                continue;
            };
            if let Some(outgoing) =
                routing::forward(&frame, ingress.peer_mac, egress.local_mac, egress.peer_mac)
            {
                egress.send(&outgoing)?;
            }
        }
    }
}
