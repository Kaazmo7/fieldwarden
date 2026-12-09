//! Network telemetry from `/proc/net/tcp` and `/proc/net/udp` -- the same
//! kernel-exposed tables `ss`/`netstat`/`lsof` read, parsed by hand here
//! rather than through a crate. IPv4 only (`/proc/net/tcp6` etc. are a
//! natural, undone extension -- see README).
//!
//! Each row's `local_address`/`rem_address` fields are `IIIIIIII:PPPP` hex:
//! the 4-byte address is stored in the kernel's native (little-endian) byte
//! order, so the printed IPv4 octets are the *reverse* of the hex byte
//! pairs (`0100007F` -> bytes `01 00 00 7F` -> address `7F.00.00.01` =
//! `127.0.0.1`); the port is a plain big-endian `u16`.
//!
//! Only sockets with a live peer (established / SYN_SENT TCP, connected UDP)
//! are reported; listening, TIME_WAIT and unconnected sockets are skipped.
//!
//! pid attribution reuses the same `/proc/[pid]/fd` scan idea as the file
//! source: `/proc/[pid]/fd/N` for an open socket is a symlink to
//! `socket:[INODE]`, and `/proc/net/tcp`'s last-but-several column is that
//! same inode. One pass over `/proc/*/fd` builds an inode->pid map that
//! every row in this poll can look up against.
//!
//! Only a `(local, remote, proto)` tuple *not seen on the previous poll* is
//! emitted, so a long-lived connection alerts once, not every poll interval
//! -- the same edge-triggered idea as ModbusGuard's transaction-ID
//! deduplication, applied to sockets instead of Modbus frames.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};

use crate::events::{HostEvent, NetworkEvent, Proto};

use super::{now, TelemetrySource};

pub struct NetworkSource {
    seen: HashSet<(SocketAddr, SocketAddr, Proto)>,
}

impl NetworkSource {
    pub fn new() -> Self {
        NetworkSource {
            seen: HashSet::new(),
        }
    }

    fn inode_to_pid_map() -> HashMap<String, i32> {
        let mut map = HashMap::new();
        let Ok(entries) = fs::read_dir("/proc") else {
            return map;
        };
        for entry in entries.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
                continue;
            };
            let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                if let Ok(target) = fs::read_link(fd.path()) {
                    if let Some(inode) = parse_socket_inode(&target.to_string_lossy()) {
                        map.entry(inode).or_insert(pid);
                    }
                }
            }
        }
        map
    }

    fn parse_table(raw: &str, proto: Proto, inode_map: &HashMap<String, i32>) -> Vec<NetworkEvent> {
        let ts = now();
        let mut out = Vec::new();
        for line in raw.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 {
                continue;
            }
            let Some(local) = parse_hex_addr(fields[1]) else {
                continue;
            };
            let Some(remote) = parse_hex_addr(fields[2]) else {
                continue;
            };
            let inode = fields[9];
            if !is_connection_state(proto, fields[3]) {
                continue;
            }
            let pid = inode_map.get(inode).copied();
            out.push(NetworkEvent {
                ts,
                pid,
                local_addr: local,
                remote_addr: remote,
                proto,
            });
        }
        out
    }
}

impl Default for NetworkSource {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetrySource for NetworkSource {
    fn poll(&mut self) -> std::io::Result<Vec<HostEvent>> {
        let inode_map = Self::inode_to_pid_map();
        let tcp = fs::read_to_string("/proc/net/tcp").unwrap_or_default();
        let udp = fs::read_to_string("/proc/net/udp").unwrap_or_default();

        let mut candidates = Self::parse_table(&tcp, Proto::Tcp, &inode_map);
        candidates.extend(Self::parse_table(&udp, Proto::Udp, &inode_map));

        let mut events = Vec::new();
        for c in candidates {
            let key = (c.local_addr, c.remote_addr, c.proto);
            if self.seen.insert(key) {
                events.push(HostEvent::NetworkConnect(c));
            }
        }
        Ok(events)
    }
}

/// `/proc/net/{tcp,udp}` lists every socket, not just connections: listening
/// sockets (TCP 0A), TIME_WAIT (TCP 06) and unconnected UDP (07) sockets have
/// no live peer. TIME_WAIT rows also carry inode 0, so they can't be
/// attributed to a pid and get grouped by local address, which turns a busy
/// local server's closed connections into a false recon alert.
fn is_connection_state(proto: Proto, st: &str) -> bool {
    match proto {
        Proto::Tcp => matches!(st, "01" | "02"), // ESTABLISHED, SYN_SENT
        Proto::Udp => st == "01",                // connected UDP socket
    }
}

fn parse_socket_inode(link_target: &str) -> Option<String> {
    // link target looks like "socket:[12345]"
    let inner = link_target.strip_prefix("socket:[")?;
    let inode = inner.strip_suffix(']')?;
    Some(inode.to_string())
}

fn parse_hex_addr(field: &str) -> Option<SocketAddr> {
    let (addr_hex, port_hex) = field.split_once(':')?;
    if addr_hex.len() != 8 {
        return None; // not IPv4 (e.g. a 32-hex-char IPv6 row) -- out of scope
    }
    let bytes = (0..4)
        .map(|i| u8::from_str_radix(&addr_hex[i * 2..i * 2 + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .ok()?;
    let ip = Ipv4Addr::new(bytes[3], bytes[2], bytes[1], bytes[0]);
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some(SocketAddr::new(ip.into(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_address_byte_order_is_reversed_correctly() {
        // 127.0.0.1:37333 (0x91D5), matching the real /proc/net/tcp sample this
        // module's docs were written against.
        let addr = parse_hex_addr("0100007F:91D5").unwrap();
        assert_eq!(addr.to_string(), "127.0.0.1:37333");
    }

    #[test]
    fn wildcard_listen_address_parses_as_zero() {
        let addr = parse_hex_addr("00000000:07E8").unwrap();
        assert_eq!(addr.ip().to_string(), "0.0.0.0");
        assert_eq!(addr.port(), 2024);
    }

    #[test]
    fn socket_inode_link_is_parsed() {
        assert_eq!(
            parse_socket_inode("socket:[12345]"),
            Some("12345".to_string())
        );
        assert_eq!(parse_socket_inode("/dev/null"), None);
    }

    #[test]
    fn listening_and_time_wait_rows_are_skipped() {
        let raw = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:9CED 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 192250 1 0000000047f277c5 100 0 0 10 0
   1: 0100007F:9CEE 0100007F:01F6 02 00000000:00000000 01:00000064 00000000  1000        0 192251 1 0000000047f277c6 100 0 0 10 0
   2: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 192252 1 0000000047f277c7 100 0 0 10 0
   3: 0100007F:17C1 0100007F:A1B2 06 00000000:00000000 03:00001770 00000000     0        0 0 3 0000000047f277c8
";
        let events = NetworkSource::parse_table(raw, Proto::Tcp, &HashMap::new());
        let remote_ports: Vec<u16> = events.iter().map(|e| e.remote_addr.port()).collect();
        assert_eq!(remote_ports, vec![8080, 502]);
    }

    #[test]
    fn a_real_established_loopback_connection_is_observed_once_not_every_poll() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        // kept alive for the whole test so the sockets stay open across both
        // polls -- neither side needs to send or read anything.
        let _client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let _server_side = listener.accept().unwrap();

        let mut src = NetworkSource::new();
        let first = src.poll().unwrap();
        let found_once = first.iter().any(|e| matches!(
            e, HostEvent::NetworkConnect(n) if n.local_addr.port() == port || n.remote_addr.port() == port
        ));
        assert!(found_once, "expected the fresh loopback connection to be observed on the first poll after it was made");

        let second = src.poll().unwrap();
        let found_again = second.iter().any(|e| matches!(
            e, HostEvent::NetworkConnect(n) if n.local_addr.port() == port || n.remote_addr.port() == port
        ));
        assert!(
            !found_again,
            "the same connection tuple should not be re-reported on a second poll"
        );
    }
}
