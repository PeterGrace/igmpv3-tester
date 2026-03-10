//! IGMPv3 multicast group membership management.
//!
//! This module joins IPv4 multicast groups using the RFC 3678 socket API
//! (`MCAST_JOIN_GROUP` / `MCAST_JOIN_SOURCE_GROUP`), which identifies the
//! outgoing interface by **index** (via `if_nametoindex`) rather than by IP
//! address.  Using the index is unambiguous — it avoids the subtle failure
//! mode where `getifaddrs` resolves to the wrong alias or address family and
//! the kernel silently joins on a different interface.
//!
//! ## IGMPv3 report types
//!
//! | Mode | Socket option | Report sent to router |
//! |------|---------------|-----------------------|
//! | ASM  | `MCAST_JOIN_GROUP` | IGMPv3 EXCLUDE{} (all sources) |
//! | SSM  | `MCAST_JOIN_SOURCE_GROUP` | IGMPv3 INCLUDE{source} |

use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::io::AsRawFd;

use socket2::{Domain, Protocol, Socket, Type};

use crate::error::MulticastError;

// ── RFC 3678 constants ────────────────────────────────────────────────────────
//
// Defined here in case the installed libc version does not expose them.
// Values are stable across all Linux kernel versions (≥ 2.6).

/// `setsockopt` option for any-source multicast join (RFC 3678 §4.1).
const MCAST_JOIN_GROUP: libc::c_int = 42;

/// `setsockopt` option for source-specific multicast join (RFC 3678 §4.2).
const MCAST_JOIN_SOURCE_GROUP: libc::c_int = 46;

// ── RFC 3678 structs ──────────────────────────────────────────────────────────
//
// `#[repr(C)]` matches the kernel ABI layout.  On x86-64, `sockaddr_storage`
// has 8-byte alignment, so the compiler inserts 4 bytes of padding after the
// 4-byte `*_interface` field — identical to what GCC produces for the C structs.

/// Kernel `group_req` for `MCAST_JOIN_GROUP`.
#[repr(C)]
struct GroupReq {
    /// Interface index (from `if_nametoindex`).
    gr_interface: u32,
    /// Multicast group address as `sockaddr_storage` (holds `sockaddr_in` for IPv4).
    gr_group: libc::sockaddr_storage,
}

/// Kernel `group_source_req` for `MCAST_JOIN_SOURCE_GROUP`.
#[repr(C)]
struct GroupSourceReq {
    /// Interface index (from `if_nametoindex`).
    gsr_interface: u32,
    /// Multicast group address.
    gsr_group: libc::sockaddr_storage,
    /// Permitted source address.
    gsr_source: libc::sockaddr_storage,
}

// Compile-time size checks guard against layout mismatches on unusual targets.
const _: () = assert!(std::mem::size_of::<GroupReq>() == 136);
const _: () = assert!(std::mem::size_of::<GroupSourceReq>() == 264);

// ── Public types ──────────────────────────────────────────────────────────────

/// Configuration for joining a multicast group.
#[derive(Debug, Clone)]
pub struct JoinConfig {
    /// The multicast group address (must be in 224.0.0.0/4).
    pub group: Ipv4Addr,
    /// Network interface name (e.g. `"eth0"`, `"brvlan5"`).
    pub interface: String,
    /// Source address for IGMPv3 SSM.  `Some` → INCLUDE{source} report.
    /// `None` → ASM mode, EXCLUDE{} report (all sources accepted).
    pub source: Option<Ipv4Addr>,
    /// UDP port on which to receive multicast traffic.
    pub port: u16,
}

/// A bound UDP socket with an active multicast group membership.
///
/// The OS sends an IGMP leave and closes the socket when this is dropped.
pub struct MulticastSocket {
    socket: Socket,
}

impl MulticastSocket {
    /// Join a multicast group and return a socket ready to receive packets.
    ///
    /// # Arguments
    ///
    /// * `config` - Join parameters (group, interface, optional source, port).
    ///
    /// # Errors
    ///
    /// - `MulticastError::InvalidMulticastAddress` – address not in 224.0.0.0/4.
    /// - `MulticastError::InterfaceNotFound` – `if_nametoindex` returned 0.
    /// - `MulticastError::Socket` – socket creation or bind failed.
    /// - `MulticastError::JoinFailed` – `setsockopt` call failed.
    pub fn join(config: JoinConfig) -> Result<Self, MulticastError> {
        if !config.group.is_multicast() {
            return Err(MulticastError::InvalidMulticastAddress(
                config.group.to_string(),
            ));
        }

        let if_index = get_if_index(&config.interface)?;

        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_address(true)?;
        socket.set_reuse_port(true)?;

        // Bind to INADDR_ANY — the multicast join (below) handles group filtering.
        let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, config.port);
        socket.bind(&bind_addr.into())?;

        match config.source {
            None => join_asm(&socket, config.group, if_index)?,
            Some(src) => join_ssm(&socket, config.group, src, if_index)?,
        }

        Ok(Self { socket })
    }

    /// Convert into a Tokio `UdpSocket` for async packet reception.
    ///
    /// # Errors
    ///
    /// Returns `MulticastError::Socket` if the conversion or non-blocking
    /// mode switch fails.
    pub fn into_tokio_socket(self) -> Result<tokio::net::UdpSocket, MulticastError> {
        // socket2::Socket implements Into<std::net::UdpSocket> on Unix.
        let std_sock: std::net::UdpSocket = self.socket.into();
        std_sock.set_nonblocking(true)?;
        tokio::net::UdpSocket::from_std(std_sock).map_err(MulticastError::Socket)
    }
}

// ── Private helpers ───────────────────────────────────────────────────────────

/// Resolve a network interface name to its kernel interface index.
///
/// Uses `if_nametoindex(3)`.  Returns `MulticastError::InterfaceNotFound` if
/// the interface does not exist or the name contains an interior NUL byte.
fn get_if_index(name: &str) -> Result<u32, MulticastError> {
    let cname = std::ffi::CString::new(name)
        .map_err(|_| MulticastError::InterfaceNotFound(name.to_string()))?;

    // Safety: `cname` is a valid NUL-terminated string.
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        return Err(MulticastError::InterfaceNotFound(name.to_string()));
    }
    Ok(idx)
}

/// Any-source multicast join via `MCAST_JOIN_GROUP` (RFC 3678 §4.1).
///
/// Triggers an IGMPv3 EXCLUDE{} report — the kernel will accept traffic from
/// all sources for this group on the specified interface.
fn join_asm(socket: &Socket, group: Ipv4Addr, if_index: u32) -> Result<(), MulticastError> {
    let req = GroupReq {
        gr_interface: if_index,
        gr_group: ipv4_to_sockaddr_storage(group),
    };

    // Safety: `req` is a correctly-sized, correctly-aligned `group_req`.
    let ret = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            MCAST_JOIN_GROUP,
            &req as *const _ as *const libc::c_void,
            std::mem::size_of::<GroupReq>() as libc::socklen_t,
        )
    };

    if ret != 0 {
        return Err(MulticastError::JoinFailed(format!(
            "MCAST_JOIN_GROUP failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Source-specific multicast join via `MCAST_JOIN_SOURCE_GROUP` (RFC 3678 §4.2).
///
/// Triggers an IGMPv3 INCLUDE{source} report — only traffic from `source` is
/// accepted.  This is an IGMPv3-exclusive feature.
fn join_ssm(
    socket: &Socket,
    group: Ipv4Addr,
    source: Ipv4Addr,
    if_index: u32,
) -> Result<(), MulticastError> {
    let req = GroupSourceReq {
        gsr_interface: if_index,
        gsr_group: ipv4_to_sockaddr_storage(group),
        gsr_source: ipv4_to_sockaddr_storage(source),
    };

    // Safety: `req` is a correctly-sized, correctly-aligned `group_source_req`.
    let ret = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            MCAST_JOIN_SOURCE_GROUP,
            &req as *const _ as *const libc::c_void,
            std::mem::size_of::<GroupSourceReq>() as libc::socklen_t,
        )
    };

    if ret != 0 {
        return Err(MulticastError::JoinFailed(format!(
            "MCAST_JOIN_SOURCE_GROUP failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Pack an IPv4 address into a zeroed `sockaddr_storage` as `sockaddr_in`.
///
/// The kernel reads the `ss_family` field to determine the address type, then
/// casts to the appropriate `sockaddr_*` struct.  Only the first
/// `size_of::<sockaddr_in>()` bytes need to be filled; the rest are zero.
fn ipv4_to_sockaddr_storage(addr: Ipv4Addr) -> libc::sockaddr_storage {
    // Zero-initialise the full 128-byte storage first.
    // Safety: sockaddr_storage is POD; all-zero is a valid bit pattern.
    let mut storage = unsafe { std::mem::zeroed::<libc::sockaddr_storage>() };

    let sin = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            // `octets()` returns bytes in network order; `from_ne_bytes`
            // reinterprets them as a native-endian u32, preserving the correct
            // byte layout in memory on both LE and BE hosts.
            s_addr: u32::from_ne_bytes(addr.octets()),
        },
        sin_zero: [0; 8],
    };

    // Safety: storage is large enough (128 B) to hold sockaddr_in (16 B).
    unsafe {
        std::ptr::copy_nonoverlapping(
            &sin as *const _ as *const u8,
            &mut storage as *mut _ as *mut u8,
            std::mem::size_of::<libc::sockaddr_in>(),
        );
    }
    storage
}
