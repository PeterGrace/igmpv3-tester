use thiserror::Error;

/// Errors that can occur during multicast operations.
#[derive(Debug, Error)]
pub enum MulticastError {
    /// The supplied address is not in the IPv4 multicast range (224.0.0.0/4).
    #[error("Address '{0}' is not a multicast address (must be 224.0.0.0 – 239.255.255.255)")]
    InvalidMulticastAddress(String),

    /// No interface with the given name was found, or it has no IPv4 address assigned.
    #[error("Interface '{0}' not found or has no IPv4 address")]
    InterfaceNotFound(String),

    /// A low-level socket operation failed.
    #[error("Socket error: {0}")]
    Socket(#[from] std::io::Error),

    /// The `setsockopt` call to join the multicast group failed.
    #[error("Failed to join multicast group: {0}")]
    JoinFailed(String),
}
