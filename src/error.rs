//! Structured error types with stable error codes for `libnetcfg`.

use std::fmt;

#[cfg(feature = "nsh")]
use nsh_core::element::{JsError, codes};

/// Error returned by network configuration, proxy, stack inspection, and diagnostic operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetCfgError {
    /// Caller supplied an invalid argument, URL, host, port, CIDR, or rule.
    InvalidInput(String),
    /// App capabilities do not grant the requested network or application operation.
    AccessDenied {
        /// Human-readable denial reason.
        message: String,
        /// Required capability name (for example `"application"` or `"network"`).
        permission: String,
        /// Target resource or operation name.
        resource: String,
    },
    /// Operation exceeded its configured timeout.
    Timeout(String),
    /// Peer actively refused the connection.
    ConnectionRefused(String),
    /// Hostname lookup failed.
    Dns(String),
    /// TLS handshake or peer certificate parsing failed.
    Tls(String),
    /// Underlying operating system or network I/O failed.
    Io(String),
    /// Failed to parse system configuration or wire protocol response.
    Parse(String),
    /// Requested system backend or subsystem is unavailable on this platform.
    Unavailable(String),
    /// Failed to read, apply, or restore OS system proxy settings.
    SystemProxy(String),
}

impl NetCfgError {
    /// Returns the stable machine-readable error code for this error.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "EINVAL",
            Self::AccessDenied { .. } => "ERR_ACCESS_DENIED",
            Self::Timeout(_) => "ETIMEDOUT",
            Self::ConnectionRefused(_) => "ECONNREFUSED",
            Self::Dns(_) => "ENOTFOUND",
            Self::Tls(_) => "ERR_TLS",
            Self::Io(_) => "EIO",
            Self::Parse(_) => "EPARSE",
            Self::Unavailable(_) => "ERR_FEATURE_UNAVAILABLE_ON_PLATFORM",
            Self::SystemProxy(_) => "ERR_SYSTEM_PROXY",
        }
    }
}

impl fmt::Display for NetCfgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg)
            | Self::AccessDenied { message: msg, .. }
            | Self::Timeout(msg)
            | Self::ConnectionRefused(msg)
            | Self::Dns(msg)
            | Self::Tls(msg)
            | Self::Io(msg)
            | Self::Parse(msg)
            | Self::Unavailable(msg)
            | Self::SystemProxy(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for NetCfgError {}

impl From<std::io::Error> for NetCfgError {
    fn from(err: std::io::Error) -> Self {
        match err.kind() {
            std::io::ErrorKind::TimedOut => Self::Timeout(err.to_string()),
            std::io::ErrorKind::ConnectionRefused => Self::ConnectionRefused(err.to_string()),
            _ => Self::Io(err.to_string()),
        }
    }
}

#[cfg(feature = "nsh")]
impl From<NetCfgError> for JsError {
    fn from(error: NetCfgError) -> Self {
        match error {
            NetCfgError::InvalidInput(msg) => JsError::Type(msg).with_code("EINVAL"),
            NetCfgError::AccessDenied {
                message,
                permission,
                resource,
            } => JsError::access_denied(message, &permission, resource),
            NetCfgError::Timeout(msg) => JsError::Error(msg).with_code(codes::TIMED_OUT),
            NetCfgError::ConnectionRefused(msg) => JsError::Error(msg).with_code("ECONNREFUSED"),
            NetCfgError::Dns(msg) => JsError::Error(msg).with_code("ENOTFOUND"),
            NetCfgError::Tls(msg) => JsError::Error(msg).with_code("ERR_TLS"),
            NetCfgError::Io(msg) => JsError::Error(msg).with_code("EIO"),
            NetCfgError::Parse(msg) => JsError::Error(msg).with_code("EPARSE"),
            NetCfgError::Unavailable(msg) => JsError::Error(msg).with_code(codes::UNAVAILABLE),
            NetCfgError::SystemProxy(msg) => JsError::Error(msg).with_code("ERR_SYSTEM_PROXY"),
        }
    }
}
