// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The CNI wire format: network configuration, the runtime's environment,
//! results and errors, as the CNI specification defines them.
//!
//! connect-cni targets CNI 1.1 and also accepts 1.0. STATUS and GC exist only
//! in 1.1.

use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv6Addr;

use ipnet::Ipv6Net;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The CNI version connect-cni prefers, and reports for VERSION.
pub const CNI_VERSION: &str = "1.1.0";

/// Every CNI version whose configuration and results connect-cni handles.
pub const SUPPORTED_VERSIONS: &[&str] = &["1.0.0", "1.1.0"];

/// The plugin type name in network configurations.
pub const PLUGIN_TYPE: &str = "connect-cni";

/// The well-known error codes from the specification, and connect-cni's own,
/// which start at 100.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "u32", try_from = "u32")]
pub enum Code {
    /// The configuration's CNI version is not supported.
    IncompatibleVersion,
    /// A configuration field is not supported.
    UnsupportedField,
    /// The container or its namespace is unknown or gone.
    UnknownContainer,
    /// A required environment variable is missing or malformed.
    InvalidEnvironment,
    /// An I/O failure, such as an unreachable daemon.
    Io,
    /// The configuration could not be decoded.
    Decode,
    /// The network configuration is invalid.
    InvalidConfig,
    /// The operation can succeed when retried later.
    TryAgainLater,
    /// STATUS: the plugin cannot add attachments.
    NotAvailable,
    /// STATUS: the plugin can add attachments, with limited connectivity.
    LimitedConnectivity,
    /// The workload may not use the requested profile.
    Unauthorized,
    /// No connector or address is left for the profile.
    Exhausted,
    /// The tunnel did not come up before the startup deadline.
    TunnelTimeout,
    /// The tunnel failed for good: revoked, replaced or incompatible.
    TunnelFailed,
    /// The attachment's live state no longer matches its committed result.
    Degraded,
    /// Any other daemon failure.
    Internal,
}

impl From<Code> for u32 {
    fn from(c: Code) -> u32 {
        match c {
            Code::IncompatibleVersion => 1,
            Code::UnsupportedField => 2,
            Code::UnknownContainer => 3,
            Code::InvalidEnvironment => 4,
            Code::Io => 5,
            Code::Decode => 6,
            Code::InvalidConfig => 7,
            Code::TryAgainLater => 11,
            Code::NotAvailable => 50,
            Code::LimitedConnectivity => 51,
            Code::Unauthorized => 100,
            Code::Exhausted => 101,
            Code::TunnelTimeout => 102,
            Code::TunnelFailed => 103,
            Code::Degraded => 104,
            Code::Internal => 999,
        }
    }
}

impl TryFrom<u32> for Code {
    type Error = String;
    fn try_from(n: u32) -> Result<Self, String> {
        Ok(match n {
            1 => Code::IncompatibleVersion,
            2 => Code::UnsupportedField,
            3 => Code::UnknownContainer,
            4 => Code::InvalidEnvironment,
            5 => Code::Io,
            6 => Code::Decode,
            7 => Code::InvalidConfig,
            11 => Code::TryAgainLater,
            50 => Code::NotAvailable,
            51 => Code::LimitedConnectivity,
            100 => Code::Unauthorized,
            101 => Code::Exhausted,
            102 => Code::TunnelTimeout,
            103 => Code::TunnelFailed,
            104 => Code::Degraded,
            999 => Code::Internal,
            n => return Err(format!("unknown CNI error code {n}")),
        })
    }
}

/// A CNI error: what the plugin prints on stdout when an operation fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{msg}{}", if details.is_empty() { String::new() } else { format!(": {details}") })]
pub struct CniError {
    /// The error code.
    pub code: Code,
    /// A short message.
    pub msg: String,
    /// More detail, never a credential.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub details: String,
}

impl CniError {
    /// An error with `code` and `msg`.
    pub fn new(code: Code, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
            details: String::new(),
        }
    }

    /// Adds detail.
    #[must_use]
    pub fn with_details(mut self, details: impl fmt::Display) -> Self {
        self.details = details.to_string();
        self
    }

    /// The JSON the plugin prints, with the configuration's CNI version.
    pub fn to_json(&self, cni_version: &str) -> Value {
        let mut v = serde_json::json!({
            "cniVersion": cni_version,
            "code": u32::from(self.code),
            "msg": self.msg,
        });
        if !self.details.is_empty() {
            v["details"] = Value::String(self.details.clone());
        }
        v
    }
}

/// The CNI operation the runtime asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Command {
    /// Attach the container to the network.
    Add,
    /// Detach it.
    Del,
    /// Verify the attachment.
    Check,
    /// Report whether new attachments can be added.
    Status,
    /// Remove attachments the runtime no longer knows.
    Gc,
    /// Report supported versions.
    Version,
}

impl Command {
    /// Parses `CNI_COMMAND`.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "ADD" => Command::Add,
            "DEL" => Command::Del,
            "CHECK" => Command::Check,
            "STATUS" => Command::Status,
            "GC" => Command::Gc,
            "VERSION" => Command::Version,
            _ => return None,
        })
    }

    /// Whether this operation needs CNI 1.1.
    pub fn needs_1_1(self) -> bool {
        matches!(self, Command::Status | Command::Gc)
    }
}

impl fmt::Display for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Command::Add => "ADD",
            Command::Del => "DEL",
            Command::Check => "CHECK",
            Command::Status => "STATUS",
            Command::Gc => "GC",
            Command::Version => "VERSION",
        };
        f.write_str(s)
    }
}

/// One attachment the runtime still considers valid, from a GC request.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ValidAttachment {
    /// The container ID.
    #[serde(rename = "containerID")]
    pub container_id: String,
    /// The interface name.
    pub ifname: String,
}

/// connect-cni's network configuration, as the runtime passes it on stdin.
///
/// It names an administrator-owned profile and nothing secret: credentials,
/// endpoints and route policy all live in the profile on the node.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetConf {
    /// The configuration's CNI version.
    pub cni_version: String,
    /// The network name, unique on the node.
    pub name: String,
    /// The plugin type: `connect-cni`.
    #[serde(rename = "type")]
    pub plugin_type: String,
    /// The profile to attach through. Required for ADD.
    #[serde(default)]
    pub profile: Option<String>,
    /// The daemon's socket, when not the default.
    #[serde(default)]
    pub socket: Option<String>,
    /// How long the plugin waits for the daemon, in seconds.
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
    /// The previous result, for CHECK and DEL.
    #[serde(default)]
    pub prev_result: Option<Value>,
    /// GC: the attachments the runtime still holds.
    #[serde(default, rename = "cni.dev/valid-attachments")]
    pub valid_attachments: Option<Vec<ValidAttachment>>,
    /// Fields connect-cni does not interpret, kept for diagnostics.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
}

/// Fields that would put a secret in pod-visible configuration. They are
/// refused, so a grant can never be supplied that way by mistake.
const FORBIDDEN_FIELDS: &[&str] = &["credential", "credentials", "grant", "token", "bearer"];

impl NetConf {
    /// Parses and checks a configuration.
    pub fn parse(bytes: &[u8]) -> Result<NetConf, CniError> {
        let conf: NetConf = serde_json::from_slice(bytes).map_err(|e| {
            CniError::new(Code::Decode, "network configuration is not valid JSON")
                .with_details(format!("line {}, column {}", e.line(), e.column()))
        })?;
        if conf.name.is_empty() {
            return Err(CniError::new(
                Code::InvalidConfig,
                "network configuration has no name",
            ));
        }
        if let Some(f) = conf
            .other
            .keys()
            .find(|k| FORBIDDEN_FIELDS.contains(&k.to_ascii_lowercase().as_str()))
        {
            return Err(CniError::new(
                Code::UnsupportedField,
                format!("field {f:?} is not allowed: credentials belong in a node profile"),
            ));
        }
        Ok(conf)
    }

    /// Checks that the configuration's version is one connect-cni speaks and
    /// that `cmd` exists in it.
    pub fn check_version(&self, cmd: Command) -> Result<(), CniError> {
        if !SUPPORTED_VERSIONS.contains(&self.cni_version.as_str()) {
            return Err(CniError::new(
                Code::IncompatibleVersion,
                format!("CNI version {} is not supported", self.cni_version),
            )
            .with_details(format!("supported: {}", SUPPORTED_VERSIONS.join(", "))));
        }
        if cmd.needs_1_1() && self.cni_version != "1.1.0" {
            return Err(CniError::new(
                Code::IncompatibleVersion,
                format!("{cmd} needs CNI 1.1.0, not {}", self.cni_version),
            ));
        }
        Ok(())
    }
}

/// Parses `CNI_ARGS`: `KEY=value` pairs separated by `;`.
pub fn parse_args(s: &str) -> Result<BTreeMap<String, String>, CniError> {
    let mut out = BTreeMap::new();
    for pair in s.split(';').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').ok_or_else(|| {
            CniError::new(Code::InvalidEnvironment, "CNI_ARGS is malformed")
                .with_details(format!("{pair:?} has no '='"))
        })?;
        out.insert(k.to_owned(), v.to_owned());
    }
    Ok(out)
}

/// Checks an interface name the runtime asked for.
pub fn valid_ifname(name: &str) -> bool {
    !(name.is_empty()
        || name.len() > 15
        || name == "."
        || name == ".."
        || name == "all"
        || name == "default"
        || name == "lo"
        || name
            .chars()
            .any(|c| c == '/' || c == ':' || c.is_whitespace() || c.is_control()))
}

/// An interface in a result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    /// Its name.
    pub name: String,
    /// Its hardware address, if it has one. A TUN has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// Its MTU.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    /// The sandbox path, for an interface inside the container.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
}

/// An IP configuration in a result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpConfig {
    /// The address with its prefix length.
    pub address: Ipv6Net,
    /// The index into `interfaces`.
    pub interface: usize,
    /// The gateway, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<Ipv6Addr>,
}

/// A route in a result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    /// The destination.
    pub dst: Ipv6Net,
    /// The next hop, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gw: Option<Ipv6Addr>,
}

/// A CNI 1.x result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CniResult {
    /// The result's CNI version.
    pub cni_version: String,
    /// The interfaces the plugin created.
    pub interfaces: Vec<Interface>,
    /// Their addresses.
    pub ips: Vec<IpConfig>,
    /// The routes the plugin installed.
    #[serde(default)]
    pub routes: Vec<Route>,
    /// DNS settings; connect-cni sets none, so this is an empty object.
    #[serde(default, deserialize_with = "null_as_default")]
    pub dns: Dns,
}

/// DNS settings in a result. Every field is optional, and an empty value
/// serializes as `{}`, the shape the specification gives the `dns` key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dns {
    /// Name servers, in priority order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nameservers: Vec<String>,
    /// The local domain for short names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Search domains, in priority order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub search: Vec<String>,
    /// Resolver options.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
}

/// Reads `null` as the default value, so results journaled before `dns`
/// became an object still load.
fn null_as_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// Formats a hardware address the way CNI results carry it:
/// lowercase hex octets separated by colons.
pub fn format_mac(octets: &[u8]) -> String {
    octets
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

impl CniResult {
    /// The same result, labeled with another 1.x version. Results have the
    /// same shape in 1.0 and 1.1.
    pub fn with_version(&self, version: &str) -> CniResult {
        CniResult {
            cni_version: version.to_owned(),
            ..self.clone()
        }
    }

    /// Whether `prev` (a runtime's cached result) describes this result: the
    /// same interfaces in the sandbox, addresses and routes.
    pub fn matches(&self, prev: &Value) -> bool {
        let Ok(prev) = serde_json::from_value::<CniResult>(prev.clone()) else {
            return false;
        };
        let ours: Vec<_> = self
            .interfaces
            .iter()
            .filter(|i| i.sandbox.is_some())
            .map(|i| &i.name)
            .collect();
        let theirs: Vec<_> = prev
            .interfaces
            .iter()
            .filter(|i| i.sandbox.is_some())
            .map(|i| &i.name)
            .collect();
        let addrs = |r: &CniResult| {
            let mut v: Vec<Ipv6Net> = r.ips.iter().map(|i| i.address).collect();
            v.sort();
            v
        };
        let routes = |r: &CniResult| {
            let mut v: Vec<(Ipv6Net, Option<Ipv6Addr>)> =
                r.routes.iter().map(|x| (x.dst, x.gw)).collect();
            v.sort();
            v
        };
        ours == theirs && addrs(self) == addrs(&prev) && routes(self) == routes(&prev)
    }
}

/// The VERSION answer. `stdin` is the runtime's request, which names the
/// CNI version it speaks in `cniVersion`. The answer echoes that version when
/// connect-cni supports it, and otherwise reports [`CNI_VERSION`].
pub fn version_json(stdin: &[u8]) -> Value {
    let requested = serde_json::from_slice::<Value>(stdin).ok().and_then(|v| {
        v.get("cniVersion")
            .and_then(Value::as_str)
            .map(str::to_owned)
    });
    version_answer(requested.as_deref())
}

/// The VERSION answer for a runtime that asked with `requested`.
pub fn version_answer(requested: Option<&str>) -> Value {
    let version = requested
        .filter(|v| SUPPORTED_VERSIONS.contains(v))
        .unwrap_or(CNI_VERSION);
    serde_json::json!({
        "cniVersion": version,
        "supportedVersions": SUPPORTED_VERSIONS,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_multus_configuration() {
        let conf = NetConf::parse(
            br#"{"cniVersion":"1.0.0","name":"vpc-a","type":"connect-cni","profile":"shared","ipam":{}}"#,
        )
        .unwrap();
        assert_eq!(conf.profile.as_deref(), Some("shared"));
        conf.check_version(Command::Add).unwrap();
        assert_eq!(
            conf.check_version(Command::Status).unwrap_err().code,
            Code::IncompatibleVersion
        );
    }

    #[test]
    fn refuses_credentials_in_pod_visible_configuration() {
        let err = NetConf::parse(
            br#"{"cniVersion":"1.1.0","name":"n","type":"connect-cni","Credential":"secret"}"#,
        )
        .unwrap_err();
        assert_eq!(err.code, Code::UnsupportedField);
        assert!(!err.to_string().contains("secret"));
    }

    #[test]
    fn refuses_old_versions() {
        let conf =
            NetConf::parse(br#"{"cniVersion":"0.4.0","name":"n","type":"connect-cni"}"#).unwrap();
        assert_eq!(
            conf.check_version(Command::Add).unwrap_err().code,
            Code::IncompatibleVersion
        );
    }

    #[test]
    fn parses_cni_args() {
        let a = parse_args("IgnoreUnknown=1;K8S_POD_NAMESPACE=team-a;K8S_POD_NAME=p").unwrap();
        assert_eq!(a["K8S_POD_NAMESPACE"], "team-a");
        assert!(parse_args("broken").is_err());
        assert!(parse_args("").unwrap().is_empty());
    }

    #[test]
    fn error_json_has_the_spec_shape() {
        let v = CniError::new(Code::Exhausted, "no connector left")
            .with_details("profile p")
            .to_json("1.1.0");
        assert_eq!(v["code"], 101);
        assert_eq!(v["details"], "profile p");
    }

    #[test]
    fn result_matching_ignores_order_and_host_interfaces() {
        let r = CniResult {
            cni_version: "1.1.0".into(),
            interfaces: vec![Interface {
                name: "net1".into(),
                mac: None,
                mtu: Some(1280),
                sandbox: Some("/var/run/netns/x".into()),
            }],
            ips: vec![IpConfig {
                address: "2001:db8:1::2/128".parse().unwrap(),
                interface: 0,
                gateway: None,
            }],
            routes: vec![
                Route {
                    dst: "2001:db8:ff::/48".parse().unwrap(),
                    gw: None,
                },
                Route {
                    dst: "2001:db8:fe::/48".parse().unwrap(),
                    gw: None,
                },
            ],
            dns: Dns::default(),
        };
        let mut prev = serde_json::to_value(r.with_version("1.0.0")).unwrap();
        prev["routes"].as_array_mut().unwrap().reverse();
        assert!(r.matches(&prev));
        prev["ips"][0]["address"] = "2001:db8:1::3/128".into();
        assert!(!r.matches(&prev));
    }

    #[test]
    fn ifnames() {
        assert!(valid_ifname("net1"));
        assert!(!valid_ifname("lo"));
        assert!(!valid_ifname("a/b"));
        assert!(!valid_ifname("sixteen-chars-xx"));
    }
}
