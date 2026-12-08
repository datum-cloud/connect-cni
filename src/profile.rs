// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Network profiles: administrator-owned definitions of how workloads on this
//! node reach a VPC.
//!
//! A profile lives in the daemon's profile directory as `<name>.json`. It is
//! never visible to a workload: a network configuration only names it. Its
//! revision is a digest of its content, so an edit makes a new revision, and
//! attachments keep the revision they were created with until they are
//! deleted.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ipnet::Ipv6Net;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cni::{CniError, Code};

/// Who owns the tunnel a profile's attachments use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Each attachment owns a dedicated connector and tunnel.
    Attachment,
    /// One tunnel per node and profile, shared by its attachments.
    Node,
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Mode::Attachment => "attachment",
            Mode::Node => "node",
        })
    }
}

/// Which HTTP versions the SDK may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    /// HTTP/3 with HTTP/2 fallback.
    #[default]
    Auto,
    /// HTTP/3 only.
    H3,
    /// HTTP/2 only.
    H2,
}

/// Where the provider is and how to trust it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Endpoint {
    /// The provider's authority, `host` or `host:port`.
    pub authority: String,
    /// Where to connect, `host:port`, when it differs from the authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// The TLS server name, when it differs from the authority's host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// A PEM file of CA certificates that verify the provider, instead of
    /// the system trust store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_ca_file: Option<PathBuf>,
    /// Which HTTP versions to use.
    #[serde(default)]
    pub transport: Transport,
}

/// Where the profile's connector grants come from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Connectors {
    /// A directory of grant files, one per pre-provisioned connector,
    /// exclusive to this node and this profile. `${NODE_NAME}` is replaced
    /// with the daemon's node name.
    pub pool_dir: PathBuf,
}

/// Which destinations the profile lets attachments reach.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoutePolicy {
    /// Destinations the profile permits. Only the parts the provider also
    /// advertises are installed. Empty installs no routes.
    #[serde(default)]
    pub permitted: Vec<Ipv6Net>,
    /// Destinations never routed into the tunnel, such as the cluster's pod
    /// and service ranges.
    #[serde(default)]
    pub excluded: Vec<Ipv6Net>,
    /// Whether a default route (`::/0`) may be installed. Without it an
    /// advertisement of `::/0` never replaces the workload's primary route.
    #[serde(default)]
    pub default_route: bool,
}

/// Which workloads may select the profile.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Authorization {
    /// Kubernetes namespaces whose pods may use the profile, from the
    /// runtime's `K8S_POD_NAMESPACE`. `*` allows any caller, including one
    /// that sends no namespace.
    #[serde(default)]
    pub namespaces: Vec<String>,
    /// CNI network names that may select the profile. Empty allows any.
    #[serde(default)]
    pub networks: Vec<String>,
}

/// Whether node-mode members may reach one another directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LocalForwarding {
    /// Packets between members are dropped in the routing namespace.
    #[default]
    Deny,
    /// Members reach one another through the routing namespace, without
    /// entering the tunnel.
    Allow,
}

/// A network profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Profile {
    /// The profile's identity. Matches its file name.
    pub name: String,
    /// Who owns the tunnel.
    pub mode: Mode,
    /// The VPC, as `namespace/name`.
    pub vpc: String,
    /// The provider.
    pub endpoint: Endpoint,
    /// The connector grants.
    pub connectors: Connectors,
    /// The route policy.
    #[serde(default)]
    pub routes: RoutePolicy,
    /// Who may select it.
    pub authorization: Authorization,
    /// Node mode: whether members may reach one another.
    #[serde(default)]
    pub local_forwarding: LocalForwarding,
    /// How long ADD waits for the tunnel to come up.
    #[serde(default = "default_startup")]
    pub startup_timeout_seconds: u64,
    /// Node mode: the most members one tunnel takes.
    #[serde(default = "default_max_members")]
    pub max_members: u32,
}

fn default_startup() -> u64 {
    20
}

fn default_max_members() -> u32 {
    256
}

impl Profile {
    /// Parses and validates a profile.
    pub fn parse(text: &str) -> Result<Profile, String> {
        let p: Profile =
            serde_json::from_str(text).map_err(|e| format!("not a valid profile: {e}"))?;
        p.validate()?;
        Ok(p)
    }

    /// Checks the profile's fields.
    pub fn validate(&self) -> Result<(), String> {
        if !valid_name(&self.name) {
            return Err(format!(
                "name {:?} must be 1-48 lowercase letters, digits or '-'",
                self.name
            ));
        }
        match self.vpc.split_once('/') {
            Some((ns, name)) if !ns.is_empty() && !name.is_empty() && !name.contains('/') => {}
            _ => return Err(format!("vpc {:?} must be namespace/name", self.vpc)),
        }
        if self.endpoint.authority.trim().is_empty() {
            return Err("endpoint.authority is required".into());
        }
        if !self.connectors.pool_dir.is_absolute() {
            return Err("connectors.poolDir must be an absolute path".into());
        }
        if let Some(ca) = &self.endpoint.root_ca_file
            && !ca.is_absolute()
        {
            return Err("endpoint.rootCaFile must be an absolute path".into());
        }
        let default = Ipv6Net::default();
        if self.routes.default_route && !self.routes.permitted.contains(&default) {
            return Err("routes.defaultRoute needs ::/0 in routes.permitted".into());
        }
        for r in self.routes.permitted.iter().chain(&self.routes.excluded) {
            if r.trunc() != *r {
                return Err(format!("route {r} has host bits set"));
            }
        }
        if self.authorization.namespaces.is_empty() {
            return Err(
                "authorization.namespaces must list namespaces, or \"*\" for any caller".into(),
            );
        }
        if self.mode == Mode::Attachment && self.local_forwarding == LocalForwarding::Allow {
            return Err("localForwarding applies to node mode only".into());
        }
        if !(1..=300).contains(&self.startup_timeout_seconds) {
            return Err("startupTimeoutSeconds must be 1-300".into());
        }
        if !(1..=65536).contains(&self.max_members) {
            return Err("maxMembers must be 1-65536".into());
        }
        Ok(())
    }

    /// The revision: a digest of the profile's content.
    pub fn revision(&self) -> String {
        let canonical = serde_json::to_vec(self).unwrap_or_default();
        hex(&Sha256::digest(&canonical))[..16].to_owned()
    }

    /// How long ADD waits for the tunnel.
    pub fn startup_timeout(&self) -> Duration {
        Duration::from_secs(self.startup_timeout_seconds)
    }

    /// The pool directory for `node`.
    pub fn pool_dir(&self, node: &str) -> PathBuf {
        PathBuf::from(
            self.connectors
                .pool_dir
                .to_string_lossy()
                .replace("${NODE_NAME}", node),
        )
    }

    /// Whether a caller may select this profile: the network name and the
    /// pod namespace from `CNI_ARGS`.
    pub fn authorize(
        &self,
        network: &str,
        args: &BTreeMap<String, String>,
    ) -> Result<(), CniError> {
        let a = &self.authorization;
        if !a.networks.is_empty() && !a.networks.iter().any(|n| n == network) {
            return Err(CniError::new(
                Code::Unauthorized,
                format!("network {network:?} may not use profile {:?}", self.name),
            ));
        }
        if a.namespaces.iter().any(|n| n == "*") {
            return Ok(());
        }
        match args.get("K8S_POD_NAMESPACE") {
            Some(ns) if a.namespaces.iter().any(|n| n == ns) => Ok(()),
            Some(ns) => Err(CniError::new(
                Code::Unauthorized,
                format!("namespace {ns:?} may not use profile {:?}", self.name),
            )),
            None => Err(CniError::new(
                Code::Unauthorized,
                format!(
                    "profile {:?} needs the caller's K8S_POD_NAMESPACE",
                    self.name
                ),
            )),
        }
    }
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 48
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !s.starts_with('-')
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The profiles found in a directory, and the files that failed.
#[derive(Debug, Default)]
pub struct ProfileSet {
    /// Valid profiles by name.
    pub profiles: BTreeMap<String, Profile>,
    /// Files that failed, with why. Their names can't be selected.
    pub invalid: BTreeMap<String, String>,
}

impl ProfileSet {
    /// Loads every `*.json` file in `dir`. A profile whose name differs from
    /// its file, or whose pool another profile also names, is invalid: two
    /// profiles never share connectors.
    pub fn load(dir: &Path, node: &str) -> std::io::Result<ProfileSet> {
        let mut set = ProfileSet::default();
        let mut entries: Vec<_> = std::fs::read_dir(dir)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect();
        entries.sort();
        let mut pools: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();
        for path in entries {
            let stem = path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let parsed = std::fs::read_to_string(&path)
                .map_err(|e| e.to_string())
                .and_then(|t| Profile::parse(&t));
            match parsed {
                Ok(p) if p.name != stem => {
                    set.invalid
                        .insert(stem, format!("name {:?} differs from its file", p.name));
                }
                Ok(p) => {
                    pools
                        .entry(p.pool_dir(node))
                        .or_default()
                        .push(p.name.clone());
                    set.profiles.insert(p.name.clone(), p);
                }
                Err(e) => {
                    set.invalid.insert(stem, e);
                }
            }
        }
        for (pool, names) in pools {
            if names.len() > 1 {
                for n in &names {
                    set.profiles.remove(n);
                    set.invalid.insert(
                        n.clone(),
                        format!(
                            "connector pool {} is also named by {}",
                            pool.display(),
                            names
                                .iter()
                                .filter(|m| *m != n)
                                .cloned()
                                .collect::<BTreeSet<_>>()
                                .into_iter()
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    );
                }
            }
        }
        Ok(set)
    }

    /// The profile named `name`, or why it can't be used.
    pub fn get(&self, name: &str) -> Result<&Profile, CniError> {
        if let Some(p) = self.profiles.get(name) {
            return Ok(p);
        }
        if let Some(why) = self.invalid.get(name) {
            return Err(
                CniError::new(Code::InvalidConfig, format!("profile {name:?} is invalid"))
                    .with_details(why),
            );
        }
        Err(CniError::new(
            Code::InvalidConfig,
            format!("no profile {name:?} on this node"),
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn example(name: &str, mode: Mode) -> Profile {
        Profile {
            name: name.into(),
            mode,
            vpc: "tenant/vpc-a".into(),
            endpoint: Endpoint {
                authority: "masque.example.net".into(),
                address: None,
                server_name: None,
                root_ca_file: None,
                transport: Transport::Auto,
            },
            connectors: Connectors {
                pool_dir: format!("/etc/connect-cni/connectors/{name}").into(),
            },
            routes: RoutePolicy {
                permitted: vec!["2001:db8:ff::/48".parse().unwrap()],
                excluded: vec![],
                default_route: false,
            },
            authorization: Authorization {
                namespaces: vec!["team-a".into()],
                networks: vec![],
            },
            local_forwarding: LocalForwarding::Deny,
            startup_timeout_seconds: 20,
            max_members: 256,
        }
    }

    fn args(ns: &str) -> BTreeMap<String, String> {
        BTreeMap::from([("K8S_POD_NAMESPACE".to_owned(), ns.to_owned())])
    }

    #[test]
    fn example_profiles_parse() {
        for f in [
            "deploy/profiles/vpc-a-shared.json",
            "deploy/profiles/vpc-a-dedicated.json",
        ] {
            let text = std::fs::read_to_string(f).unwrap();
            Profile::parse(&text).unwrap_or_else(|e| panic!("{f}: {e}"));
        }
    }

    #[test]
    fn invalid_profiles_are_refused() {
        let ok = example("p", Mode::Node);
        ok.validate().unwrap();
        type Change = Box<dyn Fn(&mut Profile)>;
        let cases: Vec<(&str, Change)> = vec![
            ("name", Box::new(|p| p.name = "Bad_Name".into())),
            ("vpc", Box::new(|p| p.vpc = "novpc".into())),
            ("authority", Box::new(|p| p.endpoint.authority = " ".into())),
            ("pool", Box::new(|p| p.connectors.pool_dir = "rel".into())),
            ("default", Box::new(|p| p.routes.default_route = true)),
            (
                "host bits",
                Box::new(|p| p.routes.permitted = vec!["2001:db8::1/64".parse().unwrap()]),
            ),
            ("authz", Box::new(|p| p.authorization.namespaces.clear())),
            ("timeout", Box::new(|p| p.startup_timeout_seconds = 0)),
            ("members", Box::new(|p| p.max_members = 0)),
            (
                "local fwd",
                Box::new(|p| {
                    p.mode = Mode::Attachment;
                    p.local_forwarding = LocalForwarding::Allow;
                }),
            ),
        ];
        for (what, change) in cases {
            let mut p = ok.clone();
            change(&mut p);
            assert!(p.validate().is_err(), "{what} should be refused");
        }
        assert!(Profile::parse(r#"{"name":"x","unknown":1}"#).is_err());
    }

    #[test]
    fn authorization() {
        let mut p = example("p", Mode::Node);
        p.authorize("net", &args("team-a")).unwrap();
        assert_eq!(
            p.authorize("net", &args("team-b")).unwrap_err().code,
            Code::Unauthorized
        );
        assert!(p.authorize("net", &BTreeMap::new()).is_err());
        p.authorization.networks = vec!["vpc-a".into()];
        assert!(p.authorize("other", &args("team-a")).is_err());
        p.authorize("vpc-a", &args("team-a")).unwrap();
        p.authorization.namespaces = vec!["*".into()];
        p.authorize("vpc-a", &BTreeMap::new()).unwrap();
    }

    #[test]
    fn an_edit_changes_the_revision() {
        let a = example("p", Mode::Node);
        let mut b = a.clone();
        assert_eq!(a.revision(), b.revision());
        b.routes.permitted.push("2001:db8:fe::/48".parse().unwrap());
        assert_ne!(a.revision(), b.revision());
    }

    #[test]
    fn loading_refuses_shared_pools_and_misnamed_files() {
        let dir = tempfile::tempdir().unwrap();
        let write = |file: &str, p: &Profile| {
            std::fs::write(dir.path().join(file), serde_json::to_string(p).unwrap()).unwrap();
        };
        let a = example("a", Mode::Node);
        let mut b = example("b", Mode::Attachment);
        b.connectors.pool_dir = a.connectors.pool_dir.clone();
        write("a.json", &a);
        write("b.json", &b);
        write("c.json", &example("not-c", Mode::Node));
        write("d.json", &example("d", Mode::Node));
        std::fs::write(dir.path().join("e.json"), "{").unwrap();
        let set = ProfileSet::load(dir.path(), "node-1").unwrap();
        assert_eq!(set.profiles.keys().collect::<Vec<_>>(), vec!["d"]);
        assert!(set.invalid["a"].contains("also named by b"));
        assert!(set.invalid["c"].contains("differs"));
        assert!(set.invalid.contains_key("e"));
        assert_eq!(set.get("a").unwrap_err().code, Code::InvalidConfig);
        assert_eq!(set.get("zzz").unwrap_err().code, Code::InvalidConfig);
    }

    #[test]
    fn node_name_in_pool_dir() {
        let mut p = example("p", Mode::Node);
        p.connectors.pool_dir = "/pools/${NODE_NAME}/p".into();
        assert_eq!(p.pool_dir("n1"), PathBuf::from("/pools/n1/p"));
    }
}
