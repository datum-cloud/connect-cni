// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! One Datum Connect SDK client and the TUN it forwards for.
//!
//! The SDK owns transport, credential refetches, fallback and reconnect
//! backoff. This wrapper only starts a client on a TUN descriptor, waits for
//! it to come up within a deadline, and stops and joins it. Events are
//! subscribed before the run starts, so none is missed.

use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use datum_connect::credential::GrantSource;
use datum_connect::masque::{self, TransportMode};
use datum_connect::{Client, Config, Device, Events, Network, State};
use tokio::task::JoinHandle;

use crate::cni::{CniError, Code};
use crate::profile::{Profile, Transport};

/// Overrides a connector's endpoint. Only tests set one, to point each
/// connector at its own test provider.
#[derive(Debug, Clone, Default)]
pub struct EndpointOverride {
    /// The authority to use instead of the profile's.
    pub authority: Option<String>,
    /// Where to connect instead of the profile's address.
    pub address: Option<String>,
    /// The CA PEM to trust instead of the profile's.
    pub root_ca_pem: Option<Vec<u8>>,
}

/// Picks an override for a profile and connector.
pub type EndpointResolver =
    Arc<dyn Fn(&str, &str) -> Option<EndpointOverride> + Send + Sync + 'static>;

/// A running client.
pub struct Sdk {
    client: Client,
    task: JoinHandle<Result<(), datum_connect::Error>>,
    /// The daemon's own descriptor on the TUN; the SDK holds a duplicate.
    _tun: OwnedFd,
}

impl std::fmt::Debug for Sdk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sdk")
            .field("state", &self.client.state())
            .finish()
    }
}

fn masque_config(
    profile: &Profile,
    over: Option<EndpointOverride>,
) -> Result<masque::Config, CniError> {
    let over = over.unwrap_or_default();
    let ep = &profile.endpoint;
    let mut c = masque::Config::new(
        over.authority.unwrap_or_else(|| ep.authority.clone()),
        profile.vpc.clone(),
    );
    if let Some(a) = over.address.as_ref().or(ep.address.as_ref()) {
        c = c.with_endpoint(a.clone());
    }
    if let Some(s) = &ep.server_name {
        c = c.with_server_name(s.clone());
    }
    let pem = match (over.root_ca_pem, &ep.root_ca_file) {
        (Some(p), _) => Some(p),
        (None, Some(f)) => Some(std::fs::read(f).map_err(|e| {
            CniError::new(
                Code::InvalidConfig,
                format!("profile {:?}: read rootCaFile", profile.name),
            )
            .with_details(e)
        })?),
        (None, None) => None,
    };
    if let Some(p) = pem {
        c = c.with_root_cas_pem(p);
    }
    c = c.with_transport(match ep.transport {
        Transport::Auto => TransportMode::Auto,
        Transport::H3 => TransportMode::H3,
        Transport::H2 => TransportMode::H2,
    });
    Ok(c)
}

/// Whether a client in `state` forwards: up or on a fallback path.
pub fn forwards(state: State) -> bool {
    matches!(state, State::Up | State::Fallback)
}

fn sdk_err(what: &str, e: datum_connect::Error) -> CniError {
    CniError::new(Code::Internal, format!("SDK: {what}")).with_details(e)
}

impl Sdk {
    /// Starts a client for `profile` with the grant at `grant`, forwarding
    /// for the TUN open on `tun`. Returns it with its event subscription.
    pub fn start(
        profile: &Profile,
        grant: &Path,
        tun: OwnedFd,
        over: Option<EndpointOverride>,
    ) -> Result<(Sdk, Events), CniError> {
        let config = Config::new(
            masque_config(profile, over)?,
            Arc::new(GrantSource::file(grant)),
        );
        let client = Client::new(config).map_err(|e| {
            CniError::new(
                Code::InvalidConfig,
                format!(
                    "profile {:?} is not a valid SDK configuration",
                    profile.name
                ),
            )
            .with_details(e)
        })?;
        let events = client.events();
        let device = Device::from_fd(tun.as_fd()).map_err(|e| sdk_err("use the TUN", e))?;
        let run = client
            .try_run(device)
            .map_err(|e| sdk_err("start the client", e))?;
        let task = tokio::spawn(run);
        Ok((
            Sdk {
                client,
                task,
                _tun: tun,
            },
            events,
        ))
    }

    /// The client.
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// Whether the client forwards: up or on a fallback path.
    pub fn forwarding(&self) -> bool {
        forwards(self.client.state())
    }

    /// Waits up to `deadline` for the client to forward, and returns its
    /// network.
    pub async fn wait_up(
        &self,
        events: &mut Events,
        deadline: Duration,
    ) -> Result<Network, CniError> {
        let wait = async {
            loop {
                // The snapshot covers an event sent before this wait began.
                if self.forwarding()
                    && let Some(n) = self.client.network()
                {
                    return Ok(n);
                }
                let state = self.client.state();
                if state.is_terminal() {
                    return Err(CniError::new(
                        Code::TunnelFailed,
                        format!("tunnel ended: {state}"),
                    ));
                }
                match events.recv().await {
                    Some(e) if matches!(e.state, State::Up | State::Fallback) => {
                        if let Some(n) = e.network {
                            return Ok(n);
                        }
                    }
                    Some(e) if e.state.is_terminal() => {
                        return Err(CniError::new(
                            Code::TunnelFailed,
                            format!("tunnel ended: {}", e.state),
                        )
                        .with_details(e.error.map(|e| e.to_string()).unwrap_or_default()));
                    }
                    Some(_) => {}
                    None => {
                        return Err(CniError::new(Code::Internal, "SDK client went away"));
                    }
                }
            }
        };
        match tokio::time::timeout(deadline, wait).await {
            Ok(r) => r,
            Err(_) => {
                let last = self.client.state();
                Err(CniError::new(
                    Code::TunnelTimeout,
                    format!("tunnel did not come up within {}s", deadline.as_secs()),
                )
                .with_details(format!("last state {last}")))
            }
        }
    }

    /// Stops the client and waits for its run to end, up to 5 seconds.
    pub async fn stop(self) {
        self.client.stop();
        let mut task = self.task;
        if tokio::time::timeout(Duration::from_secs(5), &mut task)
            .await
            .is_err()
        {
            task.abort();
            let _ = task.await;
        }
    }
}
