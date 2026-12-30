// SPDX-FileCopyrightText: 2025-2026 TII (SSRC) and the Ghaf contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use givc_common::pb;
use serde::Deserialize;
use tonic::{Request, Response, Status};

pub use pb::hwid::hwid_service_server::HwidServiceServer;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct HwidConfig {
    #[serde(rename = "enable", default)]
    pub enabled: bool,
    pub interface: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HwIdServer {
    iface: Option<String>,
}

impl HwIdServer {
    pub(crate) fn server(config: HwidConfig) -> Option<HwidServiceServer<Self>> {
        config
            .enabled
            .then(|| HwidServiceServer::new(Self::new(config)))
    }

    #[must_use]
    pub fn new(config: HwidConfig) -> Self {
        Self {
            iface: config.interface.filter(|iface| !iface.is_empty()),
        }
    }

    /// # Errors
    /// Fails if the interface does not exist, is down, or cannot read its MAC address.
    pub fn get_identifier(&self) -> Result<String> {
        let iface = select_interface(self.iface.as_deref())?;

        let operstate = read_trimmed(iface.join("operstate"))?;
        if operstate != "up" {
            bail!("interface is down, could report unreliable information")
        }

        let hwaddr = read_trimmed(iface.join("address"))?;
        Ok(hwaddr)
    }
}

#[tonic::async_trait]
impl pb::hwid::hwid_service_server::HwidService for HwIdServer {
    async fn get_hw_id(
        &self,
        _request: Request<pb::hwid::HwIdRequest>,
    ) -> Result<Response<pb::hwid::HwIdResponse>, Status> {
        let identifier = self
            .get_identifier()
            .map_err(|err| Status::internal(format!("cannot get hardware id: {err}")))?;
        Ok(Response::new(pb::hwid::HwIdResponse { identifier }))
    }
}

fn select_interface(iface: Option<&str>) -> Result<PathBuf> {
    select_interface_from("/sys/class/net", iface)
}

fn select_interface_from(net_path: &str, iface: Option<&str>) -> Result<PathBuf> {
    if let Some(iface) = iface {
        return Ok(Path::new(net_path).join(iface));
    }

    for prefix in ["wl", "en"] {
        if let Some(found) = find_interface_at(net_path, prefix)? {
            return Ok(found);
        }
    }

    bail!("could not find wireless or ethernet device")
}

fn find_interface_at(net_path: &str, prefix: &str) -> Result<Option<PathBuf>> {
    let entries = fs::read_dir(net_path).context("error querying network device name")?;
    for entry in entries {
        let entry = entry.context("error querying network device name")?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };

        if name.starts_with(prefix) {
            return Ok(Some(Path::new(net_path).join(name)));
        }
    }
    Ok(None)
}

fn read_trimmed(path: impl AsRef<Path>) -> Result<String> {
    Ok(fs::read_to_string(path)?.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefer_explicit_iface() {
        assert_eq!(
            select_interface(Some("eth0")).unwrap(),
            Path::new("/sys/class/net/eth0")
        );
    }

    #[test]
    fn automatic_interface_is_not_selected_at_construction() {
        let server = HwIdServer::new(HwidConfig::default());

        assert!(server.iface.is_none());
    }

    #[test]
    fn absent_nic_returns_descriptive_error() {
        let empty_net = std::env::temp_dir().join(format!("givc-no-nic-{}", std::process::id()));
        let _ = fs::remove_dir_all(&empty_net);
        fs::create_dir(&empty_net).unwrap();
        let error = select_interface_from(empty_net.to_str().unwrap(), None)
            .unwrap_err()
            .to_string();
        fs::remove_dir_all(empty_net).unwrap();
        assert!(error.contains("could not find wireless or ethernet device"));
    }

    #[test]
    fn automatic_interface_can_appear_after_initial_lookup_failure() {
        let net = std::env::temp_dir().join(format!("givc-late-nic-{}", std::process::id()));
        let _ = fs::remove_dir_all(&net);
        fs::create_dir(&net).unwrap();

        assert!(select_interface_from(net.to_str().unwrap(), None).is_err());

        let dir = net.join("en-test");
        fs::create_dir(&dir).unwrap();
        assert_eq!(
            select_interface_from(net.to_str().unwrap(), None).unwrap(),
            dir,
        );

        fs::remove_dir_all(net).unwrap();
    }
}
