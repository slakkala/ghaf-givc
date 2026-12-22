// SPDX-FileCopyrightText: 2025-2026 TII (SSRC) and the Ghaf contributors
// SPDX-License-Identifier: Apache-2.0

use std::{collections::HashMap, net::SocketAddr, path::Path, path::PathBuf, str::FromStr};

use anyhow::{Context, Result, bail};
use givc_client::endpoint::TlsConfig;
use givc_common::address::EndpointAddress;
use givc_common::types::{ServiceType, UnitType, VmType};
use serde::Deserialize;

use crate::hwid::HwidConfig;
use crate::notifier::NotifierConfig;
use crate::policyadmin::PolicyConfig;
use crate::update::UpdateConfig;

#[derive(Debug, Clone, Default)]
pub struct AgentConfig {
    pub identity: IdentityConfig,
    pub network: NetworkConfig,
    pub capabilities: CapabilitiesConfig,
    pub access_control: AccessControlConfig,
    pub units: HashMap<String, u32>,
    pub services: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct AgentConfigFile {
    identity: IdentityConfigFile,
    network: NetworkConfigFile,
    capabilities: CapabilitiesConfigFile,
    #[serde(default)]
    access_control: AccessControlConfig,
}

impl AgentConfig {
    /// # Errors
    /// Fails if the file cannot be read, parsed, or converted to runtime settings.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let data = std::fs::read(path.as_ref())
            .with_context(|| format!("failed to read config file {}", path.as_ref().display()))?;
        let config: AgentConfigFile = serde_json::from_slice(&data)
            .with_context(|| format!("failed to parse JSON config {}", path.as_ref().display()))?;
        config.try_into()
    }

    /// # Errors
    /// Fails if endpoint transport cannot be used for this runtime.
    pub fn listen_address(&self) -> Result<tokio_listener::ListenerAddress> {
        self.network.agent.transport.listen_address()
    }

    /// # Errors
    /// Fails if agent transport is not TCP or its address is invalid.
    pub fn listen_addr(&self) -> Result<SocketAddr> {
        self.network.agent.transport.listen_addr()
    }
}

impl TryFrom<AgentConfigFile> for AgentConfig {
    type Error = anyhow::Error;

    fn try_from(file: AgentConfigFile) -> Result<Self> {
        let AgentConfigFile {
            identity,
            mut network,
            capabilities,
            mut access_control,
        } = file;
        access_control.rules_file = non_empty_path(access_control.rules_file);
        access_control.validate()?;
        let CapabilitiesConfigFile {
            services: configured_services,
            vm_services,
            runtime: mut capabilities,
        } = capabilities;
        network.admin.transport.name = non_empty_string(network.admin.transport.name);
        network.agent.transport.name = non_empty_string(network.agent.transport.name);
        network.admin.transport.port = non_empty_string(network.admin.transport.port);
        network.agent.transport.port = non_empty_string(network.agent.transport.port);
        capabilities.hwid.interface = non_empty_string(capabilities.hwid.interface);
        capabilities.notifier.socket = non_empty_path(capabilities.notifier.socket);
        capabilities.policy.store_path = non_empty_path(capabilities.policy.store_path);
        if capabilities.notifier.enabled && capabilities.notifier.socket.is_none() {
            bail!("notifier is enabled, but socket is missing");
        }
        if capabilities.policy.enabled && capabilities.policy.store_path.is_none() {
            bail!("policy is enabled, but storePath is missing");
        }
        capabilities.update.signature_path = non_empty_path(capabilities.update.signature_path);
        capabilities.update.trusted_key = non_empty_path(capabilities.update.trusted_key);
        capabilities.update.uki_trusted_cert = non_empty_path(capabilities.update.uki_trusted_cert);
        capabilities.update.target = non_empty_string(capabilities.update.target);
        for event in &mut capabilities.event_proxy.events {
            event.transport.name = non_empty_string(event.transport.name.take());
            event.transport.port = non_empty_string(event.transport.port.take());
            event.device = non_empty_string(event.device.take());
            event.consumer.permitted_source =
                non_empty_string(event.consumer.permitted_source.take());
        }
        for socket in &mut capabilities.socket_proxy.sockets {
            socket.transport.name = non_empty_string(socket.transport.name.take());
            socket.transport.port = non_empty_string(socket.transport.port.take());
        }
        let service_name = format!("givc-{}.service", identity.name);
        let mut units: HashMap<_, _> = configured_services
            .into_iter()
            .map(|service| (service, identity.sub_type))
            .collect();

        if let Some(admin_vm) = vm_services.admin_vm.filter(|name| !name.is_empty()) {
            units.insert(
                admin_vm,
                u32::from(UnitType {
                    vm: VmType::AdmVM,
                    service: ServiceType::VM,
                }),
            );
        }

        units.extend(vm_services.sys_vms.into_iter().map(|vm| {
            (
                vm,
                u32::from(UnitType {
                    vm: VmType::SysVM,
                    service: ServiceType::VM,
                }),
            )
        }));

        units.extend(vm_services.app_vms.into_iter().map(|vm| {
            (
                vm,
                u32::from(UnitType {
                    vm: VmType::AppVM,
                    service: ServiceType::VM,
                }),
            )
        }));

        let tls_config = if network.tls.enable {
            Some(network.tls.into_tls_config()?)
        } else {
            None
        };
        let services = std::iter::once(service_name.clone())
            .chain(units.keys().cloned())
            .collect();
        Ok(Self {
            identity: IdentityConfig {
                r#type: identity.r#type,
                sub_type: identity.sub_type,
                parent: non_empty_string(identity.parent),
                name: identity.name,
                service_name,
            },
            network: NetworkConfig {
                admin: network.admin,
                agent: network.agent,
                tls_config,
            },
            capabilities,
            access_control,
            units,
            services,
        })
    }
}

fn non_empty_string(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.is_empty())
}

fn non_empty_path(value: Option<PathBuf>) -> Option<PathBuf> {
    value.filter(|value| !value.as_os_str().is_empty())
}

#[derive(Debug, Clone, Default)]
pub struct IdentityConfig {
    pub r#type: u32,
    pub sub_type: u32,
    pub parent: Option<String>,
    pub name: String,
    pub service_name: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct IdentityConfigFile {
    r#type: u32,
    sub_type: u32,
    parent: Option<String>,
    name: String,
}

#[derive(Debug, Clone, Default)]
pub struct NetworkConfig {
    pub admin: EndpointConfig,
    pub agent: EndpointConfig,
    pub tls_config: Option<TlsConfig>,
}

#[derive(Debug, Deserialize, Default)]
struct NetworkConfigFile {
    admin: EndpointConfig,
    agent: EndpointConfig,
    #[serde(default)]
    tls: TlsConfigFile,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct EndpointConfig {
    #[serde(default)]
    pub transport: TransportConfig,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TransportConfig {
    #[serde(default)]
    pub protocol: String,

    #[serde(rename = "addr", default)]
    pub address: String,

    pub port: Option<String>,

    pub name: Option<String>,
}

impl TryInto<EndpointAddress> for TransportConfig {
    type Error = anyhow::Error;
    fn try_into(self) -> anyhow::Result<EndpointAddress> {
        EndpointAddress::from_protocol(
            self.protocol,
            self.address,
            self.port.as_deref().unwrap_or_default(),
        )
    }
}

impl TransportConfig {
    /// # Errors
    /// Fails if protocol is unsupported or address is invalid.
    pub fn listen_address(&self) -> Result<tokio_listener::ListenerAddress> {
        match self.protocol.as_str() {
            "tcp" => {
                let addr: std::net::IpAddr = self
                    .address
                    .parse()
                    .with_context(|| format!("invalid tcp address {}", self.address))?;
                let port = self.port.as_deref().context("tcp port is missing")?;
                let port: u16 = port
                    .parse()
                    .with_context(|| format!("invalid tcp port {port}"))?;
                Ok(tokio_listener::ListenerAddress::Tcp(SocketAddr::new(
                    addr, port,
                )))
            }
            "unix" => Ok(tokio_listener::ListenerAddress::Path(PathBuf::from(
                &self.address,
            ))),
            "vsock" => {
                let port = self.port.as_deref().context("vsock port is missing")?;
                tokio_listener::ListenerAddress::from_str(&format!("vsock:{}:{port}", self.address))
                    .map_err(anyhow::Error::msg)
                    .with_context(|| format!("invalid vsock address {}:{port}", self.address))
            }
            other => bail!("unsupported listen protocol: {other}"),
        }
    }

    /// # Errors
    /// Fails if protocol is not TCP or the address is invalid.
    pub fn listen_addr(&self) -> Result<SocketAddr> {
        match self.listen_address()? {
            tokio_listener::ListenerAddress::Tcp(address) => Ok(address),
            _ => bail!("unsupported listen protocol: {}", self.protocol),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct TlsConfigFile {
    #[serde(default)]
    pub enable: bool,

    pub ca_cert_path: Option<PathBuf>,

    pub cert_path: Option<PathBuf>,

    pub key_path: Option<PathBuf>,

    pub tls_name: Option<String>,
}

impl TlsConfigFile {
    /// # Errors
    /// Fails if an enabled TLS configuration is missing a required path.
    fn into_tls_config(self) -> Result<TlsConfig> {
        Ok(TlsConfig {
            ca_cert_file_path: self
                .ca_cert_path
                .filter(|path| !path.as_os_str().is_empty())
                .context("TLS enabled but caCertPath is missing")?,
            cert_file_path: self
                .cert_path
                .filter(|path| !path.as_os_str().is_empty())
                .context("TLS enabled but certPath is missing")?,
            key_file_path: self
                .key_path
                .filter(|path| !path.as_os_str().is_empty())
                .context("TLS enabled but keyPath is missing")?,
            tls_name: non_empty_string(self.tls_name),
        })
    }
}

fn null_to_default<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
    T: Default,
{
    Option::<Vec<T>>::deserialize(deserializer).map(|value| value.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_null_collection_fields_as_empty() {
        let json = r#"{
            "identity": {"name": "vm", "type": 1, "subType": 2, "parent": "parent"},
            "network": {
                "admin": {"transport": {"addr": "127.0.0.1", "port": "9000", "protocol": "tcp", "name": ""}},
                "agent": {"transport": {"addr": "127.0.0.1", "port": "9001", "protocol": "tcp"}},
                "tls": {"enable": false}
            },
            "capabilities": {
                "services": [],
                "applications": [],
                "exec": {"enable": false},
                "wifi": {"enable": false},
                "ctap": {"enable": false},
                "hwid": {"enable": false, "interface": ""},
                "notifier": {"enable": false, "socket": ""},
                "eventProxy": {"enable": false, "events": null},
                "socketProxy": {"enable": false, "sockets": null},
                "policy": {"enable": false, "storePath": "", "policies": {}},
                "update": {"enable": true, "signaturePath": "", "trustedKey": "/etc/update.pub", "ukiTrustedCert": "/etc/db.crt", "target": "host"}
            }
        }"#;

        let file: AgentConfigFile = serde_json::from_str(json).expect("config should parse");
        let config = AgentConfig::try_from(file).expect("config should resolve");
        assert_eq!(config.identity.service_name, "givc-vm.service");
        assert_eq!(config.services, ["givc-vm.service"]);
        assert!(config.units.is_empty());
        assert!(config.network.tls_config.is_none());
        assert!(config.network.admin.transport.name.is_none());
        assert!(config.capabilities.hwid.interface.is_none());
        assert!(config.capabilities.notifier.socket.is_none());
        assert!(config.capabilities.policy.store_path.is_none());
        assert!(config.capabilities.update.signature_path.is_none());
        assert!(config.capabilities.event_proxy.events.is_empty());
        assert!(config.capabilities.socket_proxy.sockets.is_empty());
        assert!(config.capabilities.update.enabled);
        assert_eq!(
            config.capabilities.update.trusted_key.as_deref(),
            Some(std::path::Path::new("/etc/update.pub"))
        );
        assert_eq!(
            config.capabilities.update.accepted_generation_file,
            std::path::Path::new("/persist/common/ota/accepted-generation")
        );
    }

    #[test]
    fn parses_nested_event_proxy_roles() {
        let json = r#"
        {
            "identity": {"name": "vm", "type": 1, "subType": 2, "parent": "parent"},
            "network": {
                "admin": {"transport": {"addr": "127.0.0.1", "port": "9000", "protocol": "tcp"}},
                "agent": {"transport": {"addr": "127.0.0.1", "port": "9001", "protocol": "tcp"}},
                "tls": {"enable": false}
            },
            "capabilities": {
                "eventProxy": {
                    "enable": true,
                    "events": [{
                        "producer": {"enable": false},
                        "consumer": {"enable": true, "permittedSource": "audio-vm"}
                    }]
                }
            }
        }"#;

        let file: AgentConfigFile = serde_json::from_str(json).expect("config should parse");
        let config = AgentConfig::try_from(file).expect("config should resolve");
        let event = &config.capabilities.event_proxy.events[0];
        assert!(!event.producer.enabled);
        assert!(event.consumer.enabled);
        assert_eq!(event.consumer.permitted_source.as_deref(), Some("audio-vm"));
    }

    #[test]
    fn parses_nix_shaped_access_control_config() {
        let json = r#"{
            "identity": {"name": "vm", "type": 1, "subType": 2, "parent": "admin-vm"},
            "network": {
                "admin": {"transport": {"addr": "127.0.0.1", "port": "9000", "protocol": "tcp"}},
                "agent": {"transport": {"addr": "127.0.0.1", "port": "9001", "protocol": "tcp"}},
                "tls": {"enable": false}
            },
            "capabilities": {},
            "accessControl": {"enable": true, "rulesFile": "/etc/givc/agent.cedar"}
        }"#;

        let file: AgentConfigFile = serde_json::from_str(json).expect("config should parse");
        let config = AgentConfig::try_from(file).expect("config should resolve");

        assert!(config.access_control.enabled);
        assert_eq!(
            config.access_control.rules_file.as_deref(),
            Some(Path::new("/etc/givc/agent.cedar"))
        );
    }

    #[test]
    fn rejects_enabled_access_control_without_rules_file() {
        let config = AccessControlConfig {
            enabled: true,
            rules_file: None,
        };

        let error = config.validate().expect_err("rules file is required");

        assert!(error.to_string().contains("rulesFile"));
    }

    #[test]
    fn tls_config_allows_missing_tls_name() {
        let config = TlsConfigFile {
            enable: true,
            ca_cert_path: Some("/etc/givc/ca-cert.pem".into()),
            cert_path: Some("/etc/givc/cert.pem".into()),
            key_path: Some("/etc/givc/key.pem".into()),
            tls_name: None,
        };

        assert_eq!(config.into_tls_config().unwrap().tls_name, None);
    }

    #[test]
    fn enabled_tls_requires_paths_during_file_conversion() {
        let file = AgentConfigFile {
            network: NetworkConfigFile {
                tls: TlsConfigFile {
                    enable: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };

        let error = AgentConfig::try_from(file).expect_err("TLS paths are required");
        assert!(error.to_string().contains("caCertPath"));
    }

    #[test]
    fn enabled_services_require_their_paths() {
        let mut file = AgentConfigFile::default();
        file.capabilities.runtime.notifier.enabled = true;
        let error = AgentConfig::try_from(file).expect_err("notifier socket is required");
        assert!(error.to_string().contains("socket"));

        let mut file = AgentConfigFile::default();
        file.capabilities.runtime.policy.enabled = true;
        let error = AgentConfig::try_from(file).expect_err("policy store is required");
        assert!(error.to_string().contains("storePath"));
    }

    #[test]
    fn file_conversion_derives_registered_services() {
        let file = AgentConfigFile {
            identity: IdentityConfigFile {
                name: "app-vm".to_owned(),
                sub_type: 42,
                ..Default::default()
            },
            capabilities: CapabilitiesConfigFile {
                services: vec!["example.service".to_owned()],
                vm_services: VmServicesConfig {
                    admin_vm: Some("admin-vm.service".to_owned()),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };

        let config = AgentConfig::try_from(file).expect("config should resolve");
        assert_eq!(config.identity.service_name, "givc-app-vm.service");
        assert_eq!(config.units["example.service"], 42);
        assert!(config.units.contains_key("admin-vm.service"));
        assert_eq!(config.services.len(), 3);
        assert!(config.services.contains(&"givc-app-vm.service".to_owned()));
    }

    #[test]
    fn parses_all_declared_listener_transports() {
        let tcp = TransportConfig {
            protocol: "tcp".to_owned(),
            address: "127.0.0.1".to_owned(),
            port: Some("9001".to_owned()),
            name: Some("agent".to_owned()),
        };
        assert_eq!(
            tcp.listen_address().unwrap(),
            tokio_listener::ListenerAddress::Tcp("127.0.0.1:9001".parse().unwrap())
        );

        let unix = TransportConfig {
            protocol: "unix".to_owned(),
            address: "/run/givc/agent.sock".to_owned(),
            port: None,
            ..tcp.clone()
        };
        assert_eq!(
            unix.listen_address().unwrap(),
            tokio_listener::ListenerAddress::Path("/run/givc/agent.sock".into())
        );

        let vsock = TransportConfig {
            protocol: "vsock".to_owned(),
            address: "2".to_owned(),
            port: Some("9001".to_owned()),
            ..tcp
        };
        assert_eq!(
            vsock.listen_address().unwrap(),
            tokio_listener::ListenerAddress::Vsock { cid: 2, port: 9001 }
        );
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AccessControlConfig {
    #[serde(rename = "enable")]
    pub enabled: bool,

    pub rules_file: Option<PathBuf>,
}

impl AccessControlConfig {
    fn validate(&self) -> Result<()> {
        if self.enabled
            && self
                .rules_file
                .as_deref()
                .is_none_or(|path| path.as_os_str().is_empty())
        {
            bail!("access control is enabled, but rulesFile is missing");
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct CapabilitiesConfigFile {
    #[serde(default)]
    #[serde(deserialize_with = "null_to_default")]
    services: Vec<String>,

    #[serde(default)]
    vm_services: VmServicesConfig,

    #[serde(flatten)]
    runtime: CapabilitiesConfig,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CapabilitiesConfig {
    #[serde(default)]
    #[serde(deserialize_with = "null_to_default")]
    pub applications: Vec<ApplicationManifest>,

    #[serde(default)]
    pub exec: ToggleConfig,

    #[serde(default)]
    pub wifi: ToggleConfig,

    #[serde(default)]
    pub ctap: ToggleConfig,

    #[serde(default)]
    pub hwid: HwidConfig,

    #[serde(default)]
    pub notifier: NotifierConfig,

    #[serde(default)]
    pub event_proxy: EventProxyConfig,

    #[serde(default)]
    pub socket_proxy: SocketProxyConfig,

    #[serde(default)]
    pub policy: PolicyConfig,

    #[serde(default)]
    pub update: UpdateConfig,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct VmServicesConfig {
    pub admin_vm: Option<String>,

    #[serde(rename = "systemVms", default)]
    #[serde(deserialize_with = "null_to_default")]
    pub sys_vms: Vec<String>,

    #[serde(default)]
    #[serde(deserialize_with = "null_to_default")]
    pub app_vms: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ApplicationManifest {
    #[serde(default)]
    pub name: String,

    #[serde(default)]
    pub command: String,

    #[serde(default)]
    #[serde(deserialize_with = "null_to_default")]
    pub args: Vec<String>,

    #[serde(default)]
    #[serde(deserialize_with = "null_to_default")]
    pub directories: Vec<PathBuf>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ToggleConfig {
    #[serde(rename = "enable", default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct EventProxyConfig {
    #[serde(rename = "enable", default)]
    pub enabled: bool,

    #[serde(default)]
    #[serde(deserialize_with = "null_to_default")]
    pub events: Vec<EventConfig>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct EventConfig {
    #[serde(default)]
    pub transport: TransportConfig,

    #[serde(default)]
    pub producer: ProducerConfig,

    #[serde(default)]
    pub consumer: ConsumerConfig,

    pub device: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ProducerConfig {
    #[serde(rename = "enable", default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ConsumerConfig {
    #[serde(rename = "enable", default)]
    pub enabled: bool,

    pub permitted_source: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SocketProxyConfig {
    #[serde(rename = "enable", default)]
    pub enabled: bool,

    #[serde(default, deserialize_with = "null_to_default")]
    pub sockets: Vec<ProxyConfig>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ProxyConfig {
    #[serde(default)]
    pub transport: TransportConfig,

    #[serde(default)]
    pub server: bool,

    #[serde(default)]
    pub socket: PathBuf,
}
