//! Production D-Bus client connecting `sidekernel-desktop` directly to `sidekerneld`
//! (`org.sidekernel.Manager1`) with zero mock fallback.

use std::sync::Arc;

use sidekernel_core::{BackendKind, InstanceStatus, OsProfile};
use sidekernel_protocol::{DBUS_INTERFACE_NAME, DBUS_OBJECT_PATH, DBUS_SERVICE_NAME};
use tokio::sync::Mutex;

/// Target D-Bus bus for connecting to `sidekerneld`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonBusKind {
    /// System bus (production default for `sidekerneld.service`).
    System,
    /// Session bus (explicit opt-in via `--session-bus` or `SIDEKERNEL_SESSION_BUS=1`).
    Session,
}

impl DaemonBusKind {
    /// Resolves bus selection from CLI arguments and optional `SIDEKERNEL_SESSION_BUS` env value.
    pub fn from_args_and_env(args: &[String], env_session_bus: Option<&str>) -> Self {
        let arg_session: bool = args
            .iter()
            .any(|a: &String| a == "--session-bus" || a == "--session");
        let env_session: bool = env_session_bus
            .map(|v: &str| {
                let trimmed: &str = v.trim();
                trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
            })
            .unwrap_or(false);
        if arg_session || env_session {
            Self::Session
        } else {
            Self::System
        }
    }
}

/// First blocking prerequisite preventing a real native bare-metal launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadinessIssue {
    /// `sidekerneld` is not reachable on D-Bus.
    DaemonUnreachable,
    /// `sidekerneld` is running a non-Native backend.
    NonNativeBackend,
    /// `/dev/sidekernel` kernel module is not loaded.
    KernelModuleMissing,
    /// Audited `SideKernelPayload.elf` + `edk2.lock` firmware bundle was not found.
    FirmwareMissing,
    /// `sidekerneld` was started without `--allow-live-hardware`.
    LiveHardwareDisabled,
}

/// Snapshot of `sidekerneld`'s live readiness returned over `org.sidekernel.Manager1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonReadiness {
    pub connected: bool,
    pub backend_name: String,
    pub kernel_device_ready: bool,
    pub firmware_bundle_ready: bool,
    pub live_hardware_allowed: bool,
    pub active_profile_id: Option<String>,
    pub error_detail: Option<String>,
}

impl DaemonReadiness {
    /// Initial disconnected placeholder prior to the first D-Bus probe.
    pub fn disconnected(detail: Option<String>) -> Self {
        Self {
            connected: false,
            backend_name: String::new(),
            kernel_device_ready: false,
            firmware_bundle_ready: false,
            live_hardware_allowed: false,
            active_profile_id: None,
            error_detail: detail,
        }
    }

    /// Returns the highest-priority issue blocking real bare-metal execution, or `None` when ready.
    pub fn blocking_issue(&self) -> Option<ReadinessIssue> {
        if !self.connected {
            return Some(ReadinessIssue::DaemonUnreachable);
        }
        if self.backend_name != BackendKind::Native.label() {
            return Some(ReadinessIssue::NonNativeBackend);
        }
        if !self.kernel_device_ready {
            return Some(ReadinessIssue::KernelModuleMissing);
        }
        if !self.firmware_bundle_ready {
            return Some(ReadinessIssue::FirmwareMissing);
        }
        if !self.live_hardware_allowed {
            return Some(ReadinessIssue::LiveHardwareDisabled);
        }
        None
    }

    /// Returns `true` strictly when `sidekerneld` is connected and ready for real native launches.
    pub fn is_launch_ready(&self) -> bool {
        self.blocking_issue().is_none()
    }
}

/// Lightweight, cheaply cloneable async client for `org.sidekernel.Manager1`.
///
/// Caches its D-Bus `zbus::Connection` across calls (eliminating redundant UNIX socket
/// handshakes during 500 ms status polling) and transparently reconnects if a transport error
/// occurs (`R33-P2-02`).
#[derive(Debug, Clone)]
pub struct DaemonClient {
    bus_kind: DaemonBusKind,
    conn: Arc<Mutex<Option<zbus::Connection>>>,
}

impl DaemonClient {
    /// Creates a new D-Bus client targeting `bus_kind`.
    pub fn new(bus_kind: DaemonBusKind) -> Self {
        Self {
            bus_kind,
            conn: Arc::new(Mutex::new(None)),
        }
    }

    /// Returns the configured bus kind.
    pub fn bus_kind(&self) -> DaemonBusKind {
        self.bus_kind
    }

    async fn get_connection(&self) -> Result<zbus::Connection, String> {
        let mut guard = self.conn.lock().await;
        if let Some(ref existing) = *guard {
            return Ok(existing.clone());
        }
        let fresh: zbus::Connection = match self.bus_kind {
            DaemonBusKind::System => zbus::Connection::system().await,
            DaemonBusKind::Session => zbus::Connection::session().await,
        }
        .map_err(|e: zbus::Error| format!("D-Bus connection failed: {e}"))?;
        *guard = Some(fresh.clone());
        Ok(fresh)
    }

    async fn invalidate_connection(&self) {
        let mut guard = self.conn.lock().await;
        *guard = None;
    }

    async fn call_manager_once<B, R>(
        &self,
        conn: &zbus::Connection,
        method: &str,
        body: &B,
    ) -> Result<R, zbus::Error>
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
        R: for<'a> serde::Deserialize<'a> + zbus::zvariant::Type,
    {
        let reply: zbus::Message = conn
            .call_method(
                Some(DBUS_SERVICE_NAME),
                DBUS_OBJECT_PATH,
                Some(DBUS_INTERFACE_NAME),
                method,
                body,
            )
            .await?;
        reply.body().deserialize::<R>()
    }

    async fn call_manager<B, R>(&self, method: &str, body: &B) -> Result<R, String>
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
        R: for<'a> serde::Deserialize<'a> + zbus::zvariant::Type,
    {
        let conn: zbus::Connection = self.get_connection().await?;
        match self.call_manager_once(&conn, method, body).await {
            Ok(val) => Ok(val),
            Err(first_err) => {
                // Retry once on a fresh connection if the cached socket was severed.
                let should_reconnect: bool = matches!(
                    first_err,
                    zbus::Error::InputOutput(_) | zbus::Error::Failure(_)
                );
                if should_reconnect {
                    self.invalidate_connection().await;
                    if let Ok(fresh) = self.get_connection().await
                        && let Ok(val) = self.call_manager_once(&fresh, method, body).await
                    {
                        return Ok(val);
                    }
                }
                Err(clean_dbus_error(first_err))
            }
        }
    }

    /// Queries `sidekerneld`'s backend, `/dev/sidekernel`, firmware bundle, live-hardware gate,
    /// and any currently running profile ID.
    pub async fn probe_readiness(&self) -> DaemonReadiness {
        let backend_name: String = match self.call_manager("BackendName", &()).await {
            Ok(v) => v,
            Err(err) => return DaemonReadiness::disconnected(Some(err)),
        };
        let kernel_device_ready: bool = self
            .call_manager("KernelDeviceReady", &())
            .await
            .unwrap_or(false);
        let firmware_bundle_ready: bool = self
            .call_manager("FirmwareBundleReady", &())
            .await
            .unwrap_or(false);
        let live_hardware_allowed: bool = self
            .call_manager("LiveHardwareAllowed", &())
            .await
            .unwrap_or(false);
        let active_raw: String = self
            .call_manager("ActiveProfileId", &())
            .await
            .unwrap_or_default();
        let active_profile_id: Option<String> = if active_raw.trim().is_empty() {
            None
        } else {
            Some(active_raw)
        };

        DaemonReadiness {
            connected: true,
            backend_name,
            kernel_device_ready,
            firmware_bundle_ready,
            live_hardware_allowed,
            active_profile_id,
            error_detail: None,
        }
    }

    /// Serializes `profile` to TOML and requests `sidekerneld` to start it natively.
    pub async fn start_profile(&self, profile: &OsProfile) -> Result<String, String> {
        let profile_toml: String = encode_profile_toml(profile)?;
        self.call_manager("StartProfileToml", &(profile_toml,))
            .await
    }

    /// Requests `sidekerneld` to stop `profile_id` (`force = false` graceful, `true` immediate).
    pub async fn stop_profile(&self, profile_id: &str, force: bool) -> Result<(), String> {
        self.call_manager("StopProfile", &(profile_id.to_string(), force))
            .await
    }

    /// Requests `sidekerneld` to reboot `profile_id`.
    pub async fn reboot_profile(&self, profile_id: &str) -> Result<(), String> {
        self.call_manager("RebootProfile", &(profile_id.to_string(),))
            .await
    }

    /// Fetches and decodes the authoritative `InstanceStatus` for `profile_id` from `sidekerneld`.
    pub async fn instance_status(&self, profile_id: &str) -> Result<InstanceStatus, String> {
        let raw_toml: String = self
            .call_manager("InstanceStatusToml", &(profile_id.to_string(),))
            .await?;
        decode_instance_status_toml(&raw_toml)
    }
}

/// Encodes an `OsProfile` into canonical TOML for `StartProfileToml`.
pub fn encode_profile_toml(profile: &OsProfile) -> Result<String, String> {
    toml::to_string(profile).map_err(|e| format!("failed to serialize profile: {e}"))
}

/// Decodes `InstanceStatusToml` returned by `sidekerneld`.
pub fn decode_instance_status_toml(raw: &str) -> Result<InstanceStatus, String> {
    toml::from_str::<InstanceStatus>(raw)
        .map_err(|e| format!("failed to decode instance status: {e}"))
}

fn clean_dbus_error(err: zbus::Error) -> String {
    let raw: String = err.to_string();
    if let Some((_, detail)) = raw.split_once(": ") {
        detail.trim().to_string()
    } else {
        raw
    }
}

#[cfg(test)]
mod tests {
    use sidekernel_core::{BootSource, DetectedOs, InstanceState, ResourceAllocation};

    use super::*;

    #[test]
    fn resolves_system_bus_by_default_and_session_bus_on_flag_or_env() {
        assert_eq!(
            DaemonBusKind::from_args_and_env(&[String::from("sidekernel-desktop")], None),
            DaemonBusKind::System
        );
        assert_eq!(
            DaemonBusKind::from_args_and_env(
                &[
                    String::from("sidekernel-desktop"),
                    String::from("--session-bus"),
                ],
                None
            ),
            DaemonBusKind::Session
        );
        assert_eq!(
            DaemonBusKind::from_args_and_env(&[String::from("sidekernel-desktop")], Some("1")),
            DaemonBusKind::Session
        );
    }

    #[test]
    fn readiness_blocking_issue_enforces_real_native_prerequisites() {
        let off: DaemonReadiness = DaemonReadiness::disconnected(None);
        assert_eq!(
            off.blocking_issue(),
            Some(ReadinessIssue::DaemonUnreachable)
        );
        assert!(!off.is_launch_ready());

        let mock_daemon: DaemonReadiness = DaemonReadiness {
            connected: true,
            backend_name: BackendKind::Mock.label().to_string(),
            kernel_device_ready: true,
            firmware_bundle_ready: true,
            live_hardware_allowed: true,
            active_profile_id: None,
            error_detail: None,
        };
        assert_eq!(
            mock_daemon.blocking_issue(),
            Some(ReadinessIssue::NonNativeBackend)
        );
        assert!(!mock_daemon.is_launch_ready());

        let no_kmod: DaemonReadiness = DaemonReadiness {
            backend_name: BackendKind::Native.label().to_string(),
            kernel_device_ready: false,
            ..mock_daemon.clone()
        };
        assert_eq!(
            no_kmod.blocking_issue(),
            Some(ReadinessIssue::KernelModuleMissing)
        );

        let no_fw: DaemonReadiness = DaemonReadiness {
            kernel_device_ready: true,
            firmware_bundle_ready: false,
            ..no_kmod.clone()
        };
        assert_eq!(
            no_fw.blocking_issue(),
            Some(ReadinessIssue::FirmwareMissing)
        );

        let no_live: DaemonReadiness = DaemonReadiness {
            firmware_bundle_ready: true,
            live_hardware_allowed: false,
            ..no_fw.clone()
        };
        assert_eq!(
            no_live.blocking_issue(),
            Some(ReadinessIssue::LiveHardwareDisabled)
        );

        let ready: DaemonReadiness = DaemonReadiness {
            live_hardware_allowed: true,
            ..no_live
        };
        assert_eq!(ready.blocking_issue(), None);
        assert!(ready.is_launch_ready());
    }

    #[test]
    fn round_trips_profile_and_instance_status_toml() {
        let prof: OsProfile = OsProfile::new(
            String::from("Windows 11"),
            DetectedOs::Windows,
            BootSource::ExistingDisk {
                disk_path: String::from("/dev/nvme1n1"),
                read_only_probe: true,
            },
            ResourceAllocation {
                cpu_count: 8,
                memory_mib: 16_384,
                gpu_pci_address: Some(String::from("0000:06:00.0")),
                secure_boot: true,
                tpm2_enabled: true,
            },
        );
        let encoded: String = encode_profile_toml(&prof).expect("encode profile");
        let decoded: OsProfile = toml::from_str(&encoded).expect("decode profile");
        assert_eq!(decoded.id, prof.id);
        assert_eq!(
            decoded.resources.gpu_pci_address,
            prof.resources.gpu_pci_address
        );

        let st: InstanceStatus = InstanceStatus {
            profile_id: prof.id,
            backend: BackendKind::Native,
            state: InstanceState::Running,
            display_width: 1920,
            display_height: 1080,
            last_error: None,
        };
        let st_raw: String = toml::to_string(&st).expect("encode status");
        let st_dec: InstanceStatus = decode_instance_status_toml(&st_raw).expect("decode status");
        assert_eq!(st_dec.state, InstanceState::Running);
        assert_eq!(st_dec.display_width, 1920);
        assert_eq!(st_dec.display_height, 1080);
    }
}
