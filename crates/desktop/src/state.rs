//! Shared desktop application state connecting UI widgets, config persistence, and `sidekerneld`.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use sidekernel_core::{
    AppConfig, BackendKind, ConfigStore, GpuDevice, HardwareInventory, InstanceState, OsProfile,
};
use sidekernel_resource::discover_host_hardware;

use crate::dbus_client::{DaemonBusKind, DaemonClient, DaemonReadiness};
use crate::i18n::{Locale, Strings, strings};

/// Reference-counted desktop application state (main-thread UI handle + thread-safe D-Bus client).
#[derive(Clone)]
pub struct AppState {
    pub store: ConfigStore,
    pub config: Rc<RefCell<AppConfig>>,
    pub inventory: Arc<HardwareInventory>,
    pub daemon: DaemonClient,
    pub readiness: Rc<RefCell<DaemonReadiness>>,
    pub runtime: Arc<tokio::runtime::Runtime>,
    pub active_profile_id: Rc<RefCell<Option<String>>>,
    pub active_state: Rc<RefCell<InstanceState>>,
    /// Monotonic generation token invalidating stale boot-progress pollers on cancel/switch/remove.
    pub launch_generation: Rc<Cell<u64>>,
    /// Abort handle for any in-flight `daemon.start_profile()` Tokio task.
    pub launch_abort: Rc<RefCell<Option<tokio::task::AbortHandle>>>,
}

impl AppState {
    /// Initializes host discovery, configuration store, Tokio runtime, and `sidekerneld` D-Bus client.
    pub fn initialize(bus_kind: DaemonBusKind) -> Self {
        let store: ConfigStore = ConfigStore::xdg_default();
        let mut loaded_config: AppConfig = store.load().unwrap_or_default();
        // Production desktop app strictly targets the Native bare-metal backend.
        loaded_config.backend = BackendKind::Native;
        let initial_profile_id: Option<String> = loaded_config
            .default_profile()
            .map(|p: &OsProfile| p.id.clone());

        let inventory: HardwareInventory = discover_host_hardware();
        let runtime: tokio::runtime::Runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("failed to build Tokio runtime");

        let daemon: DaemonClient = DaemonClient::new(bus_kind);
        tracing::info!(bus = ?daemon.bus_kind(), "Initialized SideKernel desktop D-Bus client");

        Self {
            store,
            config: Rc::new(RefCell::new(loaded_config)),
            inventory: Arc::new(inventory),
            daemon,
            readiness: Rc::new(RefCell::new(DaemonReadiness::disconnected(None))),
            runtime: Arc::new(runtime),
            active_profile_id: Rc::new(RefCell::new(initial_profile_id)),
            active_state: Rc::new(RefCell::new(InstanceState::Stopped)),
            launch_generation: Rc::new(Cell::new(0)),
            launch_abort: Rc::new(RefCell::new(None)),
        }
    }

    /// Advances the launch generation token and aborts any in-flight D-Bus start task.
    pub fn cancel_inflight_launch(&self) -> u64 {
        let next_gen: u64 = self.launch_generation.get().wrapping_add(1);
        self.launch_generation.set(next_gen);
        if let Some(handle) = self.launch_abort.borrow_mut().take() {
            handle.abort();
        }
        next_gen
    }

    /// Returns the currently resolved UI locale.
    pub fn locale(&self) -> Locale {
        let cfg = self.config.borrow();
        Locale::resolve(cfg.language)
    }

    /// Returns the localized string catalog.
    pub fn strings(&self) -> Strings {
        strings(self.locale())
    }

    /// Returns a cloned copy of the currently active profile, if configured locally.
    ///
    /// When `active_profile_id` is explicitly set (e.g. re-attached to a CLI-started profile not
    /// present in `AppConfig`), strictly looks up that exact ID without silently falling back to
    /// an unrelated default profile (`R33-P2-01`).
    pub fn active_profile(&self) -> Option<OsProfile> {
        let active_id: Option<String> = self.active_profile_id.borrow().clone();
        let cfg = self.config.borrow();
        match active_id {
            Some(id) => cfg.find_profile(&id).cloned(),
            None => cfg.default_profile().cloned(),
        }
    }

    /// Saves the current in-memory `AppConfig` to disk.
    pub fn persist_config(&self) {
        let cfg: AppConfig = self.config.borrow().clone();
        if let Err(err) = self.store.save(&cfg) {
            tracing::warn!(error = %err, "Failed to persist SideKernel configuration");
        }
    }
}

/// Returns only secondary GPUs safe to assign to a guest OS (excluding the host primary GPU and
/// GPUs that are not passthrough-eligible in their IOMMU group).
pub fn assignable_gpus(inventory: &HardwareInventory) -> Vec<&GpuDevice> {
    inventory
        .gpus
        .iter()
        .filter(|g: &&GpuDevice| !g.is_primary_host_gpu && g.passthrough_eligible)
        .collect()
}

/// Returns the target stack view name when no OS is actively displayed (`"library"` vs `"setup"`).
pub fn idle_view_name(profile_count: usize) -> &'static str {
    if profile_count > 0 {
        "library"
    } else {
        "setup"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidekernel_core::CpuTopology;

    #[test]
    fn assignable_gpus_strictly_excludes_host_primary_gpu() {
        let inv: HardwareInventory = HardwareInventory {
            cpu: CpuTopology {
                model_name: String::from("Intel Core i7-12700F"),
                physical_cores: 12,
                logical_cpus: 20,
                hardware_virt_supported: true,
                iommu_enabled: true,
                performance_logical_cpus: 16,
                efficiency_logical_cpus: 4,
                scaling_driver: Some(String::from("intel_pstate")),
            },
            total_memory_mib: 32_768,
            available_memory_mib: 24_576,
            gpus: vec![
                GpuDevice {
                    pci_address: String::from("0000:01:00.0"),
                    vendor_id: 0x10DE,
                    device_id: 0x2507,
                    vendor_name: String::from("NVIDIA"),
                    display_name: String::from("NVIDIA GeForce RTX 3050"),
                    bound_driver: Some(String::from("nvidia")),
                    is_primary_host_gpu: true,
                    passthrough_eligible: false,
                    iommu_group: Some(1),
                    option_rom_present: false,
                    option_rom_size_bytes: 0,
                },
                GpuDevice {
                    pci_address: String::from("0000:06:00.0"),
                    vendor_id: 0x10DE,
                    device_id: 0x2C05,
                    vendor_name: String::from("NVIDIA"),
                    display_name: String::from("NVIDIA GeForce RTX 5070 Ti"),
                    bound_driver: Some(String::from("nvidia")),
                    is_primary_host_gpu: false,
                    passthrough_eligible: true,
                    iommu_group: Some(2),
                    option_rom_present: true,
                    option_rom_size_bytes: 512 * 1024,
                },
                GpuDevice {
                    pci_address: String::from("0000:07:00.0"),
                    vendor_id: 0x1002,
                    device_id: 0x744C,
                    vendor_name: String::from("AMD"),
                    display_name: String::from("Ineligible IOMMU Sibling GPU"),
                    bound_driver: Some(String::from("amdgpu")),
                    is_primary_host_gpu: false,
                    passthrough_eligible: false,
                    iommu_group: Some(1),
                    option_rom_present: false,
                    option_rom_size_bytes: 0,
                },
            ],
            storage_devices: Vec::new(),
            usb_controllers: Vec::new(),
            network_controllers: Vec::new(),
        };
        let assignable: Vec<&GpuDevice> = assignable_gpus(&inv);
        assert_eq!(assignable.len(), 1);
        assert_eq!(assignable[0].pci_address, "0000:06:00.0");
    }

    #[test]
    fn idle_view_routes_to_setup_when_empty_and_library_when_installed() {
        assert_eq!(idle_view_name(0), "setup");
        assert_eq!(idle_view_name(1), "library");
        assert_eq!(idle_view_name(3), "library");
    }
}
