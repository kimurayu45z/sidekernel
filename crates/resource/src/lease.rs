//! Exclusive resource lease accounting inspired by Multikernel Linux (`resources.c`, `lease.c`).

use std::collections::{HashMap, HashSet};

use sidekernel_core::{CoreError, HardwareInventory, ResourceAllocation};

/// Active exclusive reservation held by a running OS profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceLease {
    /// Owning profile identifier.
    pub profile_id: String,
    /// Reserved logical CPU count.
    pub cpu_count: u32,
    /// Reserved host RAM in MiB.
    pub memory_mib: u64,
    /// Reserved PCI GPU address, if any.
    pub gpu_pci_address: Option<String>,
}

/// Tracks exclusive CPU, memory, and GPU leases across concurrent instances.
#[derive(Debug, Default)]
pub struct ResourceLeaseManager {
    leases: HashMap<String, ResourceLease>,
    reserved_gpus: HashSet<String>,
}

impl ResourceLeaseManager {
    /// Creates an empty lease manager.
    pub fn new() -> Self {
        Self::default()
    }

    /// Atomically acquires a lease if sufficient host resources remain free.
    pub fn acquire(
        &mut self,
        profile_id: &str,
        alloc: &ResourceAllocation,
        inventory: &HardwareInventory,
    ) -> Result<ResourceLease, CoreError> {
        if self.leases.contains_key(profile_id) {
            return Err(CoreError::ResourceUnavailable(format!(
                "profile {profile_id} already holds an active resource lease"
            )));
        }

        let used_cpus: u32 = self
            .leases
            .values()
            .map(|lease: &ResourceLease| lease.cpu_count)
            .sum();
        let max_guest_cpus: u32 = inventory.cpu.logical_cpus.saturating_sub(2).max(1);
        if used_cpus.saturating_add(alloc.cpu_count) > max_guest_cpus {
            return Err(CoreError::ResourceUnavailable(format!(
                "requested {} CPUs exceeds safe guest budget ({} remaining)",
                alloc.cpu_count,
                max_guest_cpus.saturating_sub(used_cpus)
            )));
        }

        let used_mem: u64 = self
            .leases
            .values()
            .map(|lease: &ResourceLease| lease.memory_mib)
            .sum();
        let max_guest_mem: u64 = inventory.total_memory_mib.saturating_sub(4_096);
        if used_mem.saturating_add(alloc.memory_mib) > max_guest_mem {
            return Err(CoreError::ResourceUnavailable(format!(
                "requested {} MiB exceeds safe host memory reserve",
                alloc.memory_mib
            )));
        }

        if alloc.primary_gpu_handoff && alloc.gpu_pci_address.is_none() {
            return Err(CoreError::ResourceUnavailable(String::from(
                "primary GPU handoff requires gpu_pci_address to be specified",
            )));
        }

        if let Some(gpu_addr) = &alloc.gpu_pci_address {
            if self.reserved_gpus.contains(gpu_addr) {
                return Err(CoreError::ResourceUnavailable(format!(
                    "GPU {gpu_addr} is already leased by another instance"
                )));
            }
            if let Some(gpu) = inventory
                .gpus
                .iter()
                .find(|g: &&sidekernel_core::GpuDevice| &g.pci_address == gpu_addr)
            {
                if gpu.is_primary_host_gpu {
                    let handoff_allowed: bool =
                        alloc.primary_gpu_handoff && gpu.passthrough_eligible;
                    if !handoff_allowed {
                        return Err(CoreError::ResourceUnavailable(format!(
                            "refusing to lease primary host GPU {gpu_addr}"
                        )));
                    }
                } else if alloc.primary_gpu_handoff && inventory.gpus.len() > 1 {
                    return Err(CoreError::ResourceUnavailable(format!(
                        "primary_gpu_handoff must target the primary host GPU, not secondary GPU {gpu_addr}"
                    )));
                }
            }
        }

        let lease: ResourceLease = ResourceLease {
            profile_id: profile_id.to_string(),
            cpu_count: alloc.cpu_count,
            memory_mib: alloc.memory_mib,
            gpu_pci_address: alloc.gpu_pci_address.clone(),
        };
        if let Some(gpu_addr) = &lease.gpu_pci_address {
            self.reserved_gpus.insert(gpu_addr.clone());
        }
        self.leases.insert(profile_id.to_string(), lease.clone());
        Ok(lease)
    }

    /// Releases an active lease, returning its resources to the pool.
    pub fn release(&mut self, profile_id: &str) -> Option<ResourceLease> {
        let removed: Option<ResourceLease> = self.leases.remove(profile_id);
        if let Some(lease) = &removed
            && let Some(gpu_addr) = &lease.gpu_pci_address
        {
            self.reserved_gpus.remove(gpu_addr);
        }
        removed
    }

    /// Returns the number of currently active leases.
    pub fn active_count(&self) -> usize {
        self.leases.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidekernel_core::{CpuTopology, GpuDevice, StorageDevice};

    fn sample_inventory() -> HardwareInventory {
        HardwareInventory {
            cpu: CpuTopology {
                model_name: String::from("Test CPU"),
                logical_cpus: 16,
                physical_cores: 8,
                hardware_virt_supported: true,
                iommu_enabled: true,
                performance_logical_cpus: 0,
                efficiency_logical_cpus: 0,
                scaling_driver: None,
            },
            total_memory_mib: 32_768,
            available_memory_mib: 28_000,
            gpus: vec![
                GpuDevice {
                    pci_address: String::from("0000:01:00.0"),
                    vendor_id: 0x10de,
                    device_id: 0x2507,
                    vendor_name: String::from("NVIDIA"),
                    display_name: String::from("Primary"),
                    bound_driver: Some(String::from("nvidia")),
                    iommu_group: Some(1),
                    is_primary_host_gpu: true,
                    passthrough_eligible: true,
                    option_rom_present: false,
                    option_rom_size_bytes: 0,
                },
                GpuDevice {
                    pci_address: String::from("0000:02:00.0"),
                    vendor_id: 0x10de,
                    device_id: 0x2c05,
                    vendor_name: String::from("NVIDIA"),
                    display_name: String::from("Secondary"),
                    bound_driver: None,
                    iommu_group: Some(2),
                    is_primary_host_gpu: false,
                    passthrough_eligible: true,
                    option_rom_present: true,
                    option_rom_size_bytes: 512 * 1024,
                },
            ],
            storage_devices: Vec::<StorageDevice>::new(),
            usb_controllers: Vec::new(),
            network_controllers: Vec::new(),
        }
    }

    #[test]
    fn blocks_primary_gpu_and_double_lease() {
        let inv: HardwareInventory = sample_inventory();
        let mut mgr: ResourceLeaseManager = ResourceLeaseManager::new();

        let primary_req: ResourceAllocation = ResourceAllocation {
            cpu_count: 4,
            memory_mib: 8_192,
            gpu_pci_address: Some(String::from("0000:01:00.0")),
            extra_pci_addresses: Vec::new(),
            primary_gpu_handoff: false,
            secure_boot: true,
            tpm2_enabled: true,
        };
        assert!(mgr.acquire("p1", &primary_req, &inv).is_err());

        // On a 2-GPU host, opting into primary_gpu_handoff=true explicitly authorizes leasing
        // the primary GPU (Host Linux falls back to the secondary GPU).
        let primary_handoff_on_dual: ResourceAllocation = ResourceAllocation {
            primary_gpu_handoff: true,
            ..primary_req.clone()
        };
        assert!(mgr.acquire("p1", &primary_handoff_on_dual, &inv).is_ok());
        assert!(mgr.release("p1").is_some());

        let secondary_req: ResourceAllocation = ResourceAllocation {
            cpu_count: 4,
            memory_mib: 8_192,
            gpu_pci_address: Some(String::from("0000:02:00.0")),
            extra_pci_addresses: Vec::new(),
            primary_gpu_handoff: false,
            secure_boot: true,
            tpm2_enabled: true,
        };
        // Setting primary_gpu_handoff=true on a secondary GPU is rejected cleanly.
        let bad_secondary_handoff: ResourceAllocation = ResourceAllocation {
            primary_gpu_handoff: true,
            ..secondary_req.clone()
        };
        assert!(mgr.acquire("p1", &bad_secondary_handoff, &inv).is_err());

        assert!(mgr.acquire("p1", &secondary_req, &inv).is_ok());
        assert!(mgr.acquire("p2", &secondary_req, &inv).is_err());
        assert!(mgr.release("p1").is_some());
        assert!(mgr.acquire("p2", &secondary_req, &inv).is_ok());
    }

    #[test]
    fn allows_primary_gpu_lease_only_with_explicit_handoff() {
        let mut single_inv: HardwareInventory = sample_inventory();
        single_inv.gpus.truncate(1);
        let mut mgr: ResourceLeaseManager = ResourceLeaseManager::new();

        let without_handoff: ResourceAllocation = ResourceAllocation {
            cpu_count: 4,
            memory_mib: 8_192,
            gpu_pci_address: Some(String::from("0000:01:00.0")),
            extra_pci_addresses: Vec::new(),
            primary_gpu_handoff: false,
            secure_boot: true,
            tpm2_enabled: true,
        };
        assert!(mgr.acquire("p1", &without_handoff, &single_inv).is_err());

        let with_handoff: ResourceAllocation = ResourceAllocation {
            primary_gpu_handoff: true,
            ..without_handoff
        };
        assert!(mgr.acquire("p1", &with_handoff, &single_inv).is_ok());
        assert!(mgr.release("p1").is_some());
    }
}
