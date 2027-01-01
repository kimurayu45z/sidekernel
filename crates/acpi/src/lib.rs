//! Spec-exact ACPI 6.4 binary table serializer and DSDT AML bytecode encoder.
//!
//! Generates a complete, self-consistent set of partitioned ACPI tables
//! (`RSDP`, `XSDT`, `FADT`, `MADT`, `MCFG`, `DSDT`, optional `TPM2`) placed inside
//! `PartitionPlan::acpi_reclaim` with verified checksums and zero live hardware access.

pub mod aml;
pub mod bundle;
pub mod fadt;
pub mod madt;
pub mod mcfg;
pub mod rsdp;
pub mod sdt;
pub mod tpm2;
#[cfg(test)]
mod vm_tests;
pub mod wsmt;

pub use bundle::{AcpiBundle, AcpiError, PlacedTable, build_acpi_bundle};
pub use sdt::{acpi_checksum, verify_acpi_checksum};
