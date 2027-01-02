//! Persistent user configuration and OS profile storage (TOML).

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::backend::BackendKind;
use crate::error::CoreError;
use crate::profile::OsProfile;

/// Action taken when the desktop window is closed while a guest OS is running.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CloseBehavior {
    /// Keep the OS running in `sidekerneld` so re-opening the app re-attaches immediately.
    KeepRunning,
    /// Request a graceful ACPI shutdown before closing.
    PowerOff,
    /// Ask the user each time the window is closed.
    Ask,
}

/// UI language preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LanguagePreference {
    /// Follow the desktop locale (`LANG` / `LC_MESSAGES`).
    System,
    /// English (en).
    English,
    /// Japanese (ja).
    Japanese,
}

/// Top-level user application configuration persisted in TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    /// Preferred execution backend (`Mock` for GUI shell preview/testing, `Native` for zero-hypervisor execution).
    pub backend: BackendKind,
    /// Default OS profile launched immediately when opening SideKernel.
    pub default_profile_id: Option<String>,
    /// Window close behavior while an OS is active.
    pub close_behavior: CloseBehavior,
    /// UI language override.
    pub language: LanguagePreference,
    /// Configured OS profiles.
    pub profiles: Vec<OsProfile>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            backend: BackendKind::Mock,
            default_profile_id: None,
            close_behavior: CloseBehavior::KeepRunning,
            language: LanguagePreference::System,
            profiles: Vec::<OsProfile>::new(),
        }
    }
}

impl AppConfig {
    /// Returns the default OS profile, falling back to the first profile if present.
    pub fn default_profile(&self) -> Option<&OsProfile> {
        if let Some(default_id) = &self.default_profile_id
            && let Some(found) = self
                .profiles
                .iter()
                .find(|profile: &&OsProfile| &profile.id == default_id)
        {
            return Some(found);
        }
        self.profiles.first()
    }

    /// Looks up a profile by ID.
    pub fn find_profile(&self, id: &str) -> Option<&OsProfile> {
        self.profiles
            .iter()
            .find(|profile: &&OsProfile| profile.id == id)
    }

    /// Looks up a mutable profile by ID.
    pub fn find_profile_mut(&mut self, id: &str) -> Option<&mut OsProfile> {
        self.profiles
            .iter_mut()
            .find(|profile: &&mut OsProfile| profile.id == id)
    }

    /// Inserts or updates a profile and sets it as default if no default exists.
    pub fn upsert_profile(&mut self, profile: OsProfile) {
        let profile_id: String = profile.id.clone();
        if let Some(existing) = self.find_profile_mut(&profile_id) {
            *existing = profile;
        } else {
            self.profiles.push(profile);
        }
        if self.default_profile_id.is_none() {
            self.default_profile_id = Some(profile_id);
        }
    }

    /// Removes a profile by ID and updates `default_profile_id` to the first remaining profile (or `None`).
    pub fn remove_profile(&mut self, id: &str) -> bool {
        let before: usize = self.profiles.len();
        self.profiles.retain(|p: &OsProfile| p.id != id);
        let removed: bool = self.profiles.len() != before;
        if removed && self.default_profile_id.as_deref() == Some(id) {
            self.default_profile_id = self.profiles.first().map(|p: &OsProfile| p.id.clone());
        }
        removed
    }
}

/// Manages reading and writing `AppConfig` on disk.
#[derive(Debug, Clone)]
pub struct ConfigStore {
    config_path: PathBuf,
}

impl ConfigStore {
    /// Creates a store targeting an explicit file path.
    pub fn new(config_path: PathBuf) -> Self {
        Self { config_path }
    }

    /// Resolves the standard XDG configuration path (`$XDG_CONFIG_HOME/sidekernel/config.toml`).
    pub fn xdg_default() -> Self {
        let base_dir: PathBuf = match std::env::var_os("XDG_CONFIG_HOME") {
            Some(xdg_val) if !xdg_val.is_empty() => PathBuf::from(xdg_val),
            _ => match std::env::var_os("HOME") {
                Some(home_val) => PathBuf::from(home_val).join(".config"),
                None => PathBuf::from("/tmp"),
            },
        };
        let config_path: PathBuf = base_dir.join("sidekernel").join("config.toml");
        Self { config_path }
    }

    /// Returns the underlying config file path.
    pub fn path(&self) -> &Path {
        &self.config_path
    }

    /// Loads configuration from disk, returning `AppConfig::default()` if the file does not exist yet.
    pub fn load(&self) -> Result<AppConfig, CoreError> {
        if !self.config_path.exists() {
            return Ok(AppConfig::default());
        }
        let raw: String = fs::read_to_string(&self.config_path)?;
        let parsed: AppConfig = toml::from_str(&raw)
            .map_err(|err: toml::de::Error| CoreError::Serialization(err.to_string()))?;
        Ok(parsed)
    }

    /// Persists configuration atomically by writing a temporary sibling file and renaming.
    pub fn save(&self, config: &AppConfig) -> Result<(), CoreError> {
        if let Some(parent) = self.config_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let encoded: String = toml::to_string_pretty(config)
            .map_err(|err: toml::ser::Error| CoreError::Serialization(err.to_string()))?;
        let tmp_path: PathBuf = self.config_path.with_extension("toml.tmp");
        fs::write(&tmp_path, encoded)?;
        fs::rename(&tmp_path, &self.config_path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{BootSource, DetectedOs, ResourceAllocation};
    use uuid::Uuid;

    #[test]
    fn config_round_trip() {
        let dir: PathBuf = std::env::temp_dir().join(format!("sidekernel-test-{}", Uuid::new_v4()));
        let store: ConfigStore = ConfigStore::new(dir.join("config.toml"));

        let mut cfg: AppConfig = AppConfig::default();
        let profile: OsProfile = OsProfile::new(
            String::from("Windows 11"),
            DetectedOs::Windows,
            BootSource::InstallIso {
                iso_path: String::from("/home/user/Win11.iso"),
                target_disk_path: String::from("/dev/nvme1n1"),
                virtual_disk_size_gib: 128,
            },
            ResourceAllocation {
                cpu_count: 8,
                memory_mib: 16_384,
                gpu_pci_address: Some(String::from("0000:01:00.0")),
                extra_pci_addresses: Vec::new(),
                primary_gpu_handoff: false,
                secure_boot: true,
                tpm2_enabled: true,
            },
        );
        let expected_id: String = profile.id.clone();
        cfg.upsert_profile(profile);

        store.save(&cfg).expect("save should succeed");
        let loaded: AppConfig = store.load().expect("load should succeed");
        assert_eq!(loaded, cfg);
        assert_eq!(
            loaded.default_profile_id.as_deref(),
            Some(expected_id.as_str())
        );

        let mut cfg_rm: AppConfig = loaded;
        assert!(cfg_rm.remove_profile(&expected_id));
        assert!(cfg_rm.profiles.is_empty());
        assert!(cfg_rm.default_profile_id.is_none());
        assert!(!cfg_rm.remove_profile(&expected_id));

        let _ = fs::remove_dir_all(&dir);
    }
}
