//! PipeWire audio bridge configuration and routing state.

use serde::{Deserialize, Serialize};
use sidekernel_core::AudioSettings;

/// Runtime audio bridge state for a guest OS instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioStreamSpec {
    /// Human-readable PipeWire node label shown in GNOME Quick Settings.
    pub stream_name: String,
    /// Sample rate in Hz.
    pub sample_rate_hz: u32,
    /// Channel count (2 = stereo).
    pub channels: u16,
    /// Output enabled state.
    pub output_enabled: bool,
    /// Microphone capture enabled state.
    pub microphone_enabled: bool,
}

impl AudioStreamSpec {
    /// Builds a PipeWire stream specification for an OS profile.
    pub fn for_profile(profile_name: &str, settings: &AudioSettings) -> Self {
        Self {
            stream_name: format!("SideKernel — {profile_name}"),
            sample_rate_hz: 48_000,
            channels: 2,
            output_enabled: settings.output_enabled,
            microphone_enabled: settings.microphone_enabled,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_pipewire_stream_spec() {
        let settings: AudioSettings = AudioSettings::default();
        let spec: AudioStreamSpec = AudioStreamSpec::for_profile("Windows 11", &settings);
        assert_eq!(spec.stream_name, "SideKernel — Windows 11");
        assert_eq!(spec.sample_rate_hz, 48_000);
        assert!(spec.output_enabled);
        assert!(!spec.microphone_enabled);
    }
}
