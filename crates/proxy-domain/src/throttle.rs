pub const MAX_THROTTLE_LATENCY_MS: u64 = 60_000;
pub const MAX_THROTTLE_JITTER_MS: u64 = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkPresetId {
    #[default]
    None,
    Offline,
    Slow3g,
    Fast3g,
    Slow4g,
    LossyWifi,
    Satellite,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct ThrottleProfile {
    pub enabled: bool,
    #[serde(default)]
    pub preset: NetworkPresetId,
    #[serde(default)]
    pub latency_ms: u64,
    #[serde(default)]
    pub jitter_ms: u64,
    #[serde(default)]
    pub download_kbps: u64,
    #[serde(default)]
    pub upload_kbps: u64,
    #[serde(default)]
    pub packet_loss_pct: u8,
}

#[must_use]
pub fn preset_profile(preset: NetworkPresetId) -> ThrottleProfile {
    match preset {
        NetworkPresetId::None => ThrottleProfile {
            enabled: false,
            preset: NetworkPresetId::None,
            latency_ms: 0,
            jitter_ms: 0,
            download_kbps: 0,
            upload_kbps: 0,
            packet_loss_pct: 0,
        },
        NetworkPresetId::Offline => ThrottleProfile {
            enabled: true,
            preset: NetworkPresetId::Offline,
            latency_ms: 0,
            jitter_ms: 0,
            download_kbps: 0,
            upload_kbps: 0,
            packet_loss_pct: 100,
        },
        NetworkPresetId::Slow3g => ThrottleProfile {
            enabled: true,
            preset: NetworkPresetId::Slow3g,
            latency_ms: 400,
            jitter_ms: 50,
            download_kbps: 500,
            upload_kbps: 500,
            packet_loss_pct: 0,
        },
        NetworkPresetId::Fast3g => ThrottleProfile {
            enabled: true,
            preset: NetworkPresetId::Fast3g,
            latency_ms: 150,
            jitter_ms: 25,
            download_kbps: 1_600,
            upload_kbps: 750,
            packet_loss_pct: 0,
        },
        NetworkPresetId::Slow4g => ThrottleProfile {
            enabled: true,
            preset: NetworkPresetId::Slow4g,
            latency_ms: 70,
            jitter_ms: 15,
            download_kbps: 4_000,
            upload_kbps: 3_000,
            packet_loss_pct: 0,
        },
        NetworkPresetId::LossyWifi => ThrottleProfile {
            enabled: true,
            preset: NetworkPresetId::LossyWifi,
            latency_ms: 40,
            jitter_ms: 30,
            download_kbps: 10_000,
            upload_kbps: 5_000,
            packet_loss_pct: 5,
        },
        NetworkPresetId::Satellite => ThrottleProfile {
            enabled: true,
            preset: NetworkPresetId::Satellite,
            latency_ms: 650,
            jitter_ms: 80,
            download_kbps: 2_000,
            upload_kbps: 500,
            packet_loss_pct: 1,
        },
        NetworkPresetId::Custom => ThrottleProfile {
            enabled: true,
            preset: NetworkPresetId::Custom,
            latency_ms: 0,
            jitter_ms: 0,
            download_kbps: 0,
            upload_kbps: 0,
            packet_loss_pct: 0,
        },
    }
}

/// Coerce a no-op `NetworkPresetId::None` profile (all numeric knobs `0`) to `enabled = false`
/// so `"preset": "none"` never accidentally disables upstream connection pooling.
#[must_use]
pub fn normalize_throttle_profile(mut profile: ThrottleProfile) -> ThrottleProfile {
    if profile.preset == NetworkPresetId::None
        && profile.latency_ms == 0
        && profile.jitter_ms == 0
        && profile.download_kbps == 0
        && profile.upload_kbps == 0
        && profile.packet_loss_pct == 0
    {
        profile.enabled = false;
    }
    profile
}

pub fn validate_throttle_profile(profile: &ThrottleProfile) -> Result<(), &'static str> {
    if profile.packet_loss_pct > 100 {
        return Err("throttle.packet_loss_pct must be <= 100");
    }
    if profile.latency_ms > MAX_THROTTLE_LATENCY_MS {
        return Err("throttle.latency_ms must be <= 60000");
    }
    if profile.jitter_ms > MAX_THROTTLE_JITTER_MS {
        return Err("throttle.jitter_ms must be <= 30000");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_validate_and_match_expected_shapes() {
        for preset in [
            NetworkPresetId::None,
            NetworkPresetId::Offline,
            NetworkPresetId::Slow3g,
            NetworkPresetId::Fast3g,
            NetworkPresetId::Slow4g,
            NetworkPresetId::LossyWifi,
            NetworkPresetId::Satellite,
            NetworkPresetId::Custom,
        ] {
            let p = preset_profile(preset);
            assert_eq!(p.preset, preset);
            assert!(validate_throttle_profile(&p).is_ok());
        }
        assert!(!preset_profile(NetworkPresetId::None).enabled);
        assert!(preset_profile(NetworkPresetId::Offline).enabled);
        assert_eq!(
            preset_profile(NetworkPresetId::Offline).packet_loss_pct,
            100
        );
        assert_eq!(preset_profile(NetworkPresetId::Slow3g).download_kbps, 500);
    }

    #[test]
    fn rejects_out_of_range_throttle_values() {
        let bad_loss = ThrottleProfile {
            enabled: true,
            packet_loss_pct: 101,
            ..ThrottleProfile::default()
        };
        assert!(validate_throttle_profile(&bad_loss).is_err());

        let bad_latency = ThrottleProfile {
            enabled: true,
            latency_ms: 60_001,
            ..ThrottleProfile::default()
        };
        assert!(validate_throttle_profile(&bad_latency).is_err());

        let bad_jitter = ThrottleProfile {
            enabled: true,
            jitter_ms: 30_001,
            ..ThrottleProfile::default()
        };
        assert!(validate_throttle_profile(&bad_jitter).is_err());
    }

    #[test]
    fn normalizes_noop_none_preset_to_disabled() {
        let noop = ThrottleProfile {
            enabled: true,
            preset: NetworkPresetId::None,
            latency_ms: 0,
            jitter_ms: 0,
            download_kbps: 0,
            upload_kbps: 0,
            packet_loss_pct: 0,
        };
        let normalized = normalize_throttle_profile(noop);
        assert!(!normalized.enabled);
        assert_eq!(normalized.preset, NetworkPresetId::None);

        // Non-zero numeric knob keeps enabled=true
        let custom_latency = ThrottleProfile {
            enabled: true,
            preset: NetworkPresetId::None,
            latency_ms: 50,
            ..ThrottleProfile::default()
        };
        assert!(normalize_throttle_profile(custom_latency).enabled);
    }
}
