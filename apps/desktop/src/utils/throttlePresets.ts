import type { NetworkPresetId, ThrottleProfile } from "../types/netpane";

export interface ThrottlePresetSpec {
  id: NetworkPresetId;
  label: string;
  subtitle: string;
  profile: ThrottleProfile;
}

export const NO_THROTTLE_PROFILE: ThrottleProfile = {
  enabled: false,
  preset: "none",
  latency_ms: 0,
  jitter_ms: 0,
  download_kbps: 0,
  upload_kbps: 0,
  packet_loss_pct: 0,
};

export const THROTTLE_PRESETS: readonly ThrottlePresetSpec[] = [
  {
    id: "none",
    label: "No Throttling",
    subtitle: "Full local & upstream bandwidth",
    profile: { ...NO_THROTTLE_PROFILE },
  },
  {
    id: "offline",
    label: "Offline",
    subtitle: "Drop all proxied requests (100% loss)",
    profile: {
      enabled: true,
      preset: "offline",
      latency_ms: 0,
      jitter_ms: 0,
      download_kbps: 0,
      upload_kbps: 0,
      packet_loss_pct: 100,
    },
  },
  {
    id: "slow3g",
    label: "Slow 3G",
    subtitle: "400 ms · 400 / 400 kbps",
    profile: {
      enabled: true,
      preset: "slow3g",
      latency_ms: 400,
      jitter_ms: 60,
      download_kbps: 400,
      upload_kbps: 400,
      packet_loss_pct: 0,
    },
  },
  {
    id: "fast3g",
    label: "Fast 3G",
    subtitle: "150 ms · 1600 / 750 kbps",
    profile: {
      enabled: true,
      preset: "fast3g",
      latency_ms: 150,
      jitter_ms: 25,
      download_kbps: 1600,
      upload_kbps: 750,
      packet_loss_pct: 0,
    },
  },
  {
    id: "slow4g",
    label: "Slow 4G",
    subtitle: "90 ms · 4000 / 1500 kbps",
    profile: {
      enabled: true,
      preset: "slow4g",
      latency_ms: 90,
      jitter_ms: 15,
      download_kbps: 4000,
      upload_kbps: 1500,
      packet_loss_pct: 0,
    },
  },
  {
    id: "lossy_wifi",
    label: "Lossy Wi-Fi",
    subtitle: "45 ms · 15% packet loss",
    profile: {
      enabled: true,
      preset: "lossy_wifi",
      latency_ms: 45,
      jitter_ms: 20,
      download_kbps: 12000,
      upload_kbps: 4000,
      packet_loss_pct: 15,
    },
  },
  {
    id: "satellite",
    label: "Satellite",
    subtitle: "650 ms high latency · 2% loss",
    profile: {
      enabled: true,
      preset: "satellite",
      latency_ms: 650,
      jitter_ms: 80,
      download_kbps: 6000,
      upload_kbps: 1500,
      packet_loss_pct: 2,
    },
  },
  {
    id: "custom",
    label: "Custom",
    subtitle: "Manual latency, jitter, bandwidth & loss",
    profile: {
      enabled: true,
      preset: "custom",
      latency_ms: 200,
      jitter_ms: 0,
      download_kbps: 1000,
      upload_kbps: 500,
      packet_loss_pct: 0,
    },
  },
];

export function getThrottlePresetSpec(preset: NetworkPresetId): ThrottlePresetSpec {
  return THROTTLE_PRESETS.find((p) => p.id === preset) ?? THROTTLE_PRESETS[0];
}

export function getThrottlePresetLabel(preset: NetworkPresetId): string {
  return getThrottlePresetSpec(preset).label;
}

export function createProfileForPreset(preset: NetworkPresetId): ThrottleProfile {
  return { ...getThrottlePresetSpec(preset).profile };
}

export function isThrottleActive(profile: ThrottleProfile | null | undefined): boolean {
  return Boolean(profile && profile.enabled && profile.preset !== "none");
}

export function formatThrottleToolbarLabel(profile: ThrottleProfile | null | undefined): string {
  if (!isThrottleActive(profile) || !profile) {
    return "Network: No Throttling";
  }
  if (profile.preset === "offline") {
    return "Network: Offline";
  }
  const label = getThrottlePresetLabel(profile.preset);
  if (
    (profile.preset === "slow3g" ||
      profile.preset === "fast3g" ||
      profile.preset === "slow4g") &&
    profile.download_kbps > 0
  ) {
    return `Network: ${label} (${profile.download_kbps} kbps)`;
  }
  if (profile.preset === "lossy_wifi") {
    return `Network: ${label} (${profile.packet_loss_pct}% loss)`;
  }
  if (profile.preset === "satellite") {
    return `Network: ${label} (${profile.latency_ms} ms)`;
  }
  const parts: string[] = [];
  if (profile.download_kbps > 0) {
    parts.push(`${profile.download_kbps} kbps`);
  }
  if (profile.latency_ms > 0) {
    parts.push(`${profile.latency_ms} ms`);
  }
  if (profile.packet_loss_pct > 0) {
    parts.push(`${profile.packet_loss_pct}% loss`);
  }
  return parts.length > 0 ? `Network: ${label} (${parts.join(", ")})` : `Network: ${label}`;
}

export function formatThrottleProfileSummary(profile: ThrottleProfile): string {
  if (!profile.enabled || profile.preset === "none") {
    return "No Throttling";
  }
  if (profile.preset === "offline") {
    return "Offline (100% loss)";
  }
  const parts: string[] = [getThrottlePresetLabel(profile.preset)];
  if (profile.latency_ms > 0) {
    parts.push(
      profile.jitter_ms > 0
        ? `${profile.latency_ms}±${profile.jitter_ms} ms`
        : `${profile.latency_ms} ms`,
    );
  }
  if (profile.download_kbps > 0 || profile.upload_kbps > 0) {
    parts.push(`↓${profile.download_kbps || "∞"} / ↑${profile.upload_kbps || "∞"} kbps`);
  }
  if (profile.packet_loss_pct > 0) {
    parts.push(`${profile.packet_loss_pct}% loss`);
  }
  return parts.join(" · ");
}
