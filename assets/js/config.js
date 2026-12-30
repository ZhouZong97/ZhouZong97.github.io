export const DEFAULT_CONFIG = {
  DAY_START_HOUR: 6,
  NIGHT_START_HOUR: 19,
  TIMEOUT_MS: 5500,
  RTT_SAMPLES: 3,
  RTT_TIMEOUT_MS: 3500,
  RTT_INTERVAL_MS: 120,
};

// Pure same-origin endpoints (active when routed via Cloudflare Worker on the same domain)
export const SAME_ORIGIN_API = {
  IP: "/api/ip",
  IP_GEO: "/api/ip-geo",
  STATUS: "/api/status",
  IP_QUALITY: "/api/ip-quality",
  TURNSTILE_CONFIG: "/api/turnstile-config",
  TURNSTILE_VERIFY: "/api/turnstile-verify",
  DIG: "/api/dig",
  RDAP: "/api/rdap",
  HTTPS_CHECK: "/api/https-check",
  ASN: "/api/asn",
};

export function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export async function fetchJsonWithTimeout(url, timeoutMs = DEFAULT_CONFIG.TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: controller.signal, cache: "no-store" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

export const RESTRICTED_COUNTRIES = new Set([
  "CN",
  "HK",
  "MO",
  "RU",
  "BY",
  "KP",
  "IR",
  "SY",
  "CU",
]);
