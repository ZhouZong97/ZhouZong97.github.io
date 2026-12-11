import { escapeHtml, fetchJsonWithTimeout, RESTRICTED_COUNTRIES, SAME_ORIGIN_API } from "./config.js";

const IPAPI_FIELDS =
  "status,message,country,countryCode,regionName,city,isp,org,as,timezone,hosting,proxy,mobile,query";
const GEO_CACHE_KEY = "ipapi_geo_cache_v1";
const GEO_CACHE_TTL_MS = 10 * 60 * 1000;
const GEO_CACHE_MAX = 30;

let ipRunId = 0;

function setText(id, text) {
  const el = document.getElementById(id);
  if (el) el.textContent = text;
}

function setBadge(id, text, level = "neutral") {
  const el = document.getElementById(id);
  if (!el) return;
  el.textContent = text;
  el.className = `badge badge-${level}`;
}

function formatTypeLabel(type) {
  if (!type) return "未知";
  const lower = String(type).toLowerCase();
  if (lower.includes("host") || lower === "datacenter") return "机房 / IDC (Hosting)";
  if (lower.includes("proxy")) return "代理 / VPN (Proxy)";
  if (lower.includes("mob")) return "移动蜂窝 (Mobile)";
  if (lower.includes("res") || lower === "isp" || lower.includes("宽带")) {
    return "住宅 / 宽带 (Residential)";
  }
  if (lower.includes("edu")) return "教育网 (Education)";
  return type;
}

async function fetchTextWithTimeout(url, timeoutMs = 4200) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: controller.signal, cache: "no-store" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (await res.text()).trim();
  } finally {
    clearTimeout(timer);
  }
}

function validObj(v) {
  return v && typeof v === "object" && !Array.isArray(v);
}

function readGeoCacheStore() {
  try {
    const raw = localStorage.getItem(GEO_CACHE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return validObj(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function getCachedGeo(ip) {
  const store = readGeoCacheStore();
  const entry = store[ip];
  if (!entry || !entry.geo || typeof entry.ts !== "number") return null;
  if (Date.now() - entry.ts > GEO_CACHE_TTL_MS) return null;
  return entry.geo;
}

function saveCachedGeo(ip, geo) {
  if (!ip || !geo) return;
  try {
    const now = Date.now();
    const store = readGeoCacheStore();
    store[ip] = { ts: now, geo };

    const entries = Object.entries(store)
      .filter(([, val]) => val && typeof val.ts === "number" && now - val.ts <= GEO_CACHE_TTL_MS)
      .sort((a, b) => b[1].ts - a[1].ts)
      .slice(0, GEO_CACHE_MAX);

    localStorage.setItem(GEO_CACHE_KEY, JSON.stringify(Object.fromEntries(entries)));
  } catch {
    // Ignore storage quota errors
  }
}

function dedupeLocParts(parts) {
  const out = [];
  parts.forEach((p) => {
    const clean = (p || "").trim();
    if (!clean) return;
    const norm = clean.replace(/(省|市|自治区|特别行政区)$/u, "");
    const exists = out.some(
      (prev) => prev === clean || prev.replace(/(省|市|自治区|特别行政区)$/u, "") === norm
    );
    if (!exists) out.push(clean);
  });
  return out;
}

function parseIpApiResponse(data) {
  if (!validObj(data) || data.status !== "success") return null;

  const cc = (data.countryCode || "").toUpperCase();
  const country = (data.country || cc || "").trim();
  const region = (data.regionName || "").trim();
  const city = (data.city || "").trim();
  const locationLabel = dedupeLocParts([country, region, city]).join(" · ") || cc || "未知地区";

  const asStr = (data.as || "").trim();
  const asnMatch = asStr.match(/^(AS\d+)/i);
  const asn = asnMatch ? asnMatch[1].toUpperCase() : "";
  const asOrg = asStr.replace(/^AS\d+\s*/i, "").trim();
  const org = (data.isp || data.org || asOrg || "").trim();

  const type = data.hosting
    ? "hosting"
    : data.mobile
      ? "mobile"
      : data.proxy
        ? "proxy"
        : "residential";

  return {
    cc,
    country,
    region,
    city,
    asn,
    org,
    type,
    tz: (data.timezone || "").trim(),
    locationLabel,
  };
}

async function lookupIpApi(ip) {
  const qs = `lang=zh-CN&fields=${encodeURIComponent(IPAPI_FIELDS)}`;
  const isHttp = window.location.protocol === "http:";

  if (isHttp) {
    try {
      const data = await fetchJsonWithTimeout(
        `http://ip-api.com/json/${encodeURIComponent(ip)}?${qs}`,
        4500
      );
      const parsed = parseIpApiResponse(data);
      if (parsed) return parsed;
    } catch {
      // Fallback below
    }
  } else {
    // Under HTTPS, proxy ip-api.com via same-origin Worker to avoid Mixed Content blocks
    try {
      const data = await fetchJsonWithTimeout(
        `${SAME_ORIGIN_API.IP_GEO}?ip=${encodeURIComponent(ip)}`,
        4500
      );
      const parsed = parseIpApiResponse(data);
      if (parsed) return parsed;
    } catch {
      // Worker route not mounted yet: fall back to HTTPS ipwho.is below
    }
  }

  return null;
}

async function lookupGeo(ip, cache, allowNetwork = true) {
  if (!ip) return null;
  if (cache.has(ip)) return cache.get(ip);

  const cached = getCachedGeo(ip);
  if (cached) {
    const p = Promise.resolve(cached);
    cache.set(ip, p);
    return p;
  }

  if (!allowNetwork) return null;

  const task = (async () => {
    // 1. Primary: ip-api.com (direct on HTTP, or via /api/ip-geo on HTTPS)
    const ipApiGeo = await lookupIpApi(ip);
    if (ipApiGeo) {
      saveCachedGeo(ip, ipApiGeo);
      return ipApiGeo;
    }

    // 2. HTTPS fallback: ipwho.is
    try {
      const data = await fetchJsonWithTimeout(`https://ipwho.is/${encodeURIComponent(ip)}`, 4500);
      if (data && data.success !== false) {
        const cc = (data.country_code || "").toUpperCase();
        const country = (data.country || "").trim();
        const region = (data.region || "").trim();
        const city = (data.city || "").trim();
        const geo = {
          cc,
          country,
          region,
          city,
          asn: data.connection?.asn ? `AS${data.connection.asn}` : "",
          org: data.connection?.isp || data.connection?.org || "",
          type: data.type || "",
          tz: data.timezone?.id || "",
          locationLabel: dedupeLocParts([country, region, city]).join(" · ") || cc || "未知地区",
        };
        saveCachedGeo(ip, geo);
        return geo;
      }
    } catch {
      // Ignore fallback error
    }

    return null;
  })();

  cache.set(ip, task);
  return task;
}

async function detectIpStack(family, geoCache) {
  const ipUrls =
    family === 4
      ? ["https://api4.ipify.org?format=json", "https://v4.ident.me/json", "https://4.wsmdn.top"]
      : ["https://api6.ipify.org?format=json", "https://v6.ident.me/json", "https://6.wsmdn.top"];
  const timeout = family === 4 ? 5000 : 4200;

  let detectedIp = "";
  let identFallback = null;

  for (const url of ipUrls) {
    try {
      let candidate = "";
      if (url.includes("ident.me")) {
        const j = await fetchJsonWithTimeout(url, timeout);
        candidate = j?.ip || "";
        if (candidate) identFallback = j;
      } else if (url.includes("json")) {
        const j = await fetchJsonWithTimeout(url, timeout);
        candidate = j?.ip || "";
      } else {
        candidate = await fetchTextWithTimeout(url, timeout);
      }

      const isV6 = candidate.includes(":");
      if (candidate && ((family === 6 && isV6) || (family === 4 && !isV6))) {
        detectedIp = candidate;
        break;
      }
    } catch {
      // Try next IP endpoint
    }
  }

  if (!detectedIp) return null;

  const base = {
    ip: detectedIp,
    cc: (identFallback?.cc || "").toUpperCase(),
    country: identFallback?.country || "",
    city: identFallback?.city || "",
    asn: identFallback?.asn ? `AS${identFallback.asn}` : "",
    org: identFallback?.aso || "",
    type: identFallback?.type || "",
    tz: identFallback?.tz || "",
    locationLabel: "",
  };

  const geo = await lookupGeo(detectedIp, geoCache, true);
  if (geo) {
    base.cc = geo.cc || base.cc;
    base.country = geo.country || base.country;
    base.city = geo.city || base.city;
    base.asn = geo.asn || base.asn;
    base.org = geo.org || base.org;
    base.type = geo.type || base.type;
    base.tz = geo.tz || base.tz;
    base.locationLabel = geo.locationLabel || base.locationLabel;
  }

  if (!base.locationLabel) {
    base.locationLabel = dedupeLocParts([base.country, base.city]).join(" · ") || base.cc || "未知";
  }
  return base;
}

async function detectChinaDomesticStack(family, geoCache) {
  if (family === 4) {
    let ip = "";
    let ipipLocation = "";

    try {
      const candidate = await fetchTextWithTimeout("https://4.wsmdn.top", 4000);
      if (candidate && !candidate.includes(":")) ip = candidate;
    } catch {
      // Fallback to ipip.net IPv4 endpoint
    }

    if (!ip) {
      try {
        const res = await fetchJsonWithTimeout("https://myip4.ipip.net/json", 4000);
        if (res?.ret === "ok" && res.data?.ip && !res.data.ip.includes(":")) {
          ip = res.data.ip;
          if (Array.isArray(res.data.location)) {
            ipipLocation = res.data.location.filter(Boolean).join(" · ");
          }
        }
      } catch {
        return null;
      }
    }

    if (!ip) return null;
    const geo = await lookupGeo(ip, geoCache, true);
    const location =
      [geo?.locationLabel, geo?.org].filter(Boolean).join(" · ") ||
      ipipLocation ||
      "中国大陆";
    return { ip, location };
  }

  // Domestic IPv6
  let ip6 = "";
  let ipip6Location = "";

  try {
    const candidate = await fetchTextWithTimeout("https://6.wsmdn.top", 4000);
    if (candidate && candidate.includes(":")) ip6 = candidate;
  } catch {
    // Fallback to myip.ipip.net
  }

  if (!ip6) {
    try {
      const res = await fetchJsonWithTimeout("https://myip.ipip.net/json", 4000);
      if (res?.ret === "ok" && res.data?.ip && res.data.ip.includes(":")) {
        ip6 = res.data.ip;
        if (Array.isArray(res.data.location)) {
          ipip6Location = res.data.location.filter(Boolean).join(" · ");
        }
      }
    } catch {
      return null;
    }
  }

  if (!ip6) return null;
  const geo = await lookupGeo(ip6, geoCache, true);
  const location =
    [geo?.locationLabel, geo?.org].filter(Boolean).join(" · ") ||
    ipip6Location ||
    "中国大陆 IPv6";
  return { ip: ip6, location };
}

function isValidIpv4(ip) {
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  return [m[1], m[2], m[3], m[4]].every((octet) => Number(octet) <= 255);
}

function isValidIpLiteral(token) {
  if (!token || token.endsWith(".local")) return false;
  if (isValidIpv4(token)) return true;
  return token.includes(":") && /^[0-9a-fA-F:]+$/.test(token) && token.length >= 2 && token.length <= 45;
}

function isPrivateIp(ip) {
  if (!ip) return true;
  if (ip.includes(":")) {
    const lower = ip.toLowerCase();
    return lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd") || lower === "::1";
  }
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some(Number.isNaN)) return true;
  const [a, b] = parts;
  return (
    a === 10 ||
    a === 127 ||
    a === 0 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

async function probeWebRTC() {
  if (typeof RTCPeerConnection === "undefined") {
    return { supported: false, publicIps: [], privateIps: [], hasMdns: false };
  }

  return new Promise((resolve) => {
    const publicIps = new Set();
    const privateIps = new Set();
    let hasMdns = false;
    let settled = false;

    let pc;
    try {
      pc = new RTCPeerConnection({
        iceServers: [
          { urls: "stun:stun.l.google.com:19302" },
          { urls: "stun:stun.cloudflare.com:3478" },
        ],
      });
    } catch {
      resolve({ supported: false, publicIps: [], privateIps: [], hasMdns: false });
      return;
    }

    const finish = () => {
      if (settled) return;
      settled = true;
      try {
        pc.close();
      } catch {
        // ignore
      }
      resolve({
        supported: true,
        publicIps: Array.from(publicIps),
        privateIps: Array.from(privateIps),
        hasMdns,
      });
    };

    const timer = setTimeout(finish, 3400);

    pc.onicecandidate = (event) => {
      if (!event.candidate) {
        clearTimeout(timer);
        finish();
        return;
      }
      const cand = (event.candidate.candidate || "").trim();
      if (!cand) return;
      if (cand.includes(".local")) hasMdns = true;

      // Structured SDP attribute parsing: candidate:<foundation> <component> <proto> <prio> <ip> <port> typ <type> [raddr <ip> rport <port>]
      const parts = cand.split(/\s+/);
      const candidates = [];
      if (parts[4]) candidates.push(parts[4]);
      const raddrIdx = parts.indexOf("raddr");
      if (raddrIdx !== -1 && parts[raddrIdx + 1]) {
        candidates.push(parts[raddrIdx + 1]);
      }

      candidates.forEach((token) => {
        if (!isValidIpLiteral(token)) return;
        if (isPrivateIp(token)) privateIps.add(token);
        else publicIps.add(token);
      });
    };

    try {
      pc.createDataChannel("probe");
      pc.createOffer()
        .then((offer) => pc.setLocalDescription(offer))
        .catch(() => {
          clearTimeout(timer);
          finish();
        });
    } catch {
      clearTimeout(timer);
      finish();
    }
  });
}

function renderScoreGauge(score, summary, chips, unlockBadges) {
  const circle = document.getElementById("gauge-progress");
  const valEl = document.getElementById("score-value");
  const circumference = 2 * Math.PI * 50;

  let level = "ok";
  let stroke = "var(--ok)";
  let badgeText = "环境优良";
  if (score < 60) {
    level = "bad";
    stroke = "var(--bad)";
    badgeText = "高风险 / 受限";
  } else if (score < 85) {
    level = "warn";
    stroke = "var(--warn)";
    badgeText = "可用但需注意";
  }

  if (valEl) valEl.textContent = String(score);
  if (circle) {
    circle.style.stroke = stroke;
    circle.style.strokeDasharray = `${circumference}`;
    circle.style.strokeDashoffset = `${circumference * (1 - score / 100)}`;
  }

  setBadge("score-badge", badgeText, level);
  setText("score-summary", summary);

  const unlockEl = document.getElementById("ai-unlock-badges");
  if (unlockEl) {
    unlockEl.innerHTML = unlockBadges
      .map((item) => `<span class="badge badge-${item.level}">${escapeHtml(item.label)}</span>`)
      .join("");
  }

  const breakdownEl = document.getElementById("score-breakdown");
  if (breakdownEl) {
    breakdownEl.innerHTML = chips
      .map((chip) => `<span class="breakdown-chip">${escapeHtml(chip)}</span>`)
      .join("");
  }
}

function computeAssessment(v4, v6, env) {
  let score = 100;
  const chips = [];

  const v4Restricted = v4?.cc ? RESTRICTED_COUNTRIES.has(v4.cc) : true;
  const v6Restricted = v6?.cc ? RESTRICTED_COUNTRIES.has(v6.cc) : false;
  const dualMismatch = Boolean(v4 && v6 && v4.cc && v6.cc && v4.cc !== v6.cc);

  if (!v4) {
    score -= 45;
    chips.push("IPv4 探测失败 (-45)");
  } else if (v4Restricted) {
    score -= 45;
    chips.push(`IPv4 地区受限 ${v4.cc} (-45)`);
  } else {
    chips.push(`IPv4 地区合规 ${v4.cc} (OK)`);
  }

  if (!v6) {
    chips.push("未开启 IPv6 (无风险)");
  } else if (dualMismatch) {
    score -= 10;
    chips.push(`双栈地区不同 ${v4?.cc || "?"}/${v6.cc} (-10)`);
  } else if (v6Restricted) {
    score -= 8;
    chips.push(`IPv6 受限地区 ${v6.cc} (-8)`);
  } else {
    chips.push(`IPv6 双栈一致 ${v6.cc} (OK)`);
  }

  const primaryType = (v4?.type || v6?.type || "").toLowerCase();
  if (primaryType.includes("host")) {
    score -= 12;
    chips.push("机房 IDC IP (-12)");
  } else if (primaryType.includes("proxy")) {
    score -= 10;
    chips.push("代理标记 IP (-10)");
  } else if (primaryType.includes("res") || primaryType.includes("isp") || primaryType.includes("宽带")) {
    chips.push("住宅/宽带 IP (+0)");
  }

  if (!env.tzMatch && env.ipTz) {
    score -= 10;
    chips.push("时区不一致 (-10)");
  } else if (env.tzMatch) {
    chips.push("时区匹配 (OK)");
  }

  if (env.webrtcLeak) {
    score -= 15;
    chips.push("WebRTC 发现额外公网 IP (-15)");
  } else {
    chips.push("WebRTC 正常 (OK)");
  }

  score = Math.max(0, Math.min(100, score));

  const unlockBadges = ["ChatGPT", "Gemini", "Claude"].map((name) => {
    if (!v4) return { label: `${name}: 未知`, level: "neutral" };
    if (v4Restricted) return { label: `${name}: 受限 (${v4.cc})`, level: "bad" };
    if (dualMismatch || (v6 && v6Restricted)) {
      return { label: `${name}: 支持 (注意 IPv6)`, level: "warn" };
    }
    return { label: `${name}: 地区支持 (${v4.cc})`, level: "ok" };
  });

  let summary = "当前网络出口与浏览器环境基本自洽，适合访问主流海外 AI 服务。";
  if (!v4) {
    summary = "未能获取 IPv4 出口信息，请检查网络或代理设置。";
  } else if (v4Restricted) {
    summary = `当前 IPv4 位于 ${v4.country || v4.cc}，多数海外 AI 服务无法直接使用，建议切换至受支持节点。`;
  } else if (dualMismatch) {
    summary = `IPv4 出口支持使用，但 IPv6 位于 ${v6.cc}，部分同时支持 IPv6 的 AI 站点可能受 IPv6 路由影响。`;
  } else if (score < 85) {
    summary = "地区可用，但存在机房 IP、时区差异或 WebRTC 多地址差异，可按实用教程优化。";
  }

  return { score, summary, chips, unlockBadges };
}

async function renderWebRtcList(webrtc, knownExitIps, geoCache, currentRunId) {
  const container = document.getElementById("env-webrtc-list");
  if (!container) return { leak: false };

  if (!webrtc.supported) {
    container.innerHTML = `<div class="muted-text" style="margin:0">当前浏览器未启用 WebRTC。</div>`;
    return { leak: false };
  }

  const publicList = webrtc.publicIps.slice(0, 6);
  let uncachedNetworkBudget = 3;
  const publicGeoPairs = await Promise.all(
    publicList.map(async (ip) => {
      const alreadyKnown = geoCache.has(ip) || Boolean(getCachedGeo(ip));
      const canNetwork = alreadyKnown || uncachedNetworkBudget-- > 0;
      return { ip, geo: await lookupGeo(ip, geoCache, canNetwork) };
    })
  );

  if (currentRunId !== ipRunId) return { leak: false };

  const leaked = publicList.filter((ip) => !knownExitIps.has(ip));
  const rows = [];

  publicGeoPairs.forEach(({ ip, geo }) => {
    const isV6 = ip.includes(":");
    const isExit = knownExitIps.has(ip);
    const protoTag = `<span class="proto-tag ${isV6 ? "proto-v6" : "proto-v4"}">${isV6 ? "IPv6" : "IPv4"}</span>`;
    const statusBadge = isExit
      ? `<span class="badge badge-ok">与出口一致</span>`
      : `<span class="badge badge-warn">额外公网地址</span>`;
    const geoText = geo
      ? [geo.locationLabel, geo.org].filter(Boolean).join(" · ")
      : "地区解析略过或未知";

    rows.push(`
      <div class="webrtc-item">
        <div class="webrtc-item-top">
          <div style="display:flex;align-items:center;gap:6px;min-width:0;">
            ${protoTag}
            <code class="webrtc-ip mono">${escapeHtml(ip)}</code>
          </div>
          ${statusBadge}
        </div>
        <span class="webrtc-geo">${escapeHtml(geoText)}</span>
      </div>
    `);
  });

  webrtc.privateIps.slice(0, 3).forEach((ip) => {
    const isV6 = ip.includes(":");
    rows.push(`
      <div class="webrtc-item">
        <div class="webrtc-item-top">
          <div style="display:flex;align-items:center;gap:6px;min-width:0;">
            <span class="proto-tag ${isV6 ? "proto-v6" : "proto-v4"}">LAN</span>
            <code class="webrtc-ip mono">${escapeHtml(ip)}</code>
          </div>
          <span class="badge badge-neutral">局域网地址</span>
        </div>
        <span class="webrtc-geo">本地内网 / 虚拟网卡地址</span>
      </div>
    `);
  });

  if (rows.length === 0) {
    const msg = webrtc.hasMdns
      ? "已由浏览器 mDNS (.local) 隐藏真实地址，未暴露公网 IP。"
      : "未探测到公网或内网 IP 候选地址（安全）。";
    container.innerHTML = `<div class="muted-text" style="margin:0">${escapeHtml(msg)}</div>`;
  } else {
    container.innerHTML = rows.join("");
  }

  return { leak: leaked.length > 0 };
}

async function runSameOriginEdgeCheck(currentRunId) {
  const card = document.getElementById("worker-deep-card");
  const grid = document.getElementById("sub-diag-grid");
  const bodyEl = document.getElementById("cf-deep-body");
  if (!card || !grid || !bodyEl) return;

  try {
    const data = await fetchJsonWithTimeout(SAME_ORIGIN_API.IP, 2500);
    if (currentRunId !== ipRunId) return;
    if (!data || (!data.colo && !data.asn && !data.ip)) {
      throw new Error("Invalid edge response");
    }

    card.classList.remove("hidden");
    grid.classList.add("has-cf");
    setBadge("cf-status-badge", data.colo ? `CF · ${data.colo}` : "已连接", "ok");

    const riskRows = [];
    if (data.proxycheck) {
      riskRows.push(
        `<div><dt>ProxyCheck 风险</dt><dd>${escapeHtml(
          `${data.proxycheck.risk ?? "--"} 分 / proxy=${data.proxycheck.proxy ?? "no"} (${data.proxycheck.type || "unknown"})`
        )}</dd></div>`
      );
    }
    if (data.abuseipdb) {
      riskRows.push(
        `<div><dt>AbuseIPDB 滥用分</dt><dd>${escapeHtml(
          `${data.abuseipdb.abuseConfidenceScore ?? "--"}% (${data.abuseipdb.usageType || "unknown"})`
        )}</dd></div>`
      );
    }
    if (data.ipinfo) {
      riskRows.push(
        `<div><dt>IPinfo 归属</dt><dd>${escapeHtml(
          `${data.ipinfo.country || ""} ${data.ipinfo.city || ""} · ${data.ipinfo.org || ""}`
        )}</dd></div>`
      );
    }

    bodyEl.innerHTML = `
      <dl class="kv-list" style="width:100%">
        <div><dt>边缘节点 / Colo</dt><dd class="mono">${escapeHtml(data.colo || "--")}</dd></div>
        <div><dt>边缘观测 IP</dt><dd class="mono">${escapeHtml(data.ip || "--")}</dd></div>
        <div><dt>ASN / 组织</dt><dd class="mono">${escapeHtml(
          data.asn ? `AS${data.asn} ${data.asOrganization || ""}` : "--"
        )}</dd></div>
        <div><dt>TLS / HTTP</dt><dd class="mono">${escapeHtml(
          `${data.tlsVersion || "--"} / ${data.httpProtocol || "--"}`
        )}</dd></div>
        ${riskRows.join("")}
      </dl>
    `;
  } catch {
    if (currentRunId !== ipRunId) return;
    card.classList.add("hidden");
    grid.classList.remove("has-cf");
    bodyEl.innerHTML = "";
  }
}

export async function runIpDiagnostics() {
  const currentRunId = ++ipRunId;
  const geoCache = new Map();

  setBadge("v4-status-badge", "探测中", "neutral");
  setBadge("v6-status-badge", "探测中", "neutral");
  setBadge("cn-status-badge", "探测中", "neutral");
  setBadge("env-status-badge", "检测中", "neutral");
  setBadge("score-badge", "计算中", "neutral");

  const alertEl = document.getElementById("dual-stack-alert");
  if (alertEl) alertEl.classList.add("hidden");

  const [v4, v6, cnV4, cnV6, webrtc] = await Promise.all([
    detectIpStack(4, geoCache),
    detectIpStack(6, geoCache),
    detectChinaDomesticStack(4, geoCache),
    detectChinaDomesticStack(6, geoCache),
    probeWebRTC(),
  ]);

  if (currentRunId !== ipRunId) return;

  // Render IPv4
  if (v4) {
    setText("v4-ip", v4.ip);
    setText("v4-location", v4.locationLabel || "--");
    setText("v4-asn", [v4.asn, v4.org].filter(Boolean).join(" ") || "--");
    setText("v4-type", formatTypeLabel(v4.type));
    setText("v4-tz", v4.tz || "--");
    setBadge("v4-status-badge", v4.cc || "在线", RESTRICTED_COUNTRIES.has(v4.cc) ? "warn" : "ok");
  } else {
    setText("v4-ip", "未检测到 IPv4");
    setText("v4-location", "--");
    setText("v4-asn", "--");
    setText("v4-type", "--");
    setText("v4-tz", "--");
    setBadge("v4-status-badge", "不可达", "bad");
  }

  // Render IPv6
  if (v6) {
    setText("v6-ip", v6.ip);
    setText("v6-location", v6.locationLabel || "--");
    setText("v6-asn", [v6.asn, v6.org].filter(Boolean).join(" ") || "--");
    setText("v6-type", formatTypeLabel(v6.type));

    const mismatch = Boolean(v4 && v4.cc && v6.cc && v4.cc !== v6.cc);
    if (mismatch) {
      setText("v6-leak-note", `与 IPv4 (${v4.cc}) 地区不同，存在轻微泄漏风险`);
      setBadge("v6-status-badge", `${v6.cc} · 注意`, "warn");
    } else if (RESTRICTED_COUNTRIES.has(v6.cc)) {
      setText("v6-leak-note", `当前 IPv6 位于受限地区 (${v6.cc})`);
      setBadge("v6-status-badge", `${v6.cc} · 提示`, "warn");
    } else {
      setText("v6-leak-note", "与 IPv4 归属地一致");
      setBadge("v6-status-badge", `${v6.cc || "在线"} · 正常`, "ok");
    }
  } else {
    setText("v6-ip", "未检测到 IPv6 出口");
    setText("v6-location", "当前网络仅 IPv4");
    setText("v6-asn", "--");
    setText("v6-type", "--");
    setText("v6-leak-note", "无 IPv6 风险");
    setBadge("v6-status-badge", "纯 IPv4", "info");
  }

  if (alertEl && v4 && v6 && v4.cc && v6.cc && v4.cc !== v6.cc) {
    alertEl.className = "alert-banner alert-warn";
    alertEl.innerHTML = `
      <div>
        <strong>IPv6 双栈提示：</strong>
        IPv4 出口在 <code>${escapeHtml(v4.country || v4.cc)} (${escapeHtml(v4.cc)})</code>，IPv6 出口在
        <code>${escapeHtml(v6.country || v6.cc)} (${escapeHtml(v6.cc)})</code>。
        访问同时支持 IPv6 的海外 AI 站点时存在分流风险，如遇地区拦截可尝试在代理中接管或关闭 IPv6。
      </div>
    `;
  }

  // Render China Domestic IPv4 & IPv6
  if (cnV4) {
    setText("cn-v4-ip", cnV4.ip);
    setText("cn-v4-location", cnV4.location);
  } else {
    setText("cn-v4-ip", "未检测到境内 IPv4");
    setText("cn-v4-location", "直连接口超时或当前为全局代理");
  }

  if (cnV6) {
    setText("cn-v6-ip", cnV6.ip);
    setText("cn-v6-location", cnV6.location);
  } else {
    setText("cn-v6-ip", "未检测到境内 IPv6");
    setText("cn-v6-location", "当前网络未启用 IPv6 或不可达");
  }

  const hasSplitV4 = Boolean(cnV4 && v4 && cnV4.ip !== v4.ip);
  const hasSplitV6 = Boolean(cnV6 && v6 && cnV6.ip !== v6.ip);
  if (!cnV4 && !cnV6) {
    setText("cn-split-note", "境内直连接口均超时");
    setBadge("cn-status-badge", "超时", "neutral");
  } else if (hasSplitV4 || hasSplitV6) {
    const parts = [];
    if (hasSplitV4) parts.push("IPv4 已分流");
    if (hasSplitV6) parts.push("IPv6 已分流");
    if (cnV6 && v6 && cnV6.ip === v6.ip && hasSplitV4) parts.push("IPv6 直连");
    setText("cn-split-note", parts.join(" · "));
    setBadge("cn-status-badge", "已分流", "ok");
  } else {
    setText("cn-split-note", "境内直连与主力出口地址一致");
    setBadge("cn-status-badge", "同出口", "info");
  }

  // Browser consistency & Multi-IP WebRTC
  const browserTz = Intl.DateTimeFormat().resolvedOptions().timeZone || "未知";
  const ipTz = v4?.tz || "";
  const tzMatch = Boolean(ipTz && browserTz === ipTz);
  const langs = Array.isArray(navigator.languages) && navigator.languages.length
    ? navigator.languages.slice(0, 3).join(", ")
    : navigator.language || "未知";

  setText("env-tz", browserTz);
  setText(
    "env-tz-match",
    !ipTz ? "缺少出口时区对照" : tzMatch ? "完全一致" : `与出口 (${ipTz}) 不一致`
  );
  setText("env-lang", langs);

  const knownExitIps = new Set([v4?.ip, v6?.ip, cnV4?.ip, cnV6?.ip].filter(Boolean));
  const webrtcRes = await renderWebRtcList(webrtc, knownExitIps, geoCache, currentRunId);
  if (currentRunId !== ipRunId) return;

  const webrtcLeak = Boolean(webrtcRes?.leak);
  const envIssues = (ipTz && !tzMatch ? 1 : 0) + (webrtcLeak ? 1 : 0);
  setBadge(
    "env-status-badge",
    envIssues === 0 ? "环境一致" : `发现 ${envIssues} 项差异`,
    envIssues === 0 ? "ok" : "warn"
  );

  const assessment = computeAssessment(v4, v6, {
    tzMatch,
    ipTz,
    webrtcLeak,
  });
  renderScoreGauge(assessment.score, assessment.summary, assessment.chips, assessment.unlockBadges);

  await runSameOriginEdgeCheck(currentRunId);
}
