/**
 * AI Radar - Same-Origin Cloudflare Worker Backend
 * Endpoints:
 *   GET  /health                -> Edge connectivity test & CF colo info
 *   GET  /api/ip                -> Requesting client CF telemetry + optional risk DB enrichment
 *   GET  /api/ip-geo            -> Cached HTTPS proxy for ip-api.com (avoids Mixed Content on HTTPS)
 *   GET  /api/myip              -> Plain-text Chinese IP + geolocation (curl https://www.cqcet.vip/api/myip)
 *   GET  /api/status            -> Cached official status aggregation in exact order:
 *                                  OpenAI -> Claude -> Gemini -> Grok -> Muse -> GitHub -> Cloudflare -> Qwen -> DeepSeek -> Kimi
 *   GET  /api/ip-quality?ip=... -> IP quality summary + KV /24 C-class heatmap + optional risk secrets
 *   GET  /api/turnstile-config  -> Public Turnstile enabled status & sitekey
 *   POST /api/turnstile-verify  -> Canonical Cloudflare Turnstile Siteverify endpoint
 *   GET  /api/dig?domain=...    -> Multi-DoH DNS consistency, DNSSEC, SPF/DMARC check
 *   GET  /api/rdap?domain=...   -> Cached IANA RDAP registration lookup
 *   GET  /api/https-check?domain=... -> HTTP->HTTPS redirect, 6 security headers, HTTP/3 & optional crt.sh cert
 *   GET  /api/asn?q=...         -> Cached RIPEstat IP/ASN overview, neighbours & announced prefixes
 *   GET  https?://test.cqcet.vip/ -> Plain-text Chinese IP + geolocation (curl test.cqcet.vip)
 *
 * Optional KV Binding:
 *   - IP_LIST_KV          : Workers KV namespace populated daily by scripts/sync_ip_lists.py
 *
 * Optional Worker Secrets / Vars (leave unset if not needed):
 *   - TURNSTILE_SITEKEY   : Public Turnstile widget sitekey (plain var or secret)
 *   - TURNSTILE_SECRET    : Turnstile secret key (Secret!)
 *   - TURNSTILE_HOSTNAMES : Comma-separated allowed hostnames (default: www.cqcet.vip,cqcet.vip)
 *   - PROXYCHECK_KEY      : https://proxycheck.io/
 *   - ABUSEIPDB_KEY       : https://www.abuseipdb.com/
 *   - IPINFO_TOKEN        : https://ipinfo.io/
 */

const IPAPI_FIELDS =
  "status,message,country,countryCode,regionName,city,isp,org,as,timezone,hosting,proxy,mobile,query";

const LIST_BITS = [
  { key: "ipsum", bit: 1, label: "IPsum 恶意评分" },
  { key: "spamhaus", bit: 2, label: "Spamhaus DROP" },
  { key: "tor", bit: 4, label: "Tor 出口" },
  { key: "vpn", bit: 8, label: "X4BNet VPN" },
  { key: "datacenter", bit: 16, label: "X4BNet 机房段" },
  { key: "firehol", bit: 32, label: "FireHOL Level 1" },
];

const MALICIOUS_MASK = 1 | 2 | 32; // ipsum | spamhaus | firehol

const ALLOWED_DIG_TYPES = new Set(["A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA", "SOA"]);
const DNS_TYPE_NAMES = {
  1: "A",
  2: "NS",
  5: "CNAME",
  6: "SOA",
  15: "MX",
  16: "TXT",
  28: "AAAA",
  43: "DS",
  257: "CAA",
};

const COUNTRY_CODE_ZH = {
  CN: "中国",
  HK: "中国香港",
  TW: "中国台湾",
  MO: "中国澳门",
  US: "美国",
  JP: "日本",
  SG: "新加坡",
  KR: "韩国",
  GB: "英国",
  UK: "英国",
  DE: "德国",
  FR: "法国",
  NL: "荷兰",
  CA: "加拿大",
  AU: "澳大利亚",
  NZ: "新西兰",
  RU: "俄罗斯",
  IN: "印度",
  MY: "马来西亚",
  TH: "泰国",
  VN: "越南",
  ID: "印度尼西亚",
  PH: "菲律宾",
  CH: "瑞士",
  SE: "瑞典",
  NO: "挪威",
  FI: "芬兰",
  DK: "丹麦",
  IT: "意大利",
  ES: "西班牙",
  PL: "波兰",
  IE: "爱尔兰",
  BR: "巴西",
  MX: "墨西哥",
  AE: "阿联酋",
  TR: "土耳其",
  IL: "以色列",
  UA: "乌克兰",
  ZA: "南非",
};

const RESTRICTED_CC = new Set(["CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU"]);

function dedupeLocParts(parts) {
  const out = [];
  parts.forEach((p) => {
    const clean = String(p || "").trim();
    if (!clean) return;
    const norm = clean.replace(/(省|市|自治区|特别行政区)$/u, "");
    const exists = out.some(
      (prev) => prev === clean || prev.replace(/(省|市|自治区|特别行政区)$/u, "") === norm
    );
    if (!exists) out.push(clean);
  });
  return out;
}

function localizeIspToZh(raw) {
  let text = String(raw || "").trim();
  if (!text) return "";
  const rules = [
    [/Chinanet|China Telecom(?:\s*(?:\(Group\)|Group))?|CHINATELECOM/gi, "中国电信"],
    [/China Unicom(?:\s*(?:\(China169\)|China169|Group))?|CNCGROUP|UNICOM/gi, "中国联通"],
    [/China Mobile(?:\s*(?:Communications(?:\s*Corporation)?|Group))?|CMNET|CMCC/gi, "中国移动"],
    [/China Education and Research Network|CERNET/gi, "中国教育网"],
    [/China Broadcasting Network|CBN/gi, "中国广电"],
    [/Alibaba\s*(?:Cloud|\(China\))?|Aliyun|AliDNS/gi, "阿里云"],
    [/Tencent\s*Cloud|DNSPod/gi, "腾讯云"],
    [/Amazon\s*(?:Web\s*Services|Technologies,?\s*Inc\.?|\.com)|AWS/gi, "亚马逊云"],
    [/Google\s*LLC|Google\s*Cloud/gi, "Google"],
    [/Cloudflare(?:,?\s*Inc\.?)?/gi, "Cloudflare"],
  ];
  for (const [pattern, replacement] of rules) {
    text = text.replace(pattern, replacement);
  }
  return text.replace(/\s{2,}/g, " ").trim();
}

function corsHeaders(request) {
  const origin = request.headers.get("Origin") || "*";
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
}

function jsonResponse(request, data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...corsHeaders(request),
      ...extraHeaders,
    },
  });
}

async function fetchJsonSafe(url, headers = {}, timeoutMs = 4800) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { headers, signal: controller.signal });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function isValidIp(ip) {
  return /^[0-9a-fA-F:.]{3,45}$/.test(ip);
}

function parseIpv4Octets(ip) {
  const parts = String(ip || "").trim().split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
  if (nums.some((n) => n < 0 || n > 255)) return null;
  return nums;
}

function isValidDomain(domain) {
  if (!domain || domain.length > 253) return false;
  return /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(domain);
}

function normalizeDomainInput(raw) {
  let s = String(raw || "").trim().toLowerCase();
  if (!s) return "";
  try {
    if (s.includes("://")) {
      s = new URL(s).hostname.toLowerCase();
    } else if (s.includes("/")) {
      s = s.split("/")[0].toLowerCase();
    }
  } catch {
    return "";
  }
  s = s.replace(/\.+$/, "");
  return isValidDomain(s) ? s : "";
}

async function fetchStatuspageItem(key, name, statusUrl, incidentsUrl, page) {
  const [statusData, incData] = await Promise.all([
    fetchJsonSafe(statusUrl, {}, 4800),
    fetchJsonSafe(incidentsUrl, {}, 4800),
  ]);

  const incidents = Array.isArray(incData?.incidents)
    ? incData.incidents.slice(0, 20).map((inc) => ({
        name: inc.name || "Service incident",
        impact: inc.impact || "minor",
        start: inc.created_at || inc.started_at || "",
        end: inc.resolved_at || (inc.status === "resolved" ? inc.updated_at : "") || "",
      }))
    : [];

  if (!statusData?.status) {
    return {
      key,
      name,
      indicator: "unknown",
      description: "Status feed unavailable",
      page,
      mode: "incidents",
      incidents,
    };
  }

  return {
    key,
    name,
    indicator: statusData.status.indicator || "none",
    description: statusData.status.description || "All Systems Operational",
    page: statusData.page?.url || page,
    mode: "incidents",
    incidents,
  };
}

async function fetchGeminiItem() {
  const gcpIncidents = await fetchJsonSafe("https://status.cloud.google.com/incidents.json", {}, 4800);
  if (!Array.isArray(gcpIncidents)) {
    return {
      key: "gemini",
      name: "Gemini",
      indicator: "unknown",
      description: "Status feed unavailable",
      page: "https://status.cloud.google.com/",
      mode: "incidents",
      incidents: [],
    };
  }

  const matched = gcpIncidents.filter((inc) =>
    /vertex|gemini|ai platform|generative/i.test(`${inc.service_name || ""} ${inc.external_desc || ""}`)
  );
  const active = matched.find((inc) => !inc.end);
  const incidents = matched.slice(0, 20).map((inc) => ({
    name: inc.external_desc || inc.service_name || "Vertex/Gemini Incident",
    impact: inc.severity === "high" ? "major" : "minor",
    start: inc.begin || inc.created || "",
    end: inc.end || "",
  }));

  return {
    key: "gemini",
    name: "Gemini",
    indicator: active ? "minor" : "none",
    description: active ? active.external_desc || "Active Vertex/Gemini incident" : "No active Vertex/Gemini incidents",
    page: "https://status.cloud.google.com/",
    mode: "incidents",
    incidents,
  };
}

async function fetchQwenItem() {
  const data = await fetchJsonSafe("https://status.aliyun.com/api/status/listHistoryEvent", {}, 4800);
  if (!Array.isArray(data?.data)) {
    return {
      key: "qwen",
      name: "Qwen",
      indicator: "link_only",
      description: "点击前往阿里云官方状态页查看",
      page: "https://status.aliyun.com/",
      mode: "official_link",
      incidents: [],
    };
  }

  const events = data.data.slice(0, 20);
  const incidents = events.map((ev) => ({
    name: ev.title || "Alibaba Cloud Event",
    impact: /critical|major/i.test(ev.eventType || "") ? "major" : "minor",
    start: ev.startTime ? new Date(ev.startTime).toISOString() : "",
    end: ev.endTime ? new Date(ev.endTime).toISOString() : "",
  }));

  const active = events.find((ev) => ev.startTime && !ev.endTime);

  return {
    key: "qwen",
    name: "Qwen",
    indicator: active ? "minor" : "none",
    description: active ? active.title || "Active Alibaba Cloud event" : "阿里云服务运行正常",
    page: "https://status.aliyun.com/",
    mode: "incidents",
    incidents,
  };
}

async function fetchDeepSeekItem() {
  return {
    key: "deepseek",
    name: "DeepSeek",
    indicator: "link_only",
    description: "官网基于 Flashduty 未开放公共 JSON，点击前往 status.deepseek.com 查看",
    page: "https://status.deepseek.com/",
    mode: "official_link",
    incidents: [],
  };
}

async function fetchRiskEnrichment(ip, env) {
  const extra = {};
  const tasks = [];

  if (env.PROXYCHECK_KEY) {
    tasks.push(
      fetchJsonSafe(
        `https://proxycheck.io/v2/${encodeURIComponent(ip)}?key=${encodeURIComponent(
          env.PROXYCHECK_KEY
        )}&vpn=1&asn=1&risk=1`
      ).then((data) => {
        const item = data?.[ip];
        if (item) {
          extra.proxycheck = {
            proxy: item.proxy,
            type: item.type,
            risk: item.risk,
            provider: item.provider,
          };
        }
      })
    );
  }

  if (env.ABUSEIPDB_KEY) {
    tasks.push(
      fetchJsonSafe(
        `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
        { Key: env.ABUSEIPDB_KEY, Accept: "application/json" }
      ).then((data) => {
        if (data?.data) {
          extra.abuseipdb = {
            abuseConfidenceScore: data.data.abuseConfidenceScore,
            usageType: data.data.usageType,
            isp: data.data.isp,
            totalReports: data.data.totalReports,
          };
        }
      })
    );
  }

  if (env.IPINFO_TOKEN) {
    tasks.push(
      fetchJsonSafe(
        `https://ipinfo.io/${encodeURIComponent(ip)}/json?token=${encodeURIComponent(env.IPINFO_TOKEN)}`
      ).then((data) => {
        if (data && !data.error) {
          extra.ipinfo = {
            country: data.country,
            city: data.city,
            org: data.org,
            timezone: data.timezone,
          };
        }
      })
    );
  }

  if (tasks.length) {
    await Promise.all(tasks);
  }
  return extra;
}

async function handleIp(request, env) {
  const ip = request.headers.get("CF-Connecting-IP") || "";
  const cf = request.cf || {};

  const payload = {
    ip,
    country: cf.country || "",
    city: cf.city || "",
    region: cf.region || "",
    timezone: cf.timezone || "",
    asn: cf.asn || null,
    asOrganization: cf.asOrganization || "",
    colo: cf.colo || "",
    httpProtocol: cf.httpProtocol || "",
    tlsVersion: cf.tlsVersion || "",
    tlsCipher: cf.tlsCipher || "",
    clientTcpRtt: typeof cf.clientTcpRtt === "number" ? cf.clientTcpRtt : null,
  };

  if (ip) {
    const extra = await fetchRiskEnrichment(ip, env);
    Object.assign(payload, extra);
  }

  return jsonResponse(request, payload, 200, { "Cache-Control": "no-store" });
}

async function lookupIpGeoData(ip, ctx) {
  const cache = caches.default;
  const cacheKey = new Request(`https://ai-radar-internal.local/api/ip-geo/${encodeURIComponent(ip)}`);
  const cached = await cache.match(cacheKey);
  if (cached) {
    return await cached.json();
  }

  const data = await fetchJsonSafe(
    `http://ip-api.com/json/${encodeURIComponent(ip)}?lang=zh-CN&fields=${encodeURIComponent(IPAPI_FIELDS)}`,
    {},
    4500
  );
  if (!data || data.status !== "success") {
    return null;
  }

  const toCache = new Response(JSON.stringify(data), {
    headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=600" },
  });
  ctx.waitUntil(cache.put(cacheKey, toCache));
  return data;
}

async function handleIpGeo(request, ctx) {
  const url = new URL(request.url);
  const ip = (url.searchParams.get("ip") || request.headers.get("CF-Connecting-IP") || "").trim();
  if (!isValidIp(ip)) {
    return jsonResponse(request, { status: "fail", message: "Invalid IP" }, 400);
  }

  const data = await lookupIpGeoData(ip, ctx);
  if (!data) {
    return jsonResponse(request, { status: "fail", message: "Upstream unavailable" }, 502);
  }

  return jsonResponse(request, data, 200, { "Cache-Control": "public, max-age=600" });
}

async function handleMyIp(request, ctx) {
  const url = new URL(request.url);
  const queryIp = (url.searchParams.get("ip") || "").trim();
  const headerIp = (request.headers.get("CF-Connecting-IP") || "").trim();
  const ip = queryIp && isValidIp(queryIp) ? queryIp : headerIp;

  if (!ip) {
    return new Response("无法识别当前 IP\n", {
      status: 400,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
        ...corsHeaders(request),
      },
    });
  }

  const data = await lookupIpGeoData(ip, ctx);
  let loc = "";
  let isp = "";

  if (data) {
    const cc = String(data.countryCode || "").toUpperCase();
    const country = data.country || COUNTRY_CODE_ZH[cc] || cc;
    loc = dedupeLocParts([country, data.regionName, data.city]).join(" ");
    isp = localizeIspToZh(data.isp || data.org || "");
  } else {
    const cf = request.cf || {};
    const cc = String(cf.country || "").toUpperCase();
    const country = COUNTRY_CODE_ZH[cc] || cc;
    loc = dedupeLocParts([country, cf.region, cf.city]).join(" ");
    isp = localizeIspToZh(cf.asOrganization || "");
  }

  const originText = [loc, isp].filter(Boolean).join("  ") || "未知";
  const line = `当前 IP：${ip}  来自于：${originText}\n`;

  return new Response(line, {
    status: 200,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      ...corsHeaders(request),
    },
  });
}

async function fetchMuseItem() {
  const page = "https://muse.ai/";
  const probe = async (method) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4500);
    try {
      return await fetch(page, { method, redirect: "follow", signal: controller.signal });
    } finally {
      clearTimeout(timer);
    }
  };

  try {
    let res = await probe("HEAD");
    if (res.status === 405) {
      res = await probe("GET");
    }
    if (res.status >= 200 && res.status < 400) {
      return {
        key: "muse",
        name: "Muse",
        indicator: "none",
        description: "官网可达（muse.ai），Meta 暂未开放独立公共 Status JSON",
        page,
        mode: "official_link",
        incidents: [],
      };
    }
    if (res.status === 401 || res.status === 403 || res.status === 429) {
      return {
        key: "muse",
        name: "Muse",
        indicator: "link_only",
        description: `官网返回访问校验 (HTTP ${res.status})，点击前往 muse.ai 查看`,
        page,
        mode: "official_link",
        incidents: [],
      };
    }
    return {
      key: "muse",
      name: "Muse",
      indicator: "major",
      description: `官网响应异常 (HTTP ${res.status})，点击前往 muse.ai 查看`,
      page,
      mode: "official_link",
      incidents: [],
    };
  } catch {
    return {
      key: "muse",
      name: "Muse",
      indicator: "major",
      description: "官网探测超时或不可达，点击前往 muse.ai 查看",
      page,
      mode: "official_link",
      incidents: [],
    };
  }
}

async function handleStatus(request, ctx) {
  const cache = caches.default;
  const cacheKey = new Request("https://ai-radar-internal.local/api/status-v4");
  const cached = await cache.match(cacheKey);
  if (cached) {
    const data = await cached.json();
    return jsonResponse(request, data, 200, { "Cache-Control": "public, max-age=60" });
  }

  // Exact order: OpenAI -> Claude -> Gemini -> Grok -> Muse -> GitHub -> Cloudflare -> Qwen -> DeepSeek -> Kimi
  const services = await Promise.all([
    fetchStatuspageItem(
      "openai",
      "OpenAI",
      "https://status.openai.com/api/v2/summary.json",
      "https://status.openai.com/api/v2/incidents.json",
      "https://status.openai.com"
    ),
    fetchStatuspageItem(
      "claude",
      "Claude",
      "https://status.claude.com/api/v2/summary.json",
      "https://status.claude.com/api/v2/incidents.json",
      "https://status.claude.com"
    ),
    fetchGeminiItem(),
    fetchStatuspageItem(
      "grok",
      "Grok",
      "https://status.x.ai/api/compat/status.json",
      "https://status.x.ai/api/compat/incidents.json",
      "https://status.x.ai"
    ),
    fetchMuseItem(),
    fetchStatuspageItem(
      "github",
      "GitHub",
      "https://www.githubstatus.com/api/v2/summary.json",
      "https://www.githubstatus.com/api/v2/incidents.json",
      "https://www.githubstatus.com"
    ),
    fetchStatuspageItem(
      "cloudflare",
      "Cloudflare",
      "https://www.cloudflarestatus.com/api/v2/summary.json",
      "https://www.cloudflarestatus.com/api/v2/incidents.json",
      "https://www.cloudflarestatus.com"
    ),
    fetchQwenItem(),
    fetchDeepSeekItem(),
    fetchStatuspageItem(
      "kimi",
      "Kimi",
      "https://status.moonshot.cn/api/v2/status.json",
      "https://status.moonshot.cn/api/v2/incidents.json",
      "https://status.moonshot.cn"
    ),
  ]);

  const body = { updatedAt: new Date().toISOString(), services };
  const toCache = new Response(JSON.stringify(body), {
    headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=60" },
  });
  ctx.waitUntil(cache.put(cacheKey, toCache));

  return jsonResponse(request, body, 200, { "Cache-Control": "public, max-age=60" });
}

/* ---------------- Turnstile Live Verification ---------------- */

function handleTurnstileConfig(request, env) {
  const sitekey = String(env.TURNSTILE_SITEKEY || "").trim();
  const hasSecret = Boolean(String(env.TURNSTILE_SECRET || "").trim());
  return jsonResponse(
    request,
    {
      enabled: Boolean(sitekey && hasSecret),
      sitekey: sitekey && hasSecret ? sitekey : "",
    },
    200,
    { "Cache-Control": "public, max-age=300" }
  );
}

async function handleTurnstileVerify(request, env) {
  if (request.method !== "POST") {
    return jsonResponse(request, { ok: false, error: "Method Not Allowed" }, 405, {
      "Cache-Control": "no-store",
    });
  }

  const secret = String(env.TURNSTILE_SECRET || "").trim();
  if (!secret) {
    return jsonResponse(request, { ok: false, error: "Turnstile secret not configured" }, 503, {
      "Cache-Control": "no-store",
    });
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse(request, { ok: false, error: "Invalid JSON body" }, 400, {
      "Cache-Control": "no-store",
    });
  }

  const token = body?.token;
  if (typeof token !== "string" || token.length === 0 || token.length > 2048) {
    return jsonResponse(request, { ok: false, error: "Invalid Turnstile token" }, 400, {
      "Cache-Control": "no-store",
    });
  }

  const expectedAction = "ip_quality_check";
  const allowedHostnames = new Set(
    String(env.TURNSTILE_HOSTNAMES || "www.cqcet.vip,cqcet.vip")
      .split(",")
      .map((h) => h.trim().toLowerCase())
      .filter(Boolean)
  );
  const clientIp = request.headers.get("CF-Connecting-IP") || "";

  let result;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    let r;
    try {
      r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        signal: controller.signal,
        body: new URLSearchParams({
          secret,
          response: token,
          remoteip: clientIp,
        }),
      });
    } finally {
      clearTimeout(timer);
    }
    if (!r.ok) {
      throw new Error(`siteverify HTTP ${r.status}`);
    }
    result = await r.json();
  } catch {
    return jsonResponse(request, { ok: false, error: "Turnstile verification failed" }, 403, {
      "Cache-Control": "no-store",
    });
  }

  const hostname = String(result?.hostname || "").toLowerCase();
  const valid = Boolean(
    result?.success === true &&
      result?.action === expectedAction &&
      allowedHostnames.has(hostname)
  );

  return jsonResponse(
    request,
    {
      ok: valid,
      success: Boolean(result?.success),
      challengeTs: result?.challenge_ts || "",
      hostname: result?.hostname || "",
      action: result?.action || "",
      errorCodes: Array.isArray(result?.["error-codes"]) ? result["error-codes"] : [],
      ip: clientIp,
    },
    valid ? 200 : 403,
    { "Cache-Control": "no-store" }
  );
}

/* ---------------- IP Quality + KV /24 Heatmap ---------------- */

async function getKvJsonCached(kv, key, ctx, maxAge = 21600) {
  const cache = caches.default;
  const cacheKey = new Request(`https://ai-radar-internal.local/kv/${encodeURIComponent(key)}`);
  const cached = await cache.match(cacheKey);
  if (cached) {
    return await cached.json();
  }
  const value = await kv.get(key, "json");
  if (value === null || value === undefined) {
    return null;
  }
  ctx.waitUntil(
    cache.put(
      cacheKey,
      new Response(JSON.stringify(value), {
        headers: { "Content-Type": "application/json", "Cache-Control": `public, max-age=${maxAge}` },
      })
    )
  );
  return value;
}

function buildCClassHeatmap(shard, octets) {
  const [, b, c, d] = octets;
  const c24Start = (b << 16) | (c << 8);
  const c24End = c24Start + 255;
  const bitmap = new Uint8Array(256);

  const ranges = Array.isArray(shard?.r) ? shard.r : [];
  let lo = 0;
  let hi = ranges.length - 1;
  let firstRange = ranges.length;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (ranges[mid][1] >= c24Start) {
      firstRange = mid;
      hi = mid - 1;
    } else {
      lo = mid + 1;
    }
  }
  for (let i = firstRange; i < ranges.length; i++) {
    const [rs, re, mask] = ranges[i];
    if (rs > c24End) break;
    const s = Math.max(rs, c24Start) - c24Start;
    const e = Math.min(re, c24End) - c24Start;
    for (let j = s; j <= e; j++) {
      bitmap[j] |= mask;
    }
  }

  const points = Array.isArray(shard?.p) ? shard.p : [];
  lo = 0;
  hi = points.length - 1;
  let firstPoint = points.length;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (points[mid][0] >= c24Start) {
      firstPoint = mid;
      hi = mid - 1;
    } else {
      lo = mid + 1;
    }
  }
  for (let i = firstPoint; i < points.length; i++) {
    const [offset, mask] = points[i];
    if (offset > c24End) break;
    bitmap[offset - c24Start] |= mask;
  }

  const targetMask = bitmap[d];
  const stats = {
    clean: 0,
    flagged: 0,
    malicious: 0,
    ipsum: 0,
    spamhaus: 0,
    tor: 0,
    vpn: 0,
    datacenter: 0,
    firehol: 0,
  };
  for (let i = 0; i < 256; i++) {
    const m = bitmap[i];
    if (m === 0) {
      stats.clean += 1;
    } else {
      stats.flagged += 1;
      if (m & MALICIOUS_MASK) stats.malicious += 1;
      if (m & 1) stats.ipsum += 1;
      if (m & 2) stats.spamhaus += 1;
      if (m & 4) stats.tor += 1;
      if (m & 8) stats.vpn += 1;
      if (m & 16) stats.datacenter += 1;
      if (m & 32) stats.firehol += 1;
    }
  }

  const tags = LIST_BITS.filter((item) => (targetMask & item.bit) !== 0).map((item) => ({
    key: item.key,
    label: item.label,
  }));

  return {
    prefix: `${octets[0]}.${octets[1]}.${octets[2]}.0/24`,
    targetIndex: d,
    targetMask,
    tags,
    stats,
    cClass: Array.from(bitmap),
  };
}

function computeQualityScore(geo, extra, targetMask, cStats) {
  let risk = 5;
  const cc = String(geo?.countryCode || "").toUpperCase();
  const isHosting = Boolean(geo?.hosting || (targetMask & 16));
  const isProxy = Boolean(geo?.proxy || (targetMask & 8));
  const isTor = Boolean(targetMask & 4);
  const isMalicious = Boolean(targetMask & MALICIOUS_MASK);

  if (isTor) risk += 55;
  if (isMalicious) risk += 45;
  if (isProxy) risk += 20;
  if (isHosting) risk += 15;
  if (cStats && cStats.malicious >= 10) risk += 15;
  else if (cStats && cStats.malicious >= 3) risk += 8;

  if (typeof extra?.proxycheck?.risk === "number") {
    risk = Math.max(risk, Math.min(100, Math.round(extra.proxycheck.risk)));
  }
  if (typeof extra?.abuseipdb?.abuseConfidenceScore === "number") {
    risk = Math.max(risk, Math.min(100, Math.round(extra.abuseipdb.abuseConfidenceScore)));
  }

  risk = Math.max(0, Math.min(100, risk));
  const riskLevel = risk >= 65 ? "高风险" : risk >= 35 ? "中风险" : risk >= 15 ? "低风险" : "极纯净";

  const scenarios = {
    ai: isTor || isMalicious
      ? "高危拦截"
      : RESTRICTED_CC.has(cc)
        ? `地区受限 (${cc})`
        : isHosting || isProxy
          ? "可用（注意风控）"
          : "推荐",
    streaming: isTor || isMalicious ? "易被封锁" : isHosting ? "可能仅自制剧" : "较友好",
    captcha: risk >= 55 ? "高概率弹盾" : risk >= 25 ? "偶尔校验" : "顺畅通过",
    mail: isTor || isMalicious || isHosting ? "易进垃圾箱" : "较正常",
  };

  return { riskScore: risk, riskLevel, scenarios };
}

async function handleIpQuality(request, env, ctx) {
  const url = new URL(request.url);
  const ip = (url.searchParams.get("ip") || request.headers.get("CF-Connecting-IP") || "").trim();
  if (!isValidIp(ip)) {
    return jsonResponse(request, { ok: false, error: "Invalid IP address" }, 400);
  }

  const cache = caches.default;
  const cacheKey = new Request(`https://ai-radar-internal.local/api/ip-quality-v1/${encodeURIComponent(ip)}`);
  const cached = await cache.match(cacheKey);
  if (cached) {
    return jsonResponse(request, await cached.json(), 200, { "Cache-Control": "public, max-age=300" });
  }

  const [geo, extra] = await Promise.all([
    lookupIpGeoData(ip, ctx),
    fetchRiskEnrichment(ip, env),
  ]);

  let kvStatus = "unbound";
  let meta = null;
  let heatmap = null;
  const octets = parseIpv4Octets(ip);

  if (!env.IP_LIST_KV) {
    kvStatus = "unbound";
  } else if (!octets) {
    kvStatus = "ipv6_unsupported";
  } else {
    const [kvMeta, shard] = await Promise.all([
      getKvJsonCached(env.IP_LIST_KV, "meta", ctx, 21600),
      getKvJsonCached(env.IP_LIST_KV, `b:${octets[0]}`, ctx, 21600),
    ]);
    meta = kvMeta;
    if (shard) {
      kvStatus = "ready";
      heatmap = buildCClassHeatmap(shard, octets);
    } else {
      kvStatus = "empty";
    }
  }

  const summary = computeQualityScore(
    geo,
    extra,
    heatmap?.targetMask || 0,
    heatmap?.stats || null
  );

  const payload = {
    ok: true,
    ip,
    isIpv4: Boolean(octets),
    geo: geo
      ? {
          countryCode: geo.countryCode || "",
          country: geo.country || "",
          regionName: geo.regionName || "",
          city: geo.city || "",
          isp: localizeIspToZh(geo.isp || ""),
          org: localizeIspToZh(geo.org || ""),
          as: geo.as || "",
          timezone: geo.timezone || "",
          hosting: Boolean(geo.hosting),
          proxy: Boolean(geo.proxy),
          mobile: Boolean(geo.mobile),
        }
      : null,
    external: extra,
    kvStatus,
    listMeta: meta
      ? {
          updatedAt: meta.updatedAt || "",
          totalRanges: meta.totalRanges || 0,
          totalPoints: meta.totalPoints || 0,
          sources: meta.sources || {},
        }
      : null,
    tags: heatmap?.tags || [],
    heatmap,
    ...summary,
  };

  ctx.waitUntil(
    cache.put(
      cacheKey,
      new Response(JSON.stringify(payload), {
        headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=300" },
      })
    )
  );

  return jsonResponse(request, payload, 200, { "Cache-Control": "public, max-age=300" });
}

/* ---------------- Domain Dig (Multi-DoH) & RDAP ---------------- */

const DIG_RESOLVERS = [
  { key: "cloudflare", name: "Cloudflare", url: "https://cloudflare-dns.com/dns-query", accept: "application/dns-json" },
  { key: "google", name: "Google", url: "https://dns.google/resolve", accept: "application/json" },
  { key: "alidns", name: "阿里 AliDNS", url: "https://dns.alidns.com/resolve", accept: "application/json" },
  { key: "dnspod", name: "腾讯 DNSPod", url: "https://doh.pub/dns-query", accept: "application/dns-json" },
];

async function queryDoh(resolver, name, type) {
  const target = `${resolver.url}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  const data = await fetchJsonSafe(target, { Accept: resolver.accept }, 4500);
  if (!data || typeof data.Status !== "number") {
    return { ok: false, ad: false, status: -1, answers: [] };
  }
  const answers = Array.isArray(data.Answer)
    ? data.Answer.map((a) => ({
        name: a.name || name,
        type: DNS_TYPE_NAMES[a.type] || String(a.type),
        ttl: a.TTL ?? 0,
        data: String(a.data || "").replace(/^"|"$/g, ""),
      }))
    : [];
  return { ok: true, ad: Boolean(data.AD), status: data.Status, answers };
}

async function handleDig(request, ctx) {
  const url = new URL(request.url);
  const domain = normalizeDomainInput(url.searchParams.get("domain") || "");
  if (!domain) {
    return jsonResponse(request, { ok: false, error: "请输入有效域名（例如 example.com）" }, 400);
  }

  const rawTypes = String(url.searchParams.get("types") || "A,AAAA,CNAME,MX,NS,TXT,CAA,SOA")
    .split(",")
    .map((t) => t.trim().toUpperCase())
    .filter((t) => ALLOWED_DIG_TYPES.has(t));
  const types = rawTypes.length ? Array.from(new Set(rawTypes)) : ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA", "SOA"];

  const cache = caches.default;
  const cacheKey = new Request(
    `https://ai-radar-internal.local/api/dig-v1/${encodeURIComponent(domain)}/${types.join(",")}`
  );
  const cached = await cache.match(cacheKey);
  if (cached) {
    return jsonResponse(request, await cached.json(), 200, { "Cache-Control": "public, max-age=120" });
  }

  const cf = DIG_RESOLVERS[0];
  const google = DIG_RESOLVERS[1];

  const [consistencyA, consistencyAAAA, dsRes, dmarcRes, ...typeResults] = await Promise.all([
    Promise.all(DIG_RESOLVERS.map((r) => queryDoh(r, domain, "A").then((res) => ({ resolver: r.name, key: r.key, ...res })))),
    Promise.all(DIG_RESOLVERS.map((r) => queryDoh(r, domain, "AAAA").then((res) => ({ resolver: r.name, key: r.key, ...res })))),
    queryDoh(cf, domain, "DS"),
    queryDoh(cf, `_dmarc.${domain}`, "TXT"),
    ...types.map(async (type) => {
      let res = await queryDoh(cf, domain, type);
      if (!res.ok) res = await queryDoh(google, domain, type);
      return { type, ...res };
    }),
  ]);

  const records = {};
  let dnssecAd = dsRes.answers.some((a) => a.type === "DS");
  for (const item of typeResults) {
    records[item.type] = item.answers;
    if (item.ad) dnssecAd = true;
  }

  const summarizeConsistency = (list, type) => {
    const valid = list.filter((x) => x.ok);
    const sets = valid.map((x) =>
      x.answers
        .filter((a) => a.type === type)
        .map((a) => a.data)
        .sort()
        .join(",")
    );
    const nonEmpty = sets.filter(Boolean);
    const unique = new Set(nonEmpty);
    return {
      consistent: unique.size <= 1,
      resolvers: list.map((x) => ({
        key: x.key,
        name: x.resolver,
        ok: x.ok,
        ad: x.ad,
        values: x.answers.filter((a) => a.type === type).map((a) => a.data),
      })),
    };
  };

  const txtRecords = records.TXT || [];
  const mxRecords = records.MX || [];
  const spfRecord = txtRecords.find((a) => /v=spf1/i.test(a.data))?.data || "";
  const dmarcRecord = dmarcRes.answers.find((a) => /v=dmarc1/i.test(a.data))?.data || "";

  const aCheck = summarizeConsistency(consistencyA, "A");
  const aaaaCheck = summarizeConsistency(consistencyAAAA, "AAAA");

  let score = 60;
  if (aCheck.consistent) score += 10;
  if (dnssecAd) score += 15;
  if (mxRecords.length > 0) {
    if (spfRecord) score += 8;
    if (dmarcRecord) score += 7;
  } else {
    score += 10;
  }
  if (score > 100) score = 100;
  const grade = score >= 95 ? "A+" : score >= 85 ? "A" : score >= 70 ? "B" : "C";

  const payload = {
    ok: true,
    domain,
    updatedAt: new Date().toISOString(),
    grade,
    score,
    dnssec: {
      enabled: dnssecAd,
      dsRecords: dsRes.answers.filter((a) => a.type === "DS").map((a) => a.data),
    },
    email: {
      hasMx: mxRecords.length > 0,
      mxCount: mxRecords.length,
      spf: spfRecord,
      dmarc: dmarcRecord,
    },
    consistency: {
      A: aCheck,
      AAAA: aaaaCheck,
    },
    records,
  };

  ctx.waitUntil(
    cache.put(
      cacheKey,
      new Response(JSON.stringify(payload), {
        headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=120" },
      })
    )
  );

  return jsonResponse(request, payload, 200, { "Cache-Control": "public, max-age=120" });
}

async function getRdapBaseForDomain(domain, ctx) {
  const cache = caches.default;
  const cacheKey = new Request("https://ai-radar-internal.local/iana-rdap-dns-v1");
  let bootstrap = null;
  const cached = await cache.match(cacheKey);
  if (cached) {
    bootstrap = await cached.json();
  } else {
    bootstrap = await fetchJsonSafe("https://data.iana.org/rdap/dns.json", {}, 6000);
    if (bootstrap?.services) {
      ctx.waitUntil(
        cache.put(
          cacheKey,
          new Response(JSON.stringify(bootstrap), {
            headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=86400" },
          })
        )
      );
    }
  }

  const services = Array.isArray(bootstrap?.services) ? bootstrap.services : [];
  const tld = domain.split(".").pop() || "";
  for (const [tlds, urls] of services) {
    if (Array.isArray(tlds) && tlds.some((t) => String(t).toLowerCase() === tld)) {
      if (Array.isArray(urls) && urls[0]) {
        return urls[0].endsWith("/") ? urls[0] : `${urls[0]}/`;
      }
    }
  }
  return "";
}

function extractRdapRegistrar(data) {
  const entities = Array.isArray(data?.entities) ? data.entities : [];
  for (const ent of entities) {
    if (Array.isArray(ent.roles) && ent.roles.includes("registrar")) {
      const vcard = ent.vcardArray?.[1];
      if (Array.isArray(vcard)) {
        const fn = vcard.find((row) => row?.[0] === "fn");
        if (fn?.[3]) return String(fn[3]);
      }
      if (ent.handle) return String(ent.handle);
    }
  }
  return "";
}

async function handleRdap(request, ctx) {
  const url = new URL(request.url);
  const domain = normalizeDomainInput(url.searchParams.get("domain") || "");
  if (!domain) {
    return jsonResponse(request, { ok: false, error: "请输入有效域名" }, 400);
  }

  const cache = caches.default;
  const cacheKey = new Request(`https://ai-radar-internal.local/api/rdap-v1/${encodeURIComponent(domain)}`);
  const cached = await cache.match(cacheKey);
  if (cached) {
    return jsonResponse(request, await cached.json(), 200, { "Cache-Control": "public, max-age=3600" });
  }

  const base = await getRdapBaseForDomain(domain, ctx);
  if (!base) {
    return jsonResponse(request, {
      ok: true,
      supported: false,
      domain,
      message: "该域名后缀暂未收录公开 RDAP 服务器",
    });
  }

  const data = await fetchJsonSafe(`${base}domain/${encodeURIComponent(domain)}`, { Accept: "application/rdap+json, application/json" }, 5500);
  if (!data || data.errorCode) {
    return jsonResponse(request, {
      ok: true,
      supported: false,
      domain,
      message: "该后缀暂未提供公开 RDAP 接口或查询超时",
    });
  }

  const events = Array.isArray(data.events) ? data.events : [];
  const findEvent = (action) => events.find((ev) => ev.eventAction === action)?.eventDate || "";
  const nameservers = Array.isArray(data.nameservers)
    ? data.nameservers.map((ns) => String(ns.ldhName || ns.unicodeName || "").toLowerCase()).filter(Boolean)
    : [];

  const payload = {
    ok: true,
    supported: true,
    domain: String(data.ldhName || domain).toLowerCase(),
    registrar: extractRdapRegistrar(data),
    status: Array.isArray(data.status) ? data.status : [],
    created: findEvent("registration"),
    updated: findEvent("last changed"),
    expires: findEvent("expiration"),
    nameservers,
    dnssecSigned: Boolean(data.secureDNS?.delegationSigned),
  };

  ctx.waitUntil(
    cache.put(
      cacheKey,
      new Response(JSON.stringify(payload), {
        headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=3600" },
      })
    )
  );

  return jsonResponse(request, payload, 200, { "Cache-Control": "public, max-age=3600" });
}

/* ---------------- ASN Lookup (RIPEstat) ---------------- */

async function handleAsn(request, ctx) {
  const url = new URL(request.url);
  const raw = String(url.searchParams.get("q") || "").trim();
  if (!raw) {
    return jsonResponse(request, { ok: false, error: "请输入 IP 或 ASN（如 AS4134 / 1.1.1.1）" }, 400);
  }

  const cache = caches.default;
  const cacheKey = new Request(`https://ai-radar-internal.local/api/asn-v1/${encodeURIComponent(raw.toUpperCase())}`);
  const cached = await cache.match(cacheKey);
  if (cached) {
    return jsonResponse(request, await cached.json(), 200, { "Cache-Control": "public, max-age=21600" });
  }

  let asnNum = "";
  let queriedIp = "";
  let queriedPrefix = "";

  const asMatch = raw.match(/^(?:AS)?(\d{1,10})$/i);
  if (asMatch) {
    asnNum = asMatch[1];
  } else if (isValidIp(raw)) {
    queriedIp = raw;
    const netInfo = await fetchJsonSafe(
      `https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(raw)}`,
      {},
      7000
    );
    const asns = netInfo?.data?.asns;
    if (!Array.isArray(asns) || !asns.length) {
      return jsonResponse(request, { ok: false, error: "未能查询到该 IP 所属的 ASN" }, 404);
    }
    asnNum = String(asns[0]);
    queriedPrefix = String(netInfo?.data?.prefix || "");
  } else {
    return jsonResponse(request, { ok: false, error: "格式无效，请输入 IPv4 / IPv6 地址或 AS 号（例如 AS4134）" }, 400);
  }

  const resource = `AS${asnNum}`;
  const [overview, prefixesData, neighboursData] = await Promise.all([
    fetchJsonSafe(`https://stat.ripe.net/data/as-overview/data.json?resource=${encodeURIComponent(resource)}`, {}, 7000),
    fetchJsonSafe(`https://stat.ripe.net/data/announced-prefixes/data.json?resource=${encodeURIComponent(resource)}`, {}, 8000),
    fetchJsonSafe(`https://stat.ripe.net/data/asn-neighbours/data.json?resource=${encodeURIComponent(resource)}`, {}, 5000),
  ]);

  if (!overview?.data) {
    return jsonResponse(request, { ok: false, error: "RIPEstat 查询超时或未找到该 ASN" }, 502);
  }

  const allPrefixes = Array.isArray(prefixesData?.data?.prefixes)
    ? prefixesData.data.prefixes.map((p) => String(p.prefix || "")).filter(Boolean)
    : [];
  const ipv4Prefixes = [];
  const ipv6Prefixes = [];
  for (const p of allPrefixes) {
    if (p.includes(":")) ipv6Prefixes.push(p);
    else ipv4Prefixes.push(p);
  }

  let neighbours = null;
  if (neighboursData?.data?.neighbour_counts) {
    const list = Array.isArray(neighboursData.data.neighbours) ? neighboursData.data.neighbours : [];
    const pick = (type) =>
      list
        .filter((n) => n.type === type)
        .sort((a, b) => (b.power || 0) - (a.power || 0))
        .slice(0, 12)
        .map((n) => `AS${n.asn}`);
    neighbours = {
      leftCount: neighboursData.data.neighbour_counts.left || 0,
      rightCount: neighboursData.data.neighbour_counts.right || 0,
      uncertainCount: neighboursData.data.neighbour_counts.uncertain || 0,
      upstreams: pick("left"),
      downstreams: pick("right"),
      peers: pick("uncertain"),
    };
  }

  const payload = {
    ok: true,
    asn: resource,
    holder: String(overview.data.holder || ""),
    announced: Boolean(overview.data.announced),
    block: overview.data.block?.name || overview.data.block?.desc || "",
    queriedIp,
    queriedPrefix,
    ipv4Count: ipv4Prefixes.length,
    ipv6Count: ipv6Prefixes.length,
    ipv4Prefixes: ipv4Prefixes.slice(0, 2000),
    ipv6Prefixes: ipv6Prefixes.slice(0, 2000),
    truncated: ipv4Prefixes.length > 2000 || ipv6Prefixes.length > 2000,
    neighbours,
  };

  ctx.waitUntil(
    cache.put(
      cacheKey,
      new Response(JSON.stringify(payload), {
        headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=21600" },
      })
    )
  );

  return jsonResponse(request, payload, 200, { "Cache-Control": "public, max-age=21600" });
}

/* ---------------- HTTPS Redirect & Security Headers Check ---------------- */

function parseHstsHeader(raw) {
  if (!raw) return null;
  const maxAgeMatch = raw.match(/max-age=(\d+)/i);
  return {
    raw,
    maxAge: maxAgeMatch ? Number(maxAgeMatch[1]) : 0,
    includeSubDomains: /includeSubDomains/i.test(raw),
    preload: /preload/i.test(raw),
  };
}

async function fetchWithTimeout(url, init = {}, timeoutMs = 5500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function handleHttpsCheck(request, ctx) {
  const url = new URL(request.url);
  const domain = normalizeDomainInput(url.searchParams.get("domain") || "");
  if (!domain) {
    return jsonResponse(request, { ok: false, error: "请输入有效域名" }, 400);
  }

  const cache = caches.default;
  const cacheKey = new Request(`https://ai-radar-internal.local/api/https-check-v1/${encodeURIComponent(domain)}`);
  const cached = await cache.match(cacheKey);
  if (cached) {
    return jsonResponse(request, await cached.json(), 200, { "Cache-Control": "public, max-age=120" });
  }

  const ua = "Mozilla/5.0 (compatible; AI-Radar-HTTPS-Check/1.0)";

  const httpTask = (async () => {
    try {
      const res = await fetchWithTimeout(
        `http://${domain}/`,
        { method: "HEAD", redirect: "manual", headers: { "User-Agent": ua } },
        5000
      );
      const loc = res.headers.get("location") || "";
      const isRedirect = [301, 302, 307, 308].includes(res.status);
      return {
        httpStatus: res.status,
        httpRedirectLocation: loc,
        redirectsToHttps: Boolean(isRedirect && /^https:\/\//i.test(loc)),
      };
    } catch {
      return { httpStatus: 0, httpRedirectLocation: "", redirectsToHttps: false };
    }
  })();

  const httpsTask = (async () => {
    const t0 = Date.now();
    try {
      let res = await fetchWithTimeout(
        `https://${domain}/`,
        { method: "HEAD", redirect: "follow", headers: { "User-Agent": ua } },
        6500
      );
      if (res.status === 405) {
        res = await fetchWithTimeout(
          `https://${domain}/`,
          { method: "GET", redirect: "follow", headers: { "User-Agent": ua } },
          6500
        );
      }
      const rttMs = Math.max(1, Date.now() - t0);
      const altSvc = res.headers.get("alt-svc") || "";
      const hstsRaw = res.headers.get("strict-transport-security") || "";
      return {
        httpsOk: true,
        httpsStatus: res.status,
        finalUrl: res.url || `https://${domain}/`,
        rttMs,
        headers: {
          hsts: parseHstsHeader(hstsRaw),
          csp: res.headers.get("content-security-policy") || "",
          xFrame: res.headers.get("x-frame-options") || "",
          xContentType: res.headers.get("x-content-type-options") || "",
          referrerPolicy: res.headers.get("referrer-policy") || "",
          permissionsPolicy: res.headers.get("permissions-policy") || "",
          altSvc,
          supportsH3: /h3(?:-\d+)?=/i.test(altSvc),
          server: res.headers.get("server") || "",
          cfRay: res.headers.get("cf-ray") || "",
          via: res.headers.get("via") || "",
        },
      };
    } catch {
      return { httpsOk: false, httpsStatus: 0, finalUrl: "", rttMs: 0, headers: {} };
    }
  })();

  const certTask = (async () => {
    const data = await fetchJsonSafe(
      `https://crt.sh/?q=${encodeURIComponent(domain)}&output=json`,
      { "User-Agent": ua },
      3500
    );
    if (!Array.isArray(data) || !data.length) return null;
    const sorted = [...data].sort((a, b) => String(b.not_after || "").localeCompare(String(a.not_after || "")));
    const latest = sorted[0];
    if (!latest) return null;
    const cnMatch = String(latest.issuer_name || "").match(/O=([^,]+)/i) || String(latest.issuer_name || "").match(/CN=([^,]+)/i);
    return {
      issuer: cnMatch ? cnMatch[1].trim() : String(latest.issuer_name || ""),
      notBefore: String(latest.not_before || ""),
      notAfter: String(latest.not_after || ""),
      commonName: String(latest.common_name || domain),
    };
  })();

  const [httpInfo, httpsInfo, cert] = await Promise.all([httpTask, httpsTask, certTask]);

  let score = 0;
  const h = httpsInfo.headers || {};
  if (httpsInfo.httpsOk) score += 30;
  if (httpInfo.redirectsToHttps) score += 15;
  if (h.hsts?.raw) {
    score += 15;
    if (h.hsts.maxAge >= 31536000) score += 5;
  }
  if (h.csp) score += 10;
  if (/nosniff/i.test(h.xContentType || "")) score += 8;
  if (h.xFrame || /frame-ancestors/i.test(h.csp || "")) score += 7;
  if (h.referrerPolicy) score += 5;
  if (h.permissionsPolicy) score += 5;
  score = Math.min(100, score);

  const grade =
    score >= 95 ? "A+" : score >= 85 ? "A" : score >= 70 ? "B" : score >= 55 ? "C" : score >= 40 ? "D" : "F";

  const payload = {
    ok: true,
    domain,
    updatedAt: new Date().toISOString(),
    grade,
    score,
    ...httpInfo,
    ...httpsInfo,
    cert,
  };

  ctx.waitUntil(
    cache.put(
      cacheKey,
      new Response(JSON.stringify(payload), {
        headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=120" },
      })
    )
  );

  return jsonResponse(request, payload, 200, { "Cache-Control": "public, max-age=120" });
}

export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }

    const url = new URL(request.url);
    if (url.hostname.toLowerCase() === "test.cqcet.vip") {
      if (url.pathname === "/json") {
        return handleIp(request, env);
      }
      if (url.pathname === "/health") {
        return jsonResponse(request, { ok: true, colo: request.cf?.colo || "unknown" });
      }
      return handleMyIp(request, ctx);
    }

    switch (url.pathname) {
      case "/health":
        return jsonResponse(request, { ok: true, colo: request.cf?.colo || "unknown" });
      case "/api/ip":
        return handleIp(request, env);
      case "/api/ip-geo":
        return handleIpGeo(request, ctx);
      case "/api/myip":
      case "/api/myip/":
        return handleMyIp(request, ctx);
      case "/api/status":
        return handleStatus(request, ctx);
      case "/api/turnstile-config":
        return handleTurnstileConfig(request, env);
      case "/api/turnstile-verify":
        return handleTurnstileVerify(request, env);
      case "/api/ip-quality":
        return handleIpQuality(request, env, ctx);
      case "/api/dig":
        return handleDig(request, ctx);
      case "/api/rdap":
        return handleRdap(request, ctx);
      case "/api/https-check":
        return handleHttpsCheck(request, ctx);
      case "/api/asn":
        return handleAsn(request, ctx);
      default:
        return jsonResponse(request, { error: "Not Found" }, 404);
    }
  },
};
