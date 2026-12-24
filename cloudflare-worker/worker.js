/**
 * AI Radar - Optional Same-Origin Cloudflare Worker Backend
 * Endpoints:
 *   GET /health      -> Edge connectivity test & CF colo info
 *   GET /api/ip      -> Requesting client CF telemetry + optional risk DB enrichment
 *   GET /api/ip-geo  -> Cached HTTPS proxy for ip-api.com (avoids Mixed Content on HTTPS)
 *   GET /api/status  -> Cached official status aggregation in exact order:
 *                       OpenAI -> Claude -> Gemini -> Grok -> Muse -> GitHub -> Cloudflare -> Qwen -> DeepSeek -> Kimi
 *
 * Optional Worker Secrets (leave unset if not needed):
 *   - PROXYCHECK_KEY : https://proxycheck.io/
 *   - ABUSEIPDB_KEY  : https://www.abuseipdb.com/
 *   - IPINFO_TOKEN   : https://ipinfo.io/
 */

const IPAPI_FIELDS =
  "status,message,country,countryCode,regionName,city,isp,org,as,timezone,hosting,proxy,mobile,query";

function corsHeaders(request) {
  const origin = request.headers.get("Origin") || "*";
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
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
  };

  if (ip) {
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
            payload.proxycheck = {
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
            payload.abuseipdb = {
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
            payload.ipinfo = {
              country: data.country,
              city: data.city,
              org: data.org,
              timezone: data.timezone,
            };
          }
        })
      );
    }

    await Promise.all(tasks);
  }

  return jsonResponse(request, payload, 200, { "Cache-Control": "no-store" });
}

async function handleIpGeo(request, ctx) {
  const url = new URL(request.url);
  const ip = (url.searchParams.get("ip") || request.headers.get("CF-Connecting-IP") || "").trim();
  if (!/^[0-9a-fA-F:.]{3,45}$/.test(ip)) {
    return jsonResponse(request, { status: "fail", message: "Invalid IP" }, 400);
  }

  const cache = caches.default;
  const cacheKey = new Request(`https://ai-radar-internal.local/api/ip-geo/${encodeURIComponent(ip)}`);
  const cached = await cache.match(cacheKey);
  if (cached) {
    const data = await cached.json();
    return jsonResponse(request, data, 200, { "Cache-Control": "public, max-age=600" });
  }

  const data = await fetchJsonSafe(
    `http://ip-api.com/json/${encodeURIComponent(ip)}?lang=zh-CN&fields=${encodeURIComponent(IPAPI_FIELDS)}`,
    {},
    4500
  );
  if (!data || data.status !== "success") {
    return jsonResponse(request, { status: "fail", message: data?.message || "Upstream unavailable" }, 502);
  }

  const toCache = new Response(JSON.stringify(data), {
    headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=600" },
  });
  ctx.waitUntil(cache.put(cacheKey, toCache));

  return jsonResponse(request, data, 200, { "Cache-Control": "public, max-age=600" });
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

export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }

    const url = new URL(request.url);
    if (url.pathname === "/health") {
      return jsonResponse(request, { ok: true, colo: request.cf?.colo || "unknown" });
    }
    if (url.pathname === "/api/ip") {
      return handleIp(request, env);
    }
    if (url.pathname === "/api/ip-geo") {
      return handleIpGeo(request, ctx);
    }
    if (url.pathname === "/api/status") {
      return handleStatus(request, ctx);
    }

    return jsonResponse(request, { error: "Not Found" }, 404);
  },
};
