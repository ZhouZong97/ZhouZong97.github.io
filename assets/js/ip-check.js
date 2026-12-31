import { escapeHtml, fetchJsonWithTimeout, RESTRICTED_COUNTRIES, SAME_ORIGIN_API } from "./config.js?v=20261231h";
import { collectLocalFingerprint, renderDetailedFingerprint } from "./fingerprint.js?v=20261231h";

const IPAPI_FIELDS =
  "status,message,country,countryCode,regionName,city,isp,org,as,timezone,hosting,proxy,mobile,query";
const GEO_CACHE_KEY = "ipapi_geo_cache_v2";
const GEO_CACHE_TTL_MS = 10 * 60 * 1000;
const GEO_CACHE_MAX = 40;
const PRIVACY_MASK_ALL_KEY = "privacy_mask_all";
const PRIVACY_MASK_CN_KEY = "privacy_mask_cn";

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
  PT: "葡萄牙",
  PL: "波兰",
  IE: "爱尔兰",
  AT: "奥地利",
  BE: "比利时",
  CZ: "捷克",
  BR: "巴西",
  MX: "墨西哥",
  AR: "阿根廷",
  CL: "智利",
  AE: "阿联酋",
  TR: "土耳其",
  IL: "以色列",
  UA: "乌克兰",
  ZA: "南非",
  LU: "卢森堡",
  IS: "冰岛",
  BG: "保加利亚",
  RO: "罗马尼亚",
};

const COUNTRY_NAME_ZH = [
  [/\bUnited States(?: of America)?\b/gi, "美国"],
  [/\bPeople's Republic of China\b/gi, "中国"],
  [/\bHong Kong(?: SAR)?\b/gi, "中国香港"],
  [/\bMacao|Macau\b/gi, "中国澳门"],
  [/\bTaiwan\b/gi, "中国台湾"],
  [/\bChina\b/gi, "中国"],
  [/\bJapan\b/gi, "日本"],
  [/\bSingapore\b/gi, "新加坡"],
  [/\bSouth Korea|Republic of Korea|Korea\b/gi, "韩国"],
  [/\bUnited Kingdom|Great Britain\b/gi, "英国"],
  [/\bGermany\b/gi, "德国"],
  [/\bFrance\b/gi, "法国"],
  [/\bNetherlands\b/gi, "荷兰"],
  [/\bCanada\b/gi, "加拿大"],
  [/\bAustralia\b/gi, "澳大利亚"],
  [/\bNew Zealand\b/gi, "新西兰"],
  [/\bRussia|Russian Federation\b/gi, "俄罗斯"],
  [/\bIndia\b/gi, "印度"],
  [/\bMalaysia\b/gi, "马来西亚"],
  [/\bThailand\b/gi, "泰国"],
  [/\bVietnam|Viet Nam\b/gi, "越南"],
  [/\bIndonesia\b/gi, "印度尼西亚"],
  [/\bPhilippines\b/gi, "菲律宾"],
  [/\bSwitzerland\b/gi, "瑞士"],
  [/\bSweden\b/gi, "瑞典"],
  [/\bNorway\b/gi, "挪威"],
  [/\bFinland\b/gi, "芬兰"],
  [/\bDenmark\b/gi, "丹麦"],
  [/\bItaly\b/gi, "意大利"],
  [/\bSpain\b/gi, "西班牙"],
  [/\bPortugal\b/gi, "葡萄牙"],
  [/\bPoland\b/gi, "波兰"],
  [/\bIreland\b/gi, "爱尔兰"],
  [/\bBrazil\b/gi, "巴西"],
  [/\bMexico\b/gi, "墨西哥"],
  [/\bUnited Arab Emirates\b/gi, "阿联酋"],
  [/\bTurkey|Türkiye\b/gi, "土耳其"],
  [/\bIsrael\b/gi, "以色列"],
  [/\bUkraine\b/gi, "乌克兰"],
  [/\bSouth Africa\b/gi, "南非"],
];

const ISP_ZH_RULES = [
  [/Chinanet|China Telecom(?:\s*(?:\(Group\)|Group))?|CHINATELECOM/gi, "中国电信"],
  [/China Unicom(?:\s*(?:\(China169\)|China169|Group))?|CNCGROUP|UNICOM/gi, "中国联通"],
  [/China Mobile(?:\s*(?:Communications(?:\s*Corporation)?|Group))?|CMNET|CMCC/gi, "中国移动"],
  [/China Education and Research Network|CERNET/gi, "中国教育网"],
  [/China Broadcasting Network|CBN/gi, "中国广电"],
  [/Chunghwa Telecom|HiNet/gi, "中华电信"],
  [/Alibaba\s*(?:Cloud|\(China\))?|Aliyun|AliDNS/gi, "阿里云"],
  [/Tencent\s*Cloud|DNSPod/gi, "腾讯云"],
  [/Huawei\s*Cloud/gi, "华为云"],
  [/Baidu\s*Cloud/gi, "百度智能云"],
  [/Cloudflare(?:,?\s*Inc\.?)?/gi, "Cloudflare"],
  [/Google\s*LLC|Google\s*Cloud/gi, "Google"],
  [/Amazon\s*(?:Web\s*Services|Technologies,?\s*Inc\.?|\.com)|AWS/gi, "亚马逊云 (AWS)"],
  [/Microsoft\s*Corporation|Azure/gi, "微软云 (Azure)"],
  [/Oracle\s*Corporation|Oracle\s*Cloud/gi, "甲骨文云 (Oracle)"],
  [/DigitalOcean(?:,?\s*LLC)?/gi, "DigitalOcean"],
  [/Vultr|The Constant Company/gi, "Vultr"],
  [/Linode|Akamai\s*Connected\s*Cloud/gi, "Akamai / Linode"],
  [/EDNS Client Subnet/gi, "EDNS 客户端子网"],
];

function translateCountryCodeToZh(cc) {
  const code = String(cc || "").trim().toUpperCase();
  if (!code) return "";
  return COUNTRY_CODE_ZH[code] || code;
}

function localizeIspToZh(raw) {
  let text = String(raw || "").trim();
  if (!text) return "";
  // Normalize common Chinese ISP suffixes first
  if (/中国电信|电信/.test(text) && !/中国电信/.test(text)) {
    text = text.replace(/电信/, "中国电信");
  }
  for (const [pattern, replacement] of ISP_ZH_RULES) {
    text = text.replace(pattern, replacement);
  }
  text = text
    .replace(/\bBACKBONE\b/gi, "骨干网")
    .replace(/\bProvince Network\b/gi, "省网")
    .replace(/\bShanghai\b/gi, "上海")
    .replace(/\bBeijing\b/gi, "北京")
    .replace(/\bGuangdong\b/gi, "广东")
    .replace(/\bShenzhen\b/gi, "深圳")
    .replace(/\bGuangzhou\b/gi, "广州")
    .replace(/\bZhejiang\b/gi, "浙江")
    .replace(/\bHangzhou\b/gi, "杭州")
    .replace(/\bJiangsu\b/gi, "江苏")
    .replace(/\bNanjing\b/gi, "南京")
    .replace(/\bSichuan\b/gi, "四川")
    .replace(/\bChengdu\b/gi, "成都")
    .replace(/\s{2,}/g, " ")
    .trim();
  return text;
}

function localizeGeoText(raw, cc = "") {
  let text = String(raw || "").trim();
  if (!text) return translateCountryCodeToZh(cc);
  for (const [pattern, replacement] of COUNTRY_NAME_ZH) {
    text = text.replace(pattern, replacement);
  }
  text = text
    .replace(/\bShanghai\b/gi, "上海")
    .replace(/\bBeijing\b/gi, "北京")
    .replace(/\bTianjin\b/gi, "天津")
    .replace(/\bChongqing\b/gi, "重庆")
    .replace(/\bGuangdong\b/gi, "广东")
    .replace(/\bGuangzhou\b/gi, "广州")
    .replace(/\bShenzhen\b/gi, "深圳")
    .replace(/\bZhejiang\b/gi, "浙江")
    .replace(/\bHangzhou\b/gi, "杭州")
    .replace(/\bJiangsu\b/gi, "江苏")
    .replace(/\bNanjing\b/gi, "南京")
    .replace(/\bSuzhou\b/gi, "苏州")
    .replace(/\bSichuan\b/gi, "四川")
    .replace(/\bChengdu\b/gi, "成都")
    .replace(/\bHubei\b/gi, "湖北")
    .replace(/\bWuhan\b/gi, "武汉")
    .replace(/\bShaanxi\b/gi, "陕西")
    .replace(/\bXi'an\b/gi, "西安")
    .replace(/\bFujian\b/gi, "福建")
    .replace(/\bXiamen\b/gi, "厦门")
    .replace(/\bShandong\b/gi, "山东")
    .replace(/\bQingdao\b/gi, "青岛")
    .replace(/\bTokyo\b/gi, "东京")
    .replace(/\bOsaka\b/gi, "大阪")
    .replace(/\bSeoul\b/gi, "首尔")
    .replace(/\bLos Angeles\b/gi, "洛杉矶")
    .replace(/\bSan Jose\b/gi, "圣何塞")
    .replace(/\bSan Francisco\b/gi, "旧金山")
    .replace(/\bSeattle\b/gi, "西雅图")
    .replace(/\bNew York\b/gi, "纽约")
    .replace(/\bChicago\b/gi, "芝加哥")
    .replace(/\bDallas\b/gi, "达拉斯")
    .replace(/\bAshburn\b/gi, "阿什本")
    .replace(/\bMiami\b/gi, "迈阿密")
    .replace(/\bPhoenix\b/gi, "凤凰城")
    .replace(/\bLondon\b/gi, "伦敦")
    .replace(/\bFrankfurt\b/gi, "法兰克福")
    .replace(/\bAmsterdam\b/gi, "阿姆斯特丹")
    .replace(/\bParis\b/gi, "巴黎")
    .replace(/\bSydney\b/gi, "悉尼")
    .replace(/\bToronto\b/gi, "多伦多")
    .replace(/\bCalifornia\b/gi, "加利福尼亚")
    .replace(/\bTexas\b/gi, "德克萨斯")
    .replace(/\bVirginia\b/gi, "弗吉尼亚")
    .replace(/\bWashington\b/gi, "华盛顿")
    .replace(/\bOregon\b/gi, "俄勒冈")
    .replace(/\bIllinois\b/gi, "伊利诺伊")
    .replace(/\bFlorida\b/gi, "佛罗里达")
    .replace(/\s{2,}/g, " ")
    .trim();

  // If the remaining text is strictly a 2-letter country code, translate it
  if (/^[A-Z]{2}$/i.test(text)) {
    return translateCountryCodeToZh(text);
  }
  return text;
}

function formatTerminalGeo(location, isp = "", cc = "") {
  const locPart = localizeGeoText(location, cc)
    .replace(/\s*[·,]\s*/g, " ")
    .trim();
  const ispPart = localizeIspToZh(isp).trim();
  const parts = [];
  if (locPart) parts.push(locPart);
  if (ispPart && !locPart.includes(ispPart)) {
    parts.push(ispPart);
  }
  return parts.join("  ") || translateCountryCodeToZh(cc) || "未知归属";
}

function formatRttSuffix(rttMs) {
  return typeof rttMs === "number" && rttMs > 0 ? `(${rttMs} ms)` : "";
}

const PUBLIC_DNS_KEYWORDS = [
  "google",
  "cloudflare",
  "quad9",
  "opendns",
  "cisco",
  "nextdns",
  "mullvad",
  "amazon",
  "akamai",
  "adguard",
  "alidns",
  "alibaba",
  "dnspod",
  "tencent",
  "114dns",
];

const MULTI_IP_SOURCES = [
  { key: "yinghualuo", region: "cn", name: "樱花落（中国）", shortTag: "中国 · 樱花落", isDomestic: true },
  { key: "ddnspod", region: "cn", name: "DDNSPod（中国）", shortTag: "中国 · DDNSPod", isDomestic: true },
  { key: "cloudflare", region: "us", name: "Cloudflare（美国）", shortTag: "美国 · Cloudflare", isDomestic: false },
  { key: "identme", region: "us", name: "ident.me（美国/海外）", shortTag: "美国 · ident.me", isDomestic: false },
];

let ipRunId = 0;
let multiSourceRunId = 0;
let dnsLeakRunId = 0;
let v4v6RunId = 0;
let hasRunIpDiagnostics = false;
let activeDeepStack = "v4";
let latestExitState = { v4: null, v6: null };
let latestCnState = { v4: null, v6: null };
let latestWebRtcPublic = [];
let latestDnsResolvers = [];
let latestSummaryEntries = [];
let latestEdgeInfo = null;
let latestAssessment = null;
let latestEnvSummary = { tzMatch: false, ipTz: "", webrtcLeak: false, webrtcHasRestricted: false };
let latestDnsLeakStatus = "pending";
let latestV4V6Rows = [];
let fpPanelExpanded = false;
const multiSourceState = new Map();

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
  const country = localizeGeoText(data.country || "", cc) || translateCountryCodeToZh(cc);
  const region = localizeGeoText(data.regionName || "");
  const city = localizeGeoText(data.city || "");
  const locationLabel = dedupeLocParts([country, region, city]).join(" · ") || translateCountryCodeToZh(cc) || "未知地区";

  const asStr = (data.as || "").trim();
  const asnMatch = asStr.match(/^(AS\d+)/i);
  const asn = asnMatch ? asnMatch[1].toUpperCase() : "";
  const asOrg = asStr.replace(/^AS\d+\s*/i, "").trim();
  const org = localizeIspToZh((data.isp || data.org || asOrg || "").trim());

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
        const country = localizeGeoText(data.country || "", cc) || translateCountryCodeToZh(cc);
        const region = localizeGeoText(data.region || "");
        const city = localizeGeoText(data.city || "");
        const geo = {
          cc,
          country,
          region,
          city,
          asn: data.connection?.asn ? `AS${data.connection.asn}` : "",
          org: localizeIspToZh(data.connection?.isp || data.connection?.org || ""),
          type: data.type || "",
          tz: data.timezone?.id || "",
          locationLabel: dedupeLocParts([country, region, city]).join(" · ") || translateCountryCodeToZh(cc) || "未知地区",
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
  const primaryUrls =
    family === 4
      ? ["https://ipv4.icanhazip.com/", "https://v4.ident.me/json", "https://api4.ipify.org?format=json"]
      : ["https://ipv6.icanhazip.com/", "https://v6.ident.me/json"];
  const fallbackUrl = family === 4 ? "https://4.wsmdn.top" : "https://6.wsmdn.top";
  const timeout = 5000;

  const tryOne = async (url) => {
    const t0 = performance.now();
    let candidate = "";
    let identFallback = null;
    if (url.includes("ident.me")) {
      const j = await fetchJsonWithTimeout(url, timeout);
      candidate = j?.ip || "";
      if (candidate) identFallback = j;
    } else if (url.includes("json")) {
      const j = await fetchJsonWithTimeout(url, timeout);
      candidate = j?.ip || "";
    } else {
      candidate = (await fetchTextWithTimeout(url, timeout)).split(/\s+/)[0] || "";
    }
    const elapsed = Math.max(1, Math.round(performance.now() - t0));
    const isV6 = candidate.includes(":");
    if (!candidate || !isValidIpLiteral(candidate) || isUnspecifiedIp(candidate)) {
      throw new Error("invalid ip");
    }
    if ((family === 6 && !isV6) || (family === 4 && isV6)) {
      throw new Error("stack mismatch");
    }
    return { ip: candidate, rttMs: elapsed, identFallback };
  };

  let picked = null;
  try {
    picked = await Promise.any(primaryUrls.map((u) => tryOne(u)));
  } catch {
    try {
      picked = await tryOne(fallbackUrl);
    } catch {
      return null;
    }
  }

  const { ip: detectedIp, rttMs, identFallback } = picked;

  const base = {
    ip: detectedIp,
    rttMs,
    cc: (identFallback?.cc || "").toUpperCase(),
    country: localizeGeoText(identFallback?.country || "", identFallback?.cc || ""),
    city: localizeGeoText(identFallback?.city || ""),
    asn: identFallback?.asn ? `AS${identFallback.asn}` : "",
    org: localizeIspToZh(identFallback?.aso || ""),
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
    base.locationLabel = dedupeLocParts([base.country, base.city]).join(" · ") || translateCountryCodeToZh(base.cc) || "未知";
  }
  return base;
}

async function detectChinaDomesticStack(family, geoCache) {
  const raceDomestic = async (urls, wantV6) => {
    return Promise.any(
      urls.map(async (url) => {
        const t0 = performance.now();
        const candidate = (await fetchTextWithTimeout(url, 4500)).split(/\s+/)[0] || "";
        const elapsed = Math.max(1, Math.round(performance.now() - t0));
        if (!candidate || !isValidIpLiteral(candidate) || isUnspecifiedIp(candidate)) {
          throw new Error("invalid ip");
        }
        if (candidate.includes(":") !== wantV6) throw new Error("stack mismatch");
        return { ip: candidate, rttMs: elapsed };
      })
    );
  };

  if (family === 4) {
    let ip = "";
    let ipipLocation = "";
    let rttMs = null;

    try {
      const picked = await raceDomestic(["https://ipv4.ddnspod.com/", "https://4.wsmdn.top/"], false);
      ip = picked.ip;
      rttMs = picked.rttMs;
    } catch {
      // Fallback to ipip.net IPv4 endpoint
    }

    if (!ip) {
      try {
        const t0 = performance.now();
        const res = await fetchJsonWithTimeout("https://myip4.ipip.net/json", 4500);
        const elapsed = Math.max(1, Math.round(performance.now() - t0));
        if (res?.ret === "ok" && res.data?.ip && !res.data.ip.includes(":")) {
          ip = res.data.ip;
          rttMs = elapsed;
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
    const geoSummary = geo
      ? formatTerminalGeo(geo.locationLabel, geo.org, geo.cc || "CN")
      : formatTerminalGeo(ipipLocation || "中国大陆", "", "CN");
    return { ip, location, geoSummary, cc: geo?.cc || "CN", rttMs };
  }

  // Domestic IPv6
  let ip6 = "";
  let ipip6Location = "";
  let rttMs = null;

  try {
    const picked = await raceDomestic(["https://ipv6.ddnspod.com/", "https://6.wsmdn.top/"], true);
    ip6 = picked.ip;
    rttMs = picked.rttMs;
  } catch {
    // Fallback to myip.ipip.net
  }

  if (!ip6) {
    try {
      const t0 = performance.now();
      const res = await fetchJsonWithTimeout("https://myip.ipip.net/json", 4500);
      const elapsed = Math.max(1, Math.round(performance.now() - t0));
      if (res?.ret === "ok" && res.data?.ip && res.data.ip.includes(":")) {
        ip6 = res.data.ip;
        rttMs = elapsed;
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
  const geoSummary = geo
    ? formatTerminalGeo(geo.locationLabel, geo.org, geo.cc || "CN")
    : formatTerminalGeo(ipip6Location || "中国大陆 IPv6", "", "CN");
  return { ip: ip6, location, geoSummary, cc: geo?.cc || "CN", rttMs };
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

function isUnspecifiedIp(ip) {
  const clean = String(ip || "").trim().toLowerCase();
  if (!clean) return true;
  if (clean === "0.0.0.0" || clean === "::") return true;
  if (clean.includes(":")) {
    const groups = clean.split(":");
    return groups.every((g) => g === "" || /^0+$/.test(g));
  }
  return false;
}

function isPrivateIp(ip) {
  if (!ip || isUnspecifiedIp(ip)) return true;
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

function detectOsInfo() {
  const ua = navigator.userAgent || "";
  const platform = navigator.userAgentData?.platform || navigator.platform || "";

  if (/iPad/i.test(ua) || (/Macintosh/i.test(ua) && navigator.maxTouchPoints > 1)) return "iPadOS";
  if (/iPhone|iPod/i.test(ua)) return "iOS";
  if (/Android/i.test(ua)) return "Android";
  if (/Windows/i.test(ua) || /Win/i.test(platform)) {
    if (/Windows NT 10\.0/i.test(ua)) return "Windows 10/11";
    return "Windows";
  }
  if (/CrOS/i.test(ua)) return "ChromeOS";
  if (/Mac OS X|macOS/i.test(ua) || /Mac/i.test(platform)) return "macOS";
  if (/Linux/i.test(ua) || /Linux/i.test(platform)) return "Linux";
  return platform || "未知系统";
}

function detectBrowserInfo() {
  const brands = navigator.userAgentData?.brands;
  if (Array.isArray(brands) && brands.length > 0) {
    const preferred = brands.find((b) => b?.brand && !/not.?a.?brand|chromium/i.test(b.brand));
    const fallback = brands.find((b) => b?.brand && /chromium/i.test(b.brand));
    const chosen = preferred || fallback;
    if (chosen) {
      return chosen.brand;
    }
  }

  const ua = navigator.userAgent || "";
  const matchers = [
    [/EdgA?\//, "Microsoft Edge"],
    [/OPR\//, "Opera"],
    [/Firefox\//, "Firefox"],
    [/Chrome\//, "Google Chrome"],
    [/Safari\//, "Safari"],
  ];
  for (const [re, label] of matchers) {
    if (re.test(ua)) return label;
  }
  return "未知浏览器";
}

function setFlagDot(dotId, level) {
  const dot = document.getElementById(dotId);
  if (!dot) return;
  dot.className = `dev-flag-dot dot-${level}`;
}

export function initDeviceBrowserInfo() {
  const os = detectOsInfo();
  const browser = detectBrowserInfo();
  const dpr = window.devicePixelRatio ? Number(window.devicePixelRatio.toFixed(2)) : 1;
  const screenText = `${window.screen?.width || "?"} × ${window.screen?.height || "?"} · ${dpr}x`;
  const primaryLang = navigator.language || "zh-CN";
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "未知";
  const langs =
    Array.isArray(navigator.languages) && navigator.languages.length
      ? navigator.languages.slice(0, 3).join(", ")
      : primaryLang;

  const conn = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
  let networkText = "浏览器未暴露";
  if (conn?.effectiveType) {
    const eff = String(conn.effectiveType).toUpperCase();
    const down = typeof conn.downlink === "number" && conn.downlink > 0 ? ` · ${conn.downlink} Mbps` : "";
    networkText = `${eff}${down}`;
  }

  setText("dev-os", os);
  setText("dev-browser", browser);
  setText("dev-lang", primaryLang);
  setText("dev-tz", tz);
  setText("dev-screen", screenText);
  setText("dev-network", networkText);

  const isOnline = navigator.onLine !== false;
  setFlagDot("dev-dot-online", isOnline ? "ok" : "bad");
  setText("dev-flag-online", `在线: ${isOnline ? "是" : "否"}`);

  const isSecure = Boolean(window.isSecureContext);
  setFlagDot("dev-dot-secure", isSecure ? "ok" : "warn");
  setText("dev-flag-secure", `安全上下文: ${isSecure ? "是" : "否"}`);

  const hasCookie = Boolean(navigator.cookieEnabled);
  setFlagDot("dev-dot-cookie", hasCookie ? "ok" : "warn");
  setText("dev-flag-cookie", `Cookie: ${hasCookie ? "是" : "否"}`);

  const dntOn = navigator.doNotTrack === "1" || window.doNotTrack === "1";
  setFlagDot("dev-dot-dnt", dntOn ? "ok" : "warn");
  setText("dev-flag-dnt", `请勿追踪: ${dntOn ? "已开启" : "未开启"}`);

  setText("env-tz", tz);
  setText("env-lang", langs);
  if (!hasRunIpDiagnostics) {
    setText("env-tz-match", "待手动检测");
  }
  renderAiEnvSnapshot();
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
        if (!isValidIpLiteral(token) || isUnspecifiedIp(token)) return;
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
    chips.push("WebRTC 泄露真实/额外公网 IP (-15)");
  } else if (env.webrtcHasRestricted) {
    chips.push("WebRTC 暴露受限地区 IP (注意)");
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

async function renderWebRtcList(webrtc, primaryExit, geoCache, currentRunId) {
  const container = document.getElementById("env-webrtc-list");
  if (!container) return { leak: false, hasRestricted: false, publicPairs: [] };

  if (!webrtc.supported) {
    container.innerHTML = `<div class="muted-text" style="margin:0">当前浏览器未启用 WebRTC。</div>`;
    return { leak: false, hasRestricted: false, publicPairs: [] };
  }

  const publicList = webrtc.publicIps.slice(0, 6);
  const publicGeoPairs = await Promise.all(
    publicList.map(async (ip) => ({ ip, geo: await lookupGeo(ip, geoCache, true) }))
  );

  if (currentRunId !== ipRunId) return { leak: false, hasRestricted: false, publicPairs: [] };

  const v4 = primaryExit?.v4 || null;
  const v6 = primaryExit?.v6 || null;
  const isOverseasExit = Boolean(v4?.cc && !RESTRICTED_COUNTRIES.has(v4.cc));

  let leak = false;
  let hasRestricted = false;
  const rows = [];

  publicGeoPairs.forEach(({ ip, geo }) => {
    const isV6 = ip.includes(":");
    const isCn = Boolean(geo && geo.cc === "CN");
    const isRestricted = Boolean(geo?.cc && RESTRICTED_COUNTRIES.has(geo.cc));
    const matchesPrimary = Boolean((v4?.ip && ip === v4.ip) || (v6?.ip && ip === v6.ip));
    const protoTag = `<span class="proto-tag ${isV6 ? "proto-v6" : "proto-v4"}">${isV6 ? "IPv6" : "IPv4"}</span>`;

    let statusBadge = `<span class="badge badge-ok">与海外出口一致</span>`;
    if (isOverseasExit) {
      if (isRestricted) {
        leak = true;
        hasRestricted = true;
        statusBadge = `<span class="badge badge-bad">${geo?.cc === "CN" ? "暴露境内真实 IP" : "暴露受限地区 IP"}</span>`;
      } else if (!matchesPrimary) {
        leak = true;
        statusBadge = `<span class="badge badge-warn">额外公网地址</span>`;
      } else {
        statusBadge = `<span class="badge badge-ok">与海外出口一致</span>`;
      }
    } else if (isRestricted) {
      hasRestricted = true;
      if (!matchesPrimary) leak = true;
      statusBadge = `<span class="badge badge-warn">${matchesPrimary ? "受限地区 IP" : "额外受限地址"}</span>`;
    } else if (matchesPrimary) {
      statusBadge = `<span class="badge badge-ok">与出口一致</span>`;
    } else {
      leak = true;
      statusBadge = `<span class="badge badge-warn">额外公网地址</span>`;
    }

    const geoText = geo
      ? [geo.locationLabel, geo.org].filter(Boolean).join(" · ")
      : "地区解析未知";

    rows.push(`
      <div class="webrtc-item">
        <div class="webrtc-item-top">
          <div style="display:flex;align-items:center;gap:6px;min-width:0;">
            ${protoTag}
            <code class="webrtc-ip mono" data-privacy="${isCn ? "ip cn" : "ip"}">${escapeHtml(ip)}</code>
          </div>
          ${statusBadge}
        </div>
        <span class="webrtc-geo"${isCn ? ' data-privacy="cn"' : ""}>${escapeHtml(geoText)}</span>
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
            <code class="webrtc-ip mono" data-privacy="ip">${escapeHtml(ip)}</code>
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

  return { leak, hasRestricted, publicPairs: publicGeoPairs };
}

async function runSameOriginEdgeCheck(currentRunId) {
  const bodyEl = document.getElementById("cf-deep-body");
  if (!bodyEl) return;

  setBadge("cf-status-badge", "检测中", "neutral");

  try {
    const data = await fetchJsonWithTimeout(SAME_ORIGIN_API.IP, 2500);
    if (currentRunId !== ipRunId) return;
    if (!data || (!data.colo && !data.asn && !data.ip)) {
      throw new Error("Invalid edge response");
    }

    latestEdgeInfo = data;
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
        <div><dt>边缘观测 IP</dt><dd class="mono" data-privacy="ip">${escapeHtml(data.ip || "--")}</dd></div>
        <div><dt>ASN / 组织</dt><dd class="mono">${escapeHtml(
          data.asn ? `AS${data.asn} ${data.asOrganization || ""}` : "--"
        )}</dd></div>
        <div><dt>TLS / HTTP</dt><dd class="mono">${escapeHtml(
          `${data.tlsVersion || "--"} / ${data.httpProtocol || "--"}`
        )}</dd></div>
        ${riskRows.join("")}
      </dl>
    `;
    if (document.getElementById("dev-fp-body")) {
      renderDetailedFingerprint(document.getElementById("dev-fp-body"), latestEdgeInfo);
    }
    renderAiEnvSnapshot();
    renderCrossInsights();
    window.dispatchEvent(new CustomEvent("ai-radar:ips-updated"));
  } catch {
    if (currentRunId !== ipRunId) return;
    latestEdgeInfo = null;
    setBadge("cf-status-badge", "不可用", "neutral");
    bodyEl.innerHTML = `
      <dl class="kv-list" style="width:100%">
        <div><dt>边缘节点 / Colo</dt><dd class="mono">不可用</dd></div>
        <div><dt>边缘观测 IP</dt><dd class="mono">--</dd></div>
        <div><dt>ASN / 组织</dt><dd class="mono">--</dd></div>
        <div><dt>TLS / HTTP</dt><dd class="mono">--</dd></div>
      </dl>
    `;
    renderAiEnvSnapshot();
  }
}

function randomHex(len = 32) {
  const bytes = new Uint8Array(Math.ceil(len / 2));
  if (window.crypto?.getRandomValues) {
    window.crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("").slice(0, len);
  }
  let out = "";
  while (out.length < len) {
    out += Math.random().toString(16).slice(2);
  }
  return out.slice(0, len);
}

function isPublicDnsResolver(org = "") {
  const lower = String(org).toLowerCase();
  return PUBLIC_DNS_KEYWORDS.some((kw) => lower.includes(kw));
}

function updateDeepLinks() {
  const targetEl = document.getElementById("deep-target-ip");
  const v4Btn = document.getElementById("deep-ip-v4-btn");
  const v6Btn = document.getElementById("deep-ip-v6-btn");
  const scamEl = document.getElementById("deep-link-scamalytics");
  const bgpEl = document.getElementById("deep-link-bgp");
  const whoerEl = document.getElementById("deep-link-whoer");
  const ping0El = document.getElementById("deep-link-ping0");

  const v4Ip = latestExitState.v4?.ip || "";
  const v6Ip = latestExitState.v6?.ip || "";

  let chosenStack = activeDeepStack;
  if (chosenStack === "v4" && !v4Ip && v6Ip) chosenStack = "v6";
  if (chosenStack === "v6" && !v6Ip && v4Ip) chosenStack = "v4";
  activeDeepStack = chosenStack;

  const targetIp = chosenStack === "v6" ? v6Ip : v4Ip;

  if (v4Btn) {
    v4Btn.classList.toggle("active", chosenStack === "v4");
    v4Btn.disabled = !v4Ip && Boolean(v6Ip);
  }
  if (v6Btn) {
    v6Btn.classList.toggle("active", chosenStack === "v6");
    v6Btn.disabled = !v6Ip && Boolean(v4Ip);
  }
  if (targetEl) {
    targetEl.textContent = targetIp || (hasRunIpDiagnostics ? "未检测到出口 IP" : "待手动检测");
  }
  if (scamEl) {
    scamEl.href = targetIp
      ? `https://scamalytics.com/ip/${encodeURIComponent(targetIp)}`
      : "https://scamalytics.com/ip";
  }
  if (bgpEl) {
    bgpEl.href = targetIp
      ? `https://bgp.he.net/ip/${encodeURIComponent(targetIp)}`
      : "https://bgp.he.net/";
  }
  if (whoerEl) {
    whoerEl.href = "https://whoer.net/zh";
  }
  if (ping0El) {
    ping0El.href = targetIp
      ? `https://ping0.cc/ip/${encodeURIComponent(targetIp)}`
      : "https://ping0.cc/";
  }
}

export function initDeepLinkControls() {
  const v4Btn = document.getElementById("deep-ip-v4-btn");
  const v6Btn = document.getElementById("deep-ip-v6-btn");
  if (v4Btn) {
    v4Btn.addEventListener("click", () => {
      activeDeepStack = "v4";
      updateDeepLinks();
    });
  }
  if (v6Btn) {
    v6Btn.addEventListener("click", () => {
      activeDeepStack = "v6";
      updateDeepLinks();
    });
  }
  updateDeepLinks();
}

export function initPrivacyControls() {
  const allCb = document.getElementById("toggle-mask-all");
  const cnCb = document.getElementById("toggle-mask-cn");
  if (!allCb && !cnCb) return;

  const apply = () => {
    const maskAll = Boolean(allCb?.checked);
    const maskCn = Boolean(cnCb?.checked);
    document.body.classList.toggle("mask-all-ip", maskAll);
    document.body.classList.toggle("mask-cn-info", maskCn);
    try {
      localStorage.setItem(PRIVACY_MASK_ALL_KEY, maskAll ? "1" : "0");
      localStorage.setItem(PRIVACY_MASK_CN_KEY, maskCn ? "1" : "0");
    } catch {
      // Ignore storage errors
    }
  };

  try {
    if (allCb) allCb.checked = localStorage.getItem(PRIVACY_MASK_ALL_KEY) === "1";
    if (cnCb) cnCb.checked = localStorage.getItem(PRIVACY_MASK_CN_KEY) === "1";
  } catch {
    // Ignore storage errors
  }

  if (allCb) allCb.addEventListener("change", apply);
  if (cnCb) cnCb.addEventListener("change", apply);
  apply();
}

function buildTerminalEntries() {
  const entries = [];
  const push = (tag, ip, geoText, rttMs, isCn) => {
    if (!ip) return;
    entries.push({
      tag,
      ip,
      geoText: geoText || "未知归属",
      rttMs: typeof rttMs === "number" && rttMs > 0 ? rttMs : null,
      isCn: Boolean(isCn),
    });
  };

  // 1. Primary overseas dual-stack IPv4 / IPv6
  if (latestExitState.v4?.ip) {
    push(
      "海外主力 · IPv4",
      latestExitState.v4.ip,
      formatTerminalGeo(latestExitState.v4.locationLabel, latestExitState.v4.org, latestExitState.v4.cc),
      latestExitState.v4.rttMs,
      latestExitState.v4.cc === "CN"
    );
  }
  if (latestExitState.v6?.ip) {
    push(
      "海外双栈 · IPv6",
      latestExitState.v6.ip,
      formatTerminalGeo(latestExitState.v6.locationLabel, latestExitState.v6.org, latestExitState.v6.cc),
      latestExitState.v6.rttMs,
      latestExitState.v6.cc === "CN"
    );
  }

  // 2. Domestic direct IPv4 / IPv6
  if (latestCnState.v4?.ip) {
    push(
      "境内直连 · IPv4",
      latestCnState.v4.ip,
      latestCnState.v4.geoSummary || latestCnState.v4.location,
      latestCnState.v4.rttMs,
      latestCnState.v4.cc === "CN"
    );
  }
  if (latestCnState.v6?.ip) {
    push(
      "境内直连 · IPv6",
      latestCnState.v6.ip,
      latestCnState.v6.geoSummary || latestCnState.v6.location,
      latestCnState.v6.rttMs,
      latestCnState.v6.cc === "CN"
    );
  }

  // 3. CN & US dual-stack multi-source probes
  MULTI_IP_SOURCES.forEach((src) => {
    const entry = multiSourceState.get(src.key);
    if (!entry) return;
    if (entry.v4?.status === "ok" && entry.v4.ip) {
      push(
        `${src.shortTag} (IPv4)`,
        entry.v4.ip,
        entry.v4.geoSummary || entry.v4.meta,
        entry.v4.rttMs,
        entry.v4.cc === "CN"
      );
    }
    if (entry.v6?.status === "ok" && entry.v6.ip) {
      push(
        `${src.shortTag} (IPv6)`,
        entry.v6.ip,
        entry.v6.geoSummary || entry.v6.meta,
        entry.v6.rttMs,
        entry.v6.cc === "CN"
      );
    }
  });

  // 5. WebRTC public IPs
  latestWebRtcPublic.forEach(({ ip, geo }) => {
    push(
      "WebRTC 公网",
      ip,
      geo ? formatTerminalGeo(geo.locationLabel, geo.org, geo.cc) : "未知归属",
      null,
      geo?.cc === "CN"
    );
  });

  // 6. DNS resolvers
  latestDnsResolvers.forEach((r) => {
    const isCn = r.cc === "CN" || /中国|china/i.test(`${r.geo} ${r.isp}`);
    push(
      "DNS 解析出口",
      r.ip,
      formatTerminalGeo(r.geo, r.isp, r.cc),
      null,
      isCn
    );
  });

  return entries;
}

function renderIpGeoTerminalSummary() {
  const el = document.getElementById("ip-geo-terminal");
  if (!el) return;

  const entries = buildTerminalEntries();
  latestSummaryEntries = entries;

  if (!hasRunIpDiagnostics && entries.length === 0) {
    setBadge("ip-summary-badge", "待检测", "neutral");
    el.textContent = "待手动点击「开始检测所有 IP 信息」后生成全中文 IP 归属地与测速汇总...";
    return;
  }

  if (entries.length === 0) {
    setBadge("ip-summary-badge", "采集中", "neutral");
    el.textContent = "正在采集多源出口、双栈、WebRTC 与 DNS 解析出口...";
    return;
  }

  setBadge("ip-summary-badge", `已汇总 ${entries.length} 条`, "ok");
  el.innerHTML = entries
    .map((item) => {
      const ipPrivacy = item.isCn ? "ip cn" : "ip";
      const geoPrivacy = item.isCn ? ' data-privacy="cn"' : "";
      const rttHtml = item.rttMs
        ? `<span class="ip-term-rtt">${escapeHtml(formatRttSuffix(item.rttMs))}</span>`
        : "";
      return `
        <div class="ip-term-line">
          <span class="ip-term-tag">[${escapeHtml(item.tag)}]</span>
          <span>当前 IP：</span><code class="ip-term-ip" data-privacy="${ipPrivacy}">${escapeHtml(item.ip)}</code>
          <span class="ip-term-geo"${geoPrivacy}>来自于：${escapeHtml(item.geoText)}</span>
          ${rttHtml}
        </div>
      `;
    })
    .join("");
}

export function getIpGeoSummaryPlainText() {
  if (!latestSummaryEntries.length) return "";
  return latestSummaryEntries
    .map((item) => {
      const rtt = item.rttMs ? `  ${formatRttSuffix(item.rttMs)}` : "";
      return `[${item.tag}] 当前 IP：${item.ip}  来自于：${item.geoText}${rtt}`;
    })
    .join("\n");
}

function assertStackIp(ip, family) {
  const clean = String(ip || "").trim();
  if (!clean || !isValidIpLiteral(clean) || isUnspecifiedIp(clean)) {
    throw new Error(family === 6 ? "无 IPv6 出口" : "无效 IPv4");
  }
  const isV6 = clean.includes(":");
  if (family === 6 && !isV6) throw new Error("返回非 IPv6");
  if (family === 4 && isV6) throw new Error("返回非 IPv4");
  return clean;
}

async function fetchPlainIpWithFallback(urls, family, geoCache, fallbackCc = "") {
  let lastErr = null;
  for (const url of urls) {
    try {
      const t0 = performance.now();
      const text = await fetchTextWithTimeout(url, 4800);
      const rttMs = Math.max(1, Math.round(performance.now() - t0));
      const ip = assertStackIp(text.split(/\s+/)[0], family);
      const geo = await lookupGeo(ip, geoCache, true).catch(() => null);
      const cc = geo?.cc || fallbackCc;
      const geoSummary = geo
        ? formatTerminalGeo(geo.locationLabel, geo.org, cc)
        : formatTerminalGeo(translateCountryCodeToZh(cc), "", cc);
      return {
        status: "ok",
        ip,
        cc,
        rttMs,
        geoSummary,
        meta: [`来自于：${geoSummary}`, geo?.asn].filter(Boolean).join(" · "),
      };
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error(family === 6 ? "无 IPv6 / 超时" : "探测超时");
}

async function fetchSingleStackSource(key, family, geoCache) {
  if (key === "yinghualuo") {
    const url = family === 4 ? "https://v4.yinghualuo.cn/bejson" : "https://v6.yinghualuo.cn/bejson";
    const t0 = performance.now();
    const data = await fetchJsonWithTimeout(url, 5000);
    const rttMs = Math.max(1, Math.round(performance.now() - t0));
    const ip = assertStackIp(data?.ip, family);
    const geo = await lookupGeo(ip, geoCache, true).catch(() => null);
    const cc = geo?.cc || "CN";
    const fallbackLoc = String(data?.area || data?.location || "中国")
      .replace(/\t+/g, " ")
      .trim();
    const fallbackIsp = localizeIspToZh(data?.isp || "");
    const geoSummary = geo
      ? formatTerminalGeo(geo.locationLabel, geo.org, cc)
      : formatTerminalGeo(fallbackLoc, fallbackIsp, cc);
    return {
      status: "ok",
      ip,
      cc,
      rttMs,
      geoSummary,
      meta: [`来自于：${geoSummary}`, geo?.asn].filter(Boolean).join(" · "),
    };
  }

  if (key === "ddnspod") {
    const urls =
      family === 4
        ? ["https://ipv4.ddnspod.com/", "https://4.wsmdn.top/"]
        : ["https://ipv6.ddnspod.com/", "https://6.wsmdn.top/"];
    return fetchPlainIpWithFallback(urls, family, geoCache, "CN");
  }

  if (key === "cloudflare") {
    const urls =
      family === 4 ? ["https://ipv4.icanhazip.com/"] : ["https://ipv6.icanhazip.com/"];
    return fetchPlainIpWithFallback(urls, family, geoCache, "");
  }

  if (key === "identme") {
    const url = family === 4 ? "https://v4.ident.me/json" : "https://v6.ident.me/json";
    const t0 = performance.now();
    const data = await fetchJsonWithTimeout(url, 5000);
    const rttMs = Math.max(1, Math.round(performance.now() - t0));
    const ip = assertStackIp(data?.ip, family);
    const geo = await lookupGeo(ip, geoCache, true).catch(() => null);
    const cc = geo?.cc || String(data?.cc || "").toUpperCase();
    const asn = geo?.asn || (data?.asn ? `AS${data.asn}` : "");
    const fallbackLoc = dedupeLocParts([
      localizeGeoText(data?.country || "", cc) || translateCountryCodeToZh(cc),
      localizeGeoText(data?.city || ""),
    ]).join(" ");
    const fallbackIsp = localizeIspToZh(data?.aso || "");
    const geoSummary = geo
      ? formatTerminalGeo(geo.locationLabel, geo.org, cc)
      : formatTerminalGeo(fallbackLoc, fallbackIsp, cc);
    return {
      status: "ok",
      ip,
      cc,
      rttMs,
      geoSummary,
      meta: [`来自于：${geoSummary}`, asn].filter(Boolean).join(" · "),
    };
  }

  throw new Error("未知检测源");
}

async function fetchMultiSourceDualStack(key, geoCache) {
  const [r4, r6] = await Promise.allSettled([
    fetchSingleStackSource(key, 4, geoCache),
    fetchSingleStackSource(key, 6, geoCache),
  ]);
  return {
    v4:
      r4.status === "fulfilled"
        ? r4.value
        : { status: "error", error: r4.reason?.message || "IPv4 超时" },
    v6:
      r6.status === "fulfilled"
        ? r6.value
        : { status: "error", error: r6.reason?.message || "无 IPv6 / 超时" },
  };
}

function renderDualStackSubLine(label, entry, isDomestic) {
  const tagClass = label === "IPv6" ? "proto-v6" : "proto-v4";
  if (!entry || entry.status === "loading") {
    return `
      <div class="multi-source-stack-line">
        <span class="proto-tag ${tagClass}">${label}</span>
        <span class="multi-source-meta">测速中...</span>
      </div>
    `;
  }
  if (entry.status === "error") {
    return `
      <div class="multi-source-stack-line">
        <span class="proto-tag ${tagClass}">${label}</span>
        <span class="multi-source-meta">${escapeHtml(entry.error || (label === "IPv6" ? "无 IPv6 / 超时" : "探测失败"))}</span>
      </div>
    `;
  }
  const isCn = entry.cc === "CN";
  const ipPrivacy = isCn ? "ip cn" : "ip";
  const metaPrivacy = isCn ? ' data-privacy="cn"' : "";
  const ccLabel = entry.cc ? translateCountryCodeToZh(entry.cc) : "在线";
  const badgeLevel = isDomestic ? "info" : isCn ? "warn" : "ok";
  const rttBadge =
    typeof entry.rttMs === "number" && entry.rttMs > 0
      ? `<span class="badge badge-neutral mono">${entry.rttMs} ms</span>`
      : "";
  return `
    <div class="multi-source-stack-line">
      <div class="multi-source-stack-head">
        <span class="proto-tag ${tagClass}">${label}</span>
        <code class="multi-source-ip mono" data-privacy="${ipPrivacy}">${escapeHtml(entry.ip)}</code>
        <span class="badge badge-${badgeLevel}">${escapeHtml(ccLabel)}</span>
        ${rttBadge}
      </div>
      <span class="multi-source-meta"${metaPrivacy}>${escapeHtml(entry.meta || "--")}</span>
    </div>
  `;
}

function renderMultiSourceList() {
  const listEl = document.getElementById("multi-source-list");
  if (!listEl) return;

  const usV4Ips = [];
  let loadingCount = 0;

  const groups = [
    { key: "cn", title: "中国源（2 个 · IPv4 / IPv6）" },
    { key: "us", title: "美国 / 海外源（2 个 · IPv4 / IPv6）" },
  ];

  const html = groups
    .map((group) => {
      const sources = MULTI_IP_SOURCES.filter((s) => s.region === group.key);
      const rows = sources
        .map((src) => {
          const entry = multiSourceState.get(src.key) || {
            v4: { status: "loading" },
            v6: { status: "loading" },
          };
          if (entry.v4?.status === "loading" || entry.v6?.status === "loading") {
            loadingCount += 1;
          }
          if (!src.isDomestic && entry.v4?.status === "ok" && entry.v4.ip) {
            usV4Ips.push(entry.v4.ip);
          }
          const btnDisabled =
            entry.v4?.status === "loading" && entry.v6?.status === "loading" ? " disabled" : "";
          return `
            <div class="multi-source-row">
              <div class="multi-source-main">
                <div class="multi-source-top">
                  <span class="multi-source-name">${escapeHtml(src.name)}</span>
                  <button class="copy-mini-btn" type="button" data-refresh-source="${escapeHtml(src.key)}"${btnDisabled}>刷新</button>
                </div>
                <div class="multi-source-stack-list">
                  ${renderDualStackSubLine("IPv4", entry.v4, src.isDomestic)}
                  ${renderDualStackSubLine("IPv6", entry.v6, src.isDomestic)}
                </div>
              </div>
            </div>
          `;
        })
        .join("");
      return `
        <div class="multi-source-group">
          <div class="multi-source-group-title">${escapeHtml(group.title)}</div>
          ${rows}
        </div>
      `;
    })
    .join("");

  listEl.innerHTML = html;
  listEl.querySelectorAll("[data-refresh-source]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const key = btn.dataset.refreshSource;
      if (key) refreshSingleIpSource(key);
    });
  });

  renderIpGeoTerminalSummary();
  syncV4V6FromMultiSource();
  window.dispatchEvent(new CustomEvent("ai-radar:ips-updated"));
}

export async function refreshSingleIpSource(key, geoCache = new Map()) {
  const prevRun = multiSourceRunId;
  multiSourceState.set(key, {
    v4: { status: "loading" },
    v6: { status: "loading" },
  });
  renderMultiSourceList();

  const res = await fetchMultiSourceDualStack(key, geoCache);
  if (prevRun !== multiSourceRunId) return;
  multiSourceState.set(key, res);
  renderMultiSourceList();
}

export async function runMultiSourceIpChecks(geoCache = new Map()) {
  const currentRun = ++multiSourceRunId;
  MULTI_IP_SOURCES.forEach((s) =>
    multiSourceState.set(s.key, {
      v4: { status: "loading" },
      v6: { status: "loading" },
    })
  );
  renderMultiSourceList();

  await Promise.all(
    MULTI_IP_SOURCES.map(async (src) => {
      const res = await fetchMultiSourceDualStack(src.key, geoCache);
      if (currentRun !== multiSourceRunId) return;
      multiSourceState.set(src.key, res);
      renderMultiSourceList();
    })
  );
}

export async function runDnsLeakCheck(geoCache = new Map()) {
  const currentRun = ++dnsLeakRunId;
  const listEl = document.getElementById("dns-leak-list");
  const summaryEl = document.getElementById("dns-leak-summary");
  if (!listEl || !summaryEl) return;

  setBadge("dns-leak-badge", "探测中", "neutral");
  summaryEl.textContent = "正在通过随机子域名触发 DNS 解析探测...";
  listEl.innerHTML = "";
  latestDnsResolvers = [];

  const resolverMap = new Map();

  const recordResolver = (ip, geo, isp, cc) => {
    const cleanIp = String(ip || "").trim();
    if (!cleanIp || !isValidIpLiteral(cleanIp)) return;
    const inferredCc =
      String(cc || "").toUpperCase() || (/中国|china/i.test(`${geo} ${isp}`) ? "CN" : "");
    const existing = resolverMap.get(cleanIp);
    const mergedGeo = existing?.geo || String(geo || "").trim();
    const mergedIsp = existing?.isp || String(isp || "").trim();
    resolverMap.set(cleanIp, {
      ip: cleanIp,
      cc: existing?.cc || inferredCc,
      geo: mergedGeo,
      isp: mergedIsp,
    });
  };

  const fetchSurfsharkWithRetry = async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const data = await fetchJsonWithTimeout(
          `https://${randomHex(16)}.ipv4.surfsharkdns.com/`,
          8500
        );
        if (data && typeof data === "object" && Object.keys(data).length > 0) {
          Object.values(data).forEach((entry) => {
            if (!entry || typeof entry !== "object") return;
            const geo = dedupeLocParts([entry.Country, entry.City]).join(" · ");
            recordResolver(entry.IP, geo, entry.ISP || "", entry.CountryCode || "");
          });
          return;
        }
      } catch {
        // retry once on timeout
      }
    }
  };

  const ednsTask = (idx) =>
    fetchJsonWithTimeout(`https://${randomHex(16)}.edns.ip-api.com/json?n=${idx}`, 7500)
      .then((data) => {
        if (data?.dns?.ip) {
          recordResolver(data.dns.ip, data.dns.geo || "", "", "");
        }
        if (data?.edns?.ip) {
          recordResolver(data.edns.ip, data.edns.geo || "", "EDNS Client Subnet", "");
        }
      })
      .catch(() => {});

  await Promise.all([fetchSurfsharkWithRetry(), ednsTask(1), ednsTask(2)]);
  if (currentRun !== dnsLeakRunId) return;

  const rawResolvers = Array.from(resolverMap.values());
  if (rawResolvers.length === 0) {
    latestDnsLeakStatus = "error";
    setBadge("dns-leak-badge", "接口超时", "neutral");
    summaryEl.textContent = "DNS 泄露探测接口暂时不可达，请稍后点击「重新检测」。";
    listEl.innerHTML = `<div class="muted-text" style="margin:0">未能获取到 DNS 解析出口节点。</div>`;
    renderIpGeoTerminalSummary();
    renderAiEnvSnapshot();
    return;
  }

  // Enrich every DNS resolver IP in Chinese via /api/ip-geo (fallback localized)
  const resolvers = await Promise.all(
    rawResolvers.map(async (r) => {
      const geo = await lookupGeo(r.ip, geoCache, true).catch(() => null);
      if (geo) {
        return {
          ip: r.ip,
          cc: geo.cc || r.cc,
          geo: geo.locationLabel || localizeGeoText(r.geo, geo.cc || r.cc),
          isp: geo.org || localizeIspToZh(r.isp),
        };
      }
      return {
        ip: r.ip,
        cc: r.cc,
        geo: localizeGeoText(r.geo, r.cc),
        isp: localizeIspToZh(r.isp),
      };
    })
  );

  if (currentRun !== dnsLeakRunId) return;
  latestDnsResolvers = resolvers;

  const exitCc = latestExitState.v4?.cc || latestExitState.v6?.cc || "";
  const hasCnResolver = resolvers.some((r) => r.cc === "CN" || /中国|china/i.test(`${r.geo} ${r.isp}`));
  const isOverseasExit = Boolean(exitCc && !RESTRICTED_COUNTRIES.has(exitCc));

  if (isOverseasExit && hasCnResolver) {
    latestDnsLeakStatus = "leak";
    setBadge("dns-leak-badge", "疑似 DNS 泄露", "warn");
    summaryEl.textContent = `当前主力出口在 ${translateCountryCodeToZh(exitCc)} (${exitCc})，但检测到中国大陆 DNS 解析节点，代理可能未完全接管 DNS 查询。`;
  } else if (isOverseasExit) {
    latestDnsLeakStatus = "clean";
    setBadge("dns-leak-badge", "未发现泄露", "ok");
    summaryEl.textContent = `共探测到 ${resolvers.length} 个 DNS 解析出口，均位于海外或公共 DNS 服务。`;
  } else {
    latestDnsLeakStatus = "direct";
    setBadge("dns-leak-badge", "直连环境", "info");
    summaryEl.textContent = `共探测到 ${resolvers.length} 个 DNS 解析出口（当前为境内直连或未知出口对照）。`;
  }

  listEl.innerHTML = resolvers
    .map((r) => {
      const isCn = r.cc === "CN" || /中国|china/i.test(`${r.geo} ${r.isp}`);
      const isPub = isPublicDnsResolver(`${r.isp} ${r.geo}`);
      const tagText = isPub ? "公共 DNS" : isCn ? "境内 DNS" : "海外 DNS";
      const tagLevel = isCn && isOverseasExit ? "warn" : isPub ? "info" : "neutral";
      const meta = [r.geo, r.isp].filter(Boolean).join(" · ") || "未知归属";
      return `
        <div class="dns-leak-row">
          <div class="dns-leak-main">
            <code class="dns-leak-ip mono" data-privacy="${isCn ? "ip cn" : "ip"}">${escapeHtml(r.ip)}</code>
            <span class="dns-leak-meta"${isCn ? ' data-privacy="cn"' : ""}>${escapeHtml(meta)}</span>
          </div>
          <span class="badge badge-${tagLevel}">${escapeHtml(tagText)}</span>
        </div>
      `;
    })
    .join("");

  renderIpGeoTerminalSummary();
  renderAiEnvSnapshot();
  renderCrossInsights();
}

export async function runIpDiagnostics() {
  const currentRunId = ++ipRunId;
  const geoCache = new Map();
  hasRunIpDiagnostics = true;

  const idleBanner = document.getElementById("ip-idle-banner");
  if (idleBanner) idleBanner.classList.add("hidden");

  const refreshBtn = document.getElementById("refresh-ip-btn");
  if (refreshBtn) refreshBtn.textContent = "重新检测 IP";

  setBadge("v4-status-badge", "探测中", "neutral");
  setBadge("v6-status-badge", "探测中", "neutral");
  setBadge("cn-status-badge", "探测中", "neutral");
  setBadge("env-status-badge", "检测中", "neutral");
  setBadge("cf-status-badge", "检测中", "neutral");
  setBadge("score-badge", "计算中", "neutral");
  setBadge("ip-summary-badge", "采集中", "neutral");
  setText("v4-ip", "正在检测...");
  setText("v6-ip", "正在检测...");
  setText("cn-v4-ip", "正在探测...");
  setText("cn-v6-ip", "正在探测...");
  setText("score-summary", "正在汇总双栈出口、IP 类型与浏览器一致性...");
  latestCnState = { v4: null, v6: null };
  latestWebRtcPublic = [];
  latestDnsResolvers = [];
  latestDnsLeakStatus = "loading";
  renderIpGeoTerminalSummary();
  renderAiEnvSnapshot({ loading: true });
  const webrtcEl = document.getElementById("env-webrtc-list");
  if (webrtcEl) webrtcEl.innerHTML = `<div class="muted-text" style="margin:0">正在收集 ICE 候选地址...</div>`;

  const alertEl = document.getElementById("dual-stack-alert");
  if (alertEl) alertEl.classList.add("hidden");

  // Start multi-source exit IP check in parallel without blocking primary cards
  runMultiSourceIpChecks(geoCache);

  const [v4, v6, cnV4, cnV6, webrtc] = await Promise.all([
    detectIpStack(4, geoCache),
    detectIpStack(6, geoCache),
    detectChinaDomesticStack(4, geoCache),
    detectChinaDomesticStack(6, geoCache),
    probeWebRTC(),
  ]);

  if (currentRunId !== ipRunId) return;

  latestExitState = { v4, v6 };
  latestCnState = { v4: cnV4, v6: cnV6 };
  updateDeepLinks();
  renderIpGeoTerminalSummary();
  runDnsLeakCheck(geoCache);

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

  const webrtcRes = await renderWebRtcList(webrtc, { v4, v6 }, geoCache, currentRunId);
  if (currentRunId !== ipRunId) return;

  latestWebRtcPublic = Array.isArray(webrtcRes?.publicPairs) ? webrtcRes.publicPairs : [];
  renderIpGeoTerminalSummary();

  const webrtcLeak = Boolean(webrtcRes?.leak);
  const webrtcHasRestricted = Boolean(webrtcRes?.hasRestricted);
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
    webrtcHasRestricted,
  });
  latestAssessment = assessment;
  latestEnvSummary = { tzMatch, ipTz, webrtcLeak, webrtcHasRestricted };
  renderScoreGauge(assessment.score, assessment.summary, assessment.chips, assessment.unlockBadges);
  renderAiEnvSnapshot();

  await runSameOriginEdgeCheck(currentRunId);
  if (currentRunId !== ipRunId) return;
  await renderCrossInsights();
  window.dispatchEvent(new CustomEvent("ai-radar:ips-updated"));
}

/* ---------------- Cross Insights & v4 vs v6 Speed ---------------- */

export function getAllDetectedIps() {
  const map = new Map();
  const add = (ip, label, region = "other", isCnHint = false) => {
    const clean = String(ip || "").trim();
    if (!clean || !isValidIpLiteral(clean) || isUnspecifiedIp(clean)) return;
    const family = clean.includes(":") ? "v6" : "v4";
    if (!map.has(clean)) {
      map.set(clean, { ip: clean, family, region, isCn: Boolean(isCnHint), sources: [] });
    }
    const item = map.get(clean);
    if (isCnHint) item.isCn = true;
    if (item.region === "other" && region !== "other") item.region = region;
    if (label && !item.sources.includes(label)) item.sources.push(label);
  };

  if (latestExitState.v4?.ip) {
    const isCn = latestExitState.v4.cc === "CN";
    add(latestExitState.v4.ip, "境外主力", isCn ? "cn" : "overseas", isCn);
  }
  if (latestExitState.v6?.ip) {
    const isCn = latestExitState.v6.cc === "CN";
    add(latestExitState.v6.ip, "境外双栈", isCn ? "cn" : "overseas", isCn);
  }
  if (latestCnState.v4?.ip) {
    add(latestCnState.v4.ip, "境内直连", "cn", true);
  }
  if (latestCnState.v6?.ip) {
    add(latestCnState.v6.ip, "境内直连", "cn", true);
  }
  for (const src of MULTI_IP_SOURCES) {
    const entry = multiSourceState.get(src.key);
    if (entry?.v4?.status === "ok" && entry.v4.ip) {
      const isCn = entry.v4.cc === "CN" || Boolean(src.isDomestic && !entry.v4.cc);
      add(entry.v4.ip, src.shortTag, isCn ? "cn" : "overseas", isCn);
    }
    if (entry?.v6?.status === "ok" && entry.v6.ip) {
      const isCn = entry.v6.cc === "CN" || Boolean(src.isDomestic && !entry.v6.cc);
      add(entry.v6.ip, src.shortTag, isCn ? "cn" : "overseas", isCn);
    }
  }
  for (const pair of latestWebRtcPublic) {
    if (!pair?.ip) continue;
    const isCn = pair.geo?.cc === "CN";
    add(pair.ip, "WebRTC 公网", isCn ? "cn" : "overseas", isCn);
  }
  if (latestEdgeInfo?.ip) {
    const isCn = latestEdgeInfo.country === "CN";
    add(latestEdgeInfo.ip, "CF 边缘", isCn ? "cn" : "other", isCn);
  }

  return Array.from(map.values());
}

function renderAiEnvSnapshot({ loading = false } = {}) {
  const card = document.getElementById("card-ai-env-snapshot");
  if (!card) return;

  const browserTz = Intl.DateTimeFormat().resolvedOptions().timeZone || "未知";
  const langs =
    Array.isArray(navigator.languages) && navigator.languages.length
      ? navigator.languages.slice(0, 3).join(", ")
      : navigator.language || "未知";

  const dnsDetailEl = document.getElementById("ai-snap-dns-detail");
  const webrtcAddrsEl = document.getElementById("ai-snap-webrtc-addrs");
  const edgeDetailEl = document.getElementById("ai-snap-edge-detail");

  if (!hasRunIpDiagnostics) {
    setBadge("ai-snap-badge", "待检测", "neutral");
    setBadge("ai-snap-overseas-badge", "待检测", "neutral");
    setBadge("ai-snap-cn-badge", "待检测", "neutral");
    setBadge("ai-snap-dns-badge", "待检测", "neutral");
    setBadge("ai-snap-webrtc-badge", "待检测", "neutral");
    setBadge("ai-snap-tz-badge", "本地已读", "neutral");
    setBadge("ai-snap-edge-badge", "待检测", "neutral");
    setText("ai-snap-overseas-v4", "待手动检测");
    setText("ai-snap-overseas-v6", "待手动检测");
    setText("ai-snap-cn-v4", "待手动检测");
    setText("ai-snap-cn-v6", "待手动检测");
    if (dnsDetailEl) dnsDetailEl.textContent = "点击上方检测后，比对 DNS 解析出口与主力出口是否一致。";
    setText("ai-snap-webrtc-state", "待手动检测");
    if (webrtcAddrsEl) webrtcAddrsEl.textContent = "--";
    setText("ai-snap-webrtc-impact", "待评估对境外 AI 的暴露风险");
    setText("ai-snap-tz-line", `本地 ${browserTz}（待比对出口）`);
    setText("ai-snap-lang-line", langs);
    if (edgeDetailEl) edgeDetailEl.textContent = "待探测 CF 边缘节点、TLS/HTTP 与 ASN 信息。";
    return;
  }

  if (loading) {
    setBadge("ai-snap-badge", "检测中", "neutral");
    setBadge("ai-snap-overseas-badge", "探测中", "neutral");
    setBadge("ai-snap-cn-badge", "探测中", "neutral");
    setBadge("ai-snap-dns-badge", "探测中", "neutral");
    setBadge("ai-snap-webrtc-badge", "探测中", "neutral");
    setBadge("ai-snap-tz-badge", "比对中", "neutral");
    setBadge("ai-snap-edge-badge", "探测中", "neutral");
    setText("ai-snap-overseas-v4", "正在检测...");
    setText("ai-snap-overseas-v6", "正在检测...");
    setText("ai-snap-cn-v4", "正在探测...");
    setText("ai-snap-cn-v6", "正在探测...");
    if (dnsDetailEl) dnsDetailEl.textContent = "正在通过随机子域名探测 DNS 解析出口...";
    setText("ai-snap-webrtc-state", "探测中...");
    if (webrtcAddrsEl) webrtcAddrsEl.textContent = "正在收集 ICE 候选...";
    setText("ai-snap-webrtc-impact", "评估中...");
    setText("ai-snap-tz-line", `本地 ${browserTz}（正在比对出口...）`);
    setText("ai-snap-lang-line", langs);
    if (edgeDetailEl) edgeDetailEl.textContent = "正在请求 Cloudflare 边缘观测接口...";
    return;
  }

  const v4 = latestExitState.v4;
  const v6 = latestExitState.v6;
  const cnV4 = latestCnState.v4;
  const cnV6 = latestCnState.v6;

  // 1. Overseas dual-stack
  const v4Restricted = v4?.cc ? RESTRICTED_COUNTRIES.has(v4.cc) : true;
  const v6Mismatch = Boolean(v4 && v6 && v4.cc && v6.cc && v4.cc !== v6.cc);
  setText(
    "ai-snap-overseas-v4",
    v4?.ip ? `${v4.ip} (${translateCountryCodeToZh(v4.cc)})` : "未检测到 IPv4"
  );
  setText(
    "ai-snap-overseas-v6",
    v6?.ip ? `${v6.ip} (${translateCountryCodeToZh(v6.cc)})` : "未开启 / 无 IPv6"
  );
  if (!v4) {
    setBadge("ai-snap-overseas-badge", "不可达", "bad");
  } else if (v4Restricted) {
    setBadge("ai-snap-overseas-badge", `受限 (${v4.cc})`, "bad");
  } else if (v6Mismatch) {
    setBadge("ai-snap-overseas-badge", "双栈地区不同", "warn");
  } else {
    setBadge("ai-snap-overseas-badge", `${v4.cc} · 合规`, "ok");
  }

  // 2. China direct dual-stack
  setText(
    "ai-snap-cn-v4",
    cnV4?.ip ? `${cnV4.ip} (${cnV4.geoSummary || cnV4.location || "境内"})` : "超时 / 全局代理"
  );
  setText(
    "ai-snap-cn-v6",
    cnV6?.ip ? `${cnV6.ip} (${cnV6.geoSummary || cnV6.location || "境内"})` : "未开启 / 超时"
  );
  const splitV4 = Boolean(cnV4 && v4 && cnV4.ip !== v4.ip);
  const splitV6 = Boolean(cnV6 && v6 && cnV6.ip !== v6.ip);
  if (!cnV4 && !cnV6) {
    setBadge("ai-snap-cn-badge", "超时", "neutral");
  } else if (splitV4 || splitV6) {
    setBadge("ai-snap-cn-badge", "已分流", "ok");
  } else {
    setBadge("ai-snap-cn-badge", "同出口", "info");
  }

  // 3. DNS Leak
  if (latestDnsLeakStatus === "loading") {
    setBadge("ai-snap-dns-badge", "探测中", "neutral");
    if (dnsDetailEl) dnsDetailEl.textContent = "正在通过随机子域名探测 DNS 解析出口...";
  } else if (latestDnsLeakStatus === "leak") {
    setBadge("ai-snap-dns-badge", "疑似泄露", "warn");
    const sample = latestDnsResolvers.slice(0, 2).map((r) => `<code class="mono" data-privacy="${r.cc === "CN" ? "ip cn" : "ip"}">${escapeHtml(r.ip)}</code>`).join(" / ");
    if (dnsDetailEl) dnsDetailEl.innerHTML = `检测到 ${latestDnsResolvers.length} 个 DNS 节点（含境内）：${sample || "--"}`;
  } else if (latestDnsLeakStatus === "clean") {
    setBadge("ai-snap-dns-badge", "无泄露", "ok");
    const sample = latestDnsResolvers.slice(0, 2).map((r) => `<code class="mono" data-privacy="ip">${escapeHtml(r.ip)}</code>`).join(" / ");
    if (dnsDetailEl) dnsDetailEl.innerHTML = `共 ${latestDnsResolvers.length} 个解析节点均位于海外/公共 DNS：${sample || "--"}`;
  } else if (latestDnsLeakStatus === "direct") {
    setBadge("ai-snap-dns-badge", "直连", "info");
    if (dnsDetailEl) dnsDetailEl.textContent = `共探测到 ${latestDnsResolvers.length} 个 DNS 解析出口（境内直连或未知出口对照）。`;
  } else {
    setBadge("ai-snap-dns-badge", "超时", "neutral");
    if (dnsDetailEl) dnsDetailEl.textContent = "DNS 泄露接口暂时不可达，可前往基础检测页重试。";
  }

  // 4. WebRTC (3 structured rows: 状态 / 地址 / 影响)
  if (latestWebRtcPublic.length === 0) {
    setBadge("ai-snap-webrtc-badge", "安全 / 未暴露", "ok");
    setText("ai-snap-webrtc-state", "未暴露公网候选地址");
    if (webrtcAddrsEl) webrtcAddrsEl.textContent = "无公网 IP（已隐藏或未返回）";
    setText("ai-snap-webrtc-impact", "对境外 AI 访问安全，无真实 IP 泄露");
  } else {
    const chips = latestWebRtcPublic
      .slice(0, 3)
      .map(({ ip, geo }) => {
        const isCn = geo?.cc === "CN";
        const loc = geo?.cc ? translateCountryCodeToZh(geo.cc) : "";
        return `<code class="mono" data-privacy="${isCn ? "ip cn" : "ip"}">${escapeHtml(ip)}</code>${loc ? `(${escapeHtml(loc)})` : ""}`;
      })
      .join("、");
    if (latestEnvSummary.webrtcLeak) {
      setBadge("ai-snap-webrtc-badge", "泄露真实 IP", "bad");
      setText("ai-snap-webrtc-state", "绕过代理暴露非海外出口 / 境内 IP");
      if (webrtcAddrsEl) webrtcAddrsEl.innerHTML = chips;
      setText("ai-snap-webrtc-impact", "高风险：境外 AI 站点可能识别真实所在地");
    } else if (latestEnvSummary.webrtcHasRestricted) {
      setBadge("ai-snap-webrtc-badge", "存在地区风险", "warn");
      setText("ai-snap-webrtc-state", "暴露受限地区公网 IP");
      if (webrtcAddrsEl) webrtcAddrsEl.innerHTML = chips;
      setText("ai-snap-webrtc-impact", "访问境外 AI 服务存在地区拦截与风控风险");
    } else {
      setBadge("ai-snap-webrtc-badge", "与海外出口一致", "ok");
      setText("ai-snap-webrtc-state", "公网候选与海外出口一致");
      if (webrtcAddrsEl) webrtcAddrsEl.innerHTML = chips;
      setText("ai-snap-webrtc-impact", "暂未发现额外公网地址暴露风险");
    }
  }

  // 5. Timezone & Language
  if (!latestEnvSummary.ipTz) {
    setBadge("ai-snap-tz-badge", "缺少对照", "neutral");
    setText("ai-snap-tz-line", `本地 ${browserTz}（未获取出口时区）`);
  } else if (latestEnvSummary.tzMatch) {
    setBadge("ai-snap-tz-badge", "一致", "ok");
    setText("ai-snap-tz-line", `一致 · ${browserTz}`);
  } else {
    setBadge("ai-snap-tz-badge", "不一致", "warn");
    setText("ai-snap-tz-line", `浏览器 ${browserTz} ≠ 出口 ${latestEnvSummary.ipTz}`);
  }
  setText("ai-snap-lang-line", langs);

  // 6. Cloudflare Edge
  if (latestEdgeInfo && (latestEdgeInfo.colo || latestEdgeInfo.ip)) {
    setBadge("ai-snap-edge-badge", latestEdgeInfo.colo ? `CF · ${latestEdgeInfo.colo}` : "已连接", "ok");
    if (edgeDetailEl) {
      const ipHtml = latestEdgeInfo.ip
        ? `<code class="mono" data-privacy="ip">${escapeHtml(latestEdgeInfo.ip)}</code>`
        : "--";
      const proto = [latestEdgeInfo.tlsVersion, latestEdgeInfo.httpProtocol].filter(Boolean).join(" / ") || "--";
      const asn = latestEdgeInfo.asn ? `AS${latestEdgeInfo.asn}` : "--";
      edgeDetailEl.innerHTML = `观测 IP：${ipHtml} · ${escapeHtml(proto)} · ${escapeHtml(asn)}`;
    }
  } else {
    setBadge("ai-snap-edge-badge", "不可用", "neutral");
    if (edgeDetailEl) edgeDetailEl.textContent = "未连接到同域 Cloudflare Worker 边缘接口。";
  }

  // Overall snapshot badge
  const warnCount =
    (v4Restricted ? 1 : 0) +
    (v6Mismatch ? 1 : 0) +
    (latestDnsLeakStatus === "leak" ? 1 : 0) +
    (latestEnvSummary.webrtcLeak || latestEnvSummary.webrtcHasRestricted ? 1 : 0) +
    (latestEnvSummary.ipTz && !latestEnvSummary.tzMatch ? 1 : 0);
  if (warnCount === 0) {
    setBadge("ai-snap-badge", "关键项全部正常", "ok");
  } else if (v4Restricted || latestEnvSummary.webrtcLeak) {
    setBadge("ai-snap-badge", `发现 ${warnCount} 项风险`, "bad");
  } else {
    setBadge("ai-snap-badge", `发现 ${warnCount} 项差异`, "warn");
  }
}

function medianMs(nums) {
  if (!nums.length) return null;
  const s = [...nums].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 ? s[mid] : Math.round((s[mid - 1] + s[mid]) / 2);
}

function renderV4V6SpeedTable(rows, modeLabel = "自动采自多源") {
  const tbody = document.getElementById("v4v6-speed-body");
  const badge = document.getElementById("v4v6-speed-badge");
  if (!tbody) return;

  latestV4V6Rows = rows;
  if (badge) {
    badge.textContent = modeLabel;
    badge.className = `badge badge-${rows.length ? "info" : "neutral"}`;
  }

  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="4" class="muted-text" style="text-align:center">待手动检测 IP 后自动生成对比，或点击「精准对比（3次中位）」</td></tr>`;
    return;
  }

  tbody.innerHTML = rows
    .map((r) => {
      const v4Cell =
        typeof r.v4Ms === "number"
          ? `<strong class="mono">${r.v4Ms} ms</strong> <span class="muted-text">${escapeHtml(r.v4Cc || "")}</span>`
          : `<span class="muted-text">${escapeHtml(r.v4Err || "超时")}</span>`;
      const v6Cell =
        typeof r.v6Ms === "number"
          ? `<strong class="mono">${r.v6Ms} ms</strong> <span class="muted-text">${escapeHtml(r.v6Cc || "")}</span>`
          : `<span class="muted-text">${escapeHtml(r.v6Err || "无 IPv6 / 超时")}</span>`;

      let diffCell = `<span class="muted-text">--</span>`;
      if (typeof r.v4Ms === "number" && typeof r.v6Ms === "number") {
        const diff = r.v6Ms - r.v4Ms;
        if (Math.abs(diff) <= 10) {
          diffCell = `<span class="badge badge-info">基本持平 (${diff >= 0 ? "+" : ""}${diff} ms)</span>`;
        } else if (diff < 0) {
          diffCell = `<span class="badge badge-ok">IPv6 快 ${Math.abs(diff)} ms</span>`;
        } else {
          diffCell = `<span class="badge badge-warn">IPv4 快 ${diff} ms</span>`;
        }
      } else if (typeof r.v4Ms === "number") {
        diffCell = `<span class="badge badge-neutral">仅 IPv4 可用</span>`;
      } else if (typeof r.v6Ms === "number") {
        diffCell = `<span class="badge badge-neutral">仅 IPv6 可用</span>`;
      }

      return `
        <tr>
          <td><strong>${escapeHtml(r.name)}</strong></td>
          <td>${v4Cell}</td>
          <td>${v6Cell}</td>
          <td>${diffCell}</td>
        </tr>
      `;
    })
    .join("");
}

function syncV4V6FromMultiSource() {
  if (!hasRunIpDiagnostics) return;
  const rows = MULTI_IP_SOURCES.map((src) => {
    const entry = multiSourceState.get(src.key);
    return {
      key: src.key,
      name: src.name,
      v4Ms: entry?.v4?.status === "ok" ? entry.v4.rttMs : null,
      v4Cc: entry?.v4?.status === "ok" ? translateCountryCodeToZh(entry.v4.cc) : "",
      v4Err: entry?.v4?.status === "error" ? entry.v4.error : "探测中...",
      v6Ms: entry?.v6?.status === "ok" ? entry.v6.rttMs : null,
      v6Cc: entry?.v6?.status === "ok" ? translateCountryCodeToZh(entry.v6.cc) : "",
      v6Err: entry?.v6?.status === "error" ? entry.v6.error : "探测中...",
    };
  });
  renderV4V6SpeedTable(rows, "多源实测");
  renderCrossInsights();
}

export async function runV4V6SpeedComparison() {
  const runId = ++v4v6RunId;
  const btn = document.getElementById("run-v4v6-btn");
  if (btn) btn.disabled = true;
  setBadge("v4v6-speed-badge", "3次中位测速中", "neutral");

  const probeStack = async (key, family) => {
    const geoCache = new Map();
    const runOne = () => fetchSingleStackSource(key, family, geoCache);
    let last = null;
    try {
      last = await runOne();
    } catch (err) {
      return { ms: null, cc: "", err: err?.message || "超时" };
    }
    const samples = [];
    for (let i = 0; i < 3; i++) {
      try {
        const res = await runOne();
        if (typeof res.rttMs === "number") samples.push(res.rttMs);
        last = res;
      } catch {
        // ignore single sample failure
      }
    }
    return {
      ms: samples.length ? medianMs(samples) : last?.rttMs || null,
      cc: last?.cc ? translateCountryCodeToZh(last.cc) : "",
      err: "",
    };
  };

  const rows = await Promise.all(
    MULTI_IP_SOURCES.map(async (src) => {
      const [r4, r6] = await Promise.all([probeStack(src.key, 4), probeStack(src.key, 6)]);
      return {
        key: src.key,
        name: src.name,
        v4Ms: r4.ms,
        v4Cc: r4.cc,
        v4Err: r4.err,
        v6Ms: r6.ms,
        v6Cc: r6.cc,
        v6Err: r6.err,
      };
    })
  );

  if (runId !== v4v6RunId) return;
  if (btn) btn.disabled = false;
  renderV4V6SpeedTable(rows, "3次中位已测");
  renderCrossInsights();
}

async function renderCrossInsights() {
  const listEl = document.getElementById("insights-list");
  const badgeEl = document.getElementById("insights-badge");
  if (!listEl || !badgeEl) return;

  if (!hasRunIpDiagnostics) {
    badgeEl.textContent = "待检测";
    badgeEl.className = "badge badge-neutral";
    listEl.innerHTML = `<div class="muted-text" style="margin:0">完成手动 IP 检测后，系统将交叉比对双栈出口、IP 类型、时区、DNS 泄露、WebRTC 与 IPv4/IPv6 速度差，自动汇总风险结论。</div>`;
    return;
  }

  const findings = [];
  const v4 = latestExitState.v4;
  const v6 = latestExitState.v6;

  if (v4 && v6 && v4.cc && v6.cc && !RESTRICTED_COUNTRIES.has(v4.cc) && RESTRICTED_COUNTRIES.has(v6.cc)) {
    findings.push({
      level: "bad",
      title: `IPv4 走海外 (${v4.cc})，但 IPv6 直连受限地区 (${v6.cc})`,
      desc: "访问同时支持 AAAA 的 AI 站点（Claude、ChatGPT 等）时可能优先走 IPv6 导致地区拦截。建议在代理工具中接管或关闭 IPv6。",
    });
  } else if (v4 && v6 && v4.cc && v6.cc && v4.cc !== v6.cc) {
    findings.push({
      level: "warn",
      title: `双栈出口地区不一致：IPv4 (${v4.cc}) vs IPv6 (${v6.cc})`,
      desc: "同一账号在不同请求上可能表现出不同国家来源，建议统一双栈出口地区。",
    });
  }

  if (latestDnsLeakStatus === "leak") {
    findings.push({
      level: "warn",
      title: "主力出口在海外，但检测到中国大陆 DNS 解析节点",
      desc: "代理可能未完全接管 DNS 查询，建议在代理客户端或软路由启用 DoH / Fake-IP / 远程 DNS。",
    });
  }

  if (v4?.type === "hosting" && latestEnvSummary.ipTz && !latestEnvSummary.tzMatch) {
    findings.push({
      level: "warn",
      title: `机房 IDC IP 与浏览器时区不一致 (${latestEnvSummary.ipTz})`,
      desc: "机房属性叠加时区差异会显著提高 AI 平台风控与人机验证频率，可为常用账号配置独立浏览器环境。",
    });
  } else if (latestEnvSummary.ipTz && !latestEnvSummary.tzMatch) {
    findings.push({
      level: "info",
      title: "浏览器时区与出口时区不一致",
      desc: `浏览器上报 ${Intl.DateTimeFormat().resolvedOptions().timeZone || "未知"}，而出口位于 ${latestEnvSummary.ipTz}。`,
    });
  }

  if (latestEnvSummary.webrtcLeak) {
    findings.push({
      level: "bad",
      title: "WebRTC 泄露了真实/额外公网 IP",
      desc: "浏览器 WebRTC 绕过海外代理暴露了境内或非主力公网 IP，境外 AI 站点可能据此识别真实所在地。建议在浏览器或扩展中限制 WebRTC 候选地址。",
    });
  } else if (latestEnvSummary.webrtcHasRestricted) {
    findings.push({
      level: "warn",
      title: "WebRTC 暴露了受限地区公网 IP",
      desc: "当前 WebRTC 候选地址位于受限地区，访问境外 AI 服务时存在风控与拦截风险。",
    });
  }

  const slowerV6 = latestV4V6Rows.filter(
    (r) => typeof r.v4Ms === "number" && typeof r.v6Ms === "number" && r.v6Ms - r.v4Ms >= 50
  );
  if (slowerV6.length) {
    const detail = slowerV6.map((r) => `${r.name} (+${r.v6Ms - r.v4Ms}ms)`).join("、");
    findings.push({
      level: "info",
      title: "检测到部分节点 IPv6 明显慢于 IPv4",
      desc: `${detail}。若日常打开双栈网站体感卡顿，可检查路由器 IPv6 路由或优先使用 IPv4。`,
    });
  }

  try {
    const fp = await collectLocalFingerprint();
    if (fp.automationSignals.length) {
      findings.push({
        level: "warn",
        title: "浏览器存在自动化/无头环境特征",
        desc: fp.automationSignals.join("；"),
      });
    }
  } catch {
    // ignore
  }

  if (!findings.length) {
    badgeEl.textContent = "未发现明显异常";
    badgeEl.className = "badge badge-ok";
    listEl.innerHTML = `<div class="insight-item insight-ok"><strong>✓ 当前环境交叉校验通过</strong><p>双栈出口、DNS、时区与 WebRTC 未见明显冲突项。如需进一步核查过盾难度，可前往「深度网络检测 → IP 质量与 C 段」实测 Cloudflare Turnstile。</p></div>`;
    return;
  }

  const hasBad = findings.some((f) => f.level === "bad");
  badgeEl.textContent = `发现 ${findings.length} 项提示`;
  badgeEl.className = `badge badge-${hasBad ? "bad" : "warn"}`;
  listEl.innerHTML = findings
    .map(
      (f) => `
      <div class="insight-item insight-${f.level}">
        <strong>${escapeHtml(f.title)}</strong>
        <p>${escapeHtml(f.desc)}</p>
      </div>
    `
    )
    .join("");
}

export function initFingerprintPanel() {
  const body = document.getElementById("dev-fp-body");
  if (!body) return;
  renderDetailedFingerprint(body, latestEdgeInfo);
}
