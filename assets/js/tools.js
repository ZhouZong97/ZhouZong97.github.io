import { escapeHtml, fetchJsonWithTimeout, SAME_ORIGIN_API } from "./config.js?v=20261231a";
import { mergeCidrs } from "./cidr.js?v=20261231a";

const TOOL_TABS = new Set(["env-deep", "ip-quality", "dig", "dns", "asn"]);

const HEATMAP_TAGS = [
  { key: "ipsum", bit: 1, label: "IPsum" },
  { key: "spamhaus", bit: 2, label: "Spamhaus" },
  { key: "tor", bit: 4, label: "Tor" },
  { key: "vpn", bit: 8, label: "VPN" },
  { key: "datacenter", bit: 16, label: "机房" },
  { key: "firehol", bit: 32, label: "FireHOL" },
];

const MALICIOUS_MASK = 1 | 2 | 32;

const DOH_ENDPOINTS = [
  {
    key: "alidns",
    name: "阿里 AliDNS",
    region: "cn",
    url: "https://dns.alidns.com/resolve",
    dohUrl: "https://dns.alidns.com/dns-query",
    corsJson: true,
    accept: "application/json",
  },
  {
    key: "dnspod",
    name: "腾讯 DNSPod",
    region: "cn",
    url: "https://doh.pub/dns-query",
    dohUrl: "https://doh.pub/dns-query",
    corsJson: false,
  },
  {
    key: "360",
    name: "360 DNS",
    region: "cn",
    url: "https://doh.360.cn/resolve",
    dohUrl: "https://doh.360.cn/dns-query",
    corsJson: false,
  },
  {
    key: "cloudflare",
    name: "Cloudflare",
    region: "global",
    url: "https://cloudflare-dns.com/dns-query",
    dohUrl: "https://cloudflare-dns.com/dns-query",
    corsJson: true,
    accept: "application/dns-json",
  },
  {
    key: "google",
    name: "Google DNS",
    region: "global",
    url: "https://dns.google/resolve",
    dohUrl: "https://dns.google/dns-query",
    corsJson: true,
    accept: "application/json",
  },
  {
    key: "quad9",
    name: "Quad9",
    region: "global",
    url: "https://dns.quad9.net:5053/dns-query",
    dohUrl: "https://dns.quad9.net/dns-query",
    corsJson: false,
  },
  {
    key: "adguard",
    name: "AdGuard DNS",
    region: "global",
    url: "https://dns.adguard-dns.com/resolve",
    dohUrl: "https://dns.adguard-dns.com/dns-query",
    corsJson: false,
  },
  {
    key: "nextdns",
    name: "NextDNS",
    region: "global",
    url: "https://dns.nextdns.io/dns-query",
    dohUrl: "https://dns.nextdns.io/dns-query",
    corsJson: false,
  },
  {
    key: "controld",
    name: "Control D",
    region: "global",
    url: "https://freedns.controld.com/p0",
    dohUrl: "https://freedns.controld.com/p0",
    corsJson: false,
  },
];

let copyFn = () => {};
let toastFn = () => {};
let getDetectedIpsFn = () => ({ v4: "", v6: "" });

let activeToolTab = "env-deep";
let turnstileWidgetId = null;
let turnstileScriptPromise = null;
let turnstileStartMs = 0;

let latestAsnData = null;
let asnPrefixFamily = "v4";
let asnPrefixPage = 1;
const ASN_PAGE_SIZE = 50;

function randomHex(len = 8) {
  const bytes = new Uint8Array(Math.ceil(len / 2));
  if (window.crypto?.getRandomValues) window.crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .slice(0, len);
}

function median(nums) {
  if (!nums.length) return null;
  const s = [...nums].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 ? s[mid] : Math.round((s[mid - 1] + s[mid]) / 2);
}

export function activateToolTab(tabName, { syncHash = false } = {}) {
  const target = TOOL_TABS.has(tabName) ? tabName : "env-deep";
  activeToolTab = target;

  document.querySelectorAll("[data-tool-tab]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.toolTab === target);
  });
  document.querySelectorAll("[data-tool-panel]").forEach((panel) => {
    panel.classList.toggle("active", panel.dataset.toolPanel === target);
  });

  if (syncHash) {
    const hash = `#/tools/${target}`;
    if (window.location.hash !== hash) {
      history.replaceState(null, "", hash);
    }
  }
}

/* ---------------- 1. IP Quality + KV /24 Heatmap ---------------- */

function classifyMask(mask) {
  if (!mask) return { cls: "hm-clean", label: "未命中" };
  if (mask & MALICIOUS_MASK) return { cls: "hm-malicious", label: "恶意/黑名单" };
  if (mask & 4) return { cls: "hm-tor", label: "Tor 出口" };
  if (mask & 8) return { cls: "hm-vpn", label: "VPN" };
  if (mask & 16) return { cls: "hm-dc", label: "机房/IDC" };
  return { cls: "hm-clean", label: "未命中" };
}

function decodeMaskTags(mask) {
  return HEATMAP_TAGS.filter((t) => (mask & t.bit) !== 0).map((t) => t.label);
}

function renderIpQualityResult(data) {
  const box = document.getElementById("iq-result");
  if (!box) return;

  const geoText = data.geo
    ? [data.geo.country, data.geo.regionName, data.geo.city].filter(Boolean).join(" · ")
    : "未获取到归属地";
  const ispText = data.geo ? [data.geo.as, data.geo.isp || data.geo.org].filter(Boolean).join(" ") : "--";
  const typeText = data.geo
    ? data.geo.hosting
      ? "机房 / IDC (Hosting)"
      : data.geo.proxy
        ? "代理 / VPN"
        : data.geo.mobile
          ? "移动蜂窝网络"
          : "宽带 / 住宅 (ISP)"
    : "--";

  const riskBadge = data.riskScore >= 65 ? "bad" : data.riskScore >= 35 ? "warn" : "ok";
  const targetTagsHtml = data.tags?.length
    ? data.tags.map((t) => `<span class="badge badge-warn">${escapeHtml(t.label)}</span>`).join("")
    : `<span class="badge badge-ok">未命中公开黑名单</span>`;

  const externalRows = [];
  if (data.external?.proxycheck) {
    const p = data.external.proxycheck;
    externalRows.push(
      `<div><dt>ProxyCheck</dt><dd>proxy=${escapeHtml(p.proxy)} · type=${escapeHtml(p.type || "--")} · risk=${escapeHtml(p.risk ?? "--")}</dd></div>`
    );
  }
  if (data.external?.abuseipdb) {
    const a = data.external.abuseipdb;
    externalRows.push(
      `<div><dt>AbuseIPDB</dt><dd>信心分 ${escapeHtml(a.abuseConfidenceScore)} · 举报 ${escapeHtml(a.totalReports)} 次</dd></div>`
    );
  }
  if (data.external?.ipinfo) {
    const i = data.external.ipinfo;
    externalRows.push(
      `<div><dt>IPinfo</dt><dd>${escapeHtml([i.country, i.city, i.org].filter(Boolean).join(" · "))}</dd></div>`
    );
  }

  let heatmapHtml = "";
  if (data.kvStatus === "ready" && data.heatmap) {
    const hm = data.heatmap;
    const prefix3 = data.ip.split(".").slice(0, 3).join(".");
    const cells = hm.cClass
      .map((mask, idx) => {
        const { cls } = classifyMask(mask);
        const isTarget = idx === hm.targetIndex ? " hm-target" : "";
        const tagText = mask ? decodeMaskTags(mask).join(" / ") : "未上榜";
        return `<span class="hm-cell ${cls}${isTarget}" title="${prefix3}.${idx} — ${escapeHtml(tagText)}" data-ip="${prefix3}.${idx}" data-tags="${escapeHtml(tagText)}"></span>`;
      })
      .join("");
    const updated = data.listMeta?.updatedAt
      ? data.listMeta.updatedAt.replace("T", " ").replace("Z", " UTC")
      : "未知";
    heatmapHtml = `
      <div class="hm-panel">
        <div class="hm-head">
          <div>
            <strong>C 段画像：<code>${escapeHtml(hm.prefix)}</code>（256 个邻居 IP）</strong>
            <div class="muted-text" style="margin:4px 0 0">名单更新时间：${escapeHtml(updated)}</div>
          </div>
          <div class="hm-legend">
            <span><i class="hm-swatch hm-clean"></i>未上榜 ${hm.stats.clean}</span>
            <span><i class="hm-swatch hm-malicious"></i>恶意 ${hm.stats.malicious}</span>
            <span><i class="hm-swatch hm-tor"></i>Tor ${hm.stats.tor}</span>
            <span><i class="hm-swatch hm-vpn"></i>VPN ${hm.stats.vpn}</span>
            <span><i class="hm-swatch hm-dc"></i>机房 ${hm.stats.datacenter}</span>
          </div>
        </div>
        <div class="hm-grid" aria-label="/24 C 段热力图">${cells}</div>
        <div class="hm-hover-bar mono" id="hm-hover-bar">悬停任意方格查看对应 IP 与命中名单（白框为查询目标）</div>
      </div>
    `;
  } else if (data.kvStatus === "ipv6_unsupported") {
    heatmapHtml = `<div class="tip-box">当前公开免费黑名单与 /24 C 段热力图仅支持 IPv4 地址；IPv6 已展示归属地、ASN 与风控评估。</div>`;
  } else if (data.kvStatus === "unbound") {
    heatmapHtml = `<div class="tip-box"><strong>提示：</strong>Worker 尚未绑定 <code>IP_LIST_KV</code> 免费命名空间。完成 KV 绑定与 GitHub Actions 同步后，此处将自动显示 6 大公开黑名单命中标签与 16×16 <code>/24</code> C 段邻居热力图。</div>`;
  } else {
    heatmapHtml = `<div class="tip-box">KV 命名空间已绑定，但当前 <code>/8</code> 分片为空，请先在 GitHub Actions 运行一次 <code>Sync IP Blocklists</code> 工作流。</div>`;
  }

  box.innerHTML = `
    <div class="iq-summary-grid">
      <div class="iq-kpi-card">
        <div class="card-head">
          <span class="card-label">查询目标与风险评估</span>
          <span class="badge badge-${riskBadge}">${escapeHtml(data.riskLevel)} · ${data.riskScore}/100</span>
        </div>
        <div class="iq-target-ip mono">${escapeHtml(data.ip)}</div>
        <div class="iq-tag-row">${targetTagsHtml}</div>
        <dl class="kv-list" style="margin-top:12px">
          <div><dt>中文归属地</dt><dd>${escapeHtml(geoText)}</dd></div>
          <div><dt>ASN / 运营商</dt><dd class="mono">${escapeHtml(ispText)}</dd></div>
          <div><dt>网络类型</dt><dd>${escapeHtml(typeText)}</dd></div>
          ${externalRows.join("")}
        </dl>
      </div>
      <div class="iq-kpi-card">
        <div class="card-head">
          <span class="card-label">典型场景可用性预判</span>
          <span class="badge badge-info">综合估算</span>
        </div>
        <div class="iq-scenarios">
          <div class="iq-scenario-item"><span>AI 对话 / 编程</span><strong>${escapeHtml(data.scenarios?.ai || "--")}</strong></div>
          <div class="iq-scenario-item"><span>海外流媒体</span><strong>${escapeHtml(data.scenarios?.streaming || "--")}</strong></div>
          <div class="iq-scenario-item"><span>人机验证难度</span><strong>${escapeHtml(data.scenarios?.captcha || "--")}</strong></div>
          <div class="iq-scenario-item"><span>邮件发信信誉</span><strong>${escapeHtml(data.scenarios?.mail || "--")}</strong></div>
        </div>
      </div>
    </div>
    ${heatmapHtml}
  `;

  const hoverBar = document.getElementById("hm-hover-bar");
  if (hoverBar) {
    box.querySelectorAll(".hm-cell").forEach((cell) => {
      cell.addEventListener("mouseenter", () => {
        hoverBar.textContent = `${cell.dataset.ip}  →  ${cell.dataset.tags}`;
      });
    });
  }
}

async function runIpQualityLookup() {
  const input = document.getElementById("iq-input");
  const box = document.getElementById("iq-result");
  if (!input || !box) return;
  const ip = input.value.trim();
  if (!ip) {
    toastFn("请输入要查询的 IPv4 / IPv6 地址，或点击快捷填入");
    return;
  }
  box.innerHTML = `<div class="empty-state">正在查询 ${escapeHtml(ip)} 的归属地、风险与 C 段画像...</div>`;
  try {
    const data = await fetchJsonWithTimeout(`${SAME_ORIGIN_API.IP_QUALITY}?ip=${encodeURIComponent(ip)}`, 10000);
    if (!data?.ok) throw new Error(data?.error || "查询失败");
    renderIpQualityResult(data);
  } catch (err) {
    box.innerHTML = `<div class="empty-state">查询失败：${escapeHtml(err.message)}。请确认 Worker 已更新部署至最新 <code>cloudflare-worker/worker.js</code>。</div>`;
  }
}

/* ---------------- 2. Cloudflare Turnstile Live Verification ---------------- */

function loadTurnstileScript() {
  if (window.turnstile) return Promise.resolve();
  if (turnstileScriptPromise) return turnstileScriptPromise;
  turnstileScriptPromise = new Promise((resolve, reject) => {
    const s = document.createElement("script");
    s.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
    s.async = true;
    s.defer = true;
    s.onload = () => resolve();
    s.onerror = () => reject(new Error("Turnstile 脚本加载失败（可能被网络或拦截插件阻止）"));
    document.head.appendChild(s);
  });
  return turnstileScriptPromise;
}

async function startTurnstileTest() {
  const mount = document.getElementById("ts-widget-mount");
  const statusEl = document.getElementById("ts-result");
  const btn = document.getElementById("ts-start-btn");
  if (!mount || !statusEl) return;

  statusEl.innerHTML = `<span class="muted-text">正在读取 Turnstile 配置...</span>`;
  if (btn) btn.disabled = true;

  try {
    const cfg = await fetchJsonWithTimeout(SAME_ORIGIN_API.TURNSTILE_CONFIG, 6000);
    if (!cfg?.enabled || !cfg.sitekey) {
      statusEl.innerHTML = `<div class="tip-box">尚未启用 Turnstile 实测。请在 Cloudflare Dashboard → Turnstile 免费创建 1 个 Widget（域名填 <code>www.cqcet.vip</code>），并在 Worker <code>api</code> 中配置 <code>TURNSTILE_SITEKEY</code> 与加密 Secret <code>TURNSTILE_SECRET</code>。</div>`;
      if (btn) btn.disabled = false;
      return;
    }

    await loadTurnstileScript();
    statusEl.innerHTML = `<span class="muted-text">请在下方完成或等待自动通过 Cloudflare 人机验证...</span>`;
    turnstileStartMs = performance.now();

    if (turnstileWidgetId !== null && window.turnstile?.reset) {
      window.turnstile.reset(turnstileWidgetId);
      if (btn) btn.disabled = false;
      return;
    }

    mount.innerHTML = "";
    const theme = document.documentElement.dataset.theme === "light" ? "light" : "dark";
    turnstileWidgetId = window.turnstile.render(mount, {
      sitekey: cfg.sitekey,
      action: "ip_quality_check",
      theme,
      callback: async (token) => {
        const challengeMs = Math.max(1, Math.round(performance.now() - turnstileStartMs));
        statusEl.innerHTML = `<span class="muted-text">正在向 Worker 校验一次性 Token...</span>`;
        try {
          const res = await fetch(SAME_ORIGIN_API.TURNSTILE_VERIFY, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ token }),
          });
          const data = await res.json();
          if (data.ok) {
            statusEl.innerHTML = `<div class="ts-pass"><strong>✓ 服务端 Siteverify 验证通过</strong> · 耗时 <code>${challengeMs} ms</code> · 域名 <code>${escapeHtml(data.hostname)}</code> · 时间 <code>${escapeHtml(data.challengeTs)}</code></div>`;
          } else {
            statusEl.innerHTML = `<div class="ts-fail"><strong>✗ 验证未通过</strong> · 错误码：<code>${escapeHtml((data.errorCodes || []).join(", ") || data.error || "rejected")}</code></div>`;
          }
        } catch (err) {
          statusEl.innerHTML = `<div class="ts-fail">✗ 校验请求失败：${escapeHtml(err.message)}</div>`;
        } finally {
          if (btn) {
            btn.textContent = "重新实测";
            btn.disabled = false;
          }
        }
      },
      "error-callback": () => {
        statusEl.innerHTML = `<div class="ts-fail">✗ Cloudflare Turnstile 挑战出错，请检查域名白名单或网络环境。</div>`;
        if (btn) btn.disabled = false;
      },
      "expired-callback": () => {
        statusEl.innerHTML = `<span class="muted-text">验证已过期，请点击「重新实测」。</span>`;
        if (btn) btn.disabled = false;
      },
    });
    if (btn) {
      btn.textContent = "重新实测";
      btn.disabled = false;
    }
  } catch (err) {
    statusEl.innerHTML = `<div class="ts-fail">加载 Turnstile 失败：${escapeHtml(err.message)}</div>`;
    if (btn) btn.disabled = false;
  }
}

/* ---------------- 3. Domain Dig + RDAP ---------------- */

async function runDomainDig() {
  const input = document.getElementById("dig-domain-input");
  const resultEl = document.getElementById("dig-result");
  if (!input || !resultEl) return;
  const domain = input.value.trim();
  if (!domain) {
    toastFn("请输入要查询的域名（例如 cqcet.vip）");
    return;
  }
  const checkedTypes = Array.from(document.querySelectorAll(".dig-type-cb:checked")).map((cb) => cb.value);
  const typesQuery = checkedTypes.length ? checkedTypes.join(",") : "A,AAAA,CNAME,MX,NS,TXT,CAA,SOA";

  resultEl.innerHTML = `<div class="empty-state">正在并发查询多源 DoH、RDAP 注册信息与 HTTPS 安全响应头...</div>`;

  const [digRes, rdapRes, httpsRes] = await Promise.allSettled([
    fetchJsonWithTimeout(`${SAME_ORIGIN_API.DIG}?domain=${encodeURIComponent(domain)}&types=${encodeURIComponent(typesQuery)}`, 12000),
    fetchJsonWithTimeout(`${SAME_ORIGIN_API.RDAP}?domain=${encodeURIComponent(domain)}`, 12000),
    fetchJsonWithTimeout(`${SAME_ORIGIN_API.HTTPS_CHECK}?domain=${encodeURIComponent(domain)}`, 12000),
  ]);

  if (digRes.status !== "fulfilled" || !digRes.value?.ok) {
    const errMsg = digRes.status === "rejected" ? digRes.reason?.message : digRes.value?.error || "接口返回异常";
    resultEl.innerHTML = `<div class="empty-state">域名透视查询失败：${escapeHtml(errMsg)}。请确认 Worker 已更新部署。</div>`;
    return;
  }

  const dig = digRes.value;
  const rdap = rdapRes.status === "fulfilled" ? rdapRes.value : null;
  const httpsCheck = httpsRes.status === "fulfilled" && httpsRes.value?.ok ? httpsRes.value : null;

  const gradeCls = dig.grade === "A+" || dig.grade === "A" ? "ok" : dig.grade === "B" ? "info" : "warn";
  const renderConsRows = (list) =>
    (list || [])
      .map(
        (r) => `
      <tr>
        <td>${escapeHtml(r.name)}</td>
        <td><span class="badge badge-${r.ok ? "ok" : "bad"}">${r.ok ? (r.ad ? "AD" : "OK") : "超时"}</span></td>
        <td class="mono">${escapeHtml(r.values?.length ? r.values.join(", ") : "无记录")}</td>
      </tr>`
      )
      .join("");

  const recordSections = Object.entries(dig.records || {})
    .map(([type, items]) => {
      if (!Array.isArray(items) || !items.length) return "";
      return `
        <div class="dig-rec-block">
          <div class="dig-rec-title"><span>${escapeHtml(type)}</span><span class="badge badge-neutral">${items.length}</span></div>
          <div class="doc-table-wrap">
            <table class="doc-table">
              <thead><tr><th>名称</th><th>TTL</th><th>记录值</th></tr></thead>
              <tbody>
                ${items
                  .map(
                    (it) => `<tr><td class="mono">${escapeHtml(it.name)}</td><td class="mono">${escapeHtml(it.ttl)}</td><td class="mono">${escapeHtml(it.data)}</td></tr>`
                  )
                  .join("")}
              </tbody>
            </table>
          </div>
        </div>
      `;
    })
    .join("");

  let rdapHtml = "";
  if (rdap?.supported) {
    rdapHtml = `
      <div class="card tool-subcard">
        <div class="card-head">
          <span class="card-label">RDAP 注册信息</span>
          <span class="badge badge-${rdap.dnssecSigned ? "ok" : "neutral"}">${rdap.dnssecSigned ? "DNSSEC 已签名" : "DNSSEC 未签名"}</span>
        </div>
        <dl class="kv-list">
          <div><dt>注册商</dt><dd>${escapeHtml(rdap.registrar || "--")}</dd></div>
          <div><dt>注册时间</dt><dd class="mono">${escapeHtml((rdap.created || "--").slice(0, 10))}</dd></div>
          <div><dt>到期时间</dt><dd class="mono">${escapeHtml((rdap.expires || "--").slice(0, 10))}</dd></div>
          <div><dt>最近更新</dt><dd class="mono">${escapeHtml((rdap.updated || "--").slice(0, 10))}</dd></div>
          <div><dt>域名状态</dt><dd class="mono">${escapeHtml((rdap.status || []).slice(0, 4).join(", ") || "--")}</dd></div>
          <div><dt>权威 NS</dt><dd class="mono">${escapeHtml((rdap.nameservers || []).join(", ") || "--")}</dd></div>
        </dl>
      </div>
    `;
  } else {
    rdapHtml = `<div class="card tool-subcard"><div class="card-head"><span class="card-label">RDAP 注册信息</span><span class="badge badge-neutral">不可用</span></div><p class="muted-text" style="margin:0">${escapeHtml(rdap?.message || "该后缀暂未提供公开 RDAP 接口或查询超时")}</p></div>`;
  }

  let httpsHtml = "";
  if (httpsCheck) {
    const hGradeCls =
      httpsCheck.grade === "A+" || httpsCheck.grade === "A"
        ? "ok"
        : httpsCheck.grade === "B" || httpsCheck.grade === "C"
          ? "info"
          : "warn";
    const hdrRow = (name, ok, val) => `
      <tr>
        <td class="mono">${escapeHtml(name)}</td>
        <td><span class="badge badge-${ok ? "ok" : "neutral"}">${ok ? "已配置" : "缺失"}</span></td>
        <td class="mono" style="word-break:break-all">${escapeHtml(val || "--")}</td>
      </tr>`;
    const h = httpsCheck.headers || {};
    const certHtml = httpsCheck.cert
      ? `<div><dt>最近证书 (crt.sh)</dt><dd class="mono">${escapeHtml(httpsCheck.cert.issuer || "--")} · 至 ${escapeHtml((httpsCheck.cert.notAfter || "").slice(0, 10) || "--")}</dd></div>`
      : "";
    httpsHtml = `
      <div class="card tool-subcard" style="margin-top:14px">
        <div class="card-head">
          <span class="card-label">HTTPS 安全响应头与重定向体检</span>
          <span class="badge badge-${hGradeCls}">等级 ${escapeHtml(httpsCheck.grade)} · ${httpsCheck.score}/100</span>
        </div>
        <dl class="kv-list" style="margin-bottom:10px">
          <div><dt>HTTP → HTTPS</dt><dd>${httpsCheck.redirectsToHttps ? `✓ 自动跳转 (HTTP ${httpsCheck.httpStatus})` : `未强制跳转 (HTTP ${httpsCheck.httpStatus || "超时"})`}</dd></div>
          <div><dt>HTTPS 响应</dt><dd class="mono">${httpsCheck.httpsOk ? `HTTP ${httpsCheck.httpsStatus} · ${httpsCheck.rttMs} ms` : "连接失败 / 超时"}</dd></div>
          <div><dt>HTTP/3 (Alt-Svc)</dt><dd>${h.supportsH3 ? "✓ 支持 h3" : "未通告 h3"}</dd></div>
          <div><dt>Server / CDN</dt><dd class="mono">${escapeHtml([h.server, h.cfRay ? "Cloudflare" : ""].filter(Boolean).join(" · ") || "--")}</dd></div>
          ${certHtml}
        </dl>
        <div class="doc-table-wrap">
          <table class="doc-table">
            <thead><tr><th>安全响应头</th><th>状态</th><th>当前值</th></tr></thead>
            <tbody>
              ${hdrRow("Strict-Transport-Security", Boolean(h.hsts?.raw), h.hsts?.raw)}
              ${hdrRow("Content-Security-Policy", Boolean(h.csp), h.csp ? `${h.csp.slice(0, 120)}${h.csp.length > 120 ? "..." : ""}` : "")}
              ${hdrRow("X-Frame-Options", Boolean(h.xFrame), h.xFrame)}
              ${hdrRow("X-Content-Type-Options", Boolean(h.xContentType), h.xContentType)}
              ${hdrRow("Referrer-Policy", Boolean(h.referrerPolicy), h.referrerPolicy)}
              ${hdrRow("Permissions-Policy", Boolean(h.permissionsPolicy), h.permissionsPolicy ? `${h.permissionsPolicy.slice(0, 120)}${h.permissionsPolicy.length > 120 ? "..." : ""}` : "")}
            </tbody>
          </table>
        </div>
      </div>
    `;
  } else {
    httpsHtml = `
      <div class="card tool-subcard" style="margin-top:14px">
        <div class="card-head">
          <span class="card-label">HTTPS 安全响应头与重定向体检</span>
          <span class="badge badge-neutral">待更新 Worker</span>
        </div>
        <p class="muted-text" style="margin:0">Worker 尚未更新部署新版 <code>cloudflare-worker/worker.js</code>（新增 <code>/api/https-check</code>），部署后自动显示重定向链路、HTTP/3 与 6 大安全响应头评分。</p>
      </div>
    `;
  }

  resultEl.innerHTML = `
    <div class="iq-summary-grid">
      <div class="card tool-subcard">
        <div class="card-head">
          <span class="card-label">体检总评：<code>${escapeHtml(dig.domain)}</code></span>
          <span class="badge badge-${gradeCls}">等级 ${escapeHtml(dig.grade)} · ${dig.score}/100</span>
        </div>
        <dl class="kv-list">
          <div><dt>A 解析一致性</dt><dd>${dig.consistency?.A?.consistent ? "✓ 4 源一致" : "⚠ 存在分歧"}</dd></div>
          <div><dt>AAAA 解析一致性</dt><dd>${dig.consistency?.AAAA?.consistent ? "✓ 4 源一致" : "⚠ 存在分歧"}</dd></div>
          <div><dt>DNSSEC</dt><dd>${dig.dnssec?.enabled ? "✓ 已启用" : "未检测到 DS / AD"}</dd></div>
          <div><dt>邮件 MX</dt><dd>${dig.email?.hasMx ? `${dig.email.mxCount} 条记录` : "未配置"}</dd></div>
          <div><dt>SPF</dt><dd class="mono">${escapeHtml(dig.email?.spf || "未配置")}</dd></div>
          <div><dt>DMARC</dt><dd class="mono">${escapeHtml(dig.email?.dmarc || "未配置")}</dd></div>
        </dl>
      </div>
      ${rdapHtml}
    </div>
    ${httpsHtml}

    <div class="card tool-subcard" style="margin-top:14px">
      <div class="card-head"><span class="card-label">多源 DoH 解析一致性对照（A 记录）</span></div>
      <div class="doc-table-wrap">
        <table class="doc-table">
          <thead><tr><th>解析器</th><th>状态</th><th>返回 A 记录</th></tr></thead>
          <tbody>${renderConsRows(dig.consistency?.A?.resolvers)}</tbody>
        </table>
      </div>
    </div>

    <div class="card tool-subcard" style="margin-top:14px">
      <div class="card-head"><span class="card-label">DNS 解析记录明细</span></div>
      ${recordSections || `<p class="muted-text" style="margin:0">未查询到所选类型的记录。</p>`}
    </div>
  `;
}

/* ---------------- 4. DoH Public DNS Benchmark ---------------- */

async function probeSingleDoh(ep) {
  const sendOne = async () => {
    const q = `r${randomHex(8)}.example.com`;
    const url = `${ep.url}?name=${q}&type=A`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3800);
    const t0 = performance.now();
    try {
      if (ep.corsJson) {
        const res = await fetch(url, {
          signal: controller.signal,
          cache: "no-store",
          headers: { Accept: ep.accept || "application/dns-json" },
        });
        const rtt = Math.max(1, Math.round(performance.now() - t0));
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        return { rtt, ad: Boolean(data.AD) };
      }
      await fetch(url, { signal: controller.signal, cache: "no-store", mode: "no-cors" });
      return { rtt: Math.max(1, Math.round(performance.now() - t0)), ad: null };
    } finally {
      clearTimeout(timer);
    }
  };

  // 1 warmup request (excluded from median)
  try {
    await sendOne();
  } catch {
    return { ...ep, ok: false, rtt: null, ad: null };
  }

  const samples = [];
  let adFlag = null;
  for (let i = 0; i < 3; i++) {
    try {
      const r = await sendOne();
      samples.push(r.rtt);
      if (r.ad !== null) adFlag = r.ad;
    } catch {
      // ignore individual timeout
    }
  }
  if (!samples.length) return { ...ep, ok: false, rtt: null, ad: null };
  return { ...ep, ok: true, rtt: median(samples), samples, ad: adFlag };
}

async function runDohBenchmark() {
  const tbody = document.getElementById("doh-bench-body");
  const btn = document.getElementById("doh-start-btn");
  if (!tbody) return;
  if (btn) btn.disabled = true;
  tbody.innerHTML = `<tr><td colspan="6" style="text-align:center">正在预热并并发测试 ${DOH_ENDPOINTS.length} 家公共 DoH 解析器（各 3 次取中位）...</td></tr>`;

  const results = await Promise.all(DOH_ENDPOINTS.map((ep) => probeSingleDoh(ep)));
  results.sort((a, b) => {
    if (a.ok && !b.ok) return -1;
    if (!a.ok && b.ok) return 1;
    return (a.rtt ?? 99999) - (b.rtt ?? 99999);
  });

  const fastestCn = results.find((r) => r.ok && r.region === "cn")?.key;
  const fastestGlobal = results.find((r) => r.ok && r.region === "global")?.key;

  tbody.innerHTML = results
    .map((r) => {
      const tags = [];
      if (r.key === fastestCn) tags.push(`<span class="badge badge-ok">境内最快</span>`);
      if (r.key === fastestGlobal) tags.push(`<span class="badge badge-info">海外最快</span>`);
      const regionLabel = r.region === "cn" ? "中国大陆" : "海外";
      const adLabel = r.ad === true ? "支持" : r.ad === false ? "未返回 AD" : "需直连确认";
      const rttCell = r.ok
        ? `<strong class="mono">${r.rtt} ms</strong> <span class="muted-text mono">(${r.samples.join("/")})</span>`
        : `<span class="badge badge-bad">超时/不可达</span>`;
      return `
        <tr>
          <td><strong>${escapeHtml(r.name)}</strong> ${tags.join(" ")}</td>
          <td>${regionLabel}</td>
          <td>${rttCell}</td>
          <td>${adLabel}</td>
          <td class="mono" style="font-size:0.78rem">${escapeHtml(r.dohUrl)}</td>
          <td><button type="button" class="copy-mini-btn" data-copy-doh="${escapeHtml(r.dohUrl)}">复制地址</button></td>
        </tr>
      `;
    })
    .join("");

  tbody.querySelectorAll("[data-copy-doh]").forEach((b) => {
    b.addEventListener("click", () => copyFn(b.dataset.copyDoh || ""));
  });
  if (btn) btn.disabled = false;
  toastFn("DoH 测速完成");
}

/* ---------------- 5. ASN Lookup & CIDR Merger ---------------- */

function renderAsnPrefixes() {
  const wrap = document.getElementById("asn-prefix-list");
  const pager = document.getElementById("asn-prefix-pager");
  const filterInput = document.getElementById("asn-prefix-filter");
  if (!wrap || !latestAsnData) return;

  const list = asnPrefixFamily === "v6" ? latestAsnData.ipv6Prefixes || [] : latestAsnData.ipv4Prefixes || [];
  const kw = (filterInput?.value || "").trim().toLowerCase();
  const filtered = kw ? list.filter((p) => p.toLowerCase().includes(kw)) : list;
  const totalPages = Math.max(1, Math.ceil(filtered.length / ASN_PAGE_SIZE));
  if (asnPrefixPage > totalPages) asnPrefixPage = totalPages;
  const start = (asnPrefixPage - 1) * ASN_PAGE_SIZE;
  const pageItems = filtered.slice(start, start + ASN_PAGE_SIZE);

  wrap.innerHTML = pageItems.length
    ? pageItems.map((p) => `<code class="asn-prefix-chip mono">${escapeHtml(p)}</code>`).join("")
    : `<span class="muted-text">没有匹配的宣告前缀</span>`;

  if (pager) {
    pager.innerHTML = `
      <button type="button" class="copy-mini-btn" id="asn-prev-page"${asnPrefixPage <= 1 ? " disabled" : ""}>上一页</button>
      <span class="mono muted-text">${asnPrefixPage} / ${totalPages}（共 ${filtered.length} 条${latestAsnData.truncated ? "，已截断至 2000 条" : ""}）</span>
      <button type="button" class="copy-mini-btn" id="asn-next-page"${asnPrefixPage >= totalPages ? " disabled" : ""}>下一页</button>
    `;
    document.getElementById("asn-prev-page")?.addEventListener("click", () => {
      if (asnPrefixPage > 1) {
        asnPrefixPage -= 1;
        renderAsnPrefixes();
      }
    });
    document.getElementById("asn-next-page")?.addEventListener("click", () => {
      if (asnPrefixPage < totalPages) {
        asnPrefixPage += 1;
        renderAsnPrefixes();
      }
    });
  }
}

async function runAsnLookup(presetQuery = "") {
  const input = document.getElementById("asn-input");
  const resultEl = document.getElementById("asn-result");
  if (!input || !resultEl) return;
  const q = (presetQuery || input.value).trim();
  if (!q) {
    toastFn("请输入 IP 或 AS 号（如 AS4134）");
    return;
  }
  input.value = q;
  resultEl.innerHTML = `<div class="empty-state">正在从 RIPEstat 查询 ${escapeHtml(q)}...</div>`;

  try {
    const data = await fetchJsonWithTimeout(`${SAME_ORIGIN_API.ASN}?q=${encodeURIComponent(q)}`, 12000);
    if (!data?.ok) throw new Error(data?.error || "查询失败");
    latestAsnData = data;
    asnPrefixFamily = "v4";
    asnPrefixPage = 1;

    const nb = data.neighbours;
    const nbHtml = nb
      ? `
        <dl class="kv-list" style="margin-top:8px">
          <div><dt>上游 (Upstream)</dt><dd class="mono">${nb.leftCount} 个${nb.upstreams?.length ? ` · ${escapeHtml(nb.upstreams.slice(0, 6).join(", "))}` : ""}</dd></div>
          <div><dt>下游 (Downstream)</dt><dd class="mono">${nb.rightCount} 个${nb.downstreams?.length ? ` · ${escapeHtml(nb.downstreams.slice(0, 6).join(", "))}` : ""}</dd></div>
          <div><dt>对等/其他 (Peer)</dt><dd class="mono">${nb.uncertainCount} 个${nb.peers?.length ? ` · ${escapeHtml(nb.peers.slice(0, 6).join(", "))}` : ""}</dd></div>
        </dl>`
      : `<p class="muted-text" style="margin:6px 0 0">邻接关系查询超时，已跳过（不影响前缀结果）。</p>`;

    resultEl.innerHTML = `
      <div class="card tool-subcard">
        <div class="card-head">
          <span class="card-label"><strong>${escapeHtml(data.asn)}</strong> · ${escapeHtml(data.holder || "未知机构")}</span>
          <span class="badge badge-${data.announced ? "ok" : "warn"}">${data.announced ? "正在宣告" : "未宣告"}</span>
        </div>
        <dl class="kv-list">
          ${data.queriedIp ? `<div><dt>查询 IP / 所属前缀</dt><dd class="mono">${escapeHtml(data.queriedIp)} → ${escapeHtml(data.queriedPrefix || "--")}</dd></div>` : ""}
          <div><dt>注册号段 / 机构</dt><dd class="mono">${escapeHtml(data.block || "--")}</dd></div>
          <div><dt>IPv4 宣告前缀</dt><dd class="mono">${data.ipv4Count} 条</dd></div>
          <div><dt>IPv6 宣告前缀</dt><dd class="mono">${data.ipv6Count} 条</dd></div>
        </dl>
        ${nbHtml}
      </div>

      <div class="card tool-subcard" style="margin-top:14px">
        <div class="card-head">
          <div class="range-switcher">
            <button type="button" class="range-btn active" id="asn-tab-v4">IPv4 (${data.ipv4Count})</button>
            <button type="button" class="range-btn" id="asn-tab-v6">IPv6 (${data.ipv6Count})</button>
          </div>
          <div class="card-head-tools">
            <input id="asn-prefix-filter" class="tool-inline-input" type="search" placeholder="筛选前缀..." />
            <button type="button" class="copy-mini-btn" id="asn-copy-v4">复制全部 v4</button>
            <button type="button" class="copy-mini-btn" id="asn-copy-v6">复制全部 v6</button>
          </div>
        </div>
        <div id="asn-prefix-list" class="asn-prefix-grid"></div>
        <div id="asn-prefix-pager" class="asn-pager"></div>
      </div>
    `;

    document.getElementById("asn-tab-v4")?.addEventListener("click", (e) => {
      asnPrefixFamily = "v4";
      asnPrefixPage = 1;
      e.currentTarget.classList.add("active");
      document.getElementById("asn-tab-v6")?.classList.remove("active");
      renderAsnPrefixes();
    });
    document.getElementById("asn-tab-v6")?.addEventListener("click", (e) => {
      asnPrefixFamily = "v6";
      asnPrefixPage = 1;
      e.currentTarget.classList.add("active");
      document.getElementById("asn-tab-v4")?.classList.remove("active");
      renderAsnPrefixes();
    });
    document.getElementById("asn-prefix-filter")?.addEventListener("input", () => {
      asnPrefixPage = 1;
      renderAsnPrefixes();
    });
    document.getElementById("asn-copy-v4")?.addEventListener("click", () => {
      copyFn((data.ipv4Prefixes || []).join("\n"));
    });
    document.getElementById("asn-copy-v6")?.addEventListener("click", () => {
      copyFn((data.ipv6Prefixes || []).join("\n"));
    });
    renderAsnPrefixes();
  } catch (err) {
    resultEl.innerHTML = `<div class="empty-state">ASN 查询失败：${escapeHtml(err.message)}。请确认 Worker 已更新部署。</div>`;
  }
}

function runCidrMerge() {
  const input = document.getElementById("cidr-input");
  const output = document.getElementById("cidr-output");
  const statsEl = document.getElementById("cidr-stats");
  if (!input || !output || !statsEl) return;

  const res = mergeCidrs(input.value);
  const lines = [...res.ipv4, ...res.ipv6];
  output.value = lines.join("\n");

  const ratio = res.inputCount > 0 ? Math.round((1 - res.outputCount / res.inputCount) * 100) : 0;
  const invalidNote = res.invalid.length
    ? ` · <span style="color:var(--warn)">跳过 ${res.invalid.length} 行无效输入（${escapeHtml(res.invalid.slice(0, 3).join("；"))}）</span>`
    : "";
  statsEl.innerHTML = `输入 <strong>${res.inputCount}</strong> 条 → 合并后 <strong>${res.outputCount}</strong> 条（IPv4: ${res.ipv4.length}，IPv6: ${res.ipv6.length}，精简 ${ratio}%）${invalidNote}`;
}

export function initToolsPage(onCopy, onToast, getDetectedIps) {
  copyFn = onCopy || (() => {});
  toastFn = onToast || (() => {});
  getDetectedIpsFn = getDetectedIps || (() => ({ v4: "", v6: "" }));

  // Sub-tab switching
  document.querySelectorAll("[data-tool-tab]").forEach((btn) => {
    btn.addEventListener("click", () => activateToolTab(btn.dataset.toolTab, { syncHash: true }));
  });

  // IP Quality
  document.getElementById("iq-query-btn")?.addEventListener("click", runIpQualityLookup);
  document.getElementById("iq-input")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") runIpQualityLookup();
  });
  document.getElementById("iq-fill-v4")?.addEventListener("click", () => {
    const { v4 } = getDetectedIpsFn();
    if (!v4) {
      toastFn("请先在「IP 双栈检测」手动检测 IP，或直接输入任意 IP");
      return;
    }
    document.getElementById("iq-input").value = v4;
    runIpQualityLookup();
  });
  document.getElementById("iq-fill-v6")?.addEventListener("click", () => {
    const { v6 } = getDetectedIpsFn();
    if (!v6) {
      toastFn("暂未检测到当前 IPv6 出口，请先检测或手动输入");
      return;
    }
    document.getElementById("iq-input").value = v6;
    runIpQualityLookup();
  });

  // Turnstile
  document.getElementById("ts-start-btn")?.addEventListener("click", startTurnstileTest);

  // Domain Dig
  document.getElementById("dig-query-btn")?.addEventListener("click", runDomainDig);
  document.getElementById("dig-domain-input")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") runDomainDig();
  });
  document.querySelectorAll("[data-dig-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const el = document.getElementById("dig-domain-input");
      if (el) el.value = btn.dataset.digPreset || "";
      runDomainDig();
    });
  });

  // DoH Benchmark
  document.getElementById("doh-start-btn")?.addEventListener("click", runDohBenchmark);

  // ASN
  document.getElementById("asn-query-btn")?.addEventListener("click", () => runAsnLookup());
  document.getElementById("asn-input")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") runAsnLookup();
  });
  document.querySelectorAll("[data-asn-preset]").forEach((btn) => {
    btn.addEventListener("click", () => runAsnLookup(btn.dataset.asnPreset || ""));
  });

  // CIDR Merger
  document.getElementById("cidr-merge-btn")?.addEventListener("click", runCidrMerge);
  document.getElementById("cidr-copy-btn")?.addEventListener("click", () => {
    const out = document.getElementById("cidr-output")?.value || "";
    if (!out) {
      toastFn("暂无可复制的合并结果");
      return;
    }
    copyFn(out);
  });
  document.getElementById("cidr-clear-btn")?.addEventListener("click", () => {
    document.getElementById("cidr-input").value = "";
    document.getElementById("cidr-output").value = "";
    document.getElementById("cidr-stats").textContent = "等待输入 IP 或 CIDR 网段（每行一条，支持混合 IPv4 / IPv6 与 # 注释）";
  });
  document.getElementById("cidr-sample-btn")?.addEventListener("click", () => {
    document.getElementById("cidr-input").value = [
      "# 示例：相邻与重叠网段合并",
      "192.0.2.0/25",
      "192.0.2.128/25",
      "192.0.2.10/32",
      "198.51.100.0/24",
      "198.51.101.0/24",
      "2001:db8:1::/49",
      "2001:db8:1:8000::/49",
    ].join("\n");
    runCidrMerge();
  });
}
