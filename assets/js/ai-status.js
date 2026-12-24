import { DEFAULT_CONFIG, escapeHtml, fetchJsonWithTimeout, SAME_ORIGIN_API } from "./config.js?v=20261224d";

// Exact requested order:
// OpenAI -> Claude -> Gemini -> Grok -> Muse -> GitHub -> Cloudflare -> Qwen -> DeepSeek -> Kimi
const OFFICIAL_PROVIDERS = [
  {
    key: "openai",
    name: "OpenAI",
    kind: "statuspage",
    statusUrl: "https://status.openai.com/api/v2/summary.json",
    incidentsUrl: "https://status.openai.com/api/v2/incidents.json",
    page: "https://status.openai.com",
  },
  {
    key: "claude",
    name: "Claude",
    kind: "statuspage",
    statusUrl: "https://status.claude.com/api/v2/summary.json",
    incidentsUrl: "https://status.claude.com/api/v2/incidents.json",
    page: "https://status.claude.com",
  },
  {
    key: "gemini",
    name: "Gemini",
    kind: "gcp",
    incidentsUrl: "https://status.cloud.google.com/incidents.json",
    page: "https://status.cloud.google.com/",
  },
  {
    key: "grok",
    name: "Grok",
    kind: "statuspage",
    statusUrl: "https://status.x.ai/api/compat/status.json",
    incidentsUrl: "https://status.x.ai/api/compat/incidents.json",
    page: "https://status.x.ai",
  },
  {
    key: "muse",
    name: "Muse",
    kind: "official_link",
    description: "Meta 暂未开放独立公共 Status JSON，点击前往 muse.ai 查看",
    page: "https://muse.ai/",
  },
  {
    key: "github",
    name: "GitHub",
    kind: "statuspage",
    statusUrl: "https://www.githubstatus.com/api/v2/summary.json",
    incidentsUrl: "https://www.githubstatus.com/api/v2/incidents.json",
    page: "https://www.githubstatus.com",
  },
  {
    key: "cloudflare",
    name: "Cloudflare",
    kind: "statuspage",
    statusUrl: "https://www.cloudflarestatus.com/api/v2/summary.json",
    incidentsUrl: "https://www.cloudflarestatus.com/api/v2/incidents.json",
    page: "https://www.cloudflarestatus.com",
  },
  {
    key: "qwen",
    name: "Qwen",
    kind: "official_link",
    description: "阿里云官网状态接口未开放浏览器跨域，点击前往 status.aliyun.com 查看",
    page: "https://status.aliyun.com/",
  },
  {
    key: "deepseek",
    name: "DeepSeek",
    kind: "official_link",
    description: "官网基于 Flashduty 未开放公共跨域 JSON，点击前往 status.deepseek.com 查看",
    page: "https://status.deepseek.com/",
  },
  {
    key: "kimi",
    name: "Kimi",
    kind: "statuspage",
    statusUrl: "https://status.moonshot.cn/api/v2/status.json",
    incidentsUrl: "https://status.moonshot.cn/api/v2/incidents.json",
    page: "https://status.moonshot.cn",
  },
];

const CONNECTIVITY_TARGETS = [
  // 中国大陆（境内）
  { key: "qwen", region: "cn", name: "Qwen", url: "https://chat.qwen.ai/favicon.ico", host: "chat.qwen.ai" },
  { key: "deepseek", region: "cn", name: "DeepSeek", url: "https://chat.deepseek.com/favicon.ico", host: "chat.deepseek.com" },
  { key: "kimi", region: "cn", name: "Kimi", url: "https://kimi.moonshot.cn/favicon.ico", host: "kimi.moonshot.cn" },
  { key: "baidu", region: "cn", name: "百度", url: "https://www.baidu.com/favicon.ico", host: "www.baidu.com" },
  { key: "bilibili", region: "cn", name: "哔哩哔哩", url: "https://www.bilibili.com/favicon.ico", host: "www.bilibili.com" },
  { key: "qq", region: "cn", name: "腾讯", url: "https://res.wx.qq.com/a/wx_fed/assets/res/NTI4MWU5.ico", host: "www.qq.com" },
  { key: "taobao", region: "cn", name: "淘宝", url: "https://www.taobao.com/favicon.ico", host: "www.taobao.com" },
  { key: "163", region: "cn", name: "网易", url: "https://www.163.com/favicon.ico", host: "www.163.com" },
  { key: "zhihu", region: "cn", name: "知乎", url: "https://static.zhihu.com/heifetz/favicon.ico", host: "www.zhihu.com" },
  // 海外（境外）
  { key: "openai", region: "global", name: "OpenAI (ChatGPT)", url: "https://chatgpt.com/favicon.ico", host: "chatgpt.com" },
  { key: "gemini", region: "global", name: "Gemini", url: "https://gemini.google.com/favicon.ico", host: "gemini.google.com" },
  { key: "claude", region: "global", name: "Claude", url: "https://claude.ai/favicon.ico", host: "claude.ai" },
  { key: "grok", region: "global", name: "Grok", url: "https://grok.com/favicon.ico", host: "grok.com" },
  { key: "muse", region: "global", name: "Muse (Meta)", url: "https://muse.ai/favicon.ico", host: "muse.ai" },
  { key: "github", region: "global", name: "GitHub", url: "https://github.com/favicon.ico", host: "github.com" },
  { key: "cloudflare", region: "global", name: "Cloudflare", url: "https://www.cloudflare.com/favicon.ico", host: "cloudflare.com" },
  { key: "google", region: "global", name: "Google", url: "https://www.google.com/favicon.ico", host: "www.google.com" },
  { key: "youtube", region: "global", name: "YouTube", url: "https://www.youtube.com/favicon.ico", host: "www.youtube.com" },
  { key: "x", region: "global", name: "X (Twitter)", url: "https://x.com/favicon.ico", host: "x.com" },
  { key: "wikipedia", region: "global", name: "Wikipedia", url: "https://www.wikipedia.org/static/favicon/wikipedia.ico", host: "www.wikipedia.org" },
  { key: "apple", region: "global", name: "Apple", url: "https://www.apple.com/favicon.ico", host: "www.apple.com" },
  { key: "reddit", region: "global", name: "Reddit", url: "https://www.reddit.com/favicon.ico", host: "www.reddit.com" },
];

let probeRunId = 0;
let activeRange = "24h"; // "24h" or "60m"
let activeProbeRegion = "all"; // "all" | "cn" | "global"
let officialSearchQuery = "";
let probeSearchQuery = "";
let latestOfficialList = [];
let latestProbeStates = [];

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function mapIndicator(indicator, description) {
  if (indicator === "link_only") {
    return { level: "info", text: "官网查看 ↗" };
  }
  if (!indicator || indicator === "none") {
    return { level: "ok", text: "运行正常" };
  }
  if (indicator === "minor") {
    return { level: "warn", text: description || "轻微波动" };
  }
  if (indicator === "major" || indicator === "critical") {
    return { level: "bad", text: description || "服务故障" };
  }
  return { level: "neutral", text: description || indicator };
}

async function probeOnce(url, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const start = performance.now();
  try {
    await fetch(url, {
      mode: "no-cors",
      cache: "no-store",
      signal: controller.signal,
    });
    return Math.max(1, Math.round(performance.now() - start));
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function fetchStatuspageProvider(item) {
  try {
    const [statusRes, incRes] = await Promise.all([
      fetchJsonWithTimeout(item.statusUrl, 5500),
      fetchJsonWithTimeout(item.incidentsUrl, 5500).catch(() => null),
    ]);
    const incidents = Array.isArray(incRes?.incidents)
      ? incRes.incidents.slice(0, 20).map((inc) => ({
          name: inc.name || "Service incident",
          impact: inc.impact || "minor",
          start: inc.created_at || inc.started_at || "",
          end: inc.resolved_at || (inc.status === "resolved" ? inc.updated_at : "") || "",
        }))
      : [];
    return {
      key: item.key,
      name: item.name,
      indicator: statusRes?.status?.indicator || "none",
      description: statusRes?.status?.description || "All Systems Operational",
      page: statusRes?.page?.url || item.page,
      mode: "incidents",
      incidents,
    };
  } catch {
    return {
      key: item.key,
      name: item.name,
      indicator: "unknown",
      description: "官方状态接口直连超时",
      page: item.page,
      mode: "incidents",
      incidents: [],
    };
  }
}

async function fetchGeminiStatus(item) {
  try {
    const incList = await fetchJsonWithTimeout(item.incidentsUrl, 5500);
    const matched = Array.isArray(incList)
      ? incList.filter((inc) =>
          /vertex|gemini|ai platform|generative/i.test(
            `${inc.service_name || ""} ${inc.external_desc || ""}`
          )
        )
      : [];
    const active = matched.find((inc) => !inc.end);
    const incidents = matched.slice(0, 20).map((inc) => ({
      name: inc.external_desc || inc.service_name || "Vertex/Gemini Incident",
      impact: inc.severity === "high" ? "major" : "minor",
      start: inc.begin || inc.created || "",
      end: inc.end || "",
    }));

    return {
      key: item.key,
      name: item.name,
      indicator: active ? "minor" : "none",
      description: active
        ? active.external_desc || "Active Vertex/Gemini incident"
        : "No active Vertex/Gemini incidents",
      page: item.page,
      mode: "incidents",
      incidents,
    };
  } catch {
    return {
      key: item.key,
      name: item.name,
      indicator: "unknown",
      description: "官方状态接口超时",
      page: item.page,
      mode: "incidents",
      incidents: [],
    };
  }
}

function normalizeServiceKey(item) {
  const key = String(item?.key || "").toLowerCase();
  const page = String(item?.page || "").toLowerCase();
  const name = String(item?.name || "").toLowerCase();

  if (key === "perplexity" || page.includes("perplexity") || name.includes("perplexity")) {
    return "perplexity"; // explicitly excluded
  }
  if (key === "openai" || page.includes("status.openai.com") || name.includes("openai")) return "openai";
  if (key === "claude" || page.includes("status.claude.com") || name.includes("claude")) return "claude";
  if (key === "gemini" || page.includes("status.cloud.google.com") || name.includes("gemini")) return "gemini";
  if (key === "grok" || page.includes("status.x.ai") || name.includes("grok")) return "grok";
  if (key === "muse" || page.includes("muse.ai") || name.includes("muse")) return "muse";
  if (key === "github" || page.includes("githubstatus.com") || name.includes("github")) return "github";
  if (key === "cloudflare" || page.includes("cloudflarestatus.com") || name.includes("cloudflare")) return "cloudflare";
  if (key === "qwen" || page.includes("status.aliyun.com") || name.includes("qwen")) return "qwen";
  if (key === "deepseek" || page.includes("status.deepseek.com") || name.includes("deepseek")) return "deepseek";
  if (key === "kimi" || page.includes("status.moonshot.cn") || name.includes("kimi")) return "kimi";
  return "";
}

async function normalizeWorkerServices(rawServices) {
  const byKey = new Map();
  rawServices.forEach((item) => {
    const k = normalizeServiceKey(item);
    if (!k || k === "perplexity") return;
    const provider = OFFICIAL_PROVIDERS.find((p) => p.key === k);
    if (!provider) return;
    byKey.set(k, {
      ...item,
      key: k,
      name: provider.name,
      page: item.page || provider.page,
    });
  });

  return Promise.all(
    OFFICIAL_PROVIDERS.map((provider) => {
      if (byKey.has(provider.key)) {
        return Promise.resolve(byKey.get(provider.key));
      }
      if (provider.kind === "gcp") return fetchGeminiStatus(provider);
      if (provider.kind === "official_link") {
        return Promise.resolve({
          key: provider.key,
          name: provider.name,
          indicator: "link_only",
          description: provider.description,
          page: provider.page,
          mode: "official_link",
          incidents: [],
        });
      }
      return fetchStatuspageProvider(provider);
    })
  );
}

async function fetchOfficialStatuses() {
  const sourceLabel = document.getElementById("status-source-label");

  try {
    const data = await fetchJsonWithTimeout(SAME_ORIGIN_API.STATUS, 2500);
    if (Array.isArray(data?.services)) {
      if (sourceLabel) sourceLabel.textContent = "数据源：边缘官方状态聚合 + 3次采样均速";
      return normalizeWorkerServices(data.services);
    }
  } catch {
    // Fallback silently to direct official status APIs
  }

  if (sourceLabel) sourceLabel.textContent = "数据源：官方 Status API + 3次采样均速";

  return Promise.all(
    OFFICIAL_PROVIDERS.map((item) => {
      if (item.kind === "gcp") return fetchGeminiStatus(item);
      if (item.kind === "official_link") {
        return Promise.resolve({
          key: item.key,
          name: item.name,
          indicator: "link_only",
          description: item.description,
          page: item.page,
          mode: "official_link",
          incidents: [],
        });
      }
      return fetchStatuspageProvider(item);
    })
  );
}

function formatSlotTime(ts, range) {
  const d = new Date(ts);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  return range === "24h" ? `${hh}:00` : `${hh}:${mm}`;
}

function buildTimelineBuckets(item, range) {
  const now = Date.now();
  const count = range === "60m" ? 60 : 24;
  const stepMs = range === "60m" ? 60 * 1000 : 60 * 60 * 1000;
  const windowStart = now - count * stepMs;

  const buckets = [];
  let healthyCount = 0;
  const incidents = Array.isArray(item.incidents) ? item.incidents : [];

  for (let i = 0; i < count; i += 1) {
    const slotStart = windowStart + i * stepMs;
    const slotEnd = slotStart + stepMs;

    if (item.indicator === "unknown" && incidents.length === 0) {
      buckets.push({ state: "unknown", tip: `${formatSlotTime(slotStart, range)} · 无法获取历史` });
      continue;
    }

    let worst = "ok";
    const hitNames = [];

    incidents.forEach((inc) => {
      const sMs = Date.parse(inc.start || "");
      if (Number.isNaN(sMs)) return;
      const eMs = inc.end ? Date.parse(inc.end) : now;
      if (Number.isNaN(eMs)) return;
      if (sMs <= slotEnd && eMs >= slotStart) {
        hitNames.push(inc.name);
        if (inc.impact === "major" || inc.impact === "critical") {
          worst = "bad";
        } else if (worst !== "bad") {
          worst = "warn";
        }
      }
    });

    if (i === count - 1 && worst === "ok") {
      if (item.indicator === "major" || item.indicator === "critical") worst = "bad";
      else if (item.indicator === "minor") worst = "warn";
    }

    if (worst === "ok") healthyCount += 1;
    const tip = hitNames.length
      ? `${formatSlotTime(slotStart, range)} · 故障: ${hitNames[0]}`
      : `${formatSlotTime(slotStart, range)} · 运行正常`;
    buckets.push({ state: worst, tip });
  }

  const pct =
    item.indicator === "unknown" && incidents.length === 0
      ? "--"
      : `${((healthyCount / count) * 100).toFixed(1).replace(/\.0$/, "")}%`;

  return {
    buckets,
    leftLabel: range === "24h" ? "24小时前" : "60分钟前",
    rightLabel: `可用率 ${pct} · 现在`,
  };
}

function renderOfficialStatuses(list) {
  latestOfficialList = list;
  const container = document.getElementById("official-status-grid");
  const timeEl = document.getElementById("official-status-time");
  if (timeEl) {
    const now = new Date();
    timeEl.textContent = `更新于 ${now.toTimeString().slice(0, 8)}`;
  }
  if (!container) return;

  const cols = activeRange === "60m" ? 60 : 24;
  const q = officialSearchQuery.trim().toLowerCase();
  const filteredList = q
    ? list.filter((item) =>
        `${item.name || ""} ${item.key || ""} ${item.description || ""} ${item.page || ""}`
          .toLowerCase()
          .includes(q)
      )
    : list;

  if (!filteredList.length && list.length > 0) {
    container.innerHTML = `<div class="empty-state">没有匹配的官方服务，请尝试更换搜索词。</div>`;
    return;
  }

  container.innerHTML = filteredList
    .map((item) => {
      const mapped = mapIndicator(item.indicator, item.description);
      const bottomBlock =
        item.mode === "official_link"
          ? `<div class="status-note-row">仅采用官网公开状态源，不以本地 ping 替代</div>`
          : (() => {
              const timeline = buildTimelineBuckets(item, activeRange);
              return `
                <div class="status-timeline">
                  <div class="timeline-bars" style="--cols:${cols}">
                    ${timeline.buckets
                      .map(
                        (b) =>
                          `<span class="timeline-bar bar-${b.state}" title="${escapeHtml(b.tip)}"></span>`
                      )
                      .join("")}
                  </div>
                  <div class="timeline-axis mono">
                    <span>${escapeHtml(timeline.leftLabel)}</span>
                    <span>${escapeHtml(timeline.rightLabel)}</span>
                  </div>
                </div>
              `;
            })();

      return `
        <a class="status-card-item" href="${escapeHtml(item.page)}" target="_blank" rel="noopener noreferrer">
          <div class="status-item-top">
            <div class="status-left">
              <span class="status-led led-${mapped.level === "info" ? "neutral" : mapped.level}"></span>
              <div style="min-width:0">
                <span class="status-name">${escapeHtml(item.name)}</span>
                <span class="status-sub">${escapeHtml(item.description || "")}</span>
              </div>
            </div>
            <span class="badge badge-${mapped.level}">${escapeHtml(mapped.text)}</span>
          </div>
          ${bottomBlock}
        </a>
      `;
    })
    .join("");
}

function buildProbeItemHtml(item) {
  const totalSamples = DEFAULT_CONFIG.RTT_SAMPLES;
  let level = "neutral";
  let badgeText = `测速中 (${item.attempt}/${totalSamples})`;
  let fillPct = 0;
  let detailText = "正在采样...";

  const formattedSamples = item.samples.map((v) => (v === null ? "超时" : `${v}ms`));

  if (!item.done) {
    level = "info";
    if (item.samples.length > 0) {
      detailText = `采样 ${item.samples.length}/${totalSamples}: ${formattedSamples.join(" / ")}`;
    }
  } else if (item.successCount > 0 && item.avgRtt !== null) {
    badgeText =
      item.successCount === totalSamples
        ? `${item.avgRtt} ms`
        : `${item.avgRtt} ms · ${item.successCount}/${totalSamples}`;

    if (item.avgRtt <= 350) {
      level = "ok";
      fillPct = Math.max(20, 100 - Math.round((item.avgRtt / 400) * 60));
    } else if (item.avgRtt <= 1000) {
      level = "warn";
      fillPct = 45;
    } else {
      level = "warn";
      fillPct = 22;
    }
    detailText = `${totalSamples}次均值 · 明细: ${formattedSamples.join(" / ")}`;
  } else {
    level = "bad";
    badgeText = `不可达 (0/${totalSamples})`;
    detailText = `${totalSamples}次均超时或被拦截`;
  }

  const barColor =
    level === "ok"
      ? "var(--ok)"
      : level === "warn"
        ? "var(--warn)"
        : level === "info"
          ? "var(--accent)"
          : "var(--bad)";

  return `
    <div class="probe-item">
      <div class="status-left">
        <span class="status-led led-${level === "info" ? "neutral" : level}"></span>
        <div style="min-width:0">
          <span class="status-name">${escapeHtml(item.name)}</span>
          <span class="status-sub mono">${escapeHtml(item.host)}</span>
          <span class="probe-samples mono">${escapeHtml(detailText)}</span>
        </div>
      </div>
      <div class="probe-right">
        <div class="latency-bar" title="3次平均 RTT 相对速度">
          <div class="latency-fill" style="width:${fillPct}%;background:${barColor}"></div>
        </div>
        <span class="badge badge-${level} mono">${escapeHtml(badgeText)}</span>
      </div>
    </div>
  `;
}

function renderConnectivityProbes(states) {
  latestProbeStates = states;
  const container = document.getElementById("probe-grid");
  if (!container) return;

  const q = probeSearchQuery.trim().toLowerCase();
  const groups = [
    { key: "cn", title: "中国大陆（境内）", badge: "CN" },
    { key: "global", title: "海外（境外）", badge: "OVERSEAS" },
  ]
    .filter((g) => activeProbeRegion === "all" || activeProbeRegion === g.key)
    .map((g) => ({
      ...g,
      items: states.filter((s) => {
        if (s.region !== g.key) return false;
        if (!q) return true;
        return `${s.name || ""} ${s.host || ""} ${s.key || ""}`.toLowerCase().includes(q);
      }),
    }))
    .filter((g) => !q || g.items.length > 0);

  if (q && groups.length === 0) {
    container.innerHTML = `<div class="empty-state">没有匹配的测速目标，请尝试更换搜索词或切换地区。</div>`;
    return;
  }

  container.innerHTML = groups
    .map(
      (g) => `
        <div class="probe-region-block">
          <div class="probe-region-head">
            <span class="probe-region-title">${escapeHtml(g.title)}</span>
            <span class="badge badge-neutral">${escapeHtml(g.badge)} · ${g.items.length} 项</span>
          </div>
          <div class="probe-list">
            ${g.items.map(buildProbeItemHtml).join("")}
          </div>
        </div>
      `
    )
    .join("");
}

export function initStatusSearchControls() {
  const officialInput = document.getElementById("official-status-search");
  if (officialInput) {
    officialInput.addEventListener("input", (e) => {
      officialSearchQuery = e.target.value || "";
      if (latestOfficialList.length) {
        renderOfficialStatuses(latestOfficialList);
      }
    });
  }

  const probeInput = document.getElementById("probe-status-search");
  if (probeInput) {
    probeInput.addEventListener("input", (e) => {
      probeSearchQuery = e.target.value || "";
      if (latestProbeStates.length) {
        renderConnectivityProbes(latestProbeStates);
      }
    });
  }
}

export function initProbeRegionSwitcher() {
  const switcher = document.getElementById("probe-region-switcher");
  if (!switcher) return;

  switcher.querySelectorAll(".range-btn").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.preventDefault();
      const region = btn.dataset.region;
      if (region !== "all" && region !== "cn" && region !== "global") return;
      activeProbeRegion = region;
      switcher.querySelectorAll(".range-btn").forEach((b) => {
        b.classList.toggle("active", b === btn);
      });
      if (latestProbeStates.length) {
        renderConnectivityProbes(latestProbeStates);
      }
    });
  });
}

async function runTargetAveragedProbe(targetState, states, currentRunId) {
  const totalSamples = DEFAULT_CONFIG.RTT_SAMPLES;

  for (let i = 0; i < totalSamples; i += 1) {
    if (currentRunId !== probeRunId) return;

    targetState.attempt = i + 1;
    renderConnectivityProbes(states);

    const rtt = await probeOnce(targetState.url, DEFAULT_CONFIG.RTT_TIMEOUT_MS);
    if (currentRunId !== probeRunId) return;

    targetState.samples.push(rtt);

    const valid = targetState.samples.filter((v) => v !== null);
    targetState.successCount = valid.length;
    targetState.avgRtt = valid.length
      ? Math.round(valid.reduce((sum, v) => sum + v, 0) / valid.length)
      : null;

    if (i < totalSamples - 1) {
      renderConnectivityProbes(states);
      await sleep(DEFAULT_CONFIG.RTT_INTERVAL_MS);
    }
  }

  if (currentRunId !== probeRunId) return;
  targetState.done = true;
  renderConnectivityProbes(states);
}

export function initStatusRangeSwitcher() {
  const switcher = document.getElementById("status-range-switcher");
  if (!switcher) return;

  switcher.querySelectorAll(".range-btn").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.preventDefault();
      const range = btn.dataset.range;
      if (range !== "24h" && range !== "60m") return;
      activeRange = range;
      switcher.querySelectorAll(".range-btn").forEach((b) => {
        b.classList.toggle("active", b === btn);
      });
      if (latestOfficialList.length) {
        renderOfficialStatuses(latestOfficialList);
      }
    });
  });
}

export async function runAiStatusChecks() {
  const currentRunId = ++probeRunId;
  const officialEl = document.getElementById("official-status-grid");

  if (officialEl && !officialEl.children.length) {
    officialEl.innerHTML = `<div class="muted-text">正在拉取各大 AI 官方状态接口...</div>`;
  }

  const probeStates = CONNECTIVITY_TARGETS.map((target) => ({
    ...target,
    samples: [],
    attempt: 0,
    successCount: 0,
    avgRtt: null,
    done: false,
  }));

  renderConnectivityProbes(probeStates);

  await Promise.all([
    fetchOfficialStatuses().then((official) => {
      if (currentRunId === probeRunId) {
        renderOfficialStatuses(official);
      }
    }),
    ...probeStates.map((st) => runTargetAveragedProbe(st, probeStates, currentRunId)),
  ]);
}
