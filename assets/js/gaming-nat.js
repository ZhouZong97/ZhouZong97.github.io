import { escapeHtml } from "./config.js?v=20261231i";

// 4 distinct-IP public STUN servers verified reachable via UDP
const STUN_SERVERS = [
  { key: "miwifi", name: "MiWiFi · 国内", url: "stun:stun.miwifi.com:3478" },
  { key: "bilibili", name: "Bilibili · 国内", url: "stun:stun.chat.bilibili.com:3478" },
  { key: "cloudflare", name: "Cloudflare · 全球", url: "stun:stun.cloudflare.com:3478" },
  { key: "google", name: "Google · 全球", url: "stun:stun.l.google.com:19302" },
];

const GAME_GROUPS = [
  {
    group: "cn-platform",
    region: "cn",
    title: "大陆主流游戏平台（7 个）",
    items: [
      { key: "wegame", name: "腾讯游戏 / WeGame", url: "https://www.wegame.com.cn/favicon.ico" },
      { key: "netease", name: "网易游戏", url: "https://game.163.com/favicon.ico" },
      { key: "mihoyo", name: "米哈游 (miHoYo)", url: "https://www.mihoyo.com/favicon.ico" },
      { key: "bili-game", name: "Bilibili 游戏", url: "https://game.bilibili.com/favicon.ico" },
      { key: "pwrd", name: "完美世界 / CS2国服", url: "https://www.pwrd.com/favicon.ico" },
      { key: "taptap", name: "TapTap", url: "https://www.taptap.cn/favicon.ico" },
      { key: "4399", name: "4399 游戏", url: "https://www.4399.com/favicon.ico" },
    ],
  },
  {
    group: "cn-cloud",
    region: "cn",
    title: "大陆常见云 / 游戏机房（3 个）",
    items: [
      { key: "ali-hz", name: "阿里云华东 (杭州)", url: "https://oss-cn-hangzhou.aliyuncs.com/" },
      { key: "tx-sh", name: "腾讯云华东 (上海)", url: "https://cos.ap-shanghai.myqcloud.com/" },
      { key: "tx-gz", name: "腾讯云华南 (广州)", url: "https://cos.ap-guangzhou.myqcloud.com/" },
    ],
  },
  {
    group: "global-platform",
    region: "global",
    title: "海外主流游戏平台（8 个）",
    items: [
      { key: "steam", name: "Steam", url: "https://store.steampowered.com/favicon.ico" },
      { key: "psn", name: "PlayStation (PSN)", url: "https://www.playstation.com/favicon.ico" },
      { key: "xbox", name: "Xbox Live", url: "https://www.xbox.com/favicon.ico" },
      { key: "nintendo", name: "Nintendo", url: "https://www.nintendo.com/favicon.ico" },
      { key: "epic", name: "Epic Games", url: "https://store.epicgames.com/favicon.ico" },
      { key: "battlenet", name: "Battle.net", url: "https://www.blizzard.com/favicon.ico" },
      { key: "riot", name: "Riot Games", url: "https://www.riotgames.com/favicon.ico" },
      { key: "discord", name: "Discord", url: "https://discord.com/favicon.ico" },
    ],
  },
  {
    group: "global-region",
    region: "global",
    title: "海外亚太与欧美区服（10 个 · AWS 公开区域端点）",
    items: [
      { key: "hk", name: "中国香港 (ap-east-1)", url: "https://dynamodb.ap-east-1.amazonaws.com/" },
      { key: "tw", name: "中国台湾 (ap-east-2)", url: "https://dynamodb.ap-east-2.amazonaws.com/" },
      { key: "tokyo", name: "日本东京 (ap-northeast-1)", url: "https://dynamodb.ap-northeast-1.amazonaws.com/" },
      { key: "osaka", name: "日本大阪 (ap-northeast-3)", url: "https://dynamodb.ap-northeast-3.amazonaws.com/" },
      { key: "seoul", name: "韩国首尔 (ap-northeast-2)", url: "https://dynamodb.ap-northeast-2.amazonaws.com/" },
      { key: "sg", name: "新加坡 (ap-southeast-1)", url: "https://dynamodb.ap-southeast-1.amazonaws.com/" },
      { key: "usw", name: "美西加州 (us-west-1)", url: "https://dynamodb.us-west-1.amazonaws.com/" },
      { key: "use", name: "美东弗吉尼亚 (us-east-1)", url: "https://dynamodb.us-east-1.amazonaws.com/" },
      { key: "de", name: "德国法兰克福 (eu-central-1)", url: "https://dynamodb.eu-central-1.amazonaws.com/" },
      { key: "uk", name: "英国伦敦 (eu-west-2)", url: "https://dynamodb.eu-west-2.amazonaws.com/" },
    ],
  },
];

let toastFn = () => {};
let gamingAllRunning = false;
let activeGameRegion = "all";
let latestGameResults = new Map(); // group -> results[]

function isIpv4(ip) {
  const parts = String(ip || "").trim().split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

function isUnspecifiedIp(ip) {
  const s = String(ip || "").trim();
  return !s || s === "0.0.0.0" || s === "::";
}

function isPublicIpv6(ip) {
  const s = String(ip || "").trim().toLowerCase();
  if (!s.includes(":") || isUnspecifiedIp(s)) return false;
  if (s.startsWith("fe80:") || s.startsWith("fc") || s.startsWith("fd") || s === "::1") return false;
  if (s.startsWith("::ffff:")) return false;
  return true;
}

function parseCandidateLine(raw, urlHint = "") {
  const str = String(raw || "").trim();
  if (!str) return null;
  const parts = str.split(/\s+/);
  if (parts.length < 8) return null;
  const proto = (parts[2] || "").toLowerCase();
  const address = parts[4] || "";
  const port = Number(parts[5] || 0);
  const typIdx = parts.indexOf("typ");
  const type = typIdx >= 0 ? (parts[typIdx + 1] || "").toLowerCase() : "";
  const raddrIdx = parts.indexOf("raddr");
  const relatedAddress = raddrIdx >= 0 ? parts[raddrIdx + 1] || "" : "";
  const rportIdx = parts.indexOf("rport");
  const relatedPort = rportIdx >= 0 ? Number(parts[rportIdx + 1] || 0) : 0;
  return { proto, address, port, type, relatedAddress, relatedPort, url: urlHint || "" };
}

function appendNatLog(logEl, tag, msg, elapsedMs) {
  if (!logEl) return;
  const line = document.createElement("div");
  line.className = "nat-log-line";
  line.innerHTML = `<span class="nat-log-time mono">+${elapsedMs}ms</span><span class="nat-log-tag">[${escapeHtml(tag)}]</span><span>${escapeHtml(msg)}</span>`;
  logEl.appendChild(line);
  logEl.scrollTop = logEl.scrollHeight;
}

function renderScenarioCards(kind) {
  const map = {
    cone: [
      ["游戏联机", "良好 ~ 极佳", "ok"],
      ["P2P / BT 下载", "良好", "ok"],
      ["语音 / 视频通话", "极佳", "ok"],
      ["NAS 远程访问", "一般 ~ 良好", "info"],
    ],
    single: [
      ["游戏联机", "仅单节点响应", "info"],
      ["P2P / BT 下载", "仅单节点响应", "info"],
      ["语音 / 视频通话", "良好", "ok"],
      ["NAS 远程访问", "一般", "info"],
    ],
    symmetric: [
      ["游戏联机", "受限 / 易匹配失败", "warn"],
      ["P2P / BT 下载", "速度偏慢", "warn"],
      ["语音 / 视频通话", "需中继 (TURN)", "warn"],
      ["NAS 远程访问", "困难（建议 IPv6/中继）", "bad"],
    ],
    blocked: [
      ["游戏联机", "UDP 受阻 / 异常", "bad"],
      ["P2P / BT 下载", "受限", "bad"],
      ["语音 / 视频通话", "受限", "bad"],
      ["NAS 远程访问", "需排查防火墙/插件", "bad"],
    ],
  };
  const items = map[kind] || map.single;
  return items
    .map(
      ([label, val, lvl]) => `
    <div class="iq-scenario-item">
      <span>${escapeHtml(label)}</span>
      <strong class="nat-scen-${lvl}">${escapeHtml(val)}</strong>
    </div>`
    )
    .join("");
}

function renderNatVerdict(res) {
  const box = document.getElementById("nat-result");
  if (!box) return;

  const badgeCls =
    res.kind === "cone" ? "ok" : res.kind === "symmetric" ? "warn" : res.kind === "blocked" ? "bad" : "info";
  const mappedList = res.mappedEndpoints.length
    ? res.mappedEndpoints.map((m) => `<code>${escapeHtml(m)}</code>`).join(" ")
    : "无有效公网 IPv4 映射";
  const v6Text = res.ipv6Public.length
    ? `已检测到公网 IPv6（${res.ipv6Public[0]}），IPv6 侧通常直连无需 NAT`
    : "未检测到公网 IPv6 候选地址";

  const portBehavior = res.portDeltas.length
    ? `端口跳变差值：${res.portDeltas.join(", ")}（${res.deltaPattern}）`
    : res.portPreserved
      ? "检测到端口保留（Mapped Port = Local Port）"
      : res.kind === "cone"
        ? "多节点映射端口完全一致（与目标地址无关）"
        : "暂无法判定";

  box.innerHTML = `
    <div class="iq-summary-grid">
      <div class="iq-kpi-card">
        <div class="card-head">
          <span class="card-label">WebRTC NAT 映射结论</span>
          <span class="badge badge-${badgeCls}">${escapeHtml(res.badge)}</span>
        </div>
        <div class="nat-verdict-title">${escapeHtml(res.title)}</div>
        <p class="muted-text" style="margin:6px 0 12px">${escapeHtml(res.summary)}</p>
        <dl class="kv-list">
          <div><dt>映射公网端点</dt><dd class="mono">${mappedList}</dd></div>
          <div><dt>本地 UDP 端口</dt><dd class="mono">${res.localPort || "浏览器脱敏隐藏"}</dd></div>
          <div><dt>多节点响应</dt><dd class="mono">${res.independentOk} / ${STUN_SERVERS.length} 个 STUN 可达</dd></div>
          <div><dt>端口分配规律</dt><dd>${escapeHtml(portBehavior)}</dd></div>
          <div><dt>IPv6 状态</dt><dd class="mono">${escapeHtml(v6Text)}</dd></div>
          <div><dt>检测耗时</dt><dd class="mono">${res.elapsedMs} ms</dd></div>
        </dl>
      </div>
      <div class="iq-kpi-card">
        <div class="card-head">
          <span class="card-label">联机与 P2P 场景适配性</span>
          <span class="badge badge-neutral">参考评级</span>
        </div>
        <div class="iq-scenarios">${renderScenarioCards(res.kind)}</div>
        <div class="tip-box" style="margin-top:12px">
          <strong>口径说明：</strong>浏览器沙箱不允许发送原生 UDP <code>CHANGE-REQUEST</code>，因此纯网页端无法进一步区分入站过滤（NAT1 / NAT2 / NAT3）。影响联机最核心的分水岭是「<strong>锥形映射 vs 对称型 NAT4</strong>」。
        </div>
      </div>
    </div>

    <div class="card tool-subcard" style="margin-top:14px">
      <div class="card-head"><span class="card-label">常见游戏主机 NAT 等级对照表</span></div>
      <div class="doc-table-wrap">
        <table class="doc-table">
          <thead><tr><th>NAT 类型</th><th>RFC 名称</th><th>PS5</th><th>Xbox</th><th>Switch</th><th>P2P / NAS</th></tr></thead>
          <tbody>
            <tr><td><strong>NAT1 · 全锥形</strong></td><td>Full Cone</td><td>类型 1 / 2</td><td>开放 (Open)</td><td>类型 A</td><td>极佳</td></tr>
            <tr><td><strong>NAT2 · 受限锥形</strong></td><td>Restricted Cone</td><td>类型 2</td><td>开放 / 中等</td><td>类型 B</td><td>良好</td></tr>
            <tr><td><strong>NAT3 · 端口受限</strong></td><td>Port Restricted</td><td>类型 2</td><td>中等 (Moderate)</td><td>类型 B / C</td><td>一般</td></tr>
            <tr><td><strong>NAT4 · 对称型</strong></td><td>Symmetric</td><td>类型 3</td><td>严格 (Strict)</td><td>类型 D / F</td><td>受限</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  `;
}

// Probe A: single shared socket with all 4 STUN servers to test RFC 3489/5780 mapping behavior
async function probeSharedSocket(logEl, elapsed) {
  const byLocalPort = new Map();
  const allPublicV4 = new Set();
  const ipv6Public = new Set();
  let srflxCount = 0;

  let pc;
  try {
    pc = new RTCPeerConnection({
      iceServers: STUN_SERVERS.map((s) => ({ urls: s.url })),
      iceCandidatePoolSize: 0,
    });
    pc.createDataChannel("nat-shared-probe");

    await new Promise((resolve) => {
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve();
      };
      const timer = setTimeout(done, 3000);

      pc.onicegatheringstatechange = () => {
        if (pc.iceGatheringState === "complete") {
          appendNatLog(logEl, "SHARED", "共享 Socket ICE 收集完成", elapsed());
          done();
        }
      };

      pc.onicecandidate = (ev) => {
        if (!ev.candidate) {
          done();
          return;
        }
        const parsed = parseCandidateLine(ev.candidate.candidate || "", ev.candidate.url || "");
        if (!parsed || isUnspecifiedIp(parsed.address)) return;

        if (isPublicIpv6(parsed.address)) {
          ipv6Public.add(parsed.address);
          appendNatLog(logEl, "IPV6", `发现公网 IPv6 地址 ${parsed.address}`, elapsed());
        }
        if (parsed.type === "srflx" && isIpv4(parsed.address) && parsed.port > 0) {
          srflxCount += 1;
          allPublicV4.add(parsed.address);
          const lp = parsed.relatedPort || 0;
          if (!byLocalPort.has(lp)) byLocalPort.set(lp, []);
          byLocalPort.get(lp).push({
            ip: parsed.address,
            port: parsed.port,
            epKey: `${parsed.address}:${parsed.port}`,
            url: parsed.url || "STUN",
          });
          appendNatLog(
            logEl,
            "SHARED",
            `${parsed.url || "STUN"} → 映射 ${parsed.address}:${parsed.port}（本地端口 ${lp || "脱敏"}）`,
            elapsed()
          );
        }
      };

      pc.createOffer()
        .then((offer) => pc.setLocalDescription(offer))
        .catch(() => done());
    });
  } finally {
    try {
      pc?.close();
    } catch {
      // ignore
    }
  }

  return { byLocalPort, allPublicV4, ipv6Public, srflxCount };
}

// Probe B: independent single-STUN reachability check (bypasses RFC 8445 same-PC deduplication)
async function probeSingleStunNode(server, logEl, elapsed) {
  const start = performance.now();
  let pc;
  try {
    pc = new RTCPeerConnection({
      iceServers: [{ urls: server.url }],
      iceCandidatePoolSize: 0,
    });
    pc.createDataChannel(`probe-${server.key}`);

    const res = await new Promise((resolve) => {
      let settled = false;
      const done = (val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(val);
      };
      const timer = setTimeout(() => done({ ok: false }), 2800);

      pc.onicecandidate = (ev) => {
        if (!ev.candidate) {
          done({ ok: false });
          return;
        }
        const parsed = parseCandidateLine(ev.candidate.candidate || "", server.url);
        if (parsed && parsed.type === "srflx" && isIpv4(parsed.address) && parsed.port > 0) {
          done({
            ok: true,
            ip: parsed.address,
            port: parsed.port,
            rttMs: Math.max(1, Math.round(performance.now() - start)),
          });
        }
      };

      pc.onicegatheringstatechange = () => {
        if (pc.iceGatheringState === "complete") {
          done({ ok: false });
        }
      };

      pc.createOffer()
        .then((offer) => pc.setLocalDescription(offer))
        .catch(() => done({ ok: false }));
    });

    if (res.ok) {
      appendNatLog(
        logEl,
        "STUN",
        `${server.name} (${server.url.replace("stun:", "")}) ✓ ${res.ip}:${res.port} (${res.rttMs}ms)`,
        elapsed()
      );
    } else {
      appendNatLog(logEl, "STUN", `${server.name} (${server.url.replace("stun:", "")}) × 超时/无反射`, elapsed());
    }
    return { ...server, ...res };
  } catch {
    return { ...server, ok: false };
  } finally {
    try {
      pc?.close();
    } catch {
      // ignore
    }
  }
}

export async function runNatCheck() {
  if (typeof RTCPeerConnection === "undefined") {
    const box = document.getElementById("nat-result");
    if (box) {
      box.innerHTML = `<div class="empty-state">当前浏览器禁用或不支持 WebRTC（RTCPeerConnection），无法在纯网页端执行 STUN 映射探测。</div>`;
    }
    return;
  }

  const logEl = document.getElementById("nat-log");
  const resultEl = document.getElementById("nat-result");
  if (logEl) logEl.innerHTML = "";
  if (resultEl) {
    resultEl.innerHTML = `<div class="empty-state">正在执行双阶段 NAT 交叉探测（共享 Socket 映射 + 4 节点独立可达性校验）...</div>`;
  }

  const t0 = performance.now();
  const elapsed = () => Math.max(0, Math.round(performance.now() - t0));
  appendNatLog(logEl, "INIT", `启动双阶段 WebRTC STUN 探测（${STUN_SERVERS.length} 个不同 IP 节点）`, elapsed());

  const [shared, independentList] = await Promise.all([
    probeSharedSocket(logEl, elapsed),
    Promise.all(STUN_SERVERS.map((s) => probeSingleStunNode(s, logEl, elapsed))),
  ]);

  const okNodes = independentList.filter((n) => n.ok);

  let primaryLocalPort = 0;
  let primaryObs = [];
  for (const [lp, obs] of shared.byLocalPort.entries()) {
    if (obs.length > primaryObs.length) {
      primaryLocalPort = lp;
      primaryObs = obs;
    }
  }

  const uniquePorts = Array.from(new Set(primaryObs.map((o) => o.port))).sort((a, b) => a - b);
  const mappedEndpoints = Array.from(
    new Set(
      primaryObs.length
        ? primaryObs.map((o) => o.epKey)
        : okNodes.map((n) => `${n.ip}:${n.port}`)
    )
  );
  const portPreserved = primaryLocalPort > 0 && uniquePorts.length === 1 && uniquePorts[0] === primaryLocalPort;

  const portDeltas = [];
  for (let i = 1; i < uniquePorts.length; i++) {
    portDeltas.push(uniquePorts[i] - uniquePorts[i - 1]);
  }
  const deltaPattern =
    portDeltas.length > 0 && portDeltas.every((d) => d > 0 && d <= 16)
      ? "递增型，较容易预测打洞"
      : portDeltas.length > 0
        ? "随机/大跨度跳变，极难打洞"
        : "";

  let kind = "blocked";
  let badge = "UDP 受阻";
  let title = "未探测到 IPv4 公网反射候选（UDP / WebRTC 可能被阻断）";
  let summary = "请检查浏览器是否屏蔽了 WebRTC、代理客户端是否禁用 UDP 转发，或防火墙是否拦截了常见 STUN 端口（3478 / 19302）。";

  if (shared.srflxCount > 0 && uniquePorts.length >= 2) {
    kind = "symmetric";
    badge = "NAT4 · 对称型";
    title = "对称型 NAT（Symmetric NAT / NAT4）";
    summary = `同一个本地 UDP 端口访问不同 STUN 节点被映射到了 ${uniquePorts.length} 个不同公网端口（${uniquePorts.join(" / ")}），联机与 P2P 穿透较困难。`;
  } else if (shared.srflxCount >= 1 && okNodes.length >= 2) {
    kind = "cone";
    badge = "Cone NAT（NAT1–3）";
    title = "锥形映射 NAT（Web 端保守计为 NAT1–NAT3）";
    summary = `共 ${okNodes.length}/${STUN_SERVERS.length} 个不同 IP 的 STUN 节点正常响应，共享单 Socket 映射端口一致（:${uniquePorts[0] || okNodes[0].port}），映射行为与目标地址无关，对主流游戏联机、语音与 P2P 较为友好。`;
  } else if (shared.srflxCount >= 2 && uniquePorts.length === 1) {
    kind = "cone";
    badge = "Cone NAT（NAT1–3）";
    title = "锥形映射 NAT（Web 端保守计为 NAT1–NAT3）";
    summary = `多个不同 STUN 节点返回了完全一致的公网映射端口（:${uniquePorts[0]}），映射行为与目标无关。`;
  } else if (okNodes.length === 1 || shared.srflxCount === 1) {
    kind = "single";
    badge = "单节点响应";
    title = "仅收到 1 个 STUN 节点响应（建议复测）";
    summary = "其他公开 STUN 节点可能被当前网络或代理阻断，单样本无法可靠区分锥形与对称型映射。";
  }

  appendNatLog(
    logEl,
    "VERDICT",
    `${badge} · 独立可达=${okNodes.length}/${STUN_SERVERS.length} · 共享映射端口数=${uniquePorts.length} · 耗时 ${elapsed()}ms`,
    elapsed()
  );

  renderNatVerdict({
    kind,
    badge,
    title,
    summary,
    mappedEndpoints,
    localPort: primaryLocalPort,
    portPreserved,
    portDeltas,
    deltaPattern,
    ipv6Public: Array.from(shared.ipv6Public),
    elapsedMs: elapsed(),
    independentOk: okNodes.length,
  });
}

/* ---------------- Game & Region Latency Benchmark (CN vs Global) ---------------- */

function median(nums) {
  if (!nums.length) return null;
  const s = [...nums].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 ? s[mid] : Math.round((s[mid - 1] + s[mid]) / 2);
}

async function runWithConcurrency(items, limit, worker) {
  const arr = Array.from(items);
  let cursor = 0;
  const runners = Array.from({ length: Math.min(limit, arr.length) }, async () => {
    while (cursor < arr.length) {
      const idx = cursor++;
      await worker(arr[idx], idx);
    }
  });
  await Promise.all(runners);
}

async function probeHttpsRtt(url) {
  const sendOnce = async () => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5500);
    const sep = url.includes("?") ? "&" : "?";
    const t0 = performance.now();
    try {
      await fetch(`${url}${sep}_t=${Math.random().toString(36).slice(2)}`, {
        method: "GET",
        mode: "no-cors",
        cache: "no-store",
        signal: controller.signal,
      });
      return Math.max(1, Math.round(performance.now() - t0));
    } finally {
      clearTimeout(timer);
    }
  };

  // Warmup attempt (failure does not abort sampling)
  try {
    await sendOnce();
  } catch {
    // proceed to actual samples anyway
  }

  const samples = [];
  for (let i = 0; i < 3; i++) {
    try {
      samples.push(await sendOnce());
    } catch {
      // ignore individual failure
    }
  }
  if (!samples.length) return { ok: false, rtt: null, samples: [], successCount: 0 };
  return { ok: true, rtt: median(samples), samples, successCount: samples.length };
}

function rttLevelBadge(ms, successCount = 3) {
  if (ms === null) return `<span class="badge badge-bad">超时</span>`;
  const suffix = successCount > 0 && successCount < 3 ? ` · ${successCount}/3` : "";
  if (ms <= 60) return `<span class="badge badge-ok">${ms} ms${suffix}</span>`;
  if (ms <= 120) return `<span class="badge badge-info">${ms} ms${suffix}</span>`;
  if (ms <= 220) return `<span class="badge badge-warn">${ms} ms${suffix}</span>`;
  return `<span class="badge badge-bad">${ms} ms${suffix}</span>`;
}

function renderGamePingGrid() {
  const grid = document.getElementById("game-ping-grid");
  if (!grid) return;

  const sections = [
    { key: "cn", title: "中国大陆（境内）" },
    { key: "global", title: "海外（境外）" },
  ].filter((sec) => activeGameRegion === "all" || activeGameRegion === sec.key);

  if (!latestGameResults.size) {
    grid.innerHTML = `<div class="empty-state">点击页面右上角「一键开始游戏与 NAT 全量检测」并发测试大陆与海外游戏平台及区服延迟。</div>`;
    return;
  }

  grid.innerHTML = sections
    .map((sec) => {
      const groups = GAME_GROUPS.filter((g) => g.region === sec.key);
      const cardsHtml = groups
        .map((g) => {
          const itemMap = latestGameResults.get(g.group);
          const entries = itemMap ? Array.from(itemMap.values()) : [];
          const doneCount = entries.filter((r) => r.done).length;
          const allDone = entries.length === g.items.length && doneCount === g.items.length;
          const sorted = [...entries].sort((a, b) => {
            if (a.done && !b.done) return -1;
            if (!a.done && b.done) return 1;
            if (a.ok && !b.ok) return -1;
            if (!a.ok && b.ok) return 1;
            return (a.rtt ?? 99999) - (b.rtt ?? 99999);
          });
          const fastestKey = sorted.find((r) => r.done && r.ok)?.key;
          const rowsHtml = sorted
            .map((r) => {
              if (!r.done) {
                return `<div class="game-ping-row"><span>${escapeHtml(r.name)}</span><span class="muted-text mono">测速中...</span></div>`;
              }
              return `
                <div class="game-ping-row">
                  <span>${escapeHtml(r.name)} ${r.key === fastestKey ? `<span class="badge badge-ok">最快</span>` : ""}</span>
                  <span class="game-ping-val">${rttLevelBadge(r.rtt, r.successCount)}</span>
                </div>`;
            })
            .join("");
          return `
            <div class="card tool-subcard">
              <div class="card-head">
                <span class="card-label">${escapeHtml(g.title)}</span>
                <span class="badge badge-${allDone ? "ok" : "neutral"}">${allDone ? "已完成" : `测速中 ${doneCount}/${g.items.length}`}</span>
              </div>
              <div class="game-ping-list">${rowsHtml}</div>
            </div>`;
        })
        .join("");

      return `
        <div class="game-region-block">
          <div class="probe-section-title">${escapeHtml(sec.title)}</div>
          <div class="game-ping-pair">${cardsHtml}</div>
        </div>`;
    })
    .join("");
}

export async function runGameLatencyBenchmark() {
  latestGameResults = new Map();
  const tasks = [];
  for (const g of GAME_GROUPS) {
    const itemMap = new Map();
    for (const it of g.items) {
      itemMap.set(it.key, { ...it, done: false, ok: false, rtt: null, samples: [], successCount: 0 });
      tasks.push({ group: g.group, item: it });
    }
    latestGameResults.set(g.group, itemMap);
  }
  renderGamePingGrid();

  await runWithConcurrency(tasks, 5, async ({ group, item }) => {
    const res = await probeHttpsRtt(item.url);
    const itemMap = latestGameResults.get(group);
    if (itemMap) {
      itemMap.set(item.key, { ...item, ...res, done: true });
      renderGamePingGrid();
    }
  });
}

export async function runGamingPageAll() {
  if (gamingAllRunning) return;
  gamingAllRunning = true;
  const btn = document.getElementById("start-gaming-all-btn");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "检测中...";
  }
  toastFn("已开始 NAT 与游戏延迟全量检测");

  try {
    await Promise.all([runNatCheck(), runGameLatencyBenchmark()]);
    toastFn("游戏与 NAT 全量检测完成");
  } finally {
    gamingAllRunning = false;
    if (btn) {
      btn.disabled = false;
      btn.textContent = "重新检测本页全部内容";
    }
  }
}

export function initGamingNatPage(onToast) {
  toastFn = onToast || (() => {});

  document.getElementById("start-gaming-all-btn")?.addEventListener("click", runGamingPageAll);

  document.querySelectorAll("#game-region-switcher .range-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeGameRegion = btn.dataset.region || "all";
      document.querySelectorAll("#game-region-switcher .range-btn").forEach((b) => {
        b.classList.toggle("active", b === btn);
      });
      renderGamePingGrid();
    });
  });
}
