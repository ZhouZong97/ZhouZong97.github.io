import { escapeHtml } from "./config.js?v=20261230a";

const FONT_CANDIDATES = [
  "PingFang SC",
  "Hiragino Sans GB",
  "Microsoft YaHei",
  "SimSun",
  "SF Pro Display",
  "Helvetica Neue",
  "Segoe UI",
  "Roboto",
  "Noto Sans CJK SC",
  "Consolas",
  "Menlo",
  "JetBrains Mono",
  "Arial",
  "Times New Roman",
];

let cachedFp = null;

function detectFonts() {
  try {
    const canvas = document.createElement("canvas");
    const ctx = canvas.getContext("2d");
    if (!ctx) return [];
    const text = "mmmmmmmmmmlli10中文测试";
    const bases = ["monospace", "sans-serif", "serif"];
    const baseWidths = {};
    for (const b of bases) {
      ctx.font = `72px ${b}`;
      baseWidths[b] = ctx.measureText(text).width;
    }
    const found = [];
    for (const font of FONT_CANDIDATES) {
      const matched = bases.some((b) => {
        ctx.font = `72px "${font}", ${b}`;
        return Math.abs(ctx.measureText(text).width - baseWidths[b]) > 0.5;
      });
      if (matched) found.push(font);
    }
    return found;
  } catch {
    return [];
  }
}

function getWebGlInfo() {
  try {
    const canvas = document.createElement("canvas");
    const gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
    if (!gl) return { supported: false, vendor: "不支持", renderer: "不支持", maxTexture: "--" };
    const dbg = gl.getExtension("WEBGL_debug_renderer_info");
    const vendor = dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR);
    const renderer = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
    const maxTexture = gl.getParameter(gl.MAX_TEXTURE_SIZE);
    return {
      supported: true,
      vendor: String(vendor || "未知"),
      renderer: String(renderer || "未知"),
      maxTexture: maxTexture ? `${maxTexture} px` : "--",
    };
  } catch {
    return { supported: false, vendor: "受限", renderer: "受限", maxTexture: "--" };
  }
}

async function computeCanvasHash() {
  try {
    const canvas = document.createElement("canvas");
    canvas.width = 240;
    canvas.height = 48;
    const ctx = canvas.getContext("2d");
    if (!ctx) return "不可用";
    ctx.textBaseline = "top";
    ctx.font = "14px 'Arial', 'PingFang SC', sans-serif";
    ctx.fillStyle = "#f60";
    ctx.fillRect(10, 8, 90, 22);
    ctx.fillStyle = "#069";
    ctx.fillText("AI Radar FP 123 中文", 14, 12);
    ctx.strokeStyle = "rgba(34,211,238,0.8)";
    ctx.beginPath();
    ctx.arc(170, 24, 14, 0, Math.PI * 1.5);
    ctx.stroke();
    const dataUrl = canvas.toDataURL("image/png");
    if (window.crypto?.subtle) {
      const buf = new TextEncoder().encode(dataUrl);
      const hash = await window.crypto.subtle.digest("SHA-256", buf);
      return Array.from(new Uint8Array(hash))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("")
        .slice(0, 12);
    }
    let h = 2166136261;
    for (let i = 0; i < dataUrl.length; i++) {
      h ^= dataUrl.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h >>> 0).toString(16).padStart(8, "0");
  } catch {
    return "受隐私策略阻止";
  }
}

function getAudioSampleRate() {
  try {
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return "不支持";
    const ctx = new AC();
    const sr = ctx.sampleRate;
    ctx.close?.().catch?.(() => {});
    return sr ? `${sr} Hz` : "未知";
  } catch {
    return "受限";
  }
}

function formatUtcOffset() {
  const min = -new Date().getTimezoneOffset();
  const sign = min >= 0 ? "+" : "-";
  const abs = Math.abs(min);
  const hh = String(Math.floor(abs / 60)).padStart(2, "0");
  const mm = String(abs % 60).padStart(2, "0");
  return `UTC${sign}${hh}:${mm}`;
}

export async function collectLocalFingerprint() {
  if (cachedFp) return cachedFp;

  const gl = getWebGlInfo();
  const fonts = detectFonts();
  const canvasHash = await computeCanvasHash();
  const audioRate = getAudioSampleRate();
  const intlTz = Intl.DateTimeFormat().resolvedOptions().timeZone || "未知";
  const utcOffset = formatUtcOffset();
  const ua = navigator.userAgent || "";
  const isHeadless = /HeadlessChrome|PhantomJS|Playwright|Puppeteer/i.test(ua);
  const webdriver = Boolean(navigator.webdriver);
  const colorScheme = window.matchMedia?.("(prefers-color-scheme: dark)")?.matches ? "深色 (dark)" : "浅色 (light)";
  const hdr = window.matchMedia?.("(dynamic-range: high)")?.matches ? "支持 HDR" : "标准 SDR";
  const reducedMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches ? "已开启" : "未开启";

  const hasLs = (() => {
    try {
      localStorage.setItem("_fp_t", "1");
      localStorage.removeItem("_fp_t");
      return true;
    } catch {
      return false;
    }
  })();
  const hasSs = (() => {
    try {
      sessionStorage.setItem("_fp_t", "1");
      sessionStorage.removeItem("_fp_t");
      return true;
    } catch {
      return false;
    }
  })();

  const signals = [];
  if (webdriver) signals.push("检测到 navigator.webdriver = true（自动化特征）");
  if (isHeadless) signals.push("User-Agent 含无头浏览器特征");
  if (!navigator.languages || navigator.languages.length === 0) {
    signals.push("navigator.languages 为空（异常）");
  }

  cachedFp = {
    automationSignals: signals,
    webdriver,
    isHeadless,
    canvasHash,
    groups: [
      {
        title: "硬件与显示",
        items: [
          ["CPU 逻辑核心", navigator.hardwareConcurrency ? `${navigator.hardwareConcurrency} 核` : "未知 / 隐私隐藏"],
          ["设备内存", navigator.deviceMemory ? `${navigator.deviceMemory} GB` : "浏览器未披露"],
          ["最大触控点数", String(navigator.maxTouchPoints ?? 0)],
          ["设备像素比 (DPR)", String(window.devicePixelRatio || 1)],
          ["屏幕色深", screen.colorDepth ? `${screen.colorDepth} bit` : "--"],
          ["可用屏幕区域", `${screen.availWidth} × ${screen.availHeight}`],
          ["当前视口尺寸", `${window.innerWidth} × ${window.innerHeight}`],
          ["屏幕方向", screen.orientation?.type || "未知"],
          ["系统配色偏好", colorScheme],
          ["动态范围", hdr],
          ["减弱动态效果", reducedMotion],
          ["PDF 内置查看器", navigator.pdfViewerEnabled === undefined ? "未知" : navigator.pdfViewerEnabled ? "支持" : "不支持"],
        ],
      },
      {
        title: "图形、媒体与指纹特征",
        items: [
          ["Canvas 指纹短 ID", canvasHash, true],
          ["WebGL 支持", gl.supported ? "支持" : "不支持"],
          ["WebGL 厂商", gl.vendor],
          ["WebGL 渲染器", gl.renderer],
          ["最大纹理尺寸", gl.maxTexture],
          ["AudioContext 采样率", audioRate],
          ["WebRTC API", typeof RTCPeerConnection !== "undefined" ? "可用" : "已禁用/不支持"],
          ["MediaDevices 枚举", navigator.mediaDevices?.enumerateDevices ? "支持" : "不支持"],
          ["硬件平台字段", navigator.platform || "未披露"],
          ["已探测字体数", `${fonts.length} / ${FONT_CANDIDATES.length}`],
          ["命中字体列表", fonts.length ? fonts.join("、") : "未探测到或被隐私策略限制"],
        ],
      },
      {
        title: "伪装与自动化自查",
        items: [
          ["自动化标志 (webdriver)", webdriver ? "是（疑似自动化）" : "否（正常）"],
          ["无头浏览器 UA", isHeadless ? "命中异常关键词" : "未命中"],
          ["首选语言列表", Array.isArray(navigator.languages) ? navigator.languages.join(", ") || "空" : navigator.language || "--"],
          ["Intl 时区", intlTz],
          ["UTC 偏移", utcOffset],
          ["浏览器插件数", String(navigator.plugins?.length ?? 0)],
          ["localStorage", hasLs ? "可用" : "受限"],
          ["sessionStorage", hasSs ? "可用" : "受限"],
          ["IndexedDB", typeof indexedDB !== "undefined" ? "可用" : "不可用"],
          ["ServiceWorker", "serviceWorker" in navigator ? "支持" : "不支持"],
          ["Clipboard API", navigator.clipboard ? "支持" : "不支持"],
          ["Notification API", typeof Notification !== "undefined" ? Notification.permission : "不支持"],
          ["UA-CH 移动标志", navigator.userAgentData?.mobile === undefined ? "未提供" : navigator.userAgentData.mobile ? "移动端" : "桌面端"],
          ["UA-CH 平台", navigator.userAgentData?.platform || "未提供"],
        ],
      },
    ],
  };

  return cachedFp;
}

export async function renderDetailedFingerprint(containerEl, edgeInfo = null) {
  if (!containerEl) return;
  const fp = await collectLocalFingerprint();

  const edgeGroup = {
    title: "连接协议（Cloudflare 边缘观测）",
    items: edgeInfo
      ? [
          ["HTTP 协议", edgeInfo.httpProtocol || "--"],
          ["TLS 版本", edgeInfo.tlsVersion || "--"],
          ["TLS 密码套件", edgeInfo.tlsCipher || "边缘未披露"],
          ["TCP 往返 RTT", typeof edgeInfo.clientTcpRtt === "number" ? `${edgeInfo.clientTcpRtt} ms` : "--"],
          ["命中边缘节点", edgeInfo.colo || "--"],
        ]
      : [
          ["状态", "待手动点击「开始检测所有 IP 信息」后补充边缘协议与 TLS 信息（无双地 VPS 抓包）"],
        ],
  };

  const groups = [...fp.groups, edgeGroup];
  const alertHtml = fp.automationSignals.length
    ? `<div class="fp-alert">${fp.automationSignals.map((s) => `<span>⚠ ${escapeHtml(s)}</span>`).join("")}</div>`
    : `<div class="fp-alert fp-alert-ok">未检测到明显的无头/自动化控制特征（注：Safari、Firefox 或隐私插件对 Canvas/字体加噪属于正常防护行为，不代表伪装异常）。</div>`;

  containerEl.innerHTML = `
    ${alertHtml}
    <div class="fp-groups">
      ${groups
        .map(
          (g) => `
        <div class="fp-group">
          <div class="fp-group-title">${escapeHtml(g.title)}</div>
          <dl class="fp-kv-list">
            ${g.items
              .map(
                ([k, v, isMono]) => `
              <div>
                <dt>${escapeHtml(k)}</dt>
                <dd class="${isMono ? "mono" : ""}">${escapeHtml(v)}</dd>
              </div>
            `
              )
              .join("")}
          </dl>
        </div>
      `
        )
        .join("")}
    </div>
  `;
}
