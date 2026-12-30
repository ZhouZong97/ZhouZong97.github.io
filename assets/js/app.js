import { initThemeController } from "./theme.js?v=20261231g";
import {
  getAllDetectedIps,
  getIpGeoSummaryPlainText,
  initDeepLinkControls,
  initDeviceBrowserInfo,
  initFingerprintPanel,
  initPrivacyControls,
  runDnsLeakCheck,
  runIpDiagnostics,
  runMultiSourceIpChecks,
  runV4V6SpeedComparison,
} from "./ip-check.js?v=20261231g";
import {
  initProbeRegionSwitcher,
  initStatusRangeSwitcher,
  initStatusSearchControls,
  runAiStatusChecks,
} from "./ai-status.js?v=20261231g";
import { initAiNavigation } from "./nav.js?v=20261231g";
import { initTutorials, selectTutorialById } from "./tutorials.js?v=20261231g";
import { activateToolTab, initToolsPage, refreshIpQualityDetectedIps } from "./tools.js?v=20261231g";
import { initGamingNatPage } from "./gaming-nat.js?v=20261231g";

const DETECT_ROUTES = new Set(["ip", "tools", "ai", "gaming"]);

const ROUTES = {
  ip: "AI Radar · 基础网络检测（IPv4/IPv6 双栈）",
  tools: "AI Radar · 深度网络检测（速度对比 / 浏览器画像 / IP 质量 / 域名 / DoH）",
  ai: "AI Radar · AI 环境检测与风控诊断",
  nav: "AI Radar · AI 网站导航",
  gaming: "AI Radar · 游戏延迟与 NAT 检测",
  status: "AI Radar · 状态监测与测速",
  tutorials: "AI Radar · 实用小教程与网站说明",
  cli: "AI Radar · 终端一键脚本",
};

const PLACEHOLDER_TEXTS = new Set(["", "--", "正在检测...", "正在探测...", "待手动检测", "未检测"]);

let toastTimer = null;

function showToast(msg) {
  const el = document.getElementById("toast");
  if (!el) return;
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    el.classList.add("hidden");
  }, 2200);
}

async function copyText(text) {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    showToast("已复制到剪贴板");
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
    showToast("已复制到剪贴板");
  }
}

function closeNavDropdown() {
  const dropdown = document.getElementById("nav-detect-dropdown");
  const toggle = document.getElementById("nav-detect-toggle");
  if (dropdown) dropdown.classList.remove("open");
  if (toggle) toggle.setAttribute("aria-expanded", "false");
}

function initNavDropdown() {
  const dropdown = document.getElementById("nav-detect-dropdown");
  const toggle = document.getElementById("nav-detect-toggle");
  if (!dropdown || !toggle) return;

  toggle.addEventListener("click", (e) => {
    e.stopPropagation();
    const isOpen = dropdown.classList.toggle("open");
    toggle.setAttribute("aria-expanded", isOpen ? "true" : "false");
  });

  document.addEventListener("click", (e) => {
    if (!dropdown.contains(e.target)) {
      closeNavDropdown();
    }
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeNavDropdown();
    }
  });
}

function parseRouteFromHash() {
  const cleaned = (window.location.hash || "").replace(/^#\/?/, "").trim();
  const [rawRoute = "", subId = ""] = cleaned.split("/");
  const route = rawRoute.toLowerCase();
  return {
    route: Object.prototype.hasOwnProperty.call(ROUTES, route) ? route : "ip",
    subId: decodeURIComponent(subId),
  };
}

function activateRoute(route, updateHash = false, subId = "") {
  const validRoute = Object.prototype.hasOwnProperty.call(ROUTES, route) ? route : "ip";

  document.querySelectorAll(".page-view").forEach((view) => {
    view.classList.toggle("active", view.dataset.page === validRoute);
  });

  document.querySelectorAll(".nav-links a[data-route]").forEach((link) => {
    link.classList.toggle("active", link.dataset.route === validRoute);
  });

  const detectToggle = document.getElementById("nav-detect-toggle");
  const detectLabel = document.getElementById("nav-detect-label");
  if (detectToggle) {
    detectToggle.classList.toggle("active", DETECT_ROUTES.has(validRoute));
  }
  if (detectLabel) {
    const labelMap = {
      ip: "基础网络检测",
      tools: "深度网络检测",
      ai: "AI 检测",
      gaming: "游戏 & NAT",
    };
    detectLabel.textContent = labelMap[validRoute] || "网络检测";
  }
  closeNavDropdown();

  document.title = ROUTES[validRoute];

  if (validRoute === "tutorials" && subId) {
    selectTutorialById(subId, { syncHash: false });
  }
  if (validRoute === "tools") {
    refreshIpQualityDetectedIps();
    if (subId) activateToolTab(subId, { syncHash: false });
  }

  const targetHash =
    (validRoute === "tutorials" || validRoute === "tools") && subId
      ? `#/${validRoute}/${encodeURIComponent(subId)}`
      : `#/${validRoute}`;

  if (updateHash && window.location.hash !== targetHash) {
    window.location.hash = targetHash;
  }

  window.scrollTo(0, 0);
}

function initRouter() {
  document.querySelectorAll("[data-route]").forEach((el) => {
    el.addEventListener("click", (e) => {
      e.preventDefault();
      const targetRoute = el.dataset.route || "ip";
      const targetSub = el.dataset.sub || "";
      activateRoute(targetRoute, true, targetSub);
    });
  });

  window.addEventListener("hashchange", () => {
    const parsed = parseRouteFromHash();
    activateRoute(parsed.route, false, parsed.subId);
  });

  const initial = parseRouteFromHash();
  activateRoute(initial.route, false, initial.subId);
  return initial;
}

function initCliSection() {
  const bindCliBox = (tabsId, codeId, copyBtnId) => {
    const tabs = document.getElementById(tabsId);
    const codeEl = document.getElementById(codeId);
    const copyBtn = document.getElementById(copyBtnId);

    if (tabs && codeEl) {
      tabs.querySelectorAll(".filter-pill").forEach((btn) => {
        btn.addEventListener("click", () => {
          tabs.querySelectorAll(".filter-pill").forEach((b) => b.classList.remove("active"));
          btn.classList.add("active");
          codeEl.textContent = btn.dataset.cmd || "";
        });
      });
    }

    if (copyBtn && codeEl) {
      copyBtn.addEventListener("click", () => {
        copyText(codeEl.textContent || "");
      });
    }
  };

  bindCliBox("cli-myip-tabs", "cli-myip-code", "copy-cli-myip-btn");
  bindCliBox("cli-mode-tabs", "cli-command-code", "copy-cli-btn");
  bindCliBox("cli-nat-tabs", "cli-nat-code", "copy-cli-nat-btn");
}

function initCopyButtons() {
  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.dataset.copyTarget;
      const el = targetId ? document.getElementById(targetId) : null;
      const val = (el?.textContent || "").trim();
      if (!val || PLACEHOLDER_TEXTS.has(val) || val.startsWith("未检测到") || val.startsWith("待手动")) {
        showToast("暂无可复制的地址");
        return;
      }
      copyText(val);
    });
  });
}

function bootstrap() {
  initThemeController();
  initNavDropdown();
  const initialRoute = initRouter();
  initPrivacyControls();
  initDeviceBrowserInfo();
  initFingerprintPanel();
  initDeepLinkControls();
  initToolsPage(copyText, showToast, getAllDetectedIps, () => {
    runIpDiagnostics();
    showToast("已开始检测本机全部 IP 信息");
  });
  window.addEventListener("ai-radar:ips-updated", () => refreshIpQualityDetectedIps());
  initGamingNatPage(showToast);
  initStatusRangeSwitcher();
  initProbeRegionSwitcher();
  initStatusSearchControls();
  initCliSection();
  initCopyButtons();

  const aiStartBtn = document.getElementById("ai-start-ip-check-btn");
  if (aiStartBtn) {
    aiStartBtn.addEventListener("click", () => {
      runIpDiagnostics();
      showToast("已开始 AI 环境与双栈出口检测");
    });
  }

  const runV4V6Btn = document.getElementById("run-v4v6-btn");
  if (runV4V6Btn) {
    runV4V6Btn.addEventListener("click", () => {
      runV4V6SpeedComparison();
      showToast("正在进行 IPv4 / IPv6 3次中位速度对比");
    });
  }

  const startIpBtn = document.getElementById("start-ip-check-btn");
  if (startIpBtn) {
    startIpBtn.addEventListener("click", () => {
      runIpDiagnostics();
      showToast("已开始 IP 全量检测");
    });
  }

  const refreshIpBtn = document.getElementById("refresh-ip-btn");
  if (refreshIpBtn) refreshIpBtn.addEventListener("click", () => runIpDiagnostics());

  const refreshMultiSourceBtn = document.getElementById("refresh-multi-source-btn");
  if (refreshMultiSourceBtn) refreshMultiSourceBtn.addEventListener("click", () => runMultiSourceIpChecks());

  const refreshDnsLeakBtn = document.getElementById("refresh-dns-leak-btn");
  if (refreshDnsLeakBtn) refreshDnsLeakBtn.addEventListener("click", () => runDnsLeakCheck());

  const copySummaryBtn = document.getElementById("copy-ip-summary-btn");
  if (copySummaryBtn) {
    copySummaryBtn.addEventListener("click", () => {
      const text = getIpGeoSummaryPlainText();
      if (!text) {
        showToast("暂无可复制的 IP 归属地汇总");
        return;
      }
      copyText(text);
    });
  }

  const refreshStatusBtn = document.getElementById("refresh-status-btn");
  if (refreshStatusBtn) refreshStatusBtn.addEventListener("click", () => runAiStatusChecks());

  const recheckAllBtn = document.getElementById("recheck-all-btn");
  if (recheckAllBtn) {
    recheckAllBtn.addEventListener("click", () => {
      runIpDiagnostics();
      runAiStatusChecks();
      showToast("已触发 IP 与状态全量检测");
    });
  }

  initAiNavigation();
  initTutorials(copyText, initialRoute.route === "tutorials" ? initialRoute.subId : "");
  // IP tests are intentionally manual-only for privacy
  runAiStatusChecks();
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", bootstrap);
} else {
  bootstrap();
}
