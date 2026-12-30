import { initThemeController } from "./theme.js";
import {
  getIpGeoSummaryPlainText,
  getLatestDetectedIps,
  initDeepLinkControls,
  initDeviceBrowserInfo,
  initFingerprintPanel,
  initPrivacyControls,
  runDnsLeakCheck,
  runIpDiagnostics,
  runMultiSourceIpChecks,
  runV4V6SpeedComparison,
} from "./ip-check.js?v=20261230c";
import {
  initProbeRegionSwitcher,
  initStatusRangeSwitcher,
  initStatusSearchControls,
  runAiStatusChecks,
} from "./ai-status.js?v=20261230c";
import { initAiNavigation } from "./nav.js?v=20261230c";
import { initTutorials, selectTutorialById } from "./tutorials.js?v=20261230c";
import { activateToolTab, initToolsPage } from "./tools.js?v=20261230c";

const ROUTES = {
  ip: "AI Radar · IPv4/IPv6 双栈与环境检测",
  tools: "AI Radar · 网络工具箱（IP 质量 / 域名透视 / DoH / ASN）",
  status: "AI Radar · AI 状态监控与 3次均速测速",
  nav: "AI Radar · 各大 AI 网站导航",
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

function parseRouteFromHash() {
  const cleaned = (window.location.hash || "").replace(/^#\/?/, "").trim();
  const [rawRoute = "", subId = ""] = cleaned.split("/");
  const route = rawRoute.toLowerCase();
  return {
    route: Object.prototype.hasOwnProperty.call(ROUTES, route) ? route : "ip",
    subId: decodeURIComponent(subId),
  };
}

function closeNavDropdown() {
  const dropdown = document.getElementById("nav-net-dropdown");
  const toggle = document.getElementById("nav-net-toggle");
  if (dropdown) dropdown.classList.remove("open");
  if (toggle) toggle.setAttribute("aria-expanded", "false");
}

function initNavDropdown() {
  const dropdown = document.getElementById("nav-net-dropdown");
  const toggle = document.getElementById("nav-net-toggle");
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

function activateRoute(route, updateHash = false, subId = "") {
  const validRoute = Object.prototype.hasOwnProperty.call(ROUTES, route) ? route : "ip";

  document.querySelectorAll(".page-view").forEach((view) => {
    view.classList.toggle("active", view.dataset.page === validRoute);
  });

  document.querySelectorAll(".nav-links a[data-route]").forEach((link) => {
    link.classList.toggle("active", link.dataset.route === validRoute);
  });

  const netToggle = document.getElementById("nav-net-toggle");
  const netLabel = document.getElementById("nav-net-label");
  if (netToggle) {
    netToggle.classList.toggle("active", validRoute === "ip" || validRoute === "tools");
  }
  if (netLabel) {
    netLabel.textContent =
      validRoute === "ip" ? "IP 双栈检测" : validRoute === "tools" ? "网络工具箱" : "网络检测";
  }
  closeNavDropdown();

  document.title = ROUTES[validRoute];

  if (validRoute === "tutorials" && subId) {
    selectTutorialById(subId, { syncHash: false });
  }
  if (validRoute === "tools" && subId) {
    activateToolTab(subId, { syncHash: false });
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
      activateRoute(targetRoute, true);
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
  initToolsPage(copyText, showToast, getLatestDetectedIps);
  initStatusRangeSwitcher();
  initProbeRegionSwitcher();
  initStatusSearchControls();
  initCliSection();
  initCopyButtons();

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
