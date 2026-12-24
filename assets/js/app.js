import { initThemeController } from "./theme.js";
import {
  initDeepLinkControls,
  initPrivacyControls,
  runDnsLeakCheck,
  runIpDiagnostics,
  runMultiSourceIpChecks,
} from "./ip-check.js?v=20261224";
import {
  initGeneralProbeSwitcher,
  initStatusRangeSwitcher,
  runAiStatusChecks,
  runGeneralSiteProbes,
} from "./ai-status.js?v=20261224";
import { initAiNavigation } from "./nav.js";
import { initTutorials, selectTutorialById } from "./tutorials.js?v=20261224";

const ROUTES = {
  ip: "AI Radar · IPv4/IPv6 双栈与环境检测",
  status: "AI Radar · AI 状态监控与 3次均速测速",
  nav: "AI Radar · 各大 AI 网站导航",
  tutorials: "AI Radar · 实用小教程与网站说明",
  cli: "AI Radar · 终端一键脚本",
};

const PLACEHOLDER_TEXTS = new Set(["", "--", "正在检测...", "正在探测..."]);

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

function activateRoute(route, updateHash = false, subId = "") {
  const validRoute = Object.prototype.hasOwnProperty.call(ROUTES, route) ? route : "ip";

  document.querySelectorAll(".page-view").forEach((view) => {
    view.classList.toggle("active", view.dataset.page === validRoute);
  });

  document.querySelectorAll(".nav-links a[data-route]").forEach((link) => {
    link.classList.toggle("active", link.dataset.route === validRoute);
  });

  document.title = ROUTES[validRoute];

  if (validRoute === "tutorials" && subId) {
    selectTutorialById(subId, { syncHash: false });
  }

  const targetHash =
    validRoute === "tutorials" && subId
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
  const tabs = document.getElementById("cli-mode-tabs");
  const codeEl = document.getElementById("cli-command-code");
  const copyBtn = document.getElementById("copy-cli-btn");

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
}

function initCopyButtons() {
  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.dataset.copyTarget;
      const el = targetId ? document.getElementById(targetId) : null;
      const val = (el?.textContent || "").trim();
      if (!val || PLACEHOLDER_TEXTS.has(val) || val.startsWith("未检测到")) {
        showToast("暂无可复制的地址");
        return;
      }
      copyText(val);
    });
  });
}

function bootstrap() {
  initThemeController();
  const initialRoute = initRouter();
  initPrivacyControls();
  initDeepLinkControls();
  initStatusRangeSwitcher();
  initGeneralProbeSwitcher();
  initCliSection();
  initCopyButtons();

  const refreshIpBtn = document.getElementById("refresh-ip-btn");
  if (refreshIpBtn) refreshIpBtn.addEventListener("click", () => runIpDiagnostics());

  const refreshMultiSourceBtn = document.getElementById("refresh-multi-source-btn");
  if (refreshMultiSourceBtn) refreshMultiSourceBtn.addEventListener("click", () => runMultiSourceIpChecks());

  const refreshDnsLeakBtn = document.getElementById("refresh-dns-leak-btn");
  if (refreshDnsLeakBtn) refreshDnsLeakBtn.addEventListener("click", () => runDnsLeakCheck());

  const refreshStatusBtn = document.getElementById("refresh-status-btn");
  if (refreshStatusBtn) refreshStatusBtn.addEventListener("click", () => runAiStatusChecks());

  const refreshGeneralBtn = document.getElementById("refresh-general-probes-btn");
  if (refreshGeneralBtn) refreshGeneralBtn.addEventListener("click", () => runGeneralSiteProbes());

  const recheckAllBtn = document.getElementById("recheck-all-btn");
  if (recheckAllBtn) {
    recheckAllBtn.addEventListener("click", () => {
      runIpDiagnostics();
      runAiStatusChecks();
      showToast("已触发全量重新检测");
    });
  }

  initAiNavigation();
  initTutorials(copyText, initialRoute.route === "tutorials" ? initialRoute.subId : "");
  runIpDiagnostics();
  runAiStatusChecks();
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", bootstrap);
} else {
  bootstrap();
}
