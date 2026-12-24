import { escapeHtml, fetchJsonWithTimeout } from "./config.js?v=20261224e";

let allSites = [];
let activeCategory = "全部";
let activeAccess = "all";
let searchQuery = "";

function extractHost(url) {
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch {
    return url;
  }
}

function renderCategories() {
  const container = document.getElementById("category-pills");
  if (!container) return;
  const cats = ["全部", ...new Set(allSites.map((s) => s.category))];
  container.innerHTML = cats
    .map(
      (cat) => `
      <button type="button" class="filter-pill ${cat === activeCategory ? "active" : ""}" data-cat="${escapeHtml(cat)}">
        ${escapeHtml(cat)}
      </button>
    `
    )
    .join("");

  container.querySelectorAll(".filter-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeCategory = btn.dataset.cat || "全部";
      renderCategories();
      renderSites();
    });
  });
}

function renderSites() {
  const grid = document.getElementById("ai-nav-grid");
  if (!grid) return;

  const q = searchQuery.trim().toLowerCase();
  const filtered = allSites.filter((site) => {
    if (activeCategory !== "全部" && site.category !== activeCategory) return false;
    if (activeAccess !== "all" && site.access !== activeAccess) return false;
    if (q) {
      const hay = `${site.name} ${site.category} ${site.badge} ${site.desc} ${site.url}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (!filtered.length) {
    grid.innerHTML = `<div class="empty-state">没有匹配的 AI 网站，请尝试更换搜索词或筛选条件。</div>`;
    return;
  }

  grid.innerHTML = filtered
    .map((site) => {
      const accessBadge =
        site.access === "direct"
          ? `<span class="badge badge-ok">国内直连</span>`
          : `<span class="badge badge-info">需海外网络</span>`;
      const initial = escapeHtml((site.name || "A").slice(0, 1).toUpperCase());

      return `
        <a class="site-card" href="${escapeHtml(site.url)}" target="_blank" rel="noopener noreferrer">
          <div>
            <div class="site-card-top">
              <div class="site-name-wrap">
                <span class="site-avatar">${initial}</span>
                <div>
                  <div class="site-title">${escapeHtml(site.name)}</div>
                  <span class="site-cat">${escapeHtml(site.category)} · ${escapeHtml(site.badge)}</span>
                </div>
              </div>
              ${accessBadge}
            </div>
          </div>
          <p class="site-desc">${escapeHtml(site.desc)}</p>
          <div class="site-footer">
            <span class="site-domain">${escapeHtml(extractHost(site.url))}</span>
            <span>访问 &rarr;</span>
          </div>
        </a>
      `;
    })
    .join("");
}

export async function initAiNavigation() {
  const searchInput = document.getElementById("nav-search-input");
  const accessContainer = document.getElementById("access-pills");

  if (searchInput) {
    searchInput.addEventListener("input", (e) => {
      searchQuery = e.target.value || "";
      renderSites();
    });
  }

  if (accessContainer) {
    accessContainer.querySelectorAll(".filter-pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeAccess = btn.dataset.access || "all";
        accessContainer.querySelectorAll(".filter-pill").forEach((b) => {
          b.classList.toggle("active", b === btn);
        });
        renderSites();
      });
    });
  }

  try {
    allSites = await fetchJsonWithTimeout("./data/ai-sites.json?v=20261224e", 5000);
    renderCategories();
    renderSites();
  } catch (err) {
    const grid = document.getElementById("ai-nav-grid");
    if (grid) {
      grid.innerHTML = `<div class="empty-state">加载导航数据失败：${escapeHtml(err.message)}</div>`;
    }
  }
}
