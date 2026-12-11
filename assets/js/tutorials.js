import { escapeHtml, fetchJsonWithTimeout } from "./config.js";

let tutorialsData = [];
let activeTutorialId = "";
const collapsedCategories = new Set();

function renderTutorialContent(tutorial, onCopy) {
  const contentEl = document.getElementById("tutorials-content");
  if (!contentEl || !tutorial) return;

  const sectionsHtml = tutorial.sections
    .map((sec) => {
      const parts = [`<h3>${escapeHtml(sec.heading)}</h3>`];
      if (Array.isArray(sec.paragraphs)) {
        sec.paragraphs.forEach((p) => parts.push(`<p>${escapeHtml(p)}</p>`));
      }
      if (Array.isArray(sec.bullets)) {
        parts.push(
          `<ul>${sec.bullets.map((b) => `<li>${escapeHtml(b)}</li>`).join("")}</ul>`
        );
      }
      if (sec.code) {
        parts.push(`
          <div class="doc-code-wrap">
            <button type="button" class="copy-mini-btn doc-code-copy">复制代码</button>
            <pre><code class="mono">${escapeHtml(sec.code)}</code></pre>
          </div>
        `);
      }
      if (sec.tip) {
        parts.push(`<div class="tip-box"><strong>提示：</strong>${escapeHtml(sec.tip)}</div>`);
      }
      return parts.join("");
    })
    .join("");

  contentEl.innerHTML = `
    <div class="docs-article">
      <div class="docs-article-head">
        <span class="badge badge-info">${escapeHtml(tutorial.category || "教程")} · ${escapeHtml(tutorial.tag)} · ${escapeHtml(tutorial.readTime)}</span>
        <h2>${escapeHtml(tutorial.title)}</h2>
        <p class="docs-article-summary">${escapeHtml(tutorial.summary)}</p>
      </div>
      ${sectionsHtml}
    </div>
  `;

  contentEl.querySelectorAll(".doc-code-copy").forEach((btn) => {
    btn.addEventListener("click", () => {
      const codeEl = btn.parentElement?.querySelector("code");
      if (codeEl && onCopy) onCopy(codeEl.textContent || "");
    });
  });
}

function renderSidebar(onCopy) {
  const sidebar = document.getElementById("tutorials-sidebar");
  if (!sidebar) return;

  const groups = new Map();
  tutorialsData.forEach((item) => {
    const cat = item.category || "其他";
    if (!groups.has(cat)) groups.set(cat, []);
    groups.get(cat).push(item);
  });

  sidebar.innerHTML = Array.from(groups.entries())
    .map(([cat, items]) => {
      const isCollapsed = collapsedCategories.has(cat);
      return `
        <div class="docs-cat-group ${isCollapsed ? "collapsed" : ""}" data-cat="${escapeHtml(cat)}">
          <button
            type="button"
            class="docs-cat-toggle"
            data-toggle-cat="${escapeHtml(cat)}"
            aria-expanded="${isCollapsed ? "false" : "true"}"
          >
            <span class="docs-cat-title">${escapeHtml(cat)}</span>
            <span class="docs-cat-meta">
              <span class="docs-cat-count">${items.length}</span>
              <svg class="docs-cat-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2">
                <path d="m6 9 6 6 6-6" stroke-linecap="round" stroke-linejoin="round"></path>
              </svg>
            </span>
          </button>
          <div class="docs-cat-items">
            ${items
              .map(
                (item) => `
              <button
                type="button"
                class="docs-nav-btn ${item.id === activeTutorialId ? "active" : ""}"
                data-tutorial-id="${escapeHtml(item.id)}"
              >
                ${escapeHtml(item.title)}
              </button>
            `
              )
              .join("")}
          </div>
        </div>
      `;
    })
    .join("");

  sidebar.querySelectorAll("[data-toggle-cat]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const cat = btn.dataset.toggleCat || "";
      const groupEl = btn.closest(".docs-cat-group");
      if (!cat || !groupEl) return;

      if (collapsedCategories.has(cat)) {
        collapsedCategories.delete(cat);
        groupEl.classList.remove("collapsed");
        btn.setAttribute("aria-expanded", "true");
      } else {
        collapsedCategories.add(cat);
        groupEl.classList.add("collapsed");
        btn.setAttribute("aria-expanded", "false");
      }
    });
  });

  sidebar.querySelectorAll(".docs-nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = btn.dataset.tutorialId || "";
      const found = tutorialsData.find((t) => t.id === id);
      if (!found) return;
      activeTutorialId = found.id;
      sidebar.querySelectorAll(".docs-nav-btn").forEach((b) => {
        b.classList.toggle("active", b.dataset.tutorialId === activeTutorialId);
      });
      renderTutorialContent(found, onCopy);
    });
  });
}

export async function initTutorials(onCopy) {
  const sidebar = document.getElementById("tutorials-sidebar");
  const content = document.getElementById("tutorials-content");
  if (!sidebar || !content) return;

  try {
    tutorialsData = await fetchJsonWithTimeout("./data/tutorials.json", 5000);
    if (!tutorialsData.length) {
      content.innerHTML = `<div class="empty-state">暂无教程内容</div>`;
      return;
    }
    const defaultItem =
      tutorialsData.find((t) => t.id === "site-intro") || tutorialsData[0];
    activeTutorialId = defaultItem.id;
    renderSidebar(onCopy);
    renderTutorialContent(defaultItem, onCopy);
  } catch (err) {
    content.innerHTML = `<div class="empty-state">加载教程失败：${escapeHtml(err.message)}</div>`;
  }
}
