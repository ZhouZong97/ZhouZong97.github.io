import { escapeHtml, fetchJsonWithTimeout } from "./config.js?v=20261225g";

let tutorialsData = [];
let activeTutorialId = "";
let copyCallback = null;
let renderToken = 0;
const collapsedCategories = new Set();
const articleCache = new Map();

function renderRichText(text) {
  const escaped = escapeHtml(text);
  return escaped.replace(/https:\/\/[^\s<>"'()]+/g, (url) => {
    const cleanUrl = url.replace(/[.,;:!?。，；：！？]+$/, "");
    const suffix = url.slice(cleanUrl.length);
    return `<a class="doc-link" href="${cleanUrl}" target="_blank" rel="noopener noreferrer">${cleanUrl}</a>${suffix}`;
  });
}

function ensureLightbox() {
  let overlay = document.getElementById("doc-lightbox");
  if (overlay) return overlay;

  overlay = document.createElement("div");
  overlay.id = "doc-lightbox";
  overlay.className = "doc-lightbox hidden";
  overlay.setAttribute("role", "dialog");
  overlay.setAttribute("aria-modal", "true");
  overlay.setAttribute("aria-label", "图片预览");
  overlay.innerHTML = `
    <div class="doc-lightbox-inner">
      <button type="button" class="doc-lightbox-close" aria-label="关闭预览">×</button>
      <img src="" alt="" />
      <p class="doc-lightbox-caption"></p>
    </div>
  `;
  document.body.appendChild(overlay);

  const close = () => {
    overlay.classList.add("hidden");
    const img = overlay.querySelector("img");
    if (img) img.src = "";
  };

  overlay.addEventListener("click", (e) => {
    if (e.target === overlay || e.target.closest(".doc-lightbox-close")) {
      close();
    }
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !overlay.classList.contains("hidden")) {
      close();
    }
  });

  return overlay;
}

function openLightbox(src, alt) {
  const overlay = ensureLightbox();
  const img = overlay.querySelector("img");
  const cap = overlay.querySelector(".doc-lightbox-caption");
  if (img) {
    img.src = src;
    img.alt = alt || "图片预览";
  }
  if (cap) {
    cap.textContent = alt || "";
  }
  overlay.classList.remove("hidden");
}

function resolveBundleAsset(src, contentFile) {
  if (!src) return "";
  if (/^(https?:|data:|\/)/i.test(src) || !contentFile) return src;
  const lastSlash = contentFile.lastIndexOf("/");
  if (lastSlash === -1) return src;
  const baseDir = contentFile.slice(0, lastSlash + 1);
  const cleanSrc = src.replace(/^\.\//, "");
  return `${baseDir}${cleanSrc}`;
}

function renderBlocksHtml(blocks, contentFile = "") {
  return blocks
    .map((b) => {
      if (b.type === "h3") {
        const idAttr = b.id ? ` id="${escapeHtml(b.id)}"` : "";
        return `<h3${idAttr}>${escapeHtml(b.text)}</h3>`;
      }
      if (b.type === "h4") {
        const idAttr = b.id ? ` id="${escapeHtml(b.id)}"` : "";
        return `<h4${idAttr}>${escapeHtml(b.text)}</h4>`;
      }
      if (b.type === "p") {
        return `<p>${renderRichText(b.text)}</p>`;
      }
      if (b.type === "ul" && Array.isArray(b.items)) {
        return `<ul>${b.items.map((item) => `<li>${renderRichText(item)}</li>`).join("")}</ul>`;
      }
      if (b.type === "table") {
        const headers = Array.isArray(b.headers) ? b.headers : [];
        const rows = Array.isArray(b.rows) ? b.rows : [];
        const thead = headers.length
          ? `<thead><tr>${headers.map((h) => `<th>${renderRichText(h)}</th>`).join("")}</tr></thead>`
          : "";
        const tbody = rows.length
          ? `<tbody>${rows
              .map(
                (r) =>
                  `<tr>${r.map((cell) => `<td>${renderRichText(cell)}</td>`).join("")}</tr>`
              )
              .join("")}</tbody>`
          : "";
        return `<div class="doc-table-wrap"><table class="doc-table">${thead}${tbody}</table></div>`;
      }
      if (b.type === "image" && b.src) {
        const alt = b.alt || "文章配图";
        const resolvedSrc = resolveBundleAsset(b.src, contentFile);
        return `
          <figure class="doc-figure">
            <img src="${escapeHtml(resolvedSrc)}" alt="${escapeHtml(alt)}" loading="lazy" decoding="async" data-zoom-src="${escapeHtml(resolvedSrc)}" />
          </figure>
        `;
      }
      return "";
    })
    .join("");
}

function renderSectionsHtml(sections) {
  return sections
    .map((sec) => {
      const parts = [`<h3>${escapeHtml(sec.heading)}</h3>`];
      if (Array.isArray(sec.paragraphs)) {
        sec.paragraphs.forEach((p) => parts.push(`<p>${renderRichText(p)}</p>`));
      }
      if (Array.isArray(sec.bullets)) {
        parts.push(
          `<ul>${sec.bullets.map((b) => `<li>${renderRichText(b)}</li>`).join("")}</ul>`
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
        parts.push(`<div class="tip-box"><strong>提示：</strong>${renderRichText(sec.tip)}</div>`);
      }
      return parts.join("");
    })
    .join("");
}

function renderMetaRow(article) {
  const bits = [];
  if (article.author) bits.push(`<span>作者：${escapeHtml(article.author)}</span>`);
  if (article.publishedAt) bits.push(`<span>发布：${escapeHtml(article.publishedAt)}</span>`);
  if (article.sourceUrl) {
    const label = article.sourceName || "原文链接";
    bits.push(
      `<span>来源：<a class="doc-link" href="${escapeHtml(article.sourceUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(label)}</a></span>`
    );
  }
  return bits.length ? `<div class="doc-meta-row">${bits.join("")}</div>` : "";
}

function renderSourceNotice(article) {
  if (!article.sourceUrl) return "";
  const label = article.sourceName ? `${article.sourceName} 原文` : "原文链接";
  const authorPart = article.author ? `作者：${escapeHtml(article.author)} · ` : "";
  return `
    <div class="doc-source-notice">
      <div><strong>出处声明：</strong>${authorPart}首发于 <a class="doc-link" href="${escapeHtml(article.sourceUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(label)}</a>（${escapeHtml(article.sourceUrl)}）。</div>
      <div>本文仅用于个人学习归档，版权归原作者及原平台所有。</div>
    </div>
  `;
}

async function renderTutorialContent(tutorial, onCopy) {
  const contentEl = document.getElementById("tutorials-content");
  if (!contentEl || !tutorial) return;

  const myToken = ++renderToken;
  let article = tutorial;

  if (tutorial.contentFile) {
    if (articleCache.has(tutorial.id)) {
      article = { ...tutorial, ...articleCache.get(tutorial.id) };
    } else {
      contentEl.innerHTML = `<div class="empty-state">正在加载文章内容...</div>`;
      try {
        const loaded = await fetchJsonWithTimeout(tutorial.contentFile, 8000);
        articleCache.set(tutorial.id, loaded);
        if (myToken !== renderToken) return;
        article = { ...tutorial, ...loaded };
      } catch (err) {
        if (myToken !== renderToken) return;
        const extraHint =
          tutorial.id === "contextlure"
            ? `，或前往 <a class="doc-link" href="https://note.cqcet.vip/articles/contextlure/index.html" target="_blank" rel="noopener noreferrer">NoteBook 阅读完整版</a>`
            : "";
        contentEl.innerHTML = `<div class="empty-state">加载文章失败：${escapeHtml(err.message)}。请刷新页面重试${extraHint}。</div>`;
        return;
      }
    }
  }

  if (myToken !== renderToken) return;

  const bodyHtml = Array.isArray(article.blocks)
    ? renderBlocksHtml(article.blocks, article.contentFile || "")
    : Array.isArray(article.sections)
      ? renderSectionsHtml(article.sections)
      : "";

  contentEl.innerHTML = `
    <div class="docs-article">
      <div class="docs-article-head">
        <span class="badge badge-info">${escapeHtml(article.category || "教程")} · ${escapeHtml(article.tag)} · ${escapeHtml(article.readTime)}</span>
        <h2>${escapeHtml(article.title)}</h2>
        ${renderMetaRow(article)}
        <p class="docs-article-summary">${escapeHtml(article.summary)}</p>
      </div>
      ${bodyHtml}
      ${renderSourceNotice(article)}
    </div>
  `;

  contentEl.querySelectorAll(".doc-code-copy").forEach((btn) => {
    btn.addEventListener("click", () => {
      const codeEl = btn.parentElement?.querySelector("code");
      if (codeEl && onCopy) onCopy(codeEl.textContent || "");
    });
  });

  contentEl.querySelectorAll(".doc-figure img").forEach((img) => {
    img.addEventListener("click", () => {
      openLightbox(img.dataset.zoomSrc || img.src, img.alt || "");
    });
  });
}

function updateSidebarActiveState() {
  const sidebar = document.getElementById("tutorials-sidebar");
  if (!sidebar) return;

  sidebar.querySelectorAll(".docs-nav-btn").forEach((b) => {
    const isActive = b.dataset.tutorialId === activeTutorialId;
    b.classList.toggle("active", isActive);
  });
}

export function selectTutorialById(id, { syncHash = false } = {}) {
  if (!tutorialsData.length) return;
  const found = tutorialsData.find((t) => t.id === id);
  if (!found) return;
  if (found.id === activeTutorialId && !syncHash) return;

  activeTutorialId = found.id;
  updateSidebarActiveState();
  renderTutorialContent(found, copyCallback);

  if (syncHash) {
    const targetHash = `#/tutorials/${found.id}`;
    if (window.location.hash !== targetHash) {
      history.replaceState(null, "", targetHash);
    }
    if (window.scrollY > 180) {
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  }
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
      selectTutorialById(id, { syncHash: true });
    });
  });
}

export async function initTutorials(onCopy, initialId = "") {
  copyCallback = onCopy;
  const sidebar = document.getElementById("tutorials-sidebar");
  const content = document.getElementById("tutorials-content");
  if (!sidebar || !content) return;

  try {
    tutorialsData = await fetchJsonWithTimeout("./data/tutorials.json?v=20261225g", 5000);
    if (!tutorialsData.length) {
      content.innerHTML = `<div class="empty-state">暂无教程内容</div>`;
      return;
    }
    const defaultItem =
      (initialId && tutorialsData.find((t) => t.id === initialId)) ||
      tutorialsData.find((t) => t.id === "site-intro") ||
      tutorialsData[0];
    activeTutorialId = defaultItem.id;
    collapsedCategories.clear();
    tutorialsData.forEach((item) => {
      collapsedCategories.add(item.category || "其他");
    });
    renderSidebar(onCopy);
    renderTutorialContent(defaultItem, onCopy);
  } catch (err) {
    content.innerHTML = `<div class="empty-state">加载教程失败：${escapeHtml(err.message)}</div>`;
  }
}
