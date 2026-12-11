import { DEFAULT_CONFIG } from "./config.js";

const THEME_STORAGE_KEY = "theme_mode";

export function resolveThemeByTime(date = new Date()) {
  const hour = date.getHours();
  return hour >= DEFAULT_CONFIG.DAY_START_HOUR && hour < DEFAULT_CONFIG.NIGHT_START_HOUR
    ? "light"
    : "dark";
}

export function getStoredThemeMode() {
  try {
    const val = localStorage.getItem(THEME_STORAGE_KEY);
    if (val === "auto" || val === "light" || val === "dark") return val;
  } catch {
    // Ignore storage access failure
  }
  return "auto";
}

function applyTheme(mode) {
  const resolved = mode === "auto" ? resolveThemeByTime(new Date()) : mode;
  document.documentElement.dataset.theme = resolved;
  document.documentElement.dataset.themeMode = mode;

  document.querySelectorAll(".theme-opt").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.mode === mode);
  });
}

export function initThemeController() {
  let currentMode = getStoredThemeMode();
  applyTheme(currentMode);

  document.querySelectorAll(".theme-opt").forEach((btn) => {
    btn.addEventListener("click", () => {
      const next = btn.dataset.mode;
      if (!next) return;
      currentMode = next;
      try {
        localStorage.setItem(THEME_STORAGE_KEY, next);
      } catch {
        // Ignore
      }
      applyTheme(currentMode);
    });
  });

  // Periodically check browser local time when in auto mode
  setInterval(() => {
    applyTheme(currentMode);
  }, 60 * 1000);
}
