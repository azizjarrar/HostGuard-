(() => {
  "use strict";

  const STORAGE_KEY = "hostguard-theme";
  const SUN_ICON =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<circle cx="12" cy="12" r="4"/>' +
    '<path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/>' +
    "</svg>";
  const MOON_ICON =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>' +
    "</svg>";

  function normalize(value) {
    return value === "light" ? "light" : "dark";
  }

  function getSavedTheme() {
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved === "light" || saved === "dark") return saved;
    } catch {
      // ignore storage access errors
    }
    return "dark";
  }

  function applyTheme(theme) {
    const mode = normalize(theme);
    document.documentElement.setAttribute("data-theme", mode);
    document.documentElement.style.colorScheme = mode;
    updateButtons(mode);
    return mode;
  }

  function setTheme(theme) {
    const mode = applyTheme(theme);
    try {
      window.localStorage.setItem(STORAGE_KEY, mode);
    } catch {
      // ignore storage access errors
    }
    return mode;
  }

  function toggleTheme() {
    const current = normalize(document.documentElement.getAttribute("data-theme"));
    return setTheme(current === "dark" ? "light" : "dark");
  }

  function updateButtons(mode) {
    const buttons = document.querySelectorAll("[data-theme-toggle]");
    buttons.forEach((btn) => {
      const isDark = mode === "dark";
      const label = isDark ? "Light" : "Dark";
      btn.setAttribute("aria-pressed", String(!isDark));
      btn.setAttribute("aria-label", isDark ? "Switch to light mode" : "Switch to dark mode");
      btn.title = isDark ? "Switch to light mode" : "Switch to dark mode";
      btn.innerHTML = `${isDark ? SUN_ICON : MOON_ICON}<span>${label}</span>`;
    });
  }

  function bindAll(root = document) {
    const mode = normalize(document.documentElement.getAttribute("data-theme"));
    root.querySelectorAll("[data-theme-toggle]").forEach((btn) => {
      if (btn.dataset.themeBound === "1") return;
      btn.dataset.themeBound = "1";
      btn.addEventListener("click", toggleTheme);
    });
    updateButtons(mode);
  }

  // Apply immediately in <head> to prevent theme flash on load
  applyTheme(getSavedTheme());

  window.addEventListener("DOMContentLoaded", () => bindAll(document));
  window.addEventListener("storage", (ev) => {
    if (ev.key === STORAGE_KEY) applyTheme(ev.newValue);
  });

  window.HostGuardTheme = {
    get: () => normalize(document.documentElement.getAttribute("data-theme")),
    set: setTheme,
    toggle: toggleTheme,
    bindAll,
  };
})();
