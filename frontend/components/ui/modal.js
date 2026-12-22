/* Reusable HostGuard UI Modal Component
 * Usage:
 *   HostGuardModal.open({
 *     title: "Listening Ports",
 *     subtitle: "Google Chrome · chrome.exe",
 *     content: myDomNodeOrHtmlString, // Node, string, or () => Node|string
 *     footer: optionalDomNodeOrHtmlString,
 *     size: "sm" | "md" | "lg",
 *     onClose: () => {},
 *   });
 *   HostGuardModal.close();
 */
(() => {
  "use strict";

  let activeBackdrop = null;
  let activeOnClose = null;
  let lastFocusedEl = null;

  function appendSlot(container, value) {
    const resolved = typeof value === "function" ? value() : value;
    if (resolved == null) return;
    if (resolved instanceof Node) {
      container.appendChild(resolved);
    } else {
      container.innerHTML = String(resolved);
    }
  }

  function handleKeyDown(ev) {
    if (ev.key === "Escape" && activeBackdrop) {
      ev.preventDefault();
      close();
    }
  }

  function close() {
    if (!activeBackdrop) return;
    const backdrop = activeBackdrop;
    const cb = activeOnClose;
    activeBackdrop = null;
    activeOnClose = null;

    backdrop.remove();
    document.body.classList.remove("hg-modal-open");
    document.removeEventListener("keydown", handleKeyDown);

    if (lastFocusedEl && typeof lastFocusedEl.focus === "function") {
      try {
        lastFocusedEl.focus();
      } catch {
        // ignore detached node focus errors
      }
    }
    lastFocusedEl = null;
    if (typeof cb === "function") cb();
  }

  function open(options = {}) {
    if (activeBackdrop) close();

    const {
      title = "Details",
      subtitle = "",
      content = "",
      footer = null,
      size = "md",
      closeOnBackdrop = true,
      onClose = null,
    } = options;

    lastFocusedEl = document.activeElement;
    activeOnClose = onClose;

    const backdrop = document.createElement("div");
    backdrop.className = "hg-modal-backdrop";
    backdrop.setAttribute("role", "dialog");
    backdrop.setAttribute("aria-modal", "true");

    const dialog = document.createElement("div");
    const sizeCls = ["sm", "md", "lg"].includes(size) ? `size-${size}` : "size-md";
    dialog.className = `hg-modal-dialog ${sizeCls}`;

    const header = document.createElement("div");
    header.className = "hg-modal-header";

    const titleWrap = document.createElement("div");
    titleWrap.className = "hg-modal-title-wrap";

    const heading = document.createElement("h3");
    heading.className = "hg-modal-title";
    heading.textContent = String(title);
    titleWrap.appendChild(heading);

    if (subtitle) {
      const sub = document.createElement("p");
      sub.className = "hg-modal-subtitle";
      sub.textContent = String(subtitle);
      titleWrap.appendChild(sub);
    }

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "hg-modal-close";
    closeBtn.setAttribute("aria-label", "Close modal");
    closeBtn.innerHTML = "&times;";
    closeBtn.addEventListener("click", close);

    header.appendChild(titleWrap);
    header.appendChild(closeBtn);

    const body = document.createElement("div");
    body.className = "hg-modal-body";
    appendSlot(body, content);

    dialog.appendChild(header);
    dialog.appendChild(body);

    if (footer != null) {
      const footerEl = document.createElement("div");
      footerEl.className = "hg-modal-footer";
      appendSlot(footerEl, footer);
      dialog.appendChild(footerEl);
    }

    backdrop.appendChild(dialog);

    if (closeOnBackdrop) {
      backdrop.addEventListener("click", (ev) => {
        if (ev.target === backdrop) close();
      });
    }

    activeBackdrop = backdrop;
    document.body.classList.add("hg-modal-open");
    document.body.appendChild(backdrop);
    document.addEventListener("keydown", handleKeyDown);
    closeBtn.focus();

    return { close, body, dialog };
  }

  window.HostGuardModal = { open, close };
})();
