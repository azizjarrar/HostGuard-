(() => {
  "use strict";
  const H = window.HostGuardModulePage;

  const STARTER_PROMPTS = [
    "What ports are listening on all interfaces and which firewall rules allow them?",
    "Are there any CISA KEV CVEs affecting my services or running software?",
    "Check my CPU, RAM, disk usage, and any resource anomalies.",
    "Show any suspicious processes and privileged account hygiene flags.",
  ];

  async function apiGet(url) {
    const r = await fetch(url, { cache: "no-store" });
    const data = await r.json().catch(() => ({ ok: false, error: `HTTP ${r.status}` }));
    if (!r.ok || !data.ok) throw new Error(data.error || `HTTP ${r.status}`);
    return data;
  }

  async function apiPost(url, body) {
    const r = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await r.json().catch(() => ({ ok: false, error: `HTTP ${r.status}` }));
    if (!r.ok || !data.ok) throw new Error(data.error || `HTTP ${r.status}`);
    return data;
  }

  function openToolsModal(tools) {
    if (!window.HostGuardModal) return;
    const html = (tools || [])
      .map(
        (t) => `
        <div class="tool-spec-card">
          <div class="tool-spec-head">
            <span class="tool-spec-name">${H.esc(t.name)}()</span>
            <span class="badge badge-ok">READ-ONLY</span>
          </div>
          <p class="detail-desc">${H.esc(t.description)}</p>
          <pre class="tool-spec-schema">${H.esc(JSON.stringify(t.parameters, null, 2))}</pre>
        </div>`
      )
      .join("");
    window.HostGuardModal.open({
      title: `HostGuard AI Tool Registry (${tools.length})`,
      subtitle: "Standalone read-only tools under ai_tools/ — zero shell commands or mutations allowed.",
      size: "lg",
      content: html,
    });
  }

  H.init({
    slug: "ai_chat_page",
    async render(root, meta) {
      const tools = Array.isArray(meta.tools) ? meta.tools : [];
      const state = {
        conversations: [],
        activeId: null,
        messages: [],
        sending: false,
        error: "",
      };

      async function loadConversations(preferId = null) {
        const res = await apiGet("/api/chat/conversations");
        state.conversations = res.conversations || [];
        if (preferId && state.conversations.some((c) => c.id === preferId)) {
          state.activeId = preferId;
        } else if (!state.activeId && state.conversations.length) {
          state.activeId = state.conversations[0].id;
        } else if (state.activeId && !state.conversations.some((c) => c.id === state.activeId)) {
          state.activeId = state.conversations.length ? state.conversations[0].id : null;
        }
        if (state.activeId) {
          const msgRes = await apiGet(`/api/chat/messages?conversation_id=${state.activeId}`);
          state.messages = msgRes.messages || [];
        } else {
          state.messages = [];
        }
        draw();
      }

      function drawMessages() {
        if (!state.messages.length) {
          return `
            <div class="chat-empty">
              <h3>Ask about this host</h3>
              <p>Every question uses HostGuard's ${tools.length} read-only tools to pull live snapshots (ports, firewall, CVEs, processes, resources, logs). Only the last ${meta.window_size || 20} messages are kept in model memory.</p>
              <div class="chat-starters">
                ${STARTER_PROMPTS.map((q) => `<button type="button" class="chat-starter-btn" data-starter="${H.esc(q)}">${H.esc(q)}</button>`).join("")}
              </div>
            </div>
          `;
        }

        const rows = state.messages
          .map((m) => {
            const isUser = m.role === "user";
            const tcs = Array.isArray(m.tool_calls) ? m.tool_calls : [];
            const toolsHtml = tcs.length
              ? `
                <details class="chat-tools-details">
                  <summary>Tools called (${tcs.length})</summary>
                  ${tcs
                    .map(
                      (tc) => `
                      <div class="chat-tool-row">
                        <strong>${H.esc(tc.name)}</strong>(${H.esc(JSON.stringify(tc.arguments || {}))})
                        &rarr; ${H.esc(tc.summary || (tc.ok ? "ok" : "error"))}
                      </div>`
                    )
                    .join("")}
                </details>`
              : "";
            const metaParts = [];
            if (m.model) metaParts.push(H.esc(m.model));
            if (m.total_tokens != null) metaParts.push(`${Number(m.total_tokens).toLocaleString()} tok`);
            if (m.duration_ms != null) metaParts.push(`${(Number(m.duration_ms) / 1000).toFixed(1)}s`);
            if (m.trace_id) {
              metaParts.push(`<a href="../ai_telemetry_page/">Trace ${H.esc(String(m.trace_id).slice(0, 8))}</a>`);
            }
            return `
              <div class="chat-msg role-${isUser ? "user" : "assistant"}">
                <span class="chat-msg-role">${isUser ? "You" : "HostGuard Assistant"}</span>
                <div class="chat-bubble">${H.esc(m.content)}</div>
                ${toolsHtml}
                ${metaParts.length ? `<div class="chat-msg-meta">${metaParts.join(" · ")}</div>` : ""}
              </div>
            `;
          })
          .join("");

        const thinking = state.sending
          ? `<div class="chat-msg role-assistant"><span class="chat-msg-role">HostGuard Assistant</span><div class="chat-bubble">Checking HostGuard tools and preparing answer...</div></div>`
          : "";

        return rows + thinking;
      }

      function draw() {
        const activeConv = state.conversations.find((c) => c.id === state.activeId) || null;
        root.innerHTML = `
          <div class="chat-layout">
            <aside class="chat-sidebar">
              <div class="chat-sidebar-head">
                <button type="button" class="chat-new-btn" id="chatNewBtn">+ New Conversation</button>
              </div>
              <div class="chat-conv-list">
                ${state.conversations.length === 0
                  ? `<div class="muted-cell" style="padding:12px;">No saved chats yet. Start typing or click New Conversation.</div>`
                  : state.conversations
                      .map(
                        (c) => `
                        <div class="chat-conv-item ${c.id === state.activeId ? "active" : ""}" data-conv="${c.id}">
                          <div class="chat-conv-meta">
                            <div class="chat-conv-title" title="${H.esc(c.title)}">${H.esc(c.title)}</div>
                            <div class="chat-conv-sub">${c.message_count} msg(s) · ${H.esc(H.formatAge(c.updated_at))}</div>
                          </div>
                          <div class="chat-conv-actions">
                            <button type="button" class="chat-icon-btn" data-rename="${c.id}" title="Rename">✎</button>
                            <button type="button" class="chat-icon-btn danger" data-del="${c.id}" title="Delete">✕</button>
                          </div>
                        </div>`
                      )
                      .join("")}
              </div>
            </aside>

            <section class="chat-main">
              <header class="chat-header">
                <div class="chat-header-left">
                  <h3 class="chat-active-title">${H.esc(activeConv ? activeConv.title : "New Conversation")}</h3>
                </div>
                <div class="chat-header-badges">
                  <span class="badge ${meta.ai_configured ? "badge-ok" : "badge-alert"}">${H.esc(meta.ai_provider || "?")}/${H.esc(meta.ai_model || "?")}</span>
                  <span class="badge badge-muted">Window: last ${meta.window_size || 20} msgs</span>
                  <button type="button" class="chat-tools-btn" id="chatToolsBtn">Tools (${tools.length})</button>
                </div>
              </header>

              <div class="chat-messages" id="chatMessages">${drawMessages()}</div>

              ${state.error ? `<div class="chat-error">${H.esc(state.error)}</div>` : ""}

              <form class="chat-composer" id="chatForm">
                <textarea class="chat-input" id="chatInput" rows="2" placeholder="Ask about open ports, firewall rules, CVEs, processes, disk, or logs... (Enter to send, Shift+Enter for newline)" ${state.sending ? "disabled" : ""}></textarea>
                <button type="submit" class="chat-send-btn" ${state.sending ? "disabled" : ""}>${state.sending ? "Thinking..." : "Send"}</button>
              </form>
            </section>
          </div>
        `;

        const msgsEl = root.querySelector("#chatMessages");
        if (msgsEl) msgsEl.scrollTop = msgsEl.scrollHeight;

        root.querySelector("#chatToolsBtn").addEventListener("click", () => openToolsModal(tools));

        root.querySelector("#chatNewBtn").addEventListener("click", async () => {
          state.error = "";
          try {
            const res = await apiPost("/api/chat/conversations", { title: "New chat" });
            await loadConversations(res.conversation.id);
          } catch (err) {
            state.error = err.message;
            draw();
          }
        });

        root.querySelectorAll("[data-conv]").forEach((item) => {
          item.addEventListener("click", async (ev) => {
            if (ev.target.closest("button")) return;
            state.error = "";
            state.activeId = Number(item.dataset.conv);
            await loadConversations(state.activeId);
          });
        });

        root.querySelectorAll("[data-rename]").forEach((btn) => {
          btn.addEventListener("click", async (ev) => {
            ev.stopPropagation();
            const id = Number(btn.dataset.rename);
            const cur = state.conversations.find((c) => c.id === id);
            const next = prompt("Rename conversation:", cur ? cur.title : "");
            if (!next || !next.trim()) return;
            try {
              await apiPost("/api/chat/rename", { conversation_id: id, title: next.trim() });
              await loadConversations(id);
            } catch (err) {
              state.error = err.message;
              draw();
            }
          });
        });

        root.querySelectorAll("[data-del]").forEach((btn) => {
          btn.addEventListener("click", async (ev) => {
            ev.stopPropagation();
            const id = Number(btn.dataset.del);
            if (!confirm("Delete this conversation and its messages?")) return;
            try {
              await apiPost("/api/chat/delete", { conversation_id: id });
              if (state.activeId === id) state.activeId = null;
              await loadConversations();
            } catch (err) {
              state.error = err.message;
              draw();
            }
          });
        });

        root.querySelectorAll("[data-starter]").forEach((btn) => {
          btn.addEventListener("click", () => sendMessage(btn.dataset.starter));
        });

        const form = root.querySelector("#chatForm");
        const input = root.querySelector("#chatInput");
        input.addEventListener("keydown", (ev) => {
          if (ev.key === "Enter" && !ev.shiftKey) {
            ev.preventDefault();
            sendMessage(input.value);
          }
        });
        form.addEventListener("submit", (ev) => {
          ev.preventDefault();
          sendMessage(input.value);
        });
      }

      async function sendMessage(rawText) {
        const text = String(rawText || "").trim();
        if (!text || state.sending) return;
        state.error = "";
        state.sending = true;
        state.messages = [...state.messages, { role: "user", content: text, tool_calls: [] }];
        draw();

        try {
          const res = await apiPost("/api/chat/send", {
            conversation_id: state.activeId || 0,
            message: text,
          });
          state.sending = false;
          state.activeId = res.conversation.id;
          await loadConversations(res.conversation.id);
        } catch (err) {
          state.sending = false;
          state.error = err.message;
          await loadConversations(state.activeId);
        }
      }

      await loadConversations();
    },
  });
})();
