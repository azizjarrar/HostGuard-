(() => {
  "use strict";
  const H = window.HostGuardModulePage;

  async function postJson(url, body) {
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const payload = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
    if (!resp.ok || !payload.ok) throw new Error(payload.error || `HTTP ${resp.status}`);
    return payload;
  }

  H.init({
    slug: "settings_page",
    render(root, data) {
      let current = Object.assign({}, data.settings || {});
      const catalog = Array.isArray(data.event_catalog) ? data.event_catalog : [];
      const examples = data.payload_examples || {};
      const eventKeys = Object.keys(examples);
      let activeTab = eventKeys[0] || "ai_security_report";
      let banner = "";
      let bannerType = "";
      let busy = false;

      function draw() {
        const events = current.webhook_events || {};
        const sampleJson = JSON.stringify(examples[activeTab] || {}, null, 2);
        const hname = current.webhook_secret_header_name || "X-HostGuard-Token";

        root.innerHTML = `
          <div class="settings-grid">
            <section class="panel">
              <div class="panel-title">Webhook Delivery Configuration</div>
              <form class="settings-form" id="settingsForm">
                <label class="settings-toggle-row">
                  <input type="checkbox" id="whEnabled" ${current.webhook_enabled ? "checked" : ""} />
                  <span><strong>Enable outbound webhooks</strong> (POST JSON automatically)</span>
                </label>

                <div class="settings-field">
                  <label class="settings-label" for="whUrl">Webhook URL (http:// or https://)</label>
                  <input type="url" id="whUrl" class="settings-input" placeholder="https://hooks.example.com/hostguard" value="${H.esc(current.webhook_url || "")}" />
                  <span class="settings-hint">Stored locally in <code>data/settings.json</code> (gitignored).</span>
                </div>

                <div class="settings-field">
                  <div class="settings-events-head">
                    <span class="settings-label">Modules &amp; Events to Send (${Object.values(events).filter(Boolean).length}/${catalog.length} selected)</span>
                    <div class="settings-events-btns">
                      <button type="button" class="settings-mini-link" id="evSelectAll">Select all</button>
                      <button type="button" class="settings-mini-link" id="evClearAll">Clear all</button>
                    </div>
                  </div>
                  <div class="settings-events-grid">
                    ${catalog
                      .map(
                        (item) => `
                        <label class="settings-ev-item" title="${H.esc(item.source || "")}">
                          <input type="checkbox" data-ev-key="${H.esc(item.key)}" ${events[item.key] ? "checked" : ""} />
                          <span class="settings-ev-meta">
                            <span>${H.esc(item.label)}</span>
                            <span class="settings-ev-key">${H.esc(item.key)}</span>
                          </span>
                        </label>`
                      )
                      .join("")}
                  </div>
                </div>

                <div class="settings-field">
                  <label class="settings-label" for="whMinRisk">Minimum AI Risk Level</label>
                  <select id="whMinRisk" class="filter-select">
                    ${["LOW", "MEDIUM", "HIGH", "CRITICAL"]
                      .map((r) => `<option value="${r}" ${(current.webhook_min_risk || "MEDIUM") === r ? "selected" : ""}>${r}</option>`)
                      .join("")}
                  </select>
                </div>

                <div class="settings-row-2">
                  <div class="settings-field">
                    <label class="settings-label" for="whHeaderName">Optional Secret Header Name</label>
                    <input type="text" id="whHeaderName" class="settings-input" value="${H.esc(hname)}" placeholder="X-HostGuard-Token" />
                  </div>
                  <div class="settings-field">
                    <label class="settings-label" for="whHeaderValue">Secret Header Value</label>
                    <input type="password" id="whHeaderValue" class="settings-input" placeholder="${current.has_secret_header ? "Saved (leave blank to keep)" : "Optional token"}" autocomplete="new-password" />
                  </div>
                </div>

                ${current.has_secret_header ? `
                  <label class="settings-toggle-row">
                    <input type="checkbox" id="whClearSecret" />
                    <span class="settings-hint">Clear saved secret header value on save</span>
                  </label>` : ""}

                <div class="settings-actions">
                  <button type="submit" class="settings-btn-primary" ${busy ? "disabled" : ""}>Save Settings</button>
                  <button type="button" class="settings-btn-secondary" id="whTestBtn" ${busy ? "disabled" : ""}>Send Test Webhook</button>
                </div>

                ${banner ? `<div class="settings-banner ${H.esc(bannerType)}">${H.esc(banner)}</div>` : ""}
              </form>
            </section>

            <section class="panel">
              <div class="panel-title">Webhook Payload Format (hostguard.webhook/v1)</div>
              <div class="payload-tabs">
                ${eventKeys
                  .map(
                    (k) => `<button type="button" class="payload-tab ${k === activeTab ? "active" : ""}" data-tab="${H.esc(k)}">${H.esc(k)}</button>`
                  )
                  .join("")}
                <button type="button" class="settings-btn-secondary" id="copyPayloadBtn" style="margin-left:auto;padding:5px 10px;font-size:var(--fs-xs);">Copy JSON</button>
              </div>
              <pre class="payload-pre" id="payloadPre">${H.esc(sampleJson)}</pre>
              <div class="headers-box">
                <div><strong>HTTP Method:</strong> <code>POST</code></div>
                <div><strong>Content-Type:</strong> <code>application/json</code></div>
                <div><strong>User-Agent:</strong> <code>HostGuard-Webhook/0.1</code></div>
                <div><strong>X-HostGuard-Event:</strong> <code>${H.esc(activeTab)}</code></div>
                <div><strong>${H.esc(hname)}:</strong> <code>&lt;your optional secret&gt;</code></div>
              </div>
            </section>
          </div>
        `;

        root.querySelectorAll("[data-tab]").forEach((btn) => {
          btn.addEventListener("click", () => {
            activeTab = btn.dataset.tab;
            draw();
          });
        });

        root.querySelector("#copyPayloadBtn").addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(sampleJson);
            banner = `Copied "${activeTab}" JSON payload example to clipboard.`;
            bannerType = "ok";
            draw();
          } catch {
            banner = "Could not copy automatically — select the JSON manually.";
            bannerType = "error";
            draw();
          }
        });

        root.querySelector("#evSelectAll").addEventListener("click", () => {
          current.webhook_events = Object.fromEntries(catalog.map((i) => [i.key, true]));
          draw();
        });
        root.querySelector("#evClearAll").addEventListener("click", () => {
          current.webhook_events = Object.fromEntries(catalog.map((i) => [i.key, false]));
          draw();
        });

        function readFormValues() {
          const clearEl = root.querySelector("#whClearSecret");
          const evMap = {};
          root.querySelectorAll("[data-ev-key]").forEach((cb) => {
            evMap[cb.dataset.evKey] = cb.checked;
          });
          return {
            webhook_enabled: root.querySelector("#whEnabled").checked,
            webhook_url: root.querySelector("#whUrl").value.trim(),
            webhook_events: evMap,
            webhook_min_risk: root.querySelector("#whMinRisk").value,
            webhook_secret_header_name: root.querySelector("#whHeaderName").value.trim(),
            webhook_secret_header_value: root.querySelector("#whHeaderValue").value,
            clear_secret_header: Boolean(clearEl && clearEl.checked),
          };
        }

        root.querySelector("#settingsForm").addEventListener("submit", async (ev) => {
          ev.preventDefault();
          busy = true;
          banner = "";
          const vals = readFormValues();
          draw();
          try {
            const res = await postJson("/api/settings/save", vals);
            current = res.settings || current;
            banner = "Settings saved locally to data/settings.json.";
            bannerType = "ok";
          } catch (err) {
            banner = `Save failed: ${err.message}`;
            bannerType = "error";
          }
          busy = false;
          draw();
        });

        root.querySelector("#whTestBtn").addEventListener("click", async () => {
          const vals = readFormValues();
          busy = true;
          banner = "Sending test webhook event...";
          bannerType = "";
          draw();
          try {
            const res = await postJson("/api/settings/test-webhook", {
              webhook_url: vals.webhook_url,
              webhook_secret_header_name: vals.webhook_secret_header_name,
              webhook_secret_header_value: vals.webhook_secret_header_value,
            });
            const d = res.delivery || {};
            if (d.sent) {
              banner = `Test webhook delivered! HTTP ${d.status_code} in ${d.duration_ms} ms.`;
              bannerType = "ok";
            } else {
              banner = `Test webhook failed: ${d.error || `HTTP ${d.status_code}`}`;
              bannerType = "error";
            }
          } catch (err) {
            banner = `Test failed: ${err.message}`;
            bannerType = "error";
          }
          busy = false;
          draw();
        });
      }

      draw();
    },
  });
})();
