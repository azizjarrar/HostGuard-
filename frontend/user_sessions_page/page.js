(() => {
  "use strict";
  const H = window.HostGuardModulePage;

  const FLAG_META = {
    locked_out: { label: "Locked out", cls: "badge-alert" },
    no_password_required: { label: "No password required", cls: "badge-alert" },
    password_expired: { label: "Password expired", cls: "badge-alert" },
    password_never_expires: { label: "Password never expires", cls: "badge-warn" },
    never_logged_on: { label: "Never logged on", cls: "badge-muted" },
    disabled_admin: { label: "Disabled admin", cls: "badge-info" },
  };

  function renderFlagBadge(flag) {
    const info = FLAG_META[flag] || { label: String(flag).replace(/_/g, " "), cls: "badge-warn" };
    return `<span class="badge ${info.cls}">${H.esc(info.label)}</span>`;
  }

  function formatPolicyDate(val) {
    if (!val) return "—";
    if (String(val).toLowerCase() === "never") return "Never expires";
    return H.formatDateTime(val);
  }

  H.init({
    slug: "user_sessions_page",
    render(root, data) {
      const sessions = Array.isArray(data.active_sessions) ? data.active_sessions : [];
      const privUsers = Array.isArray(data.privileged_users) ? data.privileged_users : [];
      const enabledPriv = privUsers.filter((u) => u.enabled !== false).length;
      const remoteSessions = sessions.filter((s) => {
        const src = String(s.source_host || "").toLowerCase();
        return src && src !== "local" && src !== "-" && src !== "localhost" && src !== "127.0.0.1";
      }).length;

      const flaggedAccounts = privUsers.filter((u) => Array.isArray(u.hygiene_flags) && u.hygiene_flags.length > 0);
      const hygieneCount = data.accounts_with_hygiene_flags ?? flaggedAccounts.length;
      const flagCounts = data.hygiene_flag_counts && typeof data.hygiene_flag_counts === "object"
        ? data.hygiene_flag_counts
        : {};
      const flagEntries = Object.entries(flagCounts);

      const hygieneBanner = flagEntries.length ? `
        <div class="note-card note-alert mb-md">
          <strong>Account Hygiene Flags Detected (${hygieneCount} account${hygieneCount === 1 ? "" : "s"})</strong>
          <div class="inline-tags mt-xs">
            ${flagEntries.map(([flag, count]) => {
              const info = FLAG_META[flag] || { label: String(flag).replace(/_/g, " "), cls: "badge-warn" };
              return `<span class="badge ${info.cls}">${H.esc(info.label)} (${H.esc(count)})</span>`;
            }).join("")}
          </div>
        </div>` : "";

      root.innerHTML = `
        <section class="kpi-grid">
          <div class="kpi-card">
            <span class="kpi-label mono">ACTIVE SESSIONS</span>
            <div class="kpi-value val-ok">${data.total_active_sessions ?? sessions.length}</div>
            <span class="kpi-sub">${remoteSessions} remote · ${sessions.length - remoteSessions} local</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">PRIVILEGED ACCOUNTS</span>
            <div class="kpi-value">${data.total_privileged_or_local_users ?? privUsers.length}</div>
            <span class="kpi-sub">${enabledPriv} enabled admin/sudo user(s)</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">HYGIENE WARNINGS</span>
            <div class="kpi-value ${hygieneCount ? "val-warn" : "val-ok"}">${hygieneCount}</div>
            <span class="kpi-sub">${hygieneCount ? "Account(s) with security flags" : "No hygiene flags"}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">LAST CHECK</span>
            <div class="kpi-value kpi-value-md">${H.esc(H.formatAge(data.generated_at))}</div>
            <span class="kpi-sub">${H.esc(H.formatDateTime(data.generated_at))}</span>
          </div>
        </section>

        ${hygieneBanner}

        <section class="panel">
          <div class="panel-head">
            <h2>Active Login Sessions (${sessions.length})</h2>
            <span class="panel-sub mono">Live interactive and remote sessions</span>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Username</th>
                  <th>Terminal</th>
                  <th>Source Host</th>
                  <th>State</th>
                  <th>Login Time</th>
                </tr>
              </thead>
              <tbody>
                ${sessions.length ? sessions.map((s) => {
                  const isRemote = s.source_host && !["local", "-", "localhost", "127.0.0.1"].includes(String(s.source_host).toLowerCase());
                  return `
                    <tr>
                      <td class="cell-primary mono">${H.esc(s.username || "—")}</td>
                      <td class="mono">${H.esc(s.terminal || "—")}</td>
                      <td>${isRemote ? `<span class="badge badge-warn">${H.esc(s.source_host)}</span>` : `<span class="badge badge-ok">${H.esc(s.source_host || "local")}</span>`}</td>
                      <td><span class="badge badge-info">${H.esc(s.state || "active")}</span></td>
                      <td class="mono">${H.esc(s.login_time || "—")}</td>
                    </tr>
                  `;
                }).join("") : `<tr><td colspan="5" class="cell-empty">No active sessions detected.</td></tr>`}
              </tbody>
            </table>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h2>Privileged &amp; Local Admin Accounts (${privUsers.length})</h2>
            <span class="panel-sub mono">Password expiry, lockouts, last logon, and group privileges</span>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Username</th>
                  <th>Status</th>
                  <th>Groups</th>
                  <th>Last Logon</th>
                  <th>Password Policy</th>
                  <th>Hygiene Flags</th>
                </tr>
              </thead>
              <tbody>
                ${privUsers.length ? privUsers.map((u) => {
                  const groups = Array.isArray(u.groups) ? u.groups : [];
                  const flags = Array.isArray(u.hygiene_flags) ? u.hygiene_flags : [];
                  const statusBadges = [
                    u.enabled === false
                      ? `<span class="badge badge-muted">DISABLED</span>`
                      : `<span class="badge badge-ok">ENABLED</span>`,
                  ];
                  if (u.locked_out === true) statusBadges.push(`<span class="badge badge-alert">LOCKED</span>`);

                  const pwdMeta = [];
                  if (u.password_required === false) pwdMeta.push("No password required");
                  else if (u.password_required === true) pwdMeta.push("Password required");
                  if (u.password_last_set) pwdMeta.push(`Set: ${formatPolicyDate(u.password_last_set)}`);
                  if (u.password_expires) pwdMeta.push(`Expires: ${formatPolicyDate(u.password_expires)}`);
                  else if (u.password_never_expires === true) pwdMeta.push("Expires: Never");

                  return `
                    <tr>
                      <td>
                        <span class="cell-primary mono">${H.esc(u.username || "—")}</span>
                        ${u.shell_or_desc ? `<span class="cell-sub">${H.esc(u.shell_or_desc)}</span>` : ""}
                      </td>
                      <td><div class="inline-tags">${statusBadges.join("")}</div></td>
                      <td><div class="inline-tags">${groups.map((g) => `<span class="badge badge-warn">${H.esc(g)}</span>`).join("") || `<span class="text-dim">—</span>`}</div></td>
                      <td class="mono cell-meta-sm cell-nowrap">${H.esc(u.last_logon ? H.formatDateTime(u.last_logon) : "Never / unknown")}</td>
                      <td class="cell-wrap cell-meta-sm">${pwdMeta.length ? pwdMeta.map((line) => H.esc(line)).join("<br>") : `<span class="text-dim">—</span>`}</td>
                      <td><div class="inline-tags">${flags.length ? flags.map(renderFlagBadge).join("") : `<span class="badge badge-ok">Clean</span>`}</div></td>
                    </tr>
                  `;
                }).join("") : `<tr><td colspan="6" class="cell-empty">No privileged users reported.</td></tr>`}
              </tbody>
            </table>
          </div>
        </section>
      `;
    },
  });
})();
