(() => {
  "use strict";
  const H = window.HostGuardModulePage;

  function scoreTone(score) {
    const n = Number(score) || 0;
    if (n >= 80) return "";
    if (n >= 60) return "warn";
    return "alert";
  }

  function scoreBadge(score) {
    const n = Number(score) || 0;
    const cls = n >= 80 ? "badge-ok" : n >= 60 ? "badge-warn" : "badge-alert";
    return `<span class="badge ${cls}">${n.toFixed(1)} / 100</span>`;
  }

  function renderRunDetailsHtml(run) {
    const m = run.metrics || {};
    const results = Array.isArray(run.results) ? run.results : [];
    const tone = scoreTone(m.overall_score);

    const qCards = results
      .map((r) => {
        const retDocs = Array.isArray(r.retrieved_docs) ? r.retrieved_docs : [];
        const expSet = new Set(r.expected_doc_ids || []);
        const hits = Array.isArray(r.keyword_hits) ? r.keyword_hits : [];
        const misses = Array.isArray(r.keyword_misses) ? r.keyword_misses : [];
        const hall = Array.isArray(r.hallucinated_citations) ? r.hallucinated_citations : [];
        const cited = Array.isArray(r.valid_citations) ? r.valid_citations : [];
        return `
          <div class="rag-q-card">
            <div class="rag-q-head">
              <h4 class="rag-q-title">${H.esc(r.id)}: ${H.esc(r.query)}</h4>
              ${scoreBadge(r.score)}
            </div>
            <div class="rag-answer-box">${H.esc(r.answer || "")}</div>
            <div class="rag-pill-row">
              <span class="rag-doc-chip">Recall: ${Number(r.retrieval_recall || 0).toFixed(0)}%</span>
              <span class="rag-doc-chip">MRR: ${Number(r.mrr || 0).toFixed(2)}</span>
              <span class="rag-doc-chip">Keywords: ${Number(r.keyword_accuracy || 0).toFixed(0)}%</span>
              <span class="rag-doc-chip">Citations: ${Number(r.citation_accuracy || 0).toFixed(0)}%</span>
              <span class="rag-doc-chip">${Number(r.duration_ms || 0).toFixed(0)} ms</span>
              ${r.total_tokens != null ? `<span class="rag-doc-chip">${r.total_tokens} tok</span>` : ""}
            </div>
            <div class="rag-pill-row">
              <span class="trace-meta-label">Retrieved:</span>
              ${retDocs
                .map((d) => {
                  const isExp = expSet.has(d.id);
                  return `<span class="rag-doc-chip ${isExp ? "hit" : ""}" title="${H.esc(d.title)}">${H.esc(d.id)} (${Number(d.score || 0).toFixed(2)})</span>`;
                })
                .join("") || `<span class="rag-doc-chip miss">none</span>`}
            </div>
            ${cited.length || hall.length ? `
              <div class="rag-pill-row">
                <span class="trace-meta-label">Citations:</span>
                ${cited.map((c) => `<span class="rag-doc-chip hit">✓ ${H.esc(c)}</span>`).join("")}
                ${hall.map((c) => `<span class="rag-doc-chip miss">✗ ${H.esc(c)} (hallucinated)</span>`).join("")}
              </div>` : ""}
            ${hits.length || misses.length ? `
              <div class="rag-pill-row">
                <span class="trace-meta-label">Keywords:</span>
                ${hits.map((k) => `<span class="rag-doc-chip hit">✓ ${H.esc(k)}</span>`).join("")}
                ${misses.map((k) => `<span class="rag-doc-chip miss">✗ ${H.esc(k)}</span>`).join("")}
              </div>` : ""}
          </div>
        `;
      })
      .join("");

    return `
      <div class="rag-metrics-strip">
        <div class="rag-metric-box">
          <span class="rag-metric-label">Overall Score</span>
          <span class="rag-metric-val">${Number(m.overall_score || 0).toFixed(1)} / 100</span>
          <div class="rag-score-bar-wrap">
            <div class="rag-score-track"><div class="rag-score-fill ${tone}" style="width:${Math.min(100, Math.max(0, Number(m.overall_score || 0)))}%"></div></div>
          </div>
        </div>
        <div class="rag-metric-box">
          <span class="rag-metric-label">Retrieval Recall</span>
          <span class="rag-metric-val">${Number(m.retrieval_recall || 0).toFixed(1)}%</span>
        </div>
        <div class="rag-metric-box">
          <span class="rag-metric-label">Keyword Accuracy</span>
          <span class="rag-metric-val">${Number(m.keyword_accuracy || 0).toFixed(1)}%</span>
        </div>
        <div class="rag-metric-box">
          <span class="rag-metric-label">Citation Grounding</span>
          <span class="rag-metric-val">${Number(m.citation_accuracy || 0).toFixed(1)}%</span>
        </div>
        <div class="rag-metric-box">
          <span class="rag-metric-label">Latency / Tokens</span>
          <span class="rag-metric-val">${(Number(run.duration_ms || 0) / 1000).toFixed(2)}s</span>
          <span class="kpi-sub">${Number(m.total_tokens || 0).toLocaleString()} tok</span>
        </div>
      </div>
      <div class="otel-note">
        <span>
          Dataset: <strong>${H.esc(run.dataset_name)}</strong> · Mode: <code>${H.esc(run.mode)}</code> ·
          Model: <code>${H.esc(run.provider)}/${H.esc(run.model)}</code> · Top-K: <code>${run.top_k}</code>
        </span>
        ${run.trace_id ? `<a class="rag-mini-btn" href="../ai_telemetry_page/">Trace ${H.esc(String(run.trace_id).slice(0, 8))} &rarr;</a>` : ""}
      </div>
      ${qCards}
    `;
  }

  function openDatasetPreview(ds) {
    if (!window.HostGuardModal) return;
    const docsHtml = (ds.documents || [])
      .map(
        (d) => `
        <div class="rag-q-card">
          <div class="rag-q-head">
            <h4 class="rag-q-title">[${H.esc(d.id)}] ${H.esc(d.title)}</h4>
            <div class="rag-pill-row">${(d.tags || []).map((t) => `<span class="rag-doc-chip">${H.esc(t)}</span>`).join("")}</div>
          </div>
          <p class="detail-desc">${H.esc(d.content)}</p>
        </div>`
      )
      .join("");
    const qsHtml = (ds.questions || [])
      .map(
        (q) => `
        <div class="rag-q-card">
          <h4 class="rag-q-title">${H.esc(q.id)}: ${H.esc(q.query)}</h4>
          <div class="rag-pill-row">
            ${(q.expected_doc_ids || []).map((id) => `<span class="rag-doc-chip hit">doc: ${H.esc(id)}</span>`).join("")}
            ${(q.expected_keywords || []).map((kw) => `<span class="rag-doc-chip">kw: ${H.esc(kw)}</span>`).join("")}
          </div>
        </div>`
      )
      .join("");

    window.HostGuardModal.open({
      title: ds.name,
      subtitle: `${ds.source.toUpperCase()} · ${ds.document_count} doc(s) · ${ds.question_count} question(s) · id=${ds.id}`,
      size: "lg",
      content: `<div class="panel-title">Documents</div>${docsHtml}<div class="panel-title mt-md">Evaluation Questions</div>${qsHtml}`,
    });
  }

  function openFormatModal(template) {
    if (!window.HostGuardModal) return;
    const pretty = JSON.stringify(template, null, 2);
    window.HostGuardModal.open({
      title: "Predefined RAG Dataset Format (JSON)",
      subtitle: "hostguard.rag.dataset/v1 — upload up to 500 KB (max 200 docs, 100 questions)",
      size: "lg",
      content: `
        <p class="detail-desc">Every custom dataset must define a unique <code>id</code>, <code>name</code>, non-empty <code>documents[]</code> array, and non-empty <code>questions[]</code> array whose <code>expected_doc_ids</code> match document IDs in the file.</p>
        <pre class="rag-pre">${H.esc(pretty)}</pre>
      `,
    });
  }

  function downloadTemplate(template) {
    const blob = new Blob([JSON.stringify(template, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "hostguard_rag_dataset_template.json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function postJson(url, body) {
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const payload = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
    if (!resp.ok || !payload.ok) {
      throw new Error(payload.error || `Request failed (${resp.status})`);
    }
    return payload;
  }

  function renderLab(root, data, state) {
    const datasets = Array.isArray(data.datasets) ? data.datasets : [];
    const runs = Array.isArray(data.runs) ? data.runs : [];
    if (!state.selectedId && datasets.length) state.selectedId = datasets[0].id;
    if (state.selectedId && !datasets.some((d) => d.id === state.selectedId) && datasets.length) {
      state.selectedId = datasets[0].id;
    }

    const latestRun = runs[0] || null;

    root.innerHTML = `
      <section class="kpi-grid">
        <div class="kpi-card">
          <span class="kpi-label mono">DATASETS</span>
          <div class="kpi-value">${datasets.length}</div>
          <span class="kpi-sub">${data.builtin_count || 3} built-in · ${data.custom_count || 0} custom</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label mono">TOTAL RUNS</span>
          <div class="kpi-value">${Number(data.total_runs || runs.length)}</div>
          <span class="kpi-sub">AI: ${data.ai_configured ? `${H.esc(data.ai_provider)}/${H.esc(data.ai_model)}` : "Not configured"}</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label mono">BEST SCORE</span>
          <div class="kpi-value ${data.best_score >= 80 ? "val-ok" : data.best_score != null ? "val-warn" : ""}">${data.best_score != null ? `${data.best_score}` : "—"}</div>
          <span class="kpi-sub">Out of 100 (judge weighted)</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label mono">AVG RECALL@K</span>
          <div class="kpi-value kpi-value-md">${data.avg_recall != null ? `${data.avg_recall}%` : "—"}</div>
          <span class="kpi-sub">BM25 lexical retriever</span>
        </div>
      </section>

      <section class="panel">
        <div class="rag-panel-head">
          <div class="panel-title">1. Predefined &amp; Custom Datasets (${datasets.length})</div>
          <span class="muted-cell">Click any card to select it, or click <strong>Inspect Docs &amp; Qs</strong> to view every document &amp; question</span>
        </div>
        <div class="rag-dataset-grid">
          ${datasets
            .map(
              (ds) => `
              <div class="rag-ds-card ${ds.id === state.selectedId ? "selected" : ""}" data-select="${H.esc(ds.id)}">
                <div class="rag-ds-head">
                  <h4 class="rag-ds-title">${H.esc(ds.name)}</h4>
                  <span class="badge ${ds.source === "builtin" ? "badge-info" : "badge-ok"}">${H.esc(ds.source)}</span>
                </div>
                <p class="rag-ds-desc">${H.esc(ds.description || "Custom uploaded RAG evaluation dataset.")}</p>
                <div class="rag-ds-foot">
                  <span>${ds.document_count} docs · ${ds.question_count} Qs</span>
                  <div class="rag-ds-actions">
                    <button type="button" class="rag-mini-btn" data-preview="${H.esc(ds.id)}">Inspect Docs &amp; Qs</button>
                    ${ds.source === "custom" ? `<button type="button" class="rag-mini-btn danger" data-delete="${H.esc(ds.id)}">Delete</button>` : ""}
                  </div>
                </div>
              </div>`
            )
            .join("")}
        </div>

        <div class="rag-controls">
          <select id="ragMode" class="filter-select">
            <option value="full_ai" ${state.mode === "full_ai" ? "selected" : ""}>Full RAG Agent (BM25 + AI + Judge)</option>
            <option value="retrieval_only" ${state.mode === "retrieval_only" ? "selected" : ""}>Retrieval-Only Benchmark (offline, $0)</option>
          </select>
          <select id="ragTopK" class="filter-select">
            ${[2, 3, 4, 5].map((k) => `<option value="${k}" ${state.topK === k ? "selected" : ""}>Top-K = ${k}</option>`).join("")}
          </select>
          <button type="button" class="rag-run-btn" id="ragRunBtn" ${state.running ? "disabled" : ""}>
            ${state.running ? "Running RAG Evaluation..." : "Run Evaluation"}
          </button>
          <span class="muted-cell">Selected: <code>${H.esc(state.selectedId || "none")}</code></span>
        </div>
        ${state.banner ? `<div class="rag-status-banner ${H.esc(state.bannerType)}">${H.esc(state.banner)}</div>` : ""}
      </section>

      <section class="panel" id="ragUploadSection">
        <div class="rag-panel-head">
          <div class="panel-title">2. Upload Your Own Dataset (JSON)</div>
          <span class="badge badge-muted">Schema: hostguard.rag.dataset/v1 · max 500 KB</span>
        </div>

        <label class="rag-upload-dropzone" id="ragDropzone" for="ragFileInput">
          <input type="file" id="ragFileInput" accept=".json,application/json" class="rag-file-hidden" />
          <div class="rag-upload-icon" aria-hidden="true">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
              <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
              <polyline points="17 8 12 3 7 8"/>
              <line x1="12" y1="3" x2="12" y2="15"/>
            </svg>
          </div>
          <p class="rag-upload-title">Drag &amp; drop a <code>.json</code> dataset file here, or click to browse</p>
          <p class="rag-upload-sub">Include <code>id</code>, <code>name</code>, <code>documents[]</code>, and <code>questions[]</code> (with <code>expected_doc_ids</code> &amp; <code>expected_keywords</code>). Uploaded files are validated and scored by the same judge.</p>
          ${state.pendingFile ? `<span class="rag-upload-selected">Selected: ${H.esc(state.pendingFile.name)} (${(state.pendingFile.size / 1024).toFixed(1)} KB)</span>` : ""}
        </label>

        <div class="rag-upload-actions">
          <div class="rag-upload-actions-left">
            <button type="button" class="rag-btn-primary" id="ragUploadBtn" ${state.pendingFile ? "" : "disabled"}>
              Upload &amp; Validate Dataset
            </button>
            ${state.pendingFile ? `<button type="button" class="rag-btn-secondary" id="ragClearFileBtn">Clear</button>` : ""}
          </div>
          <div class="rag-upload-actions-right">
            <button type="button" class="rag-btn-secondary" id="ragTemplateBtn">Download JSON Template</button>
            <button type="button" class="rag-btn-secondary" id="ragFormatBtn">View Format Spec</button>
          </div>
        </div>
      </section>

      ${latestRun ? `
        <section class="panel">
          <div class="panel-title">Latest Evaluation Scorecard (Run ${H.esc(latestRun.run_id)})</div>
          ${renderRunDetailsHtml(latestRun)}
        </section>` : ""}

      <section class="panel">
        <div class="panel-title">Evaluation Run History (${runs.length})</div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Run ID</th>
                <th>When</th>
                <th>Dataset</th>
                <th>Mode</th>
                <th>Score</th>
                <th>Recall</th>
                <th>Keywords</th>
                <th>Citations</th>
                <th>Tokens</th>
                <th>Duration</th>
              </tr>
            </thead>
            <tbody>
              ${runs.length === 0
                ? `<tr><td colspan="10" class="muted-cell">No evaluations run yet. Pick a dataset above and click Run Evaluation.</td></tr>`
                : runs
                    .map((r, idx) => {
                      const m = r.metrics || {};
                      return `
                        <tr class="rag-clickable-row" data-run-idx="${idx}">
                          <td class="mono">${H.esc(r.run_id)}</td>
                          <td>${H.esc(H.formatDateTime(r.started_at))}</td>
                          <td>${H.esc(r.dataset_name)}</td>
                          <td><span class="badge badge-info">${H.esc(r.mode)}</span></td>
                          <td>${scoreBadge(m.overall_score)}</td>
                          <td class="mono">${Number(m.retrieval_recall || 0).toFixed(0)}%</td>
                          <td class="mono">${Number(m.keyword_accuracy || 0).toFixed(0)}%</td>
                          <td class="mono">${Number(m.citation_accuracy || 0).toFixed(0)}%</td>
                          <td class="mono">${Number(m.total_tokens || 0).toLocaleString()}</td>
                          <td class="mono">${(Number(r.duration_ms || 0) / 1000).toFixed(2)}s</td>
                        </tr>`;
                    })
                    .join("")}
            </tbody>
          </table>
        </div>
      </section>
    `;

    // Wire dataset selection, preview & delete
    root.querySelectorAll("[data-select]").forEach((card) => {
      card.addEventListener("click", (ev) => {
        if (ev.target.closest("button")) return;
        state.selectedId = card.dataset.select;
        renderLab(root, data, state);
      });
    });
    root.querySelectorAll("[data-preview]").forEach((btn) => {
      btn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const ds = datasets.find((d) => d.id === btn.dataset.preview);
        if (ds) openDatasetPreview(ds);
      });
    });
    root.querySelectorAll("[data-delete]").forEach((btn) => {
      btn.addEventListener("click", async (ev) => {
        ev.stopPropagation();
        const id = btn.dataset.delete;
        if (!confirm(`Delete custom dataset "${id}"?`)) return;
        try {
          await postJson("/api/rag/delete-dataset", { dataset_id: id });
          state.banner = `Deleted custom dataset "${id}".`;
          state.bannerType = "ok";
          await reload(root, state);
        } catch (err) {
          state.banner = err.message;
          state.bannerType = "error";
          renderLab(root, data, state);
        }
      });
    });

    root.querySelector("#ragMode").addEventListener("change", (e) => {
      state.mode = e.target.value;
    });
    root.querySelector("#ragTopK").addEventListener("change", (e) => {
      state.topK = Number(e.target.value) || 3;
    });

    root.querySelector("#ragRunBtn").addEventListener("click", async () => {
      if (!state.selectedId || state.running) return;
      state.running = true;
      state.banner = `Running ${state.mode === "full_ai" ? "Full RAG Agent + AI Judge" : "offline BM25 retrieval"} on "${state.selectedId}"...`;
      state.bannerType = "";
      renderLab(root, data, state);
      try {
        const res = await postJson("/api/rag/run", {
          dataset_id: state.selectedId,
          mode: state.mode,
          top_k: state.topK,
        });
        const sc = res.run && res.run.metrics ? res.run.metrics.overall_score : 0;
        state.banner = `Evaluation complete — Score: ${sc}/100 (Run ${res.run.run_id}, trace recorded in AI Telemetry).`;
        state.bannerType = "ok";
        state.running = false;
        await reload(root, state);
      } catch (err) {
        state.banner = `Run failed: ${err.message}`;
        state.bannerType = "error";
        state.running = false;
        renderLab(root, data, state);
      }
    });

    const fileInput = root.querySelector("#ragFileInput");
    const dropzone = root.querySelector("#ragDropzone");
    const clearBtn = root.querySelector("#ragClearFileBtn");

    function setSelectedFile(file) {
      if (!file) return;
      state.pendingFile = file;
      state.banner = "";
      renderLab(root, data, state);
    }

    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files[0]) setSelectedFile(fileInput.files[0]);
    });
    ["dragenter", "dragover"].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropzone.classList.add("drag-over");
      });
    });
    ["dragleave", "drop"].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropzone.classList.remove("drag-over");
      });
    });
    dropzone.addEventListener("drop", (e) => {
      const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (f) setSelectedFile(f);
    });
    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        state.pendingFile = null;
        renderLab(root, data, state);
      });
    }

    root.querySelector("#ragTemplateBtn").addEventListener("click", () => downloadTemplate(data.template));
    root.querySelector("#ragFormatBtn").addEventListener("click", () => openFormatModal(data.template));
    root.querySelector("#ragUploadBtn").addEventListener("click", async () => {
      const file = state.pendingFile || (fileInput && fileInput.files && fileInput.files[0]);
      if (!file) {
        state.banner = "Choose or drop a .json dataset file first.";
        state.bannerType = "error";
        renderLab(root, data, state);
        return;
      }
      try {
        const text = await file.text();
        const parsed = JSON.parse(text);
        const res = await postJson("/api/rag/upload", parsed);
        state.selectedId = res.dataset.id;
        state.pendingFile = null;
        state.banner = `Uploaded & validated "${res.dataset.name}" (${res.dataset.document_count} docs, ${res.dataset.question_count} questions). Ready to run!`;
        state.bannerType = "ok";
        await reload(root, state);
      } catch (err) {
        state.banner = `Upload rejected: ${err.message}`;
        state.bannerType = "error";
        renderLab(root, data, state);
      }
    });

    root.querySelectorAll("[data-run-idx]").forEach((row) => {
      row.addEventListener("click", () => {
        const run = runs[Number(row.dataset.runIdx)];
        if (run && window.HostGuardModal) {
          window.HostGuardModal.open({
            title: `RAG Run ${run.run_id} — ${run.dataset_name}`,
            subtitle: `${run.mode} · ${run.provider}/${run.model} · ${H.formatDateTime(run.started_at)}`,
            size: "lg",
            content: renderRunDetailsHtml(run),
          });
        }
      });
    });
  }

  async function reload(root, state) {
    const resp = await fetch("/api/modules/rag_lab_page", { cache: "no-store" });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const payload = await resp.json();
    renderLab(root, payload.data || {}, state);
  }

  const sharedState = {
    selectedId: null,
    mode: "full_ai",
    topK: 3,
    running: false,
    pendingFile: null,
    banner: "",
    bannerType: "",
  };

  H.init({
    slug: "rag_lab_page",
    render(root, data) {
      renderLab(root, data, sharedState);
    },
  });
})();
