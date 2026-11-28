const state = {
  candidates: [],
  timeline: [],
  decisions: [],
  stats: null,
  meta: null,
  selectedId: null,
  filter: "pending",
};

const els = {
  candidateList: document.querySelector("#candidateList"),
  candidateCount: document.querySelector("#candidateCount"),
  detail: document.querySelector("#detailPanel"),
  timeline: document.querySelector("#timelineList"),
  decisions: document.querySelector("#decisionList"),
  pending: document.querySelector("#statPending"),
  timelineCount: document.querySelector("#statTimeline"),
  rawCount: document.querySelector("#statRaw"),
  window: document.querySelector("#statWindow"),
  healthDot: document.querySelector("#healthDot"),
  healthText: document.querySelector("#healthText"),
  toast: document.querySelector("#toast"),
};

const labels = {
  pending: "待处理",
  keep: "保留合并",
  split: "已拆分",
  unknown: "未知",
  merged: "已合并",
  single: "独立事件",
  high: "高可信",
  medium: "中可信",
  low: "低可信",
};

const actionLabels = {
  keep: "保留合并",
  split: "拆分来源",
  unknown: "标记未知",
};

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  if (!response.ok) {
    let detail = `请求失败 (${response.status})`;
    try {
      const body = await response.json();
      detail = body.detail || detail;
    } catch (_) {
      // Keep the status-based fallback.
    }
    throw new Error(detail);
  }
  return response.json();
}

function esc(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function pct(value) {
  return `${Math.round(Number(value || 0) * 100)}%`;
}

function showToast(message, isError = false) {
  els.toast.textContent = message;
  els.toast.className = `toast show${isError ? " error" : ""}`;
  window.clearTimeout(showToast.timer);
  showToast.timer = window.setTimeout(() => {
    els.toast.className = "toast";
  }, 3600);
}

function filteredCandidates() {
  if (state.filter === "pending") {
    return state.candidates.filter((item) => item.status === "pending");
  }
  if (state.filter === "resolved") {
    return state.candidates.filter((item) => item.status !== "pending");
  }
  return state.candidates;
}

function renderCandidates() {
  const candidates = filteredCandidates();
  els.candidateCount.textContent = String(candidates.length);
  if (!candidates.length) {
    els.candidateList.innerHTML = `
      <div class="loading-block">当前筛选项下没有候选事件。</div>
    `;
    return;
  }
  els.candidateList.innerHTML = candidates
    .map((candidate) => {
      const selected = candidate.id === state.selectedId ? " selected" : "";
      const confidence = Number(candidate.confidence || 0);
      return `
        <button class="candidate-card${selected}" data-candidate-id="${candidate.id}">
          <div class="candidate-card-top">
            <div>
              <p class="candidate-title">${esc(candidate.title)}</p>
              <span class="candidate-actor">${esc(candidate.actor)}</span>
            </div>
            <span class="status-badge status-${esc(candidate.status)}">
              ${esc(labels[candidate.status] || candidate.status)}
            </span>
          </div>
          <div class="candidate-meta">
            <span>${candidate.sources.length} 个来源</span>
            <span>·</span>
            <span>Δt ${esc(formatDelta(candidate.time_delta_seconds))}</span>
            <span class="mini-score">${pct(confidence)}</span>
          </div>
        </button>
      `;
    })
    .join("");
}

function formatDelta(seconds) {
  const value = Math.round(Number(seconds || 0));
  if (value < 60) return `${value} 秒`;
  return `${Math.floor(value / 60)} 分 ${value % 60} 秒`;
}

function factorHtml(label, value) {
  return `
    <div class="factor">
      <div class="factor-label"><span>${esc(label)}</span><strong>${pct(value)}</strong></div>
      <div class="factor-bar"><span style="width:${pct(value)}"></span></div>
    </div>
  `;
}

function sourceCard(source) {
  return `
    <article class="source-card">
      <div class="source-card-head">
        <span class="source-name">${esc(source.source_name)}</span>
        <span class="source-reliability">可靠度 ${pct(source.source_reliability)}</span>
      </div>
      <time class="source-time">${esc(source.occurred_at)}</time>
      <span class="source-utc">UTC ${esc(source.occurred_at_utc)}</span>
      <span class="source-id">${esc(source.source_key)} / ${esc(source.source_event_id)}</span>
    </article>
  `;
}

function diffTable(candidate) {
  const sourceColumns = candidate.sources;
  const header = sourceColumns
    .map((source) => `<th>${esc(source.source_name)}</th>`)
    .join("");
  const rows = candidate.field_diffs
    .map((diff) => {
      const changed = !diff.same;
      const values = sourceColumns
        .map((source) => {
          const match = diff.values.find((item) => item.raw_event_id === source.id);
          return `
            <td>
              <span class="cell-stack">
                <span class="cell-source">${esc(source.source_key)}</span>
                <span class="cell-value">${esc(match ? match.value : "—")}</span>
              </span>
            </td>
          `;
        })
        .join("");
      const marker = changed
        ? `<span class="diff-badge">差异</span>`
        : `<span class="same-mark">一致</span>`;
      return `
        <tr class="${changed ? "changed" : ""}">
          <td>${esc(diff.label)}<br>${marker}</td>
          ${values}
        </tr>
      `;
    })
    .join("");
  return `
    <div class="diff-table-wrap">
      <table class="diff-table">
        <thead><tr><th>字段</th>${header}</tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
  `;
}

function renderDetail() {
  const candidate = state.candidates.find((item) => item.id === state.selectedId);
  if (!candidate) {
    els.detail.innerHTML = `
      <div class="empty-state">
        <span class="empty-icon">⌁</span>
        <h3>选择一个候选事件</h3>
        <p>查看每个来源的原始时间、字段差异与可信度依据。</p>
      </div>
    `;
    return;
  }

  const factors = candidate.confidence_factors || {};
  const confidence = Number(candidate.confidence || 0);
  const diffCount = (candidate.field_diffs || []).filter(
    (item) => item.affects_confidence && !item.same
  ).length;
  const comparable = factors.comparable_field_count ?? "—";
  const reviewer = localStorage.getItem("reviewer") || "analyst";
  const decisionUi =
    candidate.status === "pending"
      ? `
        <div class="decision-box">
          <h3>分析员处置</h3>
          <p>三种操作都不会删除或改写任一来源的原始记录。</p>
          <div class="decision-fields">
            <input id="reviewerInput" value="${esc(reviewer)}" maxlength="120" aria-label="分析员">
            <textarea id="noteInput" maxlength="2000" placeholder="决策备注（可选）：为什么保留、拆分或标记未知？"></textarea>
          </div>
          <div class="decision-actions">
            <button class="action-btn keep" data-decision="keep">保留合并</button>
            <button class="action-btn split" data-decision="split">拆分来源</button>
            <button class="action-btn unknown" data-decision="unknown">标记未知</button>
          </div>
        </div>
      `
      : `
        <div class="resolved-note ${esc(candidate.status)}">
          <strong>${esc(labels[candidate.status] || candidate.status)}</strong>
          <span>由 ${esc(candidate.reviewer || "—")} 在 ${esc(candidate.decided_at || "—")} 处置。
          ${candidate.decision_note ? `备注：${esc(candidate.decision_note)}` : "未填写备注。"}</span>
        </div>
      `;

  els.detail.innerHTML = `
    <div class="detail-head">
      <div>
        <span class="eyebrow">CONFLICT CANDIDATE #${candidate.id}</span>
        <h2>${esc(candidate.title)}</h2>
        <p class="detail-subtitle">${esc(candidate.actor)} · 最大时间差 ${esc(formatDelta(candidate.time_delta_seconds))}</p>
      </div>
      <div class="confidence-block">
        <div class="score-ring" style="--score:${confidence * 360}deg">
          <strong>${pct(confidence)}</strong>
        </div>
        <div class="confidence-copy">
          <strong>${esc(labels[candidate.confidence_label] || candidate.confidence_label)}</strong>
          <span>时间接近度、字段一致率与来源可靠度的加权结果。</span>
        </div>
      </div>
    </div>
    <div class="detail-body">
      <section>
        <div class="subsection-title">
          <h3>来源时间</h3>
          <span>原始值与标准化值均保留</span>
        </div>
        <div class="source-grid">${candidate.sources.map(sourceCard).join("")}</div>
      </section>
      <section>
        <div class="subsection-title">
          <h3>可信度构成</h3>
          <span>${comparable} 个业务字段参与比较</span>
        </div>
        <div class="factor-grid">
          ${factorHtml("时间接近度", factors.time_agreement || 0)}
          ${factorHtml("字段一致率", factors.field_agreement || 0)}
          ${factorHtml("来源可靠度", factors.source_reliability || 0)}
        </div>
      </section>
      <section>
        <div class="subsection-title">
          <h3>字段差异</h3>
          <span>${diffCount} 项业务差异 · 来源标识与时间差异不计入可信度</span>
        </div>
        ${diffTable(candidate)}
      </section>
      ${decisionUi}
    </div>
  `;
}

function timelineTime(iso) {
  if (!iso) return "—";
  const date = new Date(iso);
  return new Intl.DateTimeFormat("zh-CN", {
    timeZone: "Asia/Shanghai",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(date);
}

function renderTimeline() {
  if (!state.timeline.length) {
    els.timeline.innerHTML = `
      <div class="loading-block">尚无已处置事件。处理候选后，事件会出现在这里。</div>
    `;
    return;
  }
  els.timeline.innerHTML = [...state.timeline]
    .reverse()
    .map((event) => {
      const sourceChips = event.sources
        .map(
          (source) => `
            <span class="source-chip" title="${esc(source.occurred_at)}">
              ${esc(source.source_name)} · ${esc(source.occurred_at)}
            </span>
          `
        )
        .join("");
      return `
        <article class="timeline-event">
          <div class="timeline-time">
            <strong>${esc(timelineTime(event.canonical_occurred_at_utc))}</strong>
            <span>北京时间 · 规范时间</span>
          </div>
          <div class="timeline-main">
            <h3>${esc(event.title)}</h3>
            <p>
              <span class="status-badge status-${esc(
                event.status === "merged" ? "keep" : event.status === "single" ? "split" : event.status
              )}">
                ${esc(labels[event.status] || event.status)}
              </span>
              · ${event.sources.length} 条来源记录 · 可信度 ${pct(event.confidence)}
            </p>
          </div>
          <div class="timeline-sources">${sourceChips}</div>
        </article>
      `;
    })
    .join("");
}

function renderDecisions() {
  if (!state.decisions.length) {
    els.decisions.innerHTML = `
      <div class="loading-block">还没有分析员决策。</div>
    `;
    return;
  }
  els.decisions.innerHTML = [...state.decisions]
    .reverse()
    .map(
      (decision) => `
        <div class="decision-row">
          <span class="status-badge status-${esc(decision.decision)}">
            ${esc(labels[decision.decision] || decision.decision)}
          </span>
          <strong>候选 #${decision.candidate_id}</strong>
          <span>${esc(decision.note || "未填写备注")}</span>
          <span>${esc(decision.reviewer)} · ${esc(decision.created_at)}</span>
        </div>
      `
    )
    .join("");
}

function renderStats() {
  if (!state.stats) return;
  els.pending.textContent = String(state.stats.pending_candidates);
  els.timelineCount.textContent = String(state.stats.timeline_events);
  els.rawCount.textContent = String(state.stats.raw_events);
  els.window.textContent = `${state.meta?.merge_window_seconds || 0}s`;
}

async function loadData(preserveSelection = true) {
  try {
    const [stats, candidates, timeline, decisions, meta] = await Promise.all([
      api("/api/stats"),
      api("/api/candidates"),
      api("/api/timeline"),
      api("/api/decisions"),
      api("/api/meta"),
    ]);
    state.stats = stats;
    state.candidates = candidates;
    state.timeline = timeline;
    state.decisions = decisions;
    state.meta = meta;

    const stillExists = candidates.some((item) => item.id === state.selectedId);
    if (!preserveSelection || !stillExists) {
      const first = candidates.find((item) => item.status === "pending") || candidates[0];
      state.selectedId = first ? first.id : null;
    }
    els.healthDot.classList.add("ok");
    els.healthText.textContent = "SQLite 在线";
    renderStats();
    renderCandidates();
    renderDetail();
    renderTimeline();
    renderDecisions();
  } catch (error) {
    els.healthDot.classList.remove("ok");
    els.healthText.textContent = "连接失败";
    els.candidateList.innerHTML = `
      <div class="loading-block">无法读取数据：${esc(error.message)}</div>
    `;
    showToast(error.message, true);
  }
}

async function submitDecision(decision) {
  const candidateId = state.selectedId;
  if (!candidateId) return;
  const reviewer = document.querySelector("#reviewerInput")?.value.trim() || "analyst";
  const note = document.querySelector("#noteInput")?.value.trim() || "";
  const buttons = [...els.detail.querySelectorAll("[data-decision]")];
  buttons.forEach((button) => {
    button.disabled = true;
  });

  try {
    localStorage.setItem("reviewer", reviewer);
    await api(`/api/candidates/${candidateId}/decision`, {
      method: "POST",
      body: JSON.stringify({ decision, reviewer, note }),
    });
    showToast(`候选 #${candidateId} 已执行“${actionLabels[decision]}”；原始来源记录保持不变。`);
    await loadData(false);
  } catch (error) {
    showToast(error.message, true);
    buttons.forEach((button) => {
      button.disabled = false;
    });
  }
}

els.candidateList.addEventListener("click", (event) => {
  const card = event.target.closest("[data-candidate-id]");
  if (!card) return;
  state.selectedId = Number(card.dataset.candidateId);
  renderCandidates();
  renderDetail();
  if (window.matchMedia("(max-width: 1050px)").matches) {
    els.detail.scrollIntoView({ behavior: "smooth", block: "start" });
  }
});

els.detail.addEventListener("click", (event) => {
  const button = event.target.closest("[data-decision]");
  if (button) submitDecision(button.dataset.decision);
});

document.querySelectorAll(".filter").forEach((button) => {
  button.addEventListener("click", () => {
    state.filter = button.dataset.filter;
    document.querySelectorAll(".filter").forEach((item) => {
      item.classList.toggle("active", item === button);
    });
    renderCandidates();
  });
});

loadData(false);
