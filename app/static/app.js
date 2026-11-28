const state = {
  incidentId: null,
  view: "corrected",
  data: null,
  openCorrection: null,
  requestController: null,
};

const els = {
  hero: document.querySelector("#incidentHero"),
  incidentId: document.querySelector("#incidentId"),
  incidentTitle: document.querySelector("#incidentTitle"),
  incidentSummary: document.querySelector("#incidentSummary"),
  incidentTime: document.querySelector("#incidentTime"),
  incidentTimezone: document.querySelector("#incidentTimezone"),
  severityPill: document.querySelector("#severityPill"),
  heroStats: document.querySelector("#heroStats"),
  topbarIncident: document.querySelector("#topbarIncident"),
  timeline: document.querySelector("#timeline"),
  heading: document.querySelector("#timelineHeading"),
  subheading: document.querySelector("#timelineSubheading"),
  viewNote: document.querySelector("#viewNote"),
  orderBadge: document.querySelector("#orderBadge"),
  hostList: document.querySelector("#hostList"),
  toastRegion: document.querySelector("#toastRegion"),
  viewButtons: [...document.querySelectorAll("[data-view]")],
};

const severityLabels = {
  critical: "严重",
  high: "高",
  warning: "警告",
  info: "信息",
};

const categoryLabels = {
  auth: "身份认证",
  network: "网络",
  data: "数据访问",
  file: "文件",
  process: "进程",
};

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function safeColor(value) {
  return /^#[0-9a-f]{6}$/i.test(value || "") ? value : "#4cc9f0";
}

function timeParts(iso) {
  if (!iso) return { clock: "—", date: "" };
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return { clock: "—", date: "" };
  const timeZone = state.data?.incident?.timezone || "Asia/Shanghai";
  const clock = new Intl.DateTimeFormat("zh-CN", {
    timeZone,
    hourCycle: "h23",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  }).format(date);
  const day = new Intl.DateTimeFormat("zh-CN", {
    timeZone,
    month: "2-digit",
    day: "2-digit",
  }).format(date);
  const milliseconds = String(date.getUTCMilliseconds()).padStart(3, "0");
  return { clock: `${clock}.${milliseconds}`, date: day };
}

function fullTime(iso) {
  if (!iso) return "—";
  const date = new Date(iso);
  const timeZone = state.data?.incident?.timezone || "Asia/Shanghai";
  return new Intl.DateTimeFormat("zh-CN", {
    timeZone,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
  }).format(date);
}

function formatOffset(ms) {
  const value = Number(ms) || 0;
  const sign = value >= 0 ? "+" : "−";
  return `${sign}${(Math.abs(value) / 1000).toFixed(3)} s`;
}

function formatConfidence(confidence) {
  if (!confidence) return "95% CI 未知";
  return `95% CI ${formatOffset(confidence.low_ms)} ～ ${formatOffset(confidence.high_ms)}`;
}

function confidenceMargin(confidence) {
  if (!confidence) return 0;
  return Math.max(
    Math.abs(confidence.high_ms - (confidence.low_ms + confidence.high_ms) / 2),
    Math.abs(confidence.low_ms - (confidence.low_ms + confidence.high_ms) / 2),
    (confidence.high_ms - confidence.low_ms) / 2,
  );
}

function formatDelta(ms) {
  return `${formatOffset(ms)}`;
}

function toast(message, type = "success") {
  const node = document.createElement("div");
  node.className = `toast ${type}`;
  node.textContent = message;
  els.toastRegion.append(node);
  window.setTimeout(() => {
    node.classList.add("leaving");
    window.setTimeout(() => node.remove(), 220);
  }, 3400);
}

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
    } catch {
      detail = `请求失败 (${response.status})`;
    }
    throw new Error(detail);
  }
  return response.json();
}

async function initialize() {
  showLoading();
  try {
    const incidents = await api("/api/incidents");
    if (!incidents.length) {
      throw new Error("尚未配置事故数据");
    }
    state.incidentId = incidents[0].id;
    await loadTimeline();
  } catch (error) {
    showError(error.message);
  }
}

async function loadTimeline({ quiet = false } = {}) {
  if (!state.incidentId) return;
  state.requestController?.abort();
  const controller = new AbortController();
  state.requestController = controller;
  if (!quiet || !state.data) {
    els.timeline.classList.add("is-loading");
    els.hostList.classList.add("is-loading");
  }
  try {
    const data = await api(
      `/api/incidents/${encodeURIComponent(state.incidentId)}/timeline?view=${state.view}`,
      { signal: controller.signal },
    );
    state.data = data;
    render();
  } catch (error) {
    if (error.name === "AbortError") return;
    if (!state.data) showError(error.message);
    else toast(error.message, "error");
  } finally {
    if (state.requestController === controller) {
      els.timeline.classList.remove("is-loading");
      els.hostList.classList.remove("is-loading");
      els.hero.setAttribute("aria-busy", "false");
    }
  }
}

function showLoading() {
  els.hero.setAttribute("aria-busy", "true");
  els.timeline.innerHTML = Array.from({ length: 4 }, () => `
    <div class="skeleton-row">
      <div class="skeleton-time"></div>
      <div></div>
      <div class="skeleton-card"></div>
    </div>
  `).join("");
  els.hostList.innerHTML = '<div class="loading-block">正在估计主机时钟偏移…</div>';
}

function showError(message) {
  els.timeline.innerHTML = `
    <div class="error-state">
      <strong>时间线载入失败</strong>
      <span>${escapeHtml(message)}</span>
    </div>
  `;
  els.hostList.innerHTML = `
    <div class="error-state">
      <strong>时钟数据不可用</strong>
      <span>请确认 API 与 SQLite 数据库可用后刷新页面。</span>
    </div>
  `;
  els.hero.setAttribute("aria-busy", "false");
  toast(message, "error");
}

function render() {
  renderChrome();
  renderTimeline();
  renderHosts();
}

function renderChrome() {
  const { incident, summary } = state.data;
  els.incidentId.textContent = incident.id;
  els.topbarIncident.textContent = incident.id;
  els.incidentTitle.textContent = incident.title;
  els.incidentSummary.textContent = incident.summary;
  els.incidentTime.textContent = fullTime(incident.started_at);
  els.incidentTimezone.textContent = incident.timezone;
  els.severityPill.textContent = severityLabels[incident.severity] || incident.severity;
  els.hero.setAttribute("aria-busy", "false");

  els.heroStats.innerHTML = [
    [summary.host_count, "主机"],
    [summary.event_count, "事故事件"],
    [summary.sample_count, "校准采样"],
    [summary.jump_count, "时钟断点"],
  ].map(([value, label]) => `
    <div class="stat-card">
      <strong>${escapeHtml(value)}</strong>
      <span>${escapeHtml(label)}</span>
    </div>
  `).join("");

  const corrected = state.view === "corrected";
  els.heading.textContent = corrected ? "校准后时间" : "原始主机时钟";
  els.subheading.textContent = corrected
    ? "按各主机估计偏移还原为可信参考时间。"
    : "直接使用设备记录值，各主机之间可能存在顺序冲突。";
  els.viewButtons.forEach((button) => {
    const active = button.dataset.view === state.view;
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", String(active));
  });
  els.orderBadge.hidden = !summary.order_changed;
  els.orderBadge.textContent = corrected ? "顺序已重排" : "存在时钟顺序冲突";
  els.viewNote.innerHTML = corrected
    ? `<span class="note-dot"></span><span><strong>统一参考时间</strong> · 事件按校准结果排序，虚线卡片表示设备时钟跳变断点。</span>`
    : `<span class="note-dot"></span><span><strong>设备原始记录</strong> · 不做偏移补偿；排序仅用于暴露不同主机间的时钟冲突。</span>`;
}

function renderTimeline() {
  if (!state.data?.items?.length) {
    els.timeline.innerHTML = `
      <div class="empty-state">
        <strong>当前时间线没有事件</strong>
        <span>请先向事故导入主机和事件数据。</span>
      </div>
    `;
    return;
  }
  els.timeline.innerHTML = state.data.items.map((item) => {
    return item.item_type === "clock_jump"
      ? renderBreakpoint(item)
      : renderEvent(item);
  }).join("");
}

function renderEvent(event) {
  const shown = timeParts(event.display_at);
  const raw = timeParts(event.raw_at);
  const corrected = timeParts(event.corrected_at);
  const color = safeColor(event.host_color);
  const severity = ["critical", "warning", "info"].includes(event.severity)
    ? event.severity
    : "info";
  const margin = confidenceMargin(event.corrected_confidence);
  const primaryTime = state.view === "corrected"
    ? `<span>校准 <strong>${escapeHtml(corrected.clock)}</strong></span><span>原始 ${escapeHtml(raw.clock)}</span>`
    : `<span>原始 <strong>${escapeHtml(raw.clock)}</strong></span><span>校准 ${escapeHtml(corrected.clock)}</span>`;
  const shift = event.order_changed
    ? `<span class="order-shift">位次 ${event.raw_position} → ${event.corrected_position}</span>`
    : "";
  return `
    <div class="timeline-item event-row" style="--host-color:${color}">
      <time class="timeline-time">
        ${escapeHtml(shown.clock)}
        <span class="date-label">${escapeHtml(shown.date)}</span>
      </time>
      <div class="rail"><span class="rail-dot"></span></div>
      <article class="event-card severity-${severity}">
        <div class="event-head">
          <div class="host-chip" style="--host-color:${color}">
            <i></i>
            <span>${escapeHtml(event.host_name)}</span>
            <em>${escapeHtml(event.host_role)}</em>
          </div>
          <span class="severity-tag ${severity}">
            ${escapeHtml(severityLabels[event.severity] || event.severity)}
          </span>
        </div>
        <h3>${escapeHtml(event.title)}</h3>
        <p class="event-detail">${escapeHtml(event.detail)}</p>
        <div class="event-meta">
          ${primaryTime}
          <span class="ci-chip">±${(margin / 1000).toFixed(2)} s</span>
          <span>${escapeHtml(categoryLabels[event.category] || event.category)}</span>
          <span>偏移 ${escapeHtml(formatOffset(event.offset_ms))}</span>
          ${shift}
        </div>
      </article>
    </div>
  `;
}

function renderBreakpoint(item) {
  const shown = timeParts(item.display_at);
  const raw = timeParts(item.raw_at);
  const detected = timeParts(item.at);
  const direction = item.delta_ms > 0 ? "向后" : "向前";
  const before = formatOffset(item.from_offset_ms);
  const after = formatOffset(item.to_offset_ms);
  return `
    <div class="timeline-item break-row" style="--host-color:${safeColor(item.host_color)}">
      <time class="timeline-time">
        ${escapeHtml(shown.clock)}
        <span class="date-label">时间断点</span>
      </time>
      <div class="rail"><span class="break-dot">!</span></div>
      <article class="break-card">
        <span class="break-label">时钟跳变断点</span>
        <h3>${escapeHtml(item.host_name)} · 时钟${direction}跳变</h3>
        <p class="break-summary">
          设备时钟在检测点发生 ${escapeHtml(formatDelta(Math.abs(item.delta_ms)))} 偏移突变，
          此后的事件按新时段校正。
        </p>
        <div class="break-grid">
          <div>
            <span>原始记录时间</span>
            <strong>${escapeHtml(raw.clock)}</strong>
          </div>
          <div>
            <span>可信检测时间</span>
            <strong>${escapeHtml(detected.clock)}</strong>
          </div>
          <div>
            <span>偏移变化</span>
            <strong>${escapeHtml(before)} → ${escapeHtml(after)}</strong>
          </div>
        </div>
        <p class="break-summary">
          前段 ${escapeHtml(formatConfidence(item.confidence_before))}；
          新段 ${escapeHtml(formatConfidence(item.confidence_after))}。
        </p>
      </article>
    </div>
  `;
}

function renderHosts() {
  if (!state.data?.hosts?.length) {
    els.hostList.innerHTML = '<div class="empty-state">没有主机时钟数据</div>';
    return;
  }
  els.hostList.innerHTML = state.data.hosts.map(renderHost).join("");
}

function renderHost(host) {
  const color = safeColor(host.color);
  const active = host.correction.active;
  const open = state.openCorrection === host.id;
  const latest = host.segments[host.segments.length - 1];
  const track = ciTrackStyle(host.confidence);
  const segments = host.segments.map((segment) => `
    <span class="segment-chip ${segment.index === latest.index ? "latest" : ""}">
      时段 ${segment.index + 1} · ${escapeHtml(formatOffset(segment.offset_ms))}
    </span>
  `).join("");
  const form = open ? renderCorrectionForm(host) : "";
  return `
    <article class="host-card" data-host-id="${escapeHtml(host.id)}" style="--host-color:${color}">
      <div class="host-card-head">
        <div class="host-identity">
          <span class="host-avatar">${escapeHtml(host.name.slice(0, 2).toUpperCase())}</span>
          <span>
            <strong>${escapeHtml(host.name)}</strong>
            <small>${escapeHtml(host.ip)} · ${escapeHtml(host.role)}</small>
          </span>
        </div>
        <span class="source-badge ${active ? "manual" : ""}">
          ${active ? "人工校正" : "自动估计"}
        </span>
      </div>
      <div class="offset-block">
        <div class="offset-value">
          <strong>${escapeHtml(formatOffset(host.offset_ms))}</strong>
          <span>${host.segments.length > 1 ? "最新时段" : "当前偏移"}</span>
        </div>
        <div class="offset-ci">
          ${escapeHtml(formatConfidence(host.confidence))} · ${host.sample_count} 个采样
        </div>
        <div class="ci-track" style="${track}" aria-hidden="true"></div>
        <div class="host-segments">${segments}</div>
      </div>
      <div class="host-actions">
        <button type="button" data-action="toggle-correction" aria-expanded="${open}">
          ${open ? "收起校正" : active ? "修改校正" : "人工校正"}
        </button>
        ${active ? '<button type="button" data-action="reset-correction">恢复自动</button>' : ""}
      </div>
      ${form}
    </article>
  `;
}

function ciTrackStyle(confidence) {
  const domainMin = -60_000;
  const domainMax = 60_000;
  const span = domainMax - domainMin;
  const low = Math.max(domainMin, Math.min(domainMax, confidence.low_ms));
  const high = Math.max(domainMin, Math.min(domainMax, confidence.high_ms));
  const left = ((low - domainMin) / span) * 100;
  const width = Math.max(2, ((high - low) / span) * 100);
  return `--ci-left:${left.toFixed(2)}%;--ci-width:${width.toFixed(2)}%`;
}

function renderCorrectionForm(host) {
  const currentConfidence = host.correction.active
    ? host.correction.confidence_ms
    : confidenceMargin(host.confidence);
  return `
    <form class="correction-form" data-host-id="${escapeHtml(host.id)}">
      <div class="form-row">
        <div class="field">
          <label for="offset-${escapeHtml(host.id)}">人工偏移（秒）</label>
          <input
            id="offset-${escapeHtml(host.id)}"
            name="offsetSeconds"
            type="number"
            step="0.001"
            min="-86400"
            max="86400"
            value="${(host.offset_ms / 1000).toFixed(3)}"
            required
          >
        </div>
        <div class="field">
          <label for="confidence-${escapeHtml(host.id)}">区间半宽（秒）</label>
          <input
            id="confidence-${escapeHtml(host.id)}"
            name="confidenceSeconds"
            type="number"
            step="0.001"
            min="0"
            max="3600"
            value="${(Number(currentConfidence) / 1000).toFixed(3)}"
            required
          >
        </div>
      </div>
      <div class="field">
        <label for="note-${escapeHtml(host.id)}">校正依据</label>
        <textarea
          id="note-${escapeHtml(host.id)}"
          name="note"
          maxlength="240"
          placeholder="例如：NTP 复核，主机慢 31.5 秒"
        >${escapeHtml(host.correction.note || "")}</textarea>
      </div>
      ${host.segments.length > 1
        ? '<p class="form-hint">以最新时段为基准；应用中会同步平移全部时段，保留已检测到的时钟跳变。</p>'
        : '<p class="form-hint">手工偏移将覆盖自动估计，区间半宽用于形成新的人工 95% 置信区间。</p>'}
      <div class="form-actions">
        <button class="btn btn-primary" type="submit">应用校正</button>
        <button class="btn btn-ghost" type="button" data-action="cancel-correction">取消</button>
      </div>
    </form>
  `;
}

async function submitCorrection(form) {
  const hostId = form.dataset.hostId;
  const data = new FormData(form);
  const offsetSeconds = Number(data.get("offsetSeconds"));
  const confidenceSeconds = Number(data.get("confidenceSeconds"));
  if (!Number.isFinite(offsetSeconds) || !Number.isFinite(confidenceSeconds)) {
    toast("请输入有效的校正数值", "error");
    return;
  }
  const submit = form.querySelector('button[type="submit"]');
  submit.disabled = true;
  try {
    const timeline = await api(
      `/api/hosts/${encodeURIComponent(hostId)}/correction?view=${state.view}`,
      {
        method: "PUT",
        body: JSON.stringify({
          offset_ms: Math.round(offsetSeconds * 1000),
          confidence_ms: Math.round(confidenceSeconds * 1000),
          note: String(data.get("note") || ""),
        }),
      },
    );
    state.data = timeline;
    state.openCorrection = hostId;
    render();
    toast(`${hostId} 已应用人工校正`);
  } catch (error) {
    toast(error.message, "error");
    submit.disabled = false;
  }
}

async function resetCorrection(hostId, button) {
  button.disabled = true;
  try {
    const timeline = await api(
      `/api/hosts/${encodeURIComponent(hostId)}/correction?view=${state.view}`,
      { method: "DELETE" },
    );
    state.data = timeline;
    state.openCorrection = null;
    render();
    toast(`${hostId} 已恢复自动估计`);
  } catch (error) {
    toast(error.message, "error");
    button.disabled = false;
  }
}

els.hostList.addEventListener("click", (event) => {
  const button = event.target.closest("button[data-action]");
  if (!button) return;
  const card = button.closest(".host-card");
  const hostId = card?.dataset.hostId;
  if (!hostId) return;
  const action = button.dataset.action;
  if (action === "toggle-correction") {
    state.openCorrection = state.openCorrection === hostId ? null : hostId;
    renderHosts();
  } else if (action === "cancel-correction") {
    state.openCorrection = null;
    renderHosts();
  } else if (action === "reset-correction") {
    resetCorrection(hostId, button);
  }
});

els.hostList.addEventListener("submit", (event) => {
  const form = event.target.closest("form[data-host-id]");
  if (!form) return;
  event.preventDefault();
  submitCorrection(form);
});

els.viewButtons.forEach((button) => {
  button.addEventListener("click", () => {
    if (button.dataset.view === state.view) return;
    state.view = button.dataset.view;
    state.openCorrection = null;
    loadTimeline({ quiet: true });
  });
});

initialize();
