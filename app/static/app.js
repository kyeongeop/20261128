"use strict";

const state = {
  hypotheses: [],
  currentHypothesisId: null,
  card: null,
  editingEventId: null,
};

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  if (response.status === 204) return null;
  if (!response.ok) {
    const detail = await response.json().catch(() => ({}));
    throw new Error(detail.detail || `请求失败 (${response.status})`);
  }
  return response.json();
}

function fmtTime(iso) {
  const date = new Date(iso);
  const pad = (n) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ` +
    `${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function toLocalInput(iso) {
  const date = new Date(iso);
  const pad = (n) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T` +
    `${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

const STANCE_LABEL = { support: "支持", refute: "反驳", unknown: "未知" };

function showError(message) {
  window.alert(message);
}

async function loadHypotheses() {
  state.hypotheses = await api("/hypotheses");
  renderHypothesisList();
}

async function selectHypothesis(id) {
  state.currentHypothesisId = id;
  await loadCard();
  renderHypothesisList();
  renderTimeline();
}

async function loadCard() {
  if (state.currentHypothesisId === null) {
    state.card = null;
    return;
  }
  state.card = await api(`/hypotheses/${state.currentHypothesisId}/card`);
}

function renderHypothesisList() {
  const container = document.getElementById("hypothesis-list");
  container.innerHTML = "";
  if (state.hypotheses.length === 0) {
    container.innerHTML = '<p class="empty-hint">还没有假设，点击右上角新建。</p>';
    return;
  }
  for (const hypothesis of state.hypotheses) {
    const card = document.createElement("div");
    card.className = "hypothesis-card";
    if (hypothesis.id === state.currentHypothesisId) card.classList.add("active");

    const title = document.createElement("h3");
    title.textContent = hypothesis.title;
    card.appendChild(title);

    if (hypothesis.description) {
      const desc = document.createElement("p");
      desc.textContent = hypothesis.description;
      card.appendChild(desc);
    }

    if (hypothesis.id === state.currentHypothesisId && state.card) {
      card.appendChild(renderMiniCounts(state.card.counts));
    }

    card.addEventListener("click", () => selectHypothesis(hypothesis.id));
    container.appendChild(card);
  }
}

function renderMiniCounts(counts) {
  const wrap = document.createElement("div");
  wrap.className = "mini-counts";
  const items = [
    ["support", counts.support],
    ["refute", counts.refute],
    ["unknown", counts.unknown],
    ["unassessed", counts.unassessed],
  ];
  for (const [key, value] of items) {
    const span = document.createElement("span");
    span.className = `badge ${key === "unassessed" ? "none" : key}`;
    span.textContent =
      (key === "unassessed" ? "未标注 " : `${STANCE_LABEL[key]} `) + value;
    wrap.appendChild(span);
  }
  return wrap;
}

function renderTimeline() {
  const timelineEl = document.getElementById("timeline");
  const titleEl = document.getElementById("current-hypothesis-title");
  const summaryEl = document.getElementById("stance-summary");
  const newEventBtn = document.getElementById("new-event-btn");
  timelineEl.innerHTML = "";

  if (state.card === null) {
    titleEl.textContent = "请选择一个假设";
    summaryEl.classList.add("hidden");
    newEventBtn.classList.add("hidden");
    timelineEl.innerHTML = '<p class="empty-hint">左侧选择或新建一个假设后，这里会展示证据时间线。</p>';
    return;
  }

  titleEl.textContent = state.card.hypothesis.title;
  newEventBtn.classList.remove("hidden");
  summaryEl.classList.remove("hidden");
  summaryEl.replaceChildren(renderMiniCounts(state.card.counts));

  if (state.card.timeline.length === 0) {
    timelineEl.innerHTML = '<p class="empty-hint">还没有事件，点击右上角“新事件”添加证据。</p>';
    return;
  }

  for (const item of state.card.timeline) {
    timelineEl.appendChild(renderEventItem(item));
  }
}

function renderEventItem(item) {
  const { event, assessment } = item;
  const row = document.createElement("div");
  row.className = "event-item";

  const time = document.createElement("div");
  time.className = "event-time";
  time.textContent = fmtTime(event.occurred_at);
  row.appendChild(time);

  const body = document.createElement("div");
  body.className = "event-body";

  const title = document.createElement("h3");
  title.textContent = event.title;
  body.appendChild(title);

  if (event.description) {
    const desc = document.createElement("p");
    desc.textContent = event.description;
    body.appendChild(desc);
  }
  if (event.source) {
    const source = document.createElement("p");
    source.className = "event-source";
    source.textContent = `来源：${event.source}`;
    body.appendChild(source);
  }

  if (assessment) {
    const reason = document.createElement("div");
    reason.className = `assessment-reason ${assessment.stance}`;
    reason.textContent = `理由：${assessment.reason}`;
    body.appendChild(reason);
  }
  row.appendChild(body);

  const badge = document.createElement("span");
  const stance = assessment ? assessment.stance : "none";
  badge.className = `badge ${stance}`;
  badge.textContent = assessment ? STANCE_LABEL[assessment.stance] : "点击标注";
  badge.addEventListener("click", () => openAssessmentDialog(event, assessment));
  row.appendChild(badge);

  return row;
}

function openAssessmentDialog(event, assessment) {
  const dialog = document.getElementById("assessment-dialog");
  document.getElementById("assessment-dialog-title").textContent = `标注：${event.title}`;
  document.getElementById("assessment-reason").value = assessment ? assessment.reason : "";
  document.querySelectorAll('input[name="stance"]').forEach((radio) => {
    radio.checked = assessment !== null && radio.value === assessment.stance;
  });
  document.getElementById("assessment-delete").classList.toggle("hidden", assessment === null);

  const form = document.getElementById("assessment-form");
  form.onsubmit = async (submitEvent) => {
    submitEvent.preventDefault();
    const stance = form.querySelector('input[name="stance"]:checked');
    const reason = document.getElementById("assessment-reason").value.trim();
    if (!stance || !reason) {
      showError("请选择判断并填写理由。");
      return;
    }
    try {
      await api(`/hypotheses/${state.currentHypothesisId}/assessments`, {
        method: "PUT",
        body: JSON.stringify({ event_id: event.id, stance: stance.value, reason }),
      });
      dialog.close();
      await refreshAfterChange();
    } catch (error) {
      showError(error.message);
    }
  };

  document.getElementById("assessment-delete").onclick = async () => {
    try {
      await api(
        `/hypotheses/${state.currentHypothesisId}/assessments/events/${event.id}`,
        { method: "DELETE" }
      );
      dialog.close();
      await refreshAfterChange();
    } catch (error) {
      showError(error.message);
    }
  };
  document.getElementById("assessment-cancel").onclick = () => dialog.close();
  dialog.showModal();
}

async function refreshAfterChange() {
  await loadCard();
  renderHypothesisList();
  renderTimeline();
}

function toggleForm(formId, show) {
  document.getElementById(formId).classList.toggle("hidden", !show);
}

function initForms() {
  document.getElementById("new-hypothesis-btn").addEventListener("click", () =>
    toggleForm("hypothesis-form", true)
  );
  document.querySelectorAll("[data-cancel]").forEach((button) => {
    button.addEventListener("click", () =>
      toggleForm(button.dataset.cancel, false)
    );
  });

  document.getElementById("hypothesis-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const title = document.getElementById("hypothesis-title").value.trim();
    const description = document.getElementById("hypothesis-desc").value.trim();
    if (!title) return;
    try {
      const hypothesis = await api("/hypotheses", {
        method: "POST",
        body: JSON.stringify({ title, description }),
      });
      event.target.reset();
      toggleForm("hypothesis-form", false);
      await loadHypotheses();
      await selectHypothesis(hypothesis.id);
    } catch (error) {
      showError(error.message);
    }
  });

  document.getElementById("new-event-btn").addEventListener("click", () => {
    const now = new Date();
    document.getElementById("event-time").value = toLocalInput(now.toISOString());
    toggleForm("event-form", true);
  });

  document.getElementById("event-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const payload = {
      title: document.getElementById("event-title").value.trim(),
      occurred_at: new Date(document.getElementById("event-time").value).toISOString(),
      source: document.getElementById("event-source").value.trim(),
      description: document.getElementById("event-desc").value.trim(),
    };
    if (!payload.title) return;
    try {
      await api("/events", { method: "POST", body: JSON.stringify(payload) });
      event.target.reset();
      toggleForm("event-form", false);
      await refreshAfterChange();
    } catch (error) {
      showError(error.message);
    }
  });
}

async function init() {
  initForms();
  await loadHypotheses();
  if (state.hypotheses.length > 0) {
    await selectHypothesis(state.hypotheses[0].id);
  } else {
    renderTimeline();
  }
}

init().catch((error) => showError(error.message));
