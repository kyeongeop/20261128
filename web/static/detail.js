"use strict";

const fileId = decodeURIComponent(location.pathname.split("/").filter(Boolean)[1]);

const ACTION_LABELS = {
  created: "创建",
  authorized: "授权",
  previewed: "预览",
  downloaded: "下载",
  revoked: "撤销",
  moved: "移动",
};

const ACTIONS = Object.keys(ACTION_LABELS);
let versions = [];

function el(tag, text) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  return node;
}

function setMessage(node, text, ok) {
  node.className = ok ? "ok" : "err";
  node.textContent = text || "";
}

function fmtTime(value) {
  if (!value) return "";
  return new Date(value).toISOString().replace("T", " ").replace(/\.\d+Z$/, "Z");
}

// datetime-local uses local time; convert to RFC3339 for the API.
function localToRFC3339(value) {
  if (!value) return "";
  return new Date(value).toISOString();
}

function describeEvent(ev) {
  switch (ev.action) {
    case "authorized":
    case "revoked":
      return `目标用户：${ev.target_user}`;
    case "moved":
      return `${ev.from_path || "(无原路径)"} → ${ev.to_path}`;
    default:
      return ev.detail || "";
  }
}

function populateActionSelects() {
  for (const id of ["f-action", "r-action"]) {
    const select = document.getElementById(id);
    for (const action of ACTIONS) {
      const option = el("option", `${ACTION_LABELS[action]} (${action})`);
      option.value = action;
      select.appendChild(option);
    }
  }
}

async function loadFile() {
  const res = await fetch(`/api/files/${encodeURIComponent(fileId)}`);
  if (!res.ok) throw new Error("文件不存在或已被删除");
  const meta = await res.json();
  document.title = `访问时间线 - ${meta.name}`;
  document.getElementById("title").textContent = `文件访问时间线：${meta.name}`;
  const box = document.getElementById("meta");
  for (const [label, value] of [
    ["文件 ID", meta.id],
    ["路径", meta.path],
    ["所有者", meta.owner_id],
    ["创建时间", fmtTime(meta.created_at)],
  ]) {
    const span = el("span", `${label}：${value}`);
    box.appendChild(span);
  }
}

async function loadVersions() {
  const res = await fetch(`/api/files/${encodeURIComponent(fileId)}/versions`);
  versions = await res.json();
  const tbody = document.getElementById("versions");
  tbody.innerHTML = "";
  const versionSelect = document.getElementById("r-version");
  versionSelect.innerHTML = "";
  versionSelect.appendChild(new Option("不关联版本", ""));
  for (const v of versions) {
    const tr = document.createElement("tr");
    tr.id = `version-${encodeURIComponent(v.id)}`;
    tr.innerHTML = "<td></td><td><code></code></td><td></td><td></td>";
    tr.children[0].textContent = `v${v.number}`;
    tr.children[1].firstChild.textContent = v.id;
    tr.children[2].textContent = v.label || "";
    tr.children[3].textContent = fmtTime(v.created_at);
    tbody.appendChild(tr);
    versionSelect.appendChild(new Option(`v${v.number} ${v.label || ""}`, v.id));
  }
}

function buildQuery() {
  const params = new URLSearchParams();
  const actor = document.getElementById("f-actor").value.trim();
  const action = document.getElementById("f-action").value;
  const from = localToRFC3339(document.getElementById("f-from").value);
  const to = localToRFC3339(document.getElementById("f-to").value);
  if (actor) params.set("actor_id", actor);
  if (action) params.set("action", action);
  if (from) params.set("from", from);
  if (to) params.set("to", to);
  const query = params.toString();
  history.replaceState(null, "", query ? `?${query}` : location.pathname);
  return query;
}

async function loadTimeline() {
  const msg = document.getElementById("filter-msg");
  msg.className = "muted";
  let query = "";
  try {
    query = buildQuery();
  } catch (err) {
    setMessage(msg, err.message, false);
    return;
  }
  const res = await fetch(
    `/api/files/${encodeURIComponent(fileId)}/timeline${query ? "?" + query : ""}`
  );
  const body = await res.json();
  if (!res.ok) {
    setMessage(msg, body.error || "加载失败", false);
    return;
  }
  renderTimeline(body);
  msg.textContent = `共 ${body.length} 条记录`;
}

function renderTimeline(events) {
  const tbody = document.getElementById("timeline");
  tbody.innerHTML = "";
  document.getElementById("empty").hidden = events.length > 0;
  for (const ev of events) {
    const tr = document.createElement("tr");
    tr.id = `event-${encodeURIComponent(ev.key)}`;

    const timeTd = el("td", fmtTime(ev.occurred_at));
    const actionTd = document.createElement("td");
    const badge = el("span", `${ACTION_LABELS[ev.action] || ev.action}`);
    badge.className = `badge ${ev.action}`;
    actionTd.appendChild(badge);

    const actorTd = el("td", ev.actor_id);
    const descTd = el("td", describeEvent(ev));

    const versionTd = document.createElement("td");
    if (ev.version_id) {
      const link = el("a", ev.version_id);
      link.href = `#version-${encodeURIComponent(ev.version_id)}`;
      versionTd.appendChild(link);
    } else {
      versionTd.textContent = "—";
    }

    const keyTd = document.createElement("td");
    const code = el("code", ev.key);
    code.className = "key";
    keyTd.appendChild(code);

    const opsTd = document.createElement("td");
    const delForm = document.createElement("form");
    delForm.className = "inline";
    const delBtn = el("button", "删除");
    delBtn.type = "submit";
    delBtn.className = "danger";
    delForm.appendChild(delBtn);
    delForm.addEventListener("submit", (e) => deleteEvent(e, ev.key));
    opsTd.appendChild(delForm);

    tr.append(timeTd, actionTd, actorTd, descTd, versionTd, keyTd, opsTd);
    tbody.appendChild(tr);
  }
}

async function deleteEvent(event, key) {
  event.preventDefault();
  if (!window.confirm(`确认删除事件 ${key}？删除后重复上报也不会恢复。`)) return;
  const res = await fetch(
    `/api/files/${encodeURIComponent(fileId)}/events/${encodeURIComponent(key)}`,
    { method: "DELETE" }
  );
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    window.alert(body.error || "删除失败");
    return;
  }
  await loadTimeline();
}

function readReportInput() {
  const payload = {
    action: document.getElementById("r-action").value,
    actor_id: document.getElementById("r-actor").value.trim(),
    version_id: document.getElementById("r-version").value,
    target_user: document.getElementById("r-target").value.trim(),
    from_path: document.getElementById("r-from-path").value.trim(),
    to_path: document.getElementById("r-to-path").value.trim(),
    detail: document.getElementById("r-detail").value.trim(),
    client_id: document.getElementById("r-client").value.trim(),
  };
  const when = document.getElementById("r-time").value;
  payload.occurred_at = when ? localToRFC3339(when) : new Date().toISOString();
  return payload;
}

async function reportEvent(event) {
  event.preventDefault();
  const msg = document.getElementById("report-msg");
  const payload = readReportInput();
  const res = await fetch(`/api/files/${encodeURIComponent(fileId)}/events`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const body = await res.json();
  if (!res.ok) {
    setMessage(msg, body.error || "上报失败", false);
    return;
  }
  setMessage(
    msg,
    body.duplicate ? "重复上报，已合并到原事件" : `已记录事件，去重键：${body.event.key}`,
    true
  );
  await loadTimeline();
}

async function registerVersion() {
  const label = window.prompt("新版本标签（可留空）", "") ?? "";
  const res = await fetch(`/api/files/${encodeURIComponent(fileId)}/versions`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ label }),
  });
  const body = await res.json();
  const msg = document.getElementById("report-msg");
  if (!res.ok) {
    setMessage(msg, body.error || "版本登记失败", false);
    return;
  }
  setMessage(msg, `已登记 ${body.id}`, true);
  await loadVersions();
}

function hydrateFiltersFromURL() {
  const params = new URLSearchParams(location.search);
  if (params.has("actor_id")) document.getElementById("f-actor").value = params.get("actor_id");
  if (params.has("action")) document.getElementById("f-action").value = params.get("action");
  // RFC3339 → datetime-local needs a local wall-clock string.
  for (const [param, inputId] of [["from", "f-from"], ["to", "f-to"]]) {
    const raw = params.get(param);
    if (raw) {
      const d = new Date(raw);
      if (!Number.isNaN(d.getTime())) {
        document.getElementById(inputId).value = new Date(d.getTime() - d.getTimezoneOffset() * 60000)
          .toISOString().slice(0, 16);
      }
    }
  }
}

function bindControls() {
  document.getElementById("apply").addEventListener("click", loadTimeline);
  document.getElementById("reset").addEventListener("click", () => {
    for (const id of ["f-actor", "f-from", "f-to"]) document.getElementById(id).value = "";
    document.getElementById("f-action").value = "";
    loadTimeline();
  });
  document.getElementById("report").addEventListener("click", reportEvent);
  document.getElementById("add-version").addEventListener("click", registerVersion);
  for (const id of ["f-actor", "f-action", "f-from", "f-to"]) {
    document.getElementById(id).addEventListener("keydown", (e) => {
      if (e.key === "Enter") loadTimeline();
    });
  }
}

async function init() {
  populateActionSelects();
  bindControls();
  hydrateFiltersFromURL();
  await loadFile();
  await loadVersions();
  await loadTimeline();
}

init().catch((err) => {
  const box = document.getElementById("meta");
  box.textContent = String(err.message || err);
});
