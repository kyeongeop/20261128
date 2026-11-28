"use strict";

const $ = (id) => document.getElementById(id);
const state = { preview: null, busy: false };
const statusLabels = { active: "生效中", expired: "已过期", revoked: "已撤销", all: "全部" };
const actionLabels = { "shares.batch_revoke": "批量撤销", "share.revoke": "单条撤销" };

function setMessage(kind, text) {
  const box = $("action-message");
  box.className = `message ${kind}`;
  box.textContent = text;
  box.hidden = false;
}

function clearMessage() {
  const box = $("action-message");
  box.hidden = true;
  box.textContent = "";
}

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  headers.set("Accept", "application/json");
  const response = await fetch(path, { ...options, headers });
  let payload = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }
  if (!response.ok) {
    const error = new Error(payload?.error?.message || `请求失败（HTTP ${response.status}）`);
    error.status = response.status;
    error.payload = payload;
    throw error;
  }
  return payload;
}

function postJSON(path, payload) {
  return api(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Admin-User": "admin" },
    body: JSON.stringify(payload),
  });
}

function dateInputToISO(id) {
  const raw = $(id).value.trim();
  if (!raw) return "";
  const parsed = new Date(raw);
  return Number.isNaN(parsed.getTime()) ? raw : parsed.toISOString();
}

function filterValues() {
  return {
    owner: $("owner-input").value.trim(),
    directory: $("directory-input").value.trim(),
    status: $("status-select").value,
    createdFrom: dateInputToISO("created-from-input"),
    createdTo: dateInputToISO("created-to-input"),
  };
}

function compactFilter(filter) {
  return Object.fromEntries(Object.entries(filter).filter(([, value]) => value !== ""));
}

function formatDate(value) {
  if (!value) return "永久";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat("zh-CN", {
    year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit",
  }).format(date);
}

function statusBadge(status) {
  const span = document.createElement("span");
  span.className = `status ${status || "all"}`;
  span.textContent = statusLabels[status] || status || "未知";
  return span;
}

function addEmptyRow(body, columns, text) {
  const row = document.createElement("tr");
  row.className = "empty-row";
  const cell = document.createElement("td");
  cell.colSpan = columns;
  cell.textContent = text;
  row.appendChild(cell);
  body.appendChild(row);
}

function textCell(text, className = "") {
  const cell = document.createElement("td");
  cell.textContent = text ?? "";
  if (className) cell.className = className;
  return cell;
}

function updateConfirmState() {
  const reasonReady = $("reason-input").value.trim().length > 0;
  $("confirm-button").disabled = state.busy || !state.preview ||
    state.preview.shareCount < 1 || !reasonReady;
}

function resetPreview() {
  state.preview = null;
  $("affected-file-count").textContent = "—";
  $("affected-share-count").textContent = "—";
  $("preview-badge").textContent = "未预览";
  $("preview-badge").className = "count-badge";
  $("preview-content").hidden = true;
  $("preview-files-body").replaceChildren();
  const empty = $("preview-empty");
  empty.hidden = false;
  empty.textContent = "筛选条件已变化，请重新预览影响范围。";
  updateConfirmState();
}

function renderPreview(preview) {
  $("affected-file-count").textContent = String(preview.fileCount);
  $("affected-share-count").textContent = String(preview.shareCount);
  $("preview-badge").textContent = `${preview.fileCount} 文件 / ${preview.shareCount} 链接`;
  $("preview-badge").className = preview.shareCount > 0 ? "count-badge" : "count-badge muted";

  const empty = $("preview-empty");
  const content = $("preview-content");
  const body = $("preview-files-body");
  body.replaceChildren();
  if (preview.shareCount === 0) {
    content.hidden = true;
    empty.hidden = false;
    empty.textContent = "当前条件下没有可撤销的分享链接。";
    updateConfirmState();
    return;
  }
  empty.hidden = true;
  content.hidden = false;
  $("preview-summary").textContent =
    `本次将撤销 ${preview.shareCount} 条链接，涉及 ${preview.fileCount} 个文件。`;
  for (const file of preview.files) {
    const row = document.createElement("tr");
    row.appendChild(textCell(file.name));
    row.appendChild(textCell(file.directory, "mono"));
    row.appendChild(textCell(String(file.shareCount)));
    body.appendChild(row);
  }
  updateConfirmState();
}

function renderShares(response) {
  const body = $("shares-body");
  body.replaceChildren();
  $("shares-summary").textContent = `${response.shareCount} 条链接，${response.fileCount} 个文件`;
  if (!response.shares.length) {
    addEmptyRow(body, 7, "没有匹配的分享链接。可先通过 /api/files 与 /api/shares 建立数据。");
    return;
  }
  for (const share of response.shares) {
    const row = document.createElement("tr");
    const statusCell = document.createElement("td");
    statusCell.appendChild(statusBadge(share.status));
    row.appendChild(statusCell);
    row.appendChild(textCell(share.fileName));
    row.appendChild(textCell(share.directory, "mono"));
    row.appendChild(textCell(share.owner));
    row.appendChild(textCell(formatDate(share.createdAt)));
    row.appendChild(textCell(formatDate(share.expiresAt)));
    const linkCell = document.createElement("td");
    const link = document.createElement("a");
    link.className = "link";
    link.href = share.url;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.textContent = "打开";
    linkCell.appendChild(link);
    row.appendChild(linkCell);
    body.appendChild(row);
  }
}

async function loadShares() {
  $("shares-summary").textContent = "加载中…";
  const params = new URLSearchParams(compactFilter(filterValues()));
  try {
    const response = await api(`/api/shares?${params.toString()}`);
    renderShares(response);
  } catch (error) {
    $("shares-body").replaceChildren();
    addEmptyRow($("shares-body"), 7, error.message);
    $("shares-summary").textContent = "链接加载失败";
  }
}

function renderAudits(response) {
  const body = $("audit-body");
  body.replaceChildren();
  $("audit-count").textContent = `${response.count} 条`;
  if (!response.records.length) {
    addEmptyRow(body, 6, "尚无撤销审计记录。");
    return;
  }
  for (const record of response.records) {
    const row = document.createElement("tr");
    row.appendChild(textCell(formatDate(record.at)));
    row.appendChild(textCell(record.actor));
    row.appendChild(textCell(actionLabels[record.action] || record.action));
    row.appendChild(textCell(`${record.fileCount} 文件 / ${record.shareCount} 链接`));
    row.appendChild(textCell(record.reason || "—", "truncate"));
    row.appendChild(textCell(record.batchId, "mono truncate"));
    body.appendChild(row);
  }
}

async function loadAudits() {
  try {
    const response = await api("/api/audits?limit=30");
    renderAudits(response);
  } catch (error) {
    $("audit-body").replaceChildren();
    addEmptyRow($("audit-body"), 6, error.message);
    $("audit-count").textContent = "加载失败";
  }
}

async function previewImpact() {
  if (state.busy) return;
  state.busy = true;
  clearMessage();
  resetPreview();
  const button = $("preview-button");
  const original = button.textContent;
  button.textContent = "预览中…";
  button.disabled = true;
  updateConfirmState();
  try {
    const filter = compactFilter(filterValues());
    const preview = await postJSON("/api/shares/batch/preview", { filter });
    state.preview = preview;
    renderPreview(preview);
    if (preview.shareCount === 0) {
      setMessage("warn", "没有可撤销的链接，请调整筛选条件。");
    }
    await loadShares();
  } catch (error) {
    setMessage("error", error.message);
  } finally {
    state.busy = false;
    button.textContent = original;
    button.disabled = false;
    updateConfirmState();
  }
}

async function confirmRevoke() {
  if (state.busy || !state.preview) return;
  const reason = $("reason-input").value.trim();
  if (!reason) {
    setMessage("warn", "请填写撤销原因后再提交。");
    $("reason-input").focus();
    return;
  }
  state.busy = true;
  clearMessage();
  const button = $("confirm-button");
  const original = button.textContent;
  button.textContent = "正在原子撤销…";
  updateConfirmState();
  try {
    const payload = {
      filter: compactFilter(filterValues()),
      reason,
      expectedFileCount: state.preview.fileCount,
      expectedShareCount: state.preview.shareCount,
    };
    const result = await postJSON("/api/shares/batch/revoke", payload);
    setMessage("success",
      `已撤销 ${result.shareCount} 条链接，涉及 ${result.fileCount} 个文件。审计记录 ${result.auditId.slice(0, 12)}… 已保存。`);
    $("reason-input").value = "";
    $("reason-count").textContent = "0 / 500";
    state.preview = null;
    $("affected-file-count").textContent = "—";
    $("affected-share-count").textContent = "—";
    $("preview-badge").textContent = "已提交";
    $("preview-badge").className = "count-badge muted";
    $("preview-content").hidden = true;
    $("preview-empty").hidden = false;
    $("preview-empty").textContent = "本次批量撤销已成功提交。";
    await Promise.all([loadShares(), loadAudits()]);
  } catch (error) {
    if (error.status === 409 && error.payload?.error?.code === "preview_stale") {
      resetPreview();
      $("preview-badge").textContent = "需重新预览";
      $("preview-badge").className = "count-badge muted";
      setMessage("warn", "撤销范围已变化，本次提交已阻止。请重新预览后确认。");
      await loadShares();
    } else {
      setMessage("error", error.message);
    }
  } finally {
    state.busy = false;
    button.textContent = original;
    updateConfirmState();
  }
}

$("filter-form").addEventListener("submit", (event) => {
  event.preventDefault();
  resetPreview();
  loadShares();
});

$("preview-button").addEventListener("click", previewImpact);
$("confirm-button").addEventListener("click", confirmRevoke);
$("refresh-button").addEventListener("click", () => {
  loadShares();
  loadAudits();
});

for (const id of ["owner-input", "directory-input", "status-select", "created-from-input", "created-to-input"]) {
  $(id).addEventListener("input", resetPreview);
  $(id).addEventListener("change", resetPreview);
}

$("reason-input").addEventListener("input", () => {
  $("reason-count").textContent = `${$("reason-input").value.length} / 500`;
  updateConfirmState();
});

$("reset-button").addEventListener("click", () => {
  $("owner-input").value = "";
  $("directory-input").value = "";
  $("status-select").value = "active";
  $("created-from-input").value = "";
  $("created-to-input").value = "";
  resetPreview();
  loadShares();
});

loadShares();
loadAudits();
