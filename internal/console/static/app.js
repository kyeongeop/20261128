"use strict";

const state = {
  user: null,
  devices: [],
  pendingRevoke: null,
};

const identity = new URLSearchParams(window.location.search).get("user");
const byID = (id) => document.getElementById(id);

const certificateLabels = {
  valid: ["有效", "good"],
  expiring_soon: ["即将到期", "warn"],
  expired: ["已过期", "bad"],
  not_yet_valid: ["尚未生效", "warn"],
  invalid: ["无效", "bad"],
  missing: ["未提供", "muted"],
};

const trustLabels = {
  trusted: ["受信任", "good"],
  attention: ["需关注", "warn"],
  unverified: ["未验证", "muted"],
  at_risk: ["高风险", "bad"],
  revoked: ["已撤销", "bad"],
};

const riskLabels = {
  certificate_expired: "证书过期",
  certificate_expiring_soon: "证书即将到期",
  certificate_invalid: "证书无效",
  certificate_missing: "缺少证书",
  certificate_not_yet_valid: "证书尚未生效",
  never_verified: "从未验证",
  verification_stale: "验证已过期",
  device_revoked: "设备已撤销",
  os_outdated: "系统版本过旧",
  rooted: "设备已越狱",
  jailbroken: "设备已越狱",
  unknown_management: "非受管设备",
};

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function badge(text, tone) {
  return element("span", `pill ${tone}`, text);
}

async function api(path, options = {}) {
  const headers = { Accept: "application/json" };
  if (identity) headers["X-User-ID"] = identity;
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {
    method: options.method || "GET",
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });
  let payload = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }
  if (!response.ok) {
    throw new Error(payload?.error || `请求失败（${response.status}）`);
  }
  return payload;
}

function formatDate(value, withTime = false) {
  if (!value) return "从未验证";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "未知";
  return new Intl.DateTimeFormat("zh-CN", withTime
    ? { dateStyle: "medium", timeStyle: "short" }
    : { dateStyle: "medium" }).format(date);
}

function shortFingerprint(value) {
  if (!value) return "";
  const compact = value.replace(/^SHA256:/, "");
  return `SHA256:${compact.slice(0, 12)}…`;
}

async function load() {
  try {
    const [user, devices] = await Promise.all([api("/api/me"), api("/api/devices")]);
    state.user = user;
    state.devices = devices;
    renderAccount();
    renderStats();
    renderDevices();
  } catch (error) {
    showToast(error.message, true);
    byID("account-name").textContent = "无法读取账户";
    byID("device-caption").textContent = error.message;
  }
}

function renderAccount() {
  const user = state.user;
  const initials = [...user.name].slice(-2).join("").toUpperCase();
  byID("avatar").textContent = initials || "ID";
  byID("account-name").textContent = user.name;
  byID("account-email").textContent = user.email;
  const status = byID("mfa-status");
  status.textContent = user.mfa_enabled ? "MFA 已启用" : "MFA 未启用";
  status.className = `pill ${user.mfa_enabled ? "good" : "warn"}`;
}

function renderStats() {
  const count = (status) => state.devices.filter((device) => device.trust_status === status).length;
  byID("stat-total").textContent = state.devices.length;
  byID("stat-trusted").textContent = count("trusted");
  byID("stat-attention").textContent = count("attention") + count("unverified");
  byID("stat-risk").textContent = count("at_risk");
}

function filteredDevices() {
  const filter = byID("device-filter").value;
  if (filter === "active") {
    return state.devices.filter((device) => !device.revoked_at);
  }
  if (filter === "risk") {
    return state.devices.filter((device) => device.trust_status === "at_risk");
  }
  if (filter === "revoked") {
    return state.devices.filter((device) => device.revoked_at);
  }
  return state.devices;
}

function renderDevices() {
  const devices = filteredDevices();
  const rows = byID("device-rows");
  rows.replaceChildren(...devices.map(deviceRow));
  byID("empty-state").hidden = devices.length !== 0;
  const active = state.devices.filter((device) => !device.revoked_at).length;
  byID("device-caption").textContent =
    `${active} 台活动设备，${state.devices.length - active} 台已撤销`;
}

function deviceRow(device) {
  const row = element("tr");

  const identityCell = element("td");
  const identityBox = element("div", "device-cell");
  identityBox.append(
    element("span", "device-icon", "PC"),
    (() => {
      const copy = element("div", "device-copy");
      copy.append(
        element("strong", "", device.name),
        element("span", "", [device.platform || "未标注平台", device.id].join(" · ")),
      );
      return copy;
    })(),
  );
  identityCell.append(identityBox);

  const verifiedCell = element("td");
  const verifiedBox = element("div", "stack");
  verifiedBox.append(
    element("strong", "", formatDate(device.last_verified_at, true)),
    element("span", "subtle", `登记于 ${formatDate(device.registered_at)}`),
  );
  verifiedCell.append(verifiedBox);

  const certificateCell = element("td");
  const certificateBox = element("div", "stack");
  const cert = certificateLabels[device.certificate_status] || [device.certificate_status, "muted"];
  certificateBox.append(badge(cert[0], cert[1]));
  if (device.certificate_not_after) {
    certificateBox.append(element("span", "subtle", `到期：${formatDate(device.certificate_not_after)}`));
  }
  if (device.certificate_fingerprint) {
    const fingerprint = element("span", "subtle", shortFingerprint(device.certificate_fingerprint));
    fingerprint.title = device.certificate_fingerprint;
    certificateBox.append(fingerprint);
  }
  certificateCell.append(certificateBox);

  const risksCell = element("td");
  const chips = element("div", "chips");
  if (device.risk_flags.length === 0) {
    chips.append(element("span", "subtle", "—"));
  } else {
    for (const flag of device.risk_flags) {
      const serious = ["certificate_expired", "certificate_invalid", "certificate_not_yet_valid"].includes(flag);
      chips.append(element("span", `chip${serious ? " bad" : ""}`, riskLabels[flag] || flag));
    }
  }
  risksCell.append(chips);

  const trustCell = element("td");
  const trust = trustLabels[device.trust_status] || [device.trust_status, "muted"];
  trustCell.append(badge(trust[0], trust[1]));

  const actionCell = element("td", "row-actions");
  if (device.revoked_at) {
    actionCell.append(element("span", "revoked-label", `撤销于 ${formatDate(device.revoked_at)}`));
  } else {
    const button = element("button", "link-button", "撤销设备");
    button.type = "button";
    button.addEventListener("click", () => openRevoke(device));
    actionCell.append(button);
  }

  row.append(identityCell, verifiedCell, certificateCell, risksCell, trustCell, actionCell);
  return row;
}

function openRevoke(device) {
  state.pendingRevoke = device;
  byID("revoke-device-name").textContent = device.name;
  byID("revoke-error").textContent = "";
  byID("revoke-form").reset();
  byID("revoke-dialog").showModal();
}

function showToast(message, isError = false) {
  const toast = byID("toast");
  toast.textContent = message;
  toast.className = `toast show${isError ? " error" : ""}`;
  window.clearTimeout(showToast.timer);
  showToast.timer = window.setTimeout(() => {
    toast.className = "toast";
  }, 4200);
}

byID("open-register").addEventListener("click", () => {
  byID("register-form").reset();
  byID("register-error").textContent = "";
  byID("register-dialog").showModal();
});

for (const button of document.querySelectorAll("[data-close]")) {
  button.addEventListener("click", () => byID(button.dataset.close).close());
}

byID("device-filter").addEventListener("change", renderDevices);

byID("register-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const submit = form.querySelector('[type="submit"]');
  const data = new FormData(form);
  const riskFlags = String(data.get("risk_flags") || "")
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean);
  const payload = {
    name: String(data.get("name") || "").trim(),
    platform: String(data.get("platform") || "").trim(),
    certificate_pem: String(data.get("certificate_pem") || "").trim(),
    risk_flags: riskFlags,
  };
  byID("register-error").textContent = "";
  submit.disabled = true;
  try {
    await api("/api/devices", { method: "POST", body: payload });
    byID("register-dialog").close();
    showToast("设备已登记，等待首次验证");
    await load();
  } catch (error) {
    byID("register-error").textContent = error.message;
  } finally {
    submit.disabled = false;
  }
});

byID("revoke-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!state.pendingRevoke) return;
  const form = event.currentTarget;
  const submit = form.querySelector('[type="submit"]');
  const reason = String(new FormData(form).get("reason") || "").trim();
  byID("revoke-error").textContent = "";
  submit.disabled = true;
  try {
    const result = await api(
      `/api/devices/${encodeURIComponent(state.pendingRevoke.id)}/revoke`,
      { method: "POST", body: { reason } },
    );
    byID("revoke-dialog").close();
    showToast(`设备已撤销；${result.sessions_revoked} 个会话和 ${result.push_credentials_revoked} 个推送凭据已失效`);
    state.pendingRevoke = null;
    await load();
  } catch (error) {
    byID("revoke-error").textContent = error.message;
  } finally {
    submit.disabled = false;
  }
});

load();
