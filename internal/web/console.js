"use strict";

const configurationsElement = document.getElementById("configurations");
const messageElement = document.getElementById("import-message");
const generatedAtElement = document.getElementById("generated-at");
const metadataInput = document.getElementById("metadata-input");
const metadataFile = document.getElementById("metadata-file");
const importButton = document.getElementById("import-button");
const refreshButton = document.getElementById("refresh-button");

const statusLabels = {
  healthy: "正常",
  overlap: "证书重叠",
  degraded: "部分停用",
  stale: "元数据过期",
  unavailable: "不可用",
};

const certificateStatusLabels = {
  active: "已启用",
  pending: "待启用",
  expired: "已停用",
};

const capabilityLabels = {
  saml_sso: "SAML 登录",
  saml_slo: "SAML 单点登出",
};

function escapeHTML(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function formatDate(value) {
  if (!value) return "未声明";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return escapeHTML(value);
  return date.toLocaleString("zh-CN", { hour12: false });
}

function shortFingerprint(value) {
  if (!value) return "";
  return value.length > 24 ? `${value.slice(0, 12)}…${value.slice(-8)}` : value;
}

function showMessage(text, isError) {
  messageElement.hidden = false;
  messageElement.textContent = text;
  messageElement.classList.toggle("error", Boolean(isError));
}

function hideMessage() {
  messageElement.hidden = true;
  messageElement.textContent = "";
  messageElement.classList.remove("error");
}

async function importMetadata() {
  const metadata = metadataInput.value.trim();
  if (!metadata) {
    showMessage("请粘贴 SAML 元数据 XML 或选择文件。", true);
    return;
  }
  importButton.disabled = true;
  hideMessage();
  try {
    const response = await fetch("/api/v1/saml/metadata", {
      method: "POST",
      headers: { "Content-Type": "application/xml; charset=utf-8" },
      body: metadata,
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || "元数据导入失败");
    const overlap = payload.certificate_overlap ? "，当前处于旧新证书重叠期" : "";
    showMessage(`导入成功：新增 ${payload.added_certificates} 张证书${overlap}。`, false);
    metadataInput.value = "";
    await loadConfigurations();
  } catch (error) {
    showMessage(error.message || "元数据导入失败", true);
  } finally {
    importButton.disabled = false;
  }
}

function renderCertificate(certificate) {
  return `
    <tr>
      <td class="mono" title="${escapeHTML(certificate.fingerprint_sha256)}">${escapeHTML(shortFingerprint(certificate.fingerprint_sha256))}</td>
      <td>${escapeHTML(certificate.subject)}</td>
      <td>${formatDate(certificate.not_before)}</td>
      <td>${formatDate(certificate.not_after)}</td>
      <td><span class="badge ${escapeHTML(certificate.status)}">${escapeHTML(certificateStatusLabels[certificate.status] || certificate.status)}</span></td>
    </tr>`;
}

function renderEndpoints(endpoints) {
  if (!endpoints || endpoints.length === 0) return '<p class="muted">未配置</p>';
  return `<ul class="endpoint-list">${endpoints.map((endpoint) =>
    `<li><span class="mono">${escapeHTML(endpoint.binding || "未声明绑定")}</span><br>${escapeHTML(endpoint.location)}</li>`
  ).join("")}</ul>`;
}

function renderImpact(impact) {
  const capabilities = (impact.affected_capabilities || [])
    .map((value) => capabilityLabels[value] || value)
    .join("、");
  return `
    <div class="impact ${escapeHTML(impact.level)}">
      <div class="impact-title">影响范围</div>
      <p>${escapeHTML(impact.summary)}</p>
      <p class="muted">受影响用户：${escapeHTML(impact.affected_user_description)}</p>
      ${capabilities ? `<p class="muted">受影响能力：${escapeHTML(capabilities)}</p>` : ""}
      ${impact.expired_certificate_ids?.length ? `<p class="muted">已自动停用证书：${impact.expired_certificate_ids.map((id) => escapeHTML(shortFingerprint(id))).join("、")}</p>` : ""}
    </div>`;
}

function renderConfiguration(configuration) {
  const certificates = configuration.certificates || [];
  return `
    <article class="configuration">
      <div class="config-top">
        <h3 class="mono">${escapeHTML(configuration.entity_id)}</h3>
        <div class="badges">
          <span class="badge ${escapeHTML(configuration.status)}">${escapeHTML(statusLabels[configuration.status] || configuration.status)}</span>
          <span class="badge ${configuration.enabled ? "active" : "expired"}">${configuration.enabled ? "登录可用" : "登录停用"}</span>
        </div>
      </div>
      <div class="meta-grid">
        <div class="metric">
          <div class="metric-label">有效签名证书</div>
          <div class="metric-value">${certificates.filter((certificate) => certificate.status === "active").length} 张</div>
        </div>
        <div class="metric">
          <div class="metric-label">元数据有效期</div>
          <div class="metric-value">${formatDate(configuration.metadata_valid_until)}${configuration.metadata_expired ? "（已过期）" : ""}</div>
        </div>
        <div class="metric">
          <div class="metric-label">最近更新</div>
          <div class="metric-value">${formatDate(configuration.updated_at)}</div>
        </div>
      </div>
      <h3>SSO 端点</h3>
      ${renderEndpoints(configuration.single_sign_on)}
      <h3>SLO 端点</h3>
      ${renderEndpoints(configuration.single_logout)}
      <h3 class="subsection">签名证书</h3>
      <table>
        <thead><tr><th>指纹</th><th>主题</th><th>生效时间</th><th>到期时间</th><th>状态</th></tr></thead>
        <tbody>${certificates.map(renderCertificate).join("")}</tbody>
      </table>
      ${renderImpact(configuration.impact_scope)}
    </article>`;
}

async function loadConfigurations() {
  try {
    const response = await fetch("/api/v1/saml/configurations", { headers: { Accept: "application/json" } });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || "配置加载失败");
    generatedAtElement.textContent = `状态生成于 ${formatDate(payload.generated_at)}`;
    const configurations = payload.configurations || [];
    configurationsElement.innerHTML = configurations.length
      ? configurations.map(renderConfiguration).join("")
      : '<p class="empty">尚未导入身份提供方元数据。</p>';
  } catch (error) {
    generatedAtElement.textContent = "";
    configurationsElement.innerHTML = `<p class="empty">${escapeHTML(error.message || "配置加载失败")}</p>`;
  }
}

metadataFile.addEventListener("change", async () => {
  const file = metadataFile.files?.[0];
  if (!file) return;
  metadataInput.value = await file.text();
  showMessage(`已读取 ${file.name}。`, false);
});

importButton.addEventListener("click", importMetadata);
refreshButton.addEventListener("click", loadConfigurations);
loadConfigurations();
