package gateway

const inventoryHTML = `
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>证书库存 · 本地 TLS 网关</title>
<style>
body { font-family: -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif;
       margin: 0; padding: 24px; background: #f6f7f9; color: #1f2430; }
h1 { font-size: 20px; margin: 0 0 4px; }
.muted { color: #6b7280; font-size: 13px; }
.cards { display: flex; gap: 12px; margin: 16px 0; flex-wrap: wrap; }
.card { background: #fff; border: 1px solid #e5e7eb; border-radius: 8px;
        padding: 12px 16px; min-width: 130px; }
.card .num { font-size: 24px; font-weight: 700; }
.card.warn .num { color: #b45309; }
.card.bad .num { color: #b91c1c; }
form.filters { background: #fff; border: 1px solid #e5e7eb; border-radius: 8px;
       padding: 12px 16px; display: flex; gap: 12px; align-items: end; flex-wrap: wrap; }
form.filters label { font-size: 12px; color: #4b5563; display: flex;
       flex-direction: column; gap: 4px; }
input, select, button { font-size: 14px; padding: 6px 10px; border: 1px solid #d1d5db;
       border-radius: 6px; }
button { background: #2563eb; color: #fff; border: none; cursor: pointer; }
button.secondary { background: #6b7280; }
table { width: 100%; border-collapse: collapse; background: #fff; margin-top: 16px;
       border: 1px solid #e5e7eb; border-radius: 8px; overflow: hidden; font-size: 13px; }
th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #eef0f3;
       vertical-align: top; }
th { background: #f3f4f6; font-weight: 600; }
.tag { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px;
       white-space: nowrap; }
.tag.ok { background: #dcfce7; color: #166534; }
.tag.warn { background: #fef3c7; color: #92400e; }
.tag.bad { background: #fee2e2; color: #991b1b; }
.tag.info { background: #e0e7ff; color: #3730a3; }
.mono { font-family: ui-monospace, monospace; font-size: 12px; word-break: break-all; }
.detail { color: #6b7280; font-size: 12px; margin-top: 4px; }
.error { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b;
       padding: 10px 14px; border-radius: 8px; margin: 12px 0; }
</style>
</head>
<body>
<h1>证书库存与到期提醒</h1>
<div class="muted">生成时间 {{.GeneratedAt}} · 共扫描 {{.TotalCount}} 份证书 · 仅使用本地文件与网关运行时状态</div>
{{if .FilterError}}<div class="error">{{.FilterError}}</div>{{end}}

<div class="cards">
  <div class="card bad"><div class="num">{{.ExpiredCount}}</div><div class="muted">已过期</div></div>
  <div class="card warn"><div class="num">{{.ExpiringCount}}</div><div class="muted">30 天内到期</div></div>
  <div class="card warn"><div class="num">{{.StaleCount}}</div><div class="muted">替换后未重载</div></div>
  <div class="card"><div class="num">{{.IncompleteCount}}</div><div class="muted">链不完整</div></div>
</div>

<form class="filters" method="get" action="/certificates/">
  <label>到期日早于
    <input type="date" name="expiringBefore" value="{{.Filters.ExpiringBefore}}">
  </label>
  <label>到期窗口（天）
    <input type="number" name="expiringWithinDays" min="1"
           value="{{if gt .Filters.ExpiringWithinDays 0}}{{.Filters.ExpiringWithinDays}}{{end}}"
           placeholder="例如 30">
  </label>
  <label>包含已过期
    <select name="includeExpired">
      <option value="0"{{if not .Filters.IncludeExpired}} selected{{end}}>否</option>
      <option value="1"{{if .Filters.IncludeExpired}} selected{{end}}>是</option>
    </select>
  </label>
  <button type="submit">筛选</button>
  <a href="/certificates/"><button type="button" class="secondary">重置</button></a>
</form>

<form method="post" action="/certificates/reload" style="margin-top:12px">
  <button type="submit">重载网关证书配置</button>
  <span class="muted">替换证书文件后点击，使网关加载新证书并消除“不一致”状态</span>
</form>

<table>
<thead><tr>
  <th>域名</th><th>签发者</th><th>到期时间</th><th>剩余天数</th>
  <th>链完整性</th><th>当前使用状态</th><th>证书文件</th>
</tr></thead>
<tbody>
{{range .Entries}}
<tr>
  <td>{{range .Domains}}<div>{{.}}</div>{{else}}<div class="muted">（无 SAN/CN）</div>{{end}}</td>
  <td>{{.Issuer}}</td>
  <td>{{.NotAfter.Format "2006-01-02 15:04:05 MST"}}</td>
  <td>
    {{$left := daysLeft .NotAfter $.Now}}
    {{if .Expired $.Now}}<span class="tag bad">已过期 {{$left}} 天</span>
    {{else if lt $left 30}}<span class="tag warn">{{$left}} 天后到期</span>
    {{else}}<span class="tag ok">{{$left}} 天</span>{{end}}
  </td>
  <td>
    {{if eq (printf "%s" .ChainStatus) "complete"}}<span class="tag ok">{{chainLabel .ChainStatus}}</span>
    {{else}}<span class="tag bad">{{chainLabel .ChainStatus}}</span>{{end}}
    {{range .ChainMessages}}<div class="detail">{{.}}</div>{{end}}
  </td>
  <td>
    {{if eq (printf "%s" .UsageStatus) "active"}}<span class="tag ok">{{statusLabel .UsageStatus}}</span>
    {{else if eq (printf "%s" .UsageStatus) "stale-not-reloaded"}}<span class="tag bad">{{statusLabel .UsageStatus}}</span>
    {{else if eq (printf "%s" .UsageStatus) "unused"}}<span class="tag info">{{statusLabel .UsageStatus}}</span>
    {{else}}<span class="tag warn">{{statusLabel .UsageStatus}}</span>{{end}}
    {{if .BoundDomains}}<div class="detail">配置绑定: {{range .BoundDomains}}{{.}} {{end}}</div>{{end}}
    {{if .ParseError}}<div class="detail">{{.ParseError}}</div>{{end}}
  </td>
  <td class="mono">{{.LeafPath}}<div class="detail">指纹 SHA-256: {{.Fingerprint}}</div></td>
</tr>
{{else}}
<tr><td colspan="7" class="muted">没有匹配筛选条件的证书。</td></tr>
{{end}}
</tbody>
</table>
</body>
</html>
`
