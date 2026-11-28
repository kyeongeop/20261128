package httpapi

import (
	"html/template"
	"net/http"

	"example.com/internal-package-repository/internal/repository"
)

type releaseView struct {
	Info              repository.VersionInfo
	IsStable          bool
	StatusLabel       string
	StatusClass       string
	StableDownloadURL string
	CandidateURL      string
}

var releaseTemplate = template.Must(template.New("release").Parse(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Info.Name}} {{.Info.Version}} · 发布页</title>
  <style>
    :root { color-scheme: light; --ink:#17202a; --muted:#5f6b7a; --line:#d9e0e8;
      --ok:#176b3a; --warn:#9a4b00; --bad:#a12622; --panel:#f7f9fb; }
    body { margin:0; font:15px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;
      color:var(--ink); background:#fff; }
    main { max-width:960px; margin:0 auto; padding:32px 20px 64px; }
    h1 { font-size:26px; margin:0 0 4px; }
    h2 { font-size:16px; margin:0 0 12px; }
    .sub { color:var(--muted); margin:0 0 24px; }
    .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:16px; }
    .panel { border:1px solid var(--line); border-radius:10px; padding:16px; background:var(--panel); }
    .status { display:inline-block; border-radius:999px; padding:3px 10px; font-weight:650;
      font-size:12px; letter-spacing:.02em; }
    .status.ok { background:#e3f5ea; color:var(--ok); }
    .status.warn { background:#fff1dc; color:var(--warn); }
    .status.bad { background:#fde8e7; color:var(--bad); }
    dl { display:grid; grid-template-columns:130px 1fr; gap:8px 14px; margin:0; }
    dt { color:var(--muted); }
    dd { margin:0; overflow-wrap:anywhere; }
    code, .mono { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:13px; }
    table { width:100%; border-collapse:collapse; }
    th, td { text-align:left; padding:8px 6px; border-top:1px solid var(--line); vertical-align:top; }
    th { color:var(--muted); font-weight:600; font-size:13px; }
    .unknown { color:var(--muted); font-style:italic; }
    .checks { list-style:none; margin:0; padding:0; }
    .checks li { padding:4px 0; }
    .checks .yes { color:var(--ok); }
    .checks .no { color:var(--bad); }
    .problems { margin:10px 0 0; padding-left:20px; color:var(--bad); }
    .actions { margin-top:20px; display:flex; gap:12px; flex-wrap:wrap; }
    .button { display:inline-block; padding:8px 14px; border-radius:8px; text-decoration:none;
      background:var(--ink); color:#fff; font-weight:600; }
    .button.secondary { background:#fff; color:var(--ink); border:1px solid var(--line); }
    .note { color:var(--muted); font-size:13px; }
  </style>
</head>
<body>
<main>
  <h1>{{.Info.Name}} <span class="mono">{{.Info.Version}}</span></h1>
  <p class="sub">发布页 · {{.Info.PublishedAt.Format "2006-01-02 15:04:05 UTC"}} · {{.Info.PublishedBy}}</p>

  <div class="grid">
    <section class="panel">
      <h2>验证状态</h2>
      <p><span class="status {{.StatusClass}}">{{.StatusLabel}}</span></p>
      <ul class="checks">
        <li>{{if .Info.Verification.BuilderVerified}}<span class="yes">✓</span>{{else}}<span class="no">✗</span>{{end}} 构建器标识</li>
        <li>{{if .Info.Verification.MaterialsVerified}}<span class="yes">✓</span>{{else}}<span class="no">✗</span>{{end}} 材料摘要</li>
        <li>{{if .Info.Verification.ArtifactVerified}}<span class="yes">✓</span>{{else}}<span class="no">✗</span>{{end}} 产物摘要</li>
      </ul>
      {{if .Info.Verification.Problems}}
      <ul class="problems">{{range .Info.Verification.Problems}}<li>{{.}}</li>{{end}}</ul>
      {{end}}
      <p class="note">下载通道：<span class="mono">{{.Info.Channel}}</span></p>
    </section>

    <section class="panel">
      <h2>制品摘要</h2>
      <dl>
        <dt>SHA-256</dt><dd class="mono">{{if .Info.Artifact.SHA256}}{{.Info.Artifact.SHA256}}{{else}}<span class="unknown">unknown</span>{{end}}</dd>
        <dt>文件名</dt><dd class="mono">{{if .Info.Artifact.Filename}}{{.Info.Artifact.Filename}}{{else}}<span class="unknown">unknown</span>{{end}}</dd>
        <dt>大小</dt><dd>{{.Info.Artifact.Size}} 字节</dd>
        <dt>归档内文件</dt><dd>{{len .Info.Artifact.Files}} 项</dd>
      </dl>
    </section>
  </div>

  <section class="panel" style="margin-top:16px">
    <h2>构建来源</h2>
    {{if .Info.Provenance.Present}}
    <dl>
      <dt>构建器</dt><dd class="mono">{{.Info.Provenance.BuilderID}}</dd>
      <dt>产物声明</dt><dd class="mono">{{.Info.Provenance.ArtifactSHA256}}</dd>
      <dt>产物名称</dt><dd class="mono">{{if .Info.Provenance.SubjectName}}{{.Info.Provenance.SubjectName}}{{else}}<span class="unknown">unknown</span>{{end}}</dd>
    </dl>
    <h2 style="margin-top:18px">材料</h2>
    {{if .Info.Provenance.Materials}}
    <table>
      <thead><tr><th>材料</th><th>SHA-256</th><th>状态</th></tr></thead>
      <tbody>
      {{range .Info.Provenance.Materials}}
        <tr>
          <td class="mono">{{.URI}}</td>
          <td class="mono">{{.SHA256}}</td>
          <td>{{if .ContentVerified}}内容已校验{{else if .DigestValid}}摘要已声明{{else}}<span class="unknown">unknown</span>{{end}}</td>
        </tr>
      {{end}}
      </tbody>
    </table>
    {{else}}
    <p class="unknown">unknown</p>
    {{end}}
    {{if .Info.Provenance.MissingFields}}
    <p class="note">缺少字段：{{range $index, $field := .Info.Provenance.MissingFields}}{{if $index}}, {{end}}<span class="mono">{{$field}}</span>{{end}}</p>
    {{end}}
    {{else}}
    <p class="unknown">unknown</p>
    <p class="note">未提供本地来源证明文件，发布页仍可展示制品摘要，但该版本不会进入稳定下载通道。</p>
    {{end}}
  </section>

  <div class="actions">
    {{if .IsStable}}
    <a class="button" href="{{.StableDownloadURL}}">从稳定通道下载</a>
    {{else}}
    <span class="status bad">未进入稳定下载通道</span>
    <a class="button secondary" href="{{.CandidateURL}}">下载候选版本</a>
    {{end}}
    <a class="button secondary" href="/api/v1/channels/stable">稳定通道清单</a>
  </div>
  <p class="note">校验时间：{{.Info.Verification.CheckedAt.Format "2006-01-02 15:04:05 UTC"}}</p>
</main>
</body>
</html>
`))

func (s *Server) handleReleasePage(writer http.ResponseWriter, request *http.Request) {
	info, err := s.store.Version(request.PathValue("name"), request.PathValue("version"))
	if err != nil {
		writeRepositoryError(writer, err)
		return
	}
	renderRelease(writer, info)
}

func (s *Server) handleLatestReleasePage(writer http.ResponseWriter, request *http.Request) {
	name := request.PathValue("name")
	info, err := s.store.LatestStable(name)
	if err != nil {
		pkg, packageErr := s.store.Package(name)
		if packageErr != nil || len(pkg.Versions) == 0 {
			writeRepositoryError(writer, err)
			return
		}
		info = latestVersion(pkg.Versions)
	}
	renderRelease(writer, info)
}

func (s *Server) handleStableChannel(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, map[string]any{
		"channel":  repository.ChannelStable,
		"releases": s.store.StableReleases(),
	})
}

func renderRelease(writer http.ResponseWriter, info repository.VersionInfo) {
	view := releaseView{
		Info:              info,
		IsStable:          info.Channel == repository.ChannelStable,
		StatusLabel:       statusLabel(info.Verification.Status),
		StatusClass:       statusClass(info.Verification.Status),
		StableDownloadURL: "/api/v1/packages/" + info.Name + "/versions/" + info.Version + "/download",
		CandidateURL:      "/api/v1/packages/" + info.Name + "/versions/" + info.Version + "/candidate/download",
	}
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.WriteHeader(http.StatusOK)
	_ = releaseTemplate.Execute(writer, view)
}

func latestVersion(versions []repository.VersionInfo) repository.VersionInfo {
	latest := versions[0]
	for _, candidate := range versions[1:] {
		if candidate.PublishedAt.After(latest.PublishedAt) {
			latest = candidate
		}
	}
	return latest
}

func statusLabel(status repository.VerificationStatus) string {
	switch status {
	case repository.StatusVerified:
		return "验证通过 · verified"
	case repository.StatusFailed:
		return "验证失败 · failed"
	default:
		return "未验证 · unverified"
	}
}

func statusClass(status repository.VerificationStatus) string {
	switch status {
	case repository.StatusVerified:
		return "ok"
	case repository.StatusFailed:
		return "bad"
	default:
		return "warn"
	}
}
