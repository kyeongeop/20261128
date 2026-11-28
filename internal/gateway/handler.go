package gateway

import (
	"encoding/json"
	"html/template"
	"net/http"
	"strconv"
	"time"

	"localtls/gateway/internal/certstore"
	"localtls/gateway/internal/inventory"
)

// pageData is rendered by the inventory HTML template.
type pageData struct {
	GeneratedAt     string
	Now             time.Time
	Entries         []certstore.Entry
	TotalCount      int
	ExpiredCount    int
	ExpiringCount   int
	StaleCount      int
	IncompleteCount int
	Filters         filterForm
	FilterError     string
}

type filterForm struct {
	ExpiringBefore     string
	ExpiringWithinDays int
	IncludeExpired     bool
}

// Handler returns the HTTP handler exposing the certificate inventory.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	// 页面/API 以子树根注册并显式限定 GET，重载接口用精确模式限定
	// POST，避免不同方法的模式在 ServeMux 中互相遮蔽。
	mux.HandleFunc("GET /certificates/", g.handleInventoryPage)
	mux.HandleFunc("GET /api/certificates/", g.handleInventoryJSON)
	mux.HandleFunc("POST /certificates/reload", g.handleReload)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	return mux
}

// scanInventory performs a fresh filesystem scan and joins it with config
// bindings and the runtime registry.
func (g *Gateway) scanInventory(now time.Time) ([]certstore.Entry, error) {
	scanner := certstore.Scanner{Roots: g.config.CertRoots}
	scanned, scanErr := scanner.Scan()
	builder := inventory.Builder{
		Bindings: g.config.Bindings(),
		Registry: g.registry,
		Now:      now,
	}
	entries := builder.Build(scanned)
	return entries, scanErr
}

func (g *Gateway) handleInventoryPage(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	entries, scanErr := g.scanInventory(now)

	query := r.URL.Query()
	days, _ := strconv.Atoi(query.Get("expiringWithinDays"))
	form := filterForm{
		ExpiringBefore:     query.Get("expiringBefore"),
		ExpiringWithinDays: days,
		IncludeExpired:     query.Get("includeExpired") == "1",
	}
	filter, err := inventory.ParseFilter(form.ExpiringBefore, days, form.IncludeExpired, now)
	if err != nil {
		renderInventoryPage(w, http.StatusBadRequest, pageData{
			GeneratedAt: now.Format(time.RFC3339),
			Now:         now,
			Filters:     form,
			FilterError: err.Error(),
		})
		return
	}
	filtered := filter.Apply(entries)

	data := pageData{
		GeneratedAt: now.Format(time.RFC3339),
		Now:         now,
		Entries:     filtered,
		TotalCount:  len(entries),
		Filters:     form,
	}
	for _, entry := range entries {
		switch {
		case entry.Expired(now):
			data.ExpiredCount++
		case entry.ExpiresWithin(30*24*time.Hour, now):
			data.ExpiringCount++
		}
		if entry.UsageStatus == certstore.UsageStale {
			data.StaleCount++
		}
		if entry.ChainStatus != certstore.ChainComplete {
			data.IncompleteCount++
		}
	}
	if scanErr != nil {
		data.FilterError = "部分证书目录扫描失败: " + scanErr.Error()
	}
	renderInventoryPage(w, http.StatusOK, data)
}

func (g *Gateway) handleInventoryJSON(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	entries, scanErr := g.scanInventory(now)

	query := r.URL.Query()
	days, _ := strconv.Atoi(query.Get("expiringWithinDays"))
	filter, err := inventory.ParseFilter(query.Get("expiringBefore"), days,
		query.Get("includeExpired") == "1", now)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	response := map[string]any{
		"generatedAt": now.Format(time.RFC3339),
		"entries":     filter.Apply(entries),
	}
	if scanErr != nil {
		response["scanWarning"] = scanErr.Error()
	}
	writeJSON(w, http.StatusOK, response)
}

func (g *Gateway) handleReload(w http.ResponseWriter, r *http.Request) {
	if err := g.Reload(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Location", "/certificates/")
	w.WriteHeader(http.StatusSeeOther)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

var inventoryTemplate = template.Must(template.New("inventory").Funcs(template.FuncMap{
	"daysLeft":    daysLeft,
	"statusLabel": statusLabel,
	"chainLabel":  chainLabel,
}).Parse(inventoryHTML))

func renderInventoryPage(w http.ResponseWriter, status int, data pageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = inventoryTemplate.Execute(w, data)
}

func daysLeft(notAfter, now time.Time) int {
	return int(notAfter.Sub(now).Hours() / 24)
}

func statusLabel(status certstore.UsageStatus) string {
	switch status {
	case certstore.UsageActive:
		return "使用中（已加载）"
	case certstore.UsageStale:
		return "不一致：文件已替换但网关未重载"
	case certstore.UsageUnused:
		return "未被配置引用"
	default:
		return "运行状态未知"
	}
}

func chainLabel(status certstore.ChainStatus) string {
	switch status {
	case certstore.ChainComplete:
		return "完整"
	case certstore.ChainIncomplete:
		return "不完整"
	default:
		return "无法解析"
	}
}
