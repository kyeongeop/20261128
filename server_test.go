package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// fakeClock 返回一个可手动推进的时间源，避免测试依赖真实睡眠。
func fakeClock(start time.Time) (func() time.Time, func(time.Duration)) {
	var cur atomic.Int64
	cur.Store(start.UnixNano())
	return func() time.Time { return time.Unix(0, cur.Load()).UTC() },
		func(d time.Duration) { cur.Add(int64(d)) }
}

func uploadFixture(t *testing.T, srv *Server, name string) StoredFile {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile("file", name)
	if err != nil {
		t.Fatalf("create form file: %v", err)
	}
	if _, err := part.Write(content); err != nil {
		t.Fatalf("write form file: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/files", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload status = %d, body %s", rec.Code, rec.Body)
	}
	var f StoredFile
	if err := json.Unmarshal(rec.Body.Bytes(), &f); err != nil {
		t.Fatalf("decode upload response: %v", err)
	}
	return f
}

func createShare(t *testing.T, srv *Server, fileID, ttl, user string) shareResponse {
	t.Helper()
	body := fmt.Sprintf(`{"fileId":%q,"ttl":%q}`, fileID, ttl)
	req := httptest.NewRequest(http.MethodPost, "/api/shares", bytes.NewBufferString(body))
	req.Header.Set("X-User", user)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create share status = %d, body %s", rec.Code, rec.Body)
	}
	var resp shareResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode share response: %v", err)
	}
	return resp
}

func get(t *testing.T, srv *Server, path string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	b, err := io.ReadAll(rec.Result().Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return rec.Code, string(b)
}

// assertAllExpired 验证预览、下载、缩略图三个接口返回同一个失效页。
func assertAllExpired(t *testing.T, srv *Server, shareID string) {
	t.Helper()
	paths := []string{"/s/" + shareID, "/s/" + shareID + "/download", "/s/" + shareID + "/thumb"}
	var want string
	for i, p := range paths {
		code, body := get(t, srv, p)
		if code != http.StatusGone {
			t.Fatalf("GET %s status = %d, want 410", p, code)
		}
		if i == 0 {
			want = body
			continue
		}
		if body != want {
			t.Fatalf("GET %s body differs from preview expired page", p)
		}
	}
}

func TestShareTTLOptions(t *testing.T) {
	dir := t.TempDir()
	start := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	now, _ := fakeClock(start)
	store, err := OpenStore(dir, now)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	srv := NewServer(store)
	f := uploadFixture(t, srv, "hello.txt")

	cases := []struct {
		ttl  string
		want time.Duration // 0 表示永久
	}{
		{"1h", time.Hour},
		{"1d", 24 * time.Hour},
		{"7d", 7 * 24 * time.Hour},
		{"", 0},
	}
	for _, tc := range cases {
		resp := createShare(t, srv, f.ID, tc.ttl, "alice")
		sh, ok := store.Share(resp.ID)
		if !ok {
			t.Fatalf("share %s not persisted", resp.ID)
		}
		if tc.want == 0 {
			if !sh.ExpiresAt.IsZero() {
				t.Fatalf("ttl %q: expected permanent share, got expiresAt %v", tc.ttl, sh.ExpiresAt)
			}
			continue
		}
		if got := sh.ExpiresAt.Sub(sh.CreatedAt); got != tc.want {
			t.Fatalf("ttl %q: lifetime = %v, want %v", tc.ttl, got, tc.want)
		}
	}

	body := fmt.Sprintf(`{"fileId":%q,"ttl":"30d"}`, f.ID)
	req := httptest.NewRequest(http.MethodPost, "/api/shares", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid ttl status = %d, want 400", rec.Code)
	}
}

func TestExpiredAndRevokedShareServeSameExpiredPage(t *testing.T) {
	dir := t.TempDir()
	start := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	now, advance := fakeClock(start)
	store, err := OpenStore(dir, now)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	srv := NewServer(store)
	f := uploadFixture(t, srv, "hello.txt")

	expiring := createShare(t, srv, f.ID, "1h", "alice")
	revoked := createShare(t, srv, f.ID, "7d", "alice")
	permanent := createShare(t, srv, f.ID, "", "alice")

	// 生效中的链接：三个接口都可访问。
	for _, p := range []string{"/s/" + permanent.ID, "/s/" + permanent.ID + "/download", "/s/" + permanent.ID + "/thumb"} {
		if code, _ := get(t, srv, p); code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", p, code)
		}
	}

	// 创建者撤销。
	req := httptest.NewRequest(http.MethodPost, "/api/shares/"+revoked.ID+"/revoke", nil)
	req.Header.Set("X-User", "alice")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, body %s", rec.Code, rec.Body)
	}

	// 非创建者不能撤销。
	req = httptest.NewRequest(http.MethodPost, "/api/shares/"+expiring.ID+"/revoke", nil)
	req.Header.Set("X-User", "mallory")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("revoke by non-creator status = %d, want 403", rec.Code)
	}

	advance(2 * time.Hour) // 越过 1h 档的有效期

	assertAllExpired(t, srv, expiring.ID)
	assertAllExpired(t, srv, revoked.ID)

	// 失效页内容一致。
	_, bodyExpired := get(t, srv, "/s/"+expiring.ID)
	_, bodyRevoked := get(t, srv, "/s/"+revoked.ID)
	if bodyExpired != bodyRevoked {
		t.Fatal("expired and revoked shares must serve the identical expired page")
	}

	// 永久链接不受影响。
	if code, _ := get(t, srv, "/s/"+permanent.ID); code != http.StatusOK {
		t.Fatalf("permanent share should stay live, got %d", code)
	}
}

// TestStateRecoveryAfterRestart 模拟进程重启：用同一数据目录重新打开
// Store（全新的 Server 实例，无任何内存状态），验证过期与撤销判断完全
// 由落盘的时间戳驱动，不依赖内存计时器。
func TestStateRecoveryAfterRestart(t *testing.T) {
	dir := t.TempDir()
	start := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	now1, _ := fakeClock(start)

	store1, err := OpenStore(dir, now1)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	srv1 := NewServer(store1)
	f := uploadFixture(t, srv1, "hello.txt")

	hourly := createShare(t, srv1, f.ID, "1h", "alice")
	daily := createShare(t, srv1, f.ID, "1d", "alice")
	weekly := createShare(t, srv1, f.ID, "7d", "alice")
	permanent := createShare(t, srv1, f.ID, "", "alice")
	revoked := createShare(t, srv1, f.ID, "7d", "alice")

	req := httptest.NewRequest(http.MethodPost, "/api/shares/"+revoked.ID+"/revoke", nil)
	req.Header.Set("X-User", "alice")
	rec := httptest.NewRecorder()
	srv1.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d", rec.Code)
	}

	// “重启”：时间前进 2 小时后，用同一目录构造全新的 Store/Server。
	restartAt := start.Add(2 * time.Hour)
	now2, _ := fakeClock(restartAt)
	store2, err := OpenStore(dir, now2)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	srv2 := NewServer(store2)

	// 1h 链接在重启后应判定为过期；撤销状态必须恢复。
	assertAllExpired(t, srv2, hourly.ID)
	assertAllExpired(t, srv2, revoked.ID)

	// 1d / 7d / 永久链接在重启后仍然有效。
	for _, id := range []string{daily.ID, weekly.ID, permanent.ID} {
		if code, _ := get(t, srv2, "/s/"+id); code != http.StatusOK {
			t.Fatalf("share %s should be live after restart, got %d", id, code)
		}
		if code, _ := get(t, srv2, "/s/"+id+"/download"); code != http.StatusOK {
			t.Fatalf("share %s download should be live after restart, got %d", id, code)
		}
		if code, _ := get(t, srv2, "/s/"+id+"/thumb"); code != http.StatusOK {
			t.Fatalf("share %s thumb should be live after restart, got %d", id, code)
		}
	}

	// 再次“重启”并越过 1d 档有效期：状态仍由落盘时间戳决定。
	now3, _ := fakeClock(start.Add(25 * time.Hour))
	store3, err := OpenStore(dir, now3)
	if err != nil {
		t.Fatalf("reopen store again: %v", err)
	}
	srv3 := NewServer(store3)

	assertAllExpired(t, srv3, hourly.ID)
	assertAllExpired(t, srv3, daily.ID)
	assertAllExpired(t, srv3, revoked.ID)
	for _, id := range []string{weekly.ID, permanent.ID} {
		if code, _ := get(t, srv3, "/s/"+id); code != http.StatusOK {
			t.Fatalf("share %s should still be live, got %d", id, code)
		}
	}
}
