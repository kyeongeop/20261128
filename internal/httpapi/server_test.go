package httpapi_test

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"

	"example.com/internal-package-repository/internal/httpapi"
	"example.com/internal-package-repository/internal/repository"
)

func TestQuarantineBlocksDownloadsAndPublishing(t *testing.T) {
	server := httptest.NewServer(httpapi.NewHandler(repository.NewStore(), nil))
	t.Cleanup(server.Close)

	archive := makePackageTar(t, map[string]string{
		"bin/widget":       "binary-v1",
		"share/NOTICE.txt": "internal package",
	})
	put := send(t, server.Client(), http.MethodPut,
		server.URL+"/api/v1/packages/widget/versions/1.0.0",
		httpapi.RolePublisher, "alice", "application/x-tar", archive)
	requireStatus(t, put, http.StatusCreated)
	defer put.Body.Close()

	var published struct {
		Package string                 `json:"package"`
		Version repository.VersionInfo `json:"version"`
	}
	decodeJSON(t, put, &published)
	if published.Package != "widget" || published.Version.Version != "1.0.0" {
		t.Fatalf("unexpected publish response: %+v", published)
	}
	if published.Version.Archive.SHA256 != sha256Hex(archive) {
		t.Fatalf("digest = %s, want %s", published.Version.Archive.SHA256, sha256Hex(archive))
	}

	before := send(t, server.Client(), http.MethodGet,
		server.URL+"/api/v1/packages/widget/versions/1.0.0/download",
		"", "", "", nil)
	requireStatus(t, before, http.StatusOK)
	beforeBody, _ := io.ReadAll(before.Body)
	before.Body.Close()
	if !bytes.Equal(beforeBody, archive) {
		t.Fatal("downloaded archive differs from published archive")
	}

	quarantine := sendJSON(t, server.Client(), http.MethodPost,
		server.URL+"/api/v1/packages/widget/quarantine",
		httpapi.RoleSecurity, "security-1", map[string]string{
			"reason": "malware signature matched",
		})
	requireStatus(t, quarantine, http.StatusOK)
	defer quarantine.Body.Close()

	var info repository.PackageInfo
	decodeJSON(t, quarantine, &info)
	if info.Status != repository.StatusQuarantined || info.Quarantine == nil {
		t.Fatalf("unexpected quarantine response: %+v", info)
	}
	if info.Quarantine.Reason != "malware signature matched" ||
		info.Quarantine.QuarantinedBy != "security-1" {
		t.Fatalf("unexpected quarantine record: %+v", info.Quarantine)
	}

	blocked := send(t, server.Client(), http.MethodGet,
		server.URL+"/api/v1/packages/widget/versions/1.0.0/download",
		"", "", "", nil)
	requireStatus(t, blocked, http.StatusGone)
	var blockedBody struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	decodeJSON(t, blocked, &blockedBody)
	blocked.Body.Close()
	if blockedBody.Error != string(repository.CodeQuarantined) ||
		!bytes.Contains([]byte(blockedBody.Message), []byte("quarantined")) {
		t.Fatalf("quarantine response is not explanatory: %+v", blockedBody)
	}

	frozen := send(t, server.Client(), http.MethodPut,
		server.URL+"/api/v1/packages/widget/versions/1.1.0",
		httpapi.RolePublisher, "alice", "application/x-tar",
		makePackageTar(t, map[string]string{"bin/widget": "binary-v1.1"}))
	requireStatus(t, frozen, http.StatusLocked)
	var frozenBody struct {
		Error string `json:"error"`
	}
	decodeJSON(t, frozen, &frozenBody)
	frozen.Body.Close()
	if frozenBody.Error != string(repository.CodeQuarantined) {
		t.Fatalf("publish error = %q, want %q", frozenBody.Error, repository.CodeQuarantined)
	}

	release := sendJSON(t, server.Client(), http.MethodPost,
		server.URL+"/api/v1/packages/widget/unquarantine",
		httpapi.RoleReleaseManager, "release-1", map[string]string{
			"reason": "false positive confirmed",
		})
	requireStatus(t, release, http.StatusOK)
	defer release.Body.Close()
	info = repository.PackageInfo{}
	decodeJSON(t, release, &info)
	if info.Status != repository.StatusActive || info.Quarantine != nil {
		t.Fatalf("package was not released: %+v", info)
	}

	after := send(t, server.Client(), http.MethodGet,
		server.URL+"/api/v1/packages/widget/versions/1.0.0/download",
		"", "", "", nil)
	requireStatus(t, after, http.StatusOK)
	afterBody, _ := io.ReadAll(after.Body)
	after.Body.Close()
	if !bytes.Equal(afterBody, archive) {
		t.Fatal("archive changed after quarantine release")
	}
}

func makePackageTar(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		content := []byte(files[name])
		header := &tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(content)),
			ModTime:  time.Unix(1_700_000_000, 0).UTC(),
			Typeflag: tar.TypeReg,
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func sendJSON(t *testing.T, client *http.Client, method, url, role, actor string, body any) *http.Response {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return send(t, client, method, url, role, actor, "application/json", data)
}

func send(t *testing.T, client *http.Client, method, url, role, actor, contentType string, body []byte) *http.Response {
	t.Helper()
	request, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if role != "" {
		request.Header.Set("X-Role", role)
	}
	if actor != "" {
		request.Header.Set("X-Actor", actor)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func requireStatus(t *testing.T, response *http.Response, want int) {
	t.Helper()
	if response.StatusCode != want {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("status = %d, want %d; body: %s", response.StatusCode, want, body)
	}
}

func decodeJSON(t *testing.T, response *http.Response, target any) {
	t.Helper()
	if err := json.NewDecoder(response.Body).Decode(target); err != nil {
		t.Fatal(err)
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
