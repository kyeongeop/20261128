package server

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"pkgrepo/internal/audit"
	"pkgrepo/internal/repo"
	"pkgrepo/internal/scope"
	"pkgrepo/internal/token"
)

type harness struct {
	server *httptest.Server
	tokens *token.Store
	audit  *audit.Logger
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dataDir := t.TempDir()
	tokens, err := token.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	packages, err := repo.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	auditLog, err := audit.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(tokens, packages, auditLog, log.New(io.Discard, "", 0), 1<<20)
	return &harness{
		server: httptest.NewServer(srv.Handler()),
		tokens: tokens,
		audit:  auditLog,
	}
}

func (h *harness) close() { h.server.Close() }

func (h *harness) createToken(t *testing.T, purpose string, actions []string, namespace, glob string) string {
	t.Helper()
	created, err := h.tokens.Create(purpose, actions, namespace, glob, "test")
	if err != nil {
		t.Fatal(err)
	}
	return created.Secret
}

func makeTar(t *testing.T) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	if err := writer.WriteHeader(&tar.Header{Name: "pkg/file.txt", Mode: 0o600, Size: 5, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func (h *harness) request(t *testing.T, method, path, secret string, body io.Reader) *http.Response {
	t.Helper()
	request, err := http.NewRequest(method, h.server.URL+path, body)
	if err != nil {
		t.Fatal(err)
	}
	if secret != "" {
		request.Header.Set("Authorization", "Bearer "+secret)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func TestAuthenticationFailuresAreGeneric(t *testing.T) {
	h := newHarness(t)
	defer h.close()

	noToken := h.request(t, http.MethodGet, "/v1/packages/acme/lib-foo", "", nil)
	if noToken.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: got %d", noToken.StatusCode)
	}
	badToken := h.request(t, http.MethodGet, "/v1/packages/acme/lib-foo", "pkgrepo_wrong", nil)
	if badToken.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token: got %d", badToken.StatusCode)
	}

	created, err := h.tokens.Create(scope.PurposeReadonly, []string{scope.ActionRead}, "acme", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.tokens.Revoke(created.Record.ID); err != nil {
		t.Fatal(err)
	}
	revoked := h.request(t, http.MethodGet, "/v1/packages/acme/lib-foo", created.Secret, nil)
	if revoked.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked token: got %d", revoked.StatusCode)
	}

	for _, response := range []*http.Response{noToken, badToken, revoked} {
		data, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if !strings.Contains(string(data), "unauthorized") {
			t.Fatalf("unexpected body: %s", data)
		}
	}
}

func TestPurposePermissions(t *testing.T) {
	h := newHarness(t)
	defer h.close()
	archive := makeTar(t)

	readonly := h.createToken(t, scope.PurposeReadonly, []string{scope.ActionRead}, "acme/team-a", "")
	publish := h.createToken(t, scope.PurposePublish, []string{scope.ActionRead, scope.ActionPublish}, "acme/team-a", "")
	revoker := h.createToken(t, scope.PurposeRevoke, []string{scope.ActionRead, scope.ActionRevoke}, "acme/team-a", "")

	putURL := "/v1/packages/acme/team-a/lib-foo/versions/1.0.0"
	delURL := putURL
	getURL := "/v1/packages/acme/team-a/lib-foo/versions/1.0.0"

	// readonly cannot publish or revoke.
	if response := h.request(t, http.MethodPut, putURL, readonly, bytes.NewReader(archive)); response.StatusCode != http.StatusForbidden {
		t.Fatalf("readonly publish: got %d", response.StatusCode)
	}
	if response := h.request(t, http.MethodDelete, delURL, readonly, nil); response.StatusCode != http.StatusForbidden {
		t.Fatalf("readonly revoke: got %d", response.StatusCode)
	}

	// publish token publishes; it cannot revoke.
	response := h.request(t, http.MethodPut, putURL, publish, bytes.NewReader(archive))
	if response.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("publish: got %d %s", response.StatusCode, body)
	}
	if response := h.request(t, http.MethodDelete, delURL, publish, nil); response.StatusCode != http.StatusForbidden {
		t.Fatalf("publisher revoke: got %d", response.StatusCode)
	}

	// readonly can download and sees the checksum header.
	response = h.request(t, http.MethodGet, getURL, readonly, nil)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("readonly download: got %d", response.StatusCode)
	}
	if response.Header.Get("X-Checksum-Sha256") == "" {
		t.Fatal("missing checksum header")
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if !bytes.Equal(body, archive) {
		t.Fatal("downloaded content differs from upload")
	}

	// revoker yanks the version; reads now report 404.
	if response := h.request(t, http.MethodDelete, delURL, revoker, nil); response.StatusCode != http.StatusOK {
		t.Fatalf("revoke: got %d", response.StatusCode)
	}
	if response := h.request(t, http.MethodGet, getURL, revoker, nil); response.StatusCode != http.StatusNotFound {
		t.Fatalf("yanked read: got %d", response.StatusCode)
	}
	// publish token still cannot revoke.
	if response := h.request(t, http.MethodDelete, delURL, publish, nil); response.StatusCode != http.StatusForbidden {
		t.Fatalf("publisher revoke after yank: got %d", response.StatusCode)
	}
}

func TestPrefixAndGlobBoundaries(t *testing.T) {
	h := newHarness(t)
	defer h.close()
	archive := makeTar(t)

	scoped := h.createToken(t, scope.PurposePublish, []string{scope.ActionRead, scope.ActionPublish}, "acme/team-a", "lib-*")

	// Sibling prefix must be forbidden, regardless of whether it exists.
	response := h.request(t, http.MethodPut, "/v1/packages/acme/team-ab/lib-foo/versions/1.0.0", scoped, bytes.NewReader(archive))
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("sibling prefix: got %d", response.StatusCode)
	}
	// Same prefix, package outside the glob is also forbidden.
	response = h.request(t, http.MethodPut, "/v1/packages/acme/team-a/app-foo/versions/1.0.0", scoped, bytes.NewReader(archive))
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("glob mismatch: got %d", response.StatusCode)
	}

	// Generic bodies carry no namespace hints.
	data, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if strings.Contains(string(data), "team-a") || strings.Contains(string(data), "acme") {
		t.Fatalf("denial leaks namespace: %s", data)
	}

	// Allowed coordinate works.
	response = h.request(t, http.MethodPut, "/v1/packages/acme/team-a/lib-foo/versions/1.0.0", scoped, bytes.NewReader(archive))
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("allowed publish: got %d", response.StatusCode)
	}

	// Audit of the denials only mentions the coordinate the client itself sent.
	events, err := h.audit.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var denials int
	for _, event := range events {
		if event.Outcome != audit.OutcomeFailure {
			continue
		}
		denials++
		// Denial records only echo the coordinate the requester itself used;
		// they must never describe any other namespace.
		if event.Namespace != "acme/team-ab" && event.Namespace != "acme/team-a" {
			t.Fatalf("unexpected namespace in audit: %q", event.Namespace)
		}
	}
	if denials < 2 {
		t.Fatalf("expected at least 2 failure audit events, got %d", denials)
	}
}

func TestSuccessAndFailureBothAudited(t *testing.T) {
	h := newHarness(t)
	defer h.close()
	archive := makeTar(t)
	publish := h.createToken(t, scope.PurposePublish, []string{scope.ActionRead, scope.ActionPublish}, "acme", "")

	h.request(t, http.MethodPut, "/v1/packages/acme/lib-foo/versions/1.0.0", publish, bytes.NewReader(archive))
	h.request(t, http.MethodGet, "/v1/packages/acme/does-not-exist/versions/1.0.0", publish, nil)
	h.request(t, http.MethodGet, "/v1/packages/acme/lib-foo", "", nil)

	events, err := h.audit.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var success, failure int
	for _, event := range events {
		switch event.Outcome {
		case audit.OutcomeSuccess:
			success++
		case audit.OutcomeFailure:
			failure++
		}
		if event.Time == "" || event.Action == "" {
			t.Fatalf("audit event missing fields: %+v", event)
		}
	}
	if success == 0 || failure < 2 {
		t.Fatalf("audit coverage wrong: success=%d failure=%d", success, failure)
	}
}

func TestListVersionsAndXRepoTokenHeader(t *testing.T) {
	h := newHarness(t)
	defer h.close()
	archive := makeTar(t)
	publish := h.createToken(t, scope.PurposePublish, []string{scope.ActionRead, scope.ActionPublish}, "acme", "")

	request, _ := http.NewRequest(http.MethodPut, h.server.URL+"/v1/packages/acme/lib/versions/2.0.0", bytes.NewReader(archive))
	request.Header.Set("X-Repo-Token", publish)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("X-Repo-Token publish: got %d", response.StatusCode)
	}
	response.Body.Close()

	response = h.request(t, http.MethodGet, "/v1/packages/acme/lib", publish, nil)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("list: got %d", response.StatusCode)
	}
	var payload struct {
		Versions []repo.VersionInfo `json:"versions"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if len(payload.Versions) != 1 || payload.Versions[0].Version != "2.0.0" || payload.Versions[0].SHA256 == "" {
		t.Fatalf("unexpected listing: %+v", payload.Versions)
	}
}

func TestInvalidTarRejected(t *testing.T) {
	h := newHarness(t)
	defer h.close()
	publish := h.createToken(t, scope.PurposePublish, []string{scope.ActionRead, scope.ActionPublish}, "acme", "")
	response := h.request(t, http.MethodPut, "/v1/packages/acme/lib/versions/1.0.0", publish, strings.NewReader("not a tar"))
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid tar: got %d", response.StatusCode)
	}
	response.Body.Close()
}

func TestLargeUploadDownloadIntegrity(t *testing.T) {
	h := newHarness(t)
	defer h.close()

	payload := bytes.Repeat([]byte("abcdefghij"), 50000) // 500 KiB
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	header := &tar.Header{Name: "pkg/big.bin", Mode: 0o600, Size: int64(len(payload)), Typeflag: tar.TypeReg}
	if err := writer.WriteHeader(header); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	uploaded := buffer.Bytes()

	publish := h.createToken(t, scope.PurposePublish, []string{scope.ActionRead, scope.ActionPublish}, "acme", "")
	response := h.request(t, http.MethodPut, "/v1/packages/acme/big/versions/1.0.0", publish, bytes.NewReader(uploaded))
	if response.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("publish got %d: %s", response.StatusCode, body)
	}
	response.Body.Close()

	readonly := h.createToken(t, scope.PurposeReadonly, []string{scope.ActionRead}, "acme", "")
	response = h.request(t, http.MethodGet, "/v1/packages/acme/big/versions/1.0.0", readonly, nil)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("download got %d", response.StatusCode)
	}
	stored, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, uploaded) {
		t.Fatalf("integrity failed: uploaded %d stored %d", len(uploaded), len(stored))
	}
}
