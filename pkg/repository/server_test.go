package repository

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testAdminToken = "test-admin-token"

func newHTTPFixture(t *testing.T, repo *Repository) (*httptest.Server, *testClock) {
	t.Helper()
	clock := newTestClock()
	if repo == nil {
		repo = testRepository(t, clock)
	}
	ts := httptest.NewServer(NewServer(repo, testAdminToken).Handler())
	t.Cleanup(ts.Close)
	return ts, clock
}

func issueHTTP(t *testing.T, ts *httptest.Server, body string) credentialResponse {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost,
		ts.URL+"/api/v1/packages/demo/1.0.0/credentials",
		strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testAdminToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		payload, _ := io.ReadAll(resp.Body)
		t.Fatalf("issue status = %d, body = %s", resp.StatusCode, payload)
	}
	var out credentialResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func httpErrorCode(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	var body errorBody
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	return body.Code
}

func TestHTTPOneTimeDownloadAndChecksum(t *testing.T) {
	ts, _ := newHTTPFixture(t, nil)
	issued := issueHTTP(t, ts, `{"purpose":"ci-build","expires_in_seconds":3600,"mode":"one_time"}`)
	if issued.Token == "" || issued.Mode != "one_time" || issued.MaxUses != 1 {
		t.Fatalf("unexpected issued credential: %+v", issued)
	}

	resp, err := ts.Client().Get(ts.URL + issued.DownloadURL)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download status = %d", resp.StatusCode)
	}
	payload, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	wantDigest := sha256.Sum256(payload)
	if got := resp.Header.Get("X-Package-SHA256"); got != hex.EncodeToString(wantDigest[:]) {
		t.Fatalf("X-Package-SHA256 = %q", got)
	}
	if resp.Header.Get("X-Credential-Remaining") != "0" {
		t.Fatalf("remaining header = %q", resp.Header.Get("X-Credential-Remaining"))
	}
	if resp.Header.Get("Cache-Control") == "" {
		t.Fatal("download response is missing Cache-Control")
	}

	tr := tar.NewReader(bytes.NewReader(payload))
	found := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read tar: %v", err)
		}
		if hdr.Name == "README.md" {
			found = true
		}
	}
	if !found {
		t.Fatal("README.md not found in downloaded archive")
	}

	second, err := ts.Client().Get(ts.URL + issued.DownloadURL)
	if err != nil {
		t.Fatal(err)
	}
	if second.StatusCode != http.StatusGone {
		t.Fatalf("second download status = %d, want 410", second.StatusCode)
	}
	if code := httpErrorCode(t, second); code != "credential_exhausted" {
		t.Fatalf("second download code = %q", code)
	}

	cookieReq, _ := http.NewRequest(http.MethodGet, ts.URL+issued.DownloadURL, nil)
	cookieReq.AddCookie(&http.Cookie{Name: "session", Value: "account-cookie"})
	cookieResp, err := ts.Client().Do(cookieReq)
	if err != nil {
		t.Fatal(err)
	}
	if cookieResp.StatusCode != http.StatusGone {
		t.Fatalf("cookie request on exhausted credential status = %d", cookieResp.StatusCode)
	}
	cookieResp.Body.Close()

	noCred, err := ts.Client().Get(ts.URL + "/api/v1/download")
	if err != nil {
		t.Fatal(err)
	}
	if noCred.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cookie did not authorize, but missing credential status = %d", noCred.StatusCode)
	}
	noCred.Body.Close()
}

func TestHTTPLimitedUsesAndBindings(t *testing.T) {
	ts, _ := newHTTPFixture(t, nil)
	issued := issueHTTP(t, ts, `{"purpose":"release","expires_in_seconds":3600,"max_uses":2}`)
	if issued.Mode != "limited" || issued.RemainingUses != 2 {
		t.Fatalf("unexpected issued credential: %+v", issued)
	}

	wrongVersion := ts.URL + "/api/v1/packages/demo/2.0.0/download"
	req, _ := http.NewRequest(http.MethodGet, wrongVersion, nil)
	req.Header.Set("Authorization", "Bearer "+issued.Token)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong version status = %d", resp.StatusCode)
	}
	resp.Body.Close()

	wrongPurpose := ts.URL + "/api/v1/packages/demo/1.0.0/download?purpose=production"
	req, _ = http.NewRequest(http.MethodGet, wrongPurpose, nil)
	req.Header.Set("X-Download-Credential", issued.Token)
	resp, err = ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong purpose status = %d", resp.StatusCode)
	}
	resp.Body.Close()

	for i := 1; i <= 2; i++ {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/packages/demo/1.0.0/download", nil)
		req.Header.Set("Authorization", "Bearer "+issued.Token)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("bound download %d status = %d", i, resp.StatusCode)
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}

	third, err := ts.Client().Get(ts.URL + issued.DownloadURL)
	if err != nil {
		t.Fatal(err)
	}
	if third.StatusCode != http.StatusGone {
		t.Fatalf("third download status = %d", third.StatusCode)
	}
	third.Body.Close()
}

func TestHTTPAdminAuthenticationAndStatus(t *testing.T) {
	ts, _ := newHTTPFixture(t, nil)
	for _, token := range []string{"", "wrong-token"} {
		req, _ := http.NewRequest(http.MethodPost,
			ts.URL+"/api/v1/packages/demo/1.0.0/credentials",
			strings.NewReader(`{"purpose":"ci","expires_in_seconds":60,"max_uses":1}`))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("admin token %q status = %d", token, resp.StatusCode)
		}
		resp.Body.Close()
	}

	issued := issueHTTP(t, ts, `{"purpose":"ci","expires_in_seconds":60,"max_uses":2}`)
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/credentials/"+issued.ID, nil)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status without admin token = %d", resp.StatusCode)
	}
	resp.Body.Close()

	noAdmin := httptest.NewServer(NewServer(NewRepository(), "").Handler())
	defer noAdmin.Close()
	req, _ = http.NewRequest(http.MethodPost,
		noAdmin.URL+"/api/v1/packages/demo/1.0.0/credentials",
		strings.NewReader(`{}`))
	resp, err = noAdmin.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured admin status = %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestHTTPIssueValidation(t *testing.T) {
	ts, _ := newHTTPFixture(t, nil)
	cases := []string{
		`{"purpose":"","expires_in_seconds":60,"max_uses":1}`,
		`{"purpose":"ci","max_uses":1}`,
		`{"purpose":"ci","expires_in_seconds":60,"max_uses":0}`,
		`{"purpose":"ci","expires_in_seconds":60,"mode":"one_time","max_uses":4}`,
	}
	for _, body := range cases {
		req, _ := http.NewRequest(http.MethodPost,
			ts.URL+"/api/v1/packages/demo/1.0.0/credentials", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+testAdminToken)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusBadRequest {
			payload, _ := io.ReadAll(resp.Body)
			t.Fatalf("body %s status = %d, response = %s", body, resp.StatusCode, payload)
		}
		resp.Body.Close()
	}

	req, _ := http.NewRequest(http.MethodPost,
		ts.URL+"/api/v1/packages/missing/1.0.0/credentials",
		strings.NewReader(`{"purpose":"ci","expires_in_seconds":60,"max_uses":1}`))
	req.Header.Set("Authorization", "Bearer "+testAdminToken)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing package status = %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestHTTPRevocationDoesNotInterruptIssuedStream(t *testing.T) {
	clock := newTestClock()
	repo := NewRepository(WithClock(clock.Now))
	large := bytes.Repeat([]byte("0123456789abcdef"), 3*1024*1024/16)
	if err := repo.AddVersion(Version{
		Package: "demo",
		Version: "1.0.0",
		Files:   []File{{Path: "large.bin", Mode: 0o644, Data: large}},
	}); err != nil {
		t.Fatal(err)
	}
	ts, _ := newHTTPFixture(t, repo)
	issued := issueHTTP(t, ts, `{"purpose":"ci-build","expires_in_seconds":3600,"mode":"one_time"}`)

	resp, err := ts.Client().Get(ts.URL + issued.DownloadURL)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download status = %d", resp.StatusCode)
	}
	first := make([]byte, 4096)
	if _, err := io.ReadFull(resp.Body, first); err != nil {
		t.Fatalf("read beginning of stream: %v", err)
	}

	req, _ := http.NewRequest(http.MethodDelete,
		ts.URL+"/api/v1/credentials/"+issued.ID, nil)
	req.Header.Set("Authorization", "Bearer "+testAdminToken)
	revokeResp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if revokeResp.StatusCode != http.StatusOK {
		t.Fatalf("revoke status = %d", revokeResp.StatusCode)
	}
	revokeResp.Body.Close()

	rest, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("already-started stream was interrupted: %v", err)
	}
	body := append(first, rest...)
	if resp.ContentLength != int64(len(body)) {
		t.Fatalf("received %d bytes, want %d", len(body), resp.ContentLength)
	}
	if digest := sha256.Sum256(body); "sha-256="+base64.StdEncoding.EncodeToString(digest[:]) != resp.Header.Get("Digest") {
		t.Fatalf("completed stream digest mismatch")
	}

	next, err := ts.Client().Get(ts.URL + issued.DownloadURL)
	if err != nil {
		t.Fatal(err)
	}
	if next.StatusCode != http.StatusGone {
		t.Fatalf("next request after revoke status = %d, want 410", next.StatusCode)
	}
	if code := httpErrorCode(t, next); code != "credential_revoked" {
		t.Fatalf("next request code = %q", code)
	}
}
