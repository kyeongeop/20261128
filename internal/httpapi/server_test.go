package httpapi

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"testing"
	"time"

	"example.com/internal-package-repository/internal/repository"
)

const (
	httpMaterialDigest = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
)

func testArchive(t *testing.T, content string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	data := []byte(content)
	if err := writer.WriteHeader(&tar.Header{
		Name:     "bin/widget",
		Mode:     0o644,
		Size:     int64(len(data)),
		ModTime:  time.Unix(1700000000, 0).UTC(),
		Typeflag: tar.TypeReg,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func provenanceJSON(artifactDigest, materialDigest, builder string) []byte {
	return []byte(fmt.Sprintf(`{
	  "subject": [{"name": "widget.tar", "digest": {"sha256": "%s"}}],
	  "predicate": {
	    "builder": {"id": "%s"},
	    "materials": [
	      {"uri": "src/widget.go", "digest": {"sha256": "%s"}}
	    ]
	  }
	}`, artifactDigest, builder, materialDigest))
}

func multipartPublishRequest(t *testing.T, name, version string, archive, provenance []byte, materials map[string]string) *http.Request {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	archivePart, err := writer.CreateFormFile("archive", name+"-"+version+".tar")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := archivePart.Write(archive); err != nil {
		t.Fatal(err)
	}
	if provenance != nil {
		provenancePart, err := writer.CreateFormFile("provenance", "provenance.json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := provenancePart.Write(provenance); err != nil {
			t.Fatal(err)
		}
	}
	for material, content := range materials {
		part, err := writer.CreateFormFile("material:"+material, path.Base(material))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPut,
		"/api/v1/packages/"+name+"/versions/"+version, &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	request.Header.Set("X-Actor", "alice")
	return request
}

func publish(t *testing.T, handler http.Handler, request *http.Request) (int, publishResponse, string) {
	t.Helper()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	var response publishResponse
	if recorder.Code == http.StatusCreated {
		if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
			t.Fatalf("decode publish response: %v; body=%s", err, recorder.Body.String())
		}
	}
	return recorder.Code, response, recorder.Body.String()
}

func TestPublishShowsProvenanceAndDigestAndAllowsStableDownload(t *testing.T) {
	archive := testArchive(t, "stable\n")
	handler := NewHandler(repository.NewStore())
	provenance := provenanceJSON(repository.SHA256Hex(archive), httpMaterialDigest, "internal-builder")

	status, response, body := publish(t, handler,
		multipartPublishRequest(t, "widget", "1.0.0", archive, provenance, nil))
	if status != http.StatusCreated {
		t.Fatalf("publish status = %d, body=%s", status, body)
	}
	if response.Version.Channel != repository.ChannelStable {
		t.Fatalf("channel = %s, verification=%+v", response.Version.Channel, response.Version.Verification)
	}
	if response.ReleaseURL != "/releases/widget/1.0.0" {
		t.Fatalf("release URL = %q", response.ReleaseURL)
	}

	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/releases/widget/1.0.0", nil))
	if page.Code != http.StatusOK {
		t.Fatalf("release page status = %d", page.Code)
	}
	for _, expected := range []string{
		"internal-builder",
		repository.SHA256Hex(archive),
		"验证通过",
		"摘要已声明",
	} {
		if !strings.Contains(page.Body.String(), expected) {
			t.Fatalf("release page does not contain %q", expected)
		}
	}

	download := httptest.NewRecorder()
	handler.ServeHTTP(download, httptest.NewRequest(http.MethodGet,
		"/api/v1/packages/widget/versions/1.0.0/download", nil))
	if download.Code != http.StatusOK {
		t.Fatalf("stable download status = %d, body=%s", download.Code, download.Body.String())
	}
	if !bytes.Equal(download.Body.Bytes(), archive) {
		t.Fatal("stable download body differs from archive")
	}

	channel := httptest.NewRecorder()
	handler.ServeHTTP(channel, httptest.NewRequest(http.MethodGet, "/api/v1/channels/stable", nil))
	if channel.Code != http.StatusOK || !strings.Contains(channel.Body.String(), "widget") {
		t.Fatalf("stable channel status = %d, body=%s", channel.Code, channel.Body.String())
	}
}

func TestFailedVerificationCannotUseStableDownload(t *testing.T) {
	archive := testArchive(t, "failed\n")
	handler := NewHandler(repository.NewStore())
	provenance := provenanceJSON(strings.Repeat("e", 64), httpMaterialDigest, "internal-builder")

	status, response, body := publish(t, handler,
		multipartPublishRequest(t, "widget", "1.0.0", archive, provenance, nil))
	if status != http.StatusCreated {
		t.Fatalf("publish status = %d, body=%s", status, body)
	}
	if response.Version.Channel != repository.ChannelCandidate {
		t.Fatalf("channel = %s", response.Version.Channel)
	}

	stable := httptest.NewRecorder()
	handler.ServeHTTP(stable, httptest.NewRequest(http.MethodGet,
		"/api/v1/packages/widget/versions/1.0.0/download", nil))
	if stable.Code != http.StatusConflict {
		t.Fatalf("stable download status = %d, body=%s", stable.Code, stable.Body.String())
	}
	if !strings.Contains(stable.Body.String(), string(repository.CodeNotStable)) {
		t.Fatalf("stable error body = %s", stable.Body.String())
	}

	candidate := httptest.NewRecorder()
	handler.ServeHTTP(candidate, httptest.NewRequest(http.MethodGet,
		"/api/v1/packages/widget/versions/1.0.0/candidate/download", nil))
	if candidate.Code != http.StatusOK || !bytes.Equal(candidate.Body.Bytes(), archive) {
		t.Fatalf("candidate download status = %d", candidate.Code)
	}

	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/releases/widget/1.0.0", nil))
	if !strings.Contains(page.Body.String(), "验证失败") ||
		!strings.Contains(page.Body.String(), "未进入稳定下载通道") {
		t.Fatalf("release page = %s", page.Body.String())
	}
}

func TestMissingProvenanceRendersUnknownAndStaysCandidate(t *testing.T) {
	archive := testArchive(t, "unknown\n")
	handler := NewHandler(repository.NewStore())
	status, response, body := publish(t, handler,
		multipartPublishRequest(t, "widget", "1.0.0", archive, nil, nil))
	if status != http.StatusCreated {
		t.Fatalf("publish status = %d, body=%s", status, body)
	}
	if response.Version.Provenance.BuilderID != repository.UnknownValue ||
		response.Version.Provenance.ArtifactSHA256 != repository.UnknownValue {
		t.Fatalf("provenance = %+v", response.Version.Provenance)
	}

	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/releases/widget/1.0.0", nil))
	if !strings.Contains(page.Body.String(), "unknown") ||
		!strings.Contains(page.Body.String(), "未提供本地来源证明文件") {
		t.Fatalf("release page = %s", page.Body.String())
	}

	stable := httptest.NewRecorder()
	handler.ServeHTTP(stable, httptest.NewRequest(http.MethodGet,
		"/api/v1/packages/widget/versions/1.0.0/download", nil))
	if stable.Code != http.StatusConflict {
		t.Fatalf("stable download status = %d", stable.Code)
	}
}

func TestUploadedMaterialMismatchStaysCandidate(t *testing.T) {
	archive := testArchive(t, "material\n")
	handler := NewHandler(repository.NewStore())
	declared := repository.SHA256Hex([]byte("source"))
	provenance := provenanceJSON(repository.SHA256Hex(archive), declared, "internal-builder")

	status, response, body := publish(t, handler,
		multipartPublishRequest(t, "widget", "1.0.0", archive, provenance,
			map[string]string{"src/widget.go": "tampered"}))
	if status != http.StatusCreated {
		t.Fatalf("publish status = %d, body=%s", status, body)
	}
	if response.Version.Channel != repository.ChannelCandidate {
		t.Fatalf("channel = %s", response.Version.Channel)
	}
	joined := strings.Join(response.Version.Verification.Problems, "\n")
	if !strings.Contains(joined, "material digest mismatch") {
		t.Fatalf("problems = %v", response.Version.Verification.Problems)
	}
}

func TestRawArchivePublishWithBase64Provenance(t *testing.T) {
	archive := testArchive(t, "raw\n")
	handler := NewHandler(repository.NewStore())
	provenance := provenanceJSON(repository.SHA256Hex(archive), httpMaterialDigest, "internal-builder")
	request := httptest.NewRequest(http.MethodPut,
		"/api/v1/packages/widget/versions/2.0.0", bytes.NewReader(archive))
	request.Header.Set("Content-Type", "application/x-tar")
	request.Header.Set("X-Artifact-Filename", "widget-2.0.0.tar")
	request.Header.Set("X-Provenance-Base64", base64.StdEncoding.EncodeToString(provenance))

	status, response, body := publish(t, handler, request)
	if status != http.StatusCreated {
		t.Fatalf("publish status = %d, body=%s", status, body)
	}
	if response.Version.Channel != repository.ChannelStable {
		t.Fatalf("channel = %s, verification=%+v", response.Version.Channel, response.Version.Verification)
	}
}

func TestInvalidArchiveAndDuplicateVersion(t *testing.T) {
	handler := NewHandler(repository.NewStore())
	archive := testArchive(t, "one\n")
	provenance := provenanceJSON(repository.SHA256Hex(archive), httpMaterialDigest, "internal-builder")
	request := multipartPublishRequest(t, "widget", "1.0.0", archive, provenance, nil)
	if status, _, body := publish(t, handler, request); status != http.StatusCreated {
		t.Fatalf("first publish status = %d, body=%s", status, body)
	}

	duplicate := multipartPublishRequest(t, "widget", "1.0.0", archive, provenance, nil)
	if status, _, body := publish(t, handler, duplicate); status != http.StatusConflict {
		t.Fatalf("duplicate publish status = %d, body=%s", status, body)
	}

	bad := httptest.NewRequest(http.MethodPut,
		"/api/v1/packages/widget/versions/3.0.0", strings.NewReader("not a tar"))
	if status, _, body := publish(t, handler, bad); status != http.StatusBadRequest {
		t.Fatalf("invalid archive status = %d, body=%s", status, body)
	}
}
