package httpapi_test

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"example.com/internal-package-repository/internal/httpapi"
	"example.com/internal-package-repository/internal/repository"
)

func TestQuarantineActionsUseDistinctPermissions(t *testing.T) {
	server := httptest.NewServer(httpapi.NewHandler(repository.NewStore(), nil))
	t.Cleanup(server.Close)
	archive := makePackageTar(t, map[string]string{"lib/core.txt": "core"})
	publish(t, server, "core", "1.0.0", archive)

	response := sendJSON(t, server.Client(), http.MethodPost,
		server.URL+"/api/v1/packages/core/quarantine",
		httpapi.RolePublisher, "publisher-1", map[string]string{"reason": "suspicious"})
	requireStatus(t, response, http.StatusForbidden)
	response.Body.Close()

	response = sendJSON(t, server.Client(), http.MethodPost,
		server.URL+"/api/v1/packages/core/quarantine",
		httpapi.RoleAdministrator, "admin-1", map[string]string{"reason": "suspicious"})
	requireStatus(t, response, http.StatusForbidden)
	response.Body.Close()

	response = sendJSON(t, server.Client(), http.MethodPost,
		server.URL+"/api/v1/packages/core/quarantine",
		"", "", map[string]string{"reason": "suspicious"})
	requireStatus(t, response, http.StatusUnauthorized)
	response.Body.Close()

	response = sendJSON(t, server.Client(), http.MethodPost,
		server.URL+"/api/v1/packages/core/quarantine",
		httpapi.RoleSecurity, "security-1", map[string]string{"reason": "suspicious"})
	requireStatus(t, response, http.StatusOK)
	response.Body.Close()

	releasePath := server.URL + "/api/v1/packages/core/unquarantine"
	for _, role := range []string{
		httpapi.RolePublisher,
		httpapi.RoleSecurity,
		httpapi.RoleAdministrator,
	} {
		response = sendJSON(t, server.Client(), http.MethodPost, releasePath,
			role, "actor", map[string]string{"reason": "looks fine"})
		requireStatus(t, response, http.StatusForbidden)
		response.Body.Close()
	}

	overridePath := server.URL + "/api/v1/packages/core/admin-override"
	for _, role := range []string{
		httpapi.RolePublisher,
		httpapi.RoleSecurity,
		httpapi.RoleReleaseManager,
	} {
		response = sendJSON(t, server.Client(), http.MethodPost, overridePath,
			role, "actor", map[string]string{"version": "1.0.0", "reason": "incident"})
		requireStatus(t, response, http.StatusForbidden)
		response.Body.Close()
	}

	response = sendJSON(t, server.Client(), http.MethodPost, releasePath,
		httpapi.RoleSecurity, "security-1", map[string]string{"reason": "looks fine"})
	requireStatus(t, response, http.StatusForbidden)
	response.Body.Close()

	newArchive := makePackageTar(t, map[string]string{"lib/core.txt": "new"})
	response = send(t, server.Client(), http.MethodPut,
		server.URL+"/api/v1/packages/core/versions/1.1.0",
		httpapi.RoleSecurity, "security-1", "application/x-tar", newArchive)
	requireStatus(t, response, http.StatusForbidden)
	response.Body.Close()

	response = sendJSON(t, server.Client(), http.MethodPost, releasePath,
		httpapi.RoleReleaseManager, "release-1", map[string]string{"reason": "false positive"})
	requireStatus(t, response, http.StatusOK)
	response.Body.Close()
}

func TestAdminOverrideIsAuditedAndDoesNotReleasePackage(t *testing.T) {
	server := httptest.NewServer(httpapi.NewHandler(repository.NewStore(), nil))
	t.Cleanup(server.Close)
	archive := makePackageTar(t, map[string]string{"bin/tool": "payload"})
	publish(t, server, "tool", "2.0.0", archive)

	response := sendJSON(t, server.Client(), http.MethodPost,
		server.URL+"/api/v1/packages/tool/quarantine",
		httpapi.RoleSecurity, "security-1", map[string]string{"reason": "incident-42"})
	requireStatus(t, response, http.StatusOK)
	response.Body.Close()

	override := sendJSON(t, server.Client(), http.MethodPost,
		server.URL+"/api/v1/packages/tool/admin-override",
		httpapi.RoleAdministrator, "admin-1", map[string]string{
			"version": "2.0.0",
			"reason":  "forensic retrieval",
		})
	requireStatus(t, override, http.StatusOK)
	defer override.Body.Close()
	if override.Header.Get("X-Admin-Override") != "audited" {
		t.Fatalf("override audit header = %q", override.Header.Get("X-Admin-Override"))
	}
	overrideBody, _ := io.ReadAll(override.Body)
	if !bytes.Equal(overrideBody, archive) {
		t.Fatal("override returned a different archive")
	}

	stillBlocked := send(t, server.Client(), http.MethodGet,
		server.URL+"/api/v1/packages/tool/versions/2.0.0/download",
		"", "", "", nil)
	requireStatus(t, stillBlocked, http.StatusGone)
	stillBlocked.Body.Close()

	evidence := send(t, server.Client(), http.MethodGet,
		server.URL+"/api/v1/packages/tool/evidence",
		httpapi.RoleSecurity, "security-1", "", nil)
	requireStatus(t, evidence, http.StatusOK)
	evidenceBody, _ := io.ReadAll(evidence.Body)
	evidence.Body.Close()
	files := readTar(t, evidenceBody)
	var audit []repository.AuditEvent
	if err := json.Unmarshal(files["audit.json"], &audit); err != nil {
		t.Fatal(err)
	}
	var sawQuarantine, sawOverride bool
	for _, event := range audit {
		switch event.Action {
		case repository.ActionQuarantine:
			sawQuarantine = event.Actor == "security-1" && event.Reason == "incident-42"
		case repository.ActionAdminOverride:
			sawOverride = event.Actor == "admin-1" &&
				event.Version == "2.0.0" && event.Reason == "forensic retrieval"
		}
	}
	if !sawQuarantine || !sawOverride {
		t.Fatalf("missing audit events: quarantine=%v override=%v; events=%+v",
			sawQuarantine, sawOverride, audit)
	}

	response = sendJSON(t, server.Client(), http.MethodPost,
		server.URL+"/api/v1/packages/tool/unquarantine",
		httpapi.RoleAdministrator, "admin-1", map[string]string{"reason": "force release"})
	requireStatus(t, response, http.StatusForbidden)
	response.Body.Close()

	release := sendJSON(t, server.Client(), http.MethodPost,
		server.URL+"/api/v1/packages/tool/unquarantine",
		httpapi.RoleReleaseManager, "release-1", map[string]string{"reason": "review complete"})
	requireStatus(t, release, http.StatusOK)
	release.Body.Close()

	afterRelease := sendJSON(t, server.Client(), http.MethodPost,
		server.URL+"/api/v1/packages/tool/admin-override",
		httpapi.RoleAdministrator, "admin-1", map[string]string{
			"version": "2.0.0",
			"reason":  "forensic retrieval",
		})
	requireStatus(t, afterRelease, http.StatusConflict)
	afterRelease.Body.Close()
}

func TestEvidenceExportContainsMetadataAuditAndOriginalArchive(t *testing.T) {
	server := httptest.NewServer(httpapi.NewHandler(repository.NewStore(), nil))
	t.Cleanup(server.Close)
	archive := makePackageTar(t, map[string]string{
		"bin/tool":   "payload",
		"README.txt": "release notes",
	})
	publish(t, server, "tool", "3.0.0", archive)

	response := sendJSON(t, server.Client(), http.MethodPost,
		server.URL+"/api/v1/packages/tool/quarantine",
		httpapi.RoleSecurity, "security-1", map[string]string{"reason": "manual review"})
	requireStatus(t, response, http.StatusOK)
	response.Body.Close()

	response = send(t, server.Client(), http.MethodGet,
		server.URL+"/api/v1/packages/tool/evidence",
		httpapi.RoleSecurity, "security-1", "", nil)
	requireStatus(t, response, http.StatusOK)
	defer response.Body.Close()
	if response.Header.Get("Content-Type") != "application/x-tar" {
		t.Fatalf("content type = %q", response.Header.Get("Content-Type"))
	}
	body, _ := io.ReadAll(response.Body)
	if response.Header.Get("X-Evidence-SHA256") != sha256Hex(body) {
		t.Fatal("evidence digest header does not match the archive")
	}

	files := readTar(t, body)
	for _, name := range []string{
		"manifest.json",
		"audit.json",
		"versions/3.0.0/archive.tar",
		"SHA256SUMS",
	} {
		if _, exists := files[name]; !exists {
			t.Fatalf("evidence archive is missing %s; files=%v", name, keys(files))
		}
	}
	if !bytes.Equal(files["versions/3.0.0/archive.tar"], archive) {
		t.Fatal("evidence archive does not contain the original package")
	}

	var manifest repository.EvidenceManifest
	if err := json.Unmarshal(files["manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Schema != "internal-package-evidence/v1" ||
		manifest.ExportedBy != "security-1" ||
		manifest.Package.Name != "tool" ||
		manifest.Package.Status != repository.StatusQuarantined ||
		len(manifest.Package.Versions) != 1 {
		t.Fatalf("unexpected evidence manifest: %+v", manifest)
	}
	if manifest.Package.Versions[0].Archive.SHA256 != sha256Hex(archive) {
		t.Fatal("manifest does not record the original archive digest")
	}
	checksums := string(files["SHA256SUMS"])
	if !strings.Contains(checksums, sha256Hex(archive)+"  versions/3.0.0/archive.tar") {
		t.Fatalf("SHA256SUMS does not cover the archive: %s", checksums)
	}

	publisherExport := send(t, server.Client(), http.MethodGet,
		server.URL+"/api/v1/packages/tool/evidence",
		httpapi.RolePublisher, "publisher-1", "", nil)
	requireStatus(t, publisherExport, http.StatusForbidden)
	publisherExport.Body.Close()
}

func TestInvalidArchivesAreRejected(t *testing.T) {
	server := httptest.NewServer(httpapi.NewHandler(repository.NewStore(), nil))
	t.Cleanup(server.Close)

	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	content := []byte("escape")
	if err := writer.WriteHeader(&tar.Header{
		Name:     "../escape",
		Mode:     0o644,
		Size:     int64(len(content)),
		Typeflag: tar.TypeReg,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	response := send(t, server.Client(), http.MethodPut,
		server.URL+"/api/v1/packages/unsafe/versions/1.0.0",
		httpapi.RolePublisher, "publisher-1", "application/x-tar", buffer.Bytes())
	requireStatus(t, response, http.StatusBadRequest)
	var apiError struct {
		Error string `json:"error"`
	}
	decodeJSON(t, response, &apiError)
	response.Body.Close()
	if apiError.Error != string(repository.CodeInvalidArchive) {
		t.Fatalf("error = %q, want %q", apiError.Error, repository.CodeInvalidArchive)
	}
}

func publish(t *testing.T, server *httptest.Server, name, version string, archive []byte) {
	t.Helper()
	response := send(t, server.Client(), http.MethodPut,
		server.URL+"/api/v1/packages/"+name+"/versions/"+version,
		httpapi.RolePublisher, "publisher-1", "application/x-tar", archive)
	requireStatus(t, response, http.StatusCreated)
	response.Body.Close()
}

func readTar(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	files := make(map[string][]byte)
	reader := tar.NewReader(bytes.NewReader(data))
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		files[header.Name] = content
	}
	return files
}

func keys(values map[string][]byte) []string {
	result := make([]string, 0, len(values))
	for key := range values {
		result = append(result, key)
	}
	return result
}
