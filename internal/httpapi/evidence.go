package httpapi

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"time"

	"example.com/internal-package-repository/internal/repository"
)

func (s *Server) handleEvidence(writer http.ResponseWriter, request *http.Request) {
	principal, ok := s.authorize(writer, request, PermissionExportEvidence)
	if !ok {
		return
	}
	bundle, err := s.store.ExportEvidence(request.PathValue("name"), principal.ID)
	if err != nil {
		writeRepositoryError(writer, err)
		return
	}

	data, err := buildEvidenceArchive(bundle)
	if err != nil {
		writeAPIError(writer, http.StatusInternalServerError, "evidence_export_failed",
			"could not build evidence archive")
		return
	}
	digest := sha256.Sum256(data)

	writer.Header().Set("Content-Type", "application/x-tar")
	writer.Header().Set("Content-Disposition",
		`attachment; filename="`+bundle.Manifest.Package.Name+`-evidence.tar"`)
	writer.Header().Set("Content-Length", strconv.Itoa(len(data)))
	writer.Header().Set("X-Evidence-SHA256", hex.EncodeToString(digest[:]))
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(data)
}

func buildEvidenceArchive(bundle repository.EvidenceBundle) ([]byte, error) {
	manifest, err := json.MarshalIndent(bundle.Manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	audit, err := json.MarshalIndent(bundle.Audit, "", "  ")
	if err != nil {
		return nil, err
	}
	manifest = append(manifest, '\n')
	audit = append(audit, '\n')

	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	modTime := bundle.Manifest.ExportedAt.UTC()
	if modTime.IsZero() {
		modTime = time.Unix(0, 0).UTC()
	}

	checksums := make([]string, 0, len(bundle.Archives)+2)
	files := []struct {
		name string
		data []byte
	}{
		{name: "manifest.json", data: manifest},
		{name: "audit.json", data: audit},
	}
	versions := make([]string, 0, len(bundle.Archives))
	for version := range bundle.Archives {
		versions = append(versions, version)
	}
	sort.Strings(versions)
	for _, version := range versions {
		files = append(files, struct {
			name string
			data []byte
		}{
			name: "versions/" + version + "/archive.tar",
			data: bundle.Archives[version],
		})
	}

	for _, file := range files {
		if err := writeTarFile(writer, file.name, file.data, modTime); err != nil {
			_ = writer.Close()
			return nil, err
		}
		sum := sha256.Sum256(file.data)
		checksums = append(checksums, fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), file.name))
	}
	if err := writeTarFile(writer, "SHA256SUMS", []byte(joinChecksums(checksums)), modTime); err != nil {
		_ = writer.Close()
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func writeTarFile(writer *tar.Writer, name string, data []byte, modTime time.Time) error {
	header := &tar.Header{
		Name:     name,
		Mode:     0o600,
		Size:     int64(len(data)),
		ModTime:  modTime,
		Typeflag: tar.TypeReg,
		Format:   tar.FormatPAX,
	}
	if err := writer.WriteHeader(header); err != nil {
		return err
	}
	_, err := writer.Write(data)
	return err
}

func joinChecksums(lines []string) string {
	var buffer bytes.Buffer
	for _, line := range lines {
		buffer.WriteString(line)
	}
	return buffer.String()
}
