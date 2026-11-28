package httpapi

import (
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"

	"example.com/internal-package-repository/internal/repository"
)

const (
	maxProvenanceSize int64 = 1 << 20
	maxMaterialSize   int64 = 16 << 20
	maxPublishBody    int64 = repository.MaxArchiveSize + maxProvenanceSize + maxMaterialSize + (1 << 20)
)

var (
	errPublishTooLarge = errors.New("publish body is too large")
	errProvenanceLarge = errors.New("provenance file is too large")
	errMissingArchive  = errors.New("archive part is missing")
)

type publishResponse struct {
	Package    string                 `json:"package"`
	Version    repository.VersionInfo `json:"version"`
	ReleaseURL string                 `json:"release_url"`
}

type publishPayload struct {
	archive          []byte
	provenance       []byte
	filename         string
	materialContents map[string][]byte
}

func (s *Server) handlePublish(writer http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(writer, request.Body, maxPublishBody)
	payload, err := readPublishPayload(request)
	switch {
	case errors.Is(err, errMissingArchive):
		writeAPIError(writer, http.StatusBadRequest, "missing_archive", "archive part is required")
		return
	case errors.Is(err, errPublishTooLarge), errors.Is(err, errProvenanceLarge):
		writeAPIError(writer, http.StatusRequestEntityTooLarge, "payload_too_large", err.Error())
		return
	case err != nil:
		writeAPIError(writer, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	info, err := s.store.Publish(repository.PublishInput{
		Name:             request.PathValue("name"),
		Version:          request.PathValue("version"),
		Actor:            actorOf(request),
		Filename:         payload.filename,
		Archive:          payload.archive,
		Provenance:       payload.provenance,
		MaterialContents: payload.materialContents,
	})
	if err != nil {
		writeRepositoryError(writer, err)
		return
	}

	name := request.PathValue("name")
	version := request.PathValue("version")
	writer.Header().Set("Location", "/api/v1/packages/"+name+"/versions/"+version)
	writer.Header().Set("X-Checksum-Sha256", info.Artifact.SHA256)
	writer.Header().Set("X-Verification-Status", string(info.Verification.Status))
	writer.Header().Set("X-Release-Channel", string(info.Channel))
	writeJSON(writer, http.StatusCreated, publishResponse{
		Package:    name,
		Version:    info,
		ReleaseURL: "/releases/" + name + "/" + version,
	})
}

func readPublishPayload(request *http.Request) (publishPayload, error) {
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err == nil && mediaType == "multipart/form-data" {
		return readMultipartPayload(request)
	}
	return readRawPayload(request)
}

func readMultipartPayload(request *http.Request) (publishPayload, error) {
	if err := request.ParseMultipartForm(8 << 20); err != nil {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			return publishPayload{}, errPublishTooLarge
		}
		return publishPayload{}, err
	}
	form := request.MultipartForm
	defer form.RemoveAll()

	payload := publishPayload{materialContents: make(map[string][]byte)}
	for _, field := range []string{"archive", "package", "artifact", "file", "upload"} {
		if headers := form.File[field]; len(headers) > 0 {
			data, err := readPart(headers[0], repository.MaxArchiveSize)
			if err != nil {
				return publishPayload{}, err
			}
			payload.archive = data
			payload.filename = headers[0].Filename
			break
		}
	}

	if payload.archive == nil {
		fallback, err := singleUndeclaredArchive(form)
		if err != nil {
			return publishPayload{}, err
		}
		payload.archive = fallback.data
		payload.filename = fallback.filename
	}
	if payload.archive == nil {
		return publishPayload{}, errMissingArchive
	}

	provenance, err := multipartProvenance(form)
	if err != nil {
		return publishPayload{}, err
	}
	if provenance == nil {
		provenance, err = headerProvenance(request)
		if err != nil {
			return publishPayload{}, err
		}
	}
	payload.provenance = provenance

	var materialBytes int64
	for field, headers := range form.File {
		if archiveField(field) || provenanceField(field) {
			continue
		}
		if !strings.HasPrefix(field, "material") && !strings.HasPrefix(field, "source") {
			continue
		}
		for index, header := range headers {
			data, err := readPart(header, maxMaterialSize)
			if err != nil {
				return publishPayload{}, err
			}
			materialBytes += int64(len(data))
			if materialBytes > maxMaterialSize {
				return publishPayload{}, errPublishTooLarge
			}
			key := materialKey(field, header.Filename, index)
			payload.materialContents[key] = data
		}
	}
	return payload, nil
}

type partData struct {
	data     []byte
	filename string
}

func singleUndeclaredArchive(form *multipart.Form) (partData, error) {
	var candidates []partData
	for field, headers := range form.File {
		if provenanceField(field) || strings.HasPrefix(field, "material") || strings.HasPrefix(field, "source") {
			continue
		}
		for _, header := range headers {
			data, err := readPart(header, repository.MaxArchiveSize)
			if err != nil {
				return partData{}, err
			}
			candidates = append(candidates, partData{data: data, filename: header.Filename})
		}
	}
	if len(candidates) == 1 {
		return candidates[0], nil
	}
	return partData{}, nil
}

func multipartProvenance(form *multipart.Form) ([]byte, error) {
	for _, field := range []string{"provenance", "provenance.json", "attestation", "provenance_file", "source_provenance"} {
		if headers := form.File[field]; len(headers) > 0 {
			return readPart(headers[0], maxProvenanceSize)
		}
	}
	for _, field := range []string{"provenance", "provenance_json", "attestation"} {
		if values := form.Value[field]; len(values) > 0 && strings.TrimSpace(values[0]) != "" {
			data := []byte(values[0])
			if int64(len(data)) > maxProvenanceSize {
				return nil, errProvenanceLarge
			}
			return data, nil
		}
	}
	return nil, nil
}

func readRawPayload(request *http.Request) (publishPayload, error) {
	data, err := io.ReadAll(request.Body)
	if err != nil {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			return publishPayload{}, errPublishTooLarge
		}
		return publishPayload{}, err
	}
	if int64(len(data)) > repository.MaxArchiveSize {
		return publishPayload{}, errPublishTooLarge
	}

	provenance, err := headerProvenance(request)
	if err != nil {
		return publishPayload{}, err
	}
	return publishPayload{
		archive:    data,
		provenance: provenance,
		filename:   request.Header.Get("X-Artifact-Filename"),
	}, nil
}

func headerProvenance(request *http.Request) ([]byte, error) {
	encoded := strings.TrimSpace(request.Header.Get("X-Provenance-Base64"))
	if encoded != "" {
		for _, encoding := range []*base64.Encoding{
			base64.StdEncoding, base64.RawStdEncoding,
			base64.URLEncoding, base64.RawURLEncoding,
		} {
			if decoded, err := encoding.DecodeString(encoded); err == nil {
				if int64(len(decoded)) > maxProvenanceSize {
					return nil, errProvenanceLarge
				}
				return decoded, nil
			}
		}
		return nil, errors.New("X-Provenance-Base64 is not valid base64")
	}
	raw := strings.TrimSpace(request.Header.Get("X-Provenance"))
	if raw == "" {
		return nil, nil
	}
	if int64(len(raw)) > maxProvenanceSize {
		return nil, errProvenanceLarge
	}
	return []byte(raw), nil
}

func readPart(header *multipart.FileHeader, limit int64) ([]byte, error) {
	file, err := header.Open()
	if err != nil {
		return nil, err
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		if limit == maxProvenanceSize {
			return nil, errProvenanceLarge
		}
		return nil, errPublishTooLarge
	}
	return data, nil
}

func archiveField(field string) bool {
	switch field {
	case "archive", "package", "artifact", "file", "upload":
		return true
	default:
		return false
	}
}

func provenanceField(field string) bool {
	switch field {
	case "provenance", "provenance.json", "attestation", "provenance_file", "source_provenance":
		return true
	default:
		return false
	}
}

func materialKey(field, filename string, index int) string {
	if strings.HasPrefix(field, "material:") {
		return strings.TrimPrefix(field, "material:")
	}
	if strings.HasPrefix(field, "material[") && strings.HasSuffix(field, "]") {
		return strings.TrimSuffix(strings.TrimPrefix(field, "material["), "]")
	}
	if filename != "" {
		return filename
	}
	return field + "-" + strconv.Itoa(index)
}
