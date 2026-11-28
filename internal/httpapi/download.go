package httpapi

import (
	"mime"
	"net/http"
	"strconv"

	"example.com/internal-package-repository/internal/repository"
)

func (s *Server) handleStableDownload(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Query().Get("channel") == string(repository.ChannelCandidate) {
		s.handleCandidateDownload(writer, request)
		return
	}
	name := request.PathValue("name")
	version := request.PathValue("version")
	artifact, data, err := s.store.DownloadStable(name, version)
	if err != nil {
		s.writeDownloadError(writer, name, version, err)
		return
	}
	writeArchive(writer, artifact, data, repository.ChannelStable)
}

func (s *Server) handleCandidateDownload(writer http.ResponseWriter, request *http.Request) {
	artifact, data, err := s.store.DownloadCandidate(
		request.PathValue("name"), request.PathValue("version"))
	if err != nil {
		writeRepositoryError(writer, err)
		return
	}
	writeArchive(writer, artifact, data, repository.ChannelCandidate)
}

func (s *Server) handleLatestStableDownload(writer http.ResponseWriter, request *http.Request) {
	name := request.PathValue("name")
	info, err := s.store.LatestStable(name)
	if err != nil {
		s.writeDownloadError(writer, name, "", err)
		return
	}
	artifact, data, err := s.store.DownloadStable(name, info.Version)
	if err != nil {
		s.writeDownloadError(writer, name, info.Version, err)
		return
	}
	writeArchive(writer, artifact, data, repository.ChannelStable)
}

func (s *Server) writeDownloadError(writer http.ResponseWriter, name, version string, err error) {
	if repository.ErrorCodeOf(err) != repository.CodeNotStable {
		writeRepositoryError(writer, err)
		return
	}
	response := map[string]any{
		"error":   string(repository.CodeNotStable),
		"message": err.Error(),
		"package": name,
		"channel": repository.ChannelCandidate,
	}
	if version != "" {
		response["version"] = version
		writer.Header().Set("Link",
			"</api/v1/packages/"+name+"/versions/"+version+"/candidate/download>; rel=\"alternate\"")
		if info, lookupErr := s.store.Version(name, version); lookupErr == nil {
			response["verification"] = info.Verification
			response["candidate_url"] =
				"/api/v1/packages/" + name + "/versions/" + version + "/candidate/download"
		}
	}
	writeJSON(writer, http.StatusConflict, response)
}

func writeArchive(writer http.ResponseWriter, artifact repository.ArtifactEvidence, data []byte, channel repository.Channel) {
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": artifact.Filename})
	writer.Header().Set("Content-Type", "application/x-tar")
	writer.Header().Set("Content-Disposition", disposition)
	writer.Header().Set("Content-Length", strconv.Itoa(len(data)))
	writer.Header().Set("X-Checksum-Sha256", artifact.SHA256)
	writer.Header().Set("ETag", `"`+artifact.SHA256+`"`)
	writer.Header().Set("X-Release-Channel", string(channel))
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(data)
}
