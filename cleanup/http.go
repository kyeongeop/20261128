package cleanup

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

const maxRequestBody = 1 << 20

// NewHandler exposes the cleanup engine as a JSON HTTP API.
func NewHandler(engine *Engine) http.Handler {
	return NewHandlerWithLogger(engine, log.Default())
}

// NewHandlerWithLogger is useful when the service has a configured logger.
func NewHandlerWithLogger(engine *Engine, logger *log.Logger) http.Handler {
	api := &httpAPI{engine: engine, logger: logger}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", api.health)

	api.post(mux, "/api/v1/cleanup/previews", api.createPreview)
	api.post(mux, "/api/v1/cleanup/preview", api.createPreview)
	api.post(mux, "/api/cleanup/preview", api.createPreview)
	api.get(mux, "/api/v1/cleanup/previews/{id}", api.getPreview)
	api.get(mux, "/api/v1/cleanup/preview/{id}", api.getPreview)

	api.post(mux, "/api/v1/cleanup/executions", api.execute)
	api.post(mux, "/api/v1/cleanup/execute", api.execute)
	api.post(mux, "/api/cleanup/execute", api.execute)

	api.post(mux, "/api/v1/cleanup/executions/{id}/resume", api.resume)
	api.post(mux, "/api/v1/cleanup/jobs/{id}/resume", api.resume)
	api.post(mux, "/api/v1/cleanup/resume", api.resumeByBody)

	api.get(mux, "/api/v1/cleanup/executions/{id}", api.getExecution)
	api.get(mux, "/api/v1/cleanup/jobs/{id}", api.getExecution)
	api.get(mux, "/api/v1/cleanup/executions/{id}/manifest", api.getManifest)
	api.get(mux, "/api/v1/cleanup/jobs/{id}/manifest", api.getManifest)

	return api.recoverPanic(api.logRequests(mux))
}

type httpAPI struct {
	engine *Engine
	logger *log.Logger
}

type executeRequest struct {
	PreviewID string `json:"preview_id"`
	BatchSize int    `json:"batch_size,omitempty"`
}

type resumeRequest struct {
	JobID     string `json:"job_id"`
	BatchSize int    `json:"batch_size,omitempty"`
}

type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func (api *httpAPI) post(mux *http.ServeMux, pattern string, handler http.HandlerFunc) {
	mux.HandleFunc("POST "+pattern, handler)
}

func (api *httpAPI) get(mux *http.ServeMux, pattern string, handler http.HandlerFunc) {
	mux.HandleFunc("GET "+pattern, handler)
}

func (api *httpAPI) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (api *httpAPI) createPreview(w http.ResponseWriter, r *http.Request) {
	if err := consumeOptionalBody(w, r); err != nil {
		api.writeError(w, err)
		return
	}
	preview, err := api.engine.Preview(r.Context())
	if err != nil {
		api.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, preview)
}

func (api *httpAPI) execute(w http.ResponseWriter, r *http.Request) {
	var request executeRequest
	if err := decodeJSON(w, r, &request, false); err != nil {
		api.writeError(w, err)
		return
	}
	if strings.TrimSpace(request.PreviewID) == "" {
		api.writeError(w, badRequest("preview_id is required"))
		return
	}
	result, err := api.engine.Execute(r.Context(), request.PreviewID, ExecuteOptions{BatchSize: request.BatchSize})
	if err != nil {
		api.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, result)
}

func (api *httpAPI) getPreview(w http.ResponseWriter, r *http.Request) {
	preview, err := api.engine.GetPreview(r.Context(), r.PathValue("id"))
	if err != nil {
		api.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func (api *httpAPI) resume(w http.ResponseWriter, r *http.Request) {
	jobID := r.PathValue("id")
	var request resumeRequest
	if err := decodeJSON(w, r, &request, true); err != nil {
		api.writeError(w, err)
		return
	}
	if jobID == "" {
		jobID = request.JobID
	}
	if strings.TrimSpace(jobID) == "" {
		api.writeError(w, badRequest("job id is required"))
		return
	}
	result, err := api.engine.Resume(r.Context(), jobID, ExecuteOptions{BatchSize: request.BatchSize})
	if err != nil {
		api.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (api *httpAPI) resumeByBody(w http.ResponseWriter, r *http.Request) {
	var request resumeRequest
	if err := decodeJSON(w, r, &request, false); err != nil {
		api.writeError(w, err)
		return
	}
	if strings.TrimSpace(request.JobID) == "" {
		api.writeError(w, badRequest("job_id is required"))
		return
	}
	result, err := api.engine.Resume(r.Context(), request.JobID, ExecuteOptions{BatchSize: request.BatchSize})
	if err != nil {
		api.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (api *httpAPI) getExecution(w http.ResponseWriter, r *http.Request) {
	result, err := api.engine.GetExecution(r.Context(), r.PathValue("id"))
	if err != nil {
		api.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (api *httpAPI) getManifest(w http.ResponseWriter, r *http.Request) {
	result, err := api.engine.GetExecution(r.Context(), r.PathValue("id"))
	if err != nil {
		api.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result.Manifest)
}

func (api *httpAPI) writeError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	code := "internal_error"
	switch {
	case errors.Is(err, ErrPreviewNotFound), errors.Is(err, ErrJobNotFound):
		status = http.StatusNotFound
		code = "not_found"
	case errors.Is(err, context.Canceled):
		status = 499
		code = "request_canceled"
	case errors.Is(err, context.DeadlineExceeded):
		status = http.StatusGatewayTimeout
		code = "request_timeout"
	default:
		var requestErr *requestError
		if errors.As(err, &requestErr) {
			status = http.StatusBadRequest
			code = "invalid_request"
		}
	}
	if status >= 500 && api.logger != nil {
		api.logger.Printf("cleanup API error: %v", err)
	}
	writeJSON(w, status, errorResponse{Error: code, Message: err.Error()})
}

func (api *httpAPI) recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				if api.logger != nil {
					api.logger.Printf("panic serving %s %s: %v", r.Method, r.URL.Path, recovered)
				}
				writeJSON(w, http.StatusInternalServerError, errorResponse{
					Error:   "internal_error",
					Message: "internal server error",
				})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (api *httpAPI) logRequests(next http.Handler) http.Handler {
	if api.logger == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		api.logger.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start).Round(time.Millisecond))
	})
}

type requestError struct {
	message string
}

func (e *requestError) Error() string {
	return e.message
}

func badRequest(message string) error {
	return &requestError{message: message}
}

func consumeOptionalBody(w http.ResponseWriter, r *http.Request) error {
	if r.Body == nil {
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var body any
	err := decoder.Decode(&body)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return badRequest("invalid JSON body: " + err.Error())
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return badRequest("request body must contain one JSON value")
	}
	return nil
}

func decodeJSON(w http.ResponseWriter, r *http.Request, target any, optional bool) error {
	if r.Body == nil {
		if optional {
			return nil
		}
		return badRequest("JSON body is required")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		if errors.Is(err, io.EOF) {
			if optional {
				return nil
			}
			return badRequest("JSON body is required")
		}
		return badRequest("invalid JSON body: " + err.Error())
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return badRequest("request body must contain one JSON value")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
