package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"identity-console/internal/notify"
	"identity-console/internal/session"
	"identity-console/internal/terminate"
)

// Server wires the HTTP API for the identity console.
type Server struct {
	store   *session.Store
	issuer  *session.TokenIssuer
	conns   *session.ConnectionRegistry
	svc     *terminate.Service
	notifer *notify.Notifier
	mux     *http.ServeMux
}

func NewServer(store *session.Store, issuer *session.TokenIssuer, conns *session.ConnectionRegistry, svc *terminate.Service, n *notify.Notifier) *Server {
	s := &Server{store: store, issuer: issuer, conns: conns, svc: svc, notifer: n, mux: http.NewServeMux()}
	s.routes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

func (s *Server) routes() {
	s.mux.HandleFunc("POST /api/sessions", s.createSession)
	s.mux.HandleFunc("POST /api/tokens/refresh", s.refreshToken)
	s.mux.HandleFunc("POST /api/tokens/validate", s.validateToken)
	s.mux.HandleFunc("GET /api/connections", s.openConnection)
	s.mux.HandleFunc("POST /api/admin/session-terminations", s.createTermination)
	s.mux.HandleFunc("GET /api/admin/session-terminations", s.listTerminations)
	s.mux.HandleFunc("GET /api/admin/session-terminations/{id}", s.getTermination)
	s.mux.HandleFunc("GET /api/admin/retry-queue", s.listRetryQueue)
	s.mux.HandleFunc("POST /api/admin/retry-queue/drain", s.drainRetryQueue)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

type createSessionRequest struct {
	UserID   string `json:"user_id"`
	DeviceID string `json:"device_id"`
	AppID    string `json:"app_id"`
	TTLHours int    `json:"ttl_hours,omitempty"`
}

type tokenBundle struct {
	SessionID    string    `json:"session_id"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresAt    time.Time `json:"expires_at"`
}

func (s *Server) issueBundle(sess session.Session) (tokenBundle, error) {
	access, err := s.issuer.Issue(sess, time.Now())
	if err != nil {
		return tokenBundle{}, err
	}
	return tokenBundle{
		SessionID:    sess.ID,
		AccessToken:  access,
		RefreshToken: sess.RefreshTokenHash, // replaced by caller with raw token
		ExpiresAt:    sess.ExpiresAt,
	}, nil
}

func (s *Server) createSession(w http.ResponseWriter, r *http.Request) {
	var req createSessionRequest
	if !decode(w, r, &req) {
		return
	}
	if req.UserID == "" || req.DeviceID == "" || req.AppID == "" {
		writeError(w, http.StatusBadRequest, "user_id, device_id and app_id are required")
		return
	}
	ttl := 24 * time.Hour
	if req.TTLHours > 0 {
		ttl = time.Duration(req.TTLHours) * time.Hour
	}
	id, err := session.NewID("sess")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	rawRefresh, hash, err := session.NewRefreshToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	now := time.Now()
	sess := session.Session{
		ID:               id,
		UserID:           req.UserID,
		DeviceID:         req.DeviceID,
		AppID:            req.AppID,
		CreatedAt:        now,
		ExpiresAt:        now.Add(ttl),
		Status:           session.StatusActive,
		RefreshTokenHash: hash,
	}
	if err := s.store.Create(sess); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	bundle, err := s.issueBundle(sess)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	bundle.RefreshToken = rawRefresh
	writeJSON(w, http.StatusCreated, bundle)
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

// refreshToken rotates the refresh token and issues a new access token.
// Terminated sessions are rejected, so their refresh tokens die with them.
func (s *Server) refreshToken(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if !decode(w, r, &req) {
		return
	}
	if req.RefreshToken == "" {
		writeError(w, http.StatusBadRequest, "refresh_token is required")
		return
	}
	sess, err := s.store.ActiveByRefreshHash(session.HashRefreshToken(req.RefreshToken))
	if errors.Is(err, session.ErrNotFound) {
		writeError(w, http.StatusUnauthorized, "refresh token invalid or session terminated")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	rawRefresh, hash, err := session.NewRefreshToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.store.Update(sess.ID, func(sess *session.Session) { sess.RefreshTokenHash = hash }); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sess.RefreshTokenHash = hash
	bundle, err := s.issueBundle(sess)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	bundle.RefreshToken = rawRefresh
	writeJSON(w, http.StatusOK, bundle)
}

type validateRequest struct {
	AccessToken string `json:"access_token"`
}

type validateResponse struct {
	Valid  bool                  `json:"valid"`
	Reason string                `json:"reason,omitempty"`
	Claims *session.AccessClaims `json:"claims,omitempty"`
}

// validateToken reports whether an access token is still usable. Tokens of
// terminated sessions are rejected even if their signature and expiry are
// otherwise fine.
func (s *Server) validateToken(w http.ResponseWriter, r *http.Request) {
	var req validateRequest
	if !decode(w, r, &req) {
		return
	}
	claims, err := s.issuer.Verify(req.AccessToken, time.Now())
	if err != nil {
		writeJSON(w, http.StatusOK, validateResponse{Valid: false, Reason: err.Error()})
		return
	}
	sess, err := s.store.Get(claims.SessionID)
	if err != nil || sess.Status != session.StatusActive {
		writeJSON(w, http.StatusOK, validateResponse{Valid: false, Reason: "session terminated"})
		return
	}
	writeJSON(w, http.StatusOK, validateResponse{Valid: true, Claims: &claims})
}

// openConnection simulates an app's long-lived connection bound to a
// session. It stays open until the client leaves or the session is
// terminated, at which point the server closes it immediately.
func (s *Server) openConnection(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("access_token")
	claims, err := s.issuer.Verify(token, time.Now())
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	sess, err := s.store.Get(claims.SessionID)
	if err != nil || sess.Status != session.StatusActive {
		writeError(w, http.StatusUnauthorized, "session terminated")
		return
	}
	connID, _ := session.NewID("conn")
	conn := s.conns.Register(sess.ID, connID)
	defer s.conns.Unregister(conn)

	w.Header().Set("Content-Type", "application/json")
	flusher, _ := w.(http.Flusher)
	_ = json.NewEncoder(w).Encode(map[string]string{"connection_id": connID, "status": "open"})
	if flusher != nil {
		flusher.Flush()
	}
	select {
	case <-conn.Done():
		_ = json.NewEncoder(w).Encode(map[string]string{"connection_id": connID, "status": "terminated"})
	case <-r.Context().Done():
	}
}

type terminationRequest struct {
	Filter      session.TerminationFilter `json:"filter"`
	Reason      string                    `json:"reason"`
	RequestedBy string                    `json:"requested_by"`
	DryRun      bool                      `json:"dry_run,omitempty"`
}

type terminationResponse struct {
	Job             session.TerminationJob `json:"job,omitempty"`
	DryRun          bool                   `json:"dry_run"`
	MatchedSessions []session.Session      `json:"matched_sessions,omitempty"`
}

// createTermination runs (or previews) a bulk session termination job.
func (s *Server) createTermination(w http.ResponseWriter, r *http.Request) {
	var req terminationRequest
	if !decode(w, r, &req) {
		return
	}
	if req.DryRun {
		writeJSON(w, http.StatusOK, terminationResponse{
			DryRun:          true,
			MatchedSessions: s.svc.Preview(req.Filter),
		})
		return
	}
	job, err := s.svc.Terminate(r.Context(), req.Filter, req.Reason, req.RequestedBy)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, terminationResponse{Job: job})
}

func (s *Server) listTerminations(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"jobs": s.svc.Jobs()})
}

func (s *Server) getTermination(w http.ResponseWriter, r *http.Request) {
	job, ok := s.svc.Job(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "termination job not found")
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (s *Server) listRetryQueue(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"retry_queue": s.notifer.Queue()})
}

// drainRetryQueue forces an immediate retry pass over the whole queue.
func (s *Server) drainRetryQueue(w http.ResponseWriter, r *http.Request) {
	remaining := s.notifer.DrainDue(r.Context(), time.Now(), true)
	writeJSON(w, http.StatusOK, map[string]any{"retry_queue": remaining})
}
