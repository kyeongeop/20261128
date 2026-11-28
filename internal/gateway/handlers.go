package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"local-tls-gateway/internal/pki"
	"local-tls-gateway/internal/registration"
)

type createInvitationRequest struct {
	Service               string `json:"service"`
	Purpose               string `json:"purpose"`
	ValidForSeconds       int64  `json:"valid_for_seconds"`
	CertificateTTLSeconds int64  `json:"certificate_ttl_seconds,omitempty"`
}

type invitationResponse struct {
	ID                    string    `json:"id"`
	Token                 string    `json:"token"`
	Service               string    `json:"service"`
	Purpose               string    `json:"purpose"`
	ExpiresAt             time.Time `json:"expires_at"`
	CertificateTTLSeconds int64     `json:"certificate_ttl_seconds"`
}

type challengeRequest struct {
	Token string `json:"token"`
}

type challengeResponse struct {
	ChallengeID string    `json:"challenge_id"`
	Nonce       []byte    `json:"nonce"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type registerRequest struct {
	Token       string `json:"token"`
	ChallengeID string `json:"challenge_id"`
	CSR         []byte `json:"csr"`
	Signature   []byte `json:"signature"`
}

type registerResponse struct {
	Certificate   string    `json:"certificate"`
	CACertificate string    `json:"ca_certificate"`
	Service       string    `json:"service"`
	Purpose       string    `json:"purpose"`
	NotBefore     time.Time `json:"not_before"`
	NotAfter      time.Time `json:"not_after"`
}

type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func (s *Server) handleCreateInvitation(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminAuthorized(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, http.StatusUnauthorized, "unauthorized", "a valid admin token is required")
		return
	}
	var body createInvitationRequest
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.ValidForSeconds <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "valid_for_seconds must be positive")
		return
	}
	maxSeconds := int64(registration.MaxCertificateTTL / time.Second)
	if body.ValidForSeconds > maxSeconds || body.CertificateTTLSeconds > maxSeconds {
		writeError(w, http.StatusBadRequest, "invalid_request", "validity is too large")
		return
	}

	invitation, err := s.enrollment.CreateInvitation(registration.InvitationRequest{
		Service:        body.Service,
		Purpose:        body.Purpose,
		ValidFor:       time.Duration(body.ValidForSeconds) * time.Second,
		CertificateTTL: time.Duration(body.CertificateTTLSeconds) * time.Second,
	})
	if err != nil {
		s.writeEnrollmentError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, invitationResponse{
		ID:                    invitation.ID,
		Token:                 invitation.Token,
		Service:               invitation.Service,
		Purpose:               invitation.Purpose,
		ExpiresAt:             invitation.ExpiresAt,
		CertificateTTLSeconds: int64(invitation.CertificateTTL / time.Second),
	})
}

func (s *Server) handleCreateChallenge(w http.ResponseWriter, r *http.Request) {
	var body challengeRequest
	if !decodeJSON(w, r, &body) {
		return
	}
	challenge, err := s.enrollment.CreateChallenge(body.Token)
	if err != nil {
		s.writeEnrollmentError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, challengeResponse{
		ChallengeID: challenge.ID,
		Nonce:       challenge.Nonce,
		ExpiresAt:   challenge.ExpiresAt,
	})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var body registerRequest
	if !decodeJSON(w, r, &body) {
		return
	}
	bundle, err := s.enrollment.Register(registration.RegistrationRequest{
		Token:       body.Token,
		ChallengeID: body.ChallengeID,
		CSR:         body.CSR,
		Signature:   body.Signature,
	})
	if err != nil {
		s.writeEnrollmentError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, registerResponse{
		Certificate:   string(bundle.CertificatePEM),
		CACertificate: string(bundle.CAPEM),
		Service:       bundle.Service,
		Purpose:       bundle.Purpose,
		NotBefore:     bundle.NotBefore,
		NotAfter:      bundle.NotAfter,
	})
}

func (s *Server) handleService(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		w.Header().Set("WWW-Authenticate", "Certificate")
		writeError(w, http.StatusUnauthorized, "client_certificate_required", "a verified client certificate is required")
		return
	}
	service := r.PathValue("service")
	cert := r.TLS.PeerCertificates[0]
	if !pki.CertificateAllowsService(cert, service) {
		writeError(w, http.StatusForbidden, "service_not_allowed", "client certificate is not valid for this service")
		return
	}
	purpose, _ := pki.PurposeFromCertificate(cert)
	writeJSON(w, http.StatusOK, map[string]any{
		"service": service,
		"purpose": purpose,
		"subject": cert.Subject.CommonName,
		"serial":  cert.SerialNumber.String(),
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) writeEnrollmentError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, registration.ErrInvitationInvalid):
		writeError(w, http.StatusBadRequest, "invalid_invitation", err.Error())
	case errors.Is(err, registration.ErrInvitationNotFound):
		writeError(w, http.StatusNotFound, "invitation_not_found", "invitation not found")
	case errors.Is(err, registration.ErrInvitationExpired):
		writeError(w, http.StatusGone, "invitation_expired", "invitation expired")
	case errors.Is(err, registration.ErrInvitationUsed):
		writeError(w, http.StatusConflict, "invitation_used", "invitation already used")
	case errors.Is(err, registration.ErrChallengeNotFound):
		writeError(w, http.StatusNotFound, "challenge_not_found", "challenge not found")
	case errors.Is(err, registration.ErrChallengeExpired):
		writeError(w, http.StatusGone, "challenge_expired", "challenge expired")
	case errors.Is(err, registration.ErrInvalidCSR):
		writeError(w, http.StatusBadRequest, "invalid_csr", err.Error())
	case errors.Is(err, registration.ErrInvalidSignature):
		writeError(w, http.StatusBadRequest, "invalid_signature", err.Error())
	default:
		s.logger.Error("enrollment request failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "registration failed")
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, destination any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_json", "request body must contain one JSON object")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errorResponse{Error: code, Message: message})
}
