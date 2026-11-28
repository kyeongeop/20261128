package slo

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

type AppHandler struct {
	store   *AppStore
	issuer  string
	leeway  time.Duration
	nowFunc func() time.Time
}

func NewAppHandler(store *AppStore, issuer string) *AppHandler {
	return &AppHandler{
		store:   store,
		issuer:  issuer,
		leeway:  defaultClockLeeway,
		nowFunc: time.Now,
	}
}

func (h *AppHandler) WithClock(now func() time.Time, leeway time.Duration) *AppHandler {
	h.nowFunc = now
	h.leeway = leeway
	return h
}

type logoutRequest struct {
	LogoutToken string `json:"logout_token"`
}

type logoutResponse struct {
	Status    string `json:"status"`
	Duplicate bool   `json:"duplicate,omitempty"`
}

func (h *AppHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req logoutRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.LogoutToken == "" {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	claims, err := VerifyToken(req.LogoutToken, h.store.secret, h.store.appID, h.nowFunc().UTC(), h.leeway)
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, ErrMalformedToken) || errors.Is(err, ErrUnsupportedAlg) {
			status = http.StatusBadRequest
		}
		http.Error(w, err.Error(), status)
		return
	}
	if h.issuer != "" && claims.Issuer != h.issuer {
		http.Error(w, "slo: token issuer mismatch", http.StatusUnauthorized)
		return
	}

	duplicate, _, _ := h.store.Process(claims, h.nowFunc().UTC())

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(logoutResponse{Status: "ok", Duplicate: duplicate})
}

// VerifyLogoutToken exposes token verification for applications that process
// backlog events fetched out of band.
func (h *AppHandler) VerifyLogoutToken(token string) (LogoutClaims, error) {
	return VerifyToken(token, h.store.secret, h.store.appID, h.nowFunc().UTC(), h.leeway)
}
