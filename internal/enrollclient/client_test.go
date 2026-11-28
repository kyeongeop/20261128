package enrollclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEnrollDecodesPEMCertificateResponse(t *testing.T) {
	nonce := []byte("challenge-nonce")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/registrations/challenge":
			var body struct {
				Token string `json:"token"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Token != "invite-token" {
				t.Errorf("challenge token = %q, err = %v", body.Token, err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"challenge_id": "challenge-id",
				"nonce":        nonce,
				"expires_at":   time.Now().Add(time.Minute),
			})
		case "/v1/registrations":
			var body struct {
				Token       string `json:"token"`
				ChallengeID string `json:"challenge_id"`
				CSR         []byte `json:"csr"`
				Signature   []byte `json:"signature"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			if body.Token != "invite-token" || body.ChallengeID != "challenge-id" ||
				len(body.CSR) == 0 || len(body.Signature) == 0 {
				t.Errorf("unexpected registration body: %+v", body)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"certificate":    "-----BEGIN CERTIFICATE-----\nclient\n-----END CERTIFICATE-----\n",
				"ca_certificate": "-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----\n",
				"service":        "payments",
				"purpose":        "deployment",
				"not_before":     time.Now().Add(-time.Minute),
				"not_after":      time.Now().Add(time.Hour),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := client.Enroll(context.Background(), "invite-token", key)
	if err != nil {
		t.Fatal(err)
	}
	if string(bundle.CertificatePEM) != "-----BEGIN CERTIFICATE-----\nclient\n-----END CERTIFICATE-----\n" {
		t.Fatalf("certificate = %q", bundle.CertificatePEM)
	}
	if string(bundle.CAPEM) != "-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----\n" {
		t.Fatalf("CA certificate = %q", bundle.CAPEM)
	}
	if bundle.Service != "payments" || bundle.Purpose != "deployment" {
		t.Fatalf("bundle = %+v", bundle)
	}
}

func TestEnrollReturnsAPIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":   "invitation_used",
			"message": "invitation already used",
		})
	}))
	defer server.Close()

	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Enroll(context.Background(), "invite-token", key)
	var apiError *APIError
	if !errors.As(err, &apiError) {
		t.Fatalf("Enroll() error = %v; want *APIError", err)
	}
	if apiError.StatusCode != http.StatusConflict || apiError.Code != "invitation_used" {
		t.Fatalf("APIError = %+v", apiError)
	}
}
