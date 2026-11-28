package gateway_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"local-tls-gateway/internal/gateway"
	"local-tls-gateway/internal/pki"
	"local-tls-gateway/internal/registration"
)

func TestEnrollmentAndServiceScopedMTLS(t *testing.T) {
	authority, err := pki.NewAuthority("gateway-test-ca")
	if err != nil {
		t.Fatal(err)
	}
	manager, err := registration.NewManager(authority)
	if err != nil {
		t.Fatal(err)
	}
	server, err := gateway.New(gateway.Config{
		Authority:  authority,
		Enrollment: manager,
		AdminToken: "test-admin-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	serverCertificate, err := authority.IssueServerCertificate([]string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	testServer := httptest.NewUnstartedServer(server.Handler())
	testServer.TLS = server.TLSConfig(serverCertificate)
	testServer.StartTLS()
	defer testServer.Close()

	roots := x509.NewCertPool()
	roots.AddCert(authority.Certificate())
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    roots,
	}}
	anonymousClient := &http.Client{Transport: transport}

	invitation := createInvitation(t, anonymousClient, testServer.URL, "payments", "deployment")
	challenge := createChallenge(t, anonymousClient, testServer.URL, invitation.Token)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := registration.CreateCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := registration.SignChallenge(key, challenge)
	if err != nil {
		t.Fatal(err)
	}
	bundle := register(t, anonymousClient, testServer.URL, invitation.Token, challenge, csr, signature)
	if bundle.Service != "payments" || bundle.Purpose != "deployment" {
		t.Fatalf("bundle = %+v", bundle)
	}

	keyPEM, err := pki.PrivateKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	clientCertificate, err := tls.X509KeyPair([]byte(bundle.Certificate), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	mtlsTransport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      roots,
		Certificates: []tls.Certificate{clientCertificate},
	}}
	mtlsClient := &http.Client{Transport: mtlsTransport}

	assertStatus(t, mtlsClient, http.MethodGet, testServer.URL+"/v1/services/payments", http.StatusOK)
	assertStatus(t, mtlsClient, http.MethodGet, testServer.URL+"/v1/services/billing", http.StatusForbidden)
	assertStatus(t, anonymousClient, http.MethodGet, testServer.URL+"/v1/services/payments", http.StatusUnauthorized)

	reuseStatus := postJSON(t, anonymousClient, testServer.URL+"/v1/registrations", map[string]any{
		"token":        invitation.Token,
		"challenge_id": challenge.ID,
		"csr":          csr,
		"signature":    signature,
	})
	if reuseStatus != http.StatusConflict {
		t.Fatalf("reused invitation status = %d; want %d", reuseStatus, http.StatusConflict)
	}
}

func TestAdminInvitationRequiresToken(t *testing.T) {
	authority, _, server := testGateway(t)
	serverCertificate, err := authority.IssueServerCertificate([]string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	testServer := httptest.NewUnstartedServer(server.Handler())
	testServer.TLS = server.TLSConfig(serverCertificate)
	testServer.StartTLS()
	defer testServer.Close()

	roots := x509.NewCertPool()
	roots.AddCert(authority.Certificate())
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    roots,
	}}}
	status := postJSON(t, client, testServer.URL+"/v1/admin/invitations", map[string]any{
		"service":           "payments",
		"purpose":           "deployment",
		"valid_for_seconds": 3600,
	})
	if status != http.StatusUnauthorized {
		t.Fatalf("status = %d; want %d", status, http.StatusUnauthorized)
	}
}

type invitationResponse struct {
	Token   string    `json:"token"`
	Service string    `json:"service"`
	Purpose string    `json:"purpose"`
	Expires time.Time `json:"expires_at"`
}

type challengeResponse struct {
	ChallengeID string    `json:"challenge_id"`
	Nonce       []byte    `json:"nonce"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type registerResponse struct {
	Certificate string `json:"certificate"`
	Service     string `json:"service"`
	Purpose     string `json:"purpose"`
}

func createInvitation(t *testing.T, client *http.Client, baseURL, service, purpose string) invitationResponse {
	t.Helper()
	body := map[string]any{
		"service":           service,
		"purpose":           purpose,
		"valid_for_seconds": 3600,
	}
	status, response := doJSON(t, client, http.MethodPost, baseURL+"/v1/admin/invitations", body, "test-admin-token")
	if status != http.StatusCreated {
		t.Fatalf("create invitation status = %d, body = %s", status, response)
	}
	var invitation invitationResponse
	if err := json.Unmarshal(response, &invitation); err != nil {
		t.Fatal(err)
	}
	return invitation
}

func createChallenge(t *testing.T, client *http.Client, baseURL, token string) registration.Challenge {
	t.Helper()
	status, response := doJSON(t, client, http.MethodPost, baseURL+"/v1/registrations/challenge", map[string]string{
		"token": token,
	}, "")
	if status != http.StatusOK {
		t.Fatalf("create challenge status = %d, body = %s", status, response)
	}
	var challenge challengeResponse
	if err := json.Unmarshal(response, &challenge); err != nil {
		t.Fatal(err)
	}
	return registration.Challenge{ID: challenge.ChallengeID, Nonce: challenge.Nonce, ExpiresAt: challenge.ExpiresAt}
}

func register(t *testing.T, client *http.Client, baseURL, token string, challenge registration.Challenge, csr, signature []byte) registerResponse {
	t.Helper()
	status, response := doJSON(t, client, http.MethodPost, baseURL+"/v1/registrations", map[string]any{
		"token":        token,
		"challenge_id": challenge.ID,
		"csr":          csr,
		"signature":    signature,
	}, "")
	if status != http.StatusCreated {
		t.Fatalf("register status = %d, body = %s", status, response)
	}
	var bundle registerResponse
	if err := json.Unmarshal(response, &bundle); err != nil {
		t.Fatal(err)
	}
	return bundle
}

func assertStatus(t *testing.T, client *http.Client, method, url string, want int) {
	t.Helper()
	request, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, response.Body)
	if response.StatusCode != want {
		t.Fatalf("%s %s status = %d; want %d", method, url, response.StatusCode, want)
	}
}

func postJSON(t *testing.T, client *http.Client, url string, body any) int {
	t.Helper()
	status, _ := doJSON(t, client, http.MethodPost, url, body, "")
	return status
}

func doJSON(t *testing.T, client *http.Client, method, url string, body any, bearer string) (int, []byte) {
	t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(method, url, bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, responseBody
}

func testGateway(t *testing.T) (*pki.Authority, *registration.Manager, *gateway.Server) {
	t.Helper()
	authority, err := pki.NewAuthority("gateway-test-ca")
	if err != nil {
		t.Fatal(err)
	}
	manager, err := registration.NewManager(authority)
	if err != nil {
		t.Fatal(err)
	}
	server, err := gateway.New(gateway.Config{
		Authority:  authority,
		Enrollment: manager,
		AdminToken: "test-admin-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	return authority, manager, server
}
