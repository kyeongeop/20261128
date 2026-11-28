package web

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"enterpriseidentity/internal/identity"
)

func webTestCertificate(t *testing.T, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "console-test-idp"},
		NotBefore:    notBefore.UTC(),
		NotAfter:     notAfter.UTC(),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create test certificate: %v", err)
	}
	sum := sha256.Sum256(der)
	return base64.StdEncoding.EncodeToString(der), hex.EncodeToString(sum[:])
}

func webTestMetadata(entityID string, validUntil time.Time, certificateBase64 ...string) string {
	var descriptors strings.Builder
	for _, encoded := range certificateBase64 {
		descriptors.WriteString(`
      <md:KeyDescriptor use="signing">
        <ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + encoded + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
      </md:KeyDescriptor>`)
	}
	return `<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
  xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
  entityID="` + entityID + `" validUntil="` + validUntil.UTC().Format(time.RFC3339) + `">
  <md:IDPSSODescriptor>
    ` + descriptors.String() + `
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/slo"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>`
}

func TestMetadataImportAndConsoleAPI(t *testing.T) {
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	store, err := identity.NewStore("", func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	handler := NewServerWithClock(store, func() time.Time { return now })
	encoded, fingerprint := webTestCertificate(t, now.Add(-time.Hour), now.Add(24*time.Hour))
	xmlData := webTestMetadata("https://console-idp.example.com", now.Add(72*time.Hour), encoded)

	request := httptest.NewRequest(http.MethodPost, "/api/v1/saml/metadata", strings.NewReader(xmlData))
	request.Header.Set("Content-Type", "application/xml")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("import status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	var result identity.ImportResult
	if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode import response: %v", err)
	}
	if !result.Created || result.Configuration.EntityID != "https://console-idp.example.com" {
		t.Fatalf("import result = %#v", result)
	}
	if result.Configuration.ImpactScope.Level != "none" || !result.Configuration.Enabled {
		t.Fatalf("impact = %#v", result.Configuration.ImpactScope)
	}

	listRequest := httptest.NewRequest(http.MethodGet, "/api/v1/saml/configurations", nil)
	listRecorder := httptest.NewRecorder()
	handler.ServeHTTP(listRecorder, listRequest)
	if listRecorder.Code != http.StatusOK {
		t.Fatalf("list status = %d, body = %s", listRecorder.Code, listRecorder.Body.String())
	}
	var listResponse struct {
		Configurations []identity.ConfigurationView `json:"configurations"`
	}
	if err := json.Unmarshal(listRecorder.Body.Bytes(), &listResponse); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	if len(listResponse.Configurations) != 1 || listResponse.Configurations[0].Status != "healthy" {
		t.Fatalf("list response = %#v", listResponse)
	}

	trustRequest := httptest.NewRequest(
		http.MethodGet,
		"/api/v1/saml/trust?entity_id=https%3A%2F%2Fconsole-idp.example.com&certificate_fingerprint="+fingerprint,
		nil,
	)
	trustRecorder := httptest.NewRecorder()
	handler.ServeHTTP(trustRecorder, trustRequest)
	if trustRecorder.Code != http.StatusOK {
		t.Fatalf("trust status = %d, body = %s", trustRecorder.Code, trustRecorder.Body.String())
	}
	var trustResponse struct {
		Accepted bool `json:"accepted"`
	}
	if err := json.Unmarshal(trustRecorder.Body.Bytes(), &trustResponse); err != nil {
		t.Fatalf("decode trust response: %v", err)
	}
	if !trustResponse.Accepted {
		t.Fatal("active certificate should be accepted")
	}
}

func TestCertificateExpiryIsVisibleThroughAPI(t *testing.T) {
	now := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	clock := now
	store, err := identity.NewStore("", func() time.Time { return clock })
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	handler := NewServerWithClock(store, func() time.Time { return clock })
	encoded, fingerprint := webTestCertificate(t, now.Add(-time.Hour), now.Add(time.Hour))
	xmlData := webTestMetadata("https://expiring-idp.example.com", now.Add(24*time.Hour), encoded)

	request := httptest.NewRequest(http.MethodPost, "/api/v1/saml/metadata", bytes.NewBufferString(xmlData))
	request.Header.Set("Content-Type", "application/xml")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("import status = %d, body = %s", recorder.Code, recorder.Body.String())
	}

	clock = now.Add(2 * time.Hour)
	listRecorder := httptest.NewRecorder()
	handler.ServeHTTP(listRecorder, httptest.NewRequest(http.MethodGet, "/api/v1/saml/configurations", nil))
	var response struct {
		Configurations []identity.ConfigurationView `json:"configurations"`
	}
	if err := json.Unmarshal(listRecorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	configuration := response.Configurations[0]
	if configuration.Enabled || configuration.Status != "unavailable" {
		t.Fatalf("expired configuration = %#v", configuration)
	}
	if configuration.ImpactScope.Level != "full" || len(configuration.ImpactScope.ExpiredCertificateIDs) != 1 {
		t.Fatalf("expired impact = %#v", configuration.ImpactScope)
	}

	trustRecorder := httptest.NewRecorder()
	handler.ServeHTTP(
		trustRecorder,
		httptest.NewRequest(
			http.MethodGet,
			"/api/v1/saml/trust?entity_id=https%3A%2F%2Fexpiring-idp.example.com&certificate_fingerprint="+fingerprint,
			nil,
		),
	)
	var trustResponse struct {
		Accepted bool `json:"accepted"`
	}
	if err := json.Unmarshal(trustRecorder.Body.Bytes(), &trustResponse); err != nil {
		t.Fatalf("decode trust response: %v", err)
	}
	if trustResponse.Accepted {
		t.Fatal("expired certificate must be rejected")
	}
}

func TestImportInputFormats(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	encoded, _ := webTestCertificate(t, now.Add(-time.Hour), now.Add(24*time.Hour))
	xmlData := webTestMetadata("https://formats-idp.example.com", now.Add(72*time.Hour), encoded)

	tests := []struct {
		name string
		body func(t *testing.T) ([]byte, string)
	}{
		{
			name: "json",
			body: func(t *testing.T) ([]byte, string) {
				payload, err := json.Marshal(map[string]string{"metadata": xmlData})
				if err != nil {
					t.Fatalf("marshal JSON import: %v", err)
				}
				return payload, "application/json"
			},
		},
		{
			name: "multipart file",
			body: func(t *testing.T) ([]byte, string) {
				var body bytes.Buffer
				writer := multipart.NewWriter(&body)
				part, err := writer.CreateFormFile("file", "metadata.xml")
				if err != nil {
					t.Fatalf("create multipart file: %v", err)
				}
				if _, err := part.Write([]byte(xmlData)); err != nil {
					t.Fatalf("write multipart file: %v", err)
				}
				if err := writer.Close(); err != nil {
					t.Fatalf("close multipart writer: %v", err)
				}
				return body.Bytes(), writer.FormDataContentType()
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store, err := identity.NewStore("", func() time.Time { return now })
			if err != nil {
				t.Fatalf("NewStore() error = %v", err)
			}
			handler := NewServerWithClock(store, func() time.Time { return now })
			body, contentType := test.body(t)
			request := httptest.NewRequest(http.MethodPost, "/api/v1/saml/metadata", bytes.NewReader(body))
			request.Header.Set("Content-Type", contentType)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusOK {
				t.Fatalf("import status = %d, body = %s", recorder.Code, recorder.Body.String())
			}
		})
	}
}

func TestConsoleAndInvalidImport(t *testing.T) {
	store, err := identity.NewStore("", time.Now)
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	handler := NewServer(store)

	consoleRecorder := httptest.NewRecorder()
	handler.ServeHTTP(consoleRecorder, httptest.NewRequest(http.MethodGet, "/console", nil))
	if consoleRecorder.Code != http.StatusOK {
		t.Fatalf("console status = %d", consoleRecorder.Code)
	}
	if !strings.Contains(consoleRecorder.Body.String(), "导入 SAML 元数据") {
		t.Fatal("console page does not contain the metadata import UI")
	}
	if consoleRecorder.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("console is missing security headers")
	}

	badRequest := httptest.NewRequest(http.MethodPost, "/api/v1/saml/metadata", strings.NewReader("<EntityDescriptor"))
	badRequest.Header.Set("Content-Type", "application/xml")
	badRecorder := httptest.NewRecorder()
	handler.ServeHTTP(badRecorder, badRequest)
	if badRecorder.Code != http.StatusBadRequest {
		t.Fatalf("invalid import status = %d, body = %s", badRecorder.Code, badRecorder.Body.String())
	}
}
