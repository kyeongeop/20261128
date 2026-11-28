package enrollclient

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"local-tls-gateway/internal/registration"
)

// APIError describes a non-success response from the enrollment API.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("enrollment API returned %d (%s): %s", e.StatusCode, e.Code, e.Message)
}

// Client performs the invitation, challenge, and registration exchange.
type Client struct {
	baseURL string
	http    *http.Client
}

// New creates a client. httpClient may be nil, in which case a client with a
// 30-second timeout is used.
func New(baseURL string, httpClient *http.Client) (*Client, error) {
	baseURL = strings.TrimRight(baseURL, "/")
	if baseURL == "" {
		return nil, errors.New("gateway URL is required")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{baseURL: baseURL, http: httpClient}, nil
}

// Enroll requests a challenge, proves possession of signer's private key, and
// returns the service-scoped certificate.
func (c *Client) Enroll(ctx context.Context, token string, signer crypto.Signer) (registration.CertificateBundle, error) {
	if token == "" {
		return registration.CertificateBundle{}, errors.New("invitation token is required")
	}
	if signer == nil {
		return registration.CertificateBundle{}, errors.New("private key is required")
	}

	var challenge registration.Challenge
	if err := c.post(ctx, "/v1/registrations/challenge", map[string]string{"token": token}, &challenge); err != nil {
		return registration.CertificateBundle{}, err
	}
	csr, err := registration.CreateCSR(signer)
	if err != nil {
		return registration.CertificateBundle{}, err
	}
	signature, err := registration.SignChallenge(signer, challenge)
	if err != nil {
		return registration.CertificateBundle{}, err
	}

	var response struct {
		Certificate   string    `json:"certificate"`
		CACertificate string    `json:"ca_certificate"`
		Service       string    `json:"service"`
		Purpose       string    `json:"purpose"`
		NotBefore     time.Time `json:"not_before"`
		NotAfter      time.Time `json:"not_after"`
	}
	request := map[string]any{
		"token":        token,
		"challenge_id": challenge.ID,
		"csr":          csr,
		"signature":    signature,
	}
	if err := c.post(ctx, "/v1/registrations", request, &response); err != nil {
		return registration.CertificateBundle{}, err
	}
	return registration.CertificateBundle{
		CertificatePEM: []byte(response.Certificate),
		CAPEM:          []byte(response.CACertificate),
		Service:        response.Service,
		Purpose:        response.Purpose,
		NotBefore:      response.NotBefore,
		NotAfter:       response.NotAfter,
	}, nil
}

func (c *Client) post(ctx context.Context, path string, requestBody, responseBody any) error {
	encoded, err := json.Marshal(requestBody)
	if err != nil {
		return fmt.Errorf("encode request: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(encoded))
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(request)
	if err != nil {
		return fmt.Errorf("call enrollment API: %w", err)
	}
	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read enrollment response: %w", err)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		apiError := &APIError{StatusCode: response.StatusCode}
		var payload struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal(body, &payload) == nil {
			apiError.Code = payload.Error
			apiError.Message = payload.Message
		}
		if apiError.Code == "" {
			apiError.Message = strings.TrimSpace(string(body))
		}
		return apiError
	}
	if err := json.Unmarshal(body, responseBody); err != nil {
		return fmt.Errorf("decode enrollment response: %w", err)
	}
	return nil
}
