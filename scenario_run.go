package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

const scenarioTimeout = 10 * time.Second

type serverHandshake struct {
	state tls.ConnectionState
	err   error
}

// RunScenario verifies one domain/client pair against a live local TCP socket.
func RunScenario(ctx context.Context, gateway *Gateway, scenario Scenario) (ScenarioResult, error) {
	if gateway == nil {
		return ScenarioResult{}, fmt.Errorf("nil gateway")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, scenarioTimeout)
		defer cancel()
	}
	deadline := time.Now().Add(scenarioTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return ScenarioResult{}, fmt.Errorf("listen: %w", err)
	}
	defer listener.Close()

	serverCh := make(chan serverHandshake, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverCh <- serverHandshake{err: acceptErr}
			return
		}
		defer connection.Close()
		_ = connection.SetDeadline(deadline)
		state, handshakeErr := gateway.Handshake(ctx, connection)
		serverCh <- serverHandshake{state: state, err: handshakeErr}
	}()

	rawConnection, err := (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
	if err != nil {
		return ScenarioResult{}, fmt.Errorf("dial local gateway: %w", err)
	}
	defer rawConnection.Close()
	_ = rawConnection.SetDeadline(deadline)

	clientConnection := tls.Client(rawConnection, scenario.Profile.TLSConfig(scenario.Domain))
	clientErr := clientConnection.HandshakeContext(ctx)
	clientState := clientConnection.ConnectionState()
	_ = clientConnection.Close()

	var server serverHandshake
	select {
	case server = <-serverCh:
	case <-ctx.Done():
		return ScenarioResult{}, ctx.Err()
	case <-time.After(scenarioTimeout):
		return ScenarioResult{}, fmt.Errorf("timed out waiting for local gateway handshake")
	}

	result := ScenarioResult{
		Scenario:         scenario.Name,
		Domain:           scenario.Domain,
		Expected:         scenario.Expected,
		ExpectedVersion:  scenario.ExpectedVersion,
		ExpectedCipher:   scenario.ExpectedCipher,
		ExpectedCertType: scenario.ExpectedCertType,
		ClientError:      errorText(clientErr),
		ServerError:      errorText(server.err),
	}
	classifyScenarioResult(gateway, scenario, clientErr, clientState, server, &result)
	return result, nil
}

// RunScenarios runs every scenario and reports expectation mismatches.
func RunScenarios(ctx context.Context, gateway *Gateway, scenarios []Scenario) ([]ScenarioResult, error) {
	results := make([]ScenarioResult, 0, len(scenarios))
	failures := make([]string, 0)
	for _, scenario := range scenarios {
		result, err := RunScenario(ctx, gateway, scenario)
		if err != nil {
			return results, fmt.Errorf("scenario %s: %w", scenario.Name, err)
		}
		results = append(results, result)
		if !result.Pass() {
			failures = append(failures, describeMismatch(scenario, result))
		}
	}
	if len(failures) > 0 {
		return results, fmt.Errorf("scenario verification failed: %s", strings.Join(failures, "; "))
	}
	return results, nil
}

func classifyScenarioResult(
	gateway *Gateway,
	scenario Scenario,
	clientErr error,
	clientState tls.ConnectionState,
	server serverHandshake,
	result *ScenarioResult,
) {
	if outcome, ok := OutcomeFromError(server.err); ok {
		result.Outcome = outcome
		result.Reason = reasonFromError(server.err)
		return
	}
	if clientErr != nil {
		if ClassifyClientError(clientErr, "") == OutcomeCertificateError {
			result.Outcome = OutcomeCertificateError
			result.Reason = clientErr.Error()
			return
		}
	}
	if clientErr != nil {
		result.Outcome = ClassifyClientError(clientErr, fallbackOutcome(gateway, scenario))
		result.Reason = clientErr.Error()
		return
	}
	if server.err != nil {
		result.Outcome = ClassifyClientError(server.err, fallbackOutcome(gateway, scenario))
		result.Reason = server.err.Error()
		return
	}

	result.Version = server.state.Version
	result.CipherSuite = server.state.CipherSuite
	result.CertificateType = certificateTypeFromState(clientState)
	if outcome, reason := validateNegotiated(gateway, scenario.Domain, server.state, result.CertificateType); outcome != OutcomeAllowed {
		result.Outcome = outcome
		result.Reason = reason
		return
	}
	result.Outcome = OutcomeAllowed
	result.Reason = fmt.Sprintf("negotiated %s / %s / %s",
		VersionName(result.Version), CipherSuiteName(result.CipherSuite), result.CertificateType)
}

func fallbackOutcome(gateway *Gateway, scenario Scenario) Outcome {
	decision := gateway.matrix.Evaluate(
		scenario.Domain,
		scenario.Profile.Capabilities(),
		gateway.minVersion,
		gateway.maxVersion,
	)
	if decision.Outcome == OutcomeAllowed {
		return OutcomePolicyRejected
	}
	return decision.Outcome
}

func validateNegotiated(gateway *Gateway, domain string, state tls.ConnectionState, certType CertificateType) (Outcome, string) {
	policy, ok := gateway.matrix.Lookup(domain)
	if !ok {
		return OutcomePolicyRejected, "negotiated SNI is absent from the policy matrix"
	}
	minVersion, maxVersion := policy.EffectiveVersions()
	if state.Version < minVersion || state.Version > maxVersion {
		return OutcomePolicyRejected,
			fmt.Sprintf("negotiated TLS %s outside policy %s-%s",
				VersionName(state.Version), VersionName(minVersion), VersionName(maxVersion))
	}
	if !containsSuite(policy.EffectiveCipherSuites(), state.CipherSuite) {
		return OutcomePolicyRejected,
			fmt.Sprintf("negotiated cipher %s is outside the domain allowlist", CipherSuiteName(state.CipherSuite))
	}
	if len(policy.CertificateTypes) > 0 && certType != "" && !containsCertType(policy.CertificateTypes, certType) {
		return OutcomePolicyRejected,
			fmt.Sprintf("negotiated certificate type %s is outside the domain allowlist", certType)
	}
	return OutcomeAllowed, ""
}

func certificateTypeFromState(state tls.ConnectionState) CertificateType {
	if len(state.PeerCertificates) == 0 {
		return ""
	}
	certType, err := CertificateTypeForPublicKey(state.PeerCertificates[0].PublicKey)
	if err != nil {
		return ""
	}
	return certType
}

func containsSuite(suites []uint16, want uint16) bool {
	for _, suite := range suites {
		if suite == want {
			return true
		}
	}
	return false
}

func containsCertType(types []CertificateType, want CertificateType) bool {
	for _, certType := range types {
		if certType == want {
			return true
		}
	}
	return false
}

func reasonFromError(err error) string {
	var compatibilityErr *CompatibilityError
	if errors.As(err, &compatibilityErr) && compatibilityErr.Reason != "" {
		return compatibilityErr.Reason
	}
	if err == nil {
		return ""
	}
	return err.Error()
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func describeMismatch(scenario Scenario, result ScenarioResult) string {
	return fmt.Sprintf("%s: got %s, want %s (%s)",
		scenario.Name, result.Outcome, scenario.Expected, result.Reason)
}
