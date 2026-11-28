package config

import (
	"crypto/tls"
	"fmt"
	"strings"
)

func ParseTLSVersion(value string) (uint16, error) {
	v := strings.ToLower(strings.TrimSpace(value))
	v = strings.TrimPrefix(v, "tls")
	v = strings.TrimPrefix(v, "v")
	switch v {
	case "":
		return 0, nil
	case "1.0", "10":
		return tls.VersionTLS10, nil
	case "1.1", "11":
		return tls.VersionTLS11, nil
	case "1.2", "12":
		return tls.VersionTLS12, nil
	case "1.3", "13":
		return tls.VersionTLS13, nil
	default:
		return 0, fmt.Errorf("unsupported TLS version %q", value)
	}
}

func TLSVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func ClientTLSBounds(c *Client) (minVersion, maxVersion uint16, err error) {
	minVersion, err = ParseTLSVersion(c.MinTLSVersion)
	if err != nil {
		return 0, 0, err
	}
	maxVersion, err = ParseTLSVersion(c.MaxTLSVersion)
	if err != nil {
		return 0, 0, err
	}
	if minVersion == 0 {
		minVersion = tls.VersionTLS12
	}
	return minVersion, maxVersion, nil
}
