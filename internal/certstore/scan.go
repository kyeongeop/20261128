package certstore

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// certExtensions are the file extensions treated as certificate bundles.
var certExtensions = map[string]bool{
	".pem": true,
	".crt": true,
	".cer": true,
}

// DiscoveredCert is a certificate bundle found on disk.
type DiscoveredCert struct {
	CertPath      string
	KeyPath       string
	Leaf          *x509.Certificate
	Chain         []*x509.Certificate
	ChainStatus   ChainStatus
	ChainMessages []string
	ParseError    string
}

// Scanner walks gateway certificate directories and parses every certificate
// bundle it finds. It only reads the local filesystem; it does not perform
// network calls.
type Scanner struct {
	// Roots are the directories that hold gateway certificate files. They
	// are walked recursively so certificates spread across multiple
	// directories are covered by a single inventory scan.
	Roots []string
}

// Scan discovers and parses every certificate bundle under Roots.
func (s *Scanner) Scan() ([]DiscoveredCert, error) {
	var found []DiscoveredCert
	var errs []string
	seen := map[string]bool{}

	for _, root := range s.Roots {
		walkErr := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				errs = append(errs, path+": "+err.Error())
				return nil
			}
			if d.IsDir() || !certExtensions[strings.ToLower(filepath.Ext(path))] {
				return nil
			}
			abs, absErr := filepath.Abs(path)
			if absErr != nil {
				abs = path
			}
			if seen[abs] {
				return nil
			}
			seen[abs] = true
			found = append(found, parseBundle(abs, inferKeyPath(abs)))
			return nil
		})
		if walkErr != nil {
			errs = append(errs, root+": "+walkErr.Error())
		}
	}

	var joined error
	if len(errs) > 0 {
		joined = errors.New(strings.Join(errs, "; "))
	}
	return found, joined
}

// inferKeyPath looks for the conventional private-key siblings of a
// certificate bundle: privkey.pem, <bundle-name>.key or <bundle-name>.pem
// with a .key extension.
func inferKeyPath(certPath string) string {
	dir := filepath.Dir(certPath)
	base := filepath.Base(certPath)
	stem := strings.TrimSuffix(base, filepath.Ext(base))

	candidates := []string{
		filepath.Join(dir, "privkey.pem"),
		filepath.Join(dir, stem+".key"),
	}
	if base != "fullchain.pem" && base != "cert.pem" {
		candidates = append(candidates, filepath.Join(dir, stem+".pem.key"))
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return candidates[0]
}

// parseBundle parses a PEM certificate bundle and evaluates chain integrity.
func parseBundle(certPath, keyPath string) DiscoveredCert {
	d := DiscoveredCert{CertPath: certPath, KeyPath: keyPath, ChainStatus: ChainComplete}

	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		d.ChainStatus = ChainUnparsable
		d.ParseError = "读取证书文件失败: " + err.Error()
		return d
	}
	chain, err := parseCertificates(pemBytes)
	if err != nil {
		d.ChainStatus = ChainUnparsable
		d.ParseError = err.Error()
		return d
	}
	d.Chain = chain
	d.Leaf = chain[0]

	d.ChainMessages, d.ChainStatus = evaluateChain(chain)
	d.ChainMessages = append(d.ChainMessages, evaluateKey(pemBytes, keyPath)...)
	if len(d.ChainMessages) > 0 && d.ChainStatus == ChainComplete {
		d.ChainStatus = ChainIncomplete
	}
	return d
}

// evaluateChain verifies that the bundle contains a leaf, a path of
// intermediates and (optionally) a self-signed root, and that every
// signature links to the next certificate. All checks are local: no network
// fetch of missing intermediates is performed.
func evaluateChain(chain []*x509.Certificate) ([]string, ChainStatus) {
	var messages []string

	if len(chain) == 1 {
		if chain[0].Subject.String() == chain[0].Issuer.String() && chain[0].CheckSignatureFrom(chain[0]) == nil {
			return nil, ChainComplete
		}
		messages = append(messages, "链不完整: 仅包含叶子证书，缺少中间证书和根证书")
		return messages, ChainIncomplete
	}

	for index := 0; index < len(chain)-1; index++ {
		if signErr := chain[index].CheckSignatureFrom(chain[index+1]); signErr != nil {
			messages = append(messages, "链断裂: 证书["+chain[index].Subject.CommonName+
				"] 无法由下一级证书["+chain[index+1].Subject.CommonName+"]验证: "+signErr.Error())
		}
	}

	last := chain[len(chain)-1]
	if last.Subject.String() != last.Issuer.String() || last.CheckSignatureFrom(last) != nil {
		messages = append(messages, "链不完整: 末端证书["+last.Subject.CommonName+"]不是自签根证书")
	}

	roots := x509.NewCertPool()
	roots.AddCert(last)
	intermediates := x509.NewCertPool()
	for _, cert := range chain[1 : len(chain)-1] {
		intermediates.AddCert(cert)
	}
	leaf := chain[0]
	verifyAt, hasValidWindow := chainValidityWindow(chain)
	now := time.Now()
	leafInValidityPeriod := !now.Before(leaf.NotBefore) && !now.After(leaf.NotAfter)
	dnsName := ""
	if len(leaf.DNSNames) > 0 {
		dnsName = leaf.DNSNames[0]
	} else {
		dnsName = leaf.Subject.CommonName
	}
	// 仅当叶子在真实时间处于有效期内、且链上证书存在共同有效窗口时，
	// 才做完整的 x509.Verify。叶子过期/未生效时只做结构签名检查，
	// 到期状态由库存页独立呈现，避免把“已过期”误报成“链不完整”。
	if hasValidWindow && leafInValidityPeriod {
		opts := x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			DNSName:       dnsName,
			// 在链上所有证书共同有效的窗口内做结构验证：链完整性与到期
			// 状态是两个独立维度，过期/未生效的叶子不应被误判为“链不完整”。
			CurrentTime: verifyAt,
		}
		if _, verifyErr := leaf.Verify(opts); verifyErr != nil {
			messages = append(messages, "本地链验证失败: "+verifyErr.Error())
		}
	}
	// 无共同有效窗口时（典型：叶子已过期）不再做 Verify，结构正确性已由
	// 上面的逐段签名检查保证，到期状态由库存页单独展示。

	if len(messages) > 0 {
		return messages, ChainIncomplete
	}
	return nil, ChainComplete
}

// chainValidityWindow returns a point in time at which every certificate in
// the chain is valid, so x509.Verify checks the chain structure rather than
// the leaf's expiry. The boolean is false when the certificates have no
// overlapping validity window (for example an expired leaf).
func chainValidityWindow(chain []*x509.Certificate) (time.Time, bool) {
	latestNotBefore := chain[0].NotBefore
	earliestNotAfter := chain[0].NotAfter
	for _, cert := range chain[1:] {
		if cert.NotBefore.After(latestNotBefore) {
			latestNotBefore = cert.NotBefore
		}
		if cert.NotAfter.Before(earliestNotAfter) {
			earliestNotAfter = cert.NotAfter
		}
	}
	if latestNotBefore.Before(earliestNotAfter) {
		return latestNotBefore.Add(time.Second), true
	}
	return latestNotBefore, false
}

// evaluateKey checks that the private key exists, parses and matches the
// leaf certificate via crypto/tls key-pair loading.
func evaluateKey(certPEM []byte, keyPath string) []string {
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return []string{"私钥不可读: " + keyPath + ": " + err.Error()}
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return []string{"证书与私钥不匹配或私钥无效: " + err.Error()}
	}
	return nil
}
