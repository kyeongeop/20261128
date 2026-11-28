// genfixtures creates the local-only TLS gateway fixtures: a root CA, an
// intermediate CA and several leaf certificate bundles spread across two
// directories. It also writes gateway.json describing the virtual hosts.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"
	"path/filepath"
	"time"

	"localtls/gateway/internal/config"
	"localtls/gateway/internal/testcert"
)

type fixtureSpec struct {
	dir       string
	domain    string
	notAfter  time.Time
	fullChain bool
}

func main() {
	outDir := flag.String("out", ".", "夹具输出目录（写入 certs/ 与 configs/）")
	rotate := flag.Bool("rotate", false, "重新签发 api.localtls.dev 证书，模拟文件被替换但网关尚未重载")
	flag.Parse()

	now := time.Now()
	ca, err := testcert.NewCA(now)
	if err != nil {
		log.Fatalf("创建本地 CA 失败: %v", err)
	}

	dirA := filepath.Join(*outDir, "certs", "sites-a")
	dirB := filepath.Join(*outDir, "certs", "sites-b")

	specs := []fixtureSpec{
		{dirA, "www.localtls.dev", now.Add(60 * 24 * time.Hour), true},
		{dirA, "api.localtls.dev", now.Add(20 * 24 * time.Hour), true},
		{dirB, "expired.localtls.dev", now.Add(-2 * 24 * time.Hour), true},
		{dirB, "brokenchain.localtls.dev", now.Add(90 * 24 * time.Hour), false},
	}

	hosts := make([]config.Host, 0, len(specs))
	for _, spec := range specs {
		leaf, err := ca.IssueLeaf([]string{spec.domain}, now.Add(-time.Hour),
			spec.notAfter, spec.fullChain)
		if err != nil {
			log.Fatalf("签发 %s 失败: %v", spec.domain, err)
		}
		certName := spec.domain + ".crt"
		keyName := spec.domain + ".key"
		if err := testcert.WritePair(spec.dir, certName, keyName, leaf.CertPEM, leaf.KeyPEM); err != nil {
			log.Fatalf("写入 %s 夹具失败: %v", spec.domain, err)
		}
		hosts = append(hosts, config.Host{
			Domain:   spec.domain,
			CertFile: filepath.Join(spec.dir, certName),
			KeyFile:  filepath.Join(spec.dir, keyName),
		})
	}

	// 一个存在于磁盘但未被任何虚拟主机引用的“孤立”证书，验证
	// “未被配置引用（unused）”状态。
	orphan, err := ca.IssueLeaf([]string{"orphan.localtls.dev"}, now.Add(-time.Hour),
		now.Add(45*24*time.Hour), true)
	if err != nil {
		log.Fatalf("签发孤立证书失败: %v", err)
	}
	if err := testcert.WritePair(dirB, "orphan.localtls.dev.crt",
		"orphan.localtls.dev.key", orphan.CertPEM, orphan.KeyPEM); err != nil {
		log.Fatalf("写入孤立夹具失败: %v", err)
	}

	if *rotate {
		// 重新签发 api.localtls.dev：文件内容变化但运行中的网关仍持有
		// 旧证书，库存页应显示 stale-not-reloaded。
		rotated, err := ca.IssueLeaf([]string{"api.localtls.dev"}, now.Add(-time.Hour),
			now.Add(365*24*time.Hour), true)
		if err != nil {
			log.Fatalf("轮换 api 证书失败: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dirA, "api.localtls.dev.crt"),
			rotated.CertPEM, 0o644); err != nil {
			log.Fatalf("替换 api 证书失败: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dirA, "api.localtls.dev.key"),
			rotated.KeyPEM, 0o600); err != nil {
			log.Fatalf("替换 api 私钥失败: %v", err)
		}
		log.Printf("已替换 api.localtls.dev 证书（未重载，库存页应显示不一致）")
	}

	cfg := config.Config{
		BaseDir: *outDir,
		Listen:  ":8443",
		CertRoots: []string{filepath.Join(*outDir, "certs", "sites-a"),
			filepath.Join(*outDir, "certs", "sites-b")},
		Hosts: hosts,
	}
	configBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		log.Fatalf("序列化配置失败: %v", err)
	}
	configDir := filepath.Join(*outDir, "configs")
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		log.Fatalf("创建配置目录失败: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "gateway.json"), configBytes, 0o644); err != nil {
		log.Fatalf("写入配置失败: %v", err)
	}
	log.Printf("夹具生成完成: %s, %s", dirA, dirB)
}
