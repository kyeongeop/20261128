package main

import (
	"errors"
	"flag"
	"log"
	"net/http"

	"localtls/gateway/internal/config"
	"localtls/gateway/internal/gateway"
)

func main() {
	configPath := flag.String("config", "configs/gateway.json", "网关 JSON 配置文件路径")
	adminAddr := flag.String("admin", "127.0.0.1:8080", "证书库存管理 HTTP 监听地址")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}

	gw, err := gateway.New(cfg, nil)
	if err != nil {
		log.Fatalf("网关初始化失败（请先生成夹具并检查证书路径）: %v", err)
	}

	listener, err := gw.Listen()
	if err != nil {
		log.Fatalf("TLS 监听启动失败: %v", err)
	}
	log.Printf("TLS 网关监听 %s", listener.Addr())

	adminServer := &http.Server{
		Addr:    *adminAddr,
		Handler: gw.Handler(),
	}
	go func() {
		log.Printf("证书库存页: http://%s/certificates/", *adminAddr)
		if serveErr := adminServer.ListenAndServe(); serveErr != nil &&
			!errors.Is(serveErr, http.ErrServerClosed) {
			log.Fatalf("库存管理服务失败: %v", serveErr)
		}
	}()

	for {
		_, acceptErr := listener.Accept()
		if acceptErr != nil {
			log.Printf("接受连接失败: %v", acceptErr)
			continue
		}
		// tls.Listener 在连接首次读写时按 SNI 完成 TLS 握手；
		// 本仓库聚焦证书库存，不承载业务 HTTP 处理。
	}
}
