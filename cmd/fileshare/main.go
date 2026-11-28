package main

import (
	"flag"
	"log"
	"net/http"

	"fileshare/internal/httpapi"
	"fileshare/internal/timeline"
	"fileshare/web"
)

func main() {
	addr := flag.String("addr", ":8080", "HTTP listen address")
	dataPath := flag.String("data", "data/timeline.json", "JSON store path")
	flag.Parse()

	store, err := timeline.NewStore(*dataPath)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	server := &httpapi.Server{
		Store:      store,
		DetailPage: web.DetailHTML,
		IndexPage:  web.IndexHTML,
	}
	log.Printf("文件访问时间线服务启动：http://localhost%s （数据文件 %s）", *addr, *dataPath)
	if err := http.ListenAndServe(*addr, server.NewMux()); err != nil {
		log.Fatal(err)
	}
}
