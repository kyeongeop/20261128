// 企业身份管理控制台：角色变更差异审批服务。
package main

import (
	"flag"
	"log"
	"net/http"

	"identityconsole/internal/identity"
	"identityconsole/internal/server"
)

func main() {
	fixture := flag.String("fixture", "testdata/roles.json", "本地角色/动作夹具路径")
	addr := flag.String("addr", ":8080", "监听地址")
	flag.Parse()

	store, err := identity.LoadFixture(*fixture)
	if err != nil {
		log.Fatalf("加载夹具失败: %v", err)
	}
	srv := server.New(store, identity.NewChangeService(store))
	log.Printf("身份管理控制台监听于 %s（夹具: %s）", *addr, *fixture)
	log.Fatal(http.ListenAndServe(*addr, srv))
}
