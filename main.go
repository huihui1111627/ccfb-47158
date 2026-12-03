package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
)

func main() {
	selftest := flag.Bool("selftest", false, "运行随机对照自测后退出")
	seed := flag.Int64("seed", 47158, "自测随机种子")
	ops := flag.Int("ops", 800, "自测随机操作数")
	addr := flag.String("addr", ":8080", "服务监听地址")
	flag.Parse()

	if *selftest {
		for _, s := range []int64{*seed, 1, 2, 3} {
			if err := runSelftest(s, *ops); err != nil {
				fmt.Fprintf(os.Stderr, "自测失败: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("自测通过: seed=%d ops=%d\n", s, *ops)
		}
		return
	}

	st := NewStore()
	srv := NewServer(st)
	if err := seedDemo(srv); err != nil {
		log.Fatalf("填充演示数据失败: %v", err)
	}
	log.Printf("镜像仓库服务已启动: http://localhost%s (网页见 /, API 见 /api/...)", *addr)
	log.Fatal(http.ListenAndServe(*addr, srv))
}
