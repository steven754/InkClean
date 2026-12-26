// shotserver 仅供本地截图/调试：把网关界面挂到 127.0.0.1 并注入管理员头。
// 不进 FPK 包；正式二进制只走统一网关 Unix socket。
package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/steven754/InkClean/internal/clean"
	"github.com/steven754/InkClean/internal/web"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:18099", "listen address")
	data := flag.String("data", "", "data dir")
	volGlob := flag.String("vol-glob", "", "volume glob, e.g. /tmp/inkclean-shot/vol*")
	installed := flag.String("installed", "", "installed-apps dir (comma separated)")
	locked := flag.String("locked", "", "comma separated dir names to simulate no-permission")
	flag.Parse()

	lockedSet := map[string]bool{}
	for _, n := range strings.Split(*locked, ",") {
		if n != "" {
			lockedSet[n] = true
		}
	}
	cfg := clean.Config{
		DataDir:  *data,
		SelfName: "inkclean",
		VolGlob:  *volGlob,
		ReadDirFn: func(p string) ([]os.DirEntry, error) {
			if lockedSet[filepath.Base(p)] {
				return nil, &os.PathError{Op: "open", Path: p, Err: os.ErrPermission}
			}
			return os.ReadDir(p)
		},
	}
	if *installed != "" {
		cfg.InstalledDirs = strings.Split(*installed, ",")
	}
	h := web.New(web.LocalService{Scanner: clean.New(cfg)}, "0.2.0")
	mux := http.NewServeMux()
	h.Register(mux, "")
	inject := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Trim-Isadmin", "true")
		r.Header.Set("X-Trim-Username", "mary")
		mux.ServeHTTP(w, r)
	})
	log.Printf("shotserver on http://%s", *addr)
	log.Fatal(http.ListenAndServe(*addr, web.RecoverMiddleware(web.GatewayMiddleware(inject))))
}
