// 墨清 InkClean：卸载残留清理。原生应用只走飞牛统一网关 Unix Socket
// （信任身份头，仅管理员可进），不监听任何 TCP 端口，无应用账号/密码。
//
// 启动原则：任何外部依赖失败都不许进程退出；网关 socket 创建失败后台重试。
package main

import (
	"log"
	"net"
	"net/http"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/steven754/InkClean/internal/clean"
	"github.com/steven754/InkClean/internal/web"
)

const version = "0.1.0"

func main() {
	log.SetFlags(log.LstdFlags)
	dataDir := envOr("INK_DATA", "./data")
	socketPath := os.Getenv("INK_SOCKET")
	authorized := clean.ParseAuthorized(os.Getenv("TRIM_DATA_ACCESSIBLE_PATHS"))

	diagnose(dataDir, authorized)

	scanner := clean.New(clean.Config{
		DataDir:        dataDir,
		SelfName:       "inkclean",
		Authorized:     authorized,
		AppDest:        os.Getenv("INK_APPDEST"),
		ExtraProtected: []string{os.Getenv("INK_PKGVAR")},
	})
	h := web.New(scanner, version)

	if socketPath != "" {
		mux := http.NewServeMux()
		h.Register(mux, "/app/inkclean")
		go serveUnixWithRetry(socketPath, web.RecoverMiddleware(web.GatewayMiddleware(mux)))
	} else {
		log.Printf("警告：未设置 INK_SOCKET，统一网关入口未启用，应用将无法打开（检查 cmd/main 环境变量）")
	}
	select {}
}

func serveUnixWithRetry(socketPath string, handler http.Handler) {
	for {
		_ = os.Remove(socketPath)
		ln, err := net.Listen("unix", socketPath)
		if err != nil {
			log.Printf("警告：飞牛统一网关 Unix Socket %s 创建失败：%v（5 秒后重试）", socketPath, err)
			time.Sleep(5 * time.Second)
			continue
		}
		_ = os.Chmod(socketPath, 0o666)
		log.Printf("飞牛统一网关入口：Unix Socket %s，前缀 /app/inkclean", socketPath)
		if err := http.Serve(ln, handler); err != nil {
			log.Printf("警告：网关服务中断：%v（5 秒后重新监听）", err)
			time.Sleep(5 * time.Second)
		}
	}
}

func diagnose(dataDir string, authorized []string) {
	uid, gid := os.Getuid(), os.Getgid()
	groups, _ := os.Getgroups()
	names := make([]string, 0, len(groups))
	for _, g := range groups {
		if grp, err := user.LookupGroupId(strconv.Itoa(g)); err == nil {
			names = append(names, grp.Name+"("+strconv.Itoa(g)+")")
		} else {
			names = append(names, strconv.Itoa(g))
		}
	}
	log.Printf("墨清 InkClean %s 启动诊断：uid=%d gid=%d 附加组=[%s] 数据目录=%s 授权目录=%v",
		version, uid, gid, strings.Join(names, " "), dataDir, authorized)
	if len(authorized) == 0 {
		log.Printf("提示：TRIM_DATA_ACCESSIBLE_PATHS 为空，尚未授权目录；将探测各卷 @appdata/@appshare，无权限时界面会给出授权步骤")
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		log.Printf("警告：数据目录 %s 创建失败：%v（回收站/记录将不可用）", dataDir, err)
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
