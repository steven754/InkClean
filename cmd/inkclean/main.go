// 墨清 InkClean：卸载残留清理。0.2.0 起为 root helper + Web 降权双进程：
//
//   - `inkclean helper`：以 root 运行，只接受固定枚举操作（扫描/清理/
//     回收站/恢复/清空/记录），只走本地 Unix socket 并校验调用方 uid，
//     不监听任何网络端口。残留目录的路径白名单校验在 helper 内完成。
//   - `inkclean`（Web）：启动时若为 root 先降权到包用户（INK_DROP_UID），
//     只绑飞牛统一网关 Unix socket（信任身份头，仅管理员），经 helper
//     socket 调用清理操作，自身无权直接动残留目录。不监听 TCP、无密码。
//
// 为什么需要 root helper：飞牛授权目录选择器不允许授权 @appdata/@appshare
// 系统目录（真机验证为灰色不可选），非 root 包用户无法访问卸载残留。
//
// 启动原则：任何外部依赖失败都不许进程退出；socket 创建失败后台重试。
package main

import (
	"log"
	"net"
	"net/http"
	"os"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/steven754/InkClean/internal/clean"
	"github.com/steven754/InkClean/internal/helper"
	"github.com/steven754/InkClean/internal/web"
)

const version = "0.2.1"

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) > 1 && os.Args[1] == "helper" {
		runHelper()
		return
	}
	runWeb()
}

func scannerConfig(dataDir string) clean.Config {
	return clean.Config{
		DataDir:        dataDir,
		SelfName:       "inkclean",
		AppDest:        os.Getenv("INK_APPDEST"),
		ExtraProtected: []string{os.Getenv("INK_PKGVAR")},
	}
}

func runHelper() {
	dataDir := envOr("INK_DATA", "./data")
	socketPath := envOr("INK_HELPER_SOCKET", "./helper.sock")
	allowedUID := -1
	if v := os.Getenv("INK_WEB_UID"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			allowedUID = n
		}
	}
	log.Printf("墨清 InkClean %s helper 启动：uid=%d 数据目录=%s socket=%s 允许调用 uid=%d",
		version, os.Getuid(), dataDir, socketPath, allowedUID)
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		log.Printf("警告：数据目录 %s 创建失败：%v", dataDir, err)
	}
	srv := &helper.Server{
		Scanner:    clean.New(scannerConfig(dataDir)),
		SocketPath: socketPath,
		AllowedUID: allowedUID,
	}
	for {
		if err := srv.Serve(); err != nil {
			log.Printf("警告：helper socket 服务中断：%v（5 秒后重试）", err)
			time.Sleep(5 * time.Second)
		}
	}
}

func runWeb() {
	dataDir := envOr("INK_DATA", "./data")
	socketPath := os.Getenv("INK_SOCKET")
	helperSocket := os.Getenv("INK_HELPER_SOCKET")

	dropPrivileges()

	var svc web.Service
	if helperSocket != "" {
		svc = &helper.Client{SocketPath: helperSocket}
		log.Printf("墨清 InkClean %s Web 启动：uid=%d（降权后），经 helper socket %s 调用清理操作",
			version, os.Getuid(), helperSocket)
	} else {
		// 本地开发/截图：无 helper 时直连 Scanner。
		svc = web.LocalService{Scanner: clean.New(scannerConfig(dataDir))}
		log.Printf("墨清 InkClean %s Web 启动（本地模式，无 helper）：uid=%d", version, os.Getuid())
	}
	diagnoseGroups()
	h := web.New(svc, version)

	if socketPath != "" {
		mux := http.NewServeMux()
		h.Register(mux, "/app/inkclean")
		go serveUnixWithRetry(socketPath, web.RecoverMiddleware(web.GatewayMiddleware(mux)))
	} else {
		log.Printf("警告：未设置 INK_SOCKET，统一网关入口未启用，应用将无法打开（检查 cmd/main 环境变量）")
	}
	select {}
}

// dropPrivileges 把 Web 进程从 root 降到包用户。cmd/main 以 root 启动本
// 进程并注入 INK_DROP_UID/INK_DROP_GID（取自应用数据目录属主）。
func dropPrivileges() {
	if os.Getuid() != 0 {
		return
	}
	uidStr, gidStr := os.Getenv("INK_DROP_UID"), os.Getenv("INK_DROP_GID")
	uid, err1 := strconv.Atoi(uidStr)
	gid, err2 := strconv.Atoi(gidStr)
	if err1 != nil || err2 != nil || uid <= 0 {
		log.Printf("警告：未注入有效的降权 uid/gid（%q/%q），Web 进程仍以 root 运行，请检查 cmd/main", uidStr, gidStr)
		return
	}
	if err := syscall.Setgroups([]int{}); err != nil {
		log.Printf("警告：降权 Setgroups 失败：%v", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		log.Printf("警告：降权 Setgid(%d) 失败：%v", gid, err)
		return
	}
	if err := syscall.Setuid(uid); err != nil {
		log.Printf("警告：降权 Setuid(%d) 失败：%v", uid, err)
		return
	}
	log.Printf("Web 进程已降权：uid=%d gid=%d", os.Getuid(), os.Getgid())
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

func diagnoseGroups() {
	groups, _ := os.Getgroups()
	names := make([]string, 0, len(groups))
	for _, g := range groups {
		if grp, err := user.LookupGroupId(strconv.Itoa(g)); err == nil {
			names = append(names, grp.Name+"("+strconv.Itoa(g)+")")
		} else {
			names = append(names, strconv.Itoa(g))
		}
	}
	log.Printf("Web 进程组：[%s]", strings.Join(names, " "))
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
