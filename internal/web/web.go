// Package web 提供墨清的网关 Web 界面与 API。
// 安全：仅飞牛统一网关管理员（X-Trim-Isadmin）可进，无应用账号/密码；
// 非网关请求一律 403 且不泄露任何数据。
package web

import (
	"context"
	_ "embed"
	"encoding/json"
	"log"
	"net/http"
	"strings"

	"github.com/steven754/InkClean/internal/clean"
)

//go:embed index.html
var indexHTML []byte

//go:embed icon.png
var iconPNG []byte

// Service 是 Web 层调用的清理服务。生产环境是 root helper 的客户端
// （Web 进程降权运行，自身无权动残留目录）；本地开发/测试可用
// LocalService 直连 Scanner。
type Service interface {
	Scan() (clean.ScanResult, error)
	Clean(paths []string, mode, actor string) (clean.Record, error)
	TrashList() ([]clean.TrashEntry, error)
	Restore(id, actor string) (clean.Record, error)
	EmptyTrash(actor string) (clean.Record, error)
	Records() ([]clean.Record, error)
}

// LocalService 把 clean.Scanner 适配成 Service（仅本地开发/测试）。
type LocalService struct{ Scanner *clean.Scanner }

func (l LocalService) Scan() (clean.ScanResult, error) { return l.Scanner.Scan(), nil }
func (l LocalService) Clean(paths []string, mode, actor string) (clean.Record, error) {
	return l.Scanner.Clean(paths, mode, actor)
}
func (l LocalService) TrashList() ([]clean.TrashEntry, error) { return l.Scanner.TrashList(), nil }
func (l LocalService) Restore(id, actor string) (clean.Record, error) {
	return l.Scanner.Restore(id, actor)
}
func (l LocalService) EmptyTrash(actor string) (clean.Record, error) {
	return l.Scanner.EmptyTrash(actor)
}
func (l LocalService) Records() ([]clean.Record, error) { return l.Scanner.Records(), nil }

type Handler struct {
	svc     Service
	version string
}

func New(svc Service, version string) *Handler {
	return &Handler{svc: svc, version: version}
}

type gatewayKey struct{}
type baseKey struct{}
type actorKey struct{}

func RecoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("警告：请求 %s %s panic 已恢复：%v", r.Method, r.URL.Path, rec)
				http.Error(w, "墨清内部错误（已记录日志，进程未退出），请刷新重试", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// GatewayMiddleware 标记请求来自飞牛统一网关 Unix socket 入口。
// 身份头只在这个入口可信；没有这个标记的请求一律拒绝。
func GatewayMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), gatewayKey{}, true)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func isGateway(r *http.Request) bool { return r.Context().Value(gatewayKey{}) == true }

func baseOf(r *http.Request) string {
	if v, ok := r.Context().Value(baseKey{}).(string); ok {
		return v
	}
	return ""
}

func actorOf(r *http.Request) string {
	if v, ok := r.Context().Value(actorKey{}).(string); ok {
		return v
	}
	return "unknown"
}

// actor 返回操作者标识；ok=false 表示拒绝进入（不泄露任何数据）。
func (h *Handler) actor(r *http.Request) (string, bool) {
	if isGateway(r) {
		isAdmin := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Trim-Isadmin")))
		if isAdmin == "true" || isAdmin == "1" {
			name := r.Header.Get("X-Trim-Username")
			if name == "" {
				return "飞牛管理员", true
			}
			return name + "（飞牛管理员）", true
		}
		log.Printf("网关请求被拒：X-Trim-Isadmin=%q X-Trim-Userid 存在=%v X-Trim-Username 存在=%v path=%s",
			isAdmin, r.Header.Get("X-Trim-Userid") != "", r.Header.Get("X-Trim-Username") != "", r.URL.Path)
		return "", false
	}
	return "", false
}

func (h *Handler) auth(fn http.HandlerFunc, base string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, ok := h.actor(r)
		if !ok {
			http.Error(w, "墨清仅限飞牛管理员账号使用：残留清理会动到其他应用的数据目录，普通用户不能进入。请用管理员账号登录飞牛后重试。", http.StatusForbidden)
			return
		}
		ctx := context.WithValue(r.Context(), baseKey{}, base)
		ctx = context.WithValue(ctx, actorKey{}, actor)
		fn(w, r.WithContext(ctx))
	}
}

func (h *Handler) Register(mux *http.ServeMux, prefix string) {
	base := strings.TrimSuffix(prefix, "/")
	reg := func(pattern string, fn http.HandlerFunc) {
		mux.HandleFunc(base+pattern, h.auth(fn, base))
	}
	reg("/", h.index)
	reg("/icon.png", h.icon)
	reg("/api/scan", h.apiScan)
	reg("/api/clean", h.apiClean)
	reg("/api/trash", h.apiTrash)
	reg("/api/trash/restore", h.apiTrashRestore)
	reg("/api/trash/empty", h.apiTrashEmpty)
	reg("/api/records", h.apiRecords)
	reg("/api/status", h.apiStatus)
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func (h *Handler) index(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != baseOf(r)+"/" && r.URL.Path != baseOf(r) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(indexHTML)
}

func (h *Handler) icon(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/png")
	_, _ = w.Write(iconPNG)
}

func (h *Handler) apiScan(w http.ResponseWriter, r *http.Request) {
	res, err := h.svc.Scan()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, res)
}

func (h *Handler) apiStatus(w http.ResponseWriter, r *http.Request) {
	res, err := h.svc.Scan()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, map[string]interface{}{
		"version":        h.version,
		"actor":          actorOf(r),
		"roots":          res.Roots,
		"basis":          res.Basis,
		"installedCount": res.InstalledCount,
		"needAuth":       res.NeedAuth,
	})
}

type cleanRequest struct {
	Paths []string `json:"paths"`
	Mode  string   `json:"mode"`
}

func (h *Handler) apiClean(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req cleanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "请求格式错误", http.StatusBadRequest)
		return
	}
	rec, err := h.svc.Clean(req.Paths, req.Mode, actorOf(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	log.Printf("清理完成：actor=%s mode=%s 项数=%d 总大小=%d", actorOf(r), req.Mode, len(rec.Items), rec.TotalSize)
	writeJSON(w, rec)
}

func (h *Handler) apiTrash(w http.ResponseWriter, r *http.Request) {
	list, err := h.svc.TrashList()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, list)
}

func (h *Handler) apiTrashRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "请求格式错误", http.StatusBadRequest)
		return
	}
	rec, err := h.svc.Restore(req.ID, actorOf(r))
	if err != nil {
		writeJSON(w, map[string]interface{}{"record": rec, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]interface{}{"record": rec})
}

func (h *Handler) apiTrashEmpty(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rec, err := h.svc.EmptyTrash(actorOf(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, rec)
}

func (h *Handler) apiRecords(w http.ResponseWriter, r *http.Request) {
	recs, err := h.svc.Records()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, recs)
}
