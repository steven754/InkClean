package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/steven754/InkClean/internal/clean"
)

func testHandler(t *testing.T) http.Handler {
	t.Helper()
	tmp := t.TempDir()
	orphan := filepath.Join(tmp, "vol1", "@appdata", "fn-orphan")
	if err := os.MkdirAll(orphan, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orphan, "data.db"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 静置超过活动保护窗口才是真残留（近期活动目录受在用保护）
	old := time.Now().Add(-30 * 24 * time.Hour)
	_ = os.Chtimes(filepath.Join(orphan, "data.db"), old, old)
	_ = os.Chtimes(orphan, old, old)
	scanner := clean.New(clean.Config{
		DataDir:       filepath.Join(tmp, "data"),
		VolGlob:       filepath.Join(tmp, "vol*"),
		InstalledDirs: []string{},
		ProcDir:       filepath.Join(tmp, "proc"),
		VarAppsDir:    filepath.Join(tmp, "var-apps-nonexistent"),
	})
	h := New(LocalService{Scanner: scanner}, "0.1.0")
	mux := http.NewServeMux()
	h.Register(mux, "/app/inkclean")
	return RecoverMiddleware(GatewayMiddleware(mux))
}

func req(h http.Handler, path string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", path, nil)
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func TestAdminCanAccess(t *testing.T) {
	h := testHandler(t)
	admin := map[string]string{"X-Trim-Isadmin": "true", "X-Trim-Username": "mary"}
	if rec := req(h, "/app/inkclean/", admin); rec.Code != 200 || !strings.Contains(rec.Body.String(), "墨清") {
		t.Fatalf("管理员应能打开界面，code=%d", rec.Code)
	}
	rec := req(h, "/app/inkclean/api/scan", admin)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "fn-orphan") {
		t.Fatalf("管理员应能扫描，code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestNonAdminForbiddenNoLeak(t *testing.T) {
	h := testHandler(t)
	for name, headers := range map[string]map[string]string{
		"非管理员": {"X-Trim-Isadmin": "false", "X-Trim-Username": "bob"},
		"无身份头": {},
		"伪造空值": {"X-Trim-Isadmin": ""},
	} {
		for _, path := range []string{"/app/inkclean/", "/app/inkclean/api/scan", "/app/inkclean/api/trash", "/app/inkclean/api/records"} {
			rec := req(h, path, headers)
			if rec.Code != 403 {
				t.Errorf("%s 访问 %s 应 403，得到 %d", name, path, rec.Code)
			}
			if strings.Contains(rec.Body.String(), "fn-orphan") || strings.Contains(rec.Body.String(), "@appdata") {
				t.Errorf("%s 访问 %s 泄露了数据：%s", name, path, rec.Body.String())
			}
		}
	}
}

func TestNoGatewayMarkerForbidden(t *testing.T) {
	// 没有网关标记时，即使带管理员头也拒绝（防直连伪造）。
	tmp := t.TempDir()
	scanner := clean.New(clean.Config{DataDir: filepath.Join(tmp, "data"), InstalledDirs: []string{}})
	h := New(LocalService{Scanner: scanner}, "0.1.0")
	mux := http.NewServeMux()
	h.Register(mux, "/app/inkclean")
	rec := req(mux, "/app/inkclean/api/scan", map[string]string{"X-Trim-Isadmin": "true"})
	if rec.Code != 403 {
		t.Fatalf("无网关标记应 403，得到 %d", rec.Code)
	}
}
