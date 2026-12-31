package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/steven754/InkClean/internal/clean"
)

func testServer(t *testing.T, allowedUID int) (*Client, string) {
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
	sock := filepath.Join(tmp, "helper.sock")
	srv := &Server{Scanner: scanner, SocketPath: sock, AllowedUID: allowedUID}
	go func() { _ = srv.Serve() }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("helper socket 未创建")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return &Client{SocketPath: sock}, tmp
}

func TestHelperScanCleanRestore(t *testing.T) {
	client, tmp := testServer(t, os.Getuid())
	res, err := client.Scan()
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != 1 {
		t.Fatalf("应扫到 1 项残留，得到 %d", len(res.Items))
	}
	orphan := filepath.Join(tmp, "vol1", "@appdata", "fn-orphan")
	rec, err := client.Clean([]string{orphan}, clean.ModeTrash, "tester")
	if err != nil || len(rec.Items) != 1 || !rec.Items[0].OK {
		t.Fatalf("移回收站失败：%v %+v", err, rec)
	}
	trash, err := client.TrashList()
	if err != nil || len(trash) != 1 {
		t.Fatalf("回收站应有 1 项：%v %v", err, trash)
	}
	if _, err := client.Restore(trash[0].ID, "tester"); err != nil {
		t.Fatalf("恢复失败：%v", err)
	}
	if _, err := os.Stat(orphan); err != nil {
		t.Fatalf("恢复后原目录应存在：%v", err)
	}
}

func TestHelperRejectsOutOfBoundsPaths(t *testing.T) {
	client, tmp := testServer(t, os.Getuid())
	for _, p := range []string{
		"/etc/passwd",
		"/vol1/@appdata",
		filepath.Join(tmp, "vol1", "@appdata", "..", "..", "etc"),
		filepath.Join(tmp, "vol1", "notappdata", "x"),
		filepath.Join(tmp, "data"),
		"relative/path",
	} {
		rec, err := client.Clean([]string{p}, clean.ModeDelete, "tester")
		if err == nil && len(rec.Items) == 1 && rec.Items[0].OK {
			t.Fatalf("越界路径 %s 不应清理成功", p)
		}
	}
}

func TestHelperRejectsWrongUID(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root 调用方始终放行，跳过")
	}
	client, _ := testServer(t, os.Getuid()+12345)
	if _, err := client.Scan(); err == nil {
		t.Fatal("非白名单 uid 应被拒绝")
	} else if !strings.Contains(err.Error(), "helper") {
		t.Fatalf("拒绝信息不明确：%v", err)
	}
}

func TestHelperRejectsUnknownOp(t *testing.T) {
	client, _ := testServer(t, os.Getuid())
	if _, err := client.call(request{Op: "exec", Paths: []string{"id"}}); err == nil {
		t.Fatal("未知操作应被拒绝")
	}
}

// TestHelperProtectsFnosAudit 复现审核驳回场景：fnos-audit 在扫描中
// 只能出现在已保护列表，helper 清理接口直接传其路径也必须拒绝。
func TestHelperProtectsFnosAudit(t *testing.T) {
	client, tmp := testServer(t, os.Getuid())
	audit := filepath.Join(tmp, "vol1", "@appdata", "fnos-audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(audit, "audit.log"), []byte("log"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := client.Scan()
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range res.Items {
		if it.Name == "fnos-audit" {
			t.Fatalf("fnos-audit 不应出现在可清理列表：%+v", it)
		}
	}
	found := false
	for _, pr := range res.Protected {
		if pr.Name == "fnos-audit" && !pr.Selectable {
			found = true
		}
	}
	if !found {
		t.Fatalf("fnos-audit 应出现在已保护只读列表：%+v", res.Protected)
	}
	for _, mode := range []string{clean.ModeTrash, clean.ModeDelete} {
		rec, err := client.Clean([]string{audit}, mode, "tester")
		if err == nil && len(rec.Items) == 1 && rec.Items[0].OK {
			t.Fatalf("helper 不应以 %s 清理 fnos-audit", mode)
		}
	}
	if _, err := os.Stat(filepath.Join(audit, "audit.log")); err != nil {
		t.Fatal("fnos-audit 数据被动了")
	}
}
