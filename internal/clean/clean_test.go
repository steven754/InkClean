package clean

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ageTree 把目录树内全部文件/目录的修改时间拨到 days 天前，
// 模拟「静置已久的真残留」（近期活动目录会被在用保护，见 protect_test.go）。
func ageTree(t *testing.T, root string, days int) {
	t.Helper()
	old := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Chtimes(p, old, old)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// setup 模拟 NAS 卷结构：
//
//	<tmp>/vol1/@appdata/{fn-orphan(有文件), inkdock(已装), fn-empty(空壳),
//	                     inkclean(自身), fn-locked(注入无权限), fn-running(进程引用)}
//	<tmp>/vol1/@appshare/{old-share(有文件)}
//	<tmp>/vol1/@appcenter/{inkdock, inkclean}  推断已装列表
//	<tmp>/proc/123/cmdline 引用 @appdata/fn-running
func setup(t *testing.T) (*Scanner, string) {
	t.Helper()
	tmp := t.TempDir()
	mk := func(p string, files map[string]string) {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, content := range files {
			fp := filepath.Join(p, name)
			if err := os.MkdirAll(filepath.Dir(fp), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(fp, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	appdata := filepath.Join(tmp, "vol1", "@appdata")
	mk(filepath.Join(appdata, "fn-orphan"), map[string]string{"data.db": strings.Repeat("x", 2048), "sub/log.txt": "hello"})
	mk(filepath.Join(appdata, "inkdock"), map[string]string{"audit.json": "{}"})
	mk(filepath.Join(appdata, "fn-empty"), nil)
	mk(filepath.Join(appdata, "inkclean"), map[string]string{"records.json": "[]"})
	mk(filepath.Join(appdata, "fn-locked"), map[string]string{"secret": "s"})
	mk(filepath.Join(appdata, "fn-running"), map[string]string{"state": "on"})
	mk(filepath.Join(tmp, "vol1", "@appshare", "old-share"), map[string]string{"photo.jpg": strings.Repeat("y", 1024)})
	mk(filepath.Join(tmp, "vol1", "@appcenter", "inkdock"), nil)
	mk(filepath.Join(tmp, "vol1", "@appcenter", "inkclean"), nil)
	proc := filepath.Join(tmp, "proc", "123")
	mk(proc, map[string]string{"comm": "someapp\n", "cmdline": "/usr/bin/app\x00--data\x00/vol1/@appdata/fn-running\x00"})

	// 真残留须静置超过活动保护窗口（7 天）才可列为可清理
	for _, d := range []string{
		filepath.Join(appdata, "fn-orphan"), filepath.Join(appdata, "fn-empty"),
		filepath.Join(appdata, "fn-locked"), filepath.Join(tmp, "vol1", "@appshare", "old-share"),
	} {
		ageTree(t, d, 30)
	}

	dataDir := filepath.Join(tmp, "inkclean-data")
	s := New(Config{
		DataDir:       dataDir,
		SelfName:      "inkclean",
		VolGlob:       filepath.Join(tmp, "vol*"),
		InstalledDirs: []string{filepath.Join(tmp, "vol1", "@appcenter")},
		ProcDir:       filepath.Join(tmp, "proc"),
		VarAppsDir:    filepath.Join(tmp, "var-apps-nonexistent"),
		ReadDirFn: func(p string) ([]os.DirEntry, error) {
			if filepath.Base(p) == "fn-locked" {
				return nil, &os.PathError{Op: "open", Path: p, Err: os.ErrPermission}
			}
			return os.ReadDir(p)
		},
	})
	return s, tmp
}

func findItem(res ScanResult, name string) *Item {
	for i := range res.Items {
		if res.Items[i].Name == name {
			return &res.Items[i]
		}
	}
	return nil
}

func TestScanClassification(t *testing.T) {
	s, _ := setup(t)
	res := s.Scan()

	orphan := findItem(res, "fn-orphan")
	if orphan == nil || orphan.Type != TypeOrphan || !orphan.Selectable {
		t.Fatalf("fn-orphan 应为可选孤儿，得到 %+v", orphan)
	}
	if orphan.Size < 2048 {
		t.Fatalf("fn-orphan 大小应 >=2048，得到 %d", orphan.Size)
	}
	if e := findItem(res, "fn-empty"); e == nil || e.Type != TypeEmpty {
		t.Fatalf("fn-empty 应为空目录壳，得到 %+v", e)
	}
	if sh := findItem(res, "old-share"); sh == nil || sh.Type != TypeShare {
		t.Fatalf("old-share 应为共享残留，得到 %+v", sh)
	}
	if lk := findItem(res, "fn-locked"); lk == nil || lk.Type != TypeLocked || lk.Selectable {
		t.Fatalf("fn-locked 应为无权限且不可选，得到 %+v", lk)
	}
	// 已装/自身/运行中永不列入
	for _, protected := range []string{"inkdock", "inkclean", "fn-running"} {
		if findItem(res, protected) != nil {
			t.Fatalf("%s 受保护，不应出现在残留列表", protected)
		}
	}
	if res.ProtectedCount != 3 || len(res.Protected) != 3 {
		t.Fatalf("受保护数应为 3，得到 %d / %d", res.ProtectedCount, len(res.Protected))
	}
	for _, pr := range res.Protected {
		if pr.Type != TypeProtected || pr.Selectable || pr.Reason == "" {
			t.Fatalf("受保护条目必须只读且带原因：%+v", pr)
		}
	}
	if res.Basis == "" || !strings.Contains(res.Basis, "疑似孤儿") {
		t.Fatalf("判定依据必须明说疑似孤儿，得到 %q", res.Basis)
	}
	if res.Authoritative {
		t.Fatal("推断列表不应声称权威")
	}
}

func TestScanNoInstalledListDegrades(t *testing.T) {
	s, tmp := setup(t)
	s.cfg.InstalledDirs = []string{filepath.Join(tmp, "nonexistent")}
	// 同卷兄弟应用目录也会推断已装列表，一并移除才算「拿不到列表」
	if err := os.RemoveAll(filepath.Join(tmp, "vol1", "@appcenter")); err != nil {
		t.Fatal(err)
	}
	res := s.Scan()
	if !strings.Contains(res.Basis, "需人工确认") {
		t.Fatalf("无已装列表时应降级为需人工确认，依据：%q", res.Basis)
	}
	// 自身与运行中仍受保护；inkdock 此时无依据保护，会以疑似孤儿出现
	if findItem(res, "inkclean") != nil || findItem(res, "fn-running") != nil {
		t.Fatal("自身/运行中在任何情况下都受保护")
	}
}

func TestCleanToTrashAndRestore(t *testing.T) {
	s, tmp := setup(t)
	target := filepath.Join(tmp, "vol1", "@appdata", "fn-orphan")
	rec, err := s.Clean([]string{target}, ModeTrash, "tester")
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Items) != 1 || !rec.Items[0].OK {
		t.Fatalf("清理应成功：%+v", rec.Items)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("原位置应已移走")
	}
	trash := s.TrashList()
	if len(trash) != 1 || trash[0].OriginalPath != target {
		t.Fatalf("回收站应有 1 条：%+v", trash)
	}
	if _, err := s.Restore(trash[0].ID, "tester"); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(target, "sub", "log.txt")); err != nil || string(data) != "hello" {
		t.Fatalf("恢复后文件应完好：%v %q", err, data)
	}
	if len(s.TrashList()) != 0 {
		t.Fatal("恢复后回收站应为空")
	}
	recs := s.Records()
	if len(recs) != 2 || recs[0].Action != "restore" || recs[1].Action != "clean" {
		t.Fatalf("记录应有 clean+restore：%+v", recs)
	}
}

func TestCleanDeleteAndEmptyTrash(t *testing.T) {
	s, tmp := setup(t)
	share := filepath.Join(tmp, "vol1", "@appshare", "old-share")
	rec, err := s.Clean([]string{share}, ModeDelete, "tester")
	if err != nil || !rec.Items[0].OK {
		t.Fatalf("直接删除应成功：%v %+v", err, rec.Items)
	}
	if _, err := os.Stat(share); !os.IsNotExist(err) {
		t.Fatal("直接删除后不应存在")
	}
	empty := filepath.Join(tmp, "vol1", "@appdata", "fn-empty")
	if _, err := s.Clean([]string{empty}, ModeTrash, "tester"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EmptyTrash("tester"); err != nil {
		t.Fatal(err)
	}
	if len(s.TrashList()) != 0 {
		t.Fatal("清空后回收站应为空")
	}
}

func TestCleanRefusesDangerousTargets(t *testing.T) {
	s, tmp := setup(t)
	appdata := filepath.Join(tmp, "vol1", "@appdata")
	cases := map[string]string{
		"系统目录":   "/etc/passwd",
		"proc":   "/proc/1",
		"卷根":     filepath.Join(tmp, "vol1"),
		"根目录本身":  appdata,
		"已装应用":   filepath.Join(appdata, "inkdock"),
		"自身":     filepath.Join(appdata, "inkclean"),
		"运行中":    filepath.Join(appdata, "fn-running"),
		"无权限":    filepath.Join(appdata, "fn-locked"),
		"穿越":     filepath.Join(appdata, "fn-orphan", "..", "inkdock"),
		"根外路径":   filepath.Join(tmp, "vol1", "@appcenter", "inkdock"),
		"相对路径":   "vol1/@appdata/fn-orphan",
		"不存在":    filepath.Join(appdata, "fn-ghost"),
		"自身数据目录": s.cfg.DataDir,
	}
	for name, p := range cases {
		rec, err := s.Clean([]string{p}, ModeDelete, "tester")
		if err == nil && len(rec.Items) == 1 && rec.Items[0].OK {
			t.Errorf("%s (%s) 不应被清理", name, p)
		}
	}
	// 受保护目标必须原样保留
	for _, p := range []string{
		filepath.Join(appdata, "inkdock", "audit.json"),
		filepath.Join(appdata, "fn-running", "state"),
		filepath.Join(appdata, "fn-locked", "secret"),
	} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("受保护文件被动了：%s", p)
		}
	}
}

func TestSymlinkEscape(t *testing.T) {
	s, tmp := setup(t)
	// 扫描根内的 symlink 指向根外：清理只删链接，不动目标
	outside := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "keep.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 本用例只测 symlink 逃逸，关闭活动保护（新鲜 symlink 本会被在用保护）
	s.cfg.ActivityWindow = -1
	link := filepath.Join(tmp, "vol1", "@appdata", "fn-link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	rec, err := s.Clean([]string{link}, ModeTrash, "tester")
	if err != nil || !rec.Items[0].OK {
		t.Fatalf("symlink 本身应可移入回收站：%v %+v", err, rec.Items)
	}
	if _, err := os.Stat(filepath.Join(outside, "keep.txt")); err != nil {
		t.Fatal("symlink 目标不应被动")
	}
	// 经 symlink 父目录穿越到根外：拒绝
	escape := filepath.Join(link, "keep.txt")
	_ = os.Symlink(outside, link) // 恢复链接再测穿越（上一步已移走）
	rec, err = s.Clean([]string{escape}, ModeDelete, "tester")
	if err == nil && len(rec.Items) == 1 && rec.Items[0].OK {
		t.Fatal("经 symlink 穿越的路径不应被清理")
	}
	if _, err := os.Stat(filepath.Join(outside, "keep.txt")); err != nil {
		t.Fatal("穿越目标不应被删")
	}
}

func TestRestoreRefusesOverwrite(t *testing.T) {
	s, tmp := setup(t)
	target := filepath.Join(tmp, "vol1", "@appdata", "fn-orphan")
	if _, err := s.Clean([]string{target}, ModeTrash, "tester"); err != nil {
		t.Fatal(err)
	}
	// 原位置重建同名目录后恢复应拒绝覆盖
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	id := s.TrashList()[0].ID
	if _, err := s.Restore(id, "tester"); err == nil {
		t.Fatal("原位置已存在时恢复应拒绝")
	}
	if len(s.TrashList()) != 1 {
		t.Fatal("恢复失败后回收站条目应保留")
	}
}

func TestParseAuthorized(t *testing.T) {
	got := ParseAuthorized("/vol1/@appdata:/vol1/@appshare, /vol2/@appdata\nrelative/path")
	want := []string{"/vol1/@appdata", "/vol1/@appshare", "/vol2/@appdata"}
	if len(got) != len(want) {
		t.Fatalf("解析结果 %v，期望 %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("解析结果 %v，期望 %v", got, want)
		}
	}
}
