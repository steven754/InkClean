package clean

// 在用/活动目录保护回归测试（0.2.1）：飞牛开发者中心驳回 0.2.0，
// 因正在使用的 /vol1/@appdata/fnos-audit 被识别为可清理疑似孤儿，
// 且没有基于活动文件或实际使用状态的保护。本文件逐项覆盖驳回要求：
// 系统保留目录、已安装应用目录、进程打开/近期活动目录一律保护，
// 真孤儿仍可列，helper 侧（Clean/validateTarget）拒绝受保护路径。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// protectSetup 模拟卷结构，含各类在用目录与一个静置真孤儿：
//
//	vol1/@appdata/fnos-audit   系统审计目录（旧文件也不许清）
//	vol1/@appdata/trim-log     系统保留前缀
//	vol1/@appdata/.hidden-sys  隐藏系统目录
//	vol1/@appdata/installedapp 已装（仅 @appconf 有记录，@appcenter 没有）
//	vol1/@appdata/linkedapp    已装（仅 /var/apps 软链接指向它）
//	vol1/@appdata/fn-open      有进程打开其中文件（/proc fd）
//	vol1/@appdata/fn-cwd       有进程以之为工作目录（/proc cwd）
//	vol1/@appdata/fn-active    近期有文件活动
//	vol1/@appdata/fn-orphan    静置 30 天的真孤儿（应可清理）
func protectSetup(t *testing.T) (*Scanner, string) {
	t.Helper()
	tmp := t.TempDir()
	mk := func(p, file, content string) {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if file != "" {
			if err := os.WriteFile(filepath.Join(p, file), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	appdata := filepath.Join(tmp, "vol1", "@appdata")
	for _, name := range []string{"fnos-audit", "trim-log", ".hidden-sys", "installedapp", "linkedapp", "fn-open", "fn-cwd", "fn-active", "fn-orphan"} {
		mk(filepath.Join(appdata, name), "data.db", "payload-"+name)
	}
	// 除 fn-active 外全部拨旧：证明保护靠的是在用判定而非活动时间，
	// fnos-audit 即使文件很旧也绝不能进可清理列表。
	for _, name := range []string{"fnos-audit", "trim-log", ".hidden-sys", "installedapp", "linkedapp", "fn-open", "fn-cwd", "fn-orphan"} {
		ageTree(t, filepath.Join(appdata, name), 90)
	}
	// installedapp：只有同卷 @appconf 记录（程序目录不在本卷）
	mk(filepath.Join(tmp, "vol1", "@appconf", "installedapp"), "", "")
	// linkedapp：只有 /var/apps/linkedapp/var 软链接指向它
	varApps := filepath.Join(tmp, "var-apps")
	mk(filepath.Join(varApps, "linkedapp"), "", "")
	if err := os.Symlink(filepath.Join(appdata, "linkedapp"), filepath.Join(varApps, "linkedapp", "var")); err != nil {
		t.Fatal(err)
	}
	// 进程占用：456 打开 fn-open 的文件，457 以 fn-cwd 为工作目录
	proc456 := filepath.Join(tmp, "proc", "456")
	mk(filepath.Join(proc456, "fd"), "", "")
	if err := os.WriteFile(filepath.Join(proc456, "comm"), []byte("auditd\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(appdata, "fn-open", "data.db"), filepath.Join(proc456, "fd", "3")); err != nil {
		t.Fatal(err)
	}
	proc457 := filepath.Join(tmp, "proc", "457")
	mk(proc457, "comm", "someapp\n")
	if err := os.Symlink(filepath.Join(appdata, "fn-cwd"), filepath.Join(proc457, "cwd")); err != nil {
		t.Fatal(err)
	}

	s := New(Config{
		DataDir:       filepath.Join(tmp, "inkclean-data"),
		SelfName:      "inkclean",
		VolGlob:       filepath.Join(tmp, "vol*"),
		InstalledDirs: []string{},
		ProcDir:       filepath.Join(tmp, "proc"),
		VarAppsDir:    varApps,
	})
	return s, tmp
}

func findProtected(res ScanResult, name string) *Item {
	for i := range res.Protected {
		if res.Protected[i].Name == name {
			return &res.Protected[i]
		}
	}
	return nil
}

var protectedNames = []string{
	"fnos-audit", "trim-log", ".hidden-sys", "installedapp",
	"linkedapp", "fn-open", "fn-cwd", "fn-active",
}

func TestScanProtectsInUseDirs(t *testing.T) {
	s, _ := protectSetup(t)
	res := s.Scan()
	for _, name := range protectedNames {
		if findItem(res, name) != nil {
			t.Errorf("%s 是在用目录，不应出现在可清理列表", name)
		}
		pr := findProtected(res, name)
		if pr == nil {
			t.Errorf("%s 应出现在已保护/在用只读列表", name)
			continue
		}
		if pr.Type != TypeProtected || pr.Selectable || pr.Reason == "" {
			t.Errorf("%s 保护条目必须只读且带原因：%+v", name, pr)
		}
	}
	// 保护原因要能区分来源，方便审核与用户核对
	if pr := findProtected(res, "fnos-audit"); pr == nil || !strings.Contains(pr.Reason, "系统保留") {
		t.Errorf("fnos-audit 应因系统保留受保护：%+v", pr)
	}
	if pr := findProtected(res, "fn-active"); pr == nil || !strings.Contains(pr.Reason, "近期有文件活动") {
		t.Errorf("fn-active 应因近期活动受保护：%+v", pr)
	}
	if pr := findProtected(res, "fn-open"); pr == nil || !strings.Contains(pr.Reason, "进程") {
		t.Errorf("fn-open 应因进程占用受保护：%+v", pr)
	}
	if !strings.Contains(res.Basis, "fnos-audit") || !strings.Contains(res.Basis, "已保护/在用") {
		t.Errorf("判定依据应明说在用保护：%q", res.Basis)
	}
	// 真孤儿仍可列、可选
	orphan := findItem(res, "fn-orphan")
	if orphan == nil || orphan.Type != TypeOrphan || !orphan.Selectable {
		t.Fatalf("静置真孤儿应仍可清理：%+v", orphan)
	}
	if len(res.Items) != 1 {
		t.Fatalf("可清理列表应只有真孤儿 1 项，得到 %d 项：%+v", len(res.Items), res.Items)
	}
}

func TestCleanRefusesProtectedDirs(t *testing.T) {
	s, tmp := protectSetup(t)
	appdata := filepath.Join(tmp, "vol1", "@appdata")
	// helper 纵深防御：绕过界面直接传受保护路径，trash/delete 都拒绝
	for _, name := range protectedNames {
		for _, mode := range []string{ModeTrash, ModeDelete} {
			rec, err := s.Clean([]string{filepath.Join(appdata, name)}, mode, "tester")
			if err == nil && len(rec.Items) == 1 && rec.Items[0].OK {
				t.Errorf("%s 以 %s 方式不应被清理", name, mode)
			}
			if len(rec.Items) == 1 && !strings.Contains(rec.Items[0].Error, "受保护") {
				t.Errorf("%s 拒绝原因应明说受保护，得到 %q", name, rec.Items[0].Error)
			}
		}
		if data, err := os.ReadFile(filepath.Join(appdata, name, "data.db")); err != nil || string(data) != "payload-"+name {
			t.Errorf("%s 数据被动了：%v %q", name, err, data)
		}
	}
	// 真孤儿仍可正常移入回收站
	rec, err := s.Clean([]string{filepath.Join(appdata, "fn-orphan")}, ModeTrash, "tester")
	if err != nil || !rec.Items[0].OK {
		t.Fatalf("真孤儿移回收站应成功：%v %+v", err, rec.Items)
	}
}

func TestActivityWindowExpiry(t *testing.T) {
	s, tmp := protectSetup(t)
	// fn-active 静置超过窗口后不再受活动保护（名字层也未命中）
	ageTree(t, filepath.Join(tmp, "vol1", "@appdata", "fn-active"), 8)
	res := s.Scan()
	if findProtected(res, "fn-active") != nil {
		t.Fatal("静置超过活动窗口后不应再因活动受保护")
	}
	if it := findItem(res, "fn-active"); it == nil || !it.Selectable {
		t.Fatalf("静置后的 fn-active 应可列为疑似残留：%+v", it)
	}
	// 但 fnos-audit 无论静置多久都受系统保留保护
	ageTree(t, filepath.Join(tmp, "vol1", "@appdata", "fnos-audit"), 365)
	res = s.Scan()
	if findItem(res, "fnos-audit") != nil || findProtected(res, "fnos-audit") == nil {
		t.Fatal("fnos-audit 静置一年也必须受保护")
	}
}
