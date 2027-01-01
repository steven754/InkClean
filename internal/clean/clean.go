// Package clean 实现墨清的残留扫描与安全清理核心逻辑。
//
// 安全原则：
//   - 只扫描授权目录（TRIM_DATA_ACCESSIBLE_PATHS）与各卷 @appdata/@appshare
//     的顶层条目；清理目标必须是扫描根的直接子项，清理时重新校验。
//   - 已安装/运行中应用（推断）、墨清自身、系统黑名单路径永不列入可清理。
//   - 在用/活动数据目录一律保护（0.2.1，针对 fnos-audit 被误列可清理的
//     审核驳回）：飞牛系统保留目录（fnos-*/trim-* 等）、与已安装应用对应
//     的目录、被进程打开（/proc fd/cwd）或引用的目录、近期有文件活动的
//     目录，都不出现在可清理列表，只在「已保护/在用」只读列表展示；
//     清理时 helper 侧用同一套判定复查并拒绝受保护路径（纵深防御）。
//   - 拿不到权威已装列表时，所有结果降级为「疑似孤儿，需人工确认」，
//     判定依据随扫描结果一起返回给 UI 明说。
//   - 默认移入应用数据目录内的回收站（可恢复），绝不自动删除任何东西；
//     回收站也不会自动清空。
package clean

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// 条目分类。
const (
	TypeOrphan = "orphan" // 孤儿数据目录（疑似）
	TypeEmpty  = "empty"  // 空目录壳
	TypeShare  = "share"  // 共享残留
	TypeLocked = "locked" // 无权限
	// TypeProtected 是已保护/在用条目：只读展示，永不可勾选清理。
	TypeProtected = "protected"
)

// DefaultActivityWindow 是「近期有文件活动」的判定窗口：目录内任一文件
// （含目录本身）的修改时间在此窗口内，即视为在用并保护。刚卸载应用的
// 残留会因此先受保护，静置超过窗口后才可能列为可清理——宁可晚清，
// 不可误清正在使用的数据（如 fnos-audit 审计日志）。
const DefaultActivityWindow = 7 * 24 * time.Hour

// 清理方式。
const (
	ModeTrash  = "trash"
	ModeDelete = "delete"
)

type Config struct {
	// DataDir 是墨清自己的数据目录（回收站与清理记录放这里）。
	DataDir string
	// SelfName 是墨清包名，自身目录永远受保护。
	SelfName string
	// Authorized 是 TRIM_DATA_ACCESSIBLE_PATHS 解析出的授权目录。
	Authorized []string
	// VolGlob 匹配存储卷根目录，默认 /vol[0-9]*；测试时指向临时目录。
	VolGlob string
	// AppDest 是 TRIM_APPDEST（墨清程序目录），用于推断已装应用（同级目录）。
	AppDest string
	// ExtraProtected 是额外受保护路径（如 TRIM_PKGVAR），其本身与子路径都不碰。
	ExtraProtected []string
	// InstalledDirs 是「子目录名 = 已装应用」的候选目录（可含 glob）。
	// 为空时用默认候选。测试时指向模拟目录。
	InstalledDirs []string
	// ProcDir 默认 /proc，用于推断运行中应用引用的数据目录。
	ProcDir string
	// ReadDirFn 供测试注入权限错误；默认 os.ReadDir。
	ReadDirFn func(string) ([]os.DirEntry, error)
	// VarAppsDir 默认 /var/apps：飞牛已装应用注册目录，其子目录的
	// var/etc/home/tmp/meta/shares 软链接指向各卷 @appdata 等真实数据
	// 目录，链接目标即已装应用数据，精确保护。测试时指向模拟目录。
	VarAppsDir string
	// ActivityWindow 是近期活动保护窗口；0 用 DefaultActivityWindow，
	// 负数表示关闭活动保护（仅供测试，生产不要关闭）。
	ActivityWindow time.Duration
	// Now 供测试注入当前时间；默认 time.Now。
	Now func() time.Time
}

type Root struct {
	Path       string `json:"path"`
	Kind       string `json:"kind"`   // appdata / appshare / authorized
	Source     string `json:"source"` // authorized / probed
	Exists     bool   `json:"exists"`
	Readable   bool   `json:"readable"`
	Writable   bool   `json:"writable"`
	NeedAuth   bool   `json:"needAuth"`
	Error      string `json:"error,omitempty"`
	EntryCount int    `json:"entryCount"`
}

type Item struct {
	Path       string    `json:"path"`
	Name       string    `json:"name"`
	Type       string    `json:"type"`
	Root       string    `json:"root"`
	Size       int64     `json:"size"`
	SizeApprox bool      `json:"sizeApprox,omitempty"`
	ModTime    time.Time `json:"modTime"`
	Source     string    `json:"source"` // 疑似来源
	Selectable bool      `json:"selectable"`
	Reason     string    `json:"reason,omitempty"`
}

type ScanResult struct {
	ScannedAt  time.Time `json:"scannedAt"`
	DurationMs int64     `json:"durationMs"`
	Roots      []Root    `json:"roots"`
	Items      []Item    `json:"items"`
	// Protected 是已保护/在用条目（系统保留、已装应用、进程占用、
	// 近期活动等）：只读展示，Selectable 恒为 false，永不可清理。
	Protected      []Item `json:"protected"`
	TotalSize      int64  `json:"totalSize"`
	ProtectedCount int    `json:"protectedCount"` // 扫描根内受保护条目数
	InstalledCount int    `json:"installedCount"` // 推断出的已装应用数
	// Basis 是判定依据说明，UI 必须原样展示。
	Basis string `json:"basis"`
	// Authoritative 为 true 表示拿到了可信已装列表；本原型恒为 false（推断）。
	Authoritative bool `json:"authoritative"`
	NeedAuth      bool `json:"needAuth"` // 有根目录无权限/未授权
}

type RecordItem struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	TrashID string `json:"trashId,omitempty"`
}

type Record struct {
	ID        string       `json:"id"`
	Time      time.Time    `json:"time"`
	Actor     string       `json:"actor"`
	Action    string       `json:"action"` // clean / restore / empty-trash
	Mode      string       `json:"mode,omitempty"`
	Items     []RecordItem `json:"items"`
	TotalSize int64        `json:"totalSize"`
}

type TrashEntry struct {
	Format       int       `json:"format,omitempty"` // 0 为旧版按原名存放，2 为独立的 payload。
	ID           string    `json:"id"`
	OriginalPath string    `json:"originalPath"`
	Name         string    `json:"name"`
	Size         int64     `json:"size"`
	DeletedAt    time.Time `json:"deletedAt"`
	Actor        string    `json:"actor"`
}

type Scanner struct {
	cfg       Config
	walkLimit int
	mu        sync.Mutex
}

func New(cfg Config) *Scanner {
	if cfg.SelfName == "" {
		cfg.SelfName = "inkclean"
	}
	if cfg.VolGlob == "" {
		cfg.VolGlob = "/vol[0-9]*"
	}
	if cfg.ProcDir == "" {
		cfg.ProcDir = "/proc"
	}
	if cfg.VarAppsDir == "" {
		cfg.VarAppsDir = "/var/apps"
	}
	if cfg.ActivityWindow == 0 {
		cfg.ActivityWindow = DefaultActivityWindow
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.ReadDirFn == nil {
		cfg.ReadDirFn = os.ReadDir
	}
	if cfg.InstalledDirs == nil {
		cfg.InstalledDirs = []string{
			"/vol[0-9]*/@appcenter",
			"/vol[0-9]*/@appconf",
			"/vol[0-9]*/@apphome",
			"/vol[0-9]*/@apptemp",
			"/vol[0-9]*/@appmeta",
			"/vol[0-9]*/@apps",
			"/usr/trim/apps",
			"/usr/local/apps/@appcenter",
			"/var/apps",
		}
	}
	return &Scanner{cfg: cfg, walkLimit: maxWalkEntries}
}

// ParseAuthorized 解析 TRIM_DATA_ACCESSIBLE_PATHS。飞牛的分隔符格式未经真机
// 验证，这里兼容冒号、分号、逗号与换行分隔（路径本身含这些字符的极端情况
// 会被拆错，README 已注明需真机核对）。
func ParseAuthorized(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == ':' || r == ';' || r == ',' || r == '\n' || r == '\r'
	})
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" && filepath.IsAbs(p) {
			out = append(out, filepath.Clean(p))
		}
	}
	return out
}

// ---------- 黑名单 ----------

var volRootRe = regexp.MustCompile(`^/vol[0-9]+$`)

var systemBlacklist = []string{
	"/", "/etc", "/proc", "/sys", "/dev", "/usr", "/var", "/bin", "/sbin",
	"/lib", "/lib64", "/boot", "/root", "/home", "/opt", "/tmp",
}

// IsBlacklisted 判断路径是否在系统黑名单内（本身或其子路径）。
// 注意：/tmp 的子路径在测试里会用到，所以只拦 /tmp 本身与系统目录的子路径
// 分开处理——见实现。
func (s *Scanner) IsBlacklisted(p string) bool {
	p = filepath.Clean(p)
	if !filepath.IsAbs(p) {
		return true
	}
	if volRootRe.MatchString(p) {
		return true
	}
	// 过浅的路径（/a、/a/b 这类卷级目录）不碰；扫描目标至少是
	// /volN/@appdata/<name> 深度。授权目录下的目标由根校验另行约束，
	// 但深度下限对所有目标生效。
	if len(strings.Split(strings.Trim(p, "/"), "/")) < 3 {
		return true
	}
	for _, b := range systemBlacklist {
		if b == "/" || b == "/tmp" {
			if p == b {
				return true
			}
			continue
		}
		if p == b || strings.HasPrefix(p, b+"/") {
			return true
		}
	}
	// 卷根与 @appdata/@appshare 根目录本身不碰（只碰其直接子项，
	// 由 validateTarget 的父目录校验保证；这里再拦一层）。
	base := filepath.Base(p)
	if base == "@appdata" || base == "@appshare" || base == "@appcenter" {
		return true
	}
	// 自身数据目录与额外受保护路径：本身、子路径、以及其祖先都不碰
	// （删祖先等于删自身）。
	for _, prot := range append([]string{s.cfg.DataDir}, s.cfg.ExtraProtected...) {
		if prot == "" {
			continue
		}
		prot = filepath.Clean(prot)
		if p == prot || strings.HasPrefix(p, prot+"/") || strings.HasPrefix(prot, p+"/") {
			return true
		}
	}
	return false
}

// ---------- 已装/运行中推断 ----------

func normalizeName(name string) string {
	name = strings.ToLower(name)
	name = strings.TrimPrefix(name, "fn-")
	name = strings.TrimPrefix(name, "fn_")
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// installedNames 推断已装应用名集合（归一化），并返回判定依据片段。
func (s *Scanner) installedNames() (map[string]bool, []string) {
	names := map[string]bool{}
	var basis []string
	add := func(name string) {
		if n := normalizeName(name); n != "" {
			names[n] = true
		}
	}
	add(s.cfg.SelfName)

	// 候选已装目录：子目录名视为已装应用。
	for _, pattern := range s.cfg.InstalledDirs {
		dirs, _ := filepath.Glob(pattern)
		for _, dir := range dirs {
			entries, err := s.cfg.ReadDirFn(dir)
			if err != nil {
				continue
			}
			count := 0
			for _, e := range entries {
				if e.IsDir() || e.Type()&fs.ModeSymlink != 0 {
					add(e.Name())
					count++
				}
			}
			if count > 0 {
				basis = append(basis, fmt.Sprintf("已装应用目录 %s（%d 个）", dir, count))
			}
		}
	}

	// TRIM_APPDEST 的同级目录：程序目录的兄弟通常是其他已装应用。
	// 若父目录是 @appdata/@appshare 则跳过（那是数据目录，不是程序目录）。
	if s.cfg.AppDest != "" {
		parent := filepath.Dir(filepath.Clean(s.cfg.AppDest))
		base := filepath.Base(parent)
		if base != "@appdata" && base != "@appshare" && parent != "/" {
			if entries, err := s.cfg.ReadDirFn(parent); err == nil {
				count := 0
				for _, e := range entries {
					if e.IsDir() {
						add(e.Name())
						count++
					}
				}
				if count > 0 {
					basis = append(basis, fmt.Sprintf("程序目录同级 %s（%d 个）", parent, count))
				}
			}
		}
	}
	// 扫描根同卷的兄弟应用目录：@appcenter（程序）/@appconf（配置）/
	// @apphome（用户数据）/@apptemp（临时）/@appmeta（元数据）里出现过的
	// 名字都是已装应用，其 @appdata/@appshare 数据目录一律保护。只看
	// @appcenter 会漏掉程序装在别处、只有配置/数据在本卷的应用。
	siblingSeen := map[string]bool{}
	for _, root := range s.discoverRoots() {
		vol := filepath.Dir(root.Path)
		for _, sub := range []string{"@appcenter", "@appconf", "@apphome", "@apptemp", "@appmeta"} {
			dir := filepath.Join(vol, sub)
			if siblingSeen[dir] {
				continue
			}
			siblingSeen[dir] = true
			entries, err := s.cfg.ReadDirFn(dir)
			if err != nil {
				continue
			}
			count := 0
			for _, e := range entries {
				if e.IsDir() || e.Type()&fs.ModeSymlink != 0 {
					add(e.Name())
					count++
				}
			}
			if count > 0 {
				dup := false
				for _, b := range basis {
					if strings.Contains(b, dir) {
						dup = true
					}
				}
				if !dup {
					basis = append(basis, fmt.Sprintf("同卷应用目录 %s（%d 个）", dir, count))
				}
			}
		}
	}
	return names, basis
}

// installedPaths 解析 /var/apps/<app>/{var,etc,home,tmp,meta,shares/*}
// 软链接，链接指向 @appdata/@appshare 的目标即已装应用的真实数据目录，
// 按完整路径精确保护（同名残留在其他卷也不误伤判定之外——名字层另有
// installedNames 兜底，宁可多保护）。
func (s *Scanner) installedPaths() (map[string]bool, []string) {
	paths := map[string]bool{}
	var basis []string
	apps, err := s.cfg.ReadDirFn(s.cfg.VarAppsDir)
	if err != nil {
		return paths, basis
	}
	count := 0
	for _, app := range apps {
		appDir := filepath.Join(s.cfg.VarAppsDir, app.Name())
		var links []string
		for _, sub := range []string{"var", "etc", "home", "tmp", "meta"} {
			links = append(links, filepath.Join(appDir, sub))
		}
		if shares, err := s.cfg.ReadDirFn(filepath.Join(appDir, "shares")); err == nil {
			for _, sh := range shares {
				links = append(links, filepath.Join(appDir, "shares", sh.Name()))
			}
		}
		for _, link := range links {
			target, err := os.Readlink(link)
			if err != nil {
				continue
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(link), target)
			}
			target = filepath.Clean(target)
			if strings.Contains(target, "/@appdata/") || strings.Contains(target, "/@appshare/") {
				if !paths[target] {
					paths[target] = true
					count++
				}
			}
		}
	}
	if count > 0 {
		basis = append(basis, fmt.Sprintf("已装应用注册 %s 链接目标（%d 个）", s.cfg.VarAppsDir, count))
	}
	return paths, basis
}

// runningNames 从 /proc 推断运行中进程引用的 @appdata/@appshare 目录名。
func (s *Scanner) runningNames() map[string]bool {
	names := map[string]bool{}
	entries, err := os.ReadDir(s.cfg.ProcDir)
	if err != nil {
		return names
	}
	re := regexp.MustCompile(`@(?:appdata|appshare)/([^/\x00\s]+)`)
	// shell 与常用工具的命令行里提到路径只是路过（grep/ls/脚本），
	// 不算应用占用；否则管理员随手查一下目录就会把残留「保护」起来。
	transient := map[string]bool{
		"bash": true, "sh": true, "zsh": true, "grep": true, "egrep": true,
		"fgrep": true, "curl": true, "wget": true, "ls": true, "cp": true,
		"mv": true, "rm": true, "find": true, "tar": true, "cat": true,
		"head": true, "tail": true, "ss": true, "ps": true, "du": true,
	}
	selfPID := fmt.Sprint(os.Getpid())
	for _, e := range entries {
		if !e.IsDir() || e.Name() == selfPID {
			continue
		}
		if comm, err := os.ReadFile(filepath.Join(s.cfg.ProcDir, e.Name(), "comm")); err == nil {
			if transient[strings.TrimSpace(string(comm))] {
				continue
			}
		}
		// 只看数字 pid 目录
		isPID := true
		for _, r := range e.Name() {
			if r < '0' || r > '9' {
				isPID = false
				break
			}
		}
		if !isPID {
			continue
		}
		if data, err := os.ReadFile(filepath.Join(s.cfg.ProcDir, e.Name(), "cmdline")); err == nil {
			for _, m := range re.FindAllSubmatch(data, -1) {
				names[normalizeName(string(m[1]))] = true
			}
		}
		if link, err := os.Readlink(filepath.Join(s.cfg.ProcDir, e.Name(), "exe")); err == nil {
			for _, m := range re.FindAllStringSubmatch(link, -1) {
				names[normalizeName(m[1])] = true
			}
		}
		// 进程当前工作目录：服务常以数据目录为 cwd 运行，命令行里却
		// 不出现路径（fnos-audit 这类系统服务正是如此漏检）。
		for _, what := range []string{"cwd", "root"} {
			if link, err := os.Readlink(filepath.Join(s.cfg.ProcDir, e.Name(), what)); err == nil {
				for _, m := range re.FindAllStringSubmatch(link, -1) {
					names[normalizeName(m[1])] = true
				}
			}
		}
		// 打开的文件描述符：正在被进程打开的数据目录一律保护，
		// 不看修改时间。root helper 能读全部进程的 fd 链接。
		if fds, err := os.ReadDir(filepath.Join(s.cfg.ProcDir, e.Name(), "fd")); err == nil {
			for _, fd := range fds {
				link, err := os.Readlink(filepath.Join(s.cfg.ProcDir, e.Name(), "fd", fd.Name()))
				if err != nil {
					continue
				}
				link = strings.TrimSuffix(link, " (deleted)")
				for _, m := range re.FindAllStringSubmatch(link, -1) {
					names[normalizeName(m[1])] = true
				}
			}
		}
	}
	return names
}

// ---------- 在用/活动保护判定 ----------

// systemReserved 判断目录名是否为飞牛系统保留目录。系统服务（如审计
// fnos-audit）不在已装应用列表里、命令行也不引用数据路径，只能靠
// 保留名识别；fnos-*/trim-* 是飞牛系统组件的命名空间，第三方应用
// 不应占用，命中一律保护（误伤代价只是该目录不可清，远小于误删
// 在用系统数据）。隐藏目录（.开头）与 @ 开头目录同样保护。
func systemReserved(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, ".") || strings.HasPrefix(lower, "@") {
		return true
	}
	switch lower {
	case "fnos", "fnos-audit", "trim", "system":
		return true
	}
	for _, prefix := range []string{"fnos-", "fnos_", "trim-", "trim_"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// protectCtx 是一次判定所需的全部保护信号，扫描与清理复查共用同一套，
// 保证「扫描不列」与「helper 拒绝清理」判定一致（纵深防御）。
type protectCtx struct {
	installed map[string]bool // 归一化已装应用名
	paths     map[string]bool // 已装应用数据目录完整路径
	running   map[string]bool // 进程引用/打开/以之为 cwd 的目录名（归一化）
	basis     []string
}

func (s *Scanner) buildProtectCtx() protectCtx {
	installed, basis := s.installedNames()
	paths, pathBasis := s.installedPaths()
	return protectCtx{
		installed: installed,
		paths:     paths,
		running:   s.runningNames(),
		basis:     append(basis, pathBasis...),
	}
}

// nameProtection 返回不依赖目录内容的保护原因（系统保留/已装/进程占用/
// 自身）；空字符串表示名字层未命中，还需再看活动时间。
func (s *Scanner) nameProtection(path, name string, ctx protectCtx) string {
	norm := normalizeName(name)
	switch {
	case norm == normalizeName(s.cfg.SelfName):
		return "墨清自身数据"
	case systemReserved(name):
		return "飞牛系统保留目录"
	case ctx.paths[filepath.Clean(path)]:
		return "已安装应用的数据目录"
	case ctx.installed[norm]:
		return "与已安装应用对应"
	case ctx.running[norm]:
		return "有进程正在使用（打开文件/工作目录/命令行引用）"
	}
	return ""
}

// activityProtection 返回近期活动保护原因；mod 是目录内最新修改时间。
func (s *Scanner) activityProtection(mod time.Time, incomplete bool) string {
	if incomplete {
		return "目录未完整扫描，无法确认近期活动"
	}
	if s.cfg.ActivityWindow <= 0 || mod.IsZero() {
		return ""
	}
	if mod.After(s.cfg.Now().Add(-s.cfg.ActivityWindow)) {
		return fmt.Sprintf("近期有文件活动（最近修改 %s，%d 天内视为在用）",
			mod.Format("2006-01-02 15:04"), int(s.cfg.ActivityWindow.Hours()/24))
	}
	return ""
}

// ---------- 扫描根 ----------

func rootKind(p string) string {
	switch filepath.Base(p) {
	case "@appdata":
		return "appdata"
	case "@appshare":
		return "appshare"
	default:
		if strings.Contains(p, "/@appdata/") {
			return "appdata"
		}
		if strings.Contains(p, "/@appshare/") {
			return "appshare"
		}
		return "authorized"
	}
}

func (s *Scanner) discoverRoots() []Root {
	seen := map[string]bool{}
	var roots []Root
	add := func(p, source string) {
		p = filepath.Clean(p)
		if seen[p] || !filepath.IsAbs(p) {
			return
		}
		seen[p] = true
		roots = append(roots, Root{Path: p, Kind: rootKind(p), Source: source})
	}
	// 授权目录优先；若授权的是卷根或上级目录，展开其中的 @appdata/@appshare。
	for _, p := range s.cfg.Authorized {
		add(p, "authorized")
		for _, sub := range []string{"@appdata", "@appshare"} {
			candidate := filepath.Join(p, sub)
			if st, err := os.Stat(candidate); err == nil && st.IsDir() {
				add(candidate, "authorized")
			}
		}
	}
	// 探测各卷 @appdata/@appshare（无权限时如实显示需授权）。
	vols, _ := filepath.Glob(s.cfg.VolGlob)
	sort.Strings(vols)
	for _, vol := range vols {
		if st, err := os.Stat(vol); err != nil || !st.IsDir() {
			continue
		}
		for _, sub := range []string{"@appdata", "@appshare"} {
			add(filepath.Join(vol, sub), "probed")
		}
	}
	return roots
}

func writable(p string) bool {
	return syscall.Access(p, 0x2) == nil // W_OK
}

// ---------- 扫描 ----------

const maxWalkEntries = 200000

// measure 计算条目大小与最后修改时间；不跟随 symlink。
// locked=true 表示读不到内容（无权限），大小不可信。
func (s *Scanner) measure(path string) (size int64, mod time.Time, files int, locked, approx bool) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, time.Time{}, 0, true, false
	}
	mod = info.ModTime()
	if !info.IsDir() {
		return info.Size(), mod, 1, false, false
	}
	if _, err := s.cfg.ReadDirFn(path); err != nil {
		return 0, mod, 0, true, false
	}
	entries := 0
	walkErr := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == path {
				locked = true
				return err
			}
			// 子目录无权限：标记近似，继续其余部分
			approx = true
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		entries++
		if entries > s.walkLimit {
			approx = true
			return fs.SkipAll
		}
		// 改名、移动或删除旧文件只会更新所在目录的修改时间。
		fi, err := d.Info()
		if err != nil {
			approx = true
			return nil
		}
		if fi.ModTime().After(mod) {
			mod = fi.ModTime()
		}
		if !d.IsDir() {
			size += fi.Size()
			if d.Type()&fs.ModeSymlink == 0 {
				files++
			}
		}
		return nil
	})
	if walkErr != nil {
		approx = true
	}
	return size, mod, files, locked, approx
}

func suspectedSource(name, kind string, hasInstalledList bool) string {
	base := strings.TrimPrefix(strings.TrimPrefix(name, "fn-"), "fn_")
	if base == name && kind == "appshare" {
		return "未知应用（共享目录）"
	}
	if hasInstalledList {
		return base + "（不在已装列表）"
	}
	return "疑似 " + base + "（未核实）"
}

func (s *Scanner) Scan() ScanResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	start := s.cfg.Now()
	ctx := s.buildProtectCtx()
	basisParts := ctx.basis
	hasInstalledList := len(basisParts) > 0

	res := ScanResult{
		ScannedAt:      start,
		InstalledCount: len(ctx.installed),
		Authoritative:  false,
		Items:          []Item{},
		Protected:      []Item{},
	}
	roots := s.discoverRoots()
	for i := range roots {
		root := &roots[i]
		st, err := os.Stat(root.Path)
		if err != nil || !st.IsDir() {
			root.Exists = false
			root.NeedAuth = true
			if err != nil {
				root.Error = err.Error()
			} else {
				root.Error = "不是目录"
			}
			// 授权目录不存在也要展示；探测到不存在的卷子目录不展示，
			// 避免没 @appshare 的卷刷屏。但无权限（存在但读不了）要展示。
			if root.Source == "probed" && errors.Is(err, fs.ErrNotExist) {
				root.Path = "" // 标记剔除
			}
			continue
		}
		root.Exists = true
		root.Writable = writable(root.Path)
		entries, err := s.cfg.ReadDirFn(root.Path)
		if err != nil {
			root.Readable = false
			root.NeedAuth = true
			root.Error = err.Error()
			continue
		}
		root.Readable = true
		root.EntryCount = len(entries)
		for _, e := range entries {
			name := e.Name()
			path := filepath.Join(root.Path, name)
			// 在用/活动保护（名字层）：系统保留、已装应用、进程占用、
			// 自身、黑名单——永不列入可清理，只进只读保护列表。
			// 这类目录不做全量大小统计（可能很大），大小显示未知。
			if reason := s.nameProtection(path, name, ctx); reason != "" || s.IsBlacklisted(path) {
				if reason == "" {
					reason = "系统黑名单"
				}
				var mod time.Time
				if info, err := os.Lstat(path); err == nil {
					mod = info.ModTime()
				}
				res.Protected = append(res.Protected, Item{
					Path: path, Name: name, Root: root.Path, Type: TypeProtected,
					Size: -1, ModTime: mod, Source: reason, Reason: reason,
					Selectable: false,
				})
				continue
			}
			size, mod, files, locked, approx := s.measure(path)
			// 在用/活动保护（活动层）：近期有文件活动的目录视为在用，
			// 即使名字层没命中（如系统服务改名、应用刚卸载）也不列可清理。
			if !locked {
				if reason := s.activityProtection(mod, approx); reason != "" {
					res.Protected = append(res.Protected, Item{
						Path: path, Name: name, Root: root.Path, Type: TypeProtected,
						Size: size, SizeApprox: approx, ModTime: mod,
						Source: reason, Reason: reason, Selectable: false,
					})
					continue
				}
			}
			item := Item{
				Path: path, Name: name, Root: root.Path,
				Size: size, SizeApprox: approx, ModTime: mod,
				Source: suspectedSource(name, root.Kind, hasInstalledList),
			}
			switch {
			case locked:
				item.Type = TypeLocked
				item.Selectable = false
				item.Reason = "无权限读取（helper 应能读到，出现此项请重启墨清并反馈日志）"
				item.Source = "无权限，来源未知"
			case files == 0:
				item.Type = TypeEmpty
				item.Selectable = true
				item.Source = "空目录（平台保留壳或卸载后残留）"
			case root.Kind == "appshare" || root.Kind == "authorized":
				item.Type = TypeShare
				item.Selectable = true
			default:
				item.Type = TypeOrphan
				item.Selectable = true
			}
			if !root.Writable && item.Selectable {
				item.Selectable = false
				item.Reason = "所在目录不可写（helper 应能写，出现此项请重启墨清并反馈日志）"
			}
			res.Items = append(res.Items, item)
			res.TotalSize += size
		}
	}
	// 剔除标记为空的探测根
	kept := roots[:0]
	for _, r := range roots {
		if r.Path != "" {
			kept = append(kept, r)
			if r.NeedAuth {
				res.NeedAuth = true
			}
		}
	}
	res.Roots = kept
	res.ProtectedCount = len(res.Protected)
	sort.Slice(res.Items, func(i, j int) bool { return res.Items[i].Size > res.Items[j].Size })
	sort.Slice(res.Protected, func(i, j int) bool { return res.Protected[i].Path < res.Protected[j].Path })

	protectNote := "在用/活动目录（系统保留如 fnos-audit、已装应用、进程占用、近期有文件活动）" +
		"一律保护，只在下方「已保护/在用」只读列表展示，永不列入可清理。"
	if hasInstalledList {
		res.Basis = "判定依据：已装应用为推断列表（" + strings.Join(basisParts, "；") +
			"）。" + protectNote + "拿不到飞牛权威已装列表，" +
			"可清理列表均为「疑似孤儿」，清理前请逐项人工确认。"
	} else {
		res.Basis = "判定依据：未找到可推断的已装应用列表（已装应用目录与程序同级目录均不可读）。" +
			protectNote + "可清理列表全部为「疑似孤儿，需人工确认」，请逐项核对后再清理；拿不准的不要勾选。"
	}
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

// ---------- 清理 ----------

// validateTarget 在清理时重新校验目标，绝不信任客户端传来的路径。
func (s *Scanner) validateTarget(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("路径必须是绝对路径")
	}
	clean := filepath.Clean(path)
	if clean != path {
		return fmt.Errorf("路径不规范")
	}
	if s.IsBlacklisted(clean) {
		return fmt.Errorf("命中系统黑名单，拒绝清理")
	}
	// 必须是某个扫描根的直接子项（防穿越、防删根目录本身）。
	roots := s.discoverRoots()
	parent := filepath.Dir(clean)
	realParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return fmt.Errorf("父目录不可达：%v", err)
	}
	matched := false
	for _, r := range roots {
		realRoot, err := filepath.EvalSymlinks(r.Path)
		if err != nil {
			continue
		}
		if realParent == realRoot {
			matched = true
			break
		}
	}
	if !matched {
		return fmt.Errorf("不在各卷 @appdata/@appshare 扫描根目录下，拒绝清理")
	}
	// 目标本身是 symlink 时只删链接本身（Remove/RemoveAll 不跟随），
	// 但仍要确认它不是指向受保护位置的链接被误当目录处理——链接本身
	// 删除不影响目标，允许。
	info, err := os.Lstat(clean)
	if err != nil {
		return fmt.Errorf("目标不存在：%v", err)
	}
	_ = info
	// 在用/活动保护复查（helper 纵深防御）：与扫描同一套判定，
	// 即使客户端绕过界面直接传路径，受保护目录也一律拒绝。
	if reason := s.nameProtection(clean, filepath.Base(clean), s.buildProtectCtx()); reason != "" {
		return fmt.Errorf("受保护的在用目录（%s），拒绝清理", reason)
	}
	// 无权限条目不清理（看不清内容就不动）
	_, mod, _, locked, approx := s.measure(clean)
	if locked {
		return fmt.Errorf("无权限读取该目录，拒绝清理")
	}
	if reason := s.activityProtection(mod, approx); reason != "" {
		return fmt.Errorf("受保护的在用目录（%s），拒绝清理", reason)
	}
	if !writable(parent) {
		return fmt.Errorf("所在目录不可写，拒绝清理")
	}
	return nil
}

func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return time.Now().Format("20060102-150405") + "-" + hex.EncodeToString(b[:4])
}

func (s *Scanner) trashDir() string { return filepath.Join(s.cfg.DataDir, "trash") }
func (s *Scanner) recordsPath() string {
	return filepath.Join(s.cfg.DataDir, "records.json")
}

func (s *Scanner) loadRecords() []Record {
	data, err := os.ReadFile(s.recordsPath())
	if err != nil {
		return nil
	}
	var recs []Record
	_ = json.Unmarshal(data, &recs)
	return recs
}

func (s *Scanner) appendRecord(rec Record) {
	recs := append([]Record{rec}, s.loadRecords()...)
	if len(recs) > 200 {
		recs = recs[:200]
	}
	_ = os.MkdirAll(s.cfg.DataDir, 0o755)
	data, _ := json.MarshalIndent(recs, "", "  ")
	tmp := s.recordsPath() + ".tmp"
	if os.WriteFile(tmp, data, 0o600) == nil {
		_ = os.Rename(tmp, s.recordsPath())
	}
}

func (s *Scanner) Records() []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	recs := s.loadRecords()
	if recs == nil {
		return []Record{}
	}
	return recs
}

// movePath 的第一个返回值表示目标已完整落地。此后即便源端清理失败，
// 也必须保留目标，源端可能已被部分删除。
func movePath(src, dst string) (bool, error) {
	if err := os.Rename(src, dst); err == nil {
		return true, nil
	} else if !errors.Is(err, syscall.EXDEV) {
		return false, err
	}
	return copyAcrossVolumes(src, dst, os.RemoveAll)
}

func copyAcrossVolumes(src, dst string, removeSource func(string) error) (bool, error) {
	stage, err := os.MkdirTemp(filepath.Dir(dst), ".inkclean-copy-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(stage)
	tmp := filepath.Join(stage, "payload")
	if err := copyTree(src, tmp); err != nil {
		return false, err
	}
	if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			err = os.ErrExist
		}
		return false, err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return false, err
	}
	return true, removeSource(src)
}

func copyTree(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		return os.Symlink(target, dst)
	}
	if info.IsDir() {
		if err := os.MkdirAll(dst, info.Mode().Perm()); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := copyTree(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("不支持的特殊文件：%s", src)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// 先写元数据，再发布载荷。以固定路径保存，原名即使是 meta.json 也不会冲突。
func (s *Scanner) putTrash(meta TrashEntry, move func(string, string) (bool, error)) (bool, error) {
	if err := os.MkdirAll(s.trashDir(), 0o755); err != nil {
		return false, err
	}
	dir := filepath.Join(s.trashDir(), meta.ID)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return false, err
	}
	meta.Format = 2
	data, err := json.MarshalIndent(meta, "", "  ")
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, "meta.json"), data, 0o600)
	}
	if err != nil {
		_ = os.RemoveAll(dir)
		return false, err
	}
	complete, err := move(meta.OriginalPath, filepath.Join(dir, "payload"))
	if !complete {
		_ = os.RemoveAll(dir)
	}
	return complete, err
}

func trashPayload(dir string, meta TrashEntry) (string, error) {
	if meta.ID != filepath.Base(dir) || meta.Name != filepath.Base(meta.OriginalPath) || meta.Name == "." || meta.Name == ".." || meta.Name == "/" {
		return "", fmt.Errorf("回收站元数据与条目不一致")
	}
	switch meta.Format {
	case 0:
		if meta.Name == "meta.json" {
			return "", fmt.Errorf("旧版回收站元数据与文件同名，无法恢复原始内容")
		}
		return filepath.Join(dir, meta.Name), nil
	case 2:
		return filepath.Join(dir, "payload"), nil
	default:
		return "", fmt.Errorf("不支持的回收站格式")
	}
}

// Clean 清理所选路径。mode=trash 移入回收站（默认），mode=delete 直接删除。
// 逐项校验、逐项记录；单项失败不影响其他项，但会在记录里如实标注。
func (s *Scanner) Clean(paths []string, mode, actor string) (Record, error) {
	if mode != ModeTrash && mode != ModeDelete {
		return Record{}, fmt.Errorf("未知清理方式")
	}
	if len(paths) == 0 {
		return Record{}, fmt.Errorf("未选择任何残留")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := Record{ID: newID(), Time: time.Now(), Actor: actor, Action: "clean", Mode: mode}
	for _, p := range paths {
		ri := RecordItem{Path: p}
		if err := s.validateTarget(p); err != nil {
			ri.Error = err.Error()
			rec.Items = append(rec.Items, ri)
			continue
		}
		size, _, _, _, _ := s.measure(p)
		ri.Size = size
		if mode == ModeDelete {
			if err := os.RemoveAll(p); err != nil {
				ri.Error = err.Error()
			} else {
				ri.OK = true
			}
		} else {
			meta := TrashEntry{
				ID: newID(), OriginalPath: p, Name: filepath.Base(p),
				Size: size, DeletedAt: time.Now(), Actor: actor,
			}
			complete, err := s.putTrash(meta, movePath)
			if complete {
				ri.TrashID = meta.ID
			}
			switch {
			case err == nil:
				ri.OK = true
			case complete:
				ri.Error = "回收站已保留完整副本，原位置清理不完整：" + err.Error()
			default:
				ri.Error = err.Error()
			}
		}
		if ri.OK {
			rec.TotalSize += ri.Size
		}
		rec.Items = append(rec.Items, ri)
	}
	s.appendRecord(rec)
	return rec, nil
}

// ---------- 回收站 ----------

var trashIDRe = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[0-9a-f]{8}$`)

func (s *Scanner) TrashList() []TrashEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.trashListLocked()
}

func (s *Scanner) trashListLocked() []TrashEntry {
	out := []TrashEntry{}
	entries, err := os.ReadDir(s.trashDir())
	if err != nil {
		return out
	}
	for _, e := range entries {
		if !e.IsDir() || !trashIDRe.MatchString(e.Name()) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.trashDir(), e.Name(), "meta.json"))
		if err != nil {
			continue
		}
		var meta TrashEntry
		if json.Unmarshal(data, &meta) != nil || meta.ID != e.Name() {
			continue
		}
		if meta.Format == 2 {
			if _, err := os.Lstat(filepath.Join(s.trashDir(), meta.ID, "payload")); err != nil {
				continue
			}
		}
		out = append(out, meta)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DeletedAt.After(out[j].DeletedAt) })
	return out
}

func (s *Scanner) Restore(id, actor string) (Record, error) {
	if !trashIDRe.MatchString(id) {
		return Record{}, fmt.Errorf("回收站条目 id 不合法")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := filepath.Join(s.trashDir(), id)
	data, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		return Record{}, fmt.Errorf("回收站条目不存在")
	}
	var meta TrashEntry
	if err := json.Unmarshal(data, &meta); err != nil {
		return Record{}, fmt.Errorf("回收站元数据损坏")
	}
	rec := Record{ID: newID(), Time: time.Now(), Actor: actor, Action: "restore"}
	ri := RecordItem{Path: meta.OriginalPath, Size: meta.Size, TrashID: id}
	// 恢复目标同样过白名单：必须是扫描根的直接子项、不在黑名单、
	// 不是已装/运行中/自身（元数据被篡改也不能把文件写到任意位置）。
	if err := s.validateRestoreTarget(meta.OriginalPath); err != nil {
		ri.Error = err.Error()
		rec.Items = append(rec.Items, ri)
		s.appendRecord(rec)
		return rec, err
	}
	src, err := trashPayload(dir, meta)
	if err != nil {
		return Record{}, err
	}
	if _, err := os.Lstat(meta.OriginalPath); err == nil {
		ri.Error = "原位置已存在同名目录，未覆盖；请先处理原位置再恢复"
		rec.Items = append(rec.Items, ri)
		s.appendRecord(rec)
		return rec, fmt.Errorf("%s", ri.Error)
	}
	if err := os.MkdirAll(filepath.Dir(meta.OriginalPath), 0o755); err != nil {
		ri.Error = err.Error()
		rec.Items = append(rec.Items, ri)
		s.appendRecord(rec)
		return rec, err
	}
	if complete, err := movePath(src, meta.OriginalPath); err != nil {
		if complete {
			err = fmt.Errorf("原位置已完整恢复，清理回收站残留失败：%w", err)
		}
		ri.Error = err.Error()
		rec.Items = append(rec.Items, ri)
		s.appendRecord(rec)
		return rec, err
	}
	_ = os.RemoveAll(dir)
	ri.OK = true
	rec.TotalSize = meta.Size
	rec.Items = append(rec.Items, ri)
	s.appendRecord(rec)
	return rec, nil
}

func (s *Scanner) EmptyTrash(actor string) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.trashListLocked()
	rec := Record{ID: newID(), Time: time.Now(), Actor: actor, Action: "empty-trash"}
	for _, meta := range list {
		ri := RecordItem{Path: meta.OriginalPath, Size: meta.Size, TrashID: meta.ID}
		if err := os.RemoveAll(filepath.Join(s.trashDir(), meta.ID)); err != nil {
			ri.Error = err.Error()
		} else {
			ri.OK = true
			rec.TotalSize += meta.Size
		}
		rec.Items = append(rec.Items, ri)
	}
	s.appendRecord(rec)
	return rec, nil
}

// validateRestoreTarget 校验回收站恢复目标（原位置不存在时也要校验，
// 因此不复用要求目标存在的 validateTarget）。
func (s *Scanner) validateRestoreTarget(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("恢复目标路径不合法，拒绝恢复")
	}
	if s.IsBlacklisted(path) {
		return fmt.Errorf("恢复目标命中系统黑名单，拒绝恢复")
	}
	parent := filepath.Dir(path)
	realParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return fmt.Errorf("恢复目标父目录不可达：%v", err)
	}
	matched := false
	for _, r := range s.discoverRoots() {
		if realRoot, err := filepath.EvalSymlinks(r.Path); err == nil && realParent == realRoot {
			matched = true
			break
		}
	}
	if !matched {
		return fmt.Errorf("恢复目标不在各卷 @appdata/@appshare 下，拒绝恢复")
	}
	if reason := s.nameProtection(path, filepath.Base(path), s.buildProtectCtx()); reason != "" {
		return fmt.Errorf("恢复目标是受保护的在用目录（%s），拒绝恢复", reason)
	}
	return nil
}
