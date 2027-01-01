package clean

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTrashReservedNameAndLegacy(t *testing.T) {
	s, tmp := setup(t)
	root := filepath.Join(tmp, "vol1", "@appdata")
	for _, name := range []string{"meta.json", "payload", "legacy"} {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
			t.Fatal(err)
		}
		ageTree(t, path, 30)
		var id string
		if name == "legacy" {
			id = newID()
			dir := filepath.Join(s.trashDir(), id)
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			m, _ := json.Marshal(TrashEntry{ID: id, Name: name, OriginalPath: path})
			if err := os.WriteFile(filepath.Join(dir, "meta.json"), m, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path, filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		} else {
			rec, err := s.Clean([]string{path}, ModeTrash, "test")
			if err != nil || !rec.Items[0].OK {
				t.Fatalf("trash: %v %+v", err, rec)
			}
			id = rec.Items[0].TrashID
		}
		if list := s.TrashList(); len(list) != 1 || list[0].Name != name {
			t.Fatalf("list: %+v", list)
		}
		if _, err := s.Restore(id, "test"); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(path); err != nil || string(b) != "original" {
			t.Fatalf("%s restored %q: %v", name, b, err)
		}
	}
}

func TestCrossVolumePartialRemovalKeepsRecoverableCopy(t *testing.T) {
	s, tmp := setup(t)
	p := filepath.Join(tmp, "vol1", "@appdata", "fn-orphan")
	meta := TrashEntry{ID: newID(), Name: filepath.Base(p), OriginalPath: p}
	injected := errors.New("source removal failed")
	complete, err := s.putTrash(meta, func(src, dst string) (bool, error) {
		return copyAcrossVolumes(src, dst, func(path string) error {
			if err := os.Remove(filepath.Join(path, "sub", "log.txt")); err != nil {
				t.Fatal(err)
			}
			return injected
		})
	})
	if !complete || !errors.Is(err, injected) || len(s.TrashList()) != 1 {
		t.Fatalf("complete=%v err=%v entries=%v", complete, err, s.TrashList())
	}
	if _, err := s.Restore(meta.ID, "test"); err == nil {
		t.Fatal("must not overwrite partial source")
	}
	if err := os.Rename(p, p+".leftover"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Restore(meta.ID, "test"); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(p, "sub", "log.txt")); err != nil || string(b) != "hello" {
		t.Fatalf("missing restored data: %q %v", b, err)
	}
}

func TestCrossVolumeFailureDoesNotRemoveSource(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
	for _, p := range []string{src, dst} {
		if err := os.WriteFile(p, []byte(p), 0600); err != nil {
			t.Fatal(err)
		}
	}
	complete, err := copyAcrossVolumes(src, dst, func(string) error { t.Fatal("unexpected source cleanup"); return nil })
	if complete || !errors.Is(err, os.ErrExist) {
		t.Fatalf("complete=%v err=%v", complete, err)
	}
	for _, p := range []string{src, dst} {
		if b, e := os.ReadFile(p); e != nil || string(b) != p {
			t.Fatalf("file changed: %s", p)
		}
	}
}

func TestNestedActivityAndIncompleteScanBlockCleanup(t *testing.T) {
	for _, tc := range []string{"changed subdirectory", "walk limit"} {
		t.Run(tc, func(t *testing.T) {
			s, tmp := setup(t)
			p := filepath.Join(tmp, "vol1", "@appdata", "fn-orphan")
			if tc == "walk limit" {
				s.walkLimit = 1
			} else {
				now := time.Now()
				if err := os.Chtimes(filepath.Join(p, "sub"), now, now); err != nil {
					t.Fatal(err)
				}
			}
			if item := findProtected(s.Scan(), "fn-orphan"); item == nil || item.Selectable {
				t.Fatal("unprotected in scan")
			}
			for _, mode := range []string{ModeTrash, ModeDelete} {
				r, e := s.Clean([]string{p}, mode, "test")
				if e != nil || r.Items[0].OK || r.Items[0].Error == "" {
					t.Fatalf("cleanup %s: %v %+v", mode, e, r)
				}
			}
		})
	}
}
