package scanner

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCollectExecutablesNonRecursive(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "a.exe"))
	mustWriteFile(t, filepath.Join(root, "b.txt"))
	if err := os.Mkdir(filepath.Join(root, "child"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(root, "child", "c.exe"))

	got, err := CollectExecutables(root, false)
	if err != nil {
		t.Fatalf("CollectExecutables returned error: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 executable, got %d (%v)", len(got), got)
	}
	if filepath.Base(got[0]) != "a.exe" {
		t.Fatalf("expected top-level a.exe, got %v", got)
	}
}

func TestCollectExecutablesRecursive(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "a.exe"))
	if err := os.Mkdir(filepath.Join(root, "child"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(root, "child", "c.exe"))

	got, err := CollectExecutables(root, true)
	if err != nil {
		t.Fatalf("CollectExecutables returned error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 executables, got %d (%v)", len(got), got)
	}
}

func TestIsWithinDirectory(t *testing.T) {
	dir := filepath.Clean(`C:\tools`)
	if !IsWithinDirectory(filepath.Join(dir, "a.exe"), dir) {
		t.Fatal("expected file to be inside directory")
	}
	if IsWithinDirectory(`D:\tools\a.exe`, dir) {
		t.Fatal("expected file on another drive to be outside directory")
	}
}

func mustWriteFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("test"), 0o644); err != nil {
		t.Fatal(err)
	}
}
