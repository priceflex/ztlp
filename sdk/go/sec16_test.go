package ztlp

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestIdentitySaveOverwritePermissions ensures that when Save() is called on an
// existing file with weaker permissions (0644), the resulting file ends up with
// strict 0600 perms so private keys are never exposed to other local users.
// This fixes SEC-16 (CWE-732).
func TestIdentitySaveOverwritePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permissions are not enforced on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "identity.json")

	// Pre-create destination with readable-by-group-and-world perms.
	if err := os.WriteFile(path, []byte("dummy"), 0644); err != nil {
		t.Fatalf("pre-create: %v", err)
	}
	// Explicitly chmod to 0644 so restrictive process umasks (e.g. 0077) do not mask the fixture.
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatalf("chmod fixture: %v", err)
	}

	// Verify it started at 0644.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat after create: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0644 {
		t.Errorf("initial perms: got %o, want 0644", perm)
	}

	// Generate identity and save over it.
	orig, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	if err := orig.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// The new file MUST be 0600 (owner rw only), NOT the old 0644.
	info, err = os.Stat(path)
	if err != nil {
		t.Fatalf("stat after Save: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Errorf("permissions after Save: got %o, want 0600", perm)
	}

	// Verify round-trip still works.
	loaded, err := LoadIdentity(path)
	if err != nil {
		t.Fatalf("LoadIdentity: %v", err)
	}
	if orig.NodeID != loaded.NodeID {
		t.Error("NodeID mismatch")
	}
	if string(orig.StaticPrivateKey) != string(loaded.StaticPrivateKey) {
		t.Error("StaticPrivateKey mismatch")
	}
	if string(orig.StaticPublicKey) != string(loaded.StaticPublicKey) {
		t.Error("StaticPublicKey mismatch")
	}
}