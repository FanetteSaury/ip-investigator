package store_test

import (
	"path/filepath"
	"testing"

	"ip-investigator/internal/store"
)

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	dir := t.TempDir()
	s, err := store.New(
		filepath.Join(dir, "test.db"),
		filepath.Join(dir, "test.key"),
	)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestSaveAndGetKey(t *testing.T) {
	s := newTestStore(t)

	err := s.SaveKey("session-1", "virustotal", "vt-api-key-12345")
	if err != nil {
		t.Fatalf("save: %v", err)
	}

	got, err := s.GetKey("session-1", "virustotal")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got != "vt-api-key-12345" {
		t.Errorf("expected %q, got %q", "vt-api-key-12345", got)
	}
}

func TestGetKey_NotFound(t *testing.T) {
	s := newTestStore(t)

	got, err := s.GetKey("nonexistent", "virustotal")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got != "" {
		t.Errorf("expected empty, got %q", got)
	}
}

func TestSaveKey_Upsert(t *testing.T) {
	s := newTestStore(t)

	s.SaveKey("s1", "vt", "old-key")
	s.SaveKey("s1", "vt", "new-key")

	got, _ := s.GetKey("s1", "vt")
	if got != "new-key" {
		t.Errorf("expected %q, got %q", "new-key", got)
	}
}

func TestDeleteKey(t *testing.T) {
	s := newTestStore(t)

	s.SaveKey("s1", "vt", "key")
	s.DeleteKey("s1", "vt")

	got, _ := s.GetKey("s1", "vt")
	if got != "" {
		t.Errorf("expected empty after delete, got %q", got)
	}
}

func TestHasKey(t *testing.T) {
	s := newTestStore(t)

	has, _ := s.HasKey("s1", "vt")
	if has {
		t.Error("expected false before save")
	}

	s.SaveKey("s1", "vt", "key")
	has, _ = s.HasKey("s1", "vt")
	if !has {
		t.Error("expected true after save")
	}
}

func TestSessionIsolation(t *testing.T) {
	s := newTestStore(t)

	s.SaveKey("session-A", "vt", "key-A")
	s.SaveKey("session-B", "vt", "key-B")

	gotA, _ := s.GetKey("session-A", "vt")
	gotB, _ := s.GetKey("session-B", "vt")

	if gotA != "key-A" {
		t.Errorf("session A: expected %q, got %q", "key-A", gotA)
	}
	if gotB != "key-B" {
		t.Errorf("session B: expected %q, got %q", "key-B", gotB)
	}
}

func TestMultipleProviders(t *testing.T) {
	s := newTestStore(t)

	s.SaveKey("s1", "virustotal", "vt-key")
	s.SaveKey("s1", "abuseipdb", "abuse-key")

	vt, _ := s.GetKey("s1", "virustotal")
	abuse, _ := s.GetKey("s1", "abuseipdb")

	if vt != "vt-key" {
		t.Errorf("vt: expected %q, got %q", "vt-key", vt)
	}
	if abuse != "abuse-key" {
		t.Errorf("abuse: expected %q, got %q", "abuse-key", abuse)
	}
}
