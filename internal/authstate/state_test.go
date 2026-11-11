package authstate

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDurableCounterAndExclusiveLock(t *testing.T) {
	dir := t.TempDir() + "/state"
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := Open(dir); err == nil {
		other.Close()
		t.Fatal("allowed a second writer")
	}
	c1, err := s.NextCounter()
	if err != nil {
		t.Fatal(err)
	}
	c2, err := s.NextCounter()
	if err != nil || c2 <= c1 {
		t.Fatalf("non-monotonic counter %d %d %v", c1, c2, err)
	}
	if err := s.Put(Credential{ID: []byte{3}, RPID: "github.com", User: User{ID: []byte{1}}}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c3, err := s.NextCounter()
	if err != nil || c3 <= c2 {
		t.Fatal("counter rolled back on restart")
	}
	if len(s.Find("github.com")) != 1 {
		t.Fatal("credential not persisted")
	}
	info, err := os.Stat(filepath.Join(dir, "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatal("metadata permissions", info.Mode())
	}
}
func TestCorruptStateFailsClosed(t *testing.T) {
	dir := t.TempDir() + "/state"
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "credentials.json"), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(dir); err == nil {
		s.Close()
		t.Fatal("reset corrupt state")
	}
}
