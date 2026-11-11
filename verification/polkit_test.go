package verification

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestFreshVerificationRequired(t *testing.T) {
	for _, tc := range []struct {
		name, script string
		ok           bool
	}{
		{"allow-rule", "exit 0", false},
		{"cancelled", "exit 1", false},
		{"fresh-auth", `for arg in "$@"; do if [ "$arg" = "--allow-user-interaction" ]; then exit 0; fi; done; exit 1`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "pkcheck"), []byte("#!/bin/sh\n"+tc.script+"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir)
			err := Verify(context.Background(), "github.com")
			if (err == nil) != tc.ok {
				t.Fatalf("verify: %v", err)
			}
		})
	}
}

// Exercise the real CLI parser without asking polkit for authorization. This
// catches misspelled options even when a permissive test double accepts them.
func TestInstalledPkcheckArguments(t *testing.T) {
	path, err := exec.LookPath("pkcheck")
	if err != nil {
		t.Skip("pkcheck is not installed")
	}
	args := append(verificationArgs("1,0,0"), "--help")
	out, err := exec.Command(path, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("installed pkcheck rejected verification arguments: %v\n%s", err, out)
	}
}

func TestUnprivilegedVerificationDoesNotPassDetails(t *testing.T) {
	for _, arg := range verificationArgs("1,0,0") {
		if arg == "-d" || arg == "--detail" || arg == "--details" {
			t.Fatal("polkit rejects authorization details from an unprivileged service")
		}
	}
}
