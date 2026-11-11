package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/psanford/tpm-fido/ctap2"
	"github.com/psanford/tpm-fido/fidohid"
	"github.com/psanford/tpm-fido/internal/authstate"
	"github.com/psanford/tpm-fido/memory"
	"github.com/psanford/tpm-fido/sitesignatures"
	"github.com/psanford/tpm-fido/tpm"
)

// Opt-in: creates a transient UHID device. Approval is stubbed ONLY in this test
// binary and restricted to a reserved test RP; production always uses polkit.
func TestHIDIntegration(t *testing.T) {
	mode := os.Getenv("TPM_FIDO_INTEGRATION")
	if mode == "" {
		t.Skip("set TPM_FIDO_INTEGRATION=memory or tpm; requires /dev/uhid and python-fido2")
	}
	var signer ctap2.Signer
	var err error
	if mode == "tpm" {
		signer, err = tpm.New("/dev/tpmrm0")
	} else if mode == "memory" {
		signer, err = memory.New()
	} else {
		t.Fatal("expected memory or tpm")
	}
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	state, err := authstate.Open(t.TempDir() + "/state")
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	app := sha256.Sum256([]byte("tpm-fido.integration.test"))
	verify := func(ctx context.Context, rp string) error {
		if rp == "cancel.integration.test" {
			<-ctx.Done()
			return ctx.Err()
		}
		if rp != "tpm-fido.integration.test" && rp != sitesignatures.FromAppParam(app) {
			return fmt.Errorf("not a test RP")
		}
		return nil
	}
	s := &server{signer: signer, state: state, verify: verify, root: ctx}
	s.fido2 = ctap2.New(signer, state, verify)
	name := fmt.Sprintf("tpm-fido-test-%d", os.Getpid())
	token, err := fidohid.New(ctx, name, s.handle)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); token.Run(ctx) }()
	defer func() { cancel(); <-done }()
	cmd := exec.CommandContext(ctx, "python3", "tests/hid_integration.py", name)
	output, err := cmd.CombinedOutput()
	t.Log(string(output))
	if err != nil {
		t.Fatal(err)
	}
}
