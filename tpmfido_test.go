package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"github.com/fxamacker/cbor/v2"
	"github.com/psanford/tpm-fido/ctap2"
	"github.com/psanford/tpm-fido/fidohid"
	"github.com/psanford/tpm-fido/internal/authstate"
	"github.com/psanford/tpm-fido/memory"
	"github.com/psanford/tpm-fido/statuscode"
	"testing"
)

func TestAutomaticApprovalWithoutPolkit(t *testing.T) {
	oldBackend, oldApproval := *backend, *insecureAutoApprove
	t.Cleanup(func() { *backend, *insecureAutoApprove = oldBackend, oldApproval })
	*backend, *insecureAutoApprove = "memory", true
	// No authentication executable can be found: successful operations must
	// come from the explicit override, not an available/cached polkit grant.
	t.Setenv("PATH", t.TempDir())
	s, err := newServer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer s.state.Close()
	call := func(cmd byte, params map[int]interface{}, want byte) map[int]cbor.RawMessage {
		t.Helper()
		body, err := cbor.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		out := s.handle(context.Background(), 1, fidohid.CmdCbor, append([]byte{cmd}, body...))
		if out[0] != want {
			t.Fatalf("command %x: status %x, want %x", cmd, out[0], want)
		}
		var result map[int]cbor.RawMessage
		if len(out) > 1 {
			if err := cbor.Unmarshal(out[1:], &result); err != nil {
				t.Fatal(err)
			}
		}
		return result
	}
	params := map[int]interface{}{
		1: make([]byte, 32), 2: map[string]string{"id": "approval.test"},
		3: authstate.User{ID: []byte{1}},
		4: []map[string]interface{}{{"type": "public-key", "alg": -7}},
		7: map[string]bool{"rk": true, "uv": true},
		8: []byte{}, 9: 1,
	}
	call(1, params, ctap2.PINNotSet) // Browser selection also skips prompts.
	delete(params, 8)
	delete(params, 9)
	call(1, params, ctap2.OK)
	result := call(2, map[int]interface{}{1: "approval.test", 2: make([]byte, 32), 5: map[string]bool{"uv": true}}, ctap2.OK)
	var auth []byte
	if err := cbor.Unmarshal(result[2], &auth); err != nil || len(auth) < 37 || auth[32] != 5 {
		t.Fatalf("automatic mode must preserve browser UP/UV compatibility: %x (%v)", auth, err)
	}
	app := sha256.Sum256([]byte("approval.test"))
	id := s.state.Find("approval.test")[0].ID
	data := append(make([]byte, 32), app[:]...)
	data = append(data, byte(len(id)))
	data = append(data, id...)
	out := s.handle(context.Background(), 1, fidohid.CmdMsg, u2fRequest(2, 3, data))
	if len(out) < 3 || out[0] != 1 || binary.BigEndian.Uint16(out[len(out)-2:]) != statuscode.NoError {
		t.Fatalf("automatic U2F approval failed: %x", out)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(s.verify(ctx, "approval.test"), context.Canceled) {
		t.Fatal("automatic approval ignored cancellation")
	}
	*insecureAutoApprove = false
	defaultServer, err := newServer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer defaultServer.state.Close()
	if err := defaultServer.verify(context.Background(), "approval.test"); err == nil {
		t.Fatal("default mode bypassed missing polkit")
	}
}

func u2fRequest(cmd, ctrl byte, data []byte) []byte {
	return append([]byte{0, cmd, ctrl, 0, 0, byte(len(data) >> 8), byte(len(data))}, data...)
}
func TestU2FDoesNotClaimUnverifiedPresence(t *testing.T) {
	signer, _ := memory.New()
	state, _ := authstate.Open("")
	s := &server{signer: signer, state: state, root: context.Background(), verify: func(context.Context, string) error { return errors.New("denied") }}
	app := sha256.Sum256([]byte("example.test"))
	hash := sha256.Sum256([]byte("challenge"))
	id, _, _, _ := signer.RegisterKey(app[:])
	data := append(append([]byte{}, hash[:]...), app[:]...)
	data = append(data, byte(len(id)))
	data = append(data, id...)
	for _, tc := range []struct {
		ctrl   byte
		status uint16
	}{{7, statuscode.ConditionsNotSatisfied}, {3, statuscode.WrongData}, {8, statuscode.NoError}} {
		out := s.handle(context.Background(), 1, fidohid.CmdMsg, u2fRequest(2, tc.ctrl, data))
		if status := binary.BigEndian.Uint16(out[len(out)-2:]); status != tc.status {
			t.Fatalf("ctrl %d: %x", tc.ctrl, out)
		}
		if tc.ctrl == 8 && out[0] != 0 {
			t.Fatal("silent signature claimed user presence")
		}
	}
	out := s.handle(context.Background(), 1, fidohid.CmdMsg, u2fRequest(1, 0, append(hash[:], app[:]...)))
	if !bytes.Equal(out, []byte{0x6a, 0x80}) {
		t.Fatal("registered without verification")
	}
}

type failingSigner struct {
	ctap2.Signer
	calls int
}

func (f *failingSigner) SignASN1(id, rp, digest []byte) ([]byte, error) {
	f.calls++
	if f.calls == 2 {
		return nil, errors.New("TPM unavailable")
	}
	return f.Signer.SignASN1(id, rp, digest)
}
func TestSigningFailureReturnsStatus(t *testing.T) {
	signer, _ := memory.New()
	state, _ := authstate.Open("")
	app := make([]byte, 32)
	id, _, _, _ := signer.RegisterKey(app)
	s := &server{signer: &failingSigner{Signer: signer}, state: state}
	data := append(make([]byte, 64), byte(len(id)))
	data = append(data, id...)
	out := s.handle(context.Background(), 1, fidohid.CmdMsg, u2fRequest(2, 8, data))
	if !bytes.Equal(out, []byte{0x6f, 0}) {
		t.Fatalf("backend error: %x", out)
	}
	// The server remains usable after a backend failure.
	out = s.handle(context.Background(), 1, fidohid.CmdMsg, u2fRequest(3, 0, nil))
	if !bytes.Equal(out, append([]byte("U2F_V2"), 0x90, 0)) {
		t.Fatal("server did not recover")
	}
}
