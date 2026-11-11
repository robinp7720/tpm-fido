package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"github.com/psanford/tpm-fido/ctap2"
	"github.com/psanford/tpm-fido/fidohid"
	"github.com/psanford/tpm-fido/internal/authstate"
	"github.com/psanford/tpm-fido/memory"
	"github.com/psanford/tpm-fido/statuscode"
	"testing"
)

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
