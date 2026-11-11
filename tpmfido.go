package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/psanford/tpm-fido/attestation"
	"github.com/psanford/tpm-fido/ctap2"
	"github.com/psanford/tpm-fido/fidoauth"
	"github.com/psanford/tpm-fido/fidohid"
	"github.com/psanford/tpm-fido/internal/authstate"
	"github.com/psanford/tpm-fido/memory"
	"github.com/psanford/tpm-fido/sitesignatures"
	"github.com/psanford/tpm-fido/statuscode"
	"github.com/psanford/tpm-fido/tpm"
	"github.com/psanford/tpm-fido/verification"
)

var backend = flag.String("backend", "tpm", "tpm|memory (memory credentials do not survive restart)")
var device = flag.String("device", "/dev/tpmrm0", "TPM device path")
var stateDir = flag.String("state-dir", "", "private credential state directory (default: $XDG_DATA_HOME/tpm-fido)")
var deviceName = flag.String("name", "tpm-fido", "HID device name")
var insecureAutoApprove = flag.Bool("insecure-auto-approve", false, "skip all human verification and automatically assert presence/verification")

func main() {
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s, err := newServer(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer s.state.Close()
	token, err := fidohid.New(ctx, *deviceName, s.handle)
	if err != nil {
		log.Fatal(err)
	}
	if *insecureAutoApprove {
		log.Printf("ready: FIDO2 passkeys and U2F; insecure automatic approval enabled (no human verification)")
	} else {
		log.Printf("ready: FIDO2 passkeys and U2F; user verification via polkit")
	}
	token.Run(ctx)
}

type server struct {
	signer     ctap2.Signer
	state      *authstate.Store
	fido2      *ctap2.Authenticator
	verify     ctap2.VerifyFunc
	root       context.Context
	presenceMu sync.Mutex
	presence   *presenceRequest
}
type presenceRequest struct {
	key      [32]byte
	result   chan error
	cancel   context.CancelFunc
	deadline time.Time
}

func newServer(ctx context.Context) (*server, error) {
	var signer ctap2.Signer
	var err error
	switch *backend {
	case "tpm":
		signer, err = tpm.New(*device)
	case "memory":
		signer, err = memory.New()
	default:
		return nil, fmt.Errorf("unknown backend %q", *backend)
	}
	if err != nil {
		return nil, err
	}
	dir := *stateDir
	if *backend == "memory" {
		dir = ""
	} else if dir == "" {
		base := os.Getenv("XDG_DATA_HOME")
		if base == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return nil, err
			}
			base = filepath.Join(home, ".local", "share")
		}
		dir = filepath.Join(base, "tpm-fido")
	}
	state, err := authstate.Open(dir)
	if err != nil {
		return nil, err
	}
	s := &server{signer: signer, state: state, verify: verification.Verify, root: ctx}
	if *insecureAutoApprove {
		// Explicit local policy override: preserve browser compatibility by
		// asserting UP/UV without a human gesture. Never enable by default.
		s.verify = func(ctx context.Context, _ string) error { return ctx.Err() }
	}
	s.fido2 = ctap2.New(signer, state, s.verify)
	return s, nil
}
func apdu(data []byte, status uint16) []byte {
	out := append([]byte{}, data...)
	return append(out, byte(status>>8), byte(status))
}
func (s *server) handle(ctx context.Context, channel uint32, cmd fidohid.CmdType, raw []byte) []byte {
	if cmd == fidohid.CmdCbor {
		started := time.Now()
		command := byte(0)
		if len(raw) > 0 {
			command = raw[0]
		}
		log.Printf("CTAP2 request command=0x%02x bytes=%d", command, len(raw))
		result := s.fido2.Handle(ctx, channel, raw)
		log.Printf("CTAP2 response command=0x%02x status=0x%02x duration=%s", command, result[0], time.Since(started).Round(time.Millisecond))
		return result
	}
	req, err := fidoauth.DecodeAuthenticatorRequest(raw)
	if err != nil {
		var decode *fidoauth.DecodeError
		if errors.As(err, &decode) {
			return apdu(nil, decode.Status)
		}
		return apdu(nil, statuscode.WrongData)
	}
	switch req.Command {
	case fidoauth.CmdVersion:
		return apdu([]byte("U2F_V2"), statuscode.NoError)
	case fidoauth.CmdRegister:
		return s.register(ctx, req)
	case fidoauth.CmdAuthenticate:
		return s.authenticate(ctx, req)
	default:
		return apdu(nil, statuscode.InsNotSupported)
	}
}

// U2F browsers poll for presence; answer within 600ms while the desktop prompt
// remains open. Approval is bound to the complete request and consumed once.
func (s *server) confirm(ctx context.Context, req *fidoauth.AuthenticatorRequest, app [32]byte) uint16 {
	s.presenceMu.Lock()
	defer s.presenceMu.Unlock()
	key := sha256.Sum256(append([]byte{req.Command, req.Param1}, req.Data...))
	if s.presence != nil && time.Now().After(s.presence.deadline) {
		s.presence.cancel()
		s.presence = nil
	}
	if s.presence != nil && s.presence.key != key {
		return statuscode.ConditionsNotSatisfied
	}
	if s.presence == nil {
		root := s.root
		if root == nil {
			root = context.Background()
		}
		promptCtx, cancel := context.WithTimeout(root, 2*time.Minute)
		pending := &presenceRequest{key: key, result: make(chan error, 1), cancel: cancel, deadline: time.Now().Add(2 * time.Minute)}
		s.presence = pending
		go func() {
			if s.verify == nil {
				pending.result <- errors.New("verification unavailable")
				return
			}
			pending.result <- s.verify(promptCtx, sitesignatures.FromAppParam(app))
		}()
	}
	timer := time.NewTimer(600 * time.Millisecond)
	defer timer.Stop()
	select {
	case err := <-s.presence.result:
		s.presence.cancel()
		s.presence = nil
		if err != nil {
			log.Printf("U2F presence verification: %v", err)
			return statuscode.WrongData
		}
		return statuscode.NoError
	case <-timer.C:
		return statuscode.ConditionsNotSatisfied
	case <-ctx.Done():
		return statuscode.ConditionsNotSatisfied
	}
}
func (s *server) authenticate(ctx context.Context, req *fidoauth.AuthenticatorRequest) []byte {
	auth := req.Authenticate
	probe := sha256.Sum256([]byte("tpm-fido U2F key ownership probe"))
	if _, err := s.signer.SignASN1(auth.KeyHandle, auth.ApplicationParam[:], probe[:]); err != nil {
		log.Printf("U2F credential unavailable for %s: %v", sitesignatures.FromAppParam(auth.ApplicationParam), err)
		return apdu(nil, statuscode.WrongData)
	}
	if auth.Ctrl == fidoauth.CtrlCheckOnly {
		return apdu(nil, statuscode.ConditionsNotSatisfied)
	}
	flags := byte(0)
	if auth.Ctrl == fidoauth.CtrlEnforeUserPresenceAndSign {
		if status := s.confirm(ctx, req, auth.ApplicationParam); status != statuscode.NoError {
			return apdu(nil, status)
		}
		flags = 1
	}
	counter, err := s.state.NextCounter()
	if err != nil {
		log.Printf("U2F counter: %v", err)
		return apdu(nil, statuscode.InternalError)
	}
	signed := make([]byte, 37)
	copy(signed, auth.ApplicationParam[:])
	signed[32] = flags
	binary.BigEndian.PutUint32(signed[33:], counter)
	digest := sha256.Sum256(append(signed, auth.ChallengeParam[:]...))
	sig, err := s.signer.SignASN1(auth.KeyHandle, auth.ApplicationParam[:], digest[:])
	if err != nil {
		log.Printf("U2F sign: %v", err)
		return apdu(nil, statuscode.InternalError)
	}
	if ctx.Err() != nil {
		return apdu(nil, statuscode.ConditionsNotSatisfied)
	}
	return apdu(append(signed[32:37:37], sig...), statuscode.NoError)
}
func (s *server) register(ctx context.Context, req *fidoauth.AuthenticatorRequest) []byte {
	reg := req.Register
	if status := s.confirm(ctx, req, reg.ApplicationParam); status != statuscode.NoError {
		return apdu(nil, status)
	}
	handle, x, y, err := s.signer.RegisterKey(reg.ApplicationParam[:])
	if err != nil {
		log.Printf("U2F register: %v", err)
		return apdu(nil, statuscode.InternalError)
	}
	if len(handle) > 255 {
		return apdu(nil, statuscode.InternalError)
	}
	public := elliptic.Marshal(elliptic.P256(), x, y)
	var signed bytes.Buffer
	signed.WriteByte(0)
	signed.Write(reg.ApplicationParam[:])
	signed.Write(reg.ChallengeParam[:])
	signed.Write(handle)
	signed.Write(public)
	digest := sha256.Sum256(signed.Bytes())
	sig, err := ecdsa.SignASN1(rand.Reader, attestation.PrivateKey, digest[:])
	if err != nil {
		return apdu(nil, statuscode.InternalError)
	}
	if ctx.Err() != nil {
		return apdu(nil, statuscode.ConditionsNotSatisfied)
	}
	var out bytes.Buffer
	out.WriteByte(5)
	out.Write(public)
	out.WriteByte(byte(len(handle)))
	out.Write(handle)
	out.Write(attestation.CertDer)
	out.Write(sig)
	return apdu(out.Bytes(), statuscode.NoError)
}
