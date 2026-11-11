// Package ctap2 implements FIDO2.0 with TPM-backed credentials and local user verification.
package ctap2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"log"
	"math/big"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/psanford/tpm-fido/internal/authstate"
)

const (
	OK                   byte = 0x00
	InvalidCommand       byte = 0x01
	InvalidParameter     byte = 0x02
	InvalidLength        byte = 0x03
	UnexpectedType       byte = 0x11
	InvalidCBOR          byte = 0x12
	MissingParameter     byte = 0x14
	CredentialExcluded   byte = 0x19
	UnsupportedAlgorithm byte = 0x26
	OperationDenied      byte = 0x27
	KeyStoreFull         byte = 0x28
	UnsupportedOption    byte = 0x2b
	InvalidOption        byte = 0x2c
	KeepaliveCancel      byte = 0x2d
	NoCredentials        byte = 0x2e
	NotAllowed           byte = 0x30
	PINAuthInvalid       byte = 0x33
	PINNotSet            byte = 0x35
	Other                byte = 0x7f
)

// Keep a request below Linux UHID's bounded output-event queue. Unlike USB,
// local hidraw writers can send an entire message without USB polling delays.
// Browsers use this advertised bound when batching credential descriptors.
const MaxMessageSize = 1024

var aaguid = []byte{0x90, 0xb1, 0x5e, 0x5a, 0x3f, 0x7c, 0x49, 0x98, 0xb4, 0x8f, 0x20, 0xf5, 0x4b, 0x83, 0xd8, 0x21}
var enc, _ = cbor.CTAP2EncOptions().EncMode()
var dec, _ = (cbor.DecOptions{
	DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden,
	TagsMd: cbor.TagsForbidden, MaxNestedLevels: 16, MaxArrayElements: 1024, MaxMapPairs: 128,
}).DecMode()

type Signer interface {
	RegisterKey([]byte) ([]byte, *big.Int, *big.Int, error)
	SignASN1([]byte, []byte, []byte) ([]byte, error)
}
type VerifyFunc func(context.Context, string) error
type Authenticator struct {
	mu      sync.Mutex
	signer  Signer
	state   *authstate.Store
	verify  VerifyFunc
	pending *assertions
}
type assertions struct {
	channel     uint32
	deadline    time.Time
	credentials []authstate.Credential
	hash        []byte
	rpHash      [32]byte
	flags       byte
}

func New(signer Signer, state *authstate.Store, verify VerifyFunc) *Authenticator {
	return &Authenticator{signer: signer, state: state, verify: verify}
}
func response(status byte, value interface{}) []byte {
	if status != OK || value == nil {
		return []byte{status}
	}
	raw, err := enc.Marshal(value)
	if err != nil {
		return []byte{Other}
	}
	return append([]byte{OK}, raw...)
}
func (a *Authenticator) Handle(ctx context.Context, channel uint32, raw []byte) []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(raw) == 0 || len(raw) > MaxMessageSize {
		return response(InvalidLength, nil)
	}
	if raw[0] != 0x08 {
		a.pending = nil
	}
	if ctx.Err() != nil {
		return response(KeepaliveCancel, nil)
	}
	switch raw[0] {
	case 0x04:
		if len(raw) != 1 {
			return response(InvalidLength, nil)
		}
		return response(OK, map[int]interface{}{
			1: []string{"U2F_V2", "FIDO_2_0"}, 3: aaguid,
			4: map[string]bool{"rk": true, "up": true, "uv": a.verify != nil, "plat": false}, 5: MaxMessageSize,
		})
	case 0x01, 0x02:
		var params map[int]cbor.RawMessage
		if len(raw) < 2 || raw[1]>>5 != 5 {
			return response(InvalidCBOR, nil)
		}
		if err := dec.Unmarshal(raw[1:], &params); err != nil {
			return response(InvalidCBOR, nil)
		}
		if raw[0] == 1 {
			return a.makeCredential(ctx, params)
		}
		return a.getAssertion(ctx, channel, params)
	case 0x08:
		if len(raw) != 1 {
			return response(InvalidLength, nil)
		}
		p := a.pending
		if p == nil || p.channel != channel || time.Now().After(p.deadline) || len(p.credentials) == 0 {
			a.pending = nil
			return response(NotAllowed, nil)
		}
		cred := p.credentials[0]
		p.credentials = p.credentials[1:]
		result := a.assert(ctx, cred, p.rpHash, p.hash, p.flags, 0)
		if len(p.credentials) == 0 || result[0] != OK {
			a.pending = nil
		}
		return result
	case 0x07:
		// Do not expose a remote operation that destroys the user's existing keys.
		return response(OperationDenied, nil)
	default:
		return response(InvalidCommand, nil)
	}
}

type descriptor struct {
	Type string `cbor:"type"`
	ID   []byte `cbor:"id"`
}
type rpEntity struct {
	ID string `cbor:"id"`
}
type algorithm struct {
	Type string `cbor:"type"`
	Alg  int    `cbor:"alg"`
}

func field(m map[int]cbor.RawMessage, key int, out interface{}, required bool) byte {
	raw, ok := m[key]
	if !ok {
		if required {
			return MissingParameter
		}
		return OK
	}
	if len(raw) == 0 || raw[0] == 0xf6 {
		return UnexpectedType
	}
	if err := dec.Unmarshal(raw, out); err != nil {
		return UnexpectedType
	}
	return OK
}
func validateDescriptors(list []descriptor) byte {
	for _, d := range list {
		if d.Type == "" || len(d.ID) == 0 {
			return InvalidParameter
		}
	}
	return OK
}
func (a *Authenticator) consent(ctx context.Context, rp string) byte {
	if a.verify == nil {
		return UnsupportedOption
	}
	err := a.verify(ctx, rp)
	if ctx.Err() != nil {
		return KeepaliveCancel
	}
	if err != nil {
		log.Printf("passkey verification: %v", err)
		return OperationDenied
	}
	return OK
}
func (a *Authenticator) known(id []byte, rp [32]byte) bool {
	if len(id) == 0 || len(id) > 255 {
		return false
	}
	dummy := sha256.Sum256([]byte("tpm-fido credential ownership probe"))
	_, err := a.signer.SignASN1(id, rp[:], dummy[:])
	return err == nil
}

// An empty pinAuth is the CTAP2.0 authenticator-selection handshake, used by
// browsers even with built-in UV. It requires a user gesture, then PIN_NOT_SET;
// it must neither create a credential nor try to validate a nonexistent MAC.
func (a *Authenticator) selectWithPINAuth(ctx context.Context, p map[int]cbor.RawMessage, key int, rp string) byte {
	var auth []byte
	if status := field(p, key, &auth, true); status != OK {
		return status
	}
	if len(auth) != 0 {
		return PINAuthInvalid
	}
	if status := a.consent(ctx, rp); status != OK {
		return status
	}
	return PINNotSet
}
func (a *Authenticator) makeCredential(ctx context.Context, p map[int]cbor.RawMessage) []byte {
	var hash []byte
	var rp rpEntity
	var user authstate.User
	var algorithms []algorithm
	var exclude []descriptor
	var options map[string]bool
	var extensions map[string]cbor.RawMessage
	for _, f := range []struct {
		k        int
		out      interface{}
		required bool
	}{
		{1, &hash, true}, {2, &rp, true}, {3, &user, true}, {4, &algorithms, true}, {5, &exclude, false}, {6, &extensions, false}, {7, &options, false},
	} {
		if status := field(p, f.k, f.out, f.required); status != OK {
			return response(status, nil)
		}
	}
	if len(hash) != 32 || len(rp.ID) == 0 || len(rp.ID) > 253 || len(user.ID) == 0 || len(user.ID) > 64 || len(algorithms) == 0 {
		return response(InvalidParameter, nil)
	}
	if status := validateDescriptors(exclude); status != OK {
		return response(status, nil)
	}
	if _, ok := options["up"]; ok {
		return response(InvalidOption, nil)
	}
	if _, ok := p[8]; ok {
		return response(a.selectWithPINAuth(ctx, p, 8, rp.ID), nil)
	}
	supported := false
	for _, alg := range algorithms {
		if alg.Type == "public-key" && alg.Alg == -7 {
			supported = true
		}
	}
	if !supported {
		return response(UnsupportedAlgorithm, nil)
	}
	if status := a.consent(ctx, rp.ID); status != OK {
		return response(status, nil)
	}
	rpHash := sha256.Sum256([]byte(rp.ID))
	for _, c := range exclude {
		if c.Type == "public-key" && a.known(c.ID, rpHash) {
			return response(CredentialExcluded, nil)
		}
	}
	if ctx.Err() != nil {
		return response(KeepaliveCancel, nil)
	}
	id, x, y, err := a.signer.RegisterKey(rpHash[:])
	if err != nil {
		log.Printf("passkey registration: %v", err)
		return response(Other, nil)
	}
	if len(id) == 0 || len(id) > 255 || x == nil || y == nil {
		return response(Other, nil)
	}
	public, err := enc.Marshal(map[int]interface{}{1: 2, 3: -7, -1: 1, -2: x.FillBytes(make([]byte, 32)), -3: y.FillBytes(make([]byte, 32))})
	if err != nil {
		return response(Other, nil)
	}
	// Registration starts at zero; assertions share the durable global counter.
	auth := authData(rpHash, 0x45, 0)
	auth = append(auth, aaguid...)
	auth = append(auth, byte(len(id)>>8), byte(len(id)))
	auth = append(auth, id...)
	auth = append(auth, public...)
	digest := sha256.Sum256(append(append([]byte{}, auth...), hash...))
	sig, err := a.signer.SignASN1(id, rpHash[:], digest[:])
	if err != nil {
		return response(Other, nil)
	}
	if ctx.Err() != nil {
		return response(KeepaliveCancel, nil)
	}
	if options["rk"] {
		if err := a.state.Put(authstate.Credential{ID: id, RPID: rp.ID, User: user}); err != nil {
			log.Printf("save passkey: %v", err)
			return response(KeyStoreFull, nil)
		}
	}
	// Packed self attestation proves possession without pretending to be certified hardware.
	return response(OK, map[int]interface{}{1: "packed", 2: auth, 3: map[string]interface{}{"alg": -7, "sig": sig}})
}
func (a *Authenticator) getAssertion(ctx context.Context, channel uint32, p map[int]cbor.RawMessage) []byte {
	var rp string
	var hash []byte
	var allow []descriptor
	var options map[string]bool
	var extensions map[string]cbor.RawMessage
	for _, f := range []struct {
		k        int
		out      interface{}
		required bool
	}{
		{1, &rp, true}, {2, &hash, true}, {3, &allow, false}, {4, &extensions, false}, {5, &options, false},
	} {
		if status := field(p, f.k, f.out, f.required); status != OK {
			return response(status, nil)
		}
	}
	if len(hash) != 32 || len(rp) == 0 || len(rp) > 253 {
		return response(InvalidParameter, nil)
	}
	if status := validateDescriptors(allow); status != OK {
		return response(status, nil)
	}
	if _, ok := options["rk"]; ok {
		return response(InvalidOption, nil)
	}
	if _, ok := p[6]; ok {
		return response(a.selectWithPINAuth(ctx, p, 6, rp), nil)
	}
	up := true
	if v, ok := options["up"]; ok {
		up = v
	}
	flags := byte(0)
	// Session authentication also supplies user presence. No UV bit is set for silent probes.
	if up || options["uv"] {
		if status := a.consent(ctx, rp); status != OK {
			return response(status, nil)
		}
		flags = 0x05
	}
	rpHash := sha256.Sum256([]byte(rp))
	var matches []authstate.Credential
	resident := a.state.Find(rp)
	if len(allow) > 0 {
		for _, d := range allow {
			if d.Type != "public-key" {
				continue
			}
			if a.known(d.ID, rpHash) {
				c := authstate.Credential{ID: d.ID, RPID: rp}
				for _, r := range resident {
					if bytes.Equal(r.ID, d.ID) {
						c = r
						break
					}
				}
				matches = append(matches, c)
				break
			}
		}
	} else {
		// Do not enumerate resident account identities without verified interaction.
		if flags&4 == 0 {
			return response(OperationDenied, nil)
		}
		for _, c := range resident {
			if a.known(c.ID, rpHash) {
				matches = append(matches, c)
			}
		}
	}
	if ctx.Err() != nil {
		return response(KeepaliveCancel, nil)
	}
	if len(matches) == 0 {
		return response(NoCredentials, nil)
	}
	result := a.assert(ctx, matches[0], rpHash, hash, flags, len(matches))
	if result[0] == OK && len(matches) > 1 {
		a.pending = &assertions{channel: channel, deadline: time.Now().Add(30 * time.Second), credentials: matches[1:], hash: hash, rpHash: rpHash, flags: flags}
	}
	return result
}
func authData(rp [32]byte, flags byte, counter uint32) []byte {
	b := make([]byte, 37)
	copy(b, rp[:])
	b[32] = flags
	binary.BigEndian.PutUint32(b[33:], counter)
	return b
}
func (a *Authenticator) assert(ctx context.Context, c authstate.Credential, rp [32]byte, hash []byte, flags byte, count int) []byte {
	if ctx.Err() != nil {
		return response(KeepaliveCancel, nil)
	}
	counter, err := a.state.NextCounter()
	if err != nil {
		log.Printf("persist signature counter: %v", err)
		return response(Other, nil)
	}
	auth := authData(rp, flags, counter)
	digest := sha256.Sum256(append(append([]byte{}, auth...), hash...))
	sig, err := a.signer.SignASN1(c.ID, rp[:], digest[:])
	if err != nil {
		log.Printf("passkey signature: %v", err)
		return response(Other, nil)
	}
	if ctx.Err() != nil {
		return response(KeepaliveCancel, nil)
	}
	result := map[int]interface{}{1: descriptor{Type: "public-key", ID: c.ID}, 2: auth, 3: sig}
	if len(c.User.ID) > 0 {
		user := c.User
		if flags&4 == 0 {
			user.Name = ""
			user.DisplayName = ""
		}
		result[4] = user
	}
	if count > 1 {
		result[5] = count
	}
	return response(OK, result)
}
