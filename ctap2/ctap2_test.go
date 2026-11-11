package ctap2

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/psanford/tpm-fido/internal/authstate"
	"github.com/psanford/tpm-fido/memory"
)

func setup(t *testing.T, verify VerifyFunc) (*Authenticator, *authstate.Store) {
	t.Helper()
	signer, err := memory.New()
	if err != nil {
		t.Fatal(err)
	}
	state, err := authstate.Open("")
	if err != nil {
		t.Fatal(err)
	}
	return New(signer, state, verify), state
}
func invoke(t *testing.T, a *Authenticator, channel uint32, cmd byte, params interface{}, status byte) map[int]cbor.RawMessage {
	t.Helper()
	raw := []byte{cmd}
	if params != nil {
		b, err := enc.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, b...)
	}
	result := a.Handle(context.Background(), channel, raw)
	if result[0] != status {
		t.Fatalf("command %x status %x want %x; response %x", cmd, result[0], status, result)
	}
	var out map[int]cbor.RawMessage
	if len(result) > 1 {
		if err := dec.Unmarshal(result[1:], &out); err != nil {
			t.Fatal(err)
		}
	}
	return out
}
func makeParams(user byte) map[int]interface{} {
	return map[int]interface{}{1: bytes.Repeat([]byte{7}, 32), 2: map[string]interface{}{"id": "github.com"}, 3: authstate.User{ID: []byte{user}, Name: "robin", DisplayName: "Robin"}, 4: []algorithm{{"public-key", -7}}, 7: map[string]bool{"rk": true, "uv": true}}
}
func decodeBytes(t *testing.T, r map[int]cbor.RawMessage, k int) []byte {
	t.Helper()
	var b []byte
	if err := dec.Unmarshal(r[k], &b); err != nil {
		t.Fatal(err)
	}
	return b
}
func credential(t *testing.T, r map[int]cbor.RawMessage) ([]byte, *ecdsa.PublicKey) {
	t.Helper()
	auth := decodeBytes(t, r, 2)
	if len(auth) < 55 || auth[32] != 0x45 {
		t.Fatalf("bad registration authData: %x", auth)
	}
	n := int(binary.BigEndian.Uint16(auth[53:55]))
	id := auth[55 : 55+n]
	var cose map[int]cbor.RawMessage
	if err := dec.Unmarshal(auth[55+n:], &cose); err != nil {
		t.Fatal(err)
	}
	var x, y []byte
	dec.Unmarshal(cose[-2], &x)
	dec.Unmarshal(cose[-3], &y)
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	var statement struct {
		Sig []byte `cbor:"sig"`
	}
	if err := dec.Unmarshal(r[3], &statement); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(append(auth, bytes.Repeat([]byte{7}, 32)...))
	if !ecdsa.VerifyASN1(pub, digest[:], statement.Sig) {
		t.Fatal("invalid packed self attestation")
	}
	return id, pub
}
func TestPasskeyRoundTripAndRestart(t *testing.T) {
	calls := 0
	verify := func(_ context.Context, rp string) error {
		calls++
		if rp != "github.com" {
			t.Errorf("wrong RP %q", rp)
		}
		return nil
	}
	signer, _ := memory.New()
	dir := t.TempDir() + "/state"
	state, err := authstate.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := New(signer, state, verify)
	registered := invoke(t, a, 1, 1, makeParams(1), OK)
	id, pub := credential(t, registered)
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	state, err = authstate.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	a = New(signer, state, verify)
	hash := bytes.Repeat([]byte{3}, 32)
	var previous uint32
	for i := 0; i < 3; i++ {
		result := invoke(t, a, 1, 2, map[int]interface{}{1: "github.com", 2: hash, 5: map[string]bool{"uv": true}}, OK)
		var desc descriptor
		dec.Unmarshal(result[1], &desc)
		if !bytes.Equal(desc.ID, id) {
			t.Fatal("credential lost on restart")
		}
		var user authstate.User
		dec.Unmarshal(result[4], &user)
		if !bytes.Equal(user.ID, []byte{1}) {
			t.Fatal("wrong user")
		}
		auth := decodeBytes(t, result, 2)
		if auth[32] != 5 {
			t.Fatalf("flags %x", auth[32])
		}
		rpHash := sha256.Sum256([]byte("github.com"))
		if !bytes.Equal(auth[:32], rpHash[:]) {
			t.Fatal("wrong RP hash")
		}
		counter := binary.BigEndian.Uint32(auth[33:])
		if counter <= previous {
			t.Fatal("counter repeated")
		}
		previous = counter
		digest := sha256.Sum256(append(auth, hash...))
		if !ecdsa.VerifyASN1(pub, digest[:], decodeBytes(t, result, 3)) {
			t.Fatal("invalid assertion signature")
		}
	}
	if calls != 4 {
		t.Fatalf("expected fresh verification for every operation, got %d", calls)
	}
}
func TestVerificationFailureCannotCreateOrSign(t *testing.T) {
	a, state := setup(t, func(context.Context, string) error { return errors.New("denied") })
	invoke(t, a, 1, 1, makeParams(1), OperationDenied)
	if len(state.Find("github.com")) != 0 {
		t.Fatal("saved credential without verification")
	}
	a.verify = func(context.Context, string) error { return nil }
	id, _ := credential(t, invoke(t, a, 1, 1, makeParams(1), OK))
	a.verify = func(context.Context, string) error { return errors.New("denied") }
	invoke(t, a, 1, 2, map[int]interface{}{1: "github.com", 2: make([]byte, 32), 3: []descriptor{{"public-key", id}}, 5: map[string]bool{"uv": true}}, OperationDenied)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := a.Handle(ctx, 1, []byte{4})[0]; got != KeepaliveCancel {
		t.Fatal(got)
	}
}
func TestAccountEnumerationAndBinding(t *testing.T) {
	a, _ := setup(t, func(context.Context, string) error { return nil })
	id1, _ := credential(t, invoke(t, a, 1, 1, makeParams(1), OK))
	id2, _ := credential(t, invoke(t, a, 1, 1, makeParams(2), OK))
	params := map[int]interface{}{1: "github.com", 2: make([]byte, 32), 5: map[string]bool{"uv": true}}
	first := invoke(t, a, 17, 2, params, OK)
	var count int
	dec.Unmarshal(first[5], &count)
	if count != 2 {
		t.Fatal("missing account count")
	}
	var d descriptor
	dec.Unmarshal(first[1], &d)
	if !bytes.Equal(d.ID, id2) {
		t.Fatal("newest not first")
	}
	// A different channel must not retrieve another client's verified assertion.
	invoke(t, a, 18, 8, nil, NotAllowed)
	invoke(t, a, 17, 2, params, OK)
	next := invoke(t, a, 17, 8, nil, OK)
	dec.Unmarshal(next[1], &d)
	if !bytes.Equal(d.ID, id1) {
		t.Fatal("wrong next account")
	}
	invoke(t, a, 17, 8, nil, NotAllowed)
	params[1] = "example.org"
	params[3] = []descriptor{{"public-key", id1}}
	invoke(t, a, 1, 2, params, NoCredentials)
	params[1] = "github.com"
	params[5] = map[string]bool{"up": false, "uv": false}
	silent := invoke(t, a, 1, 2, params, OK)
	if decodeBytes(t, silent, 2)[32] != 0 {
		t.Fatal("silent request claimed presence")
	}
	var user authstate.User
	dec.Unmarshal(silent[4], &user)
	if user.Name != "" || user.DisplayName != "" {
		t.Fatal("silent probe leaked account name")
	}
	delete(params, 3)
	invoke(t, a, 1, 2, params, OperationDenied)
}
func TestExcludeAndReplaceSameAccount(t *testing.T) {
	a, state := setup(t, func(context.Context, string) error { return nil })
	id, _ := credential(t, invoke(t, a, 1, 1, makeParams(1), OK))
	p := makeParams(1)
	p[5] = []descriptor{{"public-key", id}}
	invoke(t, a, 1, 1, p, CredentialExcluded)
	invoke(t, a, 1, 1, makeParams(1), OK)
	if len(state.Find("github.com")) != 1 {
		t.Fatal("same user was not replaced")
	}
}
func TestValidation(t *testing.T) {
	a, _ := setup(t, func(context.Context, string) error { t.Fatal("unexpected verification"); return nil })
	invoke(t, a, 1, 4, nil, OK)
	invoke(t, a, 1, 0x06, nil, InvalidCommand)
	invoke(t, a, 1, 0x07, nil, OperationDenied)
	invoke(t, a, 1, 1, map[int]interface{}{}, MissingParameter)
	p := makeParams(1)
	p[1] = "not bytes"
	invoke(t, a, 1, 1, p, UnexpectedType)
	p = makeParams(1)
	p[1] = []byte{0}
	invoke(t, a, 1, 1, p, InvalidParameter)
	p = makeParams(1)
	p[7] = map[string]bool{"up": false}
	invoke(t, a, 1, 1, p, InvalidOption)
	p = makeParams(1)
	p[4] = []algorithm{{"public-key", -8}}
	invoke(t, a, 1, 1, p, UnsupportedAlgorithm)
	p = makeParams(1)
	p[8] = []byte{1}
	invoke(t, a, 1, 1, p, PINAuthInvalid)
	for _, raw := range [][]byte{{}, {1}, {1, 0xff}, {1, 0xa2, 1, 1, 1, 2}, {1, 0xa0, 0xa0}} {
		if got := a.Handle(context.Background(), 1, raw)[0]; got == OK {
			t.Fatalf("accepted malformed CBOR %x", raw)
		}
	}
}
func FuzzHandle(f *testing.F) {
	f.Add([]byte{4})
	f.Add([]byte{1, 0xa0})
	f.Add([]byte{2, 0xa1, 1, 0x61, 'x'})
	f.Fuzz(func(t *testing.T, raw []byte) {
		a, _ := setup(t, nil)
		out := a.Handle(context.Background(), 1, raw)
		if len(out) == 0 {
			t.Fatal("no status")
		}
	})
}

func TestBrowserAuthenticatorSelection(t *testing.T) {
	calls := 0
	a, state := setup(t, func(context.Context, string) error { calls++; return nil })
	makeReq := makeParams(1)
	makeReq[8] = []byte{}
	makeReq[9] = 1
	invoke(t, a, 1, 1, makeReq, PINNotSet)
	if calls != 1 || len(state.Find("github.com")) != 0 {
		t.Fatal("selection must verify presence without creating credentials")
	}
	getReq := map[int]interface{}{1: "github.com", 2: make([]byte, 32), 6: []byte{}, 7: 1}
	invoke(t, a, 1, 2, getReq, PINNotSet)
	if calls != 2 {
		t.Fatal("assertion selection skipped presence")
	}
	a.verify = func(context.Context, string) error { return errors.New("cancelled") }
	invoke(t, a, 1, 1, makeReq, OperationDenied)
	// Selection does not supply verification for a subsequent real registration.
	delete(makeReq, 8)
	delete(makeReq, 9)
	invoke(t, a, 1, 1, makeReq, OperationDenied)
}
