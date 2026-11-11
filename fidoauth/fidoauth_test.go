package fidoauth

import (
	"errors"
	"github.com/psanford/tpm-fido/statuscode"
	"testing"
)

func TestDecodeAPDU(t *testing.T) {
	reg := append([]byte{0, 1, 0, 0, 0, 0, 64}, make([]byte, 64)...)
	auth := append([]byte{0, 2, 7, 0, 0, 0, 66}, make([]byte, 64)...)
	auth = append(auth, 1, 42)
	for _, r := range [][]byte{reg, append(append([]byte{}, reg...), 0, 0), auth, {0, 3, 0, 0}, {0, 3, 0, 0, 0}, {0, 3, 0, 0, 0, 0, 0}, {0, 3, 0, 0, 0, 0, 0, 0, 0}} {
		if _, err := DecodeAuthenticatorRequest(r); err != nil {
			t.Fatalf("valid APDU %x: %v", r, err)
		}
	}
	for _, tc := range []struct {
		raw    []byte
		status uint16
	}{
		{[]byte{1, 3, 0, 0}, statuscode.ClaNotSupported},
		{[]byte{0, 0x99, 0, 0}, statuscode.InsNotSupported},
		{reg[:len(reg)-1], statuscode.WrongLength},
		{append(append([]byte{}, auth...), 1), statuscode.WrongLength},
		{[]byte{0, 3, 0, 1}, statuscode.WrongData},
	} {
		_, err := DecodeAuthenticatorRequest(tc.raw)
		var d *DecodeError
		if !errors.As(err, &d) || d.Status != tc.status {
			t.Fatalf("%x: %v want %x", tc.raw, err, tc.status)
		}
	}
}
func FuzzDecode(f *testing.F) {
	f.Add([]byte{0, 3, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) { DecodeAuthenticatorRequest(b) })
}
