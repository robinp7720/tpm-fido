// fidoauth implements the fido1 authentication API
package fidoauth

import (
	"fmt"
	"github.com/psanford/tpm-fido/statuscode"
)

const (
	CmdRegister     = 0x01
	CmdAuthenticate = 0x02
	CmdVersion      = 0x03

	CtrlCheckOnly                     AuthCtrl = 0x07 // Check if the provided key is valid
	CtrlEnforeUserPresenceAndSign     AuthCtrl = 0x03 // confirm with user then sign
	CtrlDontEnforeUserPresenceAndSign AuthCtrl = 0x08 // just sign without confirming
)

type AuthenticatorRequest struct {
	Command uint8
	Param1  uint8
	Param2  uint8
	Size    int
	Data    []byte

	Register     *AuthenticatorRegisterReq
	Authenticate *AuthenticatorAuthReq
}

type AuthenticatorRegisterReq struct {
	ChallengeParam   [32]byte
	ApplicationParam [32]byte
}

type AuthenticatorResponse struct {
	Data   []byte
	Status uint16
}

type AuthCtrl uint8

type AuthenticatorAuthReq struct {
	Ctrl             AuthCtrl
	ChallengeParam   [32]byte
	ApplicationParam [32]byte
	KeyHandle        []byte
}

// DecodeError carries an APDU status so malformed requests get a response.
type DecodeError struct {
	Status  uint16
	Message string
}

func (e *DecodeError) Error() string { return e.Message }
func bad(status uint16, message string) (*AuthenticatorRequest, error) {
	return nil, &DecodeError{status, message}
}

func DecodeAuthenticatorRequest(raw []byte) (*AuthenticatorRequest, error) {
	if len(raw) < 4 {
		return bad(statuscode.WrongLength, "APDU header too short")
	}
	if raw[0] != 0 {
		return bad(statuscode.ClaNotSupported, "unsupported APDU class")
	}
	req := &AuthenticatorRequest{Command: raw[1], Param1: raw[2], Param2: raw[3]}
	if req.Command != CmdRegister && req.Command != CmdAuthenticate && req.Command != CmdVersion {
		return bad(statuscode.InsNotSupported, "unsupported instruction")
	}
	if req.Param2 != 0 {
		return bad(statuscode.WrongData, "invalid P2")
	}
	if len(raw) < 7 {
		// ISO 7816 case 1/2 is useful for the bodyless VERSION command.
		if req.Command != CmdVersion || (len(raw) != 4 && len(raw) != 5) {
			return bad(statuscode.WrongLength, "extended APDU header missing")
		}
	} else {
		if raw[4] != 0 {
			return bad(statuscode.WrongLength, "expected extended APDU")
		}
		req.Size = int(raw[5])<<8 | int(raw[6])
		end := 7 + req.Size
		// HID clients differ in whether they append the two-byte expected length (Le).
		if len(raw) != end && len(raw) != end+2 {
			return bad(statuscode.WrongLength, "APDU length mismatch")
		}
		req.Data = raw[7:end]
	}
	switch req.Command {
	case CmdRegister:
		if req.Param1 & ^uint8(0x80) != 0 {
			return bad(statuscode.WrongData, "invalid registration P1")
		}
		if len(req.Data) != 64 {
			return bad(statuscode.WrongLength, "registration requires 64 bytes")
		}
		reg := &AuthenticatorRegisterReq{}
		copy(reg.ChallengeParam[:], req.Data[:32])
		copy(reg.ApplicationParam[:], req.Data[32:])
		req.Register = reg
	case CmdAuthenticate:
		if len(req.Data) < 65 {
			return bad(statuscode.WrongLength, "authentication data too short")
		}
		auth := &AuthenticatorAuthReq{Ctrl: AuthCtrl(req.Param1)}
		switch auth.Ctrl {
		case CtrlCheckOnly, CtrlEnforeUserPresenceAndSign, CtrlDontEnforeUserPresenceAndSign:
		default:
			return bad(statuscode.WrongData, "invalid authentication control")
		}
		n := int(req.Data[64])
		if len(req.Data) != 65+n {
			return bad(statuscode.WrongLength, fmt.Sprintf("key handle length mismatch: %d", n))
		}
		copy(auth.ChallengeParam[:], req.Data[:32])
		copy(auth.ApplicationParam[:], req.Data[32:64])
		auth.KeyHandle = req.Data[65:]
		req.Authenticate = auth
	case CmdVersion:
		if req.Param1 != 0 {
			return bad(statuscode.WrongData, "invalid version P1")
		}
		if len(req.Data) != 0 {
			return bad(statuscode.WrongLength, "version takes no data")
		}
	}
	return req, nil
}
