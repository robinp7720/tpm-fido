package fidohid

import (
	"bytes"
	"context"
	"encoding/binary"
	"github.com/psanford/uhid"
	"testing"
	"time"
)

type harness struct {
	in   chan Packet
	out  chan []byte
	stop context.CancelFunc
	done chan struct{}
}

func start(t *testing.T, handler Handler) *harness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	h := &harness{make(chan Packet, 256), make(chan []byte, 256), cancel, make(chan struct{})}
	token := &SoftToken{handler: handler, writeReport: func(b []byte) error { h.out <- b; return nil }}
	go func() { defer close(h.done); token.runPackets(ctx, h.in) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-h.done:
		case <-time.After(time.Second):
			t.Error("transport did not stop")
		}
	})
	return h
}
func (h *harness) send(cid uint32, cmd CmdType, b []byte) {
	n := len(b)
	if n > 57 {
		n = 57
	}
	h.in <- Packet{ChannelID: cid, IsInitial: true, Command: cmd, TotalSize: uint16(len(b)), Data: b[:n]}
	b = b[n:]
	for seq := byte(0); len(b) > 0; seq++ {
		n = len(b)
		if n > 59 {
			n = 59
		}
		h.in <- Packet{ChannelID: cid, SeqNo: seq, Data: b[:n]}
		b = b[n:]
	}
}
func (h *harness) read(t *testing.T) (uint32, CmdType, []byte) {
	t.Helper()
	var p []byte
	select {
	case p = <-h.out:
	case <-time.After(2 * time.Second):
		t.Fatal("no response")
	}
	cid := binary.BigEndian.Uint32(p[:4])
	cmd := CmdType(p[4] & 0x7f)
	size := int(binary.BigEndian.Uint16(p[5:7]))
	data := append([]byte{}, p[7:]...)
	for len(data) < size {
		select {
		case p = <-h.out:
		case <-time.After(time.Second):
			t.Fatal("missing continuation")
		}
		data = append(data, p[5:]...)
	}
	return cid, cmd, data[:size]
}
func (h *harness) init(t *testing.T) uint32 {
	t.Helper()
	nonce := []byte("12345678")
	h.send(broadcastChannel, CmdInit, nonce)
	cid, cmd, data := h.read(t)
	if cid != broadcastChannel || cmd != CmdInit || len(data) != 17 || !bytes.Equal(data[:8], nonce) || data[16]&cborCapability == 0 {
		t.Fatalf("invalid INIT %x", data)
	}
	return binary.BigEndian.Uint32(data[8:12])
}
func TestInitPingAndErrors(t *testing.T) {
	h := start(t, func(context.Context, uint32, CmdType, []byte) []byte { return []byte{0} })
	cid := h.init(t)
	for _, n := range []int{0, 1, 57, 58, 116, 7609} {
		b := bytes.Repeat([]byte{42}, n)
		h.send(cid, CmdPing, b)
		gotID, cmd, got := h.read(t)
		if gotID != cid || cmd != CmdPing || !bytes.Equal(got, b) {
			t.Fatalf("PING length %d", n)
		}
	}
	h.send(cid, CmdInit, []byte("abcdefgh"))
	_, _, init := h.read(t)
	if binary.BigEndian.Uint32(init[8:12]) != cid {
		t.Fatal("resync changed channel")
	}
	for _, tc := range []struct {
		cid  uint32
		cmd  CmdType
		data []byte
		err  byte
	}{
		{cid, CmdWink, nil, errInvalidCommand}, {0, CmdPing, nil, errInvalidChannel}, {cid + 1, CmdPing, nil, errInvalidChannel}, {broadcastChannel, CmdPing, nil, errInvalidChannel}, {cid, CmdInit, nil, errInvalidLength},
	} {
		h.send(tc.cid, tc.cmd, tc.data)
		gotID, cmd, data := h.read(t)
		if gotID != tc.cid || cmd != CmdError || !bytes.Equal(data, []byte{tc.err}) {
			t.Fatalf("wrong error %x %v %x", gotID, cmd, data)
		}
	}
}
func TestSequenceIsolationAndTimeout(t *testing.T) {
	h := start(t, nil)
	cid := h.init(t)
	other := h.init(t)
	h.in <- Packet{ChannelID: cid, IsInitial: true, Command: CmdPing, TotalSize: 60, Data: make([]byte, 57)}
	h.send(other, CmdPing, nil)
	_, cmd, data := h.read(t)
	if cmd != CmdError || data[0] != errBusy {
		t.Fatal("interleaved channel not rejected")
	}
	h.in <- Packet{ChannelID: cid, SeqNo: 1, Data: make([]byte, 59)}
	_, _, data = h.read(t)
	if data[0] != errInvalidSequence {
		t.Fatal("bad sequence accepted")
	}
	h.in <- Packet{ChannelID: cid, IsInitial: true, Command: CmdPing, TotalSize: 60, Data: make([]byte, 57)}
	_, _, data = h.read(t)
	if data[0] != errTimeout {
		t.Fatal("missing timeout")
	}
	h.send(cid, CmdPing, []byte{1})
	_, cmd, data = h.read(t)
	if cmd != CmdPing || data[0] != 1 {
		t.Fatal("did not recover")
	}
	h.in <- Packet{ChannelID: cid, IsInitial: true, Command: CmdPing, TotalSize: 7610, Data: make([]byte, 57)}
	_, _, data = h.read(t)
	if data[0] != errInvalidLength {
		t.Fatal("oversize accepted")
	}
}
func TestCancelKeepaliveAndResync(t *testing.T) {
	entered := make(chan struct{}, 10)
	h := start(t, func(ctx context.Context, _ uint32, _ CmdType, _ []byte) []byte {
		entered <- struct{}{}
		<-ctx.Done()
		return []byte{0x2d}
	})
	cid := h.init(t)
	h.send(cid, CmdCbor, []byte{1})
	<-entered
	_, cmd, data := h.read(t)
	if cmd != CmdKeepalive || data[0] != 2 {
		t.Fatal("missing keepalive")
	}
	h.send(cid, CmdCancel, nil)
	_, cmd, data = h.read(t)
	if cmd != CmdCbor || data[0] != 0x2d {
		t.Fatal("wrong cancellation response")
	}
	h.send(cid, CmdPing, []byte{7})
	_, cmd, data = h.read(t)
	if cmd != CmdPing || data[0] != 7 {
		t.Fatal("stale response after cancellation")
	}
	h.send(cid, CmdCbor, []byte{1})
	<-entered
	h.send(cid, CmdInit, []byte("12345678"))
	_, cmd, data = h.read(t)
	if cmd != CmdInit || binary.BigEndian.Uint32(data[8:12]) != cid {
		t.Fatal("resync failed")
	}
	h.send(cid, CmdPing, nil)
	_, cmd, _ = h.read(t)
	if cmd != CmdPing {
		t.Fatal("stale response after resync")
	}
}
func TestOutputReportLayoutsAndClosure(t *testing.T) {
	for _, withID := range []bool{false, true} {
		raw := make([]byte, 4099)
		report := make([]byte, 64)
		report[0] = 42
		offset := 0
		if withID {
			offset = 1
		}
		copy(raw[offset:], report)
		binary.LittleEndian.PutUint16(raw[4096:], uint16(64+offset))
		raw[4098] = 1
		got, err := outputReport(raw)
		if err != nil || !bytes.Equal(got, report) {
			t.Fatalf("report ID %v: %v", withID, err)
		}
	}
	for _, raw := range [][]byte{nil, make([]byte, 4099)} {
		if _, err := outputReport(raw); err == nil {
			t.Fatal("accepted bad UHID event")
		}
	}
	events := make(chan uhid.Event)
	packets := make(chan Packet)
	close(events)
	go parsePackets(context.Background(), events, packets)
	select {
	case _, ok := <-packets:
		if ok {
			t.Fatal("unexpected packet")
		}
	case <-time.After(time.Second):
		t.Fatal("packet channel not closed")
	}
}
