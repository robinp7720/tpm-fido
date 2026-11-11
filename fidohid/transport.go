package fidohid

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"time"

	"github.com/psanford/uhid"
)

const (
	broadcastChannel   uint32  = 0xffffffff
	maxMessageSize             = initialPacketDataLen + 128*contPacketDataLen
	errInvalidCommand  byte    = 0x01
	errInvalidLength   byte    = 0x03
	errInvalidSequence byte    = 0x04
	errTimeout         byte    = 0x05
	errBusy            byte    = 0x06
	errInvalidChannel  byte    = 0x0b
	CmdCancel          CmdType = 0x11
	CmdKeepalive       CmdType = 0x3b
)

type Handler func(context.Context, uint32, CmdType, []byte) []byte
type message struct {
	channel uint32
	command CmdType
	data    []byte
	size    int
	seq     byte
}
type operation struct {
	id      uint64
	channel uint32
	command CmdType
	cancel  context.CancelFunc
}
type result struct {
	id   uint64
	data []byte
}

func (t *SoftToken) Run(ctx context.Context) {
	defer t.device.Close()
	// Drain UHID promptly even while the protocol loop is writing a response.
	packets := make(chan Packet, 256)
	go parsePackets(ctx, t.evtChan, packets)
	t.runPackets(ctx, packets)
}
func (t *SoftToken) runPackets(ctx context.Context, packets <-chan Packet) {
	channels := map[uint32]bool{}
	nextChannel := uint32(1)
	var partial *message
	var active *operation
	var generation uint64
	results := make(chan result, 1)
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	keepalive := time.NewTicker(100 * time.Millisecond)
	defer keepalive.Stop()
	defer func() {
		if active != nil {
			active.cancel()
		}
	}()
	send := func(channel uint32, command CmdType, data []byte) {
		if err := t.write(channel, command, data); err != nil {
			log.Printf("HID response: %v", err)
		}
	}
	fail := func(channel uint32, code byte) { send(channel, CmdError, []byte{code}) }
	reset := func() {
		partial = nil
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if partial != nil {
				fail(partial.channel, errTimeout)
				partial = nil
			}
		case <-keepalive.C:
			if active != nil && active.command == CmdCbor {
				send(active.channel, CmdKeepalive, []byte{2})
			}
		case r := <-results:
			if active != nil && r.id == active.id {
				send(active.channel, active.command, r.data)
				active.cancel()
				active = nil
			}
		case pkt, ok := <-packets:
			if !ok {
				return
			}
			cid := pkt.ChannelID
			if cid == 0 || (cid == broadcastChannel && (!pkt.IsInitial || pkt.Command != CmdInit)) {
				fail(cid, errInvalidChannel)
				continue
			}
			if cid != broadcastChannel && !channels[cid] {
				fail(cid, errInvalidChannel)
				continue
			}
			if pkt.IsInitial && pkt.Command == CmdInit {
				if pkt.TotalSize != 8 {
					fail(cid, errInvalidLength)
					continue
				}
				if active != nil && active.channel != cid {
					fail(cid, errBusy)
					continue
				}
				if partial != nil && partial.channel != cid {
					fail(cid, errBusy)
					continue
				}
				if active != nil {
					active.cancel()
					active = nil
				}
				reset()
				allocated := cid
				if cid == broadcastChannel {
					if nextChannel == broadcastChannel {
						fail(cid, 0x7f)
						continue
					}
					allocated = nextChannel
					nextChannel++
					channels[allocated] = true
				}
				var nonce [8]byte
				copy(nonce[:], pkt.Data)
				send(cid, CmdInit, newInitResponse(allocated, nonce).Marshal())
				continue
			}
			if pkt.IsInitial && pkt.Command == CmdCancel {
				if pkt.TotalSize != 0 {
					fail(cid, errInvalidLength)
					continue
				}
				if active != nil && active.channel == cid && active.command == CmdCbor {
					active.cancel()
					// The cancelled CBOR command gets the response; CANCEL itself has none.
					send(cid, CmdCbor, []byte{0x2d})
					active = nil
				}
				if partial != nil && partial.channel == cid {
					reset()
				}
				continue
			}
			if active != nil {
				if pkt.IsInitial {
					fail(cid, errBusy)
				}
				continue
			}
			if partial != nil && partial.channel != cid {
				if pkt.IsInitial {
					fail(cid, errBusy)
				}
				continue
			}
			if pkt.IsInitial {
				if partial != nil {
					fail(cid, errInvalidSequence)
					reset()
					continue
				}
				if pkt.TotalSize > maxMessageSize {
					fail(cid, errInvalidLength)
					continue
				}
				partial = &message{channel: cid, command: pkt.Command, size: int(pkt.TotalSize)}
			} else {
				if partial == nil {
					continue
				}
				if pkt.SeqNo != partial.seq {
					log.Printf("HID sequence mismatch: got %d, expected %d", pkt.SeqNo, partial.seq)
					fail(cid, errInvalidSequence)
					reset()
					continue
				}
				partial.seq++
			}
			n := partial.size - len(partial.data)
			if n > len(pkt.Data) {
				n = len(pkt.Data)
			}
			partial.data = append(partial.data, pkt.Data[:n]...)
			if len(partial.data) < partial.size {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(500 * time.Millisecond)
				continue
			}
			m := partial
			reset()
			switch m.command {
			case CmdPing:
				send(cid, CmdPing, m.data)
			case CmdMsg, CmdCbor:
				if t.handler == nil {
					fail(cid, errInvalidCommand)
					continue
				}
				generation++
				opCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
				active = &operation{id: generation, channel: cid, command: m.command, cancel: cancel}
				id := generation
				go func() {
					data := t.handler(opCtx, m.channel, m.command, m.data)
					select {
					case results <- result{id, data}:
					case <-ctx.Done():
					}
				}()
			default:
				fail(cid, errInvalidCommand)
			}
		}
	}
}

// uhid.Event.Data is a packed uhid_output_req, not just a HID report. The
// length is after its 4096-byte data array. Linux may include report ID zero.
func outputReport(data []byte) ([]byte, error) {
	if len(data) < 4099 {
		return nil, fmt.Errorf("short UHID output event")
	}
	n := int(binary.LittleEndian.Uint16(data[4096:4098]))
	if data[4098] != 1 {
		return nil, fmt.Errorf("not an output report")
	}
	if n == reportLen+1 && data[0] == 0 {
		return data[1:n], nil
	}
	if n == reportLen {
		return data[:n], nil
	}
	return nil, fmt.Errorf("unexpected HID report length %d", n)
}
func parsePackets(ctx context.Context, events <-chan uhid.Event, packets chan<- Packet) {
	defer close(packets)
	for {
		select {
		case <-ctx.Done():
			return
		case evt, ok := <-events:
			if !ok {
				return
			}
			if evt.Err != nil {
				log.Printf("UHID input: %v", evt.Err)
				return
			}
			if evt.Type != uhid.Output {
				continue
			}
			report, err := outputReport(evt.Data)
			if err != nil {
				log.Printf("UHID report: %v", err)
				continue
			}
			p := Packet{ChannelID: binary.BigEndian.Uint32(report[:4])}
			if report[4]&frameTypeInit != 0 {
				p.IsInitial = true
				p.Command = CmdType(report[4] & 0x7f)
				p.TotalSize = binary.BigEndian.Uint16(report[5:7])
				p.Data = report[7:]
			} else {
				p.SeqNo = report[4]
				p.Data = report[5:]
			}
			select {
			case packets <- p:
			case <-ctx.Done():
				return
			}
		}
	}
}
