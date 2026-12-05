package wisp

import (
	"encoding/binary"
	"errors"
)

// Packet types, from the Wisp protocol
// (https://github.com/MercuryWorkshop/wisp-protocol/blob/main/protocol.md).
const (
	typeConnect  = 0x01
	typeData     = 0x02
	typeContinue = 0x03
	typeClose    = 0x04
	typeInfo     = 0x05 // Wisp v2 only; this server speaks v1 and ignores it
)

// Stream types in a CONNECT packet.
const (
	streamTCP = 0x01
	streamUDP = 0x02
)

// Close reasons a server sends.
const (
	ReasonUnknown     = 0x01 // unspecified
	ReasonVoluntary   = 0x02 // one side closed the stream
	ReasonNetwork     = 0x03 // the connection failed after it was open
	ReasonInvalid     = 0x41 // the CONNECT was invalid, or asked for UDP
	ReasonUnreachable = 0x42 // the destination doesn't resolve or can't be reached
	ReasonTimeout     = 0x43 // the destination didn't answer in time
	ReasonRefused     = 0x44 // the destination refused the connection
	ReasonBlocked     = 0x48 // the destination isn't allowed by this server
	ReasonThrottled   = 0x49 // too many streams on this connection
)

// headerLen is a packet's type (1 byte) and stream ID (4 bytes).
const headerLen = 5

var errShortPacket = errors.New("wisp: packet too short")

// packet is one Wisp packet: a type, a stream ID, and the payload, whose
// layout depends on the type.
type packet struct {
	typ     byte
	stream  uint32
	payload []byte
}

func parsePacket(b []byte) (packet, error) {
	if len(b) < headerLen {
		return packet{}, errShortPacket
	}
	return packet{typ: b[0], stream: binary.LittleEndian.Uint32(b[1:5]), payload: b[headerLen:]}, nil
}

func encode(typ byte, stream uint32, payload []byte) []byte {
	b := make([]byte, headerLen+len(payload))
	b[0] = typ
	binary.LittleEndian.PutUint32(b[1:5], stream)
	copy(b[headerLen:], payload)
	return b
}

func encodeContinue(stream, buffer uint32) []byte {
	var p [4]byte
	binary.LittleEndian.PutUint32(p[:], buffer)
	return encode(typeContinue, stream, p[:])
}

func encodeClose(stream uint32, reason byte) []byte {
	return encode(typeClose, stream, []byte{reason})
}

// connectRequest is a CONNECT packet's payload.
type connectRequest struct {
	streamType byte
	port       uint16
	host       string
}

func parseConnect(payload []byte) (connectRequest, error) {
	if len(payload) < 3 {
		return connectRequest{}, errShortPacket
	}
	return connectRequest{
		streamType: payload[0],
		port:       binary.LittleEndian.Uint16(payload[1:3]),
		host:       string(payload[3:]),
	}, nil
}
