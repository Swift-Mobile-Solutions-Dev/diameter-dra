// Package diameter implements the RFC 6733 Diameter base wire codec.
package diameter

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Wire-format constants.
const (
	Version       = 1
	HeaderLen     = 20
	MinAVPLen     = 8
	MinAVPLenVend = 12
	// MaxMessageLen bounds the 24-bit message length accepted by the decoder
	// (and by the transport framer) to keep memory use predictable.
	MaxMessageLen = 1 << 20
)

// Command flags (RFC 6733 §3).
const (
	FlagRequest       uint8 = 0x80
	FlagProxiable     uint8 = 0x40
	FlagError         uint8 = 0x20
	FlagRetransmitted uint8 = 0x10
)

// Errors returned by the decoder. None of the decode paths panic.
var (
	ErrShortBuffer   = errors.New("diameter: buffer too short")
	ErrBadVersion    = errors.New("diameter: unsupported version")
	ErrBadLength     = errors.New("diameter: invalid length")
	ErrTooLarge      = errors.New("diameter: message too large")
	ErrBadAVP        = errors.New("diameter: malformed AVP")
	ErrBadAVPPayload = errors.New("diameter: invalid AVP payload")
)

// Header is the fixed 20-byte Diameter header.
type Header struct {
	Version  uint8
	Length   uint32 // total message length including header (24 bit)
	Flags    uint8
	Code     uint32 // command code (24 bit)
	AppID    uint32
	HopByHop uint32
	EndToEnd uint32
}

// IsRequest reports whether the R flag is set.
func (h Header) IsRequest() bool { return h.Flags&FlagRequest != 0 }

// IsProxiable reports whether the P flag is set.
func (h Header) IsProxiable() bool { return h.Flags&FlagProxiable != 0 }

// IsError reports whether the E flag is set.
func (h Header) IsError() bool { return h.Flags&FlagError != 0 }

// IsRetransmit reports whether the T flag is set.
func (h Header) IsRetransmit() bool { return h.Flags&FlagRetransmitted != 0 }

// DecodeHeader parses and bounds-checks the first 20 bytes of b.
func DecodeHeader(b []byte) (Header, error) {
	if len(b) < HeaderLen {
		return Header{}, ErrShortBuffer
	}
	h := Header{
		Version:  b[0],
		Length:   uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]),
		Flags:    b[4],
		Code:     uint32(b[5])<<16 | uint32(b[6])<<8 | uint32(b[7]),
		AppID:    binary.BigEndian.Uint32(b[8:12]),
		HopByHop: binary.BigEndian.Uint32(b[12:16]),
		EndToEnd: binary.BigEndian.Uint32(b[16:20]),
	}
	if h.Version != Version {
		return Header{}, fmt.Errorf("%w: %d", ErrBadVersion, h.Version)
	}
	if h.Length < HeaderLen || h.Length%4 != 0 {
		return Header{}, fmt.Errorf("%w: %d", ErrBadLength, h.Length)
	}
	if h.Length > MaxMessageLen {
		return Header{}, fmt.Errorf("%w: %d", ErrTooLarge, h.Length)
	}
	return h, nil
}

// put writes the header into b (len >= HeaderLen).
func (h Header) put(b []byte) {
	b[0] = h.Version
	b[1], b[2], b[3] = byte(h.Length>>16), byte(h.Length>>8), byte(h.Length)
	b[4] = h.Flags
	b[5], b[6], b[7] = byte(h.Code>>16), byte(h.Code>>8), byte(h.Code)
	binary.BigEndian.PutUint32(b[8:12], h.AppID)
	binary.BigEndian.PutUint32(b[12:16], h.HopByHop)
	binary.BigEndian.PutUint32(b[16:20], h.EndToEnd)
}
