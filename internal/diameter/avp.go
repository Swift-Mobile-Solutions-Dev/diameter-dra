package diameter

import (
	"encoding/binary"
	"fmt"
)

// AVP flags (RFC 6733 §4.1).
const (
	AVPFlagVendor    uint8 = 0x80
	AVPFlagMandatory uint8 = 0x40
	AVPFlagProtected uint8 = 0x20
)

// AVP is a single attribute-value pair. Data excludes padding.
type AVP struct {
	Code     uint32
	Flags    uint8
	VendorID uint32 // meaningful only when the V flag is set
	Data     []byte
}

// HasVendor reports whether the V flag is set.
func (a AVP) HasVendor() bool { return a.Flags&AVPFlagVendor != 0 }

// IsMandatory reports whether the M flag is set.
func (a AVP) IsMandatory() bool { return a.Flags&AVPFlagMandatory != 0 }

func pad4(n int) int { return (n + 3) &^ 3 }

func (a AVP) headerLen() int {
	if a.HasVendor() {
		return MinAVPLenVend
	}
	return MinAVPLen
}

// Len is the unpadded AVP length as carried in the AVP Length field.
func (a AVP) Len() int { return a.headerLen() + len(a.Data) }

// EncodedLen is the on-wire size including padding.
func (a AVP) EncodedLen() int { return pad4(a.Len()) }

// Append serialises the AVP (with padding) onto dst.
func (a AVP) Append(dst []byte) []byte {
	n := a.Len()
	start := len(dst)
	dst = append(dst, make([]byte, a.EncodedLen())...)
	b := dst[start:]
	binary.BigEndian.PutUint32(b[0:4], a.Code)
	b[4] = a.Flags
	b[5], b[6], b[7] = byte(n>>16), byte(n>>8), byte(n)
	off := 8
	if a.HasVendor() {
		binary.BigEndian.PutUint32(b[8:12], a.VendorID)
		off = 12
	}
	copy(b[off:], a.Data)
	return dst
}

// decodeAVP reads one AVP from b and returns it with the bytes consumed
// (including padding). Data aliases b.
func decodeAVP(b []byte) (AVP, int, error) {
	if len(b) < MinAVPLen {
		return AVP{}, 0, fmt.Errorf("%w: truncated header", ErrBadAVP)
	}
	a := AVP{Code: binary.BigEndian.Uint32(b[0:4]), Flags: b[4]}
	l := int(b[5])<<16 | int(b[6])<<8 | int(b[7])
	hl := MinAVPLen
	if a.HasVendor() {
		hl = MinAVPLenVend
		if len(b) < hl {
			return AVP{}, 0, fmt.Errorf("%w: truncated vendor id", ErrBadAVP)
		}
		a.VendorID = binary.BigEndian.Uint32(b[8:12])
	}
	if l < hl {
		return AVP{}, 0, fmt.Errorf("%w: length %d < header %d", ErrBadAVP, l, hl)
	}
	if l > len(b) {
		return AVP{}, 0, fmt.Errorf("%w: length %d exceeds buffer %d", ErrBadAVP, l, len(b))
	}
	total := pad4(l)
	if total > len(b) {
		// The final AVP is tolerated without trailing padding.
		total = l
	}
	a.Data = b[hl:l]
	return a, total, nil
}

// DecodeAVPs parses a sequence of AVPs (a message body or Grouped data).
func DecodeAVPs(b []byte) ([]AVP, error) {
	var out []AVP
	for len(b) > 0 {
		a, n, err := decodeAVP(b)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
		b = b[n:]
	}
	return out, nil
}

// EncodeAVPs serialises a list of AVPs.
func EncodeAVPs(avps []AVP) []byte {
	n := 0
	for _, a := range avps {
		n += a.EncodedLen()
	}
	out := make([]byte, 0, n)
	for _, a := range avps {
		out = a.Append(out)
	}
	return out
}

// Grouped decodes the AVP payload as a list of child AVPs. Nesting is only
// expanded on demand, so recursion depth is controlled by the caller.
func (a AVP) Grouped() ([]AVP, error) { return DecodeAVPs(a.Data) }

// NewGrouped builds a Grouped AVP from children.
func NewGrouped(code uint32, flags uint8, vendor uint32, children ...AVP) AVP {
	return AVP{Code: code, Flags: flags, VendorID: vendor, Data: EncodeAVPs(children)}
}
