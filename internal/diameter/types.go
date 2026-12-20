package diameter

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"unicode/utf8"
)

// NewOctetString builds an OctetString AVP.
func NewOctetString(code uint32, flags uint8, vendor uint32, v []byte) AVP {
	return AVP{Code: code, Flags: flags, VendorID: vendor, Data: append([]byte(nil), v...)}
}

// NewUTF8String builds a UTF8String AVP.
func NewUTF8String(code uint32, flags uint8, vendor uint32, s string) AVP {
	return AVP{Code: code, Flags: flags, VendorID: vendor, Data: []byte(s)}
}

// NewDiameterIdentity builds a DiameterIdentity AVP (FQDN as UTF-8 bytes).
func NewDiameterIdentity(code uint32, flags uint8, vendor uint32, s string) AVP {
	return NewUTF8String(code, flags, vendor, s)
}

// NewUnsigned32 builds an Unsigned32 (or Enumerated/Integer32) AVP.
func NewUnsigned32(code uint32, flags uint8, vendor uint32, v uint32) AVP {
	return AVP{Code: code, Flags: flags, VendorID: vendor, Data: binary.BigEndian.AppendUint32(nil, v)}
}

// NewUnsigned64 builds an Unsigned64 AVP.
func NewUnsigned64(code uint32, flags uint8, vendor uint32, v uint64) AVP {
	return AVP{Code: code, Flags: flags, VendorID: vendor, Data: binary.BigEndian.AppendUint64(nil, v)}
}

// IANA address family numbers used by the Diameter Address type.
const (
	addrFamilyIPv4 = 1
	addrFamilyIPv6 = 2
)

// NewAddress builds an Address AVP (2-byte family + raw address).
func NewAddress(code uint32, flags uint8, vendor uint32, ip netip.Addr) AVP {
	ip = ip.Unmap()
	fam := uint16(addrFamilyIPv4)
	if ip.Is6() {
		fam = addrFamilyIPv6
	}
	d := binary.BigEndian.AppendUint16(nil, fam)
	d = append(d, ip.AsSlice()...)
	return AVP{Code: code, Flags: flags, VendorID: vendor, Data: d}
}

// OctetString returns a copy of the payload.
func (a AVP) OctetString() []byte { return append([]byte(nil), a.Data...) }

// UTF8String returns the payload as a string, validating UTF-8.
func (a AVP) UTF8String() (string, error) {
	if !utf8.Valid(a.Data) {
		return "", fmt.Errorf("%w: invalid UTF-8", ErrBadAVPPayload)
	}
	return string(a.Data), nil
}

// DiameterIdentity returns the payload as a non-empty identity string.
func (a AVP) DiameterIdentity() (string, error) {
	s, err := a.UTF8String()
	if err != nil {
		return "", err
	}
	if s == "" {
		return "", fmt.Errorf("%w: empty identity", ErrBadAVPPayload)
	}
	return s, nil
}

// Unsigned32 decodes a 4-byte payload.
func (a AVP) Unsigned32() (uint32, error) {
	if len(a.Data) != 4 {
		return 0, fmt.Errorf("%w: want 4 bytes, got %d", ErrBadAVPPayload, len(a.Data))
	}
	return binary.BigEndian.Uint32(a.Data), nil
}

// Unsigned64 decodes an 8-byte payload.
func (a AVP) Unsigned64() (uint64, error) {
	if len(a.Data) != 8 {
		return 0, fmt.Errorf("%w: want 8 bytes, got %d", ErrBadAVPPayload, len(a.Data))
	}
	return binary.BigEndian.Uint64(a.Data), nil
}

// Address decodes an IPv4/IPv6 Address payload.
func (a AVP) Address() (netip.Addr, error) {
	if len(a.Data) < 2 {
		return netip.Addr{}, fmt.Errorf("%w: short address", ErrBadAVPPayload)
	}
	raw := a.Data[2:]
	switch binary.BigEndian.Uint16(a.Data[:2]) {
	case addrFamilyIPv4:
		if len(raw) == 4 {
			return netip.AddrFrom4([4]byte(raw)), nil
		}
	case addrFamilyIPv6:
		if len(raw) == 16 {
			return netip.AddrFrom16([16]byte(raw)), nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%w: unsupported address", ErrBadAVPPayload)
}
