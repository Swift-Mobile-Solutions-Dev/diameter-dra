package diameter

import "fmt"

// Message is a decoded Diameter message.
type Message struct {
	Header Header
	AVPs   []AVP
}

// Decode parses exactly one message from b. b may be longer than the message;
// trailing bytes are ignored. AVP data aliases b.
func Decode(b []byte) (*Message, error) {
	h, err := DecodeHeader(b)
	if err != nil {
		return nil, err
	}
	if int(h.Length) > len(b) {
		return nil, fmt.Errorf("%w: header says %d, have %d", ErrShortBuffer, h.Length, len(b))
	}
	avps, err := DecodeAVPs(b[HeaderLen:h.Length])
	if err != nil {
		return nil, err
	}
	return &Message{Header: h, AVPs: avps}, nil
}

// Encode serialises the message, computing the Length field.
func (m *Message) Encode() ([]byte, error) {
	body := EncodeAVPs(m.AVPs)
	total := HeaderLen + len(body)
	if total > MaxMessageLen {
		return nil, ErrTooLarge
	}
	h := m.Header
	h.Version = Version
	h.Length = uint32(total)
	out := make([]byte, HeaderLen, total)
	h.put(out)
	return append(out, body...), nil
}

func matches(a AVP, code, vendor uint32) bool {
	if a.Code != code {
		return false
	}
	if a.HasVendor() {
		return a.VendorID == vendor
	}
	return vendor == 0
}

// Find returns the first AVP matching code and vendor (0 = no vendor).
func (m *Message) Find(code, vendor uint32) (AVP, bool) {
	for _, a := range m.AVPs {
		if matches(a, code, vendor) {
			return a, true
		}
	}
	return AVP{}, false
}

// FindAll returns every AVP matching code and vendor.
func (m *Message) FindAll(code, vendor uint32) []AVP {
	var out []AVP
	for _, a := range m.AVPs {
		if matches(a, code, vendor) {
			out = append(out, a)
		}
	}
	return out
}
