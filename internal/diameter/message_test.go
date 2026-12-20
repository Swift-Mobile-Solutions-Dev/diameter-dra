package diameter

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
)

func sampleULR() *Message {
	m := AVPFlagMandatory
	v := AVPFlagMandatory | AVPFlagVendor
	return &Message{
		Header: Header{Flags: FlagRequest | FlagProxiable, Code: CmdUpdateLocation, AppID: AppIDS6a, HopByHop: 0x11223344, EndToEnd: 0xAABBCCDD},
		AVPs: []AVP{
			NewUTF8String(AVPSessionID, m, 0, "mme.epc.mnc001.mcc001.3gppnetwork.org;1;2"),
			NewDiameterIdentity(AVPOriginHost, m, 0, "mme.epc.mnc001.mcc001.3gppnetwork.org"),
			NewDiameterIdentity(AVPOriginRealm, m, 0, "epc.mnc001.mcc001.3gppnetwork.org"),
			NewDiameterIdentity(AVPDestinationRealm, m, 0, "epc.mnc099.mcc999.3gppnetwork.org"),
			NewUTF8String(AVPUserName, m, 0, "001010000000001"),
			NewOctetString(AVPVisitedPLMNID, v, Vendor3GPP, []byte{0x00, 0xF1, 0x10}),
			NewUnsigned32(AVPRATType, v, Vendor3GPP, 1004),
			NewUnsigned32(AVPULRFlags, v, Vendor3GPP, 0x22),
			NewGrouped(AVPVendorSpecificAppID, m, 0,
				NewUnsigned32(AVPVendorID, m, 0, Vendor3GPP),
				NewUnsigned32(AVPAuthApplicationID, m, 0, AppIDS6a)),
			NewAddress(AVPHostIPAddress, m, 0, netip.MustParseAddr("192.0.2.10")),
			NewUnsigned64(9999, 0, 0, 1<<40),
		},
	}
}

func TestRoundTrip(t *testing.T) {
	in := sampleULR()
	raw, err := in.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(raw)%4 != 0 {
		t.Fatalf("length %d not 4-byte aligned", len(raw))
	}
	out, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	h := out.Header
	if h.Version != 1 || int(h.Length) != len(raw) || h.Code != CmdUpdateLocation || h.AppID != AppIDS6a ||
		h.HopByHop != 0x11223344 || h.EndToEnd != 0xAABBCCDD || !h.IsRequest() || !h.IsProxiable() || h.IsError() || h.IsRetransmit() {
		t.Fatalf("bad header %+v", h)
	}
	if len(out.AVPs) != len(in.AVPs) {
		t.Fatalf("avp count %d != %d", len(out.AVPs), len(in.AVPs))
	}
	raw2, err := out.Encode()
	if err != nil || !bytes.Equal(raw, raw2) {
		t.Fatalf("re-encode mismatch: %v", err)
	}

	if a, ok := out.Find(AVPUserName, 0); !ok {
		t.Fatal("user-name missing")
	} else if s, _ := a.UTF8String(); s != "001010000000001" {
		t.Fatalf("user-name %q", s)
	}
	if a, ok := out.Find(AVPRATType, Vendor3GPP); !ok || !a.HasVendor() || !a.IsMandatory() {
		t.Fatal("rat-type flags/vendor")
	} else if v, err := a.Unsigned32(); err != nil || v != 1004 {
		t.Fatalf("rat %d %v", v, err)
	}
	if _, ok := out.Find(AVPRATType, 0); ok {
		t.Fatal("vendor AVP matched without vendor")
	}
	g, _ := out.Find(AVPVendorSpecificAppID, 0)
	kids, err := g.Grouped()
	if err != nil || len(kids) != 2 {
		t.Fatalf("grouped: %v %d", err, len(kids))
	}
	if id, _ := kids[1].Unsigned32(); id != AppIDS6a {
		t.Fatalf("grouped child %d", id)
	}
	if a, _ := out.Find(AVPHostIPAddress, 0); true {
		ip, err := a.Address()
		if err != nil || ip != netip.MustParseAddr("192.0.2.10") {
			t.Fatalf("addr %v %v", ip, err)
		}
	}
	if a, _ := out.Find(9999, 0); true {
		if v, err := a.Unsigned64(); err != nil || v != 1<<40 {
			t.Fatalf("u64 %d %v", v, err)
		}
	}
	if a, _ := out.Find(AVPOriginHost, 0); true {
		if s, err := a.DiameterIdentity(); err != nil || s == "" {
			t.Fatal("identity")
		}
	}
}

func TestIPv6Address(t *testing.T) {
	ip := netip.MustParseAddr("2001:db8::1")
	got, err := NewAddress(AVPHostIPAddress, 0, 0, ip).Address()
	if err != nil || got != ip {
		t.Fatalf("%v %v", got, err)
	}
}

func TestPadding(t *testing.T) {
	a := NewUTF8String(1, 0, 0, "abcde") // 8+5 = 13 -> 16
	if a.Len() != 13 || a.EncodedLen() != 16 {
		t.Fatalf("len %d enc %d", a.Len(), a.EncodedLen())
	}
	b := a.Append(nil)
	if len(b) != 16 || b[13] != 0 || b[15] != 0 {
		t.Fatalf("bad padding % x", b)
	}
}

func TestMalformed(t *testing.T) {
	raw, _ := sampleULR().Encode()
	cases := map[string][]byte{
		"empty":        nil,
		"short header": raw[:19],
		"truncated":    raw[:len(raw)-4],
		"bad version":  append([]byte{2}, raw[1:]...),
	}
	huge := append([]byte(nil), raw...)
	huge[1], huge[2], huge[3] = 0xFF, 0xFF, 0xFC
	cases["too large"] = huge
	small := append([]byte(nil), raw...)
	small[1], small[2], small[3] = 0, 0, 8
	cases["length < header"] = small
	unaligned := append([]byte(nil), raw...)
	unaligned[3] = raw[3] | 1
	cases["unaligned"] = unaligned
	badAVP := append([]byte(nil), raw...)
	badAVP[HeaderLen+5], badAVP[HeaderLen+6], badAVP[HeaderLen+7] = 0, 0xFF, 0xFF
	cases["avp overrun"] = badAVP
	tiny := append([]byte(nil), raw...)
	tiny[HeaderLen+5], tiny[HeaderLen+6], tiny[HeaderLen+7] = 0, 0, 4
	cases["avp length < 8"] = tiny

	for name, b := range cases {
		if _, err := Decode(b); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, err := Decode(small); !errors.Is(err, ErrBadLength) {
		t.Errorf("want ErrBadLength, got %v", err)
	}
}

func TestBadPayloads(t *testing.T) {
	if _, err := (AVP{Data: []byte{1}}).Unsigned32(); err == nil {
		t.Error("u32")
	}
	if _, err := (AVP{Data: []byte{1}}).Unsigned64(); err == nil {
		t.Error("u64")
	}
	if _, err := (AVP{Data: []byte{0xff}}).UTF8String(); err == nil {
		t.Error("utf8")
	}
	if _, err := (AVP{}).DiameterIdentity(); err == nil {
		t.Error("identity")
	}
	if _, err := (AVP{Data: []byte{0, 1, 1}}).Address(); err == nil {
		t.Error("addr")
	}
	if _, err := (AVP{Data: []byte{0}}).Address(); err == nil {
		t.Error("addr short")
	}
}

func FuzzDecodeMessage(f *testing.F) {
	raw, _ := sampleULR().Encode()
	f.Add(raw)
	f.Add(raw[:HeaderLen])
	f.Add([]byte{})
	f.Add([]byte{1, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Decode(b)
		if err != nil {
			return
		}
		for _, a := range m.AVPs {
			_, _ = a.Grouped()
			_, _ = a.UTF8String()
			_, _ = a.Unsigned32()
			_, _ = a.Unsigned64()
			_, _ = a.Address()
		}
		if _, err := m.Encode(); err != nil {
			t.Fatalf("re-encode of decoded message failed: %v", err)
		}
	})
}
