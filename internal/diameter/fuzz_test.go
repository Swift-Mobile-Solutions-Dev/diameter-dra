package diameter

import (
	"bytes"
	"testing"
)

func seedAVPs(f *testing.F) {
	f.Add([]byte{})
	f.Add(EncodeAVPs([]AVP{NewUTF8String(AVPUserName, AVPFlagMandatory, 0, "001010000000001")}))
	f.Add(EncodeAVPs([]AVP{NewGrouped(AVPVendorSpecificAppID, AVPFlagMandatory, 0,
		NewUnsigned32(AVPVendorID, AVPFlagMandatory, 0, Vendor3GPP),
		NewUnsigned32(AVPAuthApplicationID, AVPFlagMandatory, 0, AppIDS6a))}))
	f.Add([]byte{0, 0, 0, 1, 0x80, 0xFF, 0xFF, 0xFF}) // huge length, vendor flag
	f.Add([]byte{0, 0, 0, 1, 0, 0, 0, 4})             // length below header
	f.Add(bytes.Repeat([]byte{0xFF}, 40))
}

// FuzzDecodeAVPs checks that parsing never panics and that anything that
// parses re-encodes to an equivalent, again parseable sequence.
func FuzzDecodeAVPs(f *testing.F) {
	seedAVPs(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		avps, err := DecodeAVPs(b)
		if err != nil {
			return
		}
		again, err := DecodeAVPs(EncodeAVPs(avps))
		if err != nil || len(again) != len(avps) {
			t.Fatalf("re-encode round trip failed: %v (%d vs %d AVPs)", err, len(again), len(avps))
		}
		for i := range avps {
			if again[i].Code != avps[i].Code || !bytes.Equal(again[i].Data, avps[i].Data) {
				t.Fatalf("AVP %d changed in round trip", i)
			}
		}
	})
}

// FuzzGroupedDecode expands Grouped payloads recursively to a bounded depth,
// as the router does on demand, and exercises the typed accessors.
func FuzzGroupedDecode(f *testing.F) {
	seedAVPs(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		var walk func(data []byte, depth int)
		walk = func(data []byte, depth int) {
			avps, err := DecodeAVPs(data)
			if err != nil || depth == 0 {
				return
			}
			for _, a := range avps {
				_, _ = a.UTF8String()
				_, _ = a.DiameterIdentity()
				_, _ = a.Unsigned32()
				_, _ = a.Unsigned64()
				_, _ = a.Address()
				walk(a.Data, depth-1)
			}
		}
		walk(b, 6)
	})
}
