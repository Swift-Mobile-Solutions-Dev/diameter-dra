package security

import (
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
)

// FuzzGuardCheck runs arbitrary decoded messages through every guard check.
func FuzzGuardCheck(f *testing.F) {
	f.Add([]byte{})
	f.Add(diameter.EncodeAVPs([]diameter.AVP{nested(4), diameter.NewUTF8String(diameter.AVPUserName, 0, 0, "001010000000001")}))
	g := New()
	g.Configure(config.Security{ValidateIdentifiers: true, BindOrigin: true, MaxAVPDepth: 4})
	f.Fuzz(func(t *testing.T, b []byte) {
		avps, err := diameter.DecodeAVPs(b)
		if err != nil {
			return
		}
		m := &diameter.Message{Header: diameter.Header{Flags: diameter.FlagRequest, Length: uint32(len(b))}, AVPs: avps}
		_ = g.Check(Peer{Name: "p", Realm: "r.example"}, m)
	})
}

func FuzzValidators(f *testing.F) {
	f.Add("001010000000001", []byte{0, 0xF1, 0x10})
	f.Fuzz(func(t *testing.T, s string, b []byte) {
		_ = ValidIMSI(s)
		_ = ValidPLMN(s, s)
		_ = ValidVisitedPLMN(b)
	})
}
