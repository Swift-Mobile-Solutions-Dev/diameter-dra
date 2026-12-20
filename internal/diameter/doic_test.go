package diameter

import "testing"

func TestOLRRoundTrip(t *testing.T) {
	in := OLR{Sequence: 7, ReportType: OCReportRealm, ReductionPercent: 40, ValiditySeconds: 60}
	avps, err := DecodeAVPs(EncodeAVPs([]AVP{NewOCOLR(in)}))
	if err != nil || len(avps) != 1 {
		t.Fatalf("decode: %v %d", err, len(avps))
	}
	got, err := avps[0].OLR()
	if err != nil || got != in {
		t.Fatalf("got %+v err %v, want %+v", got, err, in)
	}
}

func TestOLRDefaultsAndBounds(t *testing.T) {
	a := NewGrouped(AVPOCOLR, 0, 0,
		NewUnsigned64(AVPOCSequenceNumber, 0, 0, 1),
		NewUnsigned32(AVPOCReportType, 0, 0, OCReportHost))
	o, err := a.OLR()
	if err != nil || o.ValiditySeconds != DefaultOCValidity {
		t.Fatalf("default validity: %+v %v", o, err)
	}
	long := NewOCOLR(OLR{Sequence: 1, ValiditySeconds: 1 << 30})
	if o, _ := long.OLR(); o.ValiditySeconds != MaxOCValidity {
		t.Fatalf("validity not clamped: %d", o.ValiditySeconds)
	}
	bad := map[string]AVP{
		"missing seq": NewGrouped(AVPOCOLR, 0, 0, NewUnsigned32(AVPOCReportType, 0, 0, 0)),
		"pct>100":     NewOCOLR(OLR{Sequence: 1, ReductionPercent: 101}),
		"bad type":    NewOCOLR(OLR{Sequence: 1, ReportType: 9}),
		"bad length":  NewGrouped(AVPOCOLR, 0, 0, NewUnsigned32(AVPOCSequenceNumber, 0, 0, 1), NewUnsigned32(AVPOCReportType, 0, 0, 0)),
	}
	for name, a := range bad {
		if _, err := a.OLR(); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestFeatureVector(t *testing.T) {
	v, err := NewOCSupportedFeatures(OCFeatureLossAlgorithm).OCFeatureVector()
	if err != nil || v != OCFeatureLossAlgorithm {
		t.Fatalf("got %d %v", v, err)
	}
	if v, err := NewGrouped(AVPOCSupportedFeatures, 0, 0).OCFeatureVector(); err != nil || v != 0 {
		t.Fatalf("empty: %d %v", v, err)
	}
}

func TestStripAVP(t *testing.T) {
	in := []AVP{NewOCSupportedFeatures(1), NewUnsigned32(AVPResultCode, 0, 0, 1)}
	if out := StripAVP(in, AVPOCSupportedFeatures); len(out) != 1 || out[0].Code != AVPResultCode || len(in) != 2 {
		t.Fatalf("strip: %+v", out)
	}
}
