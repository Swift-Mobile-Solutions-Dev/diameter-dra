package diameter

import "fmt"

// RFC 7683 Diameter Overload Indication Conveyance AVP codes.
const (
	AVPOCSupportedFeatures uint32 = 621
	AVPOCFeatureVector     uint32 = 622
	AVPOCOLR               uint32 = 623
	AVPOCSequenceNumber    uint32 = 624
	AVPOCValidityDuration  uint32 = 625
	AVPOCReportType        uint32 = 626
	AVPOCReductionPercent  uint32 = 627
)

// OC-Feature-Vector bits and OC-Report-Type values.
const (
	OCFeatureLossAlgorithm uint64 = 0x1 // RFC 7683 §5.1 default (loss) algorithm

	OCReportHost  uint32 = 0
	OCReportRealm uint32 = 1

	// DefaultOCValidity is the validity of an OLR that omits the AVP (RFC 7683 §5.2.3).
	DefaultOCValidity uint32 = 30
	// MaxOCValidity is the largest permitted OC-Validity-Duration, in seconds.
	MaxOCValidity uint32 = 86400
)

// OLR is a decoded OC-OLR AVP.
type OLR struct {
	Sequence         uint64
	ReportType       uint32
	ReductionPercent uint32
	ValiditySeconds  uint32
}

// NewOCSupportedFeatures builds OC-Supported-Features advertising vector.
func NewOCSupportedFeatures(vector uint64) AVP {
	return NewGrouped(AVPOCSupportedFeatures, 0, 0,
		NewUnsigned64(AVPOCFeatureVector, 0, 0, vector))
}

// NewOCOLR builds an OC-OLR AVP.
func NewOCOLR(o OLR) AVP {
	return NewGrouped(AVPOCOLR, 0, 0,
		NewUnsigned64(AVPOCSequenceNumber, 0, 0, o.Sequence),
		NewUnsigned32(AVPOCReportType, 0, 0, o.ReportType),
		NewUnsigned32(AVPOCReductionPercent, 0, 0, o.ReductionPercent),
		NewUnsigned32(AVPOCValidityDuration, 0, 0, o.ValiditySeconds),
	)
}

// OCFeatureVector decodes an OC-Supported-Features AVP and returns its
// OC-Feature-Vector (0 when the child is absent, as RFC 7683 §5.1.1 specifies).
func (a AVP) OCFeatureVector() (uint64, error) {
	kids, err := a.Grouped()
	if err != nil {
		return 0, err
	}
	for _, k := range kids {
		if k.Code == AVPOCFeatureVector && !k.HasVendor() {
			return k.Unsigned64()
		}
	}
	return 0, nil
}

// OLR decodes an OC-OLR AVP, applying RFC 7683 defaults and bounds. The
// sequence number and report type are required.
func (a AVP) OLR() (OLR, error) {
	kids, err := a.Grouped()
	if err != nil {
		return OLR{}, err
	}
	o := OLR{ValiditySeconds: DefaultOCValidity}
	var seq, typ bool
	for _, k := range kids {
		if k.HasVendor() {
			continue
		}
		switch k.Code {
		case AVPOCSequenceNumber:
			if o.Sequence, err = k.Unsigned64(); err != nil {
				return OLR{}, err
			}
			seq = true
		case AVPOCReportType:
			if o.ReportType, err = k.Unsigned32(); err != nil {
				return OLR{}, err
			}
			typ = true
		case AVPOCReductionPercent:
			if o.ReductionPercent, err = k.Unsigned32(); err != nil {
				return OLR{}, err
			}
		case AVPOCValidityDuration:
			if o.ValiditySeconds, err = k.Unsigned32(); err != nil {
				return OLR{}, err
			}
		}
	}
	if !seq || !typ {
		return OLR{}, fmt.Errorf("%w: OC-OLR missing sequence number or report type", ErrBadAVPPayload)
	}
	if o.ReductionPercent > 100 || o.ReportType > OCReportRealm {
		return OLR{}, fmt.Errorf("%w: OC-OLR out of range", ErrBadAVPPayload)
	}
	o.ValiditySeconds = min(o.ValiditySeconds, MaxOCValidity)
	return o, nil
}

// StripAVP returns avps without top-level non-vendor AVPs of the given code.
// The input slice is not modified.
func StripAVP(avps []AVP, code uint32) []AVP {
	out := make([]AVP, 0, len(avps))
	for _, a := range avps {
		if a.Code == code && !a.HasVendor() {
			continue
		}
		out = append(out, a)
	}
	return out
}
