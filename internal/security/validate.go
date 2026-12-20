// Package security hardens the ingress path: per-peer rate limiting, message
// size and AVP nesting bounds, identifier format checks and origin-realm/IP
// anti-spoofing.
package security

import (
	"errors"
	"fmt"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
)

// ErrTooDeep and ErrMalformedGroup are returned by CheckDepth.
var (
	ErrTooDeep        = errors.New("security: AVP nesting too deep")
	ErrMalformedGroup = errors.New("security: malformed grouped AVP")
)

// ValidIMSI reports whether s looks like an IMSI: 6 to 15 ASCII digits with a
// non-zero MCC. The test PLMN (MCC 001) is accepted.
func ValidIMSI(s string) bool {
	if len(s) < 6 || len(s) > 15 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s[:3] != "000"
}

// ValidPLMN reports whether mcc (3 digits) and mnc (2 or 3 digits) are well formed.
func ValidPLMN(mcc, mnc string) bool {
	if len(mcc) != 3 || (len(mnc) != 2 && len(mnc) != 3) || mcc == "000" {
		return false
	}
	for _, s := range []string{mcc, mnc} {
		for i := 0; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				return false
			}
		}
	}
	return true
}

// ValidVisitedPLMN checks the 3-byte TBCD Visited-PLMN-Id (TS 29.272 §7.3.9):
// every nibble is a digit except the third MNC digit, which may be the 0xF filler.
func ValidVisitedPLMN(b []byte) bool {
	if len(b) != 3 {
		return false
	}
	digit := func(n byte) bool { return n <= 9 }
	if !digit(b[0]&0xF) || !digit(b[0]>>4) || !digit(b[1]&0xF) || !digit(b[2]&0xF) || !digit(b[2]>>4) {
		return false
	}
	if hi := b[1] >> 4; !digit(hi) && hi != 0xF {
		return false
	}
	return !(b[0]&0xF == 0 && b[0]>>4 == 0 && b[1]&0xF == 0) // MCC 000
}

// groupedBase and groupedS6a list the AVPs whose payload is a Grouped AVP and
// that the DRA may be asked to expand. Only these are walked by CheckDepth.
var (
	groupedBase = map[uint32]bool{260: true, 279: true, 284: true, 297: true, 443: true, 458: true}
	groupedS6a  = map[uint32]bool{
		628: true, 1034: true, 1400: true, 1401: true, 1408: true, 1409: true, 1413: true,
		1414: true, 1415: true, 1416: true, 1429: true, 1430: true, 1431: true, 1435: true,
	}
)

func isGrouped(a diameter.AVP) bool {
	if !a.HasVendor() {
		return groupedBase[a.Code]
	}
	return a.VendorID == diameter.Vendor3GPP && groupedS6a[a.Code]
}

// CheckDepth walks known Grouped AVPs and fails when nesting exceeds max
// (top-level AVPs are depth 1) or a group's payload is not a valid AVP
// sequence. Recursion never goes deeper than max.
func CheckDepth(avps []diameter.AVP, max int) error { return walk(avps, 1, max) }

func walk(avps []diameter.AVP, depth, max int) error {
	for _, a := range avps {
		if !isGrouped(a) {
			continue
		}
		if depth+1 > max {
			return fmt.Errorf("%w: limit %d", ErrTooDeep, max)
		}
		kids, err := a.Grouped()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrMalformedGroup, err)
		}
		if err := walk(kids, depth+1, max); err != nil {
			return err
		}
	}
	return nil
}
