package diameter

import "strings"

// ErrorAnswer builds a protocol-error answer (RFC 6733 §7.2) for req: the E
// bit is set, the R bit cleared, and the command code, Application-Id,
// Hop-by-Hop and End-to-End identifiers are copied from the request. The
// Session-Id (when present) is echoed. errMsg is optional.
func ErrorAnswer(req *Message, result uint32, originHost, originRealm, errMsg string) *Message {
	ans := NewAnswer(req, result, originHost, originRealm)
	ans.Header.Flags |= FlagError
	if errMsg != "" {
		ans.AVPs = append(ans.AVPs, NewUTF8String(AVPErrorMessage, 0, 0, errMsg))
	}
	return ans
}

// NewAnswer builds a plain answer to req carrying Result-Code, Origin-Host
// and Origin-Realm. The proxiable bit is inherited from the request.
func NewAnswer(req *Message, result uint32, originHost, originRealm string) *Message {
	h := req.Header
	ans := &Message{Header: Header{
		Version:  Version,
		Flags:    h.Flags & FlagProxiable,
		Code:     h.Code,
		AppID:    h.AppID,
		HopByHop: h.HopByHop,
		EndToEnd: h.EndToEnd,
	}}
	if sid, ok := req.Find(AVPSessionID, 0); ok {
		ans.AVPs = append(ans.AVPs, NewOctetString(AVPSessionID, AVPFlagMandatory, 0, sid.Data))
	}
	ans.AVPs = append(ans.AVPs,
		NewUnsigned32(AVPResultCode, AVPFlagMandatory, 0, result),
		NewDiameterIdentity(AVPOriginHost, AVPFlagMandatory, 0, originHost),
		NewDiameterIdentity(AVPOriginRealm, AVPFlagMandatory, 0, originRealm),
	)
	return ans
}

// HasRouteRecord reports whether m already carries a Route-Record AVP naming
// host, i.e. forwarding it would loop (answered with 3005).
func HasRouteRecord(m *Message, host string) bool {
	for _, a := range m.FindAll(AVPRouteRecord, 0) {
		if s, err := a.DiameterIdentity(); err == nil && strings.EqualFold(s, host) {
			return true
		}
	}
	return false
}
