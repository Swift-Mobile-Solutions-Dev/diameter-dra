// Package peer implements the RFC 6733 Diameter peer state machine:
// capabilities exchange (CER/CEA), device watchdog (DWR/DWA), graceful
// disconnect (DPR/DPA), connection election (§5.6.4), fail-closed peer
// authorisation and reconnect with exponential backoff.
package peer

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
)

// Capabilities describe one side of a Diameter connection.
type Capabilities struct {
	Host        string
	Realm       string
	ProductName string
	VendorID    uint32
	FirmwareRev uint32
	HostIPs     []netip.Addr
	// AuthApps are the Auth-Application-Ids advertised, either at the top
	// level or inside a Vendor-Specific-Application-Id.
	AuthApps []uint32
}

// S6aCapabilities returns capabilities advertising the S6a/S6d application.
func S6aCapabilities(host, realm string, ips ...netip.Addr) Capabilities {
	return Capabilities{
		Host: host, Realm: realm, ProductName: "diameter-dra",
		HostIPs: ips, AuthApps: []uint32{diameter.AppIDS6a},
	}
}

// Errors returned while validating a capabilities exchange.
var (
	ErrMissingAVP  = errors.New("peer: missing mandatory AVP")
	ErrNoCommonApp = errors.New("peer: no common application")
)

// appendCaps appends the capability AVPs shared by CER and CEA.
func (c Capabilities) appendCaps(avps []diameter.AVP) []diameter.AVP {
	m := diameter.AVPFlagMandatory
	avps = append(avps,
		diameter.NewDiameterIdentity(diameter.AVPOriginHost, m, 0, c.Host),
		diameter.NewDiameterIdentity(diameter.AVPOriginRealm, m, 0, c.Realm),
	)
	for _, ip := range c.HostIPs {
		avps = append(avps, diameter.NewAddress(diameter.AVPHostIPAddress, m, 0, ip))
	}
	avps = append(avps,
		diameter.NewUnsigned32(diameter.AVPVendorID, m, 0, c.VendorID),
		diameter.NewUTF8String(diameter.AVPProductName, 0, 0, c.ProductName),
	)
	if c.FirmwareRev != 0 {
		avps = append(avps, diameter.NewUnsigned32(diameter.AVPFirmwareRevision, 0, 0, c.FirmwareRev))
	}
	for _, app := range c.AuthApps {
		avps = append(avps, diameter.NewUnsigned32(diameter.AVPAuthApplicationID, m, 0, app))
		if app == diameter.AppIDBase {
			continue
		}
		avps = append(avps, diameter.NewGrouped(diameter.AVPVendorSpecificAppID, m, 0,
			diameter.NewUnsigned32(diameter.AVPVendorID, m, 0, diameter.Vendor3GPP),
			diameter.NewUnsigned32(diameter.AVPAuthApplicationID, m, 0, app),
		))
	}
	return avps
}

// NewCER builds a Capabilities-Exchange-Request.
func NewCER(local Capabilities, hopByHop, endToEnd uint32) *diameter.Message {
	return &diameter.Message{
		Header: diameter.Header{
			Version: diameter.Version, Flags: diameter.FlagRequest,
			Code: diameter.CmdCapabilitiesExchange, HopByHop: hopByHop, EndToEnd: endToEnd,
		},
		AVPs: local.appendCaps(nil),
	}
}

// MissingAVPError reports which mandatory AVP was absent so the CEA can carry
// it in a Failed-AVP. It matches ErrMissingAVP via errors.Is.
type MissingAVPError struct {
	Code uint32
	Name string
}

func (e *MissingAVPError) Error() string {
	return fmt.Sprintf("%s: %s (code %d)", ErrMissingAVP, e.Name, e.Code)
}

func (e *MissingAVPError) Is(target error) bool { return target == ErrMissingAVP }

// FailedAVP builds a Failed-AVP (RFC 6733 §7.5) naming an absent AVP.
func FailedAVP(code uint32) diameter.AVP {
	return diameter.NewGrouped(diameter.AVPFailedAVP, diameter.AVPFlagMandatory, 0,
		diameter.AVP{Code: code, Flags: diameter.AVPFlagMandatory})
}

// NewCEA builds a Capabilities-Exchange-Answer to req. Non-success answers
// carry no capabilities beyond the origin identity; only 3xxx results take the
// E bit. Extra AVPs (e.g. Failed-AVP) are appended to non-success answers.
func NewCEA(req *diameter.Message, local Capabilities, result uint32, extra ...diameter.AVP) *diameter.Message {
	if result != diameter.ResultSuccess {
		return diameter.ErrorAnswer(req, result, local.Host, local.Realm, "", extra...)
	}
	ans := diameter.NewAnswer(req, result, local.Host, local.Realm)
	// NewAnswer already added Result-Code and origin; add the remainder.
	full := local.appendCaps(nil)
	ans.AVPs = append(ans.AVPs, full[2:]...)
	return ans
}

// ParseCapabilities extracts and validates the capabilities in a CER or CEA.
func ParseCapabilities(m *diameter.Message) (Capabilities, error) {
	var c Capabilities
	var err error
	get := func(code uint32) (diameter.AVP, error) {
		a, ok := m.Find(code, 0)
		if !ok {
			return a, &MissingAVPError{Code: code, Name: fmt.Sprintf("code %d", code)}
		}
		return a, nil
	}
	a, err := get(diameter.AVPOriginHost)
	if err != nil {
		return c, err
	}
	if c.Host, err = a.DiameterIdentity(); err != nil {
		return c, err
	}
	if a, err = get(diameter.AVPOriginRealm); err != nil {
		return c, err
	}
	if c.Realm, err = a.DiameterIdentity(); err != nil {
		return c, err
	}
	if a, err = get(diameter.AVPVendorID); err != nil {
		return c, err
	}
	if c.VendorID, err = a.Unsigned32(); err != nil {
		return c, err
	}
	if a, err = get(diameter.AVPProductName); err != nil {
		return c, err
	}
	if c.ProductName, err = a.UTF8String(); err != nil {
		return c, err
	}
	ips := m.FindAll(diameter.AVPHostIPAddress, 0)
	if len(ips) == 0 {
		return c, &MissingAVPError{Code: diameter.AVPHostIPAddress, Name: "Host-IP-Address"}
	}
	for _, ia := range ips {
		ip, err := ia.Address()
		if err != nil {
			return c, err
		}
		c.HostIPs = append(c.HostIPs, ip)
	}
	if a, ok := m.Find(diameter.AVPFirmwareRevision, 0); ok {
		if c.FirmwareRev, err = a.Unsigned32(); err != nil {
			return c, err
		}
	}
	for _, aa := range m.FindAll(diameter.AVPAuthApplicationID, 0) {
		app, err := aa.Unsigned32()
		if err != nil {
			return c, err
		}
		c.AuthApps = appendUnique(c.AuthApps, app)
	}
	for _, vs := range m.FindAll(diameter.AVPVendorSpecificAppID, 0) {
		kids, err := vs.Grouped()
		if err != nil {
			return c, err
		}
		for _, k := range kids {
			if k.Code != diameter.AVPAuthApplicationID || k.HasVendor() {
				continue
			}
			app, err := k.Unsigned32()
			if err != nil {
				return c, err
			}
			c.AuthApps = appendUnique(c.AuthApps, app)
		}
	}
	return c, nil
}

func appendUnique(s []uint32, v uint32) []uint32 {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

// CommonApp reports whether the two sides share at least one application.
func CommonApp(a, b Capabilities) bool {
	for _, x := range a.AuthApps {
		for _, y := range b.AuthApps {
			if x == y {
				return true
			}
		}
	}
	return false
}

// resultCode returns the Result-Code of an answer.
func resultCode(m *diameter.Message) (uint32, error) {
	a, ok := m.Find(diameter.AVPResultCode, 0)
	if !ok {
		return 0, fmt.Errorf("%w: Result-Code", ErrMissingAVP)
	}
	return a.Unsigned32()
}

// newBaseRequest builds a DWR or DPR for the local identity.
func newBaseRequest(code uint32, local Capabilities, hopByHop, endToEnd uint32) *diameter.Message {
	m := diameter.AVPFlagMandatory
	return &diameter.Message{
		Header: diameter.Header{
			Version: diameter.Version, Flags: diameter.FlagRequest,
			Code: code, HopByHop: hopByHop, EndToEnd: endToEnd,
		},
		AVPs: []diameter.AVP{
			diameter.NewDiameterIdentity(diameter.AVPOriginHost, m, 0, local.Host),
			diameter.NewDiameterIdentity(diameter.AVPOriginRealm, m, 0, local.Realm),
		},
	}
}

// NewDWR builds a Device-Watchdog-Request.
func NewDWR(local Capabilities, hopByHop, endToEnd uint32) *diameter.Message {
	return newBaseRequest(diameter.CmdDeviceWatchdog, local, hopByHop, endToEnd)
}

// NewDPR builds a Disconnect-Peer-Request with the given Disconnect-Cause.
func NewDPR(local Capabilities, cause, hopByHop, endToEnd uint32) *diameter.Message {
	m := newBaseRequest(diameter.CmdDisconnectPeer, local, hopByHop, endToEnd)
	m.AVPs = append(m.AVPs, diameter.NewUnsigned32(diameter.AVPDisconnectCause, diameter.AVPFlagMandatory, 0, cause))
	return m
}
