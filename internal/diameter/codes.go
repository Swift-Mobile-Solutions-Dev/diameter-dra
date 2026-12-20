package diameter

// Base protocol and S6a/S6d identifiers (RFC 6733, 3GPP TS 29.272).
const (
	// Application IDs.
	AppIDBase uint32 = 0
	AppIDS6a  uint32 = 16777251

	// Vendor IDs.
	Vendor3GPP uint32 = 10415

	// Base command codes.
	CmdCapabilitiesExchange uint32 = 257
	CmdDeviceWatchdog       uint32 = 280
	CmdDisconnectPeer       uint32 = 282

	// S6a/S6d command codes.
	CmdUpdateLocation     uint32 = 316
	CmdAuthenticationInfo uint32 = 318
	CmdPurgeUE            uint32 = 321
	CmdNotify             uint32 = 323

	// Base AVP codes.
	AVPUserName            uint32 = 1
	AVPHostIPAddress       uint32 = 257
	AVPAuthApplicationID   uint32 = 258
	AVPVendorSpecificAppID uint32 = 260
	AVPSessionID           uint32 = 263
	AVPOriginHost          uint32 = 264
	AVPVendorID            uint32 = 266
	AVPResultCode          uint32 = 268
	AVPProductName         uint32 = 269
	AVPAuthSessionState    uint32 = 277
	AVPDestinationRealm    uint32 = 283
	AVPDestinationHost     uint32 = 293
	AVPOriginRealm         uint32 = 296

	// S6a AVP codes (vendor 10415).
	AVPRATType                  uint32 = 1032
	AVPULRFlags                 uint32 = 1405
	AVPVisitedPLMNID            uint32 = 1407
	AVPNumberOfRequestedVectors uint32 = 1410

	// Result codes.
	ResultSuccess         uint32 = 2001
	ResultUnableToDeliver uint32 = 3002
	ResultUnknownPeer     uint32 = 3010
)
