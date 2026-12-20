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
	CmdCancelLocation     uint32 = 317
	CmdAuthenticationInfo uint32 = 318
	CmdInsertSubscriber   uint32 = 319
	CmdDeleteSubscriber   uint32 = 320
	CmdPurgeUE            uint32 = 321
	CmdReset              uint32 = 322
	CmdNotify             uint32 = 323

	// Base AVP codes.
	AVPUserName            uint32 = 1
	AVPHostIPAddress       uint32 = 257
	AVPAuthApplicationID   uint32 = 258
	AVPVendorSpecificAppID uint32 = 260
	AVPAcctApplicationID   uint32 = 259
	AVPSupportedVendorID   uint32 = 265
	AVPFirmwareRevision    uint32 = 267
	AVPDisconnectCause     uint32 = 273
	AVPFailedAVP           uint32 = 279
	AVPErrorMessage        uint32 = 281
	AVPRouteRecord         uint32 = 282
	AVPErrorReportingHost  uint32 = 294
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
	ResultRealmNotServed  uint32 = 3003
	ResultTooBusy         uint32 = 3004
	ResultLoopDetected    uint32 = 3005
	ResultAppUnsupported  uint32 = 3007
	ResultUnknownPeer     uint32 = 3010
	ResultNoCommonApp     uint32 = 5010
	ResultInvalidAVPValue uint32 = 5004
	ResultMissingAVP      uint32 = 5005
	ResultUnableToComply  uint32 = 5012
	ResultInvalidAVPLen   uint32 = 5014

	// Disconnect-Cause values (RFC 6733 §5.4.3).
	DisconnectRebooting       uint32 = 0
	DisconnectBusy            uint32 = 1
	DisconnectDoNotWantToTalk uint32 = 2
)
