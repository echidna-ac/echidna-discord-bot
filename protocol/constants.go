package protocol

import "time"

const (
	UDPPort          = 4466
	ProtoMagic       = uint32(0x45434844)
	ProtoVersion     = uint16(0x0100)
	HeaderBytes      = 30
	HMACTagBytes     = 16
	MaxDatagramBytes = 1280
	MaxPayloadBytes  = MaxDatagramBytes - HeaderBytes - HMACTagBytes
	MaxStringBytes   = 1024

	HKDFInfo = "ECHIDNA_V1_SESSION_KEY"

	PktC2SHello         uint8 = 0x01
	PktS2CChallenge     uint8 = 0x02
	PktC2SAuthConfirm   uint8 = 0x03
	PktS2CWelcome       uint8 = 0x04
	PktC2SDisconnect    uint8 = 0x05
	PktAck              uint8 = 0x06
	PktS2CProbeReq      uint8 = 0x10
	PktC2SProbeResp     uint8 = 0x11
	PktC2STickTelemetry uint8 = 0x20
	PktC2SCombatEvent   uint8 = 0x21
	PktC2SDetectionFlag uint8 = 0x22
	PktS2CConfigUpdate  uint8 = 0x30

	ProbeHeartbeatNonce     uint8 = 0x01
	ProbeMemorySlice        uint8 = 0x02
	ProbeWorldSample        uint8 = 0x03
	ProbeBedsimOracle       uint8 = 0x04
	ProbeIntegrityAudit     uint8 = 0x05
	ProbeRuntimeAttestation uint8 = 0x06

	ProbeInterval             = 2500 * time.Millisecond
	ProbeTimeout              = 10 * time.Second
	SessionIdleLimit          = 45 * time.Second
	MaxMissedProbes           = 3
	DefaultProbeIntervalMs    = uint32(2500)
	DefaultHeartbeatTimeoutMs = uint32(10000)

	DefaultBatchSeconds = 30
	DefaultBindAddr     = "0.0.0.0:4466"
	DefaultEnvPath      = ".env"

	CheckCategoryMask   uint16 = 0xFF00
	CheckCategoryMove   uint16 = 0x0100
	CheckCategoryCombat uint16 = 0x0200
	CheckCategoryTamper uint16 = 0x0300

	DisconnectReasonNormal  uint8 = 0x00
	DisconnectReasonTimeout uint8 = 0x01
)

var BootstrapKey = []byte{
	0x45, 0x43, 0x48, 0x49, 0x44, 0x4E, 0x41, 0x5F,
	0x42, 0x4F, 0x4F, 0x54, 0x53, 0x54, 0x52, 0x41,
	0x50, 0x5F, 0x4B, 0x45, 0x59, 0x5F, 0x56, 0x31,
	0x5F, 0x34, 0x34, 0x36, 0x36, 0x5F, 0x30, 0x31,
}

var checkNames = map[uint16]string{
	0x0101: "MovementSimulation",
	0x0102: "Timer",
	0x0103: "Step",
	0x0104: "Phase",
	0x0105: "NoSlow",
	0x0106: "Flight",
	0x0107: "Strafe",
	0x0108: "Speed",
	0x0109: "AirHover",
	0x010A: "Velocity",
	0x010B: "HighJump",
	0x010C: "Glide",
	0x010D: "MidairJump",
	0x010E: "Scaffold",
	0x010F: "Blink",
	0x0110: "HorizontalSpeed",
	0x0111: "Jesus",
	0x0201: "Reach",
	0x0202: "KillAura",
	0x0203: "AutoClicker",
	0x0204: "Hitbox",
	0x0205: "AimAssist",
	0x0206: "BadPitch",
	0x0207: "InventoryMove",
	0x0301: "TextCrcMismatch",
	0x0302: "HookTamper",
	0x0303: "DebuggerDetected",
	0x0304: "MemoryTamper",
	0x0305: "UnbackedRWX",
}

func CheckName(id uint16) string {
	if name, ok := checkNames[id]; ok {
		return name
	}
	return "Unknown"
}
