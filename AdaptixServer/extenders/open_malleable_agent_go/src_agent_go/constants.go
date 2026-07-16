package main

const (
	commandCat           uint32 = 24
	commandCopy          uint32 = 12
	commandCD            uint32 = 8
	commandDownload      uint32 = 32
	commandDownloadState uint32 = 35
	commandGetUID        uint32 = 22
	commandHelloWorld    uint32 = 0x9001
	commandRotateKey     uint32 = 0x9002
	commandBCHosts       uint32 = 0x9004
	commandJobsKill      uint32 = 47
	commandJobList       uint32 = 46
	commandLink          uint32 = 38
	commandLS            uint32 = 14
	commandMV            uint32 = 18
	commandMkdir         uint32 = 27
	commandPivotExec     uint32 = 37
	commandPSList        uint32 = 41
	commandPSKill        uint32 = 42
	commandPSRun         uint32 = 43
	commandProfile       uint32 = 21
	commandPWD           uint32 = 4
	commandRM            uint32 = 17
	commandTerminate     uint32 = 10
	commandUnlink        uint32 = 39
	commandUpload        uint32 = 33

	commandTunnelStartTCP uint32 = 62
	commandTunnelStartUDP uint32 = 63
	commandTunnelWriteTCP uint32 = 64
	commandTunnelWriteUDP uint32 = 65
	commandTunnelClose    uint32 = 66
	commandTunnelReverse  uint32 = 67
	commandTunnelAccept   uint32 = 68
	commandTunnelPause    uint32 = 69
	commandTunnelResume   uint32 = 70

	commandShellStart  uint32 = 71
	commandShellWrite  uint32 = 72
	commandShellClose  uint32 = 73
	commandShellAccept uint32 = 74

	commandSaveMemory uint32 = 0x2321
	commandError      uint32 = 0x1111ffff
	commandJob        uint32 = 0x8437
)

const (
	errnoNotSupported  uint32 = 95
	errnoGeneric       uint32 = 1
	errnoNoEntry       uint32 = 2
	errnoPermission    uint32 = 13
	errnoExists        uint32 = 17
	errnoInvalidArg    uint32 = 22
	errnoNoBufferSpace uint32 = 105
)

const (
	downloadStart    byte = 0x1
	downloadContinue byte = 0x2
	downloadFinish   byte = 0x3

	downloadStateRunning  byte = 0x1
	downloadStateFinished byte = 0x3
	downloadStateCanceled byte = 0x4
)

const (
	jobTypeProcess   byte = 0x3
	jobTypeShell     byte = 0x4
	jobStateRunning  byte = 0x1
	jobStateFinished byte = 0x2
	jobStateKilled   byte = 0x3
)

const (
	pivotTypeTCP        byte = 2
	pivotTypeDisconnect byte = 10
)

const (
	tunnelCreateSuccess byte = 0
	tunnelCreateError   byte = 1

	tunnelStateClose   byte = 0
	tunnelStateReady   byte = 1
	tunnelStateConnect byte = 2

	tunnelModeSendTCP    byte = 0
	tunnelModeSendUDP    byte = 1
	tunnelModeReverseTCP byte = 2

	tunnelBufferHighWatermark = 0x400000
	tunnelBufferLowWatermark  = 0x100000
	tunnelBufferHardCap       = 0x1000000
)

const (
	rotationRoundRobin uint32 = 0
	rotationFallback   uint32 = 1
	rotationRandom     uint32 = 2
)

const (
	transportHTTP = "OpenMalleableHTTP"
	transportTCP  = "OpenMalleableTCP"
	transportDNS  = "OpenMalleableDNS"
)
