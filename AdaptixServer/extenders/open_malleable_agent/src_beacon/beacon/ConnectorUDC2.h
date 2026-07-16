#pragma once

#include <windows.h>
#include "Connector.h"
#include "AgentConfig.h"
#include "bof_loader.h"

typedef int(*UDC2ProxyCall)(const char* sendBuf, int sendBufLen, char* recvBuf, int recvBufMaxLen);
typedef void(*UDC2ProxyClose)();

typedef struct _UDC2_INFO {
	DWORD version;
	UDC2ProxyCall proxyCall;
	UDC2ProxyClose proxyClose;
} UDC2_INFO, *PUDC2_INFO;

typedef struct _UDC2_BOF_INSTANCE {
	CHAR name[128];
	BYTE* coffData;
	ULONG coffDataSize;
	BOF_PERSISTENT_CONTEXT context;
	UDC2_INFO info;
	BOOL initialized;
	BOOL healthy;
	BOOL sessionStarted;
	BOOL ownsCoffData;
} UDC2_BOF_INSTANCE, *PUDC2_BOF_INSTANCE;

class ConnectorUDC2 : public Connector
{
	UDC2_BOF_INSTANCE* bofs = nullptr;
	ULONG bofCount = 0;
	ULONG bofStrategy = UDC2_BOF_STRATEGY_ROUND_ROBIN;
	ULONG activeBofIndex = 0;
	ULONG nextBofIndex = 0;
	BOOL connected = FALSE;

	BYTE* recvData = nullptr;
	int recvSize = 0;
	ULONG allocaSize = 0;

	BYTE* beat = nullptr;
	ULONG beatSize = 0;
	BYTE* plainBeat = nullptr;
	ULONG plainBeatSize = 0;

	CHAR* rsa_public_n = nullptr;
	CHAR* rsa_public_e = nullptr;

	static const int PROXY_RECV_BUF_SIZE = 1024 * 1024;
	BYTE* proxyRecvBuf = nullptr;

public:
	ConnectorUDC2();

	BOOL SetProfile(void* profile, BYTE* beat, ULONG beatSize) override;
	BOOL WaitForConnection() override;
	BOOL IsConnected() override;
	void Disconnect() override;
	void Exchange(BYTE* plainData, ULONG plainSize, BYTE* sessionKey) override;
	void UpdateSessionKey(BYTE* sessionKey) override;
	void CloseConnector() override;

	BYTE* RecvData() override;
	int RecvSize() override;
	void RecvClear() override;

	BOOL Udc2BofsList(Packer* outPacker) override;
	BOOL Udc2BofAdd(ULONG index, CHAR* name, BYTE* coffData, ULONG coffDataSize, Packer* outPacker) override;
	BOOL Udc2BofRemove(ULONG index, Packer* outPacker) override;
	BOOL Udc2SetMode(ULONG mode, Packer* outPacker) override;
	BOOL Udc2BofSwitch(ULONG index, Packer* outPacker) override;

	static void* operator new(size_t sz);
	static void operator delete(void* p) noexcept;

private:
	BOOL InitializeBofs(ProfileUDC2* profile);
	BOOL InitializeBofInstance(UDC2_BOF_INSTANCE* bof, CHAR* name, BYTE* coffData, ULONG coffDataSize, BOOL ownsCoffData);
	BOOL HasAvailableBof();
	UDC2_BOF_INSTANCE* SelectBof();
	void MarkBofFailed(UDC2_BOF_INSTANCE* bof);
	void CloseBof(UDC2_BOF_INSTANCE* bof, BOOL releaseCoffData = TRUE);
	BOOL ResetFallbackBofs();
	BOOL SendPayloadWithBof(UDC2_BOF_INSTANCE* bof, BYTE* payload, ULONG payloadSize, BYTE* sessionKey);
	BOOL SendEncryptedPayload(BYTE* payload, ULONG payloadSize, BYTE* sessionKey, BOOL sendPayloadAfterSessionStart);
};
