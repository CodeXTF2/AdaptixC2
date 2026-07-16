#pragma once

#include "linux_compat.h"
#include "Connector.h"

#ifndef PROFILE_STRUCT
#define PROFILE_STRUCT
typedef struct {
	ULONG  servers_count;
	BYTE** servers;
	WORD*  ports;
	BOOL   use_ssl;
	BYTE*  http_method;
	BYTE*  uri;
	BYTE*  parameter;
	BYTE*  user_agent;
	BYTE*  http_headers;
	ULONG  ans_pre_size;
	ULONG  ans_size;
} ProfileHTTP;

typedef struct {
	BYTE* pipename;
} ProfileSMB;

typedef struct {
	BYTE* prepend;
	WORD  port;
	BYTE* rsa_public_n;
	BYTE* rsa_public_e;
} ProfileTCP;
#endif

class ConnectorOpenMalleableTCP : public Connector
{
	WORD  port = 0;
	BYTE* prepend = nullptr;

	BYTE* recvData = nullptr;
	int   recvSize = 0;
	ULONG allocaSize = 0;

	SOCKET SrvSocket;
	SOCKET ClientSocket;

	BYTE* beat      = nullptr;
	ULONG beatSize  = 0;
	BYTE* plainBeat = nullptr;
	ULONG plainBeatSize = 0;
	BOOL  connected = FALSE;
	CHAR* rsa_public_n = nullptr;
	CHAR* rsa_public_e = nullptr;

public:
	ConnectorOpenMalleableTCP();

	BOOL SetProfile(void* profile, BYTE* beat, ULONG beatSize) override;
	BOOL WaitForConnection() override;
	BOOL IsConnected() override;
	void Disconnect() override;
	void Exchange(BYTE* plainData, ULONG plainSize, BYTE* sessionKey) override;
	void UpdateSessionKey(BYTE* sessionKey) override;
	void CloseConnector() override;

	BYTE* RecvData() override;
	int   RecvSize() override;
	void  RecvClear() override;

	void Sleep(int wakeupEvent, ULONG workingSleep, ULONG sleepDelay, ULONG jitter, BOOL hasOutput) override {}

	static void* operator new(size_t sz);
	static void operator delete(void* p) noexcept;

private:
	void SendData(BYTE* data, ULONG data_size);
	void Listen();
	void DisconnectInternal();
};
