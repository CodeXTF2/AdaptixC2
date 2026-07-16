#pragma once

#include "WaitMask.h"
#include "Packer.h"

class Connector
{
public:
	virtual BOOL SetProfile(void* profile, BYTE* beat, ULONG beatSize) = 0;

	virtual BOOL WaitForConnection() { return TRUE; }

	virtual BOOL IsConnected() { return TRUE; }

	virtual void Disconnect() {}

	virtual void Exchange(BYTE* plainData, ULONG plainSize, BYTE* sessionKey) = 0;

	virtual void UpdateSessionKey(BYTE* sessionKey) {}

	virtual BYTE* RecvData() = 0;
	virtual int   RecvSize() = 0;
	virtual void  RecvClear() = 0;

	virtual BOOL HasPendingOutput() { return FALSE; }

	virtual BOOL HostsList(Packer* outPacker)
	{
		if (!outPacker)
			return FALSE;
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"Hosts command is not supported by this connector\n");
		return TRUE;
	}

	virtual BOOL HostAdd(ULONG index, CHAR* host, WORD port, Packer* outPacker)
	{
		if (!outPacker)
			return FALSE;
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"Hosts command is not supported by this connector\n");
		return TRUE;
	}

	virtual BOOL HostRemove(ULONG index, Packer* outPacker)
	{
		if (!outPacker)
			return FALSE;
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"Hosts command is not supported by this connector\n");
		return TRUE;
	}

	virtual BOOL HostSetMode(ULONG mode, Packer* outPacker)
	{
		if (!outPacker)
			return FALSE;
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"Host rotation mode command is not supported by this connector\n");
		return TRUE;
	}

	virtual BOOL HostSwitch(ULONG index, Packer* outPacker)
	{
		if (!outPacker)
			return FALSE;
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"Host switch command is not supported by this connector\n");
		return TRUE;
	}

	virtual BOOL Udc2BofsList(Packer* outPacker)
	{
		if (!outPacker)
			return FALSE;
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"UDC2 BOF command is not supported by this connector\n");
		return TRUE;
	}

	virtual BOOL Udc2BofAdd(ULONG index, CHAR* name, BYTE* coffData, ULONG coffDataSize, Packer* outPacker)
	{
		if (!outPacker)
			return FALSE;
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"UDC2 BOF command is not supported by this connector\n");
		return TRUE;
	}

	virtual BOOL Udc2BofRemove(ULONG index, Packer* outPacker)
	{
		if (!outPacker)
			return FALSE;
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"UDC2 BOF command is not supported by this connector\n");
		return TRUE;
	}

	virtual BOOL Udc2SetMode(ULONG mode, Packer* outPacker)
	{
		if (!outPacker)
			return FALSE;
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"UDC2 mode command is not supported by this connector\n");
		return TRUE;
	}

	virtual BOOL Udc2BofSwitch(ULONG index, Packer* outPacker)
	{
		if (!outPacker)
			return FALSE;
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"UDC2 switch command is not supported by this connector\n");
		return TRUE;
	}

	virtual void Sleep(HANDLE wakeupEvent, ULONG workingSleep, ULONG sleepDelay, ULONG jitter, BOOL hasOutput)
	{
		if (!hasOutput)
			WaitMaskWithEvent(wakeupEvent, workingSleep, sleepDelay, jitter);
	}

	virtual void CloseConnector() = 0;

	virtual ~Connector() {}
};
