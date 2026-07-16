#include "ConnectorOpenMalleableTCP.h"
#include "ApiLoader.h"
#include "ApiDefines.h"
#include "ProcLoader.h"
#include "utils.h"
#include "../third_party/TinyRSA/TinyRSA.h"
extern "C" {
#include "../third_party/tiny-AES-c/aes.h"
}
extern "C" {
#include "../third_party/tiny-AES-c/aes.c"
}

static void FillRandomBytes(BYTE* buffer, ULONG size)
{
	for (ULONG i = 0; i < size; i++)
		buffer[i] = (BYTE)(GenerateRandom32() & 0xff);
}

static BOOL Pkcs7Pad(BYTE* data, ULONG dataSize, BYTE** out, ULONG* outSize)
{
	ULONG pad = AES_BLOCKLEN - (dataSize % AES_BLOCKLEN);
	*outSize = dataSize + pad;
	*out = (BYTE*)MemAllocLocal(*outSize);
	if (!*out)
		return FALSE;
	if (data && dataSize)
		memcpy(*out, data, dataSize);
	for (ULONG i = dataSize; i < *outSize; i++)
		(*out)[i] = (BYTE)pad;
	return TRUE;
}

static BOOL Pkcs7Unpad(BYTE* data, ULONG dataSize, ULONG* outSize)
{
	if (!data || dataSize == 0 || (dataSize % AES_BLOCKLEN) != 0)
		return FALSE;
	BYTE pad = data[dataSize - 1];
	if (pad == 0 || pad > AES_BLOCKLEN || pad > dataSize)
		return FALSE;
	for (ULONG i = dataSize - pad; i < dataSize; i++) {
		if (data[i] != pad)
			return FALSE;
	}
	*outSize = dataSize - pad;
	return TRUE;
}

static BOOL BuildSessionEnvelope(BYTE* plain, ULONG plainSize, BYTE* aesKey, CHAR* rsaN, CHAR* rsaE, BYTE** out, ULONG* outSize)
{
	if (!aesKey || !rsaN || !rsaE || !out || !outSize)
		return FALSE;

	BYTE iv[AES_BLOCKLEN] = {0};
	FillRandomBytes(iv, sizeof(iv));

	BYTE* padded = NULL;
	ULONG paddedSize = 0;
	if (!Pkcs7Pad(plain, plainSize, &padded, &paddedSize))
		return FALSE;

	struct AES_ctx aes;
	AES_init_ctx_iv(&aes, aesKey, iv);
	AES_CBC_encrypt_buffer(&aes, padded, paddedSize);

	TinyRSA rsa;
	BYTE rsaBlock[512] = {0};
	if (!rsa.encrypt_bytes(aesKey, 16, rsaE, rsaN, rsaBlock, sizeof(rsaBlock))) {
		MemFreeLocal((LPVOID*)&padded, paddedSize);
		return FALSE;
	}

	*outSize = 5 + AES_BLOCKLEN + sizeof(rsaBlock) + paddedSize;
	*out = (BYTE*)MemAllocLocal(*outSize);
	if (!*out) {
		MemFreeLocal((LPVOID*)&padded, paddedSize);
		return FALSE;
	}

	ULONG offset = 0;
	(*out)[offset++] = 'O';
	(*out)[offset++] = 'M';
	(*out)[offset++] = 1;
	(*out)[offset++] = (BYTE)((sizeof(rsaBlock) >> 8) & 0xff);
	(*out)[offset++] = (BYTE)(sizeof(rsaBlock) & 0xff);
	memcpy(*out + offset, iv, AES_BLOCKLEN);
	offset += AES_BLOCKLEN;
	memcpy(*out + offset, rsaBlock, sizeof(rsaBlock));
	offset += sizeof(rsaBlock);
	memcpy(*out + offset, padded, paddedSize);

	memset(iv, 0, sizeof(iv));
	memset(rsaBlock, 0, sizeof(rsaBlock));
	MemFreeLocal((LPVOID*)&padded, paddedSize);
	return TRUE;
}

static BOOL EncryptSessionData(BYTE* plain, ULONG plainSize, BYTE* aesKey, BYTE** out, ULONG* outSize)
{
	if (!aesKey || !out || !outSize)
		return FALSE;

	BYTE iv[AES_BLOCKLEN] = {0};
	FillRandomBytes(iv, sizeof(iv));

	BYTE* padded = NULL;
	ULONG paddedSize = 0;
	if (!Pkcs7Pad(plain, plainSize, &padded, &paddedSize))
		return FALSE;

	struct AES_ctx aes;
	AES_init_ctx_iv(&aes, aesKey, iv);
	AES_CBC_encrypt_buffer(&aes, padded, paddedSize);

	*outSize = AES_BLOCKLEN + paddedSize;
	*out = (BYTE*)MemAllocLocal(*outSize);
	if (!*out) {
		MemFreeLocal((LPVOID*)&padded, paddedSize);
		return FALSE;
	}
	memcpy(*out, iv, AES_BLOCKLEN);
	memcpy(*out + AES_BLOCKLEN, padded, paddedSize);
	memset(iv, 0, sizeof(iv));
	MemFreeLocal((LPVOID*)&padded, paddedSize);
	return TRUE;
}

static BOOL DecryptSessionData(BYTE* data, ULONG dataSize, BYTE* aesKey, BYTE** out, ULONG* outSize)
{
	if (!data || !aesKey || dataSize < AES_BLOCKLEN * 2 || ((dataSize - AES_BLOCKLEN) % AES_BLOCKLEN) != 0)
		return FALSE;

	ULONG cipherSize = dataSize - AES_BLOCKLEN;
	BYTE* plain = (BYTE*)MemAllocLocal(cipherSize);
	if (!plain)
		return FALSE;
	memcpy(plain, data + AES_BLOCKLEN, cipherSize);

	struct AES_ctx aes;
	AES_init_ctx_iv(&aes, aesKey, data);
	AES_CBC_decrypt_buffer(&aes, plain, cipherSize);

	ULONG plainSize = 0;
	if (!Pkcs7Unpad(plain, cipherSize, &plainSize)) {
		MemFreeLocal((LPVOID*)&plain, cipherSize);
		return FALSE;
	}
	*out = plain;
	*outSize = plainSize;
	return TRUE;
}

void* ConnectorOpenMalleableTCP::operator new(size_t sz) 
{
	void* p = MemAllocLocal(sz);
	return p;
}

void ConnectorOpenMalleableTCP::operator delete(void* p) noexcept 
{
	MemFreeLocal(&p, sizeof(ConnectorOpenMalleableTCP));
}

ConnectorOpenMalleableTCP::ConnectorOpenMalleableTCP()
{
    this->functions = (TCPFUNC*)ApiWin->LocalAlloc(LPTR, sizeof(TCPFUNC));

    this->functions->LocalAlloc   = ApiWin->LocalAlloc;
    this->functions->LocalReAlloc = ApiWin->LocalReAlloc;
    this->functions->LocalFree    = ApiWin->LocalFree;
    this->functions->LoadLibraryA = ApiWin->LoadLibraryA;
    this->functions->GetLastError = ApiWin->GetLastError;
    this->functions->GetTickCount = ApiWin->GetTickCount;

	this->functions->WSAStartup		 = ApiWin->WSAStartup;
	this->functions->WSACleanup		 = ApiWin->WSACleanup;
	this->functions->socket			 = ApiWin->socket;
	this->functions->ioctlsocket	 = ApiWin->ioctlsocket;
	this->functions->WSAGetLastError = ApiWin->WSAGetLastError;
	this->functions->closesocket	 = ApiWin->closesocket;
	this->functions->listen			 = ApiWin->listen;
	this->functions->bind			 = ApiWin->bind;
	this->functions->select			 = ApiWin->select;
	this->functions->accept		     = ApiWin->accept;
	this->functions->__WSAFDIsSet	 = ApiWin->__WSAFDIsSet;
	this->functions->send		     = ApiWin->send;
	this->functions->recv		     = ApiWin->recv;
	this->functions->shutdown		 = ApiWin->shutdown;
}

BOOL ConnectorOpenMalleableTCP::SetProfile(void* profilePtr, BYTE* beatData, ULONG beatDataSize)
{
	ProfileTCP profile = *(ProfileTCP*)profilePtr;
	this->rsa_public_n = (CHAR*)profile.rsa_public_n;
	this->rsa_public_e = (CHAR*)profile.rsa_public_e;

	if (beatData && beatDataSize > 64) {
		BYTE* encryptedBeat = NULL;
		ULONG encryptedBeatSize = 0;
		BYTE* sessionKey = beatData + 52;
		this->plainBeat = (BYTE*)MemAllocLocal(beatDataSize);
		if (!this->plainBeat)
			return FALSE;
		memcpy(this->plainBeat, beatData, beatDataSize);
		this->plainBeatSize = beatDataSize;
		if (!BuildSessionEnvelope(beatData + 4, beatDataSize - 4, sessionKey, this->rsa_public_n, this->rsa_public_e, &encryptedBeat, &encryptedBeatSize))
			return FALSE;

		this->beatSize = encryptedBeatSize + 4;
		this->beat = (BYTE*)MemAllocLocal(this->beatSize);
		if (this->beat) {
			memcpy(this->beat, beatData, 4);
			memcpy(this->beat + 4, encryptedBeat, encryptedBeatSize);
		}
		MemFreeLocal((LPVOID*)&encryptedBeat, encryptedBeatSize);
		if (!this->beat)
			return FALSE;
	}
	this->port = profile.port;

	WSAData WSAData;
	if (this->functions->WSAStartup(514u, &WSAData) < 0)
		return FALSE;

	SOCKET sock = this->functions->socket(AF_INET, SOCK_STREAM, 0);
	if (sock == -1)
		return FALSE;

	struct sockaddr_in saddr = { 0 };
	saddr.sin_family = AF_INET;
	saddr.sin_port = ((this->port >> 8) & 0x00FF) | ((this->port << 8) & 0xFF00); // port

	if (this->functions->bind(sock, (struct sockaddr*)&saddr, sizeof(sockaddr)) == -1) {
		this->functions->closesocket(sock);
		return FALSE;
	}

	if (this->functions->listen(sock, 1) == -1) {
		this->functions->closesocket(sock);
		return FALSE;
	}

	this->prepend = profile.prepend;
	this->SrvSocket = sock;
	return TRUE;
}

BOOL CheckState(SOCKET sock, int timeoutMs)
{
	ULONG endTime = ApiWin->GetTickCount() + timeoutMs;
	while (ApiWin->GetTickCount() < endTime) {

		fd_set readSet;
		FD_ZERO(&readSet);
		FD_SET(sock, &readSet);
		timeval timeout = { 0, 100 };

		int selResult = ApiWin->select(0, &readSet, NULL, NULL, &timeout);
		if (selResult == 0)
			return TRUE;

		if (selResult == SOCKET_ERROR)
			return FALSE;

		char buf;
		int recvResult = ApiWin->recv(sock, &buf, 1, MSG_PEEK);
		if (recvResult == 0)
			return FALSE;

		if (recvResult < 0)
		{
			int err = ApiWin->WSAGetLastError();
			if (err == WSAEWOULDBLOCK)
				return TRUE;
		}
		else return TRUE;
	}
	return FALSE;
}

void ConnectorOpenMalleableTCP::SendData(BYTE* data, ULONG data_size)
{
    this->recvSize = 0;

    if (data && data_size) {
		
		if (this->functions->send(this->ClientSocket, (const char*)&data_size, 4, 0) != -1) {
			DWORD index = 0;
			DWORD size = 0;
			DWORD NumberOfBytesWritten = 0;
			while (1) {
				size = data_size - index;
				if (data_size - index > 0x1000)
					size = 0x1000;

				NumberOfBytesWritten = this->functions->send(this->ClientSocket, (const char*)(data + index), size, 0);
				if (NumberOfBytesWritten == -1)
					break;

				index += NumberOfBytesWritten;
				if (index >= data_size)
					break;
			}
		}
    }

	bool alive = false;
	ULONG endTime = this->functions->GetTickCount() + 2500;
	while (this->functions->GetTickCount() < endTime) {

		fd_set readfds;
		readfds.fd_count = 1;
		readfds.fd_array[0] = this->ClientSocket;
		timeval timeout = { 0, 100 };

		int selResult = this->functions->select(0, &readfds, NULL, NULL, &timeout);
		if (selResult == 0) {
			alive = true;
			break;
		}

		if (selResult == SOCKET_ERROR)
			break;

		char buf;
		int recvResult = this->functions->recv(this->ClientSocket, &buf, 1, MSG_PEEK);
		if (recvResult == 0)
			break;

		if (recvResult < 0) {
			if (this->functions->WSAGetLastError() == WSAEWOULDBLOCK) {
				alive = true;
				break;
			}
		}
		else {
			alive = true;
			break;
		}
	}

	if (!alive) {
		this->recvSize = -1;
		return;
	}

    DWORD totalBytesAvail = 0;
	int result = this->functions->ioctlsocket(this->ClientSocket, FIONREAD, &totalBytesAvail);
    if (result != -1 && totalBytesAvail >= 4) {

        ULONG dataLength = 0;
		if (this->functions->recv(this->ClientSocket, (PCHAR)&dataLength, 4, 0) != -1 && dataLength) {
            if (dataLength > this->allocaSize) {
                this->recvData   = (BYTE*)this->functions->LocalReAlloc(this->recvData, dataLength, 0);
                this->allocaSize = dataLength;
            }

            ULONG index = 0;
			int NumberOfBytesRead = 0;
			while ((NumberOfBytesRead = this->functions->recv(this->ClientSocket, (PCHAR)this->recvData + index, dataLength - index, 0)) && NumberOfBytesRead != -1) {
                index += NumberOfBytesRead;

                if (index > dataLength) {
                    this->recvSize = -1;
                    return;
                }

                if (index == dataLength)
                    break;
			}
            this->recvSize = index;
		}
    }
}

BYTE* ConnectorOpenMalleableTCP::RecvData()
{
    return this->recvData;
}

int ConnectorOpenMalleableTCP::RecvSize()
{
    return this->recvSize;
}

void ConnectorOpenMalleableTCP::RecvClear()
{
	if (this->recvData && this->allocaSize) {
		if (this->recvSize > 0)
			memset(this->recvData, 0, this->recvSize);
		else 
			memset(this->recvData, 0, this->allocaSize);
	}
	this->recvSize = 0;
}

void ConnectorOpenMalleableTCP::Listen()
{
	fd_set readfds;
	readfds.fd_count = 1;
	readfds.fd_array[0] = this->SrvSocket;

	while (1) {
		int sel = this->functions->select(0, &readfds, 0, 0, NULL);
		if (sel > 0 && readfds.fd_array[0] == this->SrvSocket) {
			SOCKET clientSock = this->functions->accept(this->SrvSocket, 0, 0);
			if (clientSock != -1) {
				this->ClientSocket = clientSock;
				break;
			}
		}
	}

    this->recvData = (BYTE*)this->functions->LocalAlloc(LPTR, 0x100000);
    this->allocaSize = 0x100000;
}

BOOL ConnectorOpenMalleableTCP::WaitForConnection()
{
    this->Listen();
    this->SendData(this->beat, this->beatSize);
    this->connected = TRUE;
    return TRUE;
}

BOOL ConnectorOpenMalleableTCP::IsConnected()
{
    return this->connected;
}

void ConnectorOpenMalleableTCP::Disconnect()
{
    this->DisconnectInternal();
    this->connected = FALSE;
}

void ConnectorOpenMalleableTCP::Exchange(BYTE* plainData, ULONG plainSize, BYTE* sessionKey)
{
	BYTE* encryptedData = NULL;
	ULONG encryptedDataSize = 0;

    if (plainData && plainSize > 0) {
		if (EncryptSessionData(plainData, plainSize, sessionKey, &encryptedData, &encryptedDataSize))
			this->SendData(encryptedData, encryptedDataSize);
		else
			this->SendData(NULL, 0);
    }
    else {
        this->SendData(NULL, 0);
    }
	if (encryptedData)
		MemFreeLocal((LPVOID*)&encryptedData, encryptedDataSize);

    if (this->recvSize < 0) {
        this->connected = FALSE;
        return;
    }

    if (this->recvSize > 0 && this->recvData) {
		BYTE* plainResponse = NULL;
		ULONG plainResponseSize = 0;
		if (DecryptSessionData(this->recvData, this->recvSize, sessionKey, &plainResponse, &plainResponseSize)) {
			this->RecvClear();
			if (plainResponseSize > this->allocaSize) {
				this->recvData = (BYTE*)this->functions->LocalReAlloc(this->recvData, plainResponseSize, 0);
				this->allocaSize = plainResponseSize;
			}
			memcpy(this->recvData, plainResponse, plainResponseSize);
			this->recvSize = (int)plainResponseSize;
			MemFreeLocal((LPVOID*)&plainResponse, plainResponseSize);
		}
		else {
			this->RecvClear();
		}
    }
}

void ConnectorOpenMalleableTCP::UpdateSessionKey(BYTE* sessionKey)
{
	if (!sessionKey || !this->plainBeat || this->plainBeatSize < 64)
		return;

	memcpy(this->plainBeat + 52, sessionKey, 16);

	BYTE* encryptedBeat = NULL;
	ULONG encryptedBeatSize = 0;
	if (!BuildSessionEnvelope(this->plainBeat + 4, this->plainBeatSize - 4, sessionKey, this->rsa_public_n, this->rsa_public_e, &encryptedBeat, &encryptedBeatSize))
		return;

	if (this->beat) {
		memset(this->beat, 0, this->beatSize);
		this->functions->LocalFree(this->beat);
		this->beat = nullptr;
		this->beatSize = 0;
	}

	this->beatSize = encryptedBeatSize + 4;
	this->beat = (BYTE*)MemAllocLocal(this->beatSize);
	if (this->beat) {
		memcpy(this->beat, this->plainBeat, 4);
		memcpy(this->beat + 4, encryptedBeat, encryptedBeatSize);
	}
	else {
		this->beatSize = 0;
	}
	MemFreeLocal((LPVOID*)&encryptedBeat, encryptedBeatSize);
}

void ConnectorOpenMalleableTCP::DisconnectInternal()
{
    if (this->allocaSize && this->recvData) {
        memset(this->recvData, 0, this->allocaSize);
        this->functions->LocalFree(this->recvData);
        this->recvData = NULL;
    }

    this->allocaSize = 0;
    this->recvData = 0;
	this->functions->shutdown(this->ClientSocket, 2);
	this->functions->closesocket(this->ClientSocket);
}

void ConnectorOpenMalleableTCP::CloseConnector()
{
	if (this->beat && this->beatSize) {
		memset(this->beat, 0, this->beatSize);
		MemFreeLocal((LPVOID*)&this->beat, this->beatSize);
		this->beat = NULL;
		this->beatSize = 0;
	}
	if (this->plainBeat && this->plainBeatSize) {
		memset(this->plainBeat, 0, this->plainBeatSize);
		MemFreeLocal((LPVOID*)&this->plainBeat, this->plainBeatSize);
		this->plainBeat = NULL;
		this->plainBeatSize = 0;
	}
	this->functions->shutdown(this->SrvSocket, 2);
	this->functions->closesocket(this->SrvSocket);
}
