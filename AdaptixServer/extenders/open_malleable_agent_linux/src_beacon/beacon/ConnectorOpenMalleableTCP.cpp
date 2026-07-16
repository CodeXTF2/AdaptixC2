#include "ConnectorOpenMalleableTCP.h"
#include "linux_compat.h"
#include "utils.h"
#include "../third_party/TinyRSA/TinyRSA.h"

#include <sys/select.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <time.h>

extern "C" {
#define AES_init_ctx ConnTCP_AES_init_ctx
#define AES_init_ctx_iv ConnTCP_AES_init_ctx_iv
#define AES_ctx_set_iv ConnTCP_AES_ctx_set_iv
#define AES_ECB_encrypt ConnTCP_AES_ECB_encrypt
#define AES_ECB_decrypt ConnTCP_AES_ECB_decrypt
#define AES_CBC_encrypt_buffer ConnTCP_AES_CBC_encrypt_buffer
#define AES_CBC_decrypt_buffer ConnTCP_AES_CBC_decrypt_buffer
#define AES_CTR_xcrypt_buffer ConnTCP_AES_CTR_xcrypt_buffer
#include "../third_party/tiny-AES-c/aes.h"
#include "../third_party/tiny-AES-c/aes.c"
#undef AES_CTR_xcrypt_buffer
#undef AES_CBC_decrypt_buffer
#undef AES_CBC_encrypt_buffer
#undef AES_ECB_decrypt
#undef AES_ECB_encrypt
#undef AES_ctx_set_iv
#undef AES_init_ctx_iv
#undef AES_init_ctx
}

static ULONG GetTickCountMs()
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (ULONG)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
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
	ConnTCP_AES_init_ctx_iv(&aes, aesKey, iv);
	ConnTCP_AES_CBC_encrypt_buffer(&aes, padded, paddedSize);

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
	ConnTCP_AES_init_ctx_iv(&aes, aesKey, iv);
	ConnTCP_AES_CBC_encrypt_buffer(&aes, padded, paddedSize);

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
	ConnTCP_AES_init_ctx_iv(&aes, aesKey, data);
	ConnTCP_AES_CBC_decrypt_buffer(&aes, plain, cipherSize);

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

	SOCKET sock = socket(AF_INET, SOCK_STREAM, 0);
	if (sock == -1)
		return FALSE;

	int optval = 1;
	setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval));

	struct sockaddr_in saddr = { 0 };
	saddr.sin_family = AF_INET;
	saddr.sin_port = ((this->port >> 8) & 0x00FF) | ((this->port << 8) & 0xFF00);
	saddr.sin_addr.s_addr = INADDR_ANY;

	if (bind(sock, (struct sockaddr*)&saddr, sizeof(saddr)) == -1) {
		close(sock);
		return FALSE;
	}

	if (listen(sock, 1) == -1) {
		close(sock);
		return FALSE;
	}

	this->prepend = profile.prepend;
	this->SrvSocket = sock;
	return TRUE;
}

static BOOL CheckState(SOCKET sock, int timeoutMs)
{
	ULONG endTime = GetTickCountMs() + timeoutMs;
	while (GetTickCountMs() < endTime) {

		fd_set readSet;
		FD_ZERO(&readSet);
		FD_SET(sock, &readSet);
		struct timeval timeout = { 0, 100 };

		int selResult = select(sock + 1, &readSet, NULL, NULL, &timeout);
		if (selResult == 0)
			return TRUE;

		if (selResult == SOCKET_ERROR)
			return FALSE;

		char buf;
		int recvResult = recv(sock, &buf, 1, MSG_PEEK);
		if (recvResult == 0)
			return FALSE;

		if (recvResult < 0) {
			int err = errno;
			if (err == EWOULDBLOCK || err == EAGAIN)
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

		if (send(this->ClientSocket, (const char*)&data_size, 4, 0) != -1) {
			DWORD index = 0;
			DWORD size = 0;
			int NumberOfBytesWritten = 0;
			while (1) {
				size = data_size - index;
				if (data_size - index > 0x1000)
					size = 0x1000;

				NumberOfBytesWritten = send(this->ClientSocket, (const char*)(data + index), size, 0);
				if (NumberOfBytesWritten == -1)
					break;

				index += NumberOfBytesWritten;
				if (index >= data_size)
					break;
			}
		}
    }

	bool alive = false;
	ULONG endTime = GetTickCountMs() + 2500;
	while (GetTickCountMs() < endTime) {

		fd_set readfds;
		FD_ZERO(&readfds);
		FD_SET(this->ClientSocket, &readfds);
		struct timeval timeout = { 0, 100 };

		int selResult = select(this->ClientSocket + 1, &readfds, NULL, NULL, &timeout);
		if (selResult == 0) {
			alive = true;
			break;
		}

		if (selResult == SOCKET_ERROR)
			break;

		char buf;
		int recvResult = recv(this->ClientSocket, &buf, 1, MSG_PEEK);
		if (recvResult == 0)
			break;

		if (recvResult < 0) {
			if (errno == EWOULDBLOCK || errno == EAGAIN) {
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
	int result = ioctl(this->ClientSocket, FIONREAD, &totalBytesAvail);
    if (result != -1 && totalBytesAvail >= 4) {

        ULONG dataLength = 0;
		if (recv(this->ClientSocket, (char*)&dataLength, 4, 0) != -1 && dataLength) {
            if (dataLength > this->allocaSize) {
                this->recvData   = (BYTE*)MemReallocLocal(this->recvData, dataLength);
                this->allocaSize = dataLength;
            }

            ULONG index = 0;
			int NumberOfBytesRead = 0;
			while ((NumberOfBytesRead = recv(this->ClientSocket, (char*)this->recvData + index, dataLength - index, 0)) && NumberOfBytesRead != -1) {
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
	FD_ZERO(&readfds);
	FD_SET(this->SrvSocket, &readfds);

	while (1) {
		fd_set tmpfds = readfds;
		int sel = select(this->SrvSocket + 1, &tmpfds, 0, 0, NULL);
		if (sel > 0 && FD_ISSET(this->SrvSocket, &tmpfds)) {
			SOCKET clientSock = accept(this->SrvSocket, 0, 0);
			if (clientSock != -1) {
				this->ClientSocket = clientSock;
				break;
			}
		}
	}

    this->recvData = (BYTE*)MemAllocLocal(0x100000);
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
				this->recvData = (BYTE*)MemReallocLocal(this->recvData, plainResponseSize);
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
		MemFreeLocal((LPVOID*)&this->beat, this->beatSize);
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
        MemFreeLocal((LPVOID*)&this->recvData, this->allocaSize);
        this->recvData = NULL;
    }

    this->allocaSize = 0;
    this->recvData = 0;
	shutdown(this->ClientSocket, SHUT_RDWR);
	close(this->ClientSocket);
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
	shutdown(this->SrvSocket, SHUT_RDWR);
	close(this->SrvSocket);
}
