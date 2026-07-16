#include "ConnectorOpenMalleableSMB.h"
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

void* ConnectorOpenMalleableSMB::operator new(size_t sz) 
{
    void* p = MemAllocLocal(sz);
    return p;
}

void ConnectorOpenMalleableSMB::operator delete(void* p) noexcept 
{
    MemFreeLocal(&p, sizeof(ConnectorOpenMalleableSMB));
}

ConnectorOpenMalleableSMB::ConnectorOpenMalleableSMB()
{
	this->functions = (SMBFUNC*) ApiWin->LocalAlloc(LPTR, sizeof(SMBFUNC));

	this->functions->LocalAlloc   = ApiWin->LocalAlloc;
	this->functions->LocalReAlloc = ApiWin->LocalReAlloc;
	this->functions->LocalFree    = ApiWin->LocalFree;
	this->functions->LoadLibraryA = ApiWin->LoadLibraryA;
	this->functions->GetLastError = ApiWin->GetLastError;
	this->functions->ReadFile     = ApiWin->ReadFile;
	this->functions->WriteFile    = ApiWin->WriteFile;

	this->functions->NtClose = ApiNt->NtClose;

	this->functions->CreateNamedPipeA    = ApiWin->CreateNamedPipeA;
	this->functions->DisconnectNamedPipe = ApiWin->DisconnectNamedPipe;
	this->functions->PeekNamedPipe       = ApiWin->PeekNamedPipe;
	this->functions->ConnectNamedPipe    = (decltype(ConnectNamedPipe)*) GetSymbolAddress(SysModules->Kernel32, HASH_FUNC_CONNECTNAMEDPIPE);
	this->functions->FlushFileBuffers    = (decltype(FlushFileBuffers)*) GetSymbolAddress(SysModules->Kernel32, HASH_FUNC_FLUSHFILEBUFFERS);

	this->functions->AllocateAndInitializeSid     = (decltype(AllocateAndInitializeSid)*)     GetSymbolAddress(SysModules->Advapi32, HASH_FUNC_ALLOCATEANDINITIALIZESID);
	this->functions->InitializeSecurityDescriptor = (decltype(InitializeSecurityDescriptor)*) GetSymbolAddress(SysModules->Advapi32, HASH_FUNC_INITIALIZESECURITYDESCRIPTOR);
	this->functions->FreeSid                      = (decltype(FreeSid)*)                      GetSymbolAddress(SysModules->Advapi32, HASH_FUNC_FREESID);
	this->functions->SetEntriesInAclA             = (decltype(SetEntriesInAclA)*)             GetSymbolAddress(SysModules->Advapi32, HASH_FUNC_SETENTRIESINACLA);
	this->functions->SetSecurityDescriptorDacl    = (decltype(SetSecurityDescriptorDacl)*)    GetSymbolAddress(SysModules->Advapi32, HASH_FUNC_SETSECURITYDESCRIPTORDACL);
}

BOOL ConnectorOpenMalleableSMB::SetProfile(void* profilePtr, BYTE* beatData, ULONG beatDataSize)
{
	ProfileSMB profile = *(ProfileSMB*)profilePtr;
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
	PSID pEveryoneSID = nullptr;
    SID_IDENTIFIER_AUTHORITY pIdentifierAuthority;
    *(DWORD*)pIdentifierAuthority.Value = 0;
    *(WORD*)&pIdentifierAuthority.Value[4] = 256;
    if (!this->functions->AllocateAndInitializeSid(&pIdentifierAuthority, 1, 0, 0, 0, 0, 0, 0, 0, 0, &pEveryoneSID))
        return FALSE;

	PACL pACL = nullptr;
    EXPLICIT_ACCESS pListOfExplicitEntries = { 0 };
    pListOfExplicitEntries.grfAccessPermissions = GENERIC_READ | GENERIC_WRITE; //  STANDARD_RIGHTS_ALL | SPECIFIC_RIGHTS_ALL; // 
    pListOfExplicitEntries.grfAccessMode        = SET_ACCESS;
    pListOfExplicitEntries.Trustee.TrusteeForm  = TRUSTEE_IS_SID;
    pListOfExplicitEntries.Trustee.TrusteeType  = TRUSTEE_IS_WELL_KNOWN_GROUP;
    pListOfExplicitEntries.Trustee.ptstrName    = (LPTSTR)pEveryoneSID;

    if (this->functions->SetEntriesInAclA(1, &pListOfExplicitEntries, nullptr, &pACL) != ERROR_SUCCESS)
        return FALSE;

    PSECURITY_DESCRIPTOR pSD = this->functions->LocalAlloc(LPTR, SECURITY_DESCRIPTOR_MIN_LENGTH);
    if (!pSD || !this->functions->InitializeSecurityDescriptor(pSD, SECURITY_DESCRIPTOR_REVISION) || !this->functions->SetSecurityDescriptorDacl(pSD, TRUE, pACL, FALSE)) 
        return FALSE;

	SECURITY_ATTRIBUTES sa = { sizeof(SECURITY_ATTRIBUTES), pSD, FALSE };
    this->hChannel = this->functions->CreateNamedPipeA((CHAR*) profile.pipename, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, PIPE_UNLIMITED_INSTANCES, 0x100000, 0x100000, 0, &sa);
    if (this->hChannel == INVALID_HANDLE_VALUE)
        return FALSE;

    this->functions->FreeSid(pEveryoneSID);
    this->functions->LocalFree(pACL);
    this->functions->LocalFree(pSD);

    return TRUE;
}

void ConnectorOpenMalleableSMB::SendData(BYTE* data, ULONG data_size)
{
    this->recvSize = 0;

    if (data && data_size) {
        DWORD NumberOfBytesWritten = 0;
        if ( this->functions->WriteFile(this->hChannel, (LPVOID)&data_size, 4, &NumberOfBytesWritten, NULL) ) {
            
            DWORD index = 0;
            DWORD size  = 0;
            NumberOfBytesWritten = 0;
            while (1) {
                size = data_size - index;
                if (data_size - index > 0x2000)
                    size = 0x2000;

                if ( !this->functions->WriteFile(this->hChannel, data + index, size, &NumberOfBytesWritten, 0) )
                    break;

                index += NumberOfBytesWritten;
                if (index >= data_size)
                    break;
            }
        }
        this->functions->FlushFileBuffers(this->hChannel);
    }

    DWORD totalBytesAvail = 0;
    BOOL result = this->functions->PeekNamedPipe(this->hChannel, 0, 0, 0, &totalBytesAvail, 0);
    if (result && totalBytesAvail >= 4) {

        DWORD NumberOfBytesRead = 0;
        DWORD dataLength = 0;
        if ( this->functions->ReadFile(this->hChannel, &dataLength, 4, &NumberOfBytesRead, 0) ) {
            
            if (dataLength > this->allocaSize) {
                this->recvData = (BYTE*) this->functions->LocalReAlloc(this->recvData, dataLength, 0);
                this->allocaSize = dataLength;
            }

            NumberOfBytesRead = 0;
            int index = 0;
            while( this->functions->ReadFile(this->hChannel, this->recvData + index, dataLength - index, &NumberOfBytesRead, 0) && NumberOfBytesRead) {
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

BYTE* ConnectorOpenMalleableSMB::RecvData()
{
    return this->recvData;
}

int ConnectorOpenMalleableSMB::RecvSize()
{
	return this->recvSize;
}

void ConnectorOpenMalleableSMB::RecvClear()
{
    if ( this->recvData && this->allocaSize )
        memset(this->recvData, 0, this->recvSize);
    this->recvSize = 0;
}

void ConnectorOpenMalleableSMB::Listen()
{
    while ( !this->functions->ConnectNamedPipe(this->hChannel, nullptr) && this->functions->GetLastError() != ERROR_PIPE_CONNECTED);

    this->recvData = (BYTE*) this->functions->LocalAlloc(LPTR, 0x100000);
    this->allocaSize = 0x100000;
}

BOOL ConnectorOpenMalleableSMB::WaitForConnection()
{
    this->Listen();
    this->SendData(this->beat, this->beatSize);
    this->connected = TRUE;
    return TRUE;
}

BOOL ConnectorOpenMalleableSMB::IsConnected()
{
    return this->connected;
}

void ConnectorOpenMalleableSMB::Disconnect()
{
    this->DisconnectInternal();
    this->connected = FALSE;
}

void ConnectorOpenMalleableSMB::Exchange(BYTE* plainData, ULONG plainSize, BYTE* sessionKey)
{
	BYTE* encryptedData = NULL;
	ULONG encryptedDataSize = 0;

    if (plainData && plainSize > 0) {
		if (EncryptSessionData(plainData, plainSize, sessionKey, &encryptedData, &encryptedDataSize))
			this->SendData(encryptedData, encryptedDataSize);
		else
			this->SendData(NULL, 0);
    } else {
        this->SendData(NULL, 0);
    }
	if (encryptedData)
		MemFreeLocal((LPVOID*)&encryptedData, encryptedDataSize);

    if (this->recvSize == 0 && TEB->LastErrorValue == ERROR_BROKEN_PIPE) {
        TEB->LastErrorValue = 0;
        this->connected = FALSE;
        return;
    }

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

void ConnectorOpenMalleableSMB::UpdateSessionKey(BYTE* sessionKey)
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

void ConnectorOpenMalleableSMB::DisconnectInternal() 
{
    if (this->allocaSize) {
        memset(this->recvData, 0, this->allocaSize);
        this->functions->LocalFree(this->recvData);
        this->recvData = nullptr;
    }

    this->allocaSize = 0;
    this->recvData = nullptr;

    this->functions->FlushFileBuffers(this->hChannel);
    this->functions->DisconnectNamedPipe(this->hChannel);
}

void ConnectorOpenMalleableSMB::CloseConnector()
{
    if (this->beat && this->beatSize) {
        memset(this->beat, 0, this->beatSize);
        MemFreeLocal((LPVOID*)&this->beat, this->beatSize);
        this->beat = nullptr;
        this->beatSize = 0;
    }
    if (this->plainBeat && this->plainBeatSize) {
        memset(this->plainBeat, 0, this->plainBeatSize);
        MemFreeLocal((LPVOID*)&this->plainBeat, this->plainBeatSize);
        this->plainBeat = nullptr;
        this->plainBeatSize = 0;
    }
    this->functions->NtClose(this->hChannel);
}
