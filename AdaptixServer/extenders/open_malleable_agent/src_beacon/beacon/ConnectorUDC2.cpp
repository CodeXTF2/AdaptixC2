#include "ConnectorUDC2.h"
#include "utils.h"
#include "../third_party/TinyRSA/TinyRSA.h"
extern "C" {
#include "../third_party/tiny-AES-c/aes.h"
}
extern "C" {
#include "../third_party/tiny-AES-c/aes.c"
}

static const ULONG UDC2_BEAT_SESSION_KEY_OFFSET = 48;

static void FillRandomBytes(BYTE* buffer, ULONG size)
{
	for (ULONG i = 0; i < size; i++)
		buffer[i] = (BYTE)(GenerateRandom32() & 0xff);
}

static void SetBofName(UDC2_BOF_INSTANCE* bof, CHAR* name)
{
	if (!bof)
		return;
	memset(bof->name, 0, sizeof(bof->name));
	if (!name || !name[0]) {
		memcpy(bof->name, "unnamed", 7);
		return;
	}

	CHAR* base = name;
	for (ULONG i = 0; name[i] != 0; i++) {
		if (name[i] == '\\' || name[i] == '/')
			base = name + i + 1;
	}
	if (!base || !base[0])
		base = (CHAR*)"unnamed";

	ULONG i = 0;
	for (; i < sizeof(bof->name) - 1 && base[i] != 0; i++)
		bof->name[i] = base[i];
	bof->name[i] = 0;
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

void* ConnectorUDC2::operator new(size_t sz)
{
	return MemAllocLocal(sz);
}

void ConnectorUDC2::operator delete(void* p) noexcept
{
	MemFreeLocal(&p, sizeof(ConnectorUDC2));
}

ConnectorUDC2::ConnectorUDC2()
{
}

BOOL ConnectorUDC2::SetProfile(void* profilePtr, BYTE* beatData, ULONG beatDataSize)
{
	ProfileUDC2 profile = *(ProfileUDC2*)profilePtr;
	this->bofStrategy = profile.bof_strategy;
	this->rsa_public_n = (CHAR*)profile.rsa_public_n;
	this->rsa_public_e = (CHAR*)profile.rsa_public_e;

	if (!profile.bofs || !profile.bof_count || !this->rsa_public_n || !this->rsa_public_e)
		return FALSE;

	if (beatData && beatDataSize > UDC2_BEAT_SESSION_KEY_OFFSET + 16) {
		this->plainBeat = (BYTE*)MemAllocLocal(beatDataSize);
		if (!this->plainBeat)
			return FALSE;
		memcpy(this->plainBeat, beatData, beatDataSize);
		this->plainBeatSize = beatDataSize;

		BYTE* sessionKey = beatData + UDC2_BEAT_SESSION_KEY_OFFSET;
		if (!BuildSessionEnvelope(beatData, beatDataSize, sessionKey, this->rsa_public_n, this->rsa_public_e, &this->beat, &this->beatSize))
			return FALSE;
	}

	this->proxyRecvBuf = (BYTE*)MemAllocLocal(PROXY_RECV_BUF_SIZE);
	if (!this->proxyRecvBuf)
		return FALSE;

	return this->InitializeBofs(&profile);
}

BOOL ConnectorUDC2::InitializeBofs(ProfileUDC2* profile)
{
	if (!profile || !profile->bofs || !profile->bof_count)
		return FALSE;

	this->bofCount = profile->bof_count;
	this->bofs = (UDC2_BOF_INSTANCE*)MemAllocLocal(this->bofCount * sizeof(UDC2_BOF_INSTANCE));
	if (!this->bofs)
		return FALSE;
	memset(this->bofs, 0, this->bofCount * sizeof(UDC2_BOF_INSTANCE));

	BOOL initializedAny = FALSE;
	for (ULONG i = 0; i < this->bofCount; i++) {
		if (this->InitializeBofInstance(&this->bofs[i], (CHAR*)profile->bofs[i].bof_name, profile->bofs[i].bof_data, profile->bofs[i].bof_data_size, FALSE)) {
			initializedAny = TRUE;
		}
		else {
			this->CloseBof(&this->bofs[i]);
		}
	}

	return initializedAny;
}

BOOL ConnectorUDC2::InitializeBofInstance(UDC2_BOF_INSTANCE* bof, CHAR* name, BYTE* coffData, ULONG coffDataSize, BOOL ownsCoffData)
{
	if (!bof || !coffData || !coffDataSize)
		return FALSE;

	memset(bof, 0, sizeof(UDC2_BOF_INSTANCE));
	SetBofName(bof, name);
	bof->coffData = coffData;
	bof->coffDataSize = coffDataSize;
	bof->ownsCoffData = ownsCoffData;
	bof->info.version = 1;

	if (ObjectExecutePersistent((char*)"go", bof->coffData, bof->coffDataSize, (unsigned char*)&bof->info, sizeof(bof->info), &bof->context) &&
		bof->info.proxyCall && bof->info.proxyClose) {
		bof->initialized = TRUE;
		bof->healthy = TRUE;
		return TRUE;
	}

	this->CloseBof(bof);
	return FALSE;
}

BOOL ConnectorUDC2::HasAvailableBof()
{
	for (ULONG i = 0; i < this->bofCount; i++) {
		if (this->bofs[i].initialized && this->bofs[i].healthy && this->bofs[i].info.proxyCall)
			return TRUE;
	}
	return FALSE;
}

UDC2_BOF_INSTANCE* ConnectorUDC2::SelectBof()
{
	if (!this->bofs || !this->bofCount)
		return NULL;

	if (this->bofStrategy == UDC2_BOF_STRATEGY_FALLBACK) {
		if (this->activeBofIndex < this->bofCount) {
			UDC2_BOF_INSTANCE* active = &this->bofs[this->activeBofIndex];
			if (active->initialized && active->healthy && active->info.proxyCall)
				return active;
		}
		for (ULONG i = 0; i < this->bofCount; i++) {
			if (this->bofs[i].initialized && this->bofs[i].healthy && this->bofs[i].info.proxyCall) {
				this->activeBofIndex = i;
				return &this->bofs[i];
			}
		}
		return NULL;
	}

	if (this->bofStrategy == UDC2_BOF_STRATEGY_RANDOM) {
		ULONG start = GenerateRandom32() % this->bofCount;
		for (ULONG i = 0; i < this->bofCount; i++) {
			ULONG index = (start + i) % this->bofCount;
			UDC2_BOF_INSTANCE* bof = &this->bofs[index];
			if (!bof->initialized || !bof->info.proxyCall)
				continue;
			if (!bof->healthy) {
				bof->healthy = TRUE;
				bof->sessionStarted = FALSE;
			}
			this->activeBofIndex = index;
			this->nextBofIndex = (index + 1) % this->bofCount;
			return bof;
		}
		return NULL;
	}

	for (ULONG i = 0; i < this->bofCount; i++) {
		ULONG index = (this->nextBofIndex + i) % this->bofCount;
		UDC2_BOF_INSTANCE* bof = &this->bofs[index];
		if (!bof->initialized || !bof->info.proxyCall)
			continue;
		if (!bof->healthy) {
			bof->healthy = TRUE;
			bof->sessionStarted = FALSE;
		}
		this->nextBofIndex = (index + 1) % this->bofCount;
		this->activeBofIndex = index;
		return bof;
	}
	return NULL;
}

void ConnectorUDC2::MarkBofFailed(UDC2_BOF_INSTANCE* bof)
{
	if (!bof)
		return;
	bof->healthy = FALSE;
}

void ConnectorUDC2::CloseBof(UDC2_BOF_INSTANCE* bof, BOOL releaseCoffData)
{
	if (!bof)
		return;
	BYTE* coffData = bof->coffData;
	ULONG coffDataSize = bof->coffDataSize;
	BOOL ownsCoffData = bof->ownsCoffData;

	if (bof->initialized && bof->info.proxyClose)
		bof->info.proxyClose();
	ObjectCleanupPersistent(&bof->context);
	if (releaseCoffData && bof->ownsCoffData && bof->coffData && bof->coffDataSize)
		MemFreeLocal((LPVOID*)&bof->coffData, bof->coffDataSize);
	memset(&bof->context, 0, sizeof(bof->context));
	memset(&bof->info, 0, sizeof(bof->info));
	if (releaseCoffData) {
		bof->coffData = NULL;
		bof->coffDataSize = 0;
		bof->ownsCoffData = FALSE;
	}
	else {
		bof->coffData = coffData;
		bof->coffDataSize = coffDataSize;
		bof->ownsCoffData = ownsCoffData;
	}
	bof->initialized = FALSE;
	bof->healthy = FALSE;
	bof->sessionStarted = FALSE;
}

BOOL ConnectorUDC2::ResetFallbackBofs()
{
	if (!this->bofs || !this->bofCount)
		return FALSE;

	BOOL anyAvailable = FALSE;
	for (ULONG i = 0; i < this->bofCount; i++) {
		UDC2_BOF_INSTANCE* bof = &this->bofs[i];
		if (bof->initialized && bof->info.proxyCall) {
			bof->healthy = TRUE;
			bof->sessionStarted = FALSE;
			anyAvailable = TRUE;
		}
	}

	this->activeBofIndex = 0;
	this->nextBofIndex = 0;
	this->connected = anyAvailable;
	return anyAvailable;
}

BOOL ConnectorUDC2::Udc2BofsList(Packer* outPacker)
{
	if (!outPacker)
		return FALSE;

	CHAR output[8192] = {0};
	ULONG offset = 0;
	const CHAR* strategyName = "round_robin";
	if (this->bofStrategy == UDC2_BOF_STRATEGY_FALLBACK)
		strategyName = "fallback";
	else if (this->bofStrategy == UDC2_BOF_STRATEGY_RANDOM)
		strategyName = "random";
	int written = ApiWin->snprintf(output + offset, sizeof(output) - offset, "Strategy: %s\nLoaded UDC2 BOFs: %lu\n", strategyName, this->bofCount);
	if (written > 0)
		offset += (ULONG)written;

	for (ULONG i = 0; i < this->bofCount && offset < sizeof(output) - 1; i++) {
		const CHAR* name = this->bofs[i].name[0] ? this->bofs[i].name : "unnamed";
		const CHAR* tag = (i == this->activeBofIndex) ? " (active)" : "";
		written = ApiWin->snprintf(output + offset, sizeof(output) - offset, "%lu. %s%s\n", i + 1, name, tag);
		if (written <= 0)
			break;
		offset += (ULONG)written;
	}

	outPacker->Pack8(TRUE);
	outPacker->PackStringA(output);
	return TRUE;
}

BOOL ConnectorUDC2::Udc2BofAdd(ULONG index, CHAR* name, BYTE* coffData, ULONG coffDataSize, Packer* outPacker)
{
	if (!outPacker)
		return FALSE;
	if (!coffData || !coffDataSize) {
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"UDC2 BOF add failed: empty BOF data\n");
		return TRUE;
	}
	if (index > this->bofCount) {
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"UDC2 BOF add failed: index is out of range\n");
		return TRUE;
	}

	BYTE* coffCopy = (BYTE*)MemAllocLocal(coffDataSize);
	if (!coffCopy) {
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"UDC2 BOF add failed: memory allocation failed\n");
		return TRUE;
	}
	memcpy(coffCopy, coffData, coffDataSize);

	UDC2_BOF_INSTANCE newBof;
	memset(&newBof, 0, sizeof(newBof));
	if (!this->InitializeBofInstance(&newBof, name, coffCopy, coffDataSize, TRUE)) {
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"UDC2 BOF add failed: could not initialize BOF\n");
		return TRUE;
	}

	UDC2_BOF_INSTANCE* newBofs = (UDC2_BOF_INSTANCE*)MemAllocLocal((this->bofCount + 1) * sizeof(UDC2_BOF_INSTANCE));
	if (!newBofs) {
		this->CloseBof(&newBof);
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"UDC2 BOF add failed: memory allocation failed\n");
		return TRUE;
	}
	memset(newBofs, 0, (this->bofCount + 1) * sizeof(UDC2_BOF_INSTANCE));

	if (index > 0)
		memcpy(newBofs, this->bofs, index * sizeof(UDC2_BOF_INSTANCE));
	memcpy(&newBofs[index], &newBof, sizeof(UDC2_BOF_INSTANCE));
	if (index < this->bofCount)
		memcpy(&newBofs[index + 1], &this->bofs[index], (this->bofCount - index) * sizeof(UDC2_BOF_INSTANCE));

	if (this->bofs)
		MemFreeLocal((LPVOID*)&this->bofs, this->bofCount * sizeof(UDC2_BOF_INSTANCE));
	this->bofs = newBofs;
	this->bofCount++;
	if (this->activeBofIndex >= index)
		this->activeBofIndex++;
	if (this->nextBofIndex >= index)
		this->nextBofIndex++;
	if (this->activeBofIndex >= this->bofCount)
		this->activeBofIndex = 0;
	if (this->nextBofIndex >= this->bofCount)
		this->nextBofIndex = 0;
	this->connected = TRUE;

	CHAR message[128] = {0};
	ApiWin->snprintf(message, sizeof(message), "Added UDC2 BOF at index %lu. Total BOFs: %lu\n", index + 1, this->bofCount);
	outPacker->Pack8(TRUE);
	outPacker->PackStringA(message);
	return TRUE;
}

BOOL ConnectorUDC2::Udc2BofRemove(ULONG index, Packer* outPacker)
{
	if (!outPacker)
		return FALSE;
	if (this->bofCount <= 1) {
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"UDC2 BOF remove failed: cannot remove the last BOF\n");
		return TRUE;
	}
	if (index >= this->bofCount) {
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"UDC2 BOF remove failed: index is out of range\n");
		return TRUE;
	}

	ULONG newCount = this->bofCount - 1;
	UDC2_BOF_INSTANCE* newBofs = (UDC2_BOF_INSTANCE*)MemAllocLocal(newCount * sizeof(UDC2_BOF_INSTANCE));
	if (!newBofs) {
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"UDC2 BOF remove failed: memory allocation failed\n");
		return TRUE;
	}
	memset(newBofs, 0, newCount * sizeof(UDC2_BOF_INSTANCE));

	this->CloseBof(&this->bofs[index]);
	if (index > 0)
		memcpy(newBofs, this->bofs, index * sizeof(UDC2_BOF_INSTANCE));
	if (index + 1 < this->bofCount)
		memcpy(&newBofs[index], &this->bofs[index + 1], (this->bofCount - index - 1) * sizeof(UDC2_BOF_INSTANCE));

	MemFreeLocal((LPVOID*)&this->bofs, this->bofCount * sizeof(UDC2_BOF_INSTANCE));
	this->bofs = newBofs;
	this->bofCount = newCount;

	BOOL removedActive = (this->activeBofIndex == index);

	if (this->activeBofIndex > index)
		this->activeBofIndex--;
	else if (this->activeBofIndex >= this->bofCount)
		this->activeBofIndex = 0;

	if (this->nextBofIndex > index)
		this->nextBofIndex--;
	else if (this->nextBofIndex >= this->bofCount)
		this->nextBofIndex = 0;

	if (removedActive && this->bofCount > 0) {
		if (this->activeBofIndex >= this->bofCount)
			this->activeBofIndex = 0;
		this->bofs[this->activeBofIndex].sessionStarted = FALSE;
		this->nextBofIndex = (this->activeBofIndex + 1) % this->bofCount;
	}

	this->connected = this->HasAvailableBof();

	CHAR message[128] = {0};
	ApiWin->snprintf(message, sizeof(message), "Removed UDC2 BOF at index %lu. Total BOFs: %lu\n", index + 1, this->bofCount);
	outPacker->Pack8(TRUE);
	outPacker->PackStringA(message);
	return TRUE;
}

BOOL ConnectorUDC2::Udc2SetMode(ULONG mode, Packer* outPacker)
{
	if (!outPacker)
		return FALSE;
	if (mode != UDC2_BOF_STRATEGY_ROUND_ROBIN && mode != UDC2_BOF_STRATEGY_FALLBACK && mode != UDC2_BOF_STRATEGY_RANDOM) {
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"UDC2 mode failed: mode must be 1 (round_robin), 2 (fallback) or 3 (random)\n");
		return TRUE;
	}

	this->bofStrategy = mode;
	this->activeBofIndex = 0;
	this->nextBofIndex = 0;
	for (ULONG i = 0; i < this->bofCount; i++) {
		if (this->bofs[i].initialized && this->bofs[i].info.proxyCall) {
			this->bofs[i].healthy = TRUE;
			this->bofs[i].sessionStarted = FALSE;
		}
	}

	CHAR message[128] = {0};
	const CHAR* modeName = "round_robin";
	if (mode == UDC2_BOF_STRATEGY_FALLBACK)
		modeName = "fallback";
	else if (mode == UDC2_BOF_STRATEGY_RANDOM)
		modeName = "random";
	ApiWin->snprintf(message, sizeof(message), "UDC2 BOF strategy set to %s\n", modeName);
	outPacker->Pack8(TRUE);
	outPacker->PackStringA(message);
	return TRUE;
}

BOOL ConnectorUDC2::Udc2BofSwitch(ULONG index, Packer* outPacker)
{
	if (!outPacker)
		return FALSE;
	if (index >= this->bofCount) {
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"UDC2 BOF switch failed: index is out of range\n");
		return TRUE;
	}
	UDC2_BOF_INSTANCE* bof = &this->bofs[index];
	if (!bof->initialized || !bof->info.proxyCall) {
		outPacker->Pack8(FALSE);
		outPacker->PackStringA((LPSTR)"UDC2 BOF switch failed: BOF is not initialized\n");
		return TRUE;
	}

	bof->healthy = TRUE;
	bof->sessionStarted = FALSE;
	this->activeBofIndex = index;
	this->nextBofIndex = (index + 1) % this->bofCount;
	this->bofStrategy = UDC2_BOF_STRATEGY_FALLBACK;
	this->connected = TRUE;

	CHAR message[128] = {0};
	ApiWin->snprintf(message, sizeof(message), "Switched to BOF %lu (%s), mode set to fallback\n", index + 1, bof->name[0] ? bof->name : "unnamed");
	outPacker->Pack8(TRUE);
	outPacker->PackStringA(message);
	return TRUE;
}

BOOL ConnectorUDC2::WaitForConnection()
{
	this->connected = this->HasAvailableBof();
	if (!this->connected)
		this->connected = this->ResetFallbackBofs();
	return this->connected;
}

BOOL ConnectorUDC2::IsConnected()
{
	return this->connected;
}

void ConnectorUDC2::Disconnect()
{
	this->connected = FALSE;
	if (this->bofs) {
		for (ULONG i = 0; i < this->bofCount; i++)
			this->bofs[i].sessionStarted = FALSE;
	}
}

BOOL ConnectorUDC2::SendPayloadWithBof(UDC2_BOF_INSTANCE* bof, BYTE* payload, ULONG payloadSize, BYTE* sessionKey)
{
	if (!bof || !bof->initialized || !bof->healthy || !bof->info.proxyCall || !payload || !payloadSize)
		return FALSE;

	ULONG frameSize = payloadSize + 4;
	BYTE* frame = (BYTE*)MemAllocLocal(frameSize);
	if (!frame)
		return FALSE;
	memcpy(frame, &payloadSize, 4);
	memcpy(frame + 4, payload, payloadSize);

	memset(this->proxyRecvBuf, 0, PROXY_RECV_BUF_SIZE);
	int read = bof->info.proxyCall((const char*)frame, (int)frameSize, (char*)this->proxyRecvBuf, PROXY_RECV_BUF_SIZE);
	MemFreeLocal((LPVOID*)&frame, frameSize);
	if (read <= 0) {
		this->recvSize = read;
		return FALSE;
	}
	if (read < 4)
		return FALSE;

	ULONG responseSize = 0;
	memcpy(&responseSize, this->proxyRecvBuf, 4);
	if (responseSize == 0 || responseSize > (ULONG)(read - 4))
		return TRUE;

	BYTE* outerResponse = NULL;
	ULONG outerResponseSize = 0;
	if (!DecryptSessionData(this->proxyRecvBuf + 4, responseSize, sessionKey, &outerResponse, &outerResponseSize))
		return FALSE;

	BYTE* plainResponse = NULL;
	ULONG plainResponseSize = 0;
	if (outerResponseSize > 0) {
		if (!DecryptSessionData(outerResponse, outerResponseSize, sessionKey, &plainResponse, &plainResponseSize)) {
			MemFreeLocal((LPVOID*)&outerResponse, outerResponseSize);
			return FALSE;
		}
		MemFreeLocal((LPVOID*)&outerResponse, outerResponseSize);
	}
	MemFreeLocal((LPVOID*)&outerResponse, outerResponseSize);

	this->RecvClear();
	if (plainResponse && plainResponseSize > 0) {
		if (plainResponseSize > this->allocaSize) {
			if (this->recvData && this->allocaSize)
				MemFreeLocal((LPVOID*)&this->recvData, this->allocaSize);
			this->recvData = (BYTE*)MemAllocLocal(plainResponseSize);
			this->allocaSize = plainResponseSize;
		}
		if (this->recvData) {
			memcpy(this->recvData, plainResponse, plainResponseSize);
			this->recvSize = (int)plainResponseSize;
		}
		MemFreeLocal((LPVOID*)&plainResponse, plainResponseSize);
	}
	return TRUE;
}

BOOL ConnectorUDC2::SendEncryptedPayload(BYTE* payload, ULONG payloadSize, BYTE* sessionKey, BOOL sendPayloadAfterSessionStart)
{
	this->recvSize = 0;

	BOOL fallbackReset = FALSE;
	ULONG maxAttempts = this->bofCount;
	if (this->bofStrategy == UDC2_BOF_STRATEGY_FALLBACK)
		maxAttempts = this->bofCount * 2;

	for (ULONG attempt = 0; attempt < maxAttempts; attempt++) {
		UDC2_BOF_INSTANCE* bof = this->SelectBof();
		if (!bof)
			break;

		if (!bof->sessionStarted) {
			if (!this->SendPayloadWithBof(bof, this->beat, this->beatSize, sessionKey)) {
				this->MarkBofFailed(bof);
				if (this->bofStrategy == UDC2_BOF_STRATEGY_FALLBACK && !fallbackReset && !this->HasAvailableBof()) {
					fallbackReset = this->ResetFallbackBofs();
				}
				continue;
			}
			bof->sessionStarted = TRUE;
			if (!sendPayloadAfterSessionStart)
				return TRUE;
		}

		if (!payload || !payloadSize)
			return TRUE;

		if (!this->SendPayloadWithBof(bof, payload, payloadSize, sessionKey)) {
			this->MarkBofFailed(bof);
			if (this->bofStrategy == UDC2_BOF_STRATEGY_FALLBACK && !fallbackReset && !this->HasAvailableBof()) {
				fallbackReset = this->ResetFallbackBofs();
			}
			continue;
		}
		return TRUE;
	}
	return FALSE;
}

void ConnectorUDC2::Exchange(BYTE* plainData, ULONG plainSize, BYTE* sessionKey)
{
	BYTE* encryptedData = NULL;
	ULONG encryptedDataSize = 0;
	BOOL hasPlainData = (plainData && plainSize > 0);

	if (hasPlainData) {
		BYTE* innerData = NULL;
		ULONG innerDataSize = 0;
		if (!EncryptSessionData(plainData, plainSize, sessionKey, &innerData, &innerDataSize)) {
			this->connected = FALSE;
			return;
		}
		if (!EncryptSessionData(innerData, innerDataSize, sessionKey, &encryptedData, &encryptedDataSize)) {
			MemFreeLocal((LPVOID*)&innerData, innerDataSize);
			this->connected = FALSE;
			return;
		}
		MemFreeLocal((LPVOID*)&innerData, innerDataSize);
	}
	else if (!EncryptSessionData(plainData, plainSize, sessionKey, &encryptedData, &encryptedDataSize)) {
		this->connected = FALSE;
		return;
	}

	if (!this->SendEncryptedPayload(encryptedData, encryptedDataSize, sessionKey, hasPlainData))
		this->connected = FALSE;

	if (encryptedData && encryptedData != this->beat)
		MemFreeLocal((LPVOID*)&encryptedData, encryptedDataSize);
}

void ConnectorUDC2::UpdateSessionKey(BYTE* sessionKey)
{
	if (!sessionKey || !this->plainBeat || this->plainBeatSize < UDC2_BEAT_SESSION_KEY_OFFSET + 16)
		return;

	memcpy(this->plainBeat + UDC2_BEAT_SESSION_KEY_OFFSET, sessionKey, 16);

	BYTE* encryptedBeat = NULL;
	ULONG encryptedBeatSize = 0;
	if (!BuildSessionEnvelope(this->plainBeat, this->plainBeatSize, sessionKey, this->rsa_public_n, this->rsa_public_e, &encryptedBeat, &encryptedBeatSize))
		return;

	if (this->beat) {
		memset(this->beat, 0, this->beatSize);
		MemFreeLocal((LPVOID*)&this->beat, this->beatSize);
		this->beatSize = 0;
	}

	this->beat = encryptedBeat;
	this->beatSize = encryptedBeatSize;
	if (this->bofs) {
		for (ULONG i = 0; i < this->bofCount; i++)
			this->bofs[i].sessionStarted = FALSE;
	}
}

BYTE* ConnectorUDC2::RecvData()
{
	return this->recvData;
}

int ConnectorUDC2::RecvSize()
{
	return this->recvSize;
}

void ConnectorUDC2::RecvClear()
{
	if (this->recvData && this->allocaSize)
		memset(this->recvData, 0, this->allocaSize);
	this->recvSize = 0;
}

void ConnectorUDC2::CloseConnector()
{
	if (this->bofs) {
		for (ULONG i = 0; i < this->bofCount; i++)
			this->CloseBof(&this->bofs[i]);
		MemFreeLocal((LPVOID*)&this->bofs, this->bofCount * sizeof(UDC2_BOF_INSTANCE));
		this->bofCount = 0;
	}

	if (this->proxyRecvBuf)
		MemFreeLocal((LPVOID*)&this->proxyRecvBuf, PROXY_RECV_BUF_SIZE);
	if (this->recvData && this->allocaSize)
		MemFreeLocal((LPVOID*)&this->recvData, this->allocaSize);
	if (this->beat && this->beatSize)
		MemFreeLocal((LPVOID*)&this->beat, this->beatSize);
	if (this->plainBeat && this->plainBeatSize)
		MemFreeLocal((LPVOID*)&this->plainBeat, this->plainBeatSize);
	this->connected = FALSE;
}
