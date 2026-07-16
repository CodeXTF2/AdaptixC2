#include "AgentConfig.h"
#include "Packer.h"
#include "utils.h"
#include "config.h"
extern "C" {
#define AES_init_ctx AgentConfig_AES_init_ctx
#define AES_init_ctx_iv AgentConfig_AES_init_ctx_iv
#define AES_ctx_set_iv AgentConfig_AES_ctx_set_iv
#define AES_ECB_encrypt AgentConfig_AES_ECB_encrypt
#define AES_ECB_decrypt AgentConfig_AES_ECB_decrypt
#define AES_CBC_encrypt_buffer AgentConfig_AES_CBC_encrypt_buffer
#define AES_CBC_decrypt_buffer AgentConfig_AES_CBC_decrypt_buffer
#define AES_CTR_xcrypt_buffer AgentConfig_AES_CTR_xcrypt_buffer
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

static BOOL UnpadPkcs7(BYTE* data, ULONG dataSize, ULONG* plainSize)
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
	*plainSize = dataSize - pad;
	return TRUE;
}

static BYTE* DecryptEmbeddedProfile(BYTE* encryptedProfile, ULONG encryptedSize, BYTE* key, ULONG* plainSize)
{
	if (!encryptedProfile || encryptedSize <= AES_BLOCKLEN || ((encryptedSize - AES_BLOCKLEN) % AES_BLOCKLEN) != 0)
		return NULL;

	ULONG cipherSize = encryptedSize - AES_BLOCKLEN;
	BYTE* plain = (BYTE*)MemAllocLocal(cipherSize);
	if (!plain)
		return NULL;
	memcpy(plain, encryptedProfile + AES_BLOCKLEN, cipherSize);

	struct AES_ctx ctx;
	AgentConfig_AES_init_ctx_iv(&ctx, key, encryptedProfile);
	AgentConfig_AES_CBC_decrypt_buffer(&ctx, plain, cipherSize);

	if (!UnpadPkcs7(plain, cipherSize, plainSize)) {
		MemFreeLocal((LPVOID*)&plain, cipherSize);
		return NULL;
	}
	return plain;
}

void* AgentConfig::operator new(size_t sz) 
{
	void* p = MemAllocLocal(sz);
	return p;
}

void AgentConfig::operator delete(void* p) noexcept 
{
	MemFreeLocal(&p, sizeof(AgentConfig));
}

AgentConfig::AgentConfig()
{
	ULONG length       = 0;
	ULONG size         = getProfileSize();
	CHAR* ProfileBytes = (CHAR*) MemAllocLocal(size);
	memcpy(ProfileBytes, getProfile(), size);

	Packer* packer = new Packer((BYTE*)ProfileBytes, size);
	ULONG profileSize = packer->Unpack32();

	BYTE configKey[16] = { 0 };
	memcpy(configKey, packer->data() + 4 + profileSize, 16);

	this->encrypt_key = (PBYTE) MemAllocLocal(16);
	if (size >= 4 + profileSize + 32)
		memcpy(this->encrypt_key, packer->data() + 4 + profileSize + 16, 16);
	else
		memcpy(this->encrypt_key, configKey, 16);

	ULONG plainProfileSize = 0;
	BYTE* plainProfile = DecryptEmbeddedProfile(packer->data()+4, profileSize, configKey, &plainProfileSize);
	memset(configKey, 0, sizeof(configKey));
	delete packer;
	if (!plainProfile) {
		MemFreeLocal((LPVOID*)&ProfileBytes, size);
		return;
	}
	packer = new Packer(plainProfile, plainProfileSize);
	
	this->agent_type   = packer->Unpack32();
	this->kill_date    = packer->Unpack32();
	this->working_time = packer->Unpack32();
	this->sleep_delay  = packer->Unpack32();
	this->jitter_delay = packer->Unpack32();

#if defined(BEACON_OPENMALLEABLEHTTP)
	this->listener_type = packer->Unpack32();

	ULONG malleable_mode = packer->Unpack32();
	if (malleable_mode) {
		this->profile.use_ssl        = packer->Unpack8();
		this->profile.servers_count  = packer->Unpack32();
		this->profile.servers        = (BYTE**) MemAllocLocal(this->profile.servers_count * sizeof(LPVOID));
		this->profile.ports          = (WORD*)  MemAllocLocal(this->profile.servers_count * sizeof(WORD));
		for (int i = 0; i < this->profile.servers_count; i++) {
			this->profile.servers[i] = packer->UnpackBytesCopy(&length);
			this->profile.ports[i]   = (WORD) packer->Unpack32();
		}
		this->profile.hh_count     = packer->Unpack32();
		this->profile.host_headers = (BYTE**)MemAllocLocal(this->profile.hh_count * sizeof(LPVOID));
		for (ULONG i = 0; i < this->profile.hh_count; i++) {
			this->profile.host_headers[i] = packer->UnpackBytesCopy(&length);
		}
		this->profile.rotation_mode  = (BYTE) packer->Unpack32();
		this->profile.proxy_type     = (BYTE) packer->Unpack32();
		this->profile.proxy_host     = packer->UnpackBytesCopy(&length);
		this->profile.proxy_port     = (WORD) packer->Unpack32();
		this->profile.proxy_username = packer->UnpackBytesCopy(&length);
		this->profile.proxy_password = packer->UnpackBytesCopy(&length);
		this->profile.malleable_profile_text = packer->UnpackBytesCopy(&length);
		this->profile.rsa_public_n = packer->UnpackBytesCopy(&length);
		this->profile.rsa_public_e = packer->UnpackBytesCopy(&length);
	}

#elif defined(BEACON_OPENMALLEABLESMB)
	this->listener_type    = packer->Unpack32();
	this->profile.pipename = packer->UnpackBytesCopy(&length);
	this->profile.rsa_public_n = packer->UnpackBytesCopy(&length);
	this->profile.rsa_public_e = packer->UnpackBytesCopy(&length);

#elif defined(BEACON_OPENMALLEABLETCP)
	this->listener_type   = packer->Unpack32();
	this->profile.prepend = packer->UnpackBytesCopy(&length);
	this->profile.port    = packer->Unpack32();
	this->profile.rsa_public_n = packer->UnpackBytesCopy(&length);
	this->profile.rsa_public_e = packer->UnpackBytesCopy(&length);

#elif defined(BEACON_OPENMALLEABLEDNS)
	this->listener_type             = packer->Unpack32();
	this->profile.domain_count     = packer->Unpack32();
	this->profile.domains          = (BYTE**)MemAllocLocal(this->profile.domain_count * sizeof(LPVOID));
	for (ULONG i = 0; i < this->profile.domain_count; i++) {
		this->profile.domains[i] = packer->UnpackBytesCopy(&length);
	}
	this->profile.resolvers     = packer->UnpackBytesCopy(&length);
	this->profile.doh_resolvers = packer->UnpackBytesCopy(&length);
	this->profile.qtype         = packer->UnpackBytesCopy(&length);
	this->profile.pkt_size      = packer->Unpack32();
	this->profile.label_size    = packer->Unpack32();
	this->profile.ttl           = packer->Unpack32();
	this->profile.encrypt_key   = this->encrypt_key;
	this->profile.burst_enabled = packer->Unpack32();
	this->profile.burst_sleep   = packer->Unpack32();
	this->profile.burst_jitter  = packer->Unpack32();
	this->profile.dns_mode      = packer->Unpack32();
	this->profile.rotation_mode = packer->Unpack32();
	this->profile.user_agent    = packer->UnpackBytesCopy(&length);
	this->profile.rsa_public_n  = packer->UnpackBytesCopy(&length);
	this->profile.rsa_public_e  = packer->UnpackBytesCopy(&length);

#elif defined(BEACON_OPENMALLEABLEUDC2)
	this->listener_type          = packer->Unpack32();
	this->profile.bof_strategy   = packer->Unpack32();
	this->profile.bof_count      = packer->Unpack32();
	this->profile.bofs           = NULL;
	if (this->profile.bof_count) {
		this->profile.bofs = (ProfileUDC2Bof*)MemAllocLocal(this->profile.bof_count * sizeof(ProfileUDC2Bof));
		if (this->profile.bofs) {
			memset(this->profile.bofs, 0, this->profile.bof_count * sizeof(ProfileUDC2Bof));
			for (ULONG i = 0; i < this->profile.bof_count; i++) {
				this->profile.bofs[i].bof_name = packer->UnpackBytesCopy(&length);
				this->profile.bofs[i].bof_data_size = packer->Unpack32();
				this->profile.bofs[i].bof_data = packer->UnpackFlatBytesCopy(this->profile.bofs[i].bof_data_size);
			}
		}
	}
	this->profile.rsa_public_n   = packer->UnpackBytesCopy(&length);
	this->profile.rsa_public_e   = packer->UnpackBytesCopy(&length);
#endif

#if defined(BEACON_OPENMALLEABLEDNS) || defined(BEACON_OPENMALLEABLEUDC2)
	this->download_chunk_size = 0x8000; // 32 KB
#else
	this->download_chunk_size = 0x19000; // ~100KB 
#endif

	delete packer;
	MemFreeLocal((LPVOID*)&plainProfile, plainProfileSize);
	MemFreeLocal((LPVOID*)&ProfileBytes, size);
}
