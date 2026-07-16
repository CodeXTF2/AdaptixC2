#include "utils.h"

#include <fcntl.h>
#include <time.h>
#include <pwd.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <poll.h>

//////////

LPVOID MemAllocLocal(DWORD bufferSize)
{
    if (bufferSize == 0)
        bufferSize = 1;
    LPVOID p = calloc(1, bufferSize);
    return p;
}

LPVOID MemReallocLocal(LPVOID buffer, DWORD bufferSize)
{
    LPVOID mem = realloc(buffer, bufferSize);
    return mem;
}

void MemFreeLocal(LPVOID* buffer, DWORD bufferSize)
{
    if (*buffer == NULL)
        return;

    memset((BYTE*)*buffer, 0, bufferSize);
    free(*buffer);
    *buffer = NULL;
}

//////////

BYTE* ReadDataFromPipe(int fd, ULONG* bufferSize)
{
    BYTE buf[0x2000] = { 0 };
    LPVOID buffer = MemAllocLocal(0);
    int bytesAvailable = 0;

    while (1) {
        if (ioctl(fd, FIONREAD, &bytesAvailable) < 0 || bytesAvailable <= 0)
            break;

        int toRead = bytesAvailable > 0x1000 ? 0x1000 : bytesAvailable;
        int rd = read(fd, buf, toRead);
        if (rd <= 0)
            break;

        *bufferSize += rd;
        buffer = MemReallocLocal(buffer, *bufferSize);
        memcpy((BYTE*)buffer + (*bufferSize - rd), buf, rd);
        memset(buf, 0, rd);

        if (*bufferSize > 0x100000)
            break;
    }

    return (BYTE*)buffer;
}

int ReadFromFd(int fd, BYTE* buffer, ULONG bufferSize)
{
    int index = 0;
    while (1) {
        int rd = read(fd, buffer + index, bufferSize - index);
        if (rd <= 0)
            return (index > 0) ? index : -1;
        index += rd;
        if (index > (int)bufferSize)
            return -1;
        if (index == (int)bufferSize)
            break;
    }
    return index;
}

int ReadDataFromFdFramed(int fd, LPVOID* buffer, ULONG* bufferSize)
{
    ULONG dataLength = 0;
    int dataSize = ReadFromFd(fd, (BYTE*)&dataLength, 4);
    if (dataSize == -1 || dataSize != 4)
        return -1;

    if (dataLength == 0)
        return 0;

    *bufferSize = dataLength;
    *buffer = MemAllocLocal(dataLength);

    return ReadFromFd(fd, (BYTE*)*buffer, dataLength);
}

BOOL WriteToFd(int fd, BYTE* buffer, ULONG bufferSize)
{
    int index = 0;
    int size;
    while (1) {
        size = bufferSize - index;
        if (size > 0x2000)
            size = 0x2000;

        int written = write(fd, buffer + index, size);
        if (written <= 0)
            return FALSE;

        index += written;
        if (index >= (int)bufferSize)
            break;
    }
    return TRUE;
}

BOOL WriteDataToFd(int fd, BYTE* buffer, ULONG bufferSize)
{
    if (WriteToFd(fd, (BYTE*)&bufferSize, 4))
        return WriteToFd(fd, buffer, bufferSize);
    return FALSE;
}

//////////

WORD _htons(WORD hostshort)
{
    return ((hostshort >> 8) & 0x00FF) | ((hostshort << 8) & 0xFF00);
}

ULONG _inet_addr(const char* ip)
{
    if (!ip)
        return 0xFFFFFFFF;

    ULONG result = 0;
    ULONG octet = 0;
    ULONG dots = 0;

    while (*ip) {
        if (*ip >= '0' && *ip <= '9') {
            octet = octet * 10 + (*ip - '0');
            if (octet > 255)
                return 0xFFFFFFFF;
        }
        else if (*ip == '.') {
            result = (result << 8) | octet;
            octet = 0;
            dots++;
            if (dots > 3)
                return 0xFFFFFFFF;
        }
        else {
            return 0xFFFFFFFF;
        }
        ip++;
    }

    if (dots != 3)
        return 0xFFFFFFFF;

    result = (result << 8) | octet;
    return result;
}

BOOL PeekSocketTime(SOCKET sock, int waitTime)
{
    struct pollfd pfd;
    pfd.fd = sock;
    pfd.events = POLLIN;

    int ret = poll(&pfd, 1, waitTime);
    return (ret > 0 && (pfd.revents & POLLIN));
}

int ReadFromSocket(SOCKET sock, char* buffer, int bufferSize)
{
    int recvSize;
    ULONG dwReaded = 0;
    if (bufferSize <= 0)
        return dwReaded;

    while (1) {
        recvSize = recv(sock, buffer, bufferSize - dwReaded, 0);
        if (recvSize == 0 || recvSize == -1)
            break;

        buffer += recvSize;
        dwReaded += recvSize;

        if ((int)dwReaded >= bufferSize)
            return dwReaded;
    }
    shutdown(sock, SHUT_RDWR);
    close(sock);
    return -1;
}

int ReadDataFromSocket(SOCKET sock, LPVOID* buffer, ULONG* bufferSize)
{
    ULONG dataLength = 0;
    int dataSize = ReadFromSocket(sock, (char*)&dataLength, 4);
    if (dataSize == -1 || dataSize != 4)
        return -1;

    if (dataLength == 0)
        return 0;

    *bufferSize = dataLength;
    *buffer = MemAllocLocal(dataLength);

    return ReadFromSocket(sock, (char*)*buffer, dataLength);
}

BOOL WriteToSocket(SOCKET sock, BYTE* buffer, ULONG bufferSize)
{
    int index = 0;
    int size;
    while (1) {
        size = bufferSize - index;
        if (size > 0x1000)
            size = 0x1000;

        int written = send(sock, (const char*)(buffer + index), size, MSG_NOSIGNAL);
        if (written == -1)
            return FALSE;

        index += written;
        if (index >= (int)bufferSize)
            break;
    }
    return TRUE;
}

BOOL WriteDataToSocket(SOCKET sock, BYTE* buffer, ULONG bufferSize)
{
    if (WriteToSocket(sock, (BYTE*)&bufferSize, 4))
        return WriteToSocket(sock, buffer, bufferSize);
    return FALSE;
}

//////////

ULONG GenerateRandom32()
{
    ULONG val = 0;
	GenerateRandomBytes((BYTE*)&val, sizeof(val));
	return val;
}

BOOL GenerateRandomBytes(BYTE* buffer, ULONG size)
{
	if (!buffer || !size)
		return FALSE;

    int fd = open("/dev/urandom", O_RDONLY);
	if (fd < 0)
		return FALSE;

	ULONG offset = 0;
	while (offset < size) {
		ssize_t count = read(fd, buffer + offset, size - offset);
		if (count <= 0) {
			close(fd);
			memset(buffer, 0, size);
			return FALSE;
		}
		offset += (ULONG)count;
	}
	close(fd);
	return TRUE;
}

BYTE GetGmtOffset()
{
    time_t t = time(NULL);
    struct tm local_tm;
    localtime_r(&t, &local_tm);
    long offset = local_tm.tm_gmtoff;
    BYTE diff = (BYTE)(offset / 3600);
    return diff;
}

BOOL IsElevate()
{
    return (geteuid() == 0);
}

ULONG GetInternalIpLong()
{
    ULONG internalIP = 0;
    struct ifaddrs* ifaddr = NULL;
    if (getifaddrs(&ifaddr) == 0) {
        for (struct ifaddrs* ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
                continue;
            if (ifa->ifa_flags & IFF_LOOPBACK)
                continue;
            struct sockaddr_in* sa = (struct sockaddr_in*)ifa->ifa_addr;
            if (sa->sin_addr.s_addr != 0) {
                internalIP = sa->sin_addr.s_addr;
                break;
            }
        }
        freeifaddrs(ifaddr);
    }
    return internalIP;
}

CHAR* _GetUserName()
{
    uid_t uid = getuid();
    struct passwd* pw = getpwuid(uid);
    if (pw && pw->pw_name) {
        ULONG len = StrLenA(pw->pw_name) + 1;
        CHAR* name = (CHAR*)MemAllocLocal(len);
        memcpy(name, pw->pw_name, len - 1);
        name[len - 1] = 0;
        return name;
    }
    CHAR* name = (CHAR*)MemAllocLocal(8);
    snprintf(name, 8, "%d", uid);
    return name;
}

CHAR* _GetHostName()
{
    CHAR buf[256] = { 0 };
    gethostname(buf, sizeof(buf) - 1);
    ULONG len = StrLenA(buf) + 1;
    CHAR* name = (CHAR*)MemAllocLocal(len);
    memcpy(name, buf, len);
    return name;
}

CHAR* _GetDomainName()
{
    CHAR buf[256] = { 0 };
    getdomainname(buf, sizeof(buf) - 1);
    if (StrLenA(buf) == 0 || StrCmpA(buf, "(none)") == 0) {
        CHAR* name = (CHAR*)MemAllocLocal(1);
        name[0] = 0;
        return name;
    }
    ULONG len = StrLenA(buf) + 1;
    CHAR* name = (CHAR*)MemAllocLocal(len);
    memcpy(name, buf, len);
    return name;
}

CHAR* _GetProcessName()
{
    CHAR buf[256] = { 0 };
    ssize_t len = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (len > 0) {
        buf[len] = 0;
        char* slash = strrchr(buf, '/');
        char* name_start = slash ? slash + 1 : buf;
        ULONG nlen = StrLenA(name_start) + 1;
        CHAR* name = (CHAR*)MemAllocLocal(nlen);
        memcpy(name, name_start, nlen);
        return name;
    }
    CHAR* name = (CHAR*)MemAllocLocal(8);
    snprintf(name, 8, "unknown");
    return name;
}

///////////

CHAR* StrChrA(CHAR* str, CHAR c)
{
    while (*str) {
        if (*str == c)
            return (char*)str;
        str++;
    }

    return NULL;
}

CHAR* StrTokA(CHAR* str, CHAR* delim)
{
    static char* context = nullptr;
    if (str != nullptr)
        context = str;

    if (context == nullptr)
        return nullptr;

    while (*context && StrChrA(delim, *context))
        ++context;

    if (*context == '\0')
        return nullptr;

    char* token_start = context;
    while (*context && !StrChrA(delim, *context))
        ++context;

    if (*context) {
        *context = '\0';
        ++context;
    }

    return token_start;
}

DWORD StrCmpA(const CHAR* str1, const CHAR* str2)
{
    while (*str1 && (*str1 == *str2)) {
        str1++;
        str2++;
    }

    return (unsigned char)*str1 - (unsigned char)*str2;
}

DWORD StrNCmpA(CHAR* str1, CHAR* str2, SIZE_T n)
{
    while (n > 0 && *str1 && (*str1 == *str2)) {
        str1++;
        str2++;
        n--;
    }

    if (n == 0)
        return 0;

    return (unsigned char)*str1 - (unsigned char)*str2;
}

DWORD StrCmpLowA(CHAR* str1, CHAR* str2)
{
    while (*str1 && *str2) {
        char ch1 = *str1;
        char ch2 = *str2;

        if (ch1 >= 'A' && ch1 <= 'Z')
            ch1 += 0x20;
        if (ch2 >= 'A' && ch2 <= 'Z')
            ch2 += 0x20;

        if (ch1 != ch2)
            return (unsigned char)ch1 - (unsigned char)ch2;

        ++str1;
        ++str2;
    }

    if (*str1 == 0 && *str2 == 0)
        return 0;

    return (unsigned char)*str1 - (unsigned char)*str2;
}

DWORD StrLenA(const CHAR* str)
{
    int i = 0;
    if (str != NULL)
        for (; str[i]; i++);
    return i;
}

DWORD StrIndexA(CHAR* str, CHAR target)
{
    for (int i = 0; str[i] != '\0'; i++) {
        if (str[i] == target)
            return i;
    }
    return -1;
}

LPSTR StrLCopyA(LPSTR dst, LPCSTR src, int iMaxLength)
{
    if (!dst || !src || iMaxLength <= 0)
        return NULL;

    LPSTR d = dst;
    LPCSTR s = src;
    int n = iMaxLength;

    while (--n > 0 && *s)
        *d++ = *s++;
    *d = '\0';

    return dst;
}

ULONG GetSystemTimeAsUnixTimestamp()
{
    return (ULONG)time(NULL);
}
