#pragma once

#include "linux_compat.h"

//////////

LPVOID MemAllocLocal(DWORD bufferSize);

LPVOID MemReallocLocal(LPVOID buffer, DWORD bufferSize);

void MemFreeLocal(LPVOID* buffer, DWORD bufferSize);

//////////

BYTE* ReadDataFromPipe(int fd, ULONG* bufferSize);

int ReadFromFd(int fd, BYTE* buffer, ULONG bufferSize);

int ReadDataFromFdFramed(int fd, LPVOID* buffer, ULONG* bufferSize);

BOOL WriteToFd(int fd, BYTE* buffer, ULONG bufferSize);

BOOL WriteDataToFd(int fd, BYTE* buffer, ULONG bufferSize);

//////////

WORD _htons(WORD hostshort);

ULONG _inet_addr(const char* ip);

BOOL PeekSocketTime(SOCKET sock, int waitTime);

int ReadFromSocket(SOCKET sock, char* buffer, int bufferSize);

int ReadDataFromSocket(SOCKET sock, LPVOID* buffer, ULONG* bufferSize);

BOOL WriteToSocket(SOCKET sock, BYTE* buffer, ULONG bufferSize);

BOOL WriteDataToSocket(SOCKET sock, BYTE* buffer, ULONG bufferSize);

//////////

ULONG GenerateRandom32();
BOOL GenerateRandomBytes(BYTE* buffer, ULONG size);

BYTE GetGmtOffset();

BOOL IsElevate();

ULONG GetInternalIpLong();

CHAR* _GetUserName();

CHAR* _GetHostName();

CHAR* _GetDomainName();

CHAR* _GetProcessName();

//////////

CHAR* StrChrA(CHAR* str, CHAR c);

CHAR* StrTokA(CHAR* str, CHAR* delim);

DWORD StrIndexA(CHAR* str, CHAR target);

LPSTR StrLCopyA(LPSTR dst, LPCSTR src, int iMaxLength);

DWORD StrLenA(const CHAR* str);

DWORD StrCmpA(const CHAR* str1, const CHAR* str2);

DWORD StrNCmpA(CHAR* str1, CHAR* str2, SIZE_T n);

DWORD StrCmpLowA(CHAR* str1, CHAR* str2);

ULONG GetSystemTimeAsUnixTimestamp();
