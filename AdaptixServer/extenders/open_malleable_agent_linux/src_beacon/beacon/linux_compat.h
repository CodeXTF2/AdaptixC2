#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

typedef unsigned char  BYTE;
typedef unsigned char  UCHAR;
typedef unsigned char* PBYTE;
typedef unsigned char* PUCHAR;
typedef unsigned short WORD;
typedef unsigned short USHORT;
typedef uint32_t       DWORD;
typedef uint32_t       ULONG;
typedef uint64_t       ULONG64;
typedef int32_t        LONG;
typedef int32_t        INT;
typedef uint32_t       UINT;
typedef int16_t        SHORT;
typedef char           CHAR;
typedef wchar_t        WCHAR;
typedef void*          LPVOID;
typedef void*          PVOID;
typedef const char*    LPCSTR;
typedef char*          LPSTR;
typedef size_t         SIZE_T;
typedef BYTE*          LPBYTE;
typedef DWORD*         LPDWORD;

typedef int BOOL;
typedef int SOCKET;
typedef int HANDLE;
typedef pid_t WORD_PID;
typedef void  VOID;

#ifndef TRUE
#define TRUE  1
#endif
#ifndef FALSE
#define FALSE 0
#endif

#define INVALID_HANDLE_VALUE (-1)
#define INVALID_SOCKET       (-1)
#define SOCKET_ERROR         (-1)
#define MAX_PATH 4096

#define LPTR 0

#define STATUS_SUCCESS 0
