#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

#include "../interpreter.h"

static int WinFalseValue = FALSE;
static int WinNullValue = 0;
static int WinTrueValue = TRUE;
static void *WinInvalidHandleValue = INVALID_HANDLE_VALUE;

#define WIN_DYNAMIC_IMPORT_MAX 64

struct WinDynamicImport {
    char ModuleName[64];
    char FunctionName[96];
    FARPROC Proc;
};

static struct WinDynamicImport WinDynamicImports[WIN_DYNAMIC_IMPORT_MAX];
static int WinDynamicImportCount = 0;

extern void StringStrlen(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs);
extern void StringMemset(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs);

struct WinIntConstant {
    const char *Name;
    int Value;
};

struct WinUIntConstant {
    const char *Name;
    unsigned int Value;
};

struct WinULongConstant {
    const char *Name;
    unsigned long Value;
};

struct WinPointerConstant {
    const char *Name;
    void *Value;
};

static struct WinIntConstant WinIntConstants[] = {
    {"FALSE", FALSE},
    {"TRUE", TRUE},
    {"MAX_PATH", MAX_PATH},
    {"SW_HIDE", SW_HIDE},
    {"SW_SHOWNORMAL", SW_SHOWNORMAL},
    {"SW_NORMAL", SW_NORMAL},
    {"SW_SHOWMINIMIZED", SW_SHOWMINIMIZED},
    {"SW_SHOWMAXIMIZED", SW_SHOWMAXIMIZED},
    {"SW_MAXIMIZE", SW_MAXIMIZE},
    {"SW_SHOWNOACTIVATE", SW_SHOWNOACTIVATE},
    {"SW_SHOW", SW_SHOW},
    {"SW_MINIMIZE", SW_MINIMIZE},
    {"SW_SHOWMINNOACTIVE", SW_SHOWMINNOACTIVE},
    {"SW_SHOWNA", SW_SHOWNA},
    {"SW_RESTORE", SW_RESTORE},
    {"SW_SHOWDEFAULT", SW_SHOWDEFAULT},
    {"SW_FORCEMINIMIZE", SW_FORCEMINIMIZE},
    {NULL, 0}
};

static struct WinUIntConstant WinUIntConstants[] = {
    {"MB_OK", MB_OK},
    {"MB_OKCANCEL", MB_OKCANCEL},
    {"MB_ABORTRETRYIGNORE", MB_ABORTRETRYIGNORE},
    {"MB_YESNOCANCEL", MB_YESNOCANCEL},
    {"MB_YESNO", MB_YESNO},
    {"MB_RETRYCANCEL", MB_RETRYCANCEL},
    {"MB_CANCELTRYCONTINUE", MB_CANCELTRYCONTINUE},
    {"MB_ICONHAND", MB_ICONHAND},
    {"MB_ICONQUESTION", MB_ICONQUESTION},
    {"MB_ICONEXCLAMATION", MB_ICONEXCLAMATION},
    {"MB_ICONASTERISK", MB_ICONASTERISK},
    {"MB_USERICON", MB_USERICON},
    {"MB_ICONWARNING", MB_ICONWARNING},
    {"MB_ICONERROR", MB_ICONERROR},
    {"MB_ICONINFORMATION", MB_ICONINFORMATION},
    {"MB_ICONSTOP", MB_ICONSTOP},
    {"MB_DEFBUTTON1", MB_DEFBUTTON1},
    {"MB_DEFBUTTON2", MB_DEFBUTTON2},
    {"MB_DEFBUTTON3", MB_DEFBUTTON3},
    {"MB_DEFBUTTON4", MB_DEFBUTTON4},
    {"MB_APPLMODAL", MB_APPLMODAL},
    {"MB_SYSTEMMODAL", MB_SYSTEMMODAL},
    {"MB_TASKMODAL", MB_TASKMODAL},
    {"MB_SETFOREGROUND", MB_SETFOREGROUND},
    {"MB_DEFAULT_DESKTOP_ONLY", MB_DEFAULT_DESKTOP_ONLY},
    {"MB_TOPMOST", MB_TOPMOST},
    {"MB_RIGHT", MB_RIGHT},
    {"MB_RTLREADING", MB_RTLREADING},
    {"IDOK", IDOK},
    {"IDCANCEL", IDCANCEL},
    {"IDABORT", IDABORT},
    {"IDRETRY", IDRETRY},
    {"IDIGNORE", IDIGNORE},
    {"IDYES", IDYES},
    {"IDNO", IDNO},
    {"IDCLOSE", IDCLOSE},
    {"IDHELP", IDHELP},
    {"IDTRYAGAIN", IDTRYAGAIN},
    {"IDCONTINUE", IDCONTINUE},
    {NULL, 0}
};

static struct WinULongConstant WinULongConstants[] = {
    {"GENERIC_READ", GENERIC_READ},
    {"GENERIC_WRITE", GENERIC_WRITE},
    {"GENERIC_EXECUTE", GENERIC_EXECUTE},
    {"GENERIC_ALL", GENERIC_ALL},
    {"FILE_SHARE_READ", FILE_SHARE_READ},
    {"FILE_SHARE_WRITE", FILE_SHARE_WRITE},
    {"FILE_SHARE_DELETE", FILE_SHARE_DELETE},
    {"CREATE_NEW", CREATE_NEW},
    {"CREATE_ALWAYS", CREATE_ALWAYS},
    {"OPEN_EXISTING", OPEN_EXISTING},
    {"OPEN_ALWAYS", OPEN_ALWAYS},
    {"TRUNCATE_EXISTING", TRUNCATE_EXISTING},
    {"FILE_ATTRIBUTE_READONLY", FILE_ATTRIBUTE_READONLY},
    {"FILE_ATTRIBUTE_HIDDEN", FILE_ATTRIBUTE_HIDDEN},
    {"FILE_ATTRIBUTE_SYSTEM", FILE_ATTRIBUTE_SYSTEM},
    {"FILE_ATTRIBUTE_DIRECTORY", FILE_ATTRIBUTE_DIRECTORY},
    {"FILE_ATTRIBUTE_ARCHIVE", FILE_ATTRIBUTE_ARCHIVE},
    {"FILE_ATTRIBUTE_NORMAL", FILE_ATTRIBUTE_NORMAL},
    {"FILE_ATTRIBUTE_TEMPORARY", FILE_ATTRIBUTE_TEMPORARY},
    {"FILE_ATTRIBUTE_COMPRESSED", FILE_ATTRIBUTE_COMPRESSED},
    {"FILE_ATTRIBUTE_OFFLINE", FILE_ATTRIBUTE_OFFLINE},
    {"FILE_ATTRIBUTE_NOT_CONTENT_INDEXED", FILE_ATTRIBUTE_NOT_CONTENT_INDEXED},
    {"FILE_ATTRIBUTE_ENCRYPTED", FILE_ATTRIBUTE_ENCRYPTED},
    {"FILE_FLAG_WRITE_THROUGH", FILE_FLAG_WRITE_THROUGH},
    {"FILE_FLAG_OVERLAPPED", FILE_FLAG_OVERLAPPED},
    {"FILE_FLAG_NO_BUFFERING", FILE_FLAG_NO_BUFFERING},
    {"FILE_FLAG_RANDOM_ACCESS", FILE_FLAG_RANDOM_ACCESS},
    {"FILE_FLAG_SEQUENTIAL_SCAN", FILE_FLAG_SEQUENTIAL_SCAN},
    {"FILE_FLAG_DELETE_ON_CLOSE", FILE_FLAG_DELETE_ON_CLOSE},
    {"FILE_FLAG_BACKUP_SEMANTICS", FILE_FLAG_BACKUP_SEMANTICS},
    {"FILE_BEGIN", FILE_BEGIN},
    {"FILE_CURRENT", FILE_CURRENT},
    {"FILE_END", FILE_END},
    {"INVALID_FILE_ATTRIBUTES", INVALID_FILE_ATTRIBUTES},
    {"STD_INPUT_HANDLE", STD_INPUT_HANDLE},
    {"STD_OUTPUT_HANDLE", STD_OUTPUT_HANDLE},
    {"STD_ERROR_HANDLE", STD_ERROR_HANDLE},
    {"WAIT_OBJECT_0", WAIT_OBJECT_0},
    {"WAIT_TIMEOUT", WAIT_TIMEOUT},
    {"WAIT_FAILED", WAIT_FAILED},
    {"STILL_ACTIVE", STILL_ACTIVE},
    {"MEM_COMMIT", MEM_COMMIT},
    {"MEM_RESERVE", MEM_RESERVE},
    {"MEM_DECOMMIT", MEM_DECOMMIT},
    {"MEM_RELEASE", MEM_RELEASE},
    {"MEM_FREE", MEM_FREE},
    {"MEM_PRIVATE", MEM_PRIVATE},
    {"MEM_MAPPED", MEM_MAPPED},
    {"MEM_TOP_DOWN", MEM_TOP_DOWN},
    {"PAGE_NOACCESS", PAGE_NOACCESS},
    {"PAGE_READONLY", PAGE_READONLY},
    {"PAGE_READWRITE", PAGE_READWRITE},
    {"PAGE_WRITECOPY", PAGE_WRITECOPY},
    {"PAGE_EXECUTE", PAGE_EXECUTE},
    {"PAGE_EXECUTE_READ", PAGE_EXECUTE_READ},
    {"PAGE_EXECUTE_READWRITE", PAGE_EXECUTE_READWRITE},
    {"PAGE_EXECUTE_WRITECOPY", PAGE_EXECUTE_WRITECOPY},
    {"PAGE_GUARD", PAGE_GUARD},
    {"PAGE_NOCACHE", PAGE_NOCACHE},
    {"PAGE_WRITECOMBINE", PAGE_WRITECOMBINE},
    {NULL, 0}
};

static struct WinPointerConstant WinPointerConstants[] = {
    {"INVALID_HANDLE_VALUE", INVALID_HANDLE_VALUE},
    {NULL, NULL}
};

static const char WinApiDefs[] = "\
typedef int BOOL; \
typedef unsigned char BYTE; \
typedef unsigned short WORD; \
typedef unsigned int UINT; \
typedef unsigned long size_t; \
typedef unsigned long SIZE_T; \
typedef unsigned long DWORD; \
typedef unsigned long ULONG; \
typedef long LONG; \
typedef void *UINT_PTR; \
typedef void *INT_PTR; \
typedef void *DWORD_PTR; \
typedef void *ULONG_PTR; \
typedef void *LONG_PTR; \
typedef void *WPARAM; \
typedef void *LPARAM; \
typedef void *LRESULT; \
typedef void *HANDLE; \
typedef HANDLE HINSTANCE; \
typedef HANDLE HMODULE; \
typedef HANDLE HWND; \
typedef HANDLE HLOCAL; \
typedef HANDLE HGLOBAL; \
typedef HANDLE HRSRC; \
typedef HANDLE HICON; \
typedef HANDLE HCURSOR; \
typedef HANDLE HBRUSH; \
typedef HANDLE HMENU; \
typedef void *FARPROC; \
typedef char *LPSTR; \
typedef char *LPCSTR; \
typedef void *PVOID; \
typedef void *LPVOID; \
typedef void *LPCVOID; \
typedef DWORD *LPDWORD; \
typedef WORD ATOM; \
typedef void *LPOVERLAPPED; \
typedef void *LPSECURITY_ATTRIBUTES; \
typedef char wchar_t; \
struct _SYSTEMTIME { \
    WORD wYear; WORD wMonth; WORD wDayOfWeek; WORD wDay; \
    WORD wHour; WORD wMinute; WORD wSecond; WORD wMilliseconds; \
}; \
typedef struct _SYSTEMTIME SYSTEMTIME; \
typedef SYSTEMTIME *LPSYSTEMTIME; \
\n#define stdcall\n\
#define __stdcall\n\
#define WINAPI\n\
#define cdecl\n\
#define __cdecl\n\
";

typedef union WinProcPointerUnion {
    void *ObjectPointer;
    FARPROC FunctionPointer;
} WinProcPointer;

typedef UINT_PTR (WINAPI *WinApiProc0)(void);
typedef UINT_PTR (WINAPI *WinApiProc1)(UINT_PTR);
typedef UINT_PTR (WINAPI *WinApiProc2)(UINT_PTR, UINT_PTR);
typedef UINT_PTR (WINAPI *WinApiProc3)(UINT_PTR, UINT_PTR, UINT_PTR);
typedef UINT_PTR (WINAPI *WinApiProc4)(UINT_PTR, UINT_PTR, UINT_PTR, UINT_PTR);

static DWORD WinParamDWORD(struct Value *Param)
{
    return (DWORD)ExpressionCoerceUnsignedInteger(Param);
}

static UINT WinParamUINT(struct Value *Param)
{
    return (UINT)ExpressionCoerceUnsignedInteger(Param);
}

static SIZE_T WinParamSIZE_T(struct Value *Param)
{
    return (SIZE_T)ExpressionCoerceUnsignedInteger(Param);
}

static UINT_PTR WinParamPointerInteger(struct Value *Param)
{
    if (Param->Typ->Base == TypePointer || Param->Typ->Base == TypeArray)
        return (UINT_PTR)Param->Val->Pointer;

    return (UINT_PTR)ExpressionCoerceUnsignedInteger(Param);
}

static FARPROC WinParamProc(struct Value *Param)
{
    WinProcPointer Proc;
    Proc.ObjectPointer = Param->Val->Pointer;
    return Proc.FunctionPointer;
}

static void *WinProcAsPointer(FARPROC Proc)
{
    WinProcPointer Pointer;
    Pointer.FunctionPointer = Proc;
    return Pointer.ObjectPointer;
}

static UINT_PTR WinCallProc(struct Value **Param, int ArgCount)
{
    FARPROC Proc = WinParamProc(Param[0]);

    switch (ArgCount) {
    case 0:
        return ((WinApiProc0)Proc)();
    case 1:
        return ((WinApiProc1)Proc)(
            WinParamPointerInteger(Param[1]));
    case 2:
        return ((WinApiProc2)Proc)(
            WinParamPointerInteger(Param[1]),
            WinParamPointerInteger(Param[2]));
    case 3:
        return ((WinApiProc3)Proc)(
            WinParamPointerInteger(Param[1]),
            WinParamPointerInteger(Param[2]),
            WinParamPointerInteger(Param[3]));
    case 4:
        return ((WinApiProc4)Proc)(
            WinParamPointerInteger(Param[1]),
            WinParamPointerInteger(Param[2]),
            WinParamPointerInteger(Param[3]),
            WinParamPointerInteger(Param[4]));
    default:
        return 0;
    }
}

static UINT_PTR WinCallProcAddress(FARPROC Proc, struct Value **Param,
    int ArgCount)
{
    switch (ArgCount) {
    case 0:
        return ((WinApiProc0)Proc)();
    case 1:
        return ((WinApiProc1)Proc)(
            WinParamPointerInteger(Param[0]));
    case 2:
        return ((WinApiProc2)Proc)(
            WinParamPointerInteger(Param[0]),
            WinParamPointerInteger(Param[1]));
    case 3:
        return ((WinApiProc3)Proc)(
            WinParamPointerInteger(Param[0]),
            WinParamPointerInteger(Param[1]),
            WinParamPointerInteger(Param[2]));
    case 4:
        return ((WinApiProc4)Proc)(
            WinParamPointerInteger(Param[0]),
            WinParamPointerInteger(Param[1]),
            WinParamPointerInteger(Param[2]),
            WinParamPointerInteger(Param[3]));
    default:
        return 0;
    }
}

static struct WinDynamicImport *WinFindDynamicImport(const char *FunctionName)
{
    int Count;

    for (Count = 0; Count < WinDynamicImportCount; Count++) {
        if (strcmp(WinDynamicImports[Count].FunctionName, FunctionName) == 0)
            return &WinDynamicImports[Count];
    }

    return NULL;
}

static FARPROC WinResolveDynamicImport(struct WinDynamicImport *Import)
{
    HMODULE Module;

    if (Import->Proc != NULL)
        return Import->Proc;

    Module = GetModuleHandleA(Import->ModuleName);
    if (Module == NULL)
        Module = LoadLibraryA(Import->ModuleName);
    if (Module == NULL)
        return NULL;

    Import->Proc = GetProcAddress(Module, Import->FunctionName);
    return Import->Proc;
}

static const char *WinImportFunctionName(const char *ImportName)
{
    const char *Dollar = strchr(ImportName, '$');
    return Dollar != NULL ? Dollar + 1 : ImportName;
}

static int WinImportModuleIs(const char *ImportName, const char *ModuleName)
{
    const char *Dollar = strchr(ImportName, '$');

    if (Dollar == NULL)
        return false;

    while (ImportName < Dollar && *ModuleName != '\0') {
        char ImportCh = *ImportName++;
        char ModuleCh = *ModuleName++;

        if (ImportCh >= 'a' && ImportCh <= 'z')
            ImportCh = ImportCh - 'a' + 'A';
        if (ModuleCh >= 'a' && ModuleCh <= 'z')
            ModuleCh = ModuleCh - 'a' + 'A';

        if (ImportCh != ModuleCh)
            return false;
    }

    return ImportName == Dollar && *ModuleName == '\0';
}

static void WinImportModuleName(const char *ImportName, char *Buffer,
    int BufferSize)
{
    const char *Dollar = strchr(ImportName, '$');
    int Len;

    if (Dollar == NULL)
        Dollar = ImportName + strlen(ImportName);

    Len = (int)(Dollar - ImportName);
    if (Len > BufferSize - 5)
        Len = BufferSize - 5;

    memcpy(Buffer, ImportName, Len);
    Buffer[Len] = '\0';

    if (strchr(Buffer, '.') == NULL)
        strncat(Buffer, ".dll", BufferSize - strlen(Buffer) - 1);
}

static const char *WinImportReturnType(struct ParseState *Parser)
{
    enum LexToken Token;
    struct Value *Value;

    Token = LexGetToken(Parser, &Value, true);
    if (Token == TokenIdentifier) {
        if (strcmp(Value->Val->Identifier, "ptr") == 0)
            return "void *";

        if (strcmp(Value->Val->Identifier, "uint") == 0)
            return "unsigned int";

        if (strcmp(Value->Val->Identifier, "ulong") == 0)
            return "unsigned long";
    }

    if (Token == TokenVoidType)
        return "void";
    if (Token == TokenIntType)
        return "int";
    if (Token == TokenUnsignedType) {
        if (LexGetToken(Parser, NULL, false) == TokenLongType) {
            LexGetToken(Parser, NULL, true);
            return "unsigned long";
        }

        if (LexGetToken(Parser, NULL, false) == TokenIntType)
            LexGetToken(Parser, NULL, true);

        return "unsigned int";
    }
    if (Token == TokenLongType)
        return "long";

    return "void *";
}

void WinDynamicImportCall(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    struct WinDynamicImport *Import =
        WinFindDynamicImport(Parser->pc->CurrentIntrinsicName);
    FARPROC Proc;
    UINT_PTR Result;

    if (Import == NULL)
        ProgramFail(Parser, "dynamic import '%s' is not registered",
            Parser->pc->CurrentIntrinsicName);

    Proc = WinResolveDynamicImport(Import);
    if (Proc == NULL)
        ProgramFail(Parser, "dynamic import '%s!%s' could not be resolved",
            Import->ModuleName, Import->FunctionName);

    Result = WinCallProcAddress(Proc, Param, NumArgs);
    if (ReturnValue->Typ->Base == TypePointer)
        ReturnValue->Val->Pointer = (void *)Result;
    else if (ReturnValue->Typ->Base == TypeUnsignedInt)
        ReturnValue->Val->UnsignedInteger = (unsigned int)Result;
    else if (ReturnValue->Typ->Base == TypeUnsignedLong)
        ReturnValue->Val->UnsignedLongInteger = (unsigned long)Result;
    else if (ReturnValue->Typ->Base == TypeInt)
        ReturnValue->Val->Integer = (int)Result;
    else if (ReturnValue->Typ->Base == TypeLong)
        ReturnValue->Val->LongInteger = (long)Result;
}

int PlatformRegisterImport(struct ParseState *Parser, const char *ImportName)
{
    char Prototype[256];
    struct LibraryFunction Funcs[2];
    struct WinDynamicImport *Import;
    const char *ReturnType;
    const char *FunctionName;
    enum LexToken Token;

    if (LexGetToken(Parser, NULL, true) != TokenColon)
        return false;

    if (WinImportModuleIs(ImportName, "BEACON"))
        ProgramFail(Parser, "BEACON$ imports are not supported by beacon-interpreter");

    ReturnType = WinImportReturnType(Parser);

    do {
        Token = LexGetToken(Parser, NULL, true);
        if (Token == TokenEOF)
            return false;
    } while (Token != TokenSemicolon);

    FunctionName = WinImportFunctionName(ImportName);
    Import = WinFindDynamicImport(FunctionName);
    if (Import == NULL) {
        if (WinDynamicImportCount >= WIN_DYNAMIC_IMPORT_MAX)
            ProgramFail(Parser, "too many dynamic imports");

        Import = &WinDynamicImports[WinDynamicImportCount++];
        memset(Import, 0, sizeof(*Import));
        strncpy(Import->FunctionName, FunctionName,
            sizeof(Import->FunctionName) - 1);
        WinImportModuleName(ImportName, Import->ModuleName,
            sizeof(Import->ModuleName));
    }

    snprintf(Prototype, sizeof(Prototype), "%s %s(...);", ReturnType,
        FunctionName);
    Funcs[0].Func = WinDynamicImportCall;
    Funcs[0].Prototype = Prototype;
    Funcs[1].Func = NULL;
    Funcs[1].Prototype = NULL;
    LibraryAdd(Parser->pc, Funcs);
    return true;
}

int PlatformCallPointer(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value *FuncValue, struct Value **Param, int NumArgs)
{
    FARPROC Proc = WinParamProc(FuncValue);

    ReturnValue->Val->UnsignedInteger =
        (unsigned int)WinCallProcAddress(Proc, Param, NumArgs);
    return true;
}

static void WinDefineIntConstant(Picoc *pc, const char *Name, int *Value)
{
    if (!VariableDefined(pc, TableStrRegister(pc, Name)))
        VariableDefinePlatformVar(pc, NULL, (char *)Name, &pc->IntType,
            (union AnyValue *)Value, false);
}

static void WinDefineUIntConstant(Picoc *pc, const char *Name,
    unsigned int *Value)
{
    if (!VariableDefined(pc, TableStrRegister(pc, Name)))
        VariableDefinePlatformVar(pc, NULL, (char *)Name,
            &pc->UnsignedIntType, (union AnyValue *)Value, false);
}

static void WinDefineULongConstant(Picoc *pc, const char *Name,
    unsigned long *Value)
{
    if (!VariableDefined(pc, TableStrRegister(pc, Name)))
        VariableDefinePlatformVar(pc, NULL, (char *)Name,
            &pc->UnsignedLongType, (union AnyValue *)Value, false);
}

static void WinDefinePointerConstant(Picoc *pc, const char *Name, void **Value)
{
    if (!VariableDefined(pc, TableStrRegister(pc, Name)))
        VariableDefinePlatformVar(pc, NULL, (char *)Name, pc->VoidPtrType,
            (union AnyValue *)Value, false);
}

void MsvcSetupFunc(Picoc *pc)
{
}

void WindowsSetupFunc(Picoc *pc)
{
    int Count;
    char *StringHeader = TableStrRegister(pc, "string.h");

    if (!VariableDefined(pc, StringHeader))
        VariableDefine(pc, NULL, StringHeader, NULL, &pc->VoidType, false);

    for (Count = 0; WinIntConstants[Count].Name != NULL; Count++)
        WinDefineIntConstant(pc, WinIntConstants[Count].Name,
            &WinIntConstants[Count].Value);

    for (Count = 0; WinUIntConstants[Count].Name != NULL; Count++)
        WinDefineUIntConstant(pc, WinUIntConstants[Count].Name,
            &WinUIntConstants[Count].Value);

    for (Count = 0; WinULongConstants[Count].Name != NULL; Count++)
        WinDefineULongConstant(pc, WinULongConstants[Count].Name,
            &WinULongConstants[Count].Value);

    for (Count = 0; WinPointerConstants[Count].Name != NULL; Count++)
        WinDefinePointerConstant(pc, WinPointerConstants[Count].Name,
            &WinPointerConstants[Count].Value);

    WinDefineIntConstant(pc, "WIN_FALSE", &WinFalseValue);
    WinDefineIntConstant(pc, "NULL", &WinNullValue);
    WinDefineIntConstant(pc, "WIN_TRUE", &WinTrueValue);
    WinDefinePointerConstant(pc, "WIN_INVALID_HANDLE_VALUE",
        &WinInvalidHandleValue);
}

void WinBeep(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = Beep(WinParamDWORD(Param[0]),
        WinParamDWORD(Param[1]));
}

void WinCloseHandle(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = CloseHandle((HANDLE)Param[0]->Val->Pointer);
}

void WinCopyFileA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = CopyFileA(Param[0]->Val->Pointer,
        Param[1]->Val->Pointer, Param[2]->Val->Integer);
}

void WinCreateDirectoryA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = CreateDirectoryA(Param[0]->Val->Pointer,
        Param[1]->Val->Pointer);
}

void WinCreateFileA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Pointer = CreateFileA(Param[0]->Val->Pointer,
        WinParamDWORD(Param[1]), WinParamDWORD(Param[2]),
        Param[3]->Val->Pointer, WinParamDWORD(Param[4]),
        WinParamDWORD(Param[5]), Param[6]->Val->Pointer);
}

void WinDeleteFileA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = DeleteFileA(Param[0]->Val->Pointer);
}

void WinExitProcess(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ExitProcess(WinParamUINT(Param[0]));
}

void WinExpandEnvironmentStringsA(struct ParseState *Parser,
    struct Value *ReturnValue, struct Value **Param, int NumArgs)
{
    ReturnValue->Val->UnsignedLongInteger = ExpandEnvironmentStringsA(
        Param[0]->Val->Pointer, Param[1]->Val->Pointer, WinParamDWORD(Param[2]));
}

void WinFlushFileBuffers(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = FlushFileBuffers(Param[0]->Val->Pointer);
}

void WinFreeLibrary(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = FreeLibrary((HMODULE)Param[0]->Val->Pointer);
}

void WinGetCommandLineA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Pointer = GetCommandLineA();
}

void WinGetComputerNameA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = GetComputerNameA(Param[0]->Val->Pointer,
        Param[1]->Val->Pointer);
}

void WinGetCurrentDirectoryA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->UnsignedLongInteger = GetCurrentDirectoryA(
        WinParamDWORD(Param[0]), Param[1]->Val->Pointer);
}

void WinGetCurrentProcess(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Pointer = GetCurrentProcess();
}

void WinGetCurrentProcessId(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->UnsignedLongInteger = GetCurrentProcessId();
}

void WinGetCurrentThread(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Pointer = GetCurrentThread();
}

void WinGetCurrentThreadId(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->UnsignedLongInteger = GetCurrentThreadId();
}

void WinGetEnvironmentVariableA(struct ParseState *Parser,
    struct Value *ReturnValue, struct Value **Param, int NumArgs)
{
    ReturnValue->Val->UnsignedLongInteger = GetEnvironmentVariableA(
        Param[0]->Val->Pointer, Param[1]->Val->Pointer, WinParamDWORD(Param[2]));
}

void WinGetFileAttributesA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->UnsignedLongInteger =
        GetFileAttributesA(Param[0]->Val->Pointer);
}

void WinGetLastError(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->UnsignedLongInteger = GetLastError();
}

void WinGetLocalTime(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    GetLocalTime(Param[0]->Val->Pointer);
}

void WinGetModuleFileNameA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->UnsignedLongInteger = GetModuleFileNameA(
        Param[0]->Val->Pointer, Param[1]->Val->Pointer, WinParamDWORD(Param[2]));
}

void WinGetModuleHandleA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Pointer = GetModuleHandleA(Param[0]->Val->Pointer);
}

void WinGetProcAddress(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Pointer = WinProcAsPointer(GetProcAddress(
        (HMODULE)Param[0]->Val->Pointer, Param[1]->Val->Pointer));
}

void WinGetStdHandle(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Pointer = GetStdHandle(WinParamDWORD(Param[0]));
}

void WinGetSystemDirectoryA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->UnsignedInteger = GetSystemDirectoryA(
        Param[0]->Val->Pointer, WinParamUINT(Param[1]));
}

void WinGetSystemTime(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    GetSystemTime(Param[0]->Val->Pointer);
}

void WinGetTempFileNameA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->UnsignedInteger = GetTempFileNameA(
        Param[0]->Val->Pointer, Param[1]->Val->Pointer, WinParamUINT(Param[2]),
        Param[3]->Val->Pointer);
}

void WinGetTempPathA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->UnsignedLongInteger = GetTempPathA(
        WinParamDWORD(Param[0]), Param[1]->Val->Pointer);
}

void WinGetTickCount(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->UnsignedLongInteger = GetTickCount();
}

void WinGetWindowsDirectoryA(struct ParseState *Parser,
    struct Value *ReturnValue, struct Value **Param, int NumArgs)
{
    ReturnValue->Val->UnsignedInteger = GetWindowsDirectoryA(
        Param[0]->Val->Pointer, WinParamUINT(Param[1]));
}

void WinLoadLibraryA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Pointer = LoadLibraryA(Param[0]->Val->Pointer);
}

void WinMessageBoxA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = MessageBoxA(Param[0]->Val->Pointer,
        Param[1]->Val->Pointer, Param[2]->Val->Pointer, WinParamUINT(Param[3]));
}

void WinMoveFileA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = MoveFileA(Param[0]->Val->Pointer,
        Param[1]->Val->Pointer);
}

void WinReadFile(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = ReadFile(Param[0]->Val->Pointer,
        Param[1]->Val->Pointer, WinParamDWORD(Param[2]), Param[3]->Val->Pointer,
        Param[4]->Val->Pointer);
}

void WinRemoveDirectoryA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = RemoveDirectoryA(Param[0]->Val->Pointer);
}

void WinSetConsoleTitleA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = SetConsoleTitleA(Param[0]->Val->Pointer);
}

void WinGetConsoleTitleA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->UnsignedLongInteger = GetConsoleTitleA(
        Param[0]->Val->Pointer, WinParamDWORD(Param[1]));
}

void WinSetCurrentDirectoryA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = SetCurrentDirectoryA(Param[0]->Val->Pointer);
}

void WinSetEnvironmentVariableA(struct ParseState *Parser,
    struct Value *ReturnValue, struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = SetEnvironmentVariableA(Param[0]->Val->Pointer,
        Param[1]->Val->Pointer);
}

void WinSetFileAttributesA(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = SetFileAttributesA(Param[0]->Val->Pointer,
        WinParamDWORD(Param[1]));
}

void WinSetLastError(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    SetLastError(WinParamDWORD(Param[0]));
}

void WinSleep(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    Sleep(WinParamDWORD(Param[0]));
}

void WinWinExec(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->UnsignedInteger = WinExec(Param[0]->Val->Pointer,
        WinParamUINT(Param[1]));
}

void WinVirtualAlloc(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Pointer = VirtualAlloc(Param[0]->Val->Pointer,
        WinParamSIZE_T(Param[1]), WinParamDWORD(Param[2]),
        WinParamDWORD(Param[3]));
}

void WinVirtualFree(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = VirtualFree(Param[0]->Val->Pointer,
        WinParamSIZE_T(Param[1]), WinParamDWORD(Param[2]));
}

void WinVirtualProtect(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = VirtualProtect(Param[0]->Val->Pointer,
        WinParamSIZE_T(Param[1]), WinParamDWORD(Param[2]),
        Param[3]->Val->Pointer);
}

void WinWriteFile(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = WriteFile(Param[0]->Val->Pointer,
        Param[1]->Val->Pointer, WinParamDWORD(Param[2]), Param[3]->Val->Pointer,
        Param[4]->Val->Pointer);
}

void WinCallInt0(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = (int)WinCallProc(Param, 0);
}

void WinCallInt1(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = (int)WinCallProc(Param, 1);
}

void WinCallInt2(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = (int)WinCallProc(Param, 2);
}

void WinCallInt3(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = (int)WinCallProc(Param, 3);
}

void WinCallInt4(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = (int)WinCallProc(Param, 4);
}

void WinCallPointer0(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Pointer = (void *)WinCallProc(Param, 0);
}

void WinCallPointer1(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Pointer = (void *)WinCallProc(Param, 1);
}

void WinCallPointer2(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Pointer = (void *)WinCallProc(Param, 2);
}

void WinCallPointer3(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Pointer = (void *)WinCallProc(Param, 3);
}

void WinCallPointer4(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Pointer = (void *)WinCallProc(Param, 4);
}

void WinCallVoid0(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    WinCallProc(Param, 0);
}

void WinCallVoid1(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    WinCallProc(Param, 1);
}

void WinCallVoid2(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    WinCallProc(Param, 2);
}

void WinCallVoid3(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    WinCallProc(Param, 3);
}

void WinCallVoid4(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    WinCallProc(Param, 4);
}

void CTest(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    printf("test(%d)\n", Param[0]->Val->Integer);
    Param[0]->Val->Integer = 1234;
}

void CLineNo(struct ParseState *Parser, struct Value *ReturnValue,
    struct Value **Param, int NumArgs)
{
    ReturnValue->Val->Integer = Parser->Line;
}

/* list of all library functions and their prototypes */
struct LibraryFunction MsvcFunctions[] =
{
    {CTest, "void Test(int);"},
    {CLineNo, "int LineNo();"},
    {NULL, NULL}
};

struct LibraryFunction WindowsFunctions[] =
{
    {WinBeep, "BOOL Beep(DWORD, DWORD);"},
    {WinCloseHandle, "BOOL CloseHandle(HANDLE);"},
    {WinCopyFileA, "BOOL CopyFileA(char *, char *, BOOL);"},
    {WinCopyFileA, "BOOL CopyFile(char *, char *, BOOL);"},
    {WinCreateDirectoryA, "BOOL CreateDirectoryA(char *, LPSECURITY_ATTRIBUTES);"},
    {WinCreateDirectoryA, "BOOL CreateDirectory(char *, LPSECURITY_ATTRIBUTES);"},
    {WinCreateFileA, "HANDLE CreateFileA(char *, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);"},
    {WinCreateFileA, "HANDLE CreateFile(char *, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);"},
    {WinDeleteFileA, "BOOL DeleteFileA(char *);"},
    {WinDeleteFileA, "BOOL DeleteFile(char *);"},
    {WinExitProcess, "void ExitProcess(UINT);"},
    {WinExpandEnvironmentStringsA, "DWORD ExpandEnvironmentStringsA(char *, char *, DWORD);"},
    {WinExpandEnvironmentStringsA, "DWORD ExpandEnvironmentStrings(char *, char *, DWORD);"},
    {WinFlushFileBuffers, "BOOL FlushFileBuffers(HANDLE);"},
    {WinFreeLibrary, "BOOL FreeLibrary(HMODULE);"},
    {WinGetCommandLineA, "char *GetCommandLineA();"},
    {WinGetCommandLineA, "char *GetCommandLine();"},
    {WinGetComputerNameA, "BOOL GetComputerNameA(char *, LPDWORD);"},
    {WinGetComputerNameA, "BOOL GetComputerName(char *, LPDWORD);"},
    {WinGetConsoleTitleA, "DWORD GetConsoleTitleA(char *, DWORD);"},
    {WinGetConsoleTitleA, "DWORD GetConsoleTitle(char *, DWORD);"},
    {WinGetCurrentDirectoryA, "DWORD GetCurrentDirectoryA(DWORD, char *);"},
    {WinGetCurrentDirectoryA, "DWORD GetCurrentDirectory(DWORD, char *);"},
    {WinGetCurrentProcess, "HANDLE GetCurrentProcess();"},
    {WinGetCurrentProcessId, "DWORD GetCurrentProcessId();"},
    {WinGetCurrentThread, "HANDLE GetCurrentThread();"},
    {WinGetCurrentThreadId, "DWORD GetCurrentThreadId();"},
    {WinGetEnvironmentVariableA, "DWORD GetEnvironmentVariableA(char *, char *, DWORD);"},
    {WinGetEnvironmentVariableA, "DWORD GetEnvironmentVariable(char *, char *, DWORD);"},
    {WinGetFileAttributesA, "DWORD GetFileAttributesA(char *);"},
    {WinGetFileAttributesA, "DWORD GetFileAttributes(char *);"},
    {WinGetLastError, "DWORD GetLastError();"},
    {WinGetLocalTime, "void GetLocalTime(LPSYSTEMTIME);"},
    {WinGetModuleFileNameA, "DWORD GetModuleFileNameA(HMODULE, char *, DWORD);"},
    {WinGetModuleFileNameA, "DWORD GetModuleFileName(HMODULE, char *, DWORD);"},
    {WinGetModuleHandleA, "HMODULE GetModuleHandleA(char *);"},
    {WinGetModuleHandleA, "HMODULE GetModuleHandle(char *);"},
    {WinGetProcAddress, "FARPROC GetProcAddress(HMODULE, char *);"},
    {WinGetStdHandle, "HANDLE GetStdHandle(DWORD);"},
    {WinGetSystemDirectoryA, "UINT GetSystemDirectoryA(char *, UINT);"},
    {WinGetSystemDirectoryA, "UINT GetSystemDirectory(char *, UINT);"},
    {WinGetSystemTime, "void GetSystemTime(LPSYSTEMTIME);"},
    {WinGetTempFileNameA, "UINT GetTempFileNameA(char *, char *, UINT, char *);"},
    {WinGetTempFileNameA, "UINT GetTempFileName(char *, char *, UINT, char *);"},
    {WinGetTempPathA, "DWORD GetTempPathA(DWORD, char *);"},
    {WinGetTempPathA, "DWORD GetTempPath(DWORD, char *);"},
    {WinGetTickCount, "DWORD GetTickCount();"},
    {WinGetWindowsDirectoryA, "UINT GetWindowsDirectoryA(char *, UINT);"},
    {WinGetWindowsDirectoryA, "UINT GetWindowsDirectory(char *, UINT);"},
    {WinLoadLibraryA, "HMODULE LoadLibraryA(char *);"},
    {WinLoadLibraryA, "HMODULE LoadLibrary(char *);"},
    {WinMessageBoxA, "int MessageBoxA(HWND, char *, char *, UINT);"},
    {WinMessageBoxA, "int MessageBox(HWND, char *, char *, UINT);"},
    {WinMoveFileA, "BOOL MoveFileA(char *, char *);"},
    {WinMoveFileA, "BOOL MoveFile(char *, char *);"},
    {WinReadFile, "BOOL ReadFile(HANDLE, void *, DWORD, LPDWORD, LPOVERLAPPED);"},
    {WinRemoveDirectoryA, "BOOL RemoveDirectoryA(char *);"},
    {WinRemoveDirectoryA, "BOOL RemoveDirectory(char *);"},
    {WinSetConsoleTitleA, "BOOL SetConsoleTitleA(char *);"},
    {WinSetConsoleTitleA, "BOOL SetConsoleTitle(char *);"},
    {WinSetCurrentDirectoryA, "BOOL SetCurrentDirectoryA(char *);"},
    {WinSetCurrentDirectoryA, "BOOL SetCurrentDirectory(char *);"},
    {WinSetEnvironmentVariableA, "BOOL SetEnvironmentVariableA(char *, char *);"},
    {WinSetEnvironmentVariableA, "BOOL SetEnvironmentVariable(char *, char *);"},
    {WinSetFileAttributesA, "BOOL SetFileAttributesA(char *, DWORD);"},
    {WinSetFileAttributesA, "BOOL SetFileAttributes(char *, DWORD);"},
    {WinSetLastError, "void SetLastError(DWORD);"},
    {WinSleep, "void Sleep(DWORD);"},
    {WinWinExec, "UINT WinExec(char *, UINT);"},
    {WinVirtualAlloc, "LPVOID VirtualAlloc(LPVOID, SIZE_T, DWORD, DWORD);"},
    {WinVirtualFree, "BOOL VirtualFree(LPVOID, SIZE_T, DWORD);"},
    {WinVirtualProtect, "BOOL VirtualProtect(LPVOID, SIZE_T, DWORD, LPDWORD);"},
    {WinWriteFile, "BOOL WriteFile(HANDLE, void *, DWORD, LPDWORD, LPOVERLAPPED);"},
    {StringStrlen, "int strlen(char *);"},
    {StringMemset, "void *memset(void *, int, int);"},
    {WinCallInt0, "int WinCallInt0(FARPROC);"},
    {WinCallInt1, "int WinCallInt1(FARPROC, void *);"},
    {WinCallInt2, "int WinCallInt2(FARPROC, void *, void *);"},
    {WinCallInt3, "int WinCallInt3(FARPROC, void *, void *, void *);"},
    {WinCallInt4, "int WinCallInt4(FARPROC, void *, void *, void *, void *);"},
    {WinCallPointer0, "void *WinCallPointer0(FARPROC);"},
    {WinCallPointer1, "void *WinCallPointer1(FARPROC, void *);"},
    {WinCallPointer2, "void *WinCallPointer2(FARPROC, void *, void *);"},
    {WinCallPointer3, "void *WinCallPointer3(FARPROC, void *, void *, void *);"},
    {WinCallPointer4, "void *WinCallPointer4(FARPROC, void *, void *, void *, void *);"},
    {WinCallVoid0, "void WinCallVoid0(FARPROC);"},
    {WinCallVoid1, "void WinCallVoid1(FARPROC, void *);"},
    {WinCallVoid2, "void WinCallVoid2(FARPROC, void *, void *);"},
    {WinCallVoid3, "void WinCallVoid3(FARPROC, void *, void *, void *);"},
    {WinCallVoid4, "void WinCallVoid4(FARPROC, void *, void *, void *, void *);"},
    {NULL, NULL}
};

void PlatformLibraryInit(Picoc *pc)
{
    WinDynamicImportCount = 0;
    IncludeRegister(pc, "picoc_msvc.h", &MsvcSetupFunc, &MsvcFunctions[0], NULL);
    IncludeRegister(pc, "windows.h", &WindowsSetupFunc, &WindowsFunctions[0],
        WinApiDefs);
}
