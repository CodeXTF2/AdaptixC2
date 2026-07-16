#include "PicocCommand.h"
#include "utils.h"

extern "C" {
#include "../picoc/picoc.h"
}

extern "C" void* PicocAgentAlloc(unsigned long size)
{
	return MemAllocLocal((DWORD)size);
}

extern "C" void PicocAgentFree(void** buffer, unsigned long size)
{
	MemFreeLocal((LPVOID*)buffer, (DWORD)size);
}

#define PICOC_AGENT_STACK_SIZE (128000 * 4)
#define PICOC_AGENT_OUTPUT_LIMIT (1024 * 1024)

struct PicocCaptureState
{
	BYTE* Buffer;
	ULONG Size;
	ULONG Capacity;
	BOOL Truncated;
};

static PicocCaptureState g_PicocCapture = { 0 };

static VOID PicocCaptureReset()
{
	if (g_PicocCapture.Buffer)
		MemFreeLocal((LPVOID*)&g_PicocCapture.Buffer, g_PicocCapture.Capacity);

	g_PicocCapture.Buffer = NULL;
	g_PicocCapture.Size = 0;
	g_PicocCapture.Capacity = 0;
	g_PicocCapture.Truncated = FALSE;
}

static BOOL PicocCaptureReserve(ULONG needed)
{
	if (needed <= g_PicocCapture.Capacity)
		return TRUE;

	ULONG newCapacity = g_PicocCapture.Capacity ? g_PicocCapture.Capacity * 2 : 4096;
	while (newCapacity < needed)
		newCapacity *= 2;

	if (newCapacity > PICOC_AGENT_OUTPUT_LIMIT)
		newCapacity = PICOC_AGENT_OUTPUT_LIMIT;

	if (newCapacity < needed)
		return FALSE;

	if (!g_PicocCapture.Buffer)
		g_PicocCapture.Buffer = (BYTE*)MemAllocLocal(newCapacity);
	else
		g_PicocCapture.Buffer = (BYTE*)MemReallocLocal(g_PicocCapture.Buffer, newCapacity);

	if (!g_PicocCapture.Buffer)
		return FALSE;

	g_PicocCapture.Capacity = newCapacity;
	return TRUE;
}

static VOID PicocCaptureAppendTruncated()
{
	static const CHAR note[] = "\n[picoc output truncated]\n";
	ULONG noteLen = sizeof(note) - 1;

	if (g_PicocCapture.Truncated)
		return;

	g_PicocCapture.Truncated = TRUE;
	if (g_PicocCapture.Size + noteLen > PICOC_AGENT_OUTPUT_LIMIT)
		return;

	if (!PicocCaptureReserve(g_PicocCapture.Size + noteLen))
		return;

	memcpy(g_PicocCapture.Buffer + g_PicocCapture.Size, note, noteLen);
	g_PicocCapture.Size += noteLen;
}

extern "C" void PicocAgentOutputBytes(const void* data, int size)
{
	if (!data || size <= 0)
		return;

	ULONG incoming = (ULONG)size;
	ULONG available = 0;

	if (g_PicocCapture.Size < PICOC_AGENT_OUTPUT_LIMIT)
		available = PICOC_AGENT_OUTPUT_LIMIT - g_PicocCapture.Size;

	if (incoming > available) {
		incoming = available;
		if (incoming > 0 && PicocCaptureReserve(g_PicocCapture.Size + incoming)) {
			memcpy(g_PicocCapture.Buffer + g_PicocCapture.Size, data, incoming);
			g_PicocCapture.Size += incoming;
		}
		PicocCaptureAppendTruncated();
		return;
	}

	if (!PicocCaptureReserve(g_PicocCapture.Size + incoming))
		return;

	memcpy(g_PicocCapture.Buffer + g_PicocCapture.Size, data, incoming);
	g_PicocCapture.Size += incoming;
}

extern "C" void PicocAgentOutputChar(int ch)
{
	BYTE out = (BYTE)ch;
	PicocAgentOutputBytes(&out, 1);
}

extern "C" void PicocAgentOutputString(const char* text)
{
	if (!text)
		return;

	PicocAgentOutputBytes(text, StrLenA(text));
}

static BOOL PicocCaptureCopy(PicocRunResult* result)
{
	result->Output = NULL;
	result->OutputSize = 0;

	if (g_PicocCapture.Size == 0)
		return TRUE;

	result->Output = (BYTE*)MemAllocLocal(g_PicocCapture.Size);
	if (!result->Output)
		return FALSE;

	memcpy(result->Output, g_PicocCapture.Buffer, g_PicocCapture.Size);
	result->OutputSize = g_PicocCapture.Size;
	return TRUE;
}

BOOL PicocRunSource(BYTE* source, ULONG sourceSize, int argc, char** argv, PicocRunResult* result)
{
	if (!result)
		return FALSE;

	result->ExitCode = 1;
	result->Output = NULL;
	result->OutputSize = 0;
	PicocCaptureReset();

	if (!source || sourceSize == 0) {
		PicocAgentOutputString("picoc: empty source\n");
		PicocCaptureCopy(result);
		PicocCaptureReset();
		return FALSE;
	}

	CHAR* sourceCopy = (CHAR*)MemAllocLocal(sourceSize + 1);
	if (!sourceCopy) {
		PicocAgentOutputString("picoc: failed to allocate source buffer\n");
		PicocCaptureCopy(result);
		PicocCaptureReset();
		return FALSE;
	}

	memcpy(sourceCopy, source, sourceSize);
	sourceCopy[sourceSize] = '\0';

	Picoc pc;
	PicocInitialize(&pc, PICOC_AGENT_STACK_SIZE);

	if (PicocPlatformSetExitPoint(&pc)) {
		result->ExitCode = pc.PicocExitValue;
	}
	else {
		PicocParse(&pc, "remote.c", sourceCopy, sourceSize, true, false, false, false);
		if (VariableDefined(&pc, TableStrRegister(&pc, "main")))
			PicocCallMain(&pc, argc, argv);
		result->ExitCode = pc.PicocExitValue;
	}

	PicocCleanup(&pc);
	MemFreeLocal((LPVOID*)&sourceCopy, sourceSize + 1);

	BOOL copied = PicocCaptureCopy(result);
	PicocCaptureReset();
	return copied && result->ExitCode == 0;
}

void PicocFreeRunResult(PicocRunResult* result)
{
	if (!result || !result->Output)
		return;

	MemFreeLocal((LPVOID*)&result->Output, result->OutputSize);
	result->OutputSize = 0;
}
