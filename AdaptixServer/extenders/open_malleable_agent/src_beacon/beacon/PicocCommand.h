#pragma once

#include <windows.h>

struct PicocRunResult
{
	int ExitCode;
	BYTE* Output;
	ULONG OutputSize;
};

BOOL PicocRunSource(BYTE* source, ULONG sourceSize, int argc, char** argv, PicocRunResult* result);
void PicocFreeRunResult(PicocRunResult* result);
