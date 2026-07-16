#pragma once

#include "std.cpp"
#include "Packer.h"

#define COMMAND_PIVOT_EXEC   37
#define COMMAND_LINK	     38
#define COMMAND_UNLINK	     39

#define PIVOT_TYPE_TCP		  2
#define PIVOT_TYPE_DISCONNECT 10

struct PivotData {
	ULONG  Id;
	ULONG  Type;
	int    Socket;
};

class Pivotter
{
public:
	Vector<PivotData> pivots;

	void ProcessPivots(Packer* packer);

	void LinkPivotTCP(ULONG taskId, ULONG commandId, CHAR* address, WORD port, Packer* outPacker);
	void UnlinkPivot(ULONG taskId, ULONG commandId, ULONG pivotId, Packer* outPacker);
	void WritePivot(ULONG pivotId, BYTE* data, ULONG size);

	static void* operator new(size_t sz);
	static void operator delete(void* p) noexcept;
};
