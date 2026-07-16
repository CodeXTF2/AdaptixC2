#include "linux_compat.h"
#include "AgentInfo.h"
#include "utils.h"

#include <sys/utsname.h>
#include <sys/syscall.h>
#include <unistd.h>

void* AgentInfo::operator new(size_t sz)
{
	void* p = MemAllocLocal(sz);
	return p;
}

void AgentInfo::operator delete(void* p) noexcept
{
	MemFreeLocal(&p, sizeof(AgentInfo));
}

AgentInfo::AgentInfo()
{
	struct utsname uname_buf;
	uname(&uname_buf);

	// Parse kernel version from uname release string (e.g. "5.15.0-generic")
	WORD kern_major = 0, kern_minor = 0, kern_build = 0;
	{
		const char* r = uname_buf.release;
		kern_major = 0;
		while (*r >= '0' && *r <= '9') { kern_major = kern_major * 10 + (*r - '0'); r++; }
		if (*r == '.') r++;
		kern_minor = 0;
		while (*r >= '0' && *r <= '9') { kern_minor = kern_minor * 10 + (*r - '0'); r++; }
		if (*r == '.') r++;
		kern_build = 0;
		while (*r >= '0' && *r <= '9') { kern_build = kern_build * 10 + (*r - '0'); r++; }
	}

	this->agent_id      = GenerateRandom32();
	this->acp           = 65001;  // UTF-8
	this->oemcp         = 65001;  // UTF-8
	this->gmt_offest    = GetGmtOffset();
	this->pid           = (WORD) getpid();
#ifdef SYS_gettid
	this->tid           = (WORD) syscall(SYS_gettid);
#else
	this->tid           = (WORD) getpid();
#endif
	this->elevated      = IsElevate();
	this->arch64        = (sizeof(void*) != 4);
	this->sys64         = this->arch64;  // On Linux, if process is 64-bit, system is 64-bit
	this->build_number  = kern_build;
	this->major_version = kern_major;
	this->minor_version = kern_minor;
	this->is_server     = FALSE;
	this->internal_ip   = GetInternalIpLong();
	this->username      = _GetUserName();
	this->domain_name   = _GetDomainName();
	this->computer_name = _GetHostName();
	this->process_name  = _GetProcessName();
}
