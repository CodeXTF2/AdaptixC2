#include "config.h"

#if defined(BUILD_SVC)
char* getServiceName()
{
	return (char*) "ServiceName";
}
#endif

char* getProfile()
{
	return (char*)"";
}

unsigned int getProfileSize()
{
	return 1;
}

int isIatHidingEnabled()
{
	return 1;
}
