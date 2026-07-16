#pragma once
#include "linux_compat.h"
#include "utils.h"

void WaitMask(ULONG worktime, ULONG sleepTime, ULONG jitter);

void WaitMaskWithEvent(int eventFd, ULONG worktime, ULONG sleepTime, ULONG jitter);

void mySleep(ULONG ms);
