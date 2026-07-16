#include "WaitMask.h"

#include <poll.h>
#include <sys/eventfd.h>
#include <unistd.h>

void WaitMask(ULONG worktime, ULONG sleepTime, ULONG jitter)
{
    ULONG maxSleepTime = 0;
    if (worktime) {
        maxSleepTime = worktime * 1000;
    }
    else if (sleepTime) {
        maxSleepTime = sleepTime * 1000;
        if (jitter) {
            ULONG deltaTime = 0;
            ULONG minTime = maxSleepTime * jitter / 100;
            if (minTime)
                deltaTime = GenerateRandom32() % minTime;
            if (deltaTime < maxSleepTime)
                maxSleepTime -= deltaTime;
        }
    }
    mySleep(maxSleepTime);
}

void WaitMaskWithEvent(int eventFd, ULONG worktime, ULONG sleepTime, ULONG jitter)
{
    ULONG maxSleepTime = 0;
    if (worktime) {
        maxSleepTime = worktime * 1000;
    }
    else if (sleepTime) {
        maxSleepTime = sleepTime * 1000;
        if (jitter) {
            ULONG deltaTime = 0;
            ULONG minTime = maxSleepTime * jitter / 100;
            if (minTime)
                deltaTime = GenerateRandom32() % minTime;
            if (deltaTime < maxSleepTime)
                maxSleepTime -= deltaTime;
        }
    }

    if (eventFd >= 0) {
        struct pollfd pfd;
        pfd.fd = eventFd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int ret = poll(&pfd, 1, (int)maxSleepTime);
        if (ret > 0 && (pfd.revents & POLLIN)) {
            // Read the eventfd value to reset it
            uint64_t val;
            read(eventFd, &val, sizeof(val));
        }
    }
    else {
        usleep((useconds_t)maxSleepTime * 1000);
    }
}

void mySleep(ULONG ms)
{
    usleep((useconds_t)ms * 1000);
}
