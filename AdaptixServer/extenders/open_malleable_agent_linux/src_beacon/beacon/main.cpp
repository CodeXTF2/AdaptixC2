#include "main.h"
#include "config.h"

#if defined(BUILD_DLL)

#include <pthread.h>
#include <atomic>

static std::atomic<int> g_AgentInitialized(0);

static void* AgentThread(void* arg)
{
    AgentMain(NULL);
    return NULL;
}

__attribute__((constructor))
static void so_entry()
{
    int expected = 0;
    if (g_AgentInitialized.compare_exchange_strong(expected, 1)) {
        pthread_t tid;
        pthread_create(&tid, NULL, AgentThread, NULL);
        pthread_detach(tid);
    }
}

#else

int main()
{
    AgentMain(NULL);
    return 0;
}

#endif
