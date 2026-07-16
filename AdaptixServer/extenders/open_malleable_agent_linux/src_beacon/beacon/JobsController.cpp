#include "JobsController.h"
#include "linux_compat.h"
#include "utils.h"

#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>

void* JobsController::operator new(size_t sz)
{
	void* p = MemAllocLocal(sz);
	return p;
}

void JobsController::operator delete(void* p) noexcept
{
	MemFreeLocal(&p, sizeof(JobsController));
}

JobData JobsController::CreateJobData(ULONG taskId, WORD Type, WORD State, pid_t object, WORD pid, int input, int output)
{
    JobData jobData = { taskId, Type, State, object, pid, input, output };
	this->jobs.push_back(jobData);
	return jobData;
}

void JobsController::ProcessJobs(Packer* packer)
{
	if ( !this->jobs.size() )
		return;

	for (int i = 0; i < this->jobs.size(); i++) {

        ULONG  available = 0;
		LPVOID buffer    = (LPVOID) ReadDataFromPipe(this->jobs[i].pipeRead, &available);
        if (available > 0) {
			packer->Pack32(jobs[i].jobId);
			packer->Pack32(COMMAND_JOB);
			packer->Pack8(jobs[i].jobType);
			packer->Pack8(JOB_STATE_RUNNING);
			packer->PackBytes((BYTE*)buffer, available);

			MemFreeLocal(&buffer, available);
        }

		if (jobs[i].jobState == JOB_STATE_RUNNING) {

            int status = 0;
			pid_t ret = waitpid(jobs[i].jobPid, &status, WNOHANG);

			if (ret > 0) {
				// Process has exited
				if(jobs[i].jobType == JOB_TYPE_SHELL)
					jobs[i].jobState = JOB_STATE_KILLED;
				else
					jobs[i].jobState = JOB_STATE_FINISHED;
			}
			// ret == 0 means still running, do nothing
		}

		if (jobs[i].jobState == JOB_STATE_KILLED || jobs[i].jobState == JOB_STATE_FINISHED) {

			// Kill the process (safe even if already exited)
			kill(jobs[i].jobPid, SIGKILL);
			waitpid(jobs[i].jobPid, NULL, WNOHANG); // Reap zombie

			if (jobs[i].pipeRead >= 0) {
				close(jobs[i].pipeRead);
				jobs[i].pipeRead = -1;
			}
			if (jobs[i].pipeWrite >= 0) {
				close(jobs[i].pipeWrite);
				jobs[i].pipeWrite = -1;
			}

			packer->Pack32(jobs[i].jobId);
			packer->Pack32(COMMAND_JOB);
			packer->Pack8(jobs[i].jobType);
			packer->Pack8(jobs[i].jobState);

			jobs.remove(i);
			--i;
		}
	}
}
