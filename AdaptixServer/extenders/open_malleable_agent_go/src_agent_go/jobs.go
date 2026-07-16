package main

import (
	"io"
	"os/exec"
	"sync"
)

type jobController struct {
	jobs []*processJob
}

type processJob struct {
	jobID     uint32
	jobType   byte
	state     byte
	pidObject uint16
	cmd       *exec.Cmd
	output    chan []byte
	done      chan struct{}
	kill      func() error
}

func newJobController() *jobController {
	return &jobController{}
}

func cxxPIDObject(pid int) uint16 {
	return uint16(pid)
}

func (j *jobController) StartProcess(taskID uint32, captureOutput bool, argv []string) (uint32, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	var stdout io.ReadCloser
	var stderr io.ReadCloser
	var err error
	var output chan []byte
	var wg sync.WaitGroup

	if captureOutput {
		stdout, err = cmd.StdoutPipe()
		if err != nil {
			return 0, err
		}
		stderr, err = cmd.StderrPipe()
		if err != nil {
			return 0, err
		}
		output = make(chan []byte, 16)
	}

	if err := cmd.Start(); err != nil {
		return 0, err
	}

	if captureOutput {
		wg.Add(2)
		go readJobOutput(stdout, output, &wg)
		go readJobOutput(stderr, output, &wg)
	}

	pidObject := cxxPIDObject(cmd.Process.Pid)
	job := &processJob{
		jobID:     taskID,
		jobType:   jobTypeProcess,
		state:     jobStateRunning,
		pidObject: pidObject,
		cmd:       cmd,
		output:    output,
		done:      make(chan struct{}),
	}
	if cmd.Process != nil {
		job.kill = cmd.Process.Kill
	}
	j.jobs = append(j.jobs, job)

	go func() {
		_ = cmd.Wait()
		if captureOutput {
			wg.Wait()
			close(output)
		}
		close(job.done)
	}()

	return uint32(pidObject), nil
}

func readJobOutput(r io.Reader, output chan<- []byte, wg *sync.WaitGroup) {
	defer wg.Done()
	buf := make([]byte, 4096)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			output <- chunk
		}
		if err != nil {
			return
		}
	}
}

func (j *jobController) PackJobsList(out *wirePacker) {
	out.Pack32(uint32(len(j.jobs)))
	for _, job := range j.jobs {
		out.Pack32(job.jobID)
		out.Pack16(uint16(job.jobType))
		out.Pack16(job.pidObject)
	}
}

func (j *jobController) Kill(jobID uint32) bool {
	for _, job := range j.jobs {
		if job.jobID != jobID {
			continue
		}
		job.state = jobStateKilled
		return true
	}
	return false
}

func (j *jobController) ProcessJobs(out *wirePacker) {
	for i := 0; i < len(j.jobs); i++ {
		job := j.jobs[i]
		j.packAvailableOutput(job, out)
		if job.state == jobStateKilled {
			j.terminateJob(job)
			j.packFinalJob(job, out)
			j.jobs = append(j.jobs[:i], j.jobs[i+1:]...)
			i--
			continue
		}
		select {
		case <-job.done:
			j.packRemainingOutput(job, out)
			if job.state == jobStateRunning {
				job.state = jobStateFinished
			}
			j.terminateJob(job)
			j.packFinalJob(job, out)
			j.jobs = append(j.jobs[:i], j.jobs[i+1:]...)
			i--
		default:
		}
	}
}

func (j *jobController) terminateJob(job *processJob) {
	if job.kill != nil {
		_ = job.kill()
		return
	}
	if job.cmd != nil && job.cmd.Process != nil {
		_ = job.cmd.Process.Kill()
	}
}

func (j *jobController) packFinalJob(job *processJob, out *wirePacker) {
	out.Pack32(job.jobID)
	out.Pack32(commandJob)
	out.Pack8(job.jobType)
	out.Pack8(job.state)
}

func (j *jobController) packAvailableOutput(job *processJob, out *wirePacker) {
	var combined []byte
	for job.output != nil {
		select {
		case chunk, ok := <-job.output:
			if !ok {
				job.output = nil
				if len(combined) > 0 {
					packJobOutput(job, combined, out)
				}
				return
			}
			combined = append(combined, chunk...)
			if len(combined) > 0x100000 {
				packJobOutput(job, combined, out)
				return
			}
		default:
			if len(combined) > 0 {
				packJobOutput(job, combined, out)
			}
			return
		}
	}
}

func (j *jobController) packRemainingOutput(job *processJob, out *wirePacker) {
	var combined []byte
	for job.output != nil {
		chunk, ok := <-job.output
		if !ok {
			job.output = nil
			if len(combined) > 0 {
				packJobOutput(job, combined, out)
			}
			return
		}
		combined = append(combined, chunk...)
		if len(combined) > 0x100000 {
			packJobOutput(job, combined, out)
			combined = combined[:0]
		}
	}
}

func packJobOutput(job *processJob, chunk []byte, out *wirePacker) {
	if len(chunk) == 0 {
		return
	}
	out.Pack32(job.jobID)
	out.Pack32(commandJob)
	out.Pack8(job.jobType)
	out.Pack8(jobStateRunning)
	out.PackBytes(chunk)
}
