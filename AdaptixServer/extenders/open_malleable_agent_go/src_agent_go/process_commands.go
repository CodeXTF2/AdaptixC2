package main

import "os"

func (c *commander) cmdPSKill(commandID uint32, in *littleReader, out *wirePacker) {
	pid := in.Uint32()
	taskID := in.Uint32()
	out.Pack32(taskID)

	process, err := os.FindProcess(int(pid))
	if err == nil {
		err = process.Kill()
	}
	if err != nil {
		out.Pack32(commandError)
		out.Pack32(errnoForError(err))
		return
	}
	out.Pack32(commandID)
	out.Pack32(pid)
}
