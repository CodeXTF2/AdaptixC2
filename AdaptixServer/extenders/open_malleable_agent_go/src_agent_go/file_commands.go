package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

func (c *commander) cmdCat(commandID uint32, in *littleReader, out *wirePacker) {
	pathRaw := in.Bytes()
	path := pathString(pathRaw)
	taskID := in.Uint32()
	out.Pack32(taskID)

	file, err := os.Open(path)
	if err != nil {
		packCommandErrorBody(out, errnoForError(err))
		return
	}
	defer file.Close()

	buf := make([]byte, 2048)
	n, err := file.Read(buf)
	if err != nil && err != io.EOF {
		packCommandErrorBody(out, errnoForError(err))
		return
	}
	out.Pack32(commandID)
	out.PackBytes(pathRaw)
	out.PackBytes(buf[:n])
}

func (c *commander) cmdCD(commandID uint32, in *littleReader, out *wirePacker) {
	path := pathString(in.Bytes())
	taskID := in.Uint32()
	out.Pack32(taskID)

	if err := os.Chdir(path); err != nil {
		packCommandErrorBody(out, errnoForError(err))
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		packCommandErrorBody(out, errnoForError(err))
		return
	}
	out.Pack32(commandID)
	out.PackString(cwd)
}

func (c *commander) cmdCopy(commandID uint32, in *littleReader, out *wirePacker) {
	src := pathString(in.Bytes())
	dst := pathString(in.Bytes())
	taskID := in.Uint32()
	out.Pack32(taskID)

	inFile, err := os.Open(src)
	if err != nil {
		packCommandErrorBody(out, errnoForError(err))
		return
	}
	defer inFile.Close()

	outFile, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		packCommandErrorBody(out, errnoForError(err))
		return
	}
	defer outFile.Close()

	if _, err := io.Copy(outFile, inFile); err != nil {
		packCommandErrorBody(out, errnoForError(err))
		return
	}
	out.Pack32(commandID)
}

func (c *commander) cmdDownload(commandID uint32, in *littleReader, out *wirePacker) {
	filename := pathString(in.Bytes())
	taskID := in.Uint32()
	out.Pack32(taskID)

	file, err := os.Open(filename)
	if err != nil {
		packCommandErrorBody(out, errnoForError(err))
		return
	}

	fullPath, err := realPath(filename)
	if err != nil {
		_ = file.Close()
		packCommandErrorBody(out, errnoForError(err))
		return
	}
	fileSize := uint64(0)
	if info, err := file.Stat(); err == nil {
		fileSize = uint64(info.Size())
	}
	item, err := c.ensureDownloader().CreateDownload(taskID, file, fileSize)
	if err != nil {
		_ = file.Close()
		packCommandErrorBody(out, errnoGeneric)
		return
	}

	out.Pack32(commandID)
	out.Pack32(item.fileID)
	out.Pack8(downloadStart)
	out.Pack64(item.fileSize)
	out.PackString(fullPath)
}

func (c *commander) cmdDownloadState(commandID uint32, in *littleReader, out *wirePacker) {
	newState := byte(in.Uint32())
	fileID := in.Uint32()
	taskID := in.Uint32()
	out.Pack32(taskID)

	if c.ensureDownloader().SetState(fileID, newState) {
		out.Pack32(commandID)
		out.Pack32(fileID)
		out.Pack8(newState)
		return
	}
	out.Pack32(commandError)
	out.Pack32(errnoNoEntry)
}

func (c *commander) cmdLS(commandID uint32, in *littleReader, out *wirePacker) {
	path := pathString(in.Bytes())
	taskID := in.Uint32()
	out.Pack32(taskID)
	out.Pack32(commandID)

	fullPath, err := realPath(path)
	if err != nil {
		packFileListError(out, errnoForError(err))
		return
	}
	info, err := os.Stat(fullPath)
	if err != nil {
		packFileListError(out, errnoForError(err))
		return
	}
	if !info.IsDir() {
		out.Pack8(1)
		out.PackString(fullPath)
		out.Pack32(1)
		packFileListingEntry(out, false, info, filepath.Base(fullPath))
		return
	}

	dir, err := os.Open(fullPath)
	if err != nil {
		packFileListError(out, errnoForError(err))
		return
	}
	defer dir.Close()

	entries, err := dir.Readdir(-1)
	if err != nil {
		packFileListError(out, errnoForError(err))
		return
	}
	out.Pack8(1)
	out.PackString(fullPath)
	countIndex := out.Size()
	out.Pack32(0)
	count := uint32(0)
	for _, entry := range entries {
		name := entry.Name()
		if name == "." || name == ".." {
			continue
		}
		entryPath := filepath.Join(fullPath, name)
		entryInfo, err := os.Stat(entryPath)
		if err != nil {
			continue
		}
		packFileListingEntry(out, entryInfo.IsDir(), entryInfo, name)
		count++
	}
	out.Set32(countIndex, count)
}

func (c *commander) cmdMkdir(commandID uint32, in *littleReader, out *wirePacker) {
	pathRaw := in.Bytes()
	path := pathString(pathRaw)
	taskID := in.Uint32()
	out.Pack32(taskID)

	if err := os.Mkdir(path, 0755); err != nil {
		packCommandErrorBody(out, errnoForError(err))
		return
	}
	out.Pack32(commandID)
	out.PackBytes(pathRaw)
}

func (c *commander) cmdMV(commandID uint32, in *littleReader, out *wirePacker) {
	src := pathString(in.Bytes())
	dst := pathString(in.Bytes())
	taskID := in.Uint32()
	out.Pack32(taskID)

	if err := os.Rename(src, dst); err != nil {
		packCommandErrorBody(out, errnoForError(err))
		return
	}
	out.Pack32(commandID)
}

func (c *commander) cmdPWD(commandID uint32, in *littleReader, out *wirePacker) {
	taskID := in.Uint32()
	out.Pack32(taskID)

	cwd, err := os.Getwd()
	if err != nil {
		packCommandErrorBody(out, errnoForError(err))
		return
	}
	out.Pack32(commandID)
	out.PackString(cwd)
}

func (c *commander) cmdRM(commandID uint32, in *littleReader, out *wirePacker) {
	path := pathString(in.Bytes())
	taskID := in.Uint32()
	out.Pack32(taskID)

	info, err := os.Stat(path)
	directory := err == nil && info.IsDir()
	err = os.Remove(path)
	if err != nil {
		packCommandErrorBody(out, errnoForError(err))
		return
	}
	out.Pack32(commandID)
	if directory {
		out.Pack8(1)
	} else {
		out.Pack8(0)
	}
}

func (c *commander) writeUploadFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = file.Write(data)
	return err
}

func (c *commander) ensureDownloader() *downloader {
	if c.agent.downloader == nil {
		var chunkSize uint32
		if c.agent.config != nil {
			chunkSize = c.agent.config.DownloadChunkSize
		}
		c.agent.downloader = newDownloader(chunkSize)
	}
	return c.agent.downloader
}

func packFileListingEntry(out *wirePacker, isDir bool, info os.FileInfo, filename string) {
	if isDir {
		out.Pack8(1)
	} else {
		out.Pack8(0)
	}
	out.Pack64(uint64(info.Size()))
	out.Pack32(uint32(info.Mode()))
	out.Pack32(uint32(info.ModTime().Unix()))
	out.PackString("")
	out.PackString("")
	out.PackString(filename)
}

func packFileListError(out *wirePacker, errno uint32) {
	out.Pack8(0)
	out.Pack32(errno)
}

func packCommandErrorBody(out *wirePacker, errno uint32) {
	out.Pack32(commandError)
	out.Pack32(errno)
}

func pathString(path []byte) string {
	return string(cStringBytes(path))
}

func realPath(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	return filepath.Abs(resolved)
}

func errnoForError(err error) uint32 {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, os.ErrNotExist):
		return errnoNoEntry
	case errors.Is(err, os.ErrPermission):
		return errnoPermission
	case errors.Is(err, os.ErrExist):
		return errnoExists
	case errors.Is(err, os.ErrInvalid):
		return errnoInvalidArg
	default:
		return errnoGeneric
	}
}
