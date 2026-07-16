package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func packetForTask(t *testing.T, task []byte) []byte {
	t.Helper()
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(task)))
	return append(size[:], task...)
}

func TestCommanderCatReadsFirstChunkWithCXXShape(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(path, []byte("hello world"), 0644); err != nil {
		t.Fatal(err)
	}
	a := &agent{config: &agentConfig{}, active: true}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(uint32(commandCat), littleBytes([]byte(path)), uint32(201))
	if err != nil {
		t.Fatal(err)
	}
	c.ProcessCommandTasks(packetForTask(t, task), out, &unsupportedConnector{})

	got := out.Bytes()
	off := 0
	if binary.BigEndian.Uint32(got[off:off+4]) != 201 {
		t.Fatalf("task id mismatch: %x", got)
	}
	off += 4
	if binary.BigEndian.Uint32(got[off:off+4]) != commandCat {
		t.Fatalf("command mismatch: %x", got)
	}
	off += 4
	pathLen := int(binary.BigEndian.Uint32(got[off : off+4]))
	off += 4
	if string(got[off:off+pathLen]) != path {
		t.Fatalf("path echo = %q, want %q", got[off:off+pathLen], path)
	}
	off += pathLen
	contentLen := int(binary.BigEndian.Uint32(got[off : off+4]))
	off += 4
	if string(got[off:off+contentLen]) != "hello world" {
		t.Fatalf("content = %q", got[off:off+contentLen])
	}
}

func TestCommanderCatPathUsesCStringPrefixButEchoesRawPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(path, []byte("nul path"), 0644); err != nil {
		t.Fatal(err)
	}
	rawPath := append([]byte(path), 0)
	rawPath = append(rawPath, []byte("ignored")...)
	a := &agent{config: &agentConfig{}, active: true}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(uint32(commandCat), littleBytes(rawPath), uint32(202))
	if err != nil {
		t.Fatal(err)
	}
	c.ProcessCommandTasks(packetForTask(t, task), out, &unsupportedConnector{})

	got := out.Bytes()
	if binary.BigEndian.Uint32(got[0:4]) != 202 || binary.BigEndian.Uint32(got[4:8]) != commandCat {
		t.Fatalf("cat response header mismatch: %x", got)
	}
	pathLen := int(binary.BigEndian.Uint32(got[8:12]))
	if string(got[12:12+pathLen]) != string(rawPath) {
		t.Fatalf("path echo = %q, want raw path %q", got[12:12+pathLen], rawPath)
	}
	off := 12 + pathLen
	contentLen := int(binary.BigEndian.Uint32(got[off : off+4]))
	off += 4
	if string(got[off:off+contentLen]) != "nul path" {
		t.Fatalf("content = %q", got[off:off+contentLen])
	}
}

func TestCommanderFileMutationCommands(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "source.txt")
	subdir := filepath.Join(dir, "sub")
	copyPath := filepath.Join(dir, "copy.txt")
	movedPath := filepath.Join(dir, "moved.txt")
	if err := os.WriteFile(src, []byte("copy me"), 0644); err != nil {
		t.Fatal(err)
	}
	a := &agent{config: &agentConfig{}, active: true}
	c := &commander{agent: a}
	out := newWirePacker()

	mkdirTask, err := packLittle(uint32(commandMkdir), littleBytes([]byte(subdir)), uint32(210))
	if err != nil {
		t.Fatal(err)
	}
	copyTask, err := packLittle(uint32(commandCopy), littleBytes([]byte(src)), littleBytes([]byte(copyPath)), uint32(211))
	if err != nil {
		t.Fatal(err)
	}
	mvTask, err := packLittle(uint32(commandMV), littleBytes([]byte(copyPath)), littleBytes([]byte(movedPath)), uint32(212))
	if err != nil {
		t.Fatal(err)
	}
	rmTask, err := packLittle(uint32(commandRM), littleBytes([]byte(movedPath)), uint32(213))
	if err != nil {
		t.Fatal(err)
	}
	packet := append([]byte{}, mkdirTask...)
	packet = append(packet, copyTask...)
	packet = append(packet, mvTask...)
	packet = append(packet, rmTask...)
	c.ProcessCommandTasks(packetForTask(t, packet), out, &unsupportedConnector{})

	if info, err := os.Stat(subdir); err != nil || !info.IsDir() {
		t.Fatalf("mkdir did not create directory: %v", err)
	}
	if _, err := os.Stat(movedPath); !os.IsNotExist(err) {
		t.Fatalf("rm should remove moved file, stat err=%v", err)
	}
	got := out.Bytes()
	if binary.BigEndian.Uint32(got[0:4]) != 210 || binary.BigEndian.Uint32(got[4:8]) != commandMkdir {
		t.Fatalf("mkdir response mismatch: %x", got)
	}
	pathLen := int(binary.BigEndian.Uint32(got[8:12]))
	off := 12 + pathLen
	for _, want := range []struct {
		taskID uint32
		cmd    uint32
	}{
		{211, commandCopy},
		{212, commandMV},
		{213, commandRM},
	} {
		if binary.BigEndian.Uint32(got[off:off+4]) != want.taskID ||
			binary.BigEndian.Uint32(got[off+4:off+8]) != want.cmd {
			t.Fatalf("response at %d mismatch: %x", off, got)
		}
		off += 8
		if want.cmd == commandRM {
			if got[off] != 0 {
				t.Fatalf("rm directory flag = %d, want 0", got[off])
			}
			off++
		}
	}
}

func TestCommanderRmRemovesBrokenSymlinkAfterStatFailureLikeCXX(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "broken-link")
	if err := os.Symlink(filepath.Join(dir, "missing-target"), link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	a := &agent{config: &agentConfig{}, active: true}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(uint32(commandRM), littleBytes([]byte(link)), uint32(214))
	if err != nil {
		t.Fatal(err)
	}
	c.ProcessCommandTasks(packetForTask(t, task), out, &unsupportedConnector{})

	got := out.Bytes()
	if len(got) != 9 ||
		binary.BigEndian.Uint32(got[0:4]) != 214 ||
		binary.BigEndian.Uint32(got[4:8]) != commandRM ||
		got[8] != 0 {
		t.Fatalf("rm broken symlink response mismatch: %x", got)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Fatalf("broken symlink was not removed: %v", err)
	}
}

func TestCommanderCDAndPWD(t *testing.T) {
	original, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(original)
	})
	dir := t.TempDir()
	a := &agent{config: &agentConfig{}, active: true}
	c := &commander{agent: a}
	out := newWirePacker()

	cdTask, err := packLittle(uint32(commandCD), littleBytes([]byte(dir)), uint32(215))
	if err != nil {
		t.Fatal(err)
	}
	pwdTask, err := packLittle(uint32(commandPWD), uint32(216))
	if err != nil {
		t.Fatal(err)
	}
	packet := append([]byte{}, cdTask...)
	packet = append(packet, pwdTask...)
	c.ProcessCommandTasks(packetForTask(t, packet), out, &unsupportedConnector{})

	got := out.Bytes()
	off := 0
	for _, want := range []struct {
		taskID uint32
		cmd    uint32
	}{
		{215, commandCD},
		{216, commandPWD},
	} {
		if binary.BigEndian.Uint32(got[off:off+4]) != want.taskID ||
			binary.BigEndian.Uint32(got[off+4:off+8]) != want.cmd {
			t.Fatalf("cd/pwd response mismatch at %d: %x", off, got)
		}
		off += 8
		pathLen := int(binary.BigEndian.Uint32(got[off : off+4]))
		off += 4
		if string(got[off:off+pathLen]) != dir {
			t.Fatalf("path = %q, want %q", got[off:off+pathLen], dir)
		}
		off += pathLen
	}
}

func TestCommanderLSSingleFileShape(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "listed.txt")
	if err := os.WriteFile(path, []byte("abc"), 0644); err != nil {
		t.Fatal(err)
	}
	fullPath, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	a := &agent{config: &agentConfig{}, active: true}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(uint32(commandLS), littleBytes([]byte(path)), uint32(220))
	if err != nil {
		t.Fatal(err)
	}
	c.ProcessCommandTasks(packetForTask(t, task), out, &unsupportedConnector{})

	got := out.Bytes()
	off := 0
	if binary.BigEndian.Uint32(got[off:off+4]) != 220 || binary.BigEndian.Uint32(got[off+4:off+8]) != commandLS {
		t.Fatalf("ls header mismatch: %x", got)
	}
	off += 8
	if got[off] != 1 {
		t.Fatalf("ls success flag = %d", got[off])
	}
	off++
	pathLen := int(binary.BigEndian.Uint32(got[off : off+4]))
	off += 4
	if string(got[off:off+pathLen]) != fullPath {
		t.Fatalf("ls full path = %q, want %q", got[off:off+pathLen], fullPath)
	}
	off += pathLen
	if binary.BigEndian.Uint32(got[off:off+4]) != 1 {
		t.Fatalf("ls count mismatch: %x", got)
	}
	off += 4
	if got[off] != 0 {
		t.Fatalf("ls file entry isDir = %d", got[off])
	}
	off++
	if binary.BigEndian.Uint64(got[off:off+8]) != 3 {
		t.Fatalf("ls file size mismatch: %x", got)
	}
}

func TestCommanderDownloadLifecycle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "download.txt")
	if err := os.WriteFile(path, []byte("abcde"), 0644); err != nil {
		t.Fatal(err)
	}
	a := &agent{
		config:     &agentConfig{DownloadChunkSize: 4},
		downloader: newDownloader(4),
		active:     true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(uint32(commandDownload), littleBytes([]byte(path)), uint32(230))
	if err != nil {
		t.Fatal(err)
	}
	c.ProcessCommandTasks(packetForTask(t, task), out, &unsupportedConnector{})
	got := out.Bytes()
	if binary.BigEndian.Uint32(got[0:4]) != 230 ||
		binary.BigEndian.Uint32(got[4:8]) != commandDownload ||
		got[12] != downloadStart ||
		binary.BigEndian.Uint64(got[13:21]) != 5 {
		t.Fatalf("download start mismatch: %x", got)
	}
	if len(a.downloader.downloads) != 1 {
		t.Fatalf("download not tracked: %#v", a.downloader.downloads)
	}
	fileID := binary.BigEndian.Uint32(got[8:12])

	out.Clear()
	a.downloader.ProcessDownloads(out)
	got = out.Bytes()
	if binary.BigEndian.Uint32(got[0:4]) != 230 ||
		binary.BigEndian.Uint32(got[4:8]) != commandDownload ||
		binary.BigEndian.Uint32(got[8:12]) != fileID ||
		got[12] != downloadContinue ||
		binary.BigEndian.Uint32(got[13:17]) != 4 ||
		string(got[17:21]) != "abcd" {
		t.Fatalf("download continue mismatch: %x", got)
	}

	out.Clear()
	a.downloader.ProcessDownloads(out)
	got = out.Bytes()
	if binary.BigEndian.Uint32(got[0:4]) != 230 ||
		binary.BigEndian.Uint32(got[4:8]) != commandDownload ||
		binary.BigEndian.Uint32(got[8:12]) != fileID ||
		got[12] != downloadContinue ||
		binary.BigEndian.Uint32(got[13:17]) != 1 ||
		string(got[17:18]) != "e" ||
		binary.BigEndian.Uint32(got[18:22]) != 230 ||
		binary.BigEndian.Uint32(got[22:26]) != commandDownload ||
		binary.BigEndian.Uint32(got[26:30]) != fileID ||
		got[30] != downloadFinish {
		t.Fatalf("download finish mismatch: %x", got)
	}
}

func TestCommanderDownloadStateCancelAcksAndRemoves(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "download-cancel.txt")
	if err := os.WriteFile(path, []byte("abcdef"), 0644); err != nil {
		t.Fatal(err)
	}
	a := &agent{
		config:     &agentConfig{DownloadChunkSize: 4},
		downloader: newDownloader(4),
		active:     true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(uint32(commandDownload), littleBytes([]byte(path)), uint32(231))
	if err != nil {
		t.Fatal(err)
	}
	c.ProcessCommandTasks(packetForTask(t, task), out, &unsupportedConnector{})
	fileID := binary.BigEndian.Uint32(out.Bytes()[8:12])
	out.Clear()

	cancelTask, err := packLittle(uint32(commandDownloadState), uint32(downloadStateCanceled), fileID, uint32(232))
	if err != nil {
		t.Fatal(err)
	}
	c.ProcessCommandTasks(packetForTask(t, cancelTask), out, &unsupportedConnector{})
	got := out.Bytes()
	if len(got) != 13 ||
		binary.BigEndian.Uint32(got[0:4]) != 232 ||
		binary.BigEndian.Uint32(got[4:8]) != commandDownloadState ||
		binary.BigEndian.Uint32(got[8:12]) != fileID ||
		got[12] != downloadStateCanceled {
		t.Fatalf("download cancel ack mismatch: %x", got)
	}

	out.Clear()
	a.downloader.ProcessDownloads(out)
	if out.Size() != 0 {
		t.Fatalf("canceled download should be removed without an extra frame: %x", out.Bytes())
	}
	if len(a.downloader.downloads) != 0 {
		t.Fatalf("download table not cleared: %#v", a.downloader.downloads)
	}
}

func TestCommanderEmptyDownloadCancelsLikeCXX(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(path, nil, 0644); err != nil {
		t.Fatal(err)
	}
	a := &agent{
		config:     &agentConfig{DownloadChunkSize: 4},
		downloader: newDownloader(4),
		active:     true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(uint32(commandDownload), littleBytes([]byte(path)), uint32(233))
	if err != nil {
		t.Fatal(err)
	}
	c.ProcessCommandTasks(packetForTask(t, task), out, &unsupportedConnector{})
	fileID := binary.BigEndian.Uint32(out.Bytes()[8:12])
	out.Clear()

	a.downloader.ProcessDownloads(out)
	got := out.Bytes()
	if len(got) != 13 ||
		binary.BigEndian.Uint32(got[0:4]) != 233 ||
		binary.BigEndian.Uint32(got[4:8]) != commandDownloadState ||
		binary.BigEndian.Uint32(got[8:12]) != fileID ||
		got[12] != downloadStateCanceled {
		t.Fatalf("empty download cancel frame mismatch: %x", got)
	}
	if len(a.downloader.downloads) != 0 {
		t.Fatalf("empty download should be removed: %#v", a.downloader.downloads)
	}
}

func TestDownloaderZeroChunkSizeCancelsLikeCXX(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "zero-chunk.txt")
	if err := os.WriteFile(path, []byte("abcdef"), 0644); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	d := newDownloader(0)
	item, err := d.CreateDownload(901, file, 6)
	if err != nil {
		t.Fatal(err)
	}
	out := newWirePacker()

	d.ProcessDownloads(out)

	got := out.Bytes()
	if len(got) != 13 ||
		binary.BigEndian.Uint32(got[0:4]) != 901 ||
		binary.BigEndian.Uint32(got[4:8]) != commandDownloadState ||
		binary.BigEndian.Uint32(got[8:12]) != item.fileID ||
		got[12] != downloadStateCanceled {
		t.Fatalf("zero chunk cancel frame mismatch: %x", got)
	}
	if len(d.downloads) != 0 {
		t.Fatalf("download was not removed after zero chunk cancel: %#v", d.downloads)
	}
}
