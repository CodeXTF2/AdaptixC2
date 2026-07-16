package main

import "os"

type downloader struct {
	downloads []*downloadData
	chunkSize uint32
}

type downloadData struct {
	taskID   uint32
	fileID   uint32
	file     *os.File
	fileSize uint64
	index    uint64
	state    byte
}

func newDownloader(chunkSize uint32) *downloader {
	return &downloader{chunkSize: chunkSize}
}

func (d *downloader) CreateDownload(taskID uint32, file *os.File, fileSize uint64) (downloadData, error) {
	id, err := randomUint32()
	if err != nil {
		return downloadData{}, err
	}
	item := &downloadData{
		taskID:   taskID,
		fileID:   id,
		file:     file,
		fileSize: fileSize,
		state:    downloadStateRunning,
	}
	d.downloads = append(d.downloads, item)
	return *item, nil
}

func (d *downloader) SetState(fileID uint32, state byte) bool {
	for _, item := range d.downloads {
		if item.fileID == fileID {
			item.state = state
			return true
		}
	}
	return false
}

func (d *downloader) ProcessDownloads(out *wirePacker) {
	if d == nil {
		return
	}
	chunkSize := d.chunkSize
	for i := 0; i < len(d.downloads); i++ {
		item := d.downloads[i]
		if item.state == downloadStateRunning {
			if chunkSize == 0 {
				item.state = downloadStateCanceled
				out.Pack32(item.taskID)
				out.Pack32(commandDownloadState)
				out.Pack32(item.fileID)
				out.Pack8(item.state)
			}
			buf := make([]byte, chunkSize)
			n, err := item.file.Read(buf)
			if n > 0 {
				item.index += uint64(n)
				out.Pack32(item.taskID)
				out.Pack32(commandDownload)
				out.Pack32(item.fileID)
				out.Pack8(downloadContinue)
				out.PackBytes(buf[:n])
				if item.fileSize == item.index {
					item.state = downloadStateFinished
				}
			} else if err != nil {
				item.state = downloadStateCanceled
				out.Pack32(item.taskID)
				out.Pack32(commandDownloadState)
				out.Pack32(item.fileID)
				out.Pack8(item.state)
			}
		}
		if item.state == downloadStateFinished {
			out.Pack32(item.taskID)
			out.Pack32(commandDownload)
			out.Pack32(item.fileID)
			out.Pack8(downloadFinish)
		}
		if item.state == downloadStateCanceled || item.state == downloadStateFinished {
			_ = item.file.Close()
			d.downloads = append(d.downloads[:i], d.downloads[i+1:]...)
			i--
		}
	}
}
