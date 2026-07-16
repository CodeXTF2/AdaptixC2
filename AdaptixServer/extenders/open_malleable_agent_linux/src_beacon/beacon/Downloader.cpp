#include "Downloader.h"
#include "linux_compat.h"
#include "utils.h"

#include <unistd.h>

void* Downloader::operator new(size_t sz)
{
	void* p = MemAllocLocal(sz);
	return p;
}

void Downloader::operator delete(void* p) noexcept
{
	MemFreeLocal(&p, sizeof(Downloader));
}

Downloader::Downloader(ULONG chunk_size)
{
	this->chunkSize = chunk_size;
}

BOOL Downloader::IsTasks()
{
	if (this->downloads.size()) {
		for (int i = 0; i < this->downloads.size(); i++) {
			if (this->downloads[i].state == DOWNLOAD_STATE_RUNNING)
				return true;
		}
	}
	return false;
}

DownloadData Downloader::CreateDownloadData(ULONG taskId, int fd, ULONG64 size)
{
	DownloadData downloadData;
	downloadData.taskId   = taskId;
	downloadData.fileId   = GenerateRandom32();
	downloadData.fd       = fd;
	downloadData.fileSize = size;
	downloadData.index    = 0;
	downloadData.state    = DOWNLOAD_STATE_RUNNING;

	this->downloads.push_back(downloadData);

    return downloadData;
}

void Downloader::ProcessDownloader(Packer* packer)
{
	if ( !this->downloads.size() )
		return;

	for (int i = 0; i < downloads.size(); i++) {
		BOOL shouldClose = false;
		if (downloads[i].state == DOWNLOAD_STATE_RUNNING) {
			LPVOID buffer = MemAllocLocal(this->chunkSize);
			ssize_t readedBytes = read(downloads[i].fd, buffer, this->chunkSize);
			if (readedBytes > 0) {
				downloads[i].index += readedBytes;

				packer->Pack32(downloads[i].taskId);
				packer->Pack32(COMMAND_DOWNLOAD);
				packer->Pack32(downloads[i].fileId);
				packer->Pack8(DOWNLOAD_CONTINUE);
				packer->PackBytes( (BYTE*) buffer, readedBytes);

				if (downloads[i].fileSize == downloads[i].index)
					downloads[i].state = DOWNLOAD_STATE_FINISHED;
			}
			else {
				downloads[i].state = DOWNLOAD_STATE_CANCELED;

				packer->Pack32(downloads[i].taskId);
				packer->Pack32(COMMAND_DOWNLOAD_STATE);
				packer->Pack32(downloads[i].fileId);
				packer->Pack8(downloads[i].state);
			}
			if(buffer)
				MemFreeLocal(&buffer, this->chunkSize);
		}

		if ( downloads[i].state == DOWNLOAD_STATE_FINISHED ) {
			packer->Pack32(downloads[i].taskId);
			packer->Pack32(COMMAND_DOWNLOAD);
			packer->Pack32(downloads[i].fileId);
			packer->Pack8(DOWNLOAD_FINISH);
	    }

		if ( downloads[i].state == DOWNLOAD_STATE_CANCELED || downloads[i].state == DOWNLOAD_STATE_FINISHED ) {
			if (downloads[i].fd >= 0) {
				close(downloads[i].fd);
				downloads[i].fd = -1;
			}

			downloads.remove(i);
			--i;
		}
	}
}
