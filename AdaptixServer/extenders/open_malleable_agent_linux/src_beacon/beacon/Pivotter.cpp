#include "Pivotter.h"

#include <fcntl.h>
#include <sys/select.h>
#include <sys/ioctl.h>
#include <netdb.h>
#include <errno.h>
#include <time.h>

static ULONG GetTickCountMs()
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (ULONG)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}

void* Pivotter::operator new(size_t sz)
{
	void* p = MemAllocLocal(sz);
	return p;
}

void Pivotter::operator delete(void* p) noexcept
{
	MemFreeLocal(&p, sizeof(Pivotter));
}

BOOL CheckSocketState(int sock, int timeoutMs)
{
	ULONG endTime = GetTickCountMs() + timeoutMs;
	while (GetTickCountMs() < endTime) {

		fd_set readfds;
		FD_ZERO(&readfds);
		FD_SET(sock, &readfds);
		struct timeval timeout = { 0, 100 };

		int selResult = select(sock + 1, &readfds, NULL, NULL, &timeout);
		if (selResult == 0)
			return TRUE;

		if (selResult == SOCKET_ERROR)
			return FALSE;

		char buf;
		int recvResult = recv(sock, &buf, 1, MSG_PEEK);
		if (recvResult == 0)
			return FALSE;

		if (recvResult < 0) {
			int err = errno;
			if (err == EWOULDBLOCK || err == EAGAIN)
				return TRUE;
		}
		else return TRUE;
	}
	return FALSE;
}

void Pivotter::LinkPivotTCP(ULONG taskId, ULONG commandId, CHAR* address, WORD port, Packer* outPacker)
{
	ULONG err = 0;
	int sock = socket(AF_INET, SOCK_STREAM, 0);
	if (sock != -1) {
		struct hostent* host = gethostbyname(address);
		if (host) {
			struct sockaddr_in socketAddress;
			memset(&socketAddress, 0, sizeof(socketAddress));
			memcpy(&socketAddress.sin_addr, *(const void**)host->h_addr_list, host->h_length);
			socketAddress.sin_family = AF_INET;
			socketAddress.sin_port = _htons(port);

			int flags = fcntl(sock, F_GETFL, 0);
			if (flags != -1 && fcntl(sock, F_SETFL, flags & ~O_NONBLOCK) != -1) {
				if (!(connect(sock, (struct sockaddr*)&socketAddress, sizeof(socketAddress)) == -1 && errno != EINPROGRESS)) {

					if (PeekSocketTime(sock, 5000)) {
						LPVOID buffer      = NULL;
						ULONG  bufferSize  = 0;
						DWORD  readedBytes = ReadDataFromSocket(sock, &buffer, &bufferSize);

						if (readedBytes > 4 && buffer) {
							PivotData pivotData = { 0 };
							pivotData.Id     = taskId;
							pivotData.Socket = sock;
							pivotData.Type   = PIVOT_TYPE_TCP;

							this->pivots.push_back(pivotData);

							outPacker->Pack32(taskId);
							outPacker->Pack32(commandId);
							outPacker->Pack8(pivotData.Type);
							outPacker->Pack32(*((ULONG*)buffer));
							outPacker->PackBytes((BYTE*)buffer + 4, readedBytes - 4);

							MemFreeLocal((LPVOID*)&buffer, bufferSize);
							return;
						}
						else {
							if (buffer && bufferSize)
								MemFreeLocal((LPVOID*)&buffer, bufferSize);
							err = errno;
						}
					}
					else err = ECONNREFUSED;
				}
				else err = errno;
				close(sock);
			}
			else err = errno;
		}
		else err = EHOSTUNREACH;
	}
	else err = errno;

	outPacker->Pack32(taskId);
	outPacker->Pack32(0x1111ffff);			// COMMAND_ERROR
	outPacker->Pack32(err);
}


void Pivotter::UnlinkPivot(ULONG taskId, ULONG commandId, ULONG pivotId, Packer* outPacker)
{
	ULONG result = FALSE;
	PivotData* pivotData = NULL;
	for (int i = 0; i < this->pivots.size(); i++) {
		pivotData = &(this->pivots[i]);
		if (pivotData->Id == pivotId) {
			if (pivotData->Type == PIVOT_TYPE_TCP) {
				shutdown(pivotData->Socket, SHUT_RDWR);
				close(pivotData->Socket);
			}
			result = pivotData->Type;
			this->pivots.remove(i);
			break;
		}
	}
	pivotData = NULL;

	outPacker->Pack32(taskId);
	outPacker->Pack32(commandId);
	outPacker->Pack32(pivotId);
	outPacker->Pack8(result);
}

void Pivotter::WritePivot(ULONG pivotId, BYTE* data, ULONG size)
{
	if (data == NULL || size == 0)
		return;

	PivotData* pivotData = NULL;
	for (int i = 0; i < this->pivots.size(); i++) {
		pivotData = &(this->pivots[i]);
		if (pivotData->Id == pivotId) {
			if (pivotData->Type == PIVOT_TYPE_TCP) {
				struct timeval timeout = { 0, 100 };
				fd_set  exceptfds;
				fd_set  writefds;

				FD_ZERO(&writefds);
				FD_SET(pivotData->Socket, &writefds);
				FD_ZERO(&exceptfds);
				FD_SET(pivotData->Socket, &exceptfds);
				select(pivotData->Socket + 1, 0, &writefds, &exceptfds, &timeout);
				if (FD_ISSET(pivotData->Socket, &exceptfds))
					break;
				if (FD_ISSET(pivotData->Socket, &writefds)) {
					if (send(pivotData->Socket, (const char*)&size, 4, MSG_NOSIGNAL) != -1 || errno != EWOULDBLOCK)
						send(pivotData->Socket, (const char*)data, size, MSG_NOSIGNAL);
				}
			}
			break;
		}
	}
	pivotData = NULL;
}

void Pivotter::ProcessPivots(Packer* packer)
{
	if ( !this->pivots.size() )
		return;

	PivotData* pivotData = NULL;
	for (int i = 0; i < this->pivots.size(); i++) {
		pivotData = &this->pivots[i];

		if (pivotData->Type == PIVOT_TYPE_TCP) {

			if ( CheckSocketState(pivotData->Socket, 2500) ) {
				LPVOID buffer = NULL;
				int    dataLength = 0;
				ULONG  readed = 0;
				int res = ioctl(pivotData->Socket, FIONREAD, &dataLength);
				if (res != -1 && dataLength >= 4) {
					dataLength = 0;
					readed = ReadFromSocket(pivotData->Socket, (char*)&dataLength, 4);
					if (readed == 4 && dataLength) {
						buffer = MemAllocLocal(dataLength);
						readed = ReadFromSocket(pivotData->Socket, (char*)buffer, dataLength);
						if (readed != (ULONG)-1) {
							packer->Pack32(0);
							packer->Pack32(COMMAND_PIVOT_EXEC);
							packer->Pack32(pivotData->Id);
							packer->PackBytes((BYTE*)buffer, readed);
						}
						if (buffer && dataLength)
							MemFreeLocal((LPVOID*)&buffer, dataLength);
					}
				}
			}
			else {
				shutdown(pivotData->Socket, SHUT_RDWR);
				close(pivotData->Socket);

				packer->Pack32(0);
				packer->Pack32(COMMAND_UNLINK);
				packer->Pack32(pivotData->Id);
				packer->Pack8(PIVOT_TYPE_DISCONNECT);

				this->pivots.remove(i);
				i--;
			}
		}
	}
	pivotData = NULL;
}
