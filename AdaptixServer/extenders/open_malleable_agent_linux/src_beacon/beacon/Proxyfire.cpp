#include "Proxyfire.h"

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

static int SetNonBlocking(int sock)
{
	int flags = fcntl(sock, F_GETFL, 0);
	if (flags == -1) return -1;
	return fcntl(sock, F_SETFL, flags | O_NONBLOCK);
}

static int SetBlocking(int sock)
{
	int flags = fcntl(sock, F_GETFL, 0);
	if (flags == -1) return -1;
	return fcntl(sock, F_SETFL, flags & ~O_NONBLOCK);
}

void* Proxyfire::operator new(size_t sz)
{
	void* p = MemAllocLocal(sz);
	return p;
}

void Proxyfire::operator delete(void* p) noexcept
{
	MemFreeLocal(&p, sizeof(Proxyfire));
}

void PackProxyStatus(Packer* packer, ULONG channelId, ULONG commandId, ULONG type, ULONG result)
{
	packer->Pack32(channelId);
	packer->Pack32(commandId);
	packer->Pack32(type);
	packer->Pack32(result);
}

void PackProxyControl(Packer* packer, ULONG channelId, ULONG commandId)
{
	packer->Pack32(channelId);
	packer->Pack32(commandId);
}

void PackProxyData(Packer* packer, ULONG channelId, BYTE* data, ULONG dataSize )
{
	packer->Pack32(channelId);
	packer->Pack32(COMMAND_TUNNEL_WRITE_TCP);
	packer->PackBytes(data, dataSize);
}

void Proxyfire::AddProxyData(ULONG channelId, ULONG type, int sock, ULONG waitTime, ULONG mode, ULONG address, WORD port, ULONG state)
{
	TunnelData tunnelData = { 0 };
	tunnelData.channelID = channelId;
	tunnelData.type            = type;
	tunnelData.sock            = sock;
	tunnelData.waitTime        = waitTime;
	tunnelData.mode            = mode;
	tunnelData.state           = state;
	tunnelData.i_address       = address;
	tunnelData.port            = port;
	tunnelData.startTick       = GetTickCountMs();
	tunnelData.writeBuffer     = NULL;
	tunnelData.writeBufferSize = 0;
	tunnelData.paused          = FALSE;
	tunnelData.server_paused   = FALSE;
	this->tunnels.push_back(tunnelData);
}

//////////

static int listenSocket(u_short port, int stream)
{
	int sock = socket(AF_INET, SOCK_STREAM, 0);
	if (sock == -1)
		return -1;

	struct sockaddr_in saddr = { 0 };
	saddr.sin_family = AF_INET;
	saddr.sin_port = _htons(port);

	int optval = 1;
	setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval));

	int result = SetNonBlocking(sock);
	if (result != -1) {

		result = bind(sock, (struct sockaddr*)&saddr, sizeof(struct sockaddr_in));
		if (result != -1) {

			result = listen(sock, stream);
			if (result != -1) {
				return sock;
			}
		}
	}
	close(sock);
	return -1;
}

void Proxyfire::ConnectMessageTCP(ULONG channelId, ULONG type, CHAR* address, WORD port, Packer* outPacker)
{
	int sock = socket(AF_INET, SOCK_STREAM, 0);
	if (sock != -1) {
		struct hostent* host = gethostbyname(address);
		if (host) {
			struct sockaddr_in socketAddress = { 0 };
			memcpy(&socketAddress.sin_addr, *(const void**)host->h_addr_list, host->h_length);
			socketAddress.sin_family = AF_INET;
			socketAddress.sin_port = _htons(port);

			struct timeval timeout;
			timeout.tv_sec = 0;
			timeout.tv_usec = 100000;
			setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
			setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (char*)&timeout, sizeof(timeout));

			SetNonBlocking(sock);

			int result = connect(sock, (struct sockaddr*)&socketAddress, sizeof(socketAddress));
			if (result == 0) {
				this->AddProxyData(channelId, type, sock, 30000, TUNNEL_MODE_SEND_TCP, 0, 0, TUNNEL_STATE_CONNECT);
				return;
			}

			int connectError = errno;
			if (connectError != EINPROGRESS) {
				close(sock);
				PackProxyStatus(outPacker, channelId, COMMAND_TUNNEL_START_TCP, type, connectError);
				return;
			}

			fd_set writefds;
			FD_ZERO(&writefds);
			FD_SET(sock, &writefds);
			struct timeval tv = { 0, 100000 };

			int selectResult = select(sock + 1, NULL, &writefds, NULL, &tv);

			if (selectResult > 0 && FD_ISSET(sock, &writefds)) {
				int sockError = 0;
				socklen_t len = sizeof(sockError);
				getsockopt(sock, SOL_SOCKET, SO_ERROR, (char*)&sockError, &len);

				if (sockError == 0) {
					this->AddProxyData(channelId, type, sock, 30000, TUNNEL_MODE_SEND_TCP, 0, 0, TUNNEL_STATE_CONNECT);
					return;
				}
				else {
					close(sock);
					PackProxyStatus(outPacker, channelId, COMMAND_TUNNEL_START_TCP, type, sockError);
				}
			}
			else {
				close(sock);
				PackProxyStatus(outPacker, channelId, COMMAND_TUNNEL_START_TCP, type, ETIMEDOUT);
			}
		}
	}

	ULONG error = errno;

	close(sock);
	PackProxyStatus(outPacker, channelId, COMMAND_TUNNEL_START_TCP, type, error);
}

void Proxyfire::ConnectMessageUDP(ULONG channelId, CHAR* address, WORD port, Packer* outPacker)
{
	int sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (sock != -1) {
		struct hostent* host = gethostbyname(address);
		if (host) {
			ULONG addr = 0;
			memcpy(&addr, *(const void**)host->h_addr_list, 4);
			struct sockaddr_in socketAddress = { 0 };
			socketAddress.sin_family = AF_INET;
			if (bind(sock, (struct sockaddr*)&socketAddress, sizeof(socketAddress)) == 0) {
				if (SetNonBlocking(sock) != -1) {
					this->AddProxyData(channelId, 2, sock, 30000, TUNNEL_MODE_SEND_UDP, addr, port, TUNNEL_STATE_CONNECT);
					return;
				}
			}
		}
	}
	ULONG error = errno;

	close(sock);
	PackProxyStatus(outPacker, channelId, COMMAND_TUNNEL_START_TCP, 2, error);
}

void Proxyfire::ConnectWriteTCP(ULONG channelId, CHAR* data, ULONG dataSize, Packer* outPacker)
{
	if (data == NULL || dataSize == 0)
		return;

	TunnelData* tunnelData;
	for (int i = 0; i < tunnels.size(); i++) {
		tunnelData = &(this->tunnels[i]);

		if (tunnelData->channelID != channelId || tunnelData->state != TUNNEL_STATE_READY)
			continue;

		if (tunnelData->writeBuffer != NULL && tunnelData->writeBufferSize > 0) {

			if (tunnelData->writeBufferSize + dataSize > TUNNEL_BUFFER_HARD_CAP) {
				close(tunnelData->sock);
				tunnelData->state = TUNNEL_STATE_CLOSE;

				MemFreeLocal((LPVOID*) & tunnelData->writeBuffer, tunnelData->writeBufferSize);
				tunnelData->writeBuffer = NULL;
				tunnelData->writeBufferSize = 0;

				if (outPacker)
					PackProxyStatus(outPacker, channelId, COMMAND_TUNNEL_CLOSE, 0, ENOBUFS);
				return;
			}

			CHAR* newBuf = (CHAR*)MemReallocLocal(tunnelData->writeBuffer, tunnelData->writeBufferSize + dataSize);
			if (newBuf == NULL) {
				close(tunnelData->sock);
				tunnelData->state = TUNNEL_STATE_CLOSE;

				MemFreeLocal((LPVOID*) &tunnelData->writeBuffer, tunnelData->writeBufferSize);
				tunnelData->writeBuffer = NULL;
				tunnelData->writeBufferSize = 0;

				if (outPacker)
					PackProxyStatus(outPacker, channelId, COMMAND_TUNNEL_CLOSE, 0, ENOBUFS);
				return;
			}

			tunnelData->writeBuffer = newBuf;
			memcpy(tunnelData->writeBuffer + tunnelData->writeBufferSize, data, dataSize);
			tunnelData->writeBufferSize += dataSize;

			if (outPacker && tunnelData->writeBufferSize > TUNNEL_BUFFER_HIGH_WATERMARK && !tunnelData->paused) {
				tunnelData->paused = TRUE;
				PackProxyControl(outPacker, channelId, COMMAND_TUNNEL_PAUSE);
			}
			return;
		}

		int sent = send(tunnelData->sock, data, (int)dataSize, MSG_NOSIGNAL);
		if (sent == -1) {
			int err = errno;
			if (err == EWOULDBLOCK || err == EAGAIN) {
				sent = 0;
			}
			else {
				close(tunnelData->sock);
				tunnelData->state = TUNNEL_STATE_CLOSE;

				if (outPacker)
					PackProxyStatus(outPacker, channelId, COMMAND_TUNNEL_CLOSE, 0, err);
				return;
			}
		}

		if (sent < (int)dataSize) {
			ULONG remain = dataSize - (ULONG)sent;

			if (remain > TUNNEL_BUFFER_HARD_CAP) {
				close(tunnelData->sock);
				tunnelData->state = TUNNEL_STATE_CLOSE;

				if (outPacker)
					PackProxyStatus(outPacker, channelId, COMMAND_TUNNEL_CLOSE, 0, ENOBUFS);
				return;
			}

			tunnelData->writeBuffer = (CHAR*)MemAllocLocal(remain);
			if (tunnelData->writeBuffer == NULL) {
				close(tunnelData->sock);
				tunnelData->state = TUNNEL_STATE_CLOSE;

				if (outPacker)
					PackProxyStatus(outPacker, channelId, COMMAND_TUNNEL_CLOSE, 0, ENOBUFS);
				return;
			}

			memcpy(tunnelData->writeBuffer, data + sent, remain);
			tunnelData->writeBufferSize = remain;

			if (outPacker && tunnelData->writeBufferSize > TUNNEL_BUFFER_HIGH_WATERMARK && !tunnelData->paused) {
				tunnelData->paused = TRUE;
				PackProxyControl(outPacker, channelId, COMMAND_TUNNEL_PAUSE);
			}
		}
		return;
	}
	tunnelData = NULL;
}

void Proxyfire::ConnectWriteUDP(ULONG channelId, CHAR* data, ULONG dataSize)
{
	TunnelData* tunnelData;
	for (int i = 0; i < tunnels.size(); i++) {
		tunnelData = &(this->tunnels[i]);
		if ( tunnelData->channelID == channelId && tunnelData->state == TUNNEL_STATE_READY ) {
			DWORD finishTick = GetTickCountMs() + 30000;
			struct timeval timeout = { 0, 100 };
			fd_set exceptfds;
			fd_set writefds;
			while (GetTickCountMs() < finishTick) {
				FD_ZERO(&writefds);
				FD_SET(tunnelData->sock, &writefds);
				FD_ZERO(&exceptfds);
				FD_SET(tunnelData->sock, &exceptfds);
				select(tunnelData->sock + 1, 0, &writefds, &exceptfds, &timeout);
				if (FD_ISSET(tunnelData->sock, &exceptfds))
					break;
				if (FD_ISSET(tunnelData->sock, &writefds)) {
					struct sockaddr_in addr_to;
					addr_to.sin_family = AF_INET;
					addr_to.sin_port = _htons(tunnelData->port);
					addr_to.sin_addr.s_addr = tunnelData->i_address;

					sendto(tunnelData->sock, data, dataSize, MSG_NOSIGNAL, (const struct sockaddr*)&addr_to, sizeof(struct sockaddr_in));
				}
			}
			break;
		}
	}
	tunnelData = NULL;
}

void Proxyfire::ConnectPause(ULONG channelId)
{
	for (int i = 0; i < tunnels.size(); i++) {
		TunnelData* t = &(tunnels[i]);
		if (t->channelID == channelId) {
			t->server_paused = TRUE;
			return;
		}
	}
}

void Proxyfire::ConnectResume(ULONG channelId)
{
	for (int i = 0; i < tunnels.size(); i++) {
		TunnelData* t = &(tunnels[i]);
		if (t->channelID == channelId) {
			t->server_paused = FALSE;
			return;
		}
	}
}

void Proxyfire::ConnectClose(ULONG channelId)
{
	TunnelData* tunnelData;
	for (int i = 0; i < tunnels.size(); i++) {
		tunnelData = &(this->tunnels[i]);
		if (tunnelData->channelID == channelId && tunnelData->state != TUNNEL_STATE_CLOSE) {
			tunnelData->state = TUNNEL_STATE_CLOSE;
			break;
		}
	}
	tunnelData = NULL;
}

void Proxyfire::ConnectMessageReverse(ULONG tunnelId, WORD port, Packer* outPacker)
{
	for (int i = 0; i < tunnels.size(); i++) {
		TunnelData tunnelData = this->tunnels[i];
		if (tunnelData.mode == TUNNEL_MODE_REVERSE_TCP && tunnelData.port == port && tunnelData.state != TUNNEL_STATE_CLOSE) {
			PackProxyStatus(outPacker, tunnelId, COMMAND_TUNNEL_REVERSE, tunnelData.type, TUNNEL_CREATE_ERROR);
			return;
		}
	}

	int sock = listenSocket(port, 10);
	if (sock == -1) {
		PackProxyStatus(outPacker,tunnelId, COMMAND_TUNNEL_REVERSE, 5, TUNNEL_CREATE_ERROR);
		return;
	}

	this->AddProxyData(tunnelId, 5, sock, 0, TUNNEL_MODE_REVERSE_TCP, 0, port, TUNNEL_STATE_CONNECT);

	PackProxyStatus(outPacker, tunnelId, COMMAND_TUNNEL_REVERSE, 5, TUNNEL_STATE_CONNECT);
}

///////////////////

void Proxyfire::CheckProxy(Packer* packer)
{
	TunnelData* tunnelData;
	struct timeval timeout = { 0, 100 };
	for (int i = 0; i < this->tunnels.size(); i++) {
		tunnelData = &(this->tunnels[i]);
		if (tunnelData->state == TUNNEL_STATE_CONNECT) {
			ULONG channelId = tunnelData->channelID;

			fd_set readfds;
			FD_ZERO(&readfds);
			FD_SET(tunnelData->sock, &readfds);
			fd_set exceptfds;
			FD_ZERO(&exceptfds);
			FD_SET(tunnelData->sock, &exceptfds);
			fd_set writefds;
			FD_ZERO(&writefds);
			FD_SET(tunnelData->sock, &writefds);
			select(tunnelData->sock + 1, &readfds, &writefds, &exceptfds, &timeout);

			if ( tunnelData->mode == TUNNEL_MODE_REVERSE_TCP ) {

				if (FD_ISSET(tunnelData->sock, &readfds)) {
					int sock = accept(tunnelData->sock, 0, 0);
					if (SetNonBlocking(sock) == -1) {
						close(sock);
						continue;
					}

					ULONG cid = GenerateRandom32();

					packer->Pack32(tunnelData->channelID); // tunnel ID
					packer->Pack32(COMMAND_TUNNEL_ACCEPT);
					packer->Pack32(cid);

					this->AddProxyData(cid, 5, sock, 180000, TUNNEL_MODE_SEND_TCP, 0, 0, TUNNEL_STATE_READY);
				}
			}
			else {
				if (tunnelData->mode == TUNNEL_MODE_SEND_UDP) {
					if (FD_ISSET(tunnelData->sock, &exceptfds)) {
						tunnelData->state = TUNNEL_STATE_CLOSE;
						PackProxyStatus(packer, tunnelData->channelID, COMMAND_TUNNEL_START_TCP, tunnelData->type, TUNNEL_CREATE_ERROR);
						continue;
					}
					if (FD_ISSET(tunnelData->sock, &writefds)) {
						tunnelData->state = TUNNEL_STATE_READY;
						PackProxyStatus(packer, tunnelData->channelID, COMMAND_TUNNEL_START_TCP, tunnelData->type, TUNNEL_CREATE_SUCCESS);
						continue;
					}
				}
				else {
					if (tunnelData->mode == TUNNEL_MODE_SEND_TCP) {
						if (FD_ISSET(tunnelData->sock, &exceptfds)) {
							tunnelData->state = TUNNEL_STATE_CLOSE;
							PackProxyStatus(packer, tunnelData->channelID, COMMAND_TUNNEL_START_TCP, tunnelData->type, TUNNEL_CREATE_ERROR);
							continue;
						}
						if (FD_ISSET(tunnelData->sock, &writefds)) {
							tunnelData->state = TUNNEL_STATE_READY;
							PackProxyStatus(packer, tunnelData->channelID, COMMAND_TUNNEL_START_TCP, tunnelData->type, TUNNEL_CREATE_SUCCESS);
							continue;
						}
						if (FD_ISSET(tunnelData->sock, &readfds)) {
							int listenSock = tunnelData->sock;
							int tmp_sock_2 = accept(listenSock, 0, 0);
							if (tmp_sock_2 == -1) {
								tunnelData->state = TUNNEL_STATE_CLOSE;
								PackProxyStatus(packer, tunnelData->channelID, COMMAND_TUNNEL_START_TCP, tunnelData->type, TUNNEL_CREATE_ERROR);
							}
							else {
								tunnelData->sock = tmp_sock_2;
								tunnelData->state = TUNNEL_STATE_READY;
								PackProxyStatus(packer, tunnelData->channelID, COMMAND_TUNNEL_START_TCP, tunnelData->type, TUNNEL_CREATE_SUCCESS);
							}
							close(listenSock);
							continue;
						}
					}
				}
				if (GetTickCountMs() - tunnelData->startTick > tunnelData->waitTime) {
					tunnelData->state = TUNNEL_STATE_CLOSE;
					PackProxyStatus(packer, tunnelData->channelID, COMMAND_TUNNEL_START_TCP, tunnelData->type, TUNNEL_CREATE_ERROR);
				}
			}
		}
	}
	tunnelData = NULL;
}

ULONG Proxyfire::RecvProxy(Packer* packer)
{
	ULONG count = 0;
	LPVOID buffer = MemAllocLocal(0x10000);
	TunnelData* tunnelData;
	for (int i = 0; i < this->tunnels.size(); i++) {

		if (packer->datasize() > 0x400000)
			break;

		tunnelData = &(this->tunnels[i]);
		if (tunnelData->state == TUNNEL_STATE_READY) {

			if (tunnelData->server_paused)
				continue;

			if (tunnelData->writeBufferSize > TUNNEL_BUFFER_HIGH_WATERMARK)
				continue;

			if (tunnelData->mode == TUNNEL_MODE_SEND_UDP) {

				LPVOID udpbuf = MemAllocLocal(0xFFFFC);
				struct sockaddr_in clientAddr = { 0 };
				socklen_t clientAddrLen = sizeof(struct sockaddr_in);

				int readed = recvfrom(tunnelData->sock, (CHAR*) udpbuf, 0xFFFFC, 0, (struct sockaddr*)&clientAddr, &clientAddrLen);
				if (readed == -1) {
					if (errno != EWOULDBLOCK && errno != EAGAIN) {
						tunnelData->state = TUNNEL_STATE_CLOSE;
						PackProxyStatus(packer, tunnelData->channelID, COMMAND_TUNNEL_START_TCP, tunnelData->type, TUNNEL_CREATE_ERROR);
 				   }
				}
				else if (readed) {
					PackProxyData(packer, tunnelData->channelID, (PBYTE)udpbuf, readed);
					++count;
				}
				MemFreeLocal(&udpbuf, 0xFFFFC);
			}
			else {
				int max_reads = 16;
				while (max_reads-- > 0) {
					int readed = recv(tunnelData->sock, (char*)buffer, 0x10000, 0);

					if (readed > 0) {
						PackProxyData(packer, tunnelData->channelID, (PBYTE)buffer, readed);
						++count;
					}
					else if (readed == 0) {
						tunnelData->state = TUNNEL_STATE_CLOSE;
						PackProxyStatus(packer, tunnelData->channelID, COMMAND_TUNNEL_START_TCP, tunnelData->type, TUNNEL_CREATE_ERROR);
						break;
					}
					else if (readed == -1) {
						int err = errno;
						if (err != EWOULDBLOCK && err != EAGAIN) {
							tunnelData->state = TUNNEL_STATE_CLOSE;
							PackProxyStatus(packer, tunnelData->channelID, COMMAND_TUNNEL_START_TCP, tunnelData->type, TUNNEL_CREATE_ERROR);
						}
						break;
					}
					else {
						char peekBuf[1];
						int peekResult = recv(tunnelData->sock, peekBuf, 1, MSG_PEEK);
						if (peekResult == 0) {
							tunnelData->state = TUNNEL_STATE_CLOSE;
							PackProxyStatus(packer, tunnelData->channelID, COMMAND_TUNNEL_START_TCP, tunnelData->type, TUNNEL_CREATE_ERROR);
						}
					}
				}
			}
		}
	}
	MemFreeLocal(&buffer, 0x10000);
	tunnelData = NULL;
	return count;
}

void Proxyfire::FlushProxy(Packer* packer)
{
	TunnelData* tunnelData;

	struct timeval timeout;
	timeout.tv_sec = 0;
	timeout.tv_usec = 0;

	for (int i = 0; i < this->tunnels.size(); i++) {
		tunnelData = &(this->tunnels[i]);

		if (tunnelData->state != TUNNEL_STATE_READY)
			continue;

		if (tunnelData->writeBuffer == NULL || tunnelData->writeBufferSize == 0)
			continue;

		fd_set writefds;
		FD_ZERO(&writefds);
		FD_SET(tunnelData->sock, &writefds);

		int sel = select(tunnelData->sock + 1, NULL, &writefds, NULL, &timeout);
		if (sel <= 0 || !FD_ISSET(tunnelData->sock, &writefds))
			continue;

		int sent = send(tunnelData->sock, tunnelData->writeBuffer, (int)tunnelData->writeBufferSize, MSG_NOSIGNAL);
		if (sent > 0) {
			if ((ULONG)sent >= tunnelData->writeBufferSize) {
				MemFreeLocal((LPVOID*) &tunnelData->writeBuffer, tunnelData->writeBufferSize);
				tunnelData->writeBuffer = NULL;
				tunnelData->writeBufferSize = 0;
				if (packer && tunnelData->paused) {
					tunnelData->paused = FALSE;
					PackProxyControl(packer, tunnelData->channelID, COMMAND_TUNNEL_RESUME);
				}
			}
			else {
				ULONG remain = tunnelData->writeBufferSize - (ULONG)sent;

				CHAR* newBuf = (CHAR*)MemAllocLocal(remain);
				if (newBuf == NULL) {
					MemFreeLocal((LPVOID*) &tunnelData->writeBuffer, tunnelData->writeBufferSize);
					tunnelData->writeBuffer = NULL;
					tunnelData->writeBufferSize = 0;

					close(tunnelData->sock);
					tunnelData->state = TUNNEL_STATE_CLOSE;

					if (packer)
						PackProxyStatus(packer, tunnelData->channelID, COMMAND_TUNNEL_CLOSE, 0, ENOBUFS);
					continue;
				}

				memcpy(newBuf, tunnelData->writeBuffer + sent, remain);
				MemFreeLocal((LPVOID*) &tunnelData->writeBuffer, tunnelData->writeBufferSize);

				tunnelData->writeBuffer = newBuf;
				tunnelData->writeBufferSize = remain;
				if (packer && tunnelData->paused && tunnelData->writeBufferSize < TUNNEL_BUFFER_LOW_WATERMARK) {
					tunnelData->paused = FALSE;
					PackProxyControl(packer, tunnelData->channelID, COMMAND_TUNNEL_RESUME);
				}
			}
		}
		else if (sent == -1) {
			int err = errno;
			if (err != EWOULDBLOCK && err != EAGAIN) {
				if (tunnelData->writeBuffer) {
					MemFreeLocal((LPVOID*) &tunnelData->writeBuffer, tunnelData->writeBufferSize);
					tunnelData->writeBuffer = NULL;
					tunnelData->writeBufferSize = 0;
				}

				close(tunnelData->sock);
				tunnelData->state = TUNNEL_STATE_CLOSE;

				if (packer)
					PackProxyStatus(packer, tunnelData->channelID, COMMAND_TUNNEL_CLOSE, 0, err);
			}
		}
	}

	tunnelData = NULL;
}

void Proxyfire::CloseProxy()
{
	TunnelData* tunnelData;
	for (int i = 0; i < this->tunnels.size(); i++) {
		tunnelData = &(this->tunnels[i]);
		if (tunnelData->state == TUNNEL_STATE_CLOSE) {

			if (tunnelData->closeTimer == 0) {
				tunnelData->closeTimer = GetTickCountMs();
				continue;
			}

			if (tunnelData->closeTimer + 1000 < GetTickCountMs()) {
				if (tunnelData->mode == TUNNEL_MODE_SEND_TCP || tunnelData->mode == TUNNEL_MODE_SEND_UDP)
					shutdown(tunnelData->sock, SHUT_RDWR);

				if (close(tunnelData->sock) && tunnelData->mode == TUNNEL_MODE_REVERSE_TCP)
					continue;

				if (tunnelData->writeBuffer) {
					MemFreeLocal((LPVOID*) &tunnelData->writeBuffer, tunnelData->writeBufferSize);
					tunnelData->writeBuffer = NULL;
					tunnelData->writeBufferSize = 0;
				}

				this->tunnels.remove(i);
				--i;
			}
		}
	}
	tunnelData = NULL;
}

void Proxyfire::ProcessTunnels(Packer* packer)
{
	if (!this->tunnels.size())
		return;

	this->CheckProxy(packer);
	this->FlushProxy(packer);

	ULONG finishTick = GetTickCountMs() + 2500;
	while ( this->RecvProxy(packer) && GetTickCountMs() < finishTick );

	this->CloseProxy();
}
