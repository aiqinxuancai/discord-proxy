#include <WinSock2.h>
#include <ws2tcpip.h>
#include <Windows.h>
#include <detours.h>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>
#include "ws_hook.h"
#include "udp_hook.h"
#include "socket_manager.h"
#include "proxy_info.h"
#include "log_utils.h"

#pragma comment(lib, "ws2_32.lib")

// External references from dllmain.cpp
extern SocketManager g_socketManager;
extern ProxyInfo g_configProxy;
extern bool g_hasProxy;
extern std::atomic<bool> g_updaterProcess;

namespace {

constexpr ULONGLONG kWsSocksHandshakeTimeoutMs = 10000;
constexpr size_t kMaxPendingConnectHeaderBytes = 4096;

thread_local bool t_bypassWsHook = false;
std::atomic<bool> g_wsHooksInstalled{ false };

std::mutex g_wsStateMutex;
std::unordered_map<SOCKET, std::string> g_pendingFakeHttpResp;
std::unordered_map<SOCKET, std::string> g_pendingConnectHeader;
std::atomic<size_t> g_pendingFakeRespCount{ 0 };

// Original function pointers
static SOCKET(WSAAPI* pMySocket)(int af, int type, int protocol) = socket;
static SOCKET(WSAAPI* pMyWSASocketW)(int af, int type, int protocol, LPWSAPROTOCOL_INFOW lpProtocolInfo, GROUP g, DWORD dwFlags) = WSASocketW;
static int (WSAAPI* pMySend)(SOCKET s, const char* buf, int len, int flags) = send;
static int (WSAAPI* pMyRecv)(SOCKET s, char* buf, int len, int flags) = recv;
static int (WSAAPI* pMySelect)(int nfds, fd_set* readfds, fd_set* writefds, fd_set* exceptfds, const timeval* timeout) = select;

DWORD RemainingMs(ULONGLONG deadlineTick) {
	ULONGLONG now = ::GetTickCount64();
	if (now >= deadlineTick) return 0;
	ULONGLONG diff = deadlineTick - now;
	return (diff > 60000ULL) ? 60000u : static_cast<DWORD>(diff);
}

// Always wait on select() BEFORE calling send()/recv() so blocking sockets strictly obey deadlineTick (DP-F3).
bool RawSendAllWithDeadline(SOCKET sock, const char* data, size_t len, int flags, ULONGLONG deadlineTick, bool& outWroteAny) {
	size_t sentTotal = 0;
	while (sentTotal < len) {
		DWORD rem = RemainingMs(deadlineTick);
		if (rem == 0) {
			return false;
		}
		fd_set writeSet, errSet;
		FD_ZERO(&writeSet);
		FD_ZERO(&errSet);
		FD_SET(sock, &writeSet);
		FD_SET(sock, &errSet);
		timeval tv{ static_cast<long>(rem / 1000), static_cast<long>((rem % 1000) * 1000) };
		int sel = pMySelect(0, nullptr, &writeSet, &errSet, &tv);
		if (sel <= 0 || !FD_ISSET(sock, &writeSet)) {
			return false;
		}

		int n = pMySend(sock, data + sentTotal, static_cast<int>(len - sentTotal), flags);
		if (n > 0) {
			outWroteAny = true;
			sentTotal += static_cast<size_t>(n);
			continue;
		}
		int err = (n == 0) ? WSAECONNRESET : ::WSAGetLastError();
		if (err != WSAEWOULDBLOCK) {
			return false;
		}
	}
	return true;
}

bool RawRecvAllWithDeadline(SOCKET sock, char* buf, size_t len, ULONGLONG deadlineTick) {
	size_t recvdTotal = 0;
	while (recvdTotal < len) {
		DWORD rem = RemainingMs(deadlineTick);
		if (rem == 0) {
			return false;
		}
		fd_set readSet, errSet;
		FD_ZERO(&readSet);
		FD_ZERO(&errSet);
		FD_SET(sock, &readSet);
		FD_SET(sock, &errSet);
		timeval tv{ static_cast<long>(rem / 1000), static_cast<long>((rem % 1000) * 1000) };
		int sel = pMySelect(0, &readSet, nullptr, &errSet, &tv);
		if (sel <= 0 || !FD_ISSET(sock, &readSet)) {
			return false;
		}

		int n = pMyRecv(sock, buf + recvdTotal, static_cast<int>(len - recvdTotal), 0);
		if (n > 0) {
			recvdTotal += static_cast<size_t>(n);
			continue;
		}
		if (n == 0) {
			return false;
		}
		int err = ::WSAGetLastError();
		if (err != WSAEWOULDBLOCK) {
			return false;
		}
	}
	return true;
}

bool IsPeerConfiguredProxy(SOCKET sock) {
	if (!g_hasProxy || !g_configProxy.isSocks5) {
		return false;
	}
	sockaddr_storage peer{};
	int peerLen = sizeof(peer);
	if (::getpeername(sock, reinterpret_cast<sockaddr*>(&peer), &peerLen) != 0) {
		return false;
	}

	uint16_t expectedPortNet = htons(static_cast<uint16_t>(g_configProxy.port));
	if (peer.ss_family == AF_INET) {
		const auto* peerIn = reinterpret_cast<const sockaddr_in*>(&peer);
		if (peerIn->sin_port != expectedPortNet) {
			return false;
		}
		in_addr literalAddr{};
		if (::inet_pton(AF_INET, g_configProxy.host.c_str(), &literalAddr) == 1) {
			return peerIn->sin_addr.s_addr == literalAddr.s_addr;
		}
		addrinfo hints{};
		hints.ai_family = AF_INET;
		hints.ai_socktype = SOCK_STREAM;
		addrinfo* res = nullptr;
		bool matched = false;
		if (::getaddrinfo(g_configProxy.host.c_str(), nullptr, &hints, &res) == 0 && res != nullptr) {
			for (addrinfo* cur = res; cur != nullptr; cur = cur->ai_next) {
				if (cur->ai_family == AF_INET && cur->ai_addrlen >= sizeof(sockaddr_in)) {
					if (reinterpret_cast<const sockaddr_in*>(cur->ai_addr)->sin_addr.s_addr == peerIn->sin_addr.s_addr) {
						matched = true;
						break;
					}
				}
			}
			::freeaddrinfo(res);
		}
		return matched;
	}
	if (peer.ss_family == AF_INET6) {
		const auto* peerIn6 = reinterpret_cast<const sockaddr_in6*>(&peer);
		if (peerIn6->sin6_port != expectedPortNet) {
			return false;
		}
		if (IN6_IS_ADDR_V4MAPPED(&peerIn6->sin6_addr)) {
			in_addr literalAddr{};
			if (::inet_pton(AF_INET, g_configProxy.host.c_str(), &literalAddr) == 1) {
				return std::memcmp(peerIn6->sin6_addr.u.Byte + 12, &literalAddr.s_addr, 4) == 0;
			}
		}
	}
	return false;
}

bool StartsWithConnectPrefix(const std::string& data) {
	static const char kConnectPrefix[] = "CONNECT ";
	size_t n = (std::min)(data.size(), static_cast<size_t>(8));
	return n > 0 && std::memcmp(data.data(), kConnectPrefix, n) == 0;
}

// Strictly parse an anchored HTTP CONNECT request at offset 0:
// "CONNECT <host>:<port> HTTP/1.<0|1>\r\n...\r\n\r\n"
bool ParseAnchoredHttpConnect(const std::string& data, std::string& host, int& port, size_t& outHeaderEndOffset) {
	if (data.size() < 22 || std::memcmp(data.data(), "CONNECT ", 8) != 0) {
		return false;
	}

	size_t lineEnd = data.find("\r\n");
	size_t hdrEnd = data.find("\r\n\r\n");
	if (lineEnd == std::string::npos || hdrEnd == std::string::npos) {
		return false;
	}

	std::string requestLine = data.substr(8, lineEnd - 8);
	size_t sp = requestLine.find(' ');
	if (sp == std::string::npos) {
		return false;
	}
	std::string target = requestLine.substr(0, sp);
	std::string version = requestLine.substr(sp + 1);
	if (version != "HTTP/1.1" && version != "HTTP/1.0") {
		return false;
	}

	size_t colon = target.rfind(':');
	if (colon == std::string::npos || colon == 0 || colon + 1 >= target.size()) {
		return false;
	}
	std::string parsedHost = target.substr(0, colon);
	std::string portStr = target.substr(colon + 1);
	if (parsedHost.size() > 255 || portStr.size() > 5) {
		return false;
	}
	for (unsigned char c : parsedHost) {
		if (c <= 0x20 || c == 0x7F) {
			return false;
		}
	}
	uint32_t parsedPort = 0;
	for (char c : portStr) {
		if (c < '0' || c > '9') {
			return false;
		}
		parsedPort = parsedPort * 10u + static_cast<uint32_t>(c - '0');
	}
	if (parsedPort < 1u || parsedPort > 65535u) {
		return false;
	}

	host = std::move(parsedHost);
	port = static_cast<int>(parsedPort);
	outHeaderEndOffset = hdrEnd + 4;
	return true;
}

enum class SocksConvertResult {
	NotConnectRequest,
	ConvertedOk,
	FailedAfterWrite
};

SocksConvertResult ConvertHttpConnectToSocks5(SOCKET sock, const std::string& fullReq, int flags) {
	std::string host;
	int port = 0;
	size_t headerEndOffset = 0;
	if (!ParseAnchoredHttpConnect(fullReq, host, port, headerEndOffset)) {
		return SocksConvertResult::NotConnectRequest;
	}

	ULONGLONG deadlineTick = ::GetTickCount64() + kWsSocksHandshakeTimeoutMs;
	bool wroteAny = false;

	bool offerUserPass = g_configProxy.isAuth &&
		!g_configProxy.username.empty() && !g_configProxy.password.empty() &&
		g_configProxy.username.size() <= 255 && g_configProxy.password.size() <= 255;

	char handshake[4];
	size_t handshakeLen = 0;
	if (offerUserPass) {
		handshake[0] = 0x05;
		handshake[1] = 0x02;
		handshake[2] = 0x00;
		handshake[3] = 0x02;
		handshakeLen = 4;
	}
	else {
		handshake[0] = 0x05;
		handshake[1] = 0x01;
		handshake[2] = 0x00;
		handshakeLen = 3;
	}

	if (!RawSendAllWithDeadline(sock, handshake, handshakeLen, flags, deadlineTick, wroteAny)) {
		return wroteAny ? SocksConvertResult::FailedAfterWrite : SocksConvertResult::NotConnectRequest;
	}

	char response[2] = { 0 };
	if (!RawRecvAllWithDeadline(sock, response, 2, deadlineTick) || response[0] != 0x05) {
		return SocksConvertResult::FailedAfterWrite;
	}

	uint8_t chosenMethod = static_cast<uint8_t>(response[1]);
	if (chosenMethod == 0x00) {
		// No authentication required
	}
	else if (chosenMethod == 0x02 && offerUserPass) {
		const std::string& username = g_configProxy.username;
		const std::string& password = g_configProxy.password;

		std::vector<char> authRequest;
		authRequest.reserve(3 + username.size() + password.size());
		authRequest.push_back(0x01);
		authRequest.push_back(static_cast<char>(username.length()));
		authRequest.insert(authRequest.end(), username.begin(), username.end());
		authRequest.push_back(static_cast<char>(password.length()));
		authRequest.insert(authRequest.end(), password.begin(), password.end());

		if (!RawSendAllWithDeadline(sock, authRequest.data(), authRequest.size(), flags, deadlineTick, wroteAny)) {
			return SocksConvertResult::FailedAfterWrite;
		}

		char authResponse[2] = { 0 };
		if (!RawRecvAllWithDeadline(sock, authResponse, 2, deadlineTick) ||
			authResponse[0] != 0x01 || authResponse[1] != 0x00) {
			return SocksConvertResult::FailedAfterWrite;
		}
	}
	else {
		return SocksConvertResult::FailedAfterWrite;
	}

	// Send SOCKS5 CONNECT request
	std::vector<char> request;
	request.reserve(7 + host.size());
	request.push_back(0x05);
	request.push_back(0x01);
	request.push_back(0x00);
	request.push_back(0x03);
	request.push_back(static_cast<char>(host.length()));
	request.insert(request.end(), host.begin(), host.end());
	request.push_back(static_cast<char>((port >> 8) & 0xFF));
	request.push_back(static_cast<char>(port & 0xFF));

	if (!RawSendAllWithDeadline(sock, request.data(), request.size(), flags, deadlineTick, wroteAny)) {
		return SocksConvertResult::FailedAfterWrite;
	}

	// Consume exact variable-length RFC 1928 SOCKS5 CONNECT reply
	char replyHdr[4] = { 0 };
	if (!RawRecvAllWithDeadline(sock, replyHdr, 4, deadlineTick) ||
		replyHdr[0] != 0x05 || replyHdr[1] != 0x00 || replyHdr[2] != 0x00) {
		return SocksConvertResult::FailedAfterWrite;
	}

	uint8_t atyp = static_cast<uint8_t>(replyHdr[3]);
	size_t remainBytes = 0;
	if (atyp == 0x01) {
		remainBytes = 6;
	}
	else if (atyp == 0x04) {
		remainBytes = 18;
	}
	else if (atyp == 0x03) {
		unsigned char domLen = 0;
		if (!RawRecvAllWithDeadline(sock, reinterpret_cast<char*>(&domLen), 1, deadlineTick)) {
			return SocksConvertResult::FailedAfterWrite;
		}
		remainBytes = static_cast<size_t>(domLen) + 2;
	}
	else {
		return SocksConvertResult::FailedAfterWrite;
	}

	std::vector<char> discard(remainBytes);
	if (!RawRecvAllWithDeadline(sock, discard.data(), discard.size(), deadlineTick)) {
		return SocksConvertResult::FailedAfterWrite;
	}

	// Forward any pipelined payload bytes that arrived immediately after \r\n\r\n
	if (headerEndOffset < fullReq.size()) {
		if (!RawSendAllWithDeadline(sock, fullReq.data() + headerEndOffset, fullReq.size() - headerEndOffset,
									flags, deadlineTick, wroteAny)) {
			return SocksConvertResult::FailedAfterWrite;
		}
	}

	{
		std::lock_guard<std::mutex> lock(g_wsStateMutex);
		g_pendingFakeHttpResp[sock] = "HTTP/1.1 200 Connection Established\r\n\r\n";
		g_pendingFakeRespCount.store(g_pendingFakeHttpResp.size(), std::memory_order_release);
	}
	return SocksConvertResult::ConvertedOk;
}

SOCKET WSAAPI MySocket(int af, int type, int protocol) {
	SOCKET sock = pMySocket(af, type, protocol);
	if (sock != INVALID_SOCKET && type == SOCK_DGRAM) {
		NotifyUdpSocketCreated(sock);
	}
	if (!t_bypassWsHook && g_updaterProcess.load(std::memory_order_acquire) && sock != INVALID_SOCKET) {
		g_socketManager.Add(sock, type, protocol);
	}
	return sock;
}

SOCKET WSAAPI MyWSASocketW(int af, int type, int protocol,
	LPWSAPROTOCOL_INFOW lpProtocolInfo, GROUP g, DWORD dwFlags) {
	SOCKET sock = pMyWSASocketW(af, type, protocol, lpProtocolInfo, g, dwFlags);
	if (sock != INVALID_SOCKET && type == SOCK_DGRAM) {
		NotifyUdpSocketCreated(sock);
	}
	if (!t_bypassWsHook && g_updaterProcess.load(std::memory_order_acquire) && sock != INVALID_SOCKET) {
		g_socketManager.Add(sock, type, protocol);
	}
	return sock;
}

int WSAAPI MySend(SOCKET s, const char* buf, int len, int flags) {
	if (!t_bypassWsHook && g_updaterProcess.load(std::memory_order_acquire) &&
		g_hasProxy && g_configProxy.isSocks5 && buf != nullptr && len > 0) {

		// 1. Check if we are already accumulating a split HTTP CONNECT header on this socket (DP-F4)
		bool hadBuffered = false;
		std::string acc;
		{
			std::lock_guard<std::mutex> lock(g_wsStateMutex);
			auto it = g_pendingConnectHeader.find(s);
			if (it != g_pendingConnectHeader.end()) {
				hadBuffered = true;
				acc = std::move(it->second);
				g_pendingConnectHeader.erase(it);
			}
		}

		bool candidate = false;
		if (hadBuffered) {
			candidate = true;
		}
		else {
			SocketManagerItem item;
			if (g_socketManager.IsFirstSend(s, item) && item.isTcp && IsPeerConfiguredProxy(s)) {
				candidate = true;
			}
		}

		if (candidate) {
			if (acc.size() + static_cast<size_t>(len) <= kMaxPendingConnectHeaderBytes) {
				acc.append(buf, static_cast<size_t>(len));
				if (StartsWithConnectPrefix(acc)) {
					if (acc.find("\r\n\r\n") == std::string::npos) {
						// Incomplete CONNECT header across multiple send() calls: buffer until terminator
						std::lock_guard<std::mutex> lock(g_wsStateMutex);
						g_pendingConnectHeader[s] = std::move(acc);
						return len;
					}

					SocksConvertResult conv = ConvertHttpConnectToSocks5(s, acc, flags);
					if (conv == SocksConvertResult::ConvertedOk) {
						return len;
					}
					if (conv == SocksConvertResult::FailedAfterWrite) {
						::WSASetLastError(WSAECONNABORTED);
						return SOCKET_ERROR;
					}
				}
			}

			// Not a valid CONNECT request: if we previously buffered bytes, flush them intact
			if (hadBuffered) {
				bool ignored = false;
				ULONGLONG dl = ::GetTickCount64() + kWsSocksHandshakeTimeoutMs;
				if (!RawSendAllWithDeadline(s, acc.data(), acc.size(), flags, dl, ignored)) {
					::WSASetLastError(WSAECONNABORTED);
					return SOCKET_ERROR;
				}
				return len;
			}
		}
	}

	return pMySend(s, buf, len, flags);
}

int WSAAPI MyRecv(SOCKET s, char* buf, int len, int flags) {
	if (!t_bypassWsHook && g_updaterProcess.load(std::memory_order_acquire) && buf != nullptr && len > 0) {
		std::lock_guard<std::mutex> lock(g_wsStateMutex);
		auto it = g_pendingFakeHttpResp.find(s);
		if (it != g_pendingFakeHttpResp.end() && !it->second.empty()) {
			size_t copyLen = (std::min)(static_cast<size_t>(len), it->second.size());
			std::memcpy(buf, it->second.data(), copyLen);
			if ((flags & MSG_PEEK) == 0) {
				it->second.erase(0, copyLen);
				if (it->second.empty()) {
					g_pendingFakeHttpResp.erase(it);
					g_pendingFakeRespCount.store(g_pendingFakeHttpResp.size(), std::memory_order_release);
				}
			}
			return static_cast<int>(copyLen);
		}
	}

	return pMyRecv(s, buf, len, flags);
}

// Ensure readiness-driven callers using select() immediately see synthetic HTTP responses as readable (DP-F5).
int WSAAPI MySelect(int nfds, fd_set* readfds, fd_set* writefds, fd_set* exceptfds, const timeval* timeout) {
	if (!t_bypassWsHook && readfds != nullptr && readfds->fd_count > 0 &&
		g_pendingFakeRespCount.load(std::memory_order_acquire) > 0) {

		std::vector<SOCKET> readySynthetic;
		{
			std::lock_guard<std::mutex> lock(g_wsStateMutex);
			for (u_int i = 0; i < readfds->fd_count; ++i) {
				SOCKET s = readfds->fd_array[i];
				auto it = g_pendingFakeHttpResp.find(s);
				if (it != g_pendingFakeHttpResp.end() && !it->second.empty()) {
					readySynthetic.push_back(s);
				}
			}
		}

		if (!readySynthetic.empty()) {
			// Poll remaining sockets non-blockingly (0ms) so already-ready descriptors aren't dropped
			fd_set origRead = *readfds;
			for (SOCKET s : readySynthetic) {
				FD_CLR(s, &origRead);
			}
			timeval zeroTv{ 0, 0 };
			int nativeReady = 0;
			if (origRead.fd_count > 0 || (writefds != nullptr && writefds->fd_count > 0) ||
				(exceptfds != nullptr && exceptfds->fd_count > 0)) {
				nativeReady = pMySelect(nfds, origRead.fd_count > 0 ? &origRead : nullptr, writefds, exceptfds, &zeroTv);
				if (nativeReady < 0) {
					nativeReady = 0;
					FD_ZERO(&origRead);
					if (writefds) FD_ZERO(writefds);
					if (exceptfds) FD_ZERO(exceptfds);
				}
			}
			else {
				if (writefds) FD_ZERO(writefds);
				if (exceptfds) FD_ZERO(exceptfds);
			}

			*readfds = origRead;
			for (SOCKET s : readySynthetic) {
				FD_SET(s, readfds);
			}
			return nativeReady + static_cast<int>(readySynthetic.size());
		}
	}

	return pMySelect(nfds, readfds, writefds, exceptfds, timeout);
}

} // namespace

ScopedWsHookBypass::ScopedWsHookBypass() : prev(t_bypassWsHook) {
	t_bypassWsHook = true;
}

ScopedWsHookBypass::~ScopedWsHookBypass() {
	t_bypassWsHook = prev;
}

void NotifyWsSocketClosed(SOCKET s) {
	std::lock_guard<std::mutex> lock(g_wsStateMutex);
	g_pendingConnectHeader.erase(s);
	g_pendingFakeHttpResp.erase(s);
	g_pendingFakeRespCount.store(g_pendingFakeHttpResp.size(), std::memory_order_release);
}

BOOL APIENTRY InstallWsHook() {
	std::lock_guard<std::mutex> lock(GetDetoursTransactionMutex());
	if (g_wsHooksInstalled.load(std::memory_order_acquire)) {
		return TRUE;
	}

	LONG err = DetourTransactionBegin();
	if (err != NO_ERROR) {
		LogError("[WS] DetourTransactionBegin failed: %ld", err);
		return FALSE;
	}
	DetourUpdateThread(GetCurrentThread());

	bool attachOk =
		(DetourAttach(reinterpret_cast<void**>(&pMySocket), MySocket) == NO_ERROR) &&
		(DetourAttach(reinterpret_cast<void**>(&pMyWSASocketW), MyWSASocketW) == NO_ERROR) &&
		(DetourAttach(reinterpret_cast<void**>(&pMySend), MySend) == NO_ERROR) &&
		(DetourAttach(reinterpret_cast<void**>(&pMyRecv), MyRecv) == NO_ERROR) &&
		(DetourAttach(reinterpret_cast<void**>(&pMySelect), MySelect) == NO_ERROR);

	if (!attachOk) {
		DetourTransactionAbort();
		LogError("[WS] DetourAttach failed");
		return FALSE;
	}

	LONG ret = DetourTransactionCommit();
	if (ret == NO_ERROR) {
		g_wsHooksInstalled.store(true, std::memory_order_release);
		PinProxyModuleForProcessLifetime();
		return TRUE;
	}

	LogError("[WS] DetourTransactionCommit failed: %ld", ret);
	return FALSE;
}

void UninstallWsHook() {
	std::lock_guard<std::mutex> lock(GetDetoursTransactionMutex());
	if (!g_wsHooksInstalled.exchange(false, std::memory_order_acq_rel)) {
		return;
	}

	if (DetourTransactionBegin() != NO_ERROR) {
		return;
	}
	DetourUpdateThread(GetCurrentThread());
	DetourDetach(reinterpret_cast<void**>(&pMySocket), MySocket);
	DetourDetach(reinterpret_cast<void**>(&pMyWSASocketW), MyWSASocketW);
	DetourDetach(reinterpret_cast<void**>(&pMySend), MySend);
	DetourDetach(reinterpret_cast<void**>(&pMyRecv), MyRecv);
	DetourDetach(reinterpret_cast<void**>(&pMySelect), MySelect);
	DetourTransactionCommit();

	std::lock_guard<std::mutex> lock2(g_wsStateMutex);
	g_pendingConnectHeader.clear();
	g_pendingFakeHttpResp.clear();
	g_pendingFakeRespCount.store(0, std::memory_order_release);
}
