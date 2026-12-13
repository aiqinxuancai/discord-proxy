#include <WinSock2.h>
#include <ws2tcpip.h>
#include <Windows.h>
#include <detours.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "udp_hook.h"
#include "udp_dpi.h"
#include "ws_hook.h"
#include "proxy_info.h"
#include "encoding_utils.h"
#include "log_utils.h"

#pragma comment(lib, "ws2_32.lib")

extern ProxyInfo g_configProxy;
extern bool g_hasProxy;
extern std::atomic<bool> g_voiceProcess;

namespace {

// ============================================================================
// NTSTATUS & Winsock Constants
// ============================================================================
constexpr ULONG_PTR kStatusSuccess = 0x00000000u;
constexpr ULONG_PTR kStatusPending = 0x00000103u;
constexpr ULONG_PTR kStatusBufferOverflow = 0x80000005u;
constexpr ULONG_PTR kStatusBufferTooSmall = 0xC0000023u;
constexpr ULONG_PTR kStatusCancelled = 0xC0000120u;

constexpr size_t kSocks5Ipv4HeaderLen = 10;
constexpr size_t kMaxIpv4UdpDatagram = 65507;
constexpr size_t kMaxSocks5UdpPayload = kMaxIpv4UdpDatagram - kSocks5Ipv4HeaderLen;
constexpr size_t kMaxUdpRecvAlloc = 65536 + 512;
constexpr ULONGLONG kConfigRefreshIntervalMs = 2000;
constexpr ULONGLONG kAssocFailCooldownAutoMs = 60000;
constexpr ULONGLONG kAssocFailCooldownForceMs = 15000;
constexpr ULONGLONG kClosedOpGcDelayMs = 30000;
constexpr ULONGLONG kSocksTotalHandshakeTimeoutMs = 2500;
constexpr ULONGLONG kDnsCacheTtlMs = 60000;
constexpr ULONG kFileIoCompletionNotificationInformationClass = 41;

// ============================================================================
// Dynamic OS API Pointers (Win7-safe)
// ============================================================================
struct LocalIoStatusBlock {
    union {
        LONG Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
};

using NtQueryInformationFileFn = LONG (NTAPI*)(
    HANDLE FileHandle,
    LocalIoStatusBlock* IoStatusBlock,
    PVOID FileInformation,
    ULONG Length,
    ULONG FileInformationClass);

using GetOverlappedResultExFn = BOOL (WINAPI*)(
    HANDLE hFile,
    LPOVERLAPPED lpOverlapped,
    LPDWORD lpNumberOfBytesTransferred,
    DWORD dwMilliseconds,
    BOOL bAlertable);

using GetAddrInfoExWFn = INT (WSAAPI*)(
    PCWSTR pName,
    PCWSTR pServiceName,
    DWORD dwNameSpace,
    LPGUID lpNspId,
    const ADDRINFOEXW* hints,
    PADDRINFOEXW* ppResult,
    struct timeval* timeout,
    LPOVERLAPPED lpOverlapped,
    LPLOOKUPSERVICE_COMPLETION_ROUTINE lpCompletionRoutine,
    LPHANDLE lpHandle);

using GetAddrInfoExCancelFn = INT (WSAAPI*)(LPHANDLE lpHandle);
using FreeAddrInfoExWFn = void (WSAAPI*)(PADDRINFOEXW pAddrInfoEx);

static NtQueryInformationFileFn pNtQueryInformationFile = nullptr;
static GetAddrInfoExWFn pGetAddrInfoExW = nullptr;
static GetAddrInfoExCancelFn pGetAddrInfoExCancel = nullptr;
static FreeAddrInfoExWFn pFreeAddrInfoExW = nullptr;

// ============================================================================
// Original Hooked API Pointers
// ============================================================================
static SOCKET (WSAAPI* pOriginalWSASocketA)(
    int af, int type, int protocol,
    LPWSAPROTOCOL_INFOA lpProtocolInfo, GROUP g, DWORD dwFlags) = WSASocketA;

static int (WSAAPI* pOriginalWSASendTo)(
    SOCKET s,
    LPWSABUF lpBuffers,
    DWORD dwBufferCount,
    LPDWORD lpNumberOfBytesSent,
    DWORD dwFlags,
    const struct sockaddr* lpTo,
    int iToLen,
    LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) = WSASendTo;

static int (WSAAPI* pOriginalWSARecvFrom)(
    SOCKET s,
    LPWSABUF lpBuffers,
    DWORD dwBufferCount,
    LPDWORD lpNumberOfBytesRecvd,
    LPDWORD lpFlags,
    struct sockaddr* lpFrom,
    LPINT lpFromlen,
    LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) = WSARecvFrom;

static int (WSAAPI* pOriginalSendTo)(
    SOCKET s,
    const char* buf,
    int len,
    int flags,
    const struct sockaddr* to,
    int tolen) = sendto;

static int (WSAAPI* pOriginalRecvFrom)(
    SOCKET s,
    char* buf,
    int len,
    int flags,
    struct sockaddr* from,
    int* fromlen) = recvfrom;

static int (WSAAPI* pOriginalCloseSocket)(SOCKET s) = closesocket;

static BOOL (WINAPI* pOriginalGetQueuedCompletionStatus)(
    HANDLE CompletionPort,
    LPDWORD lpNumberOfBytesTransferred,
    PULONG_PTR lpCompletionKey,
    LPOVERLAPPED* lpOverlapped,
    DWORD dwMilliseconds) = GetQueuedCompletionStatus;

static BOOL (WINAPI* pOriginalGetQueuedCompletionStatusEx)(
    HANDLE CompletionPort,
    LPOVERLAPPED_ENTRY lpCompletionPortEntries,
    ULONG ulCount,
    PULONG ulNumEntriesRemoved,
    DWORD dwMilliseconds,
    BOOL fAlertable) = GetQueuedCompletionStatusEx;

static BOOL (WINAPI* pOriginalGetOverlappedResult)(
    HANDLE hFile,
    LPOVERLAPPED lpOverlapped,
    LPDWORD lpNumberOfBytesTransferred,
    BOOL bWait) = GetOverlappedResult;

static GetOverlappedResultExFn pOriginalGetOverlappedResultEx = nullptr;

static BOOL (WSAAPI* pOriginalWSAGetOverlappedResult)(
    SOCKET s,
    LPWSAOVERLAPPED lpOverlapped,
    LPDWORD lpcbTransfer,
    BOOL fWait,
    LPDWORD lpdwFlags) = WSAGetOverlappedResult;

static BOOL (WINAPI* pOriginalSetFileCompletionNotificationModes)(
    HANDLE FileHandle,
    UCHAR Flags) = SetFileCompletionNotificationModes;

static HANDLE (WINAPI* pOriginalCreateIoCompletionPort)(
    HANDLE FileHandle,
    HANDLE ExistingCompletionPort,
    ULONG_PTR CompletionKey,
    DWORD NumberOfConcurrentThreads) = CreateIoCompletionPort;

static PTP_IO (WINAPI* pOriginalCreateThreadpoolIo)(
    HANDLE fl,
    PTP_WIN32_IO_CALLBACK pfnio,
    PVOID pv,
    PTP_CALLBACK_ENVIRON pcbe) = CreateThreadpoolIo;

static BOOL (WINAPI* pOriginalCancelIoEx)(
    HANDLE hFile,
    LPOVERLAPPED lpOverlapped) = CancelIoEx;

// ============================================================================
// Thread-local reentrancy guard
// ============================================================================
thread_local bool t_inUdpHook = false;

struct ScopedUdpHookGuard {
    bool prev;
    ScopedUdpHookGuard() : prev(t_inUdpHook) { t_inUdpHook = true; }
    ~ScopedUdpHookGuard() { t_inUdpHook = prev; }
};

// ============================================================================
// Data Structures
// ============================================================================
bool SockAddrInEquals(const sockaddr_in& a, const sockaddr_in& b) {
    return a.sin_addr.s_addr == b.sin_addr.s_addr && a.sin_port == b.sin_port;
}

// Shared across SocketAssocSlot and every PendingUdpOp for a socket generation so relay
// identity remains available for the exact lifetime of every in-flight completion (R8 + F10).
struct SocketRelaySet {
    std::mutex mtx;
    std::vector<sockaddr_in> relays;

    void AddRelay(const sockaddr_in& addr) {
        std::lock_guard<std::mutex> lock(mtx);
        for (const auto& existing : relays) {
            if (SockAddrInEquals(existing, addr)) {
                return;
            }
        }
        relays.push_back(addr);
    }

    bool Contains(const sockaddr_storage& fromAddr, int fromLen) {
        if (fromLen < static_cast<int>(sizeof(sockaddr_in)) || fromAddr.ss_family != AF_INET) {
            return false;
        }
        const auto* sin = reinterpret_cast<const sockaddr_in*>(&fromAddr);
        std::lock_guard<std::mutex> lock(mtx);
        for (const auto& r : relays) {
            if (SockAddrInEquals(*sin, r)) {
                return true;
            }
        }
        return false;
    }
};

struct UdpAssociation {
    SOCKET tcpSocket = INVALID_SOCKET;
    SOCKET udpSocket = INVALID_SOCKET;
    sockaddr_in socksUdpAddr{};
    bool isAssociated = false;
    bool failed = false;
    ULONGLONG lastFailTick = 0;
    std::mutex tcpMutex;

    ~UdpAssociation() {
        CloseControlSocket();
    }

    void CloseControlSocket() {
        SOCKET toClose = INVALID_SOCKET;
        {
            std::lock_guard<std::mutex> lock(tcpMutex);
            toClose = tcpSocket;
            tcpSocket = INVALID_SOCKET;
        }
        if (toClose != INVALID_SOCKET) {
            ScopedWsHookBypass wsBypass;
            ScopedUdpHookGuard udpGuard;
            pOriginalCloseSocket(toClose);
        }
    }

    bool IsAlive() {
        std::lock_guard<std::mutex> lock(tcpMutex);
        if (tcpSocket == INVALID_SOCKET) {
            return false;
        }
        ScopedWsHookBypass wsBypass;
        fd_set readSet;
        FD_ZERO(&readSet);
        FD_SET(tcpSocket, &readSet);
        timeval tv{ 0, 0 };
        int sel = ::select(0, &readSet, nullptr, nullptr, &tv);
        if (sel < 0) return false;
        if (sel == 0) return true;
        char peekByte = 0;
        int r = ::recv(tcpSocket, &peekByte, 1, MSG_PEEK);
        return r > 0;
    }
};

struct SocketAssocSlot {
    uint64_t gen = 0;
    std::mutex negoMutex;
    std::shared_ptr<UdpAssociation> current;
    std::shared_ptr<SocketRelaySet> relaySet = std::make_shared<SocketRelaySet>();
};

struct PendingUdpOp {
    // Private OVERLAPPED passed to native Winsock — external code never sees this address.
    WSAOVERLAPPED nativeOv{};

    SOCKET sock = INVALID_SOCKET;
    uint64_t sockGen = 0;
    std::shared_ptr<SocketRelaySet> relaySet;
    LPOVERLAPPED callerOv = nullptr;
    HANDLE userEvent = nullptr;
    bool suppressIocp = false;
    bool hasApc = false;
    bool expectsIocp = false;
    bool isSend = false;
    size_t sendHeaderLen = 0;

    // Event bridge for event-based and polling-only overlapped I/O
    HANDLE privateEvent = nullptr;
    PTP_WAIT tpWait = nullptr;
    std::shared_ptr<PendingUdpOp> tpSelfRef;

    // Finalization state serialized by finalizeMutex
    std::mutex finalizeMutex;
    bool finalized = false;
    bool eventSignaled = false;
    bool finalOk = false;
    DWORD adjustedBytes = 0;
    ULONG_PTR finalNtStatus = 0;
    DWORD finalFlags = 0;
    DWORD finalWsaError = 0;
    DWORD finalWin32Error = 0;

    // Caller-owned memory kept alive across overlapped I/O
    std::vector<WSABUF> userBufs;
    struct sockaddr* userFrom = nullptr;
    LPINT userFromLen = nullptr;
    LPWSAOVERLAPPED_COMPLETION_ROUTINE userCompletionRoutine = nullptr;

    // Internal buffers kept alive for the OS kernel until terminal completion
    std::vector<char> internalBuf;
    WSABUF internalWsaBuf{};
    sockaddr_storage internalFrom{};
    int internalFromLen = sizeof(sockaddr_storage);
    DWORD internalFlags = 0;

    ULONGLONG closedAt = 0;

    ~PendingUdpOp() {
        if (tpWait != nullptr) {
            ::CloseThreadpoolWait(tpWait);
            tpWait = nullptr;
        }
        if (privateEvent != nullptr) {
            ::CloseHandle(privateEvent);
            privateEvent = nullptr;
        }
    }
};

struct RecvDecodeOutcome {
    DWORD copiedBytes = 0;
    bool truncated = false;
    bool addrTooSmall = false;
    bool discardedMalformedRelay = false;
};

// ============================================================================
// Global State
// ============================================================================
std::atomic<bool> g_udpHooksInstalled{ false };

std::mutex g_cfgMutex;
UdpRuntimeConfig g_cachedCfg;
ULONGLONG g_lastCfgTick = 0;

std::mutex g_sockMetaMutex;
std::unordered_map<SOCKET, bool> g_udpSocketCache;
std::unordered_map<SOCKET, uint64_t> g_socketGenerations;
std::unordered_set<SOCKET> g_trackedUdpSockets;       // Sockets created under our hooks
std::unordered_set<HANDLE> g_skipPortOnSuccessHandles;
std::unordered_set<HANDLE> g_iocpBoundSockets;
std::unordered_set<HANDLE> g_tpIoSockets;             // Sockets bound via CreateThreadpoolIo (never wrap!)
std::unordered_map<SOCKET, bool> g_pinnedSocks5Policy; // Stable per-socket SOCKS5 routing policy (R8)

std::mutex g_assocMutex;
std::unordered_map<SOCKET, std::shared_ptr<SocketAssocSlot>> g_assocSlots;
std::atomic<ULONGLONG> g_globalSocksUdpUnsupportedUntil{ 0 };

std::mutex g_pendingMutex;
std::unordered_map<LPOVERLAPPED, std::shared_ptr<PendingUdpOp>> g_nativeOvMap;
std::unordered_map<LPOVERLAPPED, std::shared_ptr<PendingUdpOp>> g_callerOvMap;
std::atomic<size_t> g_pendingOpCount{ 0 };

// Async deadline-bounded DNS state (R9)
struct AsyncDnsRequest {
    OVERLAPPED ov{};
    HANDLE doneEvent = nullptr;
    HANDLE cancelHandle = nullptr;
    PADDRINFOEXW results = nullptr;
    DWORD cbError = ERROR_GEN_FAILURE;
    std::mutex mtx;
    bool completed = false;
    bool callerAbandoned = false;

    ~AsyncDnsRequest() {
        if (results != nullptr && pFreeAddrInfoExW != nullptr) {
            pFreeAddrInfoExW(results);
            results = nullptr;
        }
        if (doneEvent != nullptr) {
            ::CloseHandle(doneEvent);
            doneEvent = nullptr;
        }
    }
};

std::mutex g_dnsMapMutex;
std::unordered_map<LPOVERLAPPED, std::shared_ptr<AsyncDnsRequest>> g_pendingDns;

std::mutex g_dnsCacheMutex;
std::string g_cachedProxyHost;
uint32_t g_cachedProxyIpNet = 0;
ULONGLONG g_cachedProxyIpTick = 0;

UdpDpiEngine g_dpiEngine;

// ============================================================================
// Helpers: Config, Socket Metadata, Pinned Routing Policy
// ============================================================================
UdpRuntimeConfig GetCachedUdpConfig() {
    ULONGLONG now = ::GetTickCount64();
    std::lock_guard<std::mutex> lock(g_cfgMutex);
    if (g_lastCfgTick == 0 || (now - g_lastCfgTick) >= kConfigRefreshIntervalMs) {
        g_cachedCfg = LoadUdpRuntimeConfig();
        g_lastCfgTick = now;
    }
    return g_cachedCfg;
}

bool IsSocks5UdpEligible(const UdpRuntimeConfig& cfg) {
    if (!g_hasProxy || !g_configProxy.isSocks5) {
        return false;
    }
    return cfg.mode == UdpProxyMode::Auto || cfg.mode == UdpProxyMode::Socks5;
}

bool IsUdpSocketCached(SOCKET s) {
    if (s == INVALID_SOCKET) return false;
    {
        std::lock_guard<std::mutex> lock(g_sockMetaMutex);
        auto it = g_udpSocketCache.find(s);
        if (it != g_udpSocketCache.end()) {
            return it->second;
        }
    }

    int savedErr = ::WSAGetLastError();
    int sockType = 0;
    int optLen = sizeof(sockType);
    bool isUdp = (::getsockopt(s, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&sockType), &optLen) == 0 &&
                  sockType == SOCK_DGRAM);
    ::WSASetLastError(savedErr);

    {
        std::lock_guard<std::mutex> lock(g_sockMetaMutex);
        if (g_udpSocketCache.size() > 8192) {
            g_udpSocketCache.clear();
        }
        g_udpSocketCache[s] = isUdp;
    }
    return isUdp;
}

uint64_t GetSocketGeneration(SOCKET s) {
    std::lock_guard<std::mutex> lock(g_sockMetaMutex);
    auto it = g_socketGenerations.find(s);
    return (it != g_socketGenerations.end()) ? it->second : 0;
}

// Authoritative kernel check via NtQueryInformationFile(FileIoCompletionNotificationInformation=41),
// falling back to sticky hooked set if unavailable (R1 + F6).
bool IsSkipCompletionPortOnSuccess(HANDLE h) {
    if (pNtQueryInformationFile != nullptr) {
        LocalIoStatusBlock iosb{};
        ULONG flags = 0;
        if (pNtQueryInformationFile(h, &iosb, &flags, sizeof(flags), kFileIoCompletionNotificationInformationClass) == 0) {
            return (flags & FILE_SKIP_COMPLETION_PORT_ON_SUCCESS) != 0;
        }
    }
    std::lock_guard<std::mutex> lock(g_sockMetaMutex);
    return g_skipPortOnSuccessHandles.find(h) != g_skipPortOnSuccessHandles.end();
}

bool IsIocpBoundSocket(HANDLE h) {
    std::lock_guard<std::mutex> lock(g_sockMetaMutex);
    return g_iocpBoundSockets.find(h) != g_iocpBoundSockets.end();
}

// Only wrap overlapped operations with a private nativeOv when we have complete visibility
// into the socket's IOCP/ThreadpoolIo binding (R1 + R2).
bool CanWrapOverlappedUdpSocket(SOCKET s) {
    std::lock_guard<std::mutex> lock(g_sockMetaMutex);
    if (g_tpIoSockets.find(reinterpret_cast<HANDLE>(s)) != g_tpIoSockets.end()) {
        return false;
    }
    return g_trackedUdpSockets.find(s) != g_trackedUdpSockets.end();
}

// Pin SOCKS5 routing eligibility per live socket on first send/recv so runtime config changes
// never corrupt in-flight unwrapped or wrapped receives on an existing socket (R8).
bool ShouldUseSocks5ForSocket(SOCKET s, const UdpRuntimeConfig& cfg) {
    std::lock_guard<std::mutex> lock(g_sockMetaMutex);
    auto it = g_pinnedSocks5Policy.find(s);
    if (it != g_pinnedSocks5Policy.end()) {
        return it->second;
    }
    bool eligible = IsSocks5UdpEligible(cfg);
    g_pinnedSocks5Policy[s] = eligible;
    return eligible;
}

bool IsConnectedUdpSocket(SOCKET s) {
    int savedErr = ::WSAGetLastError();
    sockaddr_storage peer{};
    int peerLen = sizeof(peer);
    bool connected = (::getpeername(s, reinterpret_cast<sockaddr*>(&peer), &peerLen) == 0);
    ::WSASetLastError(savedErr);
    return connected;
}

std::shared_ptr<SocketAssocSlot> GetOrCreateAssocSlot(SOCKET s, uint64_t sockGen) {
    std::lock_guard<std::mutex> lock(g_assocMutex);
    auto it = g_assocSlots.find(s);
    if (it != g_assocSlots.end() && it->second->gen == sockGen) {
        return it->second;
    }
    auto slot = std::make_shared<SocketAssocSlot>();
    slot->gen = sockGen;
    g_assocSlots[s] = slot;
    return slot;
}

// ============================================================================
// Deadline-Bounded DNS & SOCKS5 Control Channel (R9 + F13)
// ============================================================================
DWORD RemainingMs(ULONGLONG deadlineTick) {
    ULONGLONG now = ::GetTickCount64();
    if (now >= deadlineTick) return 0;
    ULONGLONG diff = deadlineTick - now;
    return (diff > 60000ULL) ? 60000u : static_cast<DWORD>(diff);
}

void CALLBACK AsyncDnsCompletionRoutine(DWORD dwError, DWORD /*dwBytes*/, LPWSAOVERLAPPED lpOverlapped) {
    std::shared_ptr<AsyncDnsRequest> req;
    {
        std::lock_guard<std::mutex> lock(g_dnsMapMutex);
        auto it = g_pendingDns.find(lpOverlapped);
        if (it != g_pendingDns.end()) {
            req = std::move(it->second);
            g_pendingDns.erase(it);
        }
    }
    if (!req) {
        return;
    }

    HANDLE evToSignal = nullptr;
    {
        std::lock_guard<std::mutex> lock(req->mtx);
        req->cbError = dwError;
        req->completed = true;
        evToSignal = req->doneEvent;
    }
    if (evToSignal != nullptr) {
        ::SetEvent(evToSignal);
    }
}

bool ResolveIPv4NumericOnly(const std::string& host, uint16_t portHostOrder, sockaddr_in& outAddr) {
    std::memset(&outAddr, 0, sizeof(outAddr));
    outAddr.sin_family = AF_INET;
    outAddr.sin_port = htons(portHostOrder);
    return ::inet_pton(AF_INET, host.c_str(), &outAddr.sin_addr) == 1;
}

bool ResolveIPv4WithDeadline(const std::string& host,
                             uint16_t portHostOrder,
                             ULONGLONG deadlineTick,
                             bool allowCache,
                             sockaddr_in& outAddr) {
    if (ResolveIPv4NumericOnly(host, portHostOrder, outAddr)) {
        return true;
    }

    if (allowCache) {
        ULONGLONG now = ::GetTickCount64();
        std::lock_guard<std::mutex> lock(g_dnsCacheMutex);
        if (g_cachedProxyHost == host && g_cachedProxyIpNet != 0 && (now - g_cachedProxyIpTick) < kDnsCacheTtlMs) {
            std::memset(&outAddr, 0, sizeof(outAddr));
            outAddr.sin_family = AF_INET;
            outAddr.sin_port = htons(portHostOrder);
            outAddr.sin_addr.s_addr = g_cachedProxyIpNet;
            return true;
        }
    }

    DWORD rem = RemainingMs(deadlineTick);
    if (rem == 0) {
        ::WSASetLastError(WSAETIMEDOUT);
        return false;
    }

    // Use async cancellable GetAddrInfoExW on Win8+ so DNS obeys the single negotiation deadline (R9)
    if (pGetAddrInfoExW != nullptr && pFreeAddrInfoExW != nullptr) {
        auto req = std::make_shared<AsyncDnsRequest>();
        req->doneEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (req->doneEvent == nullptr) {
            return false;
        }

        std::wstring wideHost = Utf8toWide(host);
        ADDRINFOEXW hints{};
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        timeval tv{ static_cast<long>(rem / 1000), static_cast<long>((rem % 1000) * 1000) };

        {
            std::lock_guard<std::mutex> lock(g_dnsMapMutex);
            g_pendingDns[&req->ov] = req;
        }

        int rc = pGetAddrInfoExW(wideHost.c_str(), nullptr, NS_DNS, nullptr, &hints,
                                 &req->results, &tv, &req->ov, AsyncDnsCompletionRoutine, &req->cancelHandle);

        if (rc == WSA_IO_PENDING) {
            DWORD waitRes = ::WaitForSingleObject(req->doneEvent, rem);
            if (waitRes != WAIT_OBJECT_0) {
                if (pGetAddrInfoExCancel != nullptr && req->cancelHandle != nullptr) {
                    pGetAddrInfoExCancel(&req->cancelHandle);
                }
                {
                    std::lock_guard<std::mutex> lock(req->mtx);
                    req->callerAbandoned = true;
                }
                ::WSASetLastError(WSAETIMEDOUT);
                return false;
            }
            rc = static_cast<int>(req->cbError);
        }
        else {
            // Completed synchronously without firing callback; remove from map
            std::lock_guard<std::mutex> lock(g_dnsMapMutex);
            g_pendingDns.erase(&req->ov);
        }

        if (rc != 0 || req->results == nullptr) {
            return false;
        }

        bool ok = false;
        for (PADDRINFOEXW cur = req->results; cur != nullptr; cur = cur->ai_next) {
            if (cur->ai_family == AF_INET && cur->ai_addrlen >= sizeof(sockaddr_in)) {
                outAddr.sin_addr = reinterpret_cast<const sockaddr_in*>(cur->ai_addr)->sin_addr;
                ok = true;
                break;
            }
        }
        if (ok && allowCache) {
            std::lock_guard<std::mutex> lock(g_dnsCacheMutex);
            g_cachedProxyHost = host;
            g_cachedProxyIpNet = outAddr.sin_addr.s_addr;
            g_cachedProxyIpTick = ::GetTickCount64();
        }
        return ok;
    }

    // Fallback for Win7 if GetAddrInfoExW is unavailable
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (::getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || res == nullptr) {
        return false;
    }
    bool ok = false;
    for (addrinfo* cur = res; cur != nullptr; cur = cur->ai_next) {
        if (cur->ai_family == AF_INET && cur->ai_addrlen >= sizeof(sockaddr_in)) {
            outAddr.sin_addr = reinterpret_cast<const sockaddr_in*>(cur->ai_addr)->sin_addr;
            ok = true;
            break;
        }
    }
    ::freeaddrinfo(res);
    return ok;
}

bool SendAllTcpWithDeadline(SOCKET s, const char* data, size_t len, ULONGLONG deadlineTick, int& outErr) {
    outErr = 0;
    size_t sentTotal = 0;
    while (sentTotal < len) {
        DWORD rem = RemainingMs(deadlineTick);
        if (rem == 0) {
            outErr = WSAETIMEDOUT;
            return false;
        }

        int n = ::send(s, data + sentTotal, static_cast<int>(len - sentTotal), 0);
        if (n > 0) {
            sentTotal += static_cast<size_t>(n);
            continue;
        }
        int err = (n == 0) ? WSAECONNRESET : ::WSAGetLastError();
        if (err != WSAEWOULDBLOCK) {
            outErr = err;
            return false;
        }

        fd_set writeSet, errSet;
        FD_ZERO(&writeSet);
        FD_ZERO(&errSet);
        FD_SET(s, &writeSet);
        FD_SET(s, &errSet);
        timeval tv{ static_cast<long>(rem / 1000), static_cast<long>((rem % 1000) * 1000) };
        int sel = ::select(0, nullptr, &writeSet, &errSet, &tv);
        if (sel <= 0 || !FD_ISSET(s, &writeSet)) {
            outErr = (sel == 0) ? WSAETIMEDOUT : ::WSAGetLastError();
            return false;
        }
    }
    return true;
}

bool RecvAllTcpWithDeadline(SOCKET s, char* buf, size_t len, ULONGLONG deadlineTick, int& outErr) {
    outErr = 0;
    size_t recvdTotal = 0;
    while (recvdTotal < len) {
        DWORD rem = RemainingMs(deadlineTick);
        if (rem == 0) {
            outErr = WSAETIMEDOUT;
            return false;
        }

        int n = ::recv(s, buf + recvdTotal, static_cast<int>(len - recvdTotal), 0);
        if (n > 0) {
            recvdTotal += static_cast<size_t>(n);
            continue;
        }
        if (n == 0) {
            outErr = WSAECONNRESET;
            return false;
        }
        int err = ::WSAGetLastError();
        if (err != WSAEWOULDBLOCK) {
            outErr = err;
            return false;
        }

        fd_set readSet, errSet;
        FD_ZERO(&readSet);
        FD_ZERO(&errSet);
        FD_SET(s, &readSet);
        FD_SET(s, &errSet);
        timeval tv{ static_cast<long>(rem / 1000), static_cast<long>((rem % 1000) * 1000) };
        int sel = ::select(0, &readSet, nullptr, &errSet, &tv);
        if (sel <= 0 || !FD_ISSET(s, &readSet)) {
            outErr = (sel == 0) ? WSAETIMEDOUT : ::WSAGetLastError();
            return false;
        }
    }
    return true;
}

bool QueryBoundUdpLocalIPv4(SOCKET udpSock, sockaddr_in& outLocal) {
    std::memset(&outLocal, 0, sizeof(outLocal));
    int len = sizeof(outLocal);
    if (::getsockname(udpSock, reinterpret_cast<sockaddr*>(&outLocal), &len) == 0 &&
        outLocal.sin_family == AF_INET) {
        return true;
    }
    return false;
}

SOCKET ConnectSocks5Tcp(SOCKET udpSock,
                        ULONGLONG deadlineTick,
                        sockaddr_in& outProxyAddr,
                        sockaddr_in& outUdpLocalAddr,
                        bool& outHasUdpLocalAddr,
                        int& outCausalErr) {
    outCausalErr = 0;
    outHasUdpLocalAddr = QueryBoundUdpLocalIPv4(udpSock, outUdpLocalAddr);

    if (!ResolveIPv4WithDeadline(g_configProxy.host, static_cast<uint16_t>(g_configProxy.port),
                                 deadlineTick, /*allowCache=*/true, outProxyAddr)) {
        outCausalErr = ::WSAGetLastError();
        LogDebug("[UDP-SOCKS5] Failed to resolve proxy host %s (err=%d)", g_configProxy.host.c_str(), outCausalErr);
        return INVALID_SOCKET;
    }

    SOCKET tcpSock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (tcpSock == INVALID_SOCKET) {
        outCausalErr = ::WSAGetLastError();
        return INVALID_SOCKET;
    }

    if (outHasUdpLocalAddr && outUdpLocalAddr.sin_addr.s_addr != INADDR_ANY) {
        uint32_t localIp = ntohl(outUdpLocalAddr.sin_addr.s_addr);
        uint32_t proxyIp = ntohl(outProxyAddr.sin_addr.s_addr);
        bool localLoopback = ((localIp >> 24) == 127);
        bool proxyLoopback = ((proxyIp >> 24) == 127);
        if (localLoopback == proxyLoopback) {
            sockaddr_in bindAddr{};
            bindAddr.sin_family = AF_INET;
            bindAddr.sin_addr = outUdpLocalAddr.sin_addr;
            bindAddr.sin_port = 0;
            ::bind(tcpSock, reinterpret_cast<const sockaddr*>(&bindAddr), sizeof(bindAddr));
        }
    }

    u_long nonBlocking = 1;
    if (::ioctlsocket(tcpSock, FIONBIO, &nonBlocking) != 0) {
        outCausalErr = ::WSAGetLastError();
        pOriginalCloseSocket(tcpSock);
        return INVALID_SOCKET;
    }

    int connRet = ::connect(tcpSock, reinterpret_cast<const sockaddr*>(&outProxyAddr), sizeof(outProxyAddr));
    if (connRet == SOCKET_ERROR) {
        int err = ::WSAGetLastError();
        if (err != WSAEWOULDBLOCK) {
            outCausalErr = err;
            pOriginalCloseSocket(tcpSock);
            return INVALID_SOCKET;
        }

        DWORD rem = RemainingMs(deadlineTick);
        if (rem == 0) {
            outCausalErr = WSAETIMEDOUT;
            pOriginalCloseSocket(tcpSock);
            return INVALID_SOCKET;
        }

        fd_set writeSet, errSet;
        FD_ZERO(&writeSet);
        FD_ZERO(&errSet);
        FD_SET(tcpSock, &writeSet);
        FD_SET(tcpSock, &errSet);
        timeval tv{ static_cast<long>(rem / 1000), static_cast<long>((rem % 1000) * 1000) };

        int sel = ::select(0, nullptr, &writeSet, &errSet, &tv);
        if (sel <= 0 || !FD_ISSET(tcpSock, &writeSet)) {
            outCausalErr = (sel == 0) ? WSAETIMEDOUT : ::WSAGetLastError();
            pOriginalCloseSocket(tcpSock);
            return INVALID_SOCKET;
        }

        int soErr = 0;
        int soLen = sizeof(soErr);
        if (::getsockopt(tcpSock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &soLen) != 0 || soErr != 0) {
            outCausalErr = (soErr != 0) ? soErr : ::WSAGetLastError();
            pOriginalCloseSocket(tcpSock);
            return INVALID_SOCKET;
        }
    }

    BOOL keepAlive = TRUE;
    ::setsockopt(tcpSock, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&keepAlive), sizeof(keepAlive));
    BOOL noDelay = TRUE;
    ::setsockopt(tcpSock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&noDelay), sizeof(noDelay));

    return tcpSock;
}

bool PerformSocks5Auth(SOCKET tcpSock, ULONGLONG deadlineTick, int& outCausalErr) {
    outCausalErr = 0;

    bool offeredUserPass = g_configProxy.isAuth &&
        !g_configProxy.username.empty() && !g_configProxy.password.empty() &&
        g_configProxy.username.size() <= 255 && g_configProxy.password.size() <= 255;

    char greeting[4];
    size_t greetingLen = 0;
    if (offeredUserPass) {
        greeting[0] = 0x05;
        greeting[1] = 0x02;
        greeting[2] = 0x00;
        greeting[3] = 0x02;
        greetingLen = 4;
    }
    else {
        greeting[0] = 0x05;
        greeting[1] = 0x01;
        greeting[2] = 0x00;
        greetingLen = 3;
    }

    if (!SendAllTcpWithDeadline(tcpSock, greeting, greetingLen, deadlineTick, outCausalErr)) {
        return false;
    }

    char resp[2] = { 0 };
    if (!RecvAllTcpWithDeadline(tcpSock, resp, 2, deadlineTick, outCausalErr) || resp[0] != 0x05) {
        return false;
    }

    uint8_t method = static_cast<uint8_t>(resp[1]);
    if (method == 0x00) {
        return true;
    }

    if (method == 0x02 && offeredUserPass) {
        const std::string& user = g_configProxy.username;
        const std::string& pass = g_configProxy.password;
        std::vector<char> authReq;
        authReq.reserve(3 + user.size() + pass.size());
        authReq.push_back(0x01);
        authReq.push_back(static_cast<char>(user.size()));
        authReq.insert(authReq.end(), user.begin(), user.end());
        authReq.push_back(static_cast<char>(pass.size()));
        authReq.insert(authReq.end(), pass.begin(), pass.end());

        if (!SendAllTcpWithDeadline(tcpSock, authReq.data(), authReq.size(), deadlineTick, outCausalErr)) {
            return false;
        }
        char authResp[2] = { 0 };
        if (!RecvAllTcpWithDeadline(tcpSock, authResp, 2, deadlineTick, outCausalErr) ||
            authResp[0] != 0x01 || authResp[1] != 0x00) {
            return false;
        }
        return true;
    }

    return false;
}

bool PerformSocks5UdpAssociate(SOCKET tcpSock,
                               const sockaddr_in& proxyAddr,
                               const sockaddr_in& udpLocalAddr,
                               bool hasUdpLocalAddr,
                               ULONGLONG deadlineTick,
                               sockaddr_in& outRelayAddr,
                               uint8_t& outReplyCode,
                               int& outCausalErr) {
    outReplyCode = 0xFF;
    outCausalErr = 0;

    char req[10] = { 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    if (hasUdpLocalAddr && udpLocalAddr.sin_port != 0) {
        std::memcpy(req + 4, &udpLocalAddr.sin_addr.s_addr, 4);
        std::memcpy(req + 8, &udpLocalAddr.sin_port, 2);
    }

    if (!SendAllTcpWithDeadline(tcpSock, req, sizeof(req), deadlineTick, outCausalErr)) {
        return false;
    }

    char hdr[4] = { 0 };
    if (!RecvAllTcpWithDeadline(tcpSock, hdr, sizeof(hdr), deadlineTick, outCausalErr) ||
        hdr[0] != 0x05 || hdr[2] != 0x00) {
        return false;
    }
    outReplyCode = static_cast<uint8_t>(hdr[1]);
    if (outReplyCode != 0x00) {
        LogDebug("[UDP-SOCKS5] UDP ASSOCIATE rejected, REP=0x%02X", outReplyCode);
        return false;
    }

    std::memset(&outRelayAddr, 0, sizeof(outRelayAddr));
    outRelayAddr.sin_family = AF_INET;

    uint8_t atyp = static_cast<uint8_t>(hdr[3]);
    if (atyp == 0x01) {
        char addrPort[6] = { 0 };
        if (!RecvAllTcpWithDeadline(tcpSock, addrPort, sizeof(addrPort), deadlineTick, outCausalErr)) {
            return false;
        }
        std::memcpy(&outRelayAddr.sin_addr.s_addr, addrPort, 4);
        std::memcpy(&outRelayAddr.sin_port, addrPort + 4, 2);
    }
    else if (atyp == 0x03) {
        unsigned char domLen = 0;
        if (!RecvAllTcpWithDeadline(tcpSock, reinterpret_cast<char*>(&domLen), 1, deadlineTick, outCausalErr) || domLen == 0) {
            return false;
        }
        std::vector<char> domAndPort(static_cast<size_t>(domLen) + 2);
        if (!RecvAllTcpWithDeadline(tcpSock, domAndPort.data(), domAndPort.size(), deadlineTick, outCausalErr)) {
            return false;
        }
        std::string domain(domAndPort.data(), domLen);
        uint16_t portNet = 0;
        std::memcpy(&portNet, domAndPort.data() + domLen, 2);
        if (!ResolveIPv4WithDeadline(domain, ntohs(portNet), deadlineTick, /*allowCache=*/false, outRelayAddr)) {
            outCausalErr = ::WSAGetLastError();
            return false;
        }
    }
    else {
        LogDebug("[UDP-SOCKS5] Unsupported BND.ADDR ATYP=0x%02X", atyp);
        return false;
    }

    if (outRelayAddr.sin_port == 0) {
        return false;
    }

    if (outRelayAddr.sin_addr.s_addr == INADDR_ANY) {
        outRelayAddr.sin_addr = proxyAddr.sin_addr;
    }

    return true;
}

bool IsSocketCompatibleWithRelay(SOCKET udpSock, const sockaddr_in& relayAddr) {
    sockaddr_in localAddr{};
    if (QueryBoundUdpLocalIPv4(udpSock, localAddr)) {
        uint32_t localIp = ntohl(localAddr.sin_addr.s_addr);
        uint32_t relayIp = ntohl(relayAddr.sin_addr.s_addr);
        bool localIsAny = (localIp == 0);
        bool localIsLoopback = ((localIp >> 24) == 127);
        bool relayIsLoopback = ((relayIp >> 24) == 127);
        if (!localIsAny && localIsLoopback != relayIsLoopback) {
            LogDebug("[UDP-SOCKS5] Bound UDP local IP incompatible with relay address; skipping SOCKS5");
            return false;
        }
    }
    return true;
}

std::shared_ptr<UdpAssociation> GetOrCreateAssociation(SOCKET s, uint64_t sockGen, const UdpRuntimeConfig& cfg) {
    auto slot = GetOrCreateAssocSlot(s, sockGen);

    // 1. Fast path: check healthy existing association FIRST (before global cooldown!)
    std::shared_ptr<UdpAssociation> existing;
    {
        std::lock_guard<std::mutex> lock(g_assocMutex);
        existing = slot->current;
    }
    if (existing && existing->isAssociated && existing->IsAlive()) {
        return existing;
    }

    // 2. Serialize negotiation per live UDP socket generation
    std::lock_guard<std::mutex> negoLock(slot->negoMutex);

    ULONGLONG now = ::GetTickCount64();
    {
        std::lock_guard<std::mutex> lock(g_assocMutex);
        existing = slot->current;
    }

    if (existing) {
        if (existing->isAssociated) {
            if (existing->IsAlive()) {
                return existing;
            }
            LogDebug("[UDP-SOCKS5] TCP control socket closed for UDP socket %llu; re-associating",
                     static_cast<unsigned long long>(s));
            {
                std::lock_guard<std::mutex> lock(g_assocMutex);
                if (slot->current == existing) {
                    slot->current.reset();
                }
            }
            existing->CloseControlSocket();
            existing.reset();
        }
        else if (existing->failed) {
            ULONGLONG cooldown = (cfg.mode == UdpProxyMode::Auto) ? kAssocFailCooldownAutoMs : kAssocFailCooldownForceMs;
            if ((now - existing->lastFailTick) < cooldown) {
                return nullptr;
            }
        }
    }

    // 3. Respect global unsupported cooldown ONLY for new association attempts in Auto mode
    if (cfg.mode == UdpProxyMode::Auto) {
        ULONGLONG until = g_globalSocksUdpUnsupportedUntil.load(std::memory_order_acquire);
        if (until != 0 && now < until) {
            return nullptr;
        }
    }

    // 4. Perform deadline-bounded SOCKS5 TCP handshake outside g_assocMutex with WsHook bypassed
    int savedCallerErr = ::WSAGetLastError();
    ULONGLONG deadlineTick = now + kSocksTotalHandshakeTimeoutMs;
    sockaddr_in proxyAddr{};
    sockaddr_in udpLocalAddr{};
    bool hasUdpLocalAddr = false;
    sockaddr_in relayAddr{};
    uint8_t replyCode = 0xFF;
    int causalErr = 0;
    SOCKET tcpSock = INVALID_SOCKET;
    bool ok = false;

    {
        ScopedWsHookBypass wsBypass;
        tcpSock = ConnectSocks5Tcp(s, deadlineTick, proxyAddr, udpLocalAddr, hasUdpLocalAddr, causalErr);
        if (tcpSock != INVALID_SOCKET) {
            if (PerformSocks5Auth(tcpSock, deadlineTick, causalErr) &&
                PerformSocks5UdpAssociate(tcpSock, proxyAddr, udpLocalAddr, hasUdpLocalAddr, deadlineTick, relayAddr, replyCode, causalErr) &&
                IsSocketCompatibleWithRelay(s, relayAddr)) {
                ok = true;
            }
            else {
                pOriginalCloseSocket(tcpSock);
                tcpSock = INVALID_SOCKET;
            }
        }
    }

    ::WSASetLastError(savedCallerErr);

    if (!ok) {
        LogDebug("[UDP-SOCKS5] Association failed for socket %llu (rep=0x%02X, wsaErr=%d)",
                 static_cast<unsigned long long>(s), replyCode, causalErr);
        if (replyCode == 0x07 && cfg.mode == UdpProxyMode::Auto) {
            g_globalSocksUdpUnsupportedUntil.store(::GetTickCount64() + kAssocFailCooldownAutoMs, std::memory_order_release);
        }
        auto failedAssoc = std::make_shared<UdpAssociation>();
        failedAssoc->udpSocket = s;
        failedAssoc->failed = true;
        failedAssoc->lastFailTick = ::GetTickCount64();
        {
            std::lock_guard<std::mutex> lock(g_assocMutex);
            if (GetSocketGeneration(s) == sockGen && (!slot->current || !slot->current->isAssociated)) {
                slot->current = failedAssoc;
            }
        }
        return nullptr;
    }

    auto assoc = std::make_shared<UdpAssociation>();
    assoc->tcpSocket = tcpSock;
    assoc->udpSocket = s;
    assoc->socksUdpAddr = relayAddr;
    assoc->isAssociated = true;

    bool published = false;
    {
        std::lock_guard<std::mutex> lock(g_assocMutex);
        auto it = g_assocSlots.find(s);
        if (it != g_assocSlots.end() && it->second == slot && GetSocketGeneration(s) == sockGen) {
            slot->current = assoc;
            slot->relaySet->AddRelay(relayAddr);
            published = true;
        }
    }

    if (!published) {
        return nullptr;
    }

    char ipBuf[INET_ADDRSTRLEN] = { 0 };
    ::inet_ntop(AF_INET, &assoc->socksUdpAddr.sin_addr, ipBuf, sizeof(ipBuf));
    LogDebug("[UDP-SOCKS5] UDP ASSOCIATE ready for socket %llu -> %s:%u",
             static_cast<unsigned long long>(s),
             ipBuf,
             static_cast<unsigned>(ntohs(assoc->socksUdpAddr.sin_port)));

    return assoc;
}

// ============================================================================
// SOCKS5 UDP Datagram Framing & Receive Decoding
// ============================================================================
void BuildSocks5Ipv4Header(char outHeader[kSocks5Ipv4HeaderLen], const sockaddr_in* dstAddr) {
    outHeader[0] = 0x00; // RSV
    outHeader[1] = 0x00; // RSV
    outHeader[2] = 0x00; // FRAG
    outHeader[3] = 0x01; // ATYP: IPv4
    std::memcpy(outHeader + 4, &dstAddr->sin_addr.s_addr, 4);
    std::memcpy(outHeader + 8, &dstAddr->sin_port, 2);
}

int ParseSocks5UdpHeader(const char* buf, size_t len, sockaddr_storage& outSrcAddr, int& outSrcLen) {
    if (buf == nullptr || len < 4) {
        return -1;
    }
    if (buf[0] != 0x00 || buf[1] != 0x00 || buf[2] != 0x00) {
        return -1;
    }

    uint8_t atyp = static_cast<uint8_t>(buf[3]);
    std::memset(&outSrcAddr, 0, sizeof(outSrcAddr));

    if (atyp == 0x01) {
        if (len < 10) return -1;
        auto* sin = reinterpret_cast<sockaddr_in*>(&outSrcAddr);
        sin->sin_family = AF_INET;
        std::memcpy(&sin->sin_addr.s_addr, buf + 4, 4);
        std::memcpy(&sin->sin_port, buf + 8, 2);
        outSrcLen = sizeof(sockaddr_in);
        return 10;
    }
    if (atyp == 0x03) {
        if (len < 5) return -1;
        size_t domLen = static_cast<uint8_t>(buf[4]);
        if (domLen == 0) return -1;
        size_t hdrLen = 7 + domLen;
        if (len < hdrLen) return -1;
        std::string domain(buf + 5, domLen);
        uint16_t portNet = 0;
        std::memcpy(&portNet, buf + 5 + domLen, 2);
        auto* sin = reinterpret_cast<sockaddr_in*>(&outSrcAddr);
        if (!ResolveIPv4NumericOnly(domain, ntohs(portNet), *sin)) {
            return -1;
        }
        outSrcLen = sizeof(sockaddr_in);
        return static_cast<int>(hdrLen);
    }
    if (atyp == 0x04) {
        if (len < 22) return -1;
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&outSrcAddr);
        sin6->sin6_family = AF_INET6;
        std::memcpy(&sin6->sin6_addr, buf + 4, 16);
        std::memcpy(&sin6->sin6_port, buf + 20, 2);
        outSrcLen = sizeof(sockaddr_in6);
        return 22;
    }
    return -1;
}

size_t ComputeTotalUserCap(const std::vector<WSABUF>& userBufs) {
    size_t total = 0;
    for (const auto& wb : userBufs) {
        if (wb.buf == nullptr || wb.len == 0) continue;
        if (wb.len > kMaxUdpRecvAlloc - total) {
            return kMaxUdpRecvAlloc;
        }
        total += wb.len;
    }
    return total;
}

DWORD ScatterCopyToUserBuffers(const std::vector<WSABUF>& userBufs, const char* src, size_t srcLen) {
    size_t copied = 0;
    for (const auto& wb : userBufs) {
        if (copied >= srcLen) break;
        if (wb.buf == nullptr || wb.len == 0) continue;
        size_t chunk = (std::min)(static_cast<size_t>(wb.len), srcLen - copied);
        std::memcpy(wb.buf, src + copied, chunk);
        copied += chunk;
    }
    return static_cast<DWORD>(copied);
}

bool CopyFromAddrToUserChecked(struct sockaddr* userFrom, LPINT userFromLen,
                               const sockaddr_storage& srcAddr, int srcLen) {
    if (userFrom == nullptr || userFromLen == nullptr || srcLen <= 0) {
        return true;
    }
    if (*userFromLen < srcLen) {
        return false;
    }
    std::memcpy(userFrom, &srcAddr, static_cast<size_t>(srcLen));
    *userFromLen = srcLen;
    return true;
}

RecvDecodeOutcome DecodeRecvPayload(const PendingUdpOp& op, DWORD rawBytesRecvd, bool nativeTruncated) {
    RecvDecodeOutcome out;

    if (rawBytesRecvd > op.internalBuf.size()) {
        rawBytesRecvd = static_cast<DWORD>(op.internalBuf.size());
    }

    size_t totalUserCap = ComputeTotalUserCap(op.userBufs);

    if (op.relaySet && op.relaySet->Contains(op.internalFrom, op.internalFromLen)) {
        sockaddr_storage realSrc{};
        int realSrcLen = 0;
        int hdrLen = ParseSocks5UdpHeader(op.internalBuf.data(), rawBytesRecvd, realSrc, realSrcLen);
        if (hdrLen < 0 || rawBytesRecvd < static_cast<DWORD>(hdrLen)) {
            LogDebug("[UDP-SOCKS5] Discarding malformed/fragmented relay frame (%lu bytes)", rawBytesRecvd);
            out.discardedMalformedRelay = true;
            out.copiedBytes = 0;
            return out;
        }

        if (!CopyFromAddrToUserChecked(op.userFrom, op.userFromLen, realSrc, realSrcLen)) {
            out.addrTooSmall = true;
            return out;
        }

        DWORD payloadLen = rawBytesRecvd - static_cast<DWORD>(hdrLen);
        out.copiedBytes = ScatterCopyToUserBuffers(op.userBufs, op.internalBuf.data() + hdrLen, payloadLen);
        out.truncated = nativeTruncated || (payloadLen > totalUserCap);
        return out;
    }

    // Direct (non-SOCKS5) datagram — still populate source address even for 0-byte datagrams
    if (!CopyFromAddrToUserChecked(op.userFrom, op.userFromLen, op.internalFrom, op.internalFromLen)) {
        out.addrTooSmall = true;
        return out;
    }

    out.copiedBytes = ScatterCopyToUserBuffers(op.userBufs, op.internalBuf.data(), rawBytesRecvd);
    out.truncated = nativeTruncated || (rawBytesRecvd > totalUserCap);
    return out;
}

// ============================================================================
// Pending Overlapped Operation Ownership & Lifecycle (R1–R7)
// ============================================================================
void RegisterPendingOp(const std::shared_ptr<PendingUdpOp>& op) {
    ULONGLONG now = ::GetTickCount64();
    std::lock_guard<std::mutex> lock(g_pendingMutex);

    // NEVER GC ops expecting IOCP delivery or APC delivery (R1 + F5), and NEVER GC ops still STATUS_PENDING!
    if (g_nativeOvMap.size() > 256) {
        for (auto it = g_nativeOvMap.begin(); it != g_nativeOvMap.end(); ) {
            const auto& entry = it->second;
            bool kernelDone = (static_cast<uint32_t>(entry->nativeOv.Internal) != kStatusPending);
            if (!entry->hasApc && !entry->expectsIocp && kernelDone &&
                entry->closedAt != 0 && (now - entry->closedAt) > kClosedOpGcDelayMs) {
                if (entry->callerOv != nullptr) {
                    auto cit = g_callerOvMap.find(entry->callerOv);
                    if (cit != g_callerOvMap.end() && cit->second == entry) {
                        g_callerOvMap.erase(cit);
                    }
                }
                it = g_nativeOvMap.erase(it);
            }
            else {
                ++it;
            }
        }
    }

    g_nativeOvMap[&op->nativeOv] = op;
    if (op->callerOv != nullptr) {
        g_callerOvMap[op->callerOv] = op;
    }
    g_pendingOpCount.store(g_nativeOvMap.size(), std::memory_order_release);
}

void RetirePendingOp(const std::shared_ptr<PendingUdpOp>& op, bool eraseNative, bool eraseCaller) {
    if (!op) return;
    std::lock_guard<std::mutex> lock(g_pendingMutex);
    if (eraseNative) {
        auto nit = g_nativeOvMap.find(&op->nativeOv);
        if (nit != g_nativeOvMap.end() && nit->second == op) {
            g_nativeOvMap.erase(nit);
        }
    }
    if (eraseCaller && op->callerOv != nullptr) {
        auto cit = g_callerOvMap.find(op->callerOv);
        if (cit != g_callerOvMap.end() && cit->second == op) {
            g_callerOvMap.erase(cit);
        }
    }
    g_pendingOpCount.store(g_nativeOvMap.size(), std::memory_order_release);
}

std::shared_ptr<PendingUdpOp> FindAndPopByNativeOv(LPOVERLAPPED nativeOv) {
    if (nativeOv == nullptr || g_pendingOpCount.load(std::memory_order_acquire) == 0) {
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(g_pendingMutex);
    auto it = g_nativeOvMap.find(nativeOv);
    if (it == g_nativeOvMap.end()) {
        return nullptr;
    }
    auto op = std::move(it->second);
    g_nativeOvMap.erase(it);
    if (op->callerOv != nullptr) {
        auto cit = g_callerOvMap.find(op->callerOv);
        if (cit != g_callerOvMap.end() && cit->second == op) {
            g_callerOvMap.erase(cit);
        }
    }
    g_pendingOpCount.store(g_nativeOvMap.size(), std::memory_order_release);
    return op;
}

std::shared_ptr<PendingUdpOp> LookupByCallerOvForHandle(LPOVERLAPPED callerOv, HANDLE handle) {
    if (callerOv == nullptr || g_pendingOpCount.load(std::memory_order_acquire) == 0) {
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(g_pendingMutex);
    auto it = g_callerOvMap.find(callerOv);
    if (it == g_callerOvMap.end()) {
        return nullptr;
    }
    if (reinterpret_cast<HANDLE>(it->second->sock) != handle) {
        return nullptr;
    }
    return it->second;
}

DWORD MapNtStatusToWin32(uint32_t ntStatus) {
    switch (ntStatus) {
    case 0x00000000u: return ERROR_SUCCESS;
    case 0x80000005u: return ERROR_MORE_DATA;
    case 0xC0000120u: return ERROR_OPERATION_ABORTED;
    case 0xC000023Cu: return ERROR_PORT_UNREACHABLE;
    case 0xC000020Du: return ERROR_NETNAME_DELETED;
    case 0xC0000023u: return ERROR_INSUFFICIENT_BUFFER;
    default:          return ERROR_OPERATION_ABORTED;
    }
}

DWORD MapNtStatusToWsa(uint32_t ntStatus) {
    switch (ntStatus) {
    case 0x00000000u: return 0;
    case 0x80000005u: return WSAEMSGSIZE;
    case 0xC0000120u: return WSA_OPERATION_ABORTED;
    case 0xC000023Cu: return WSAECONNRESET;
    case 0xC000020Du: return WSAECONNRESET;
    case 0xC0000023u: return WSAEFAULT;
    default:          return WSA_OPERATION_ABORTED;
    }
}

void SignalUserEventIfNeeded(const std::shared_ptr<PendingUdpOp>& op) {
    std::lock_guard<std::mutex> lock(op->finalizeMutex);
    if (!op->hasApc && op->userEvent != nullptr && !op->eventSignaled) {
        ::SetEvent(op->userEvent);
        op->eventSignaled = true;
    }
}

// Single serialized finalization point across immediate return, IOCP, Event/Polling callback, APC, and *GetOverlappedResult.
void FinalizeOp(const std::shared_ptr<PendingUdpOp>& op,
                bool nativeOk,
                DWORD nativeWin32Err,
                DWORD nativeWsaErr,
                DWORD rawBytes,
                DWORD rawFlags,
                bool useNativeOvStatus,
                bool allowSignalEvent) {
    std::lock_guard<std::mutex> lock(op->finalizeMutex);
    if (op->finalized) {
        if (allowSignalEvent && !op->hasApc && op->userEvent != nullptr && !op->eventSignaled) {
            ::SetEvent(op->userEvent);
            op->eventSignaled = true;
        }
        return;
    }

    uint32_t ntStatus = static_cast<uint32_t>(op->nativeOv.Internal);
    if (useNativeOvStatus) {
        nativeOk = (ntStatus == kStatusSuccess);
        nativeWin32Err = nativeOk ? 0 : MapNtStatusToWin32(ntStatus);
        nativeWsaErr = nativeOk ? 0 : MapNtStatusToWsa(ntStatus);
        rawBytes = static_cast<DWORD>(op->nativeOv.InternalHigh);
    }
    else if (nativeOk) {
        // Never allow stale thread GetLastError() from a prior completion to poison a successful one (R5)!
        nativeWin32Err = 0;
        nativeWsaErr = 0;
    }

    if (rawBytes > op->internalBuf.size()) {
        rawBytes = static_cast<DWORD>(op->internalBuf.size());
    }

    if (op->isSend) {
        bool ntError = ((ntStatus & 0xC0000000u) == 0xC0000000u);
        if (!nativeOk || ntError) {
            op->finalOk = false;
            op->adjustedBytes = 0;
            op->finalNtStatus = (ntStatus != 0 && ntStatus != kStatusPending) ? op->nativeOv.Internal : kStatusCancelled;
            op->finalWin32Error = (nativeWin32Err != 0) ? nativeWin32Err : MapNtStatusToWin32(ntStatus);
            op->finalWsaError = (nativeWsaErr != 0) ? nativeWsaErr : MapNtStatusToWsa(ntStatus);
            op->finalFlags = rawFlags;
        }
        else {
            op->finalOk = true;
            op->adjustedBytes = (rawBytes >= op->sendHeaderLen)
                                    ? static_cast<DWORD>(rawBytes - op->sendHeaderLen)
                                    : 0;
            op->finalNtStatus = kStatusSuccess;
            op->finalWin32Error = 0;
            op->finalWsaError = 0;
            op->finalFlags = rawFlags;
        }
    }
    else {
        bool nativeTruncated = (ntStatus == kStatusBufferOverflow) ||
                               (!nativeOk && (nativeWsaErr == WSAEMSGSIZE || nativeWin32Err == ERROR_MORE_DATA));
        bool ntError = ((ntStatus & 0xC0000000u) == 0xC0000000u);
        bool nativeFatal = !nativeTruncated && (!nativeOk || ntError);

        if (nativeFatal) {
            op->finalOk = false;
            op->adjustedBytes = 0;
            op->finalNtStatus = (ntStatus != 0 && ntStatus != kStatusPending) ? op->nativeOv.Internal : kStatusCancelled;
            op->finalWin32Error = (nativeWin32Err != 0) ? nativeWin32Err : MapNtStatusToWin32(ntStatus);
            op->finalWsaError = (nativeWsaErr != 0) ? nativeWsaErr : MapNtStatusToWsa(ntStatus);
            op->finalFlags = rawFlags;
        }
        else {
            RecvDecodeOutcome decoded = DecodeRecvPayload(*op, rawBytes, nativeTruncated);
            if (decoded.addrTooSmall) {
                op->finalOk = false;
                op->adjustedBytes = 0;
                op->finalNtStatus = kStatusBufferTooSmall;
                op->finalWsaError = WSAEFAULT;
                op->finalWin32Error = WSAEFAULT;
                op->finalFlags = rawFlags;
            }
            else if (decoded.truncated) {
                op->finalOk = false;
                op->adjustedBytes = decoded.copiedBytes;
                op->finalNtStatus = kStatusBufferOverflow;
                op->finalWsaError = WSAEMSGSIZE;
                op->finalWin32Error = ERROR_MORE_DATA;
                // Preserve provider UDP flags without fabricating MSG_PARTIAL where Winsock leaves 0
                op->finalFlags = rawFlags;
            }
            else {
                op->finalOk = true;
                op->adjustedBytes = decoded.copiedBytes;
                op->finalNtStatus = kStatusSuccess;
                op->finalWsaError = 0;
                op->finalWin32Error = 0;
                op->finalFlags = rawFlags;
            }
        }
    }

    // Publish payload/address/InternalHigh FIRST, release fence, then publish terminal Internal LAST (R4)!
    if (op->callerOv != nullptr) {
        op->callerOv->InternalHigh = op->adjustedBytes;
        std::atomic_thread_fence(std::memory_order_release);
        *reinterpret_cast<volatile ULONG_PTR*>(&op->callerOv->Internal) = op->finalNtStatus;
    }

    if (allowSignalEvent && !op->hasApc && op->userEvent != nullptr && !op->eventSignaled) {
        ::SetEvent(op->userEvent);
        op->eventSignaled = true;
    }

    op->finalized = true;
}

void CALLBACK UdpEventWaitCallback(PTP_CALLBACK_INSTANCE /*Instance*/,
                                   PVOID Context,
                                   PTP_WAIT Wait,
                                   TP_WAIT_RESULT /*WaitResult*/) {
    auto* rawOp = static_cast<PendingUdpOp*>(Context);
    if (rawOp == nullptr) {
        return;
    }

    std::shared_ptr<PendingUdpOp> self = std::move(rawOp->tpSelfRef);
    if (!self) {
        return;
    }

    self->tpWait = nullptr;
    ::CloseThreadpoolWait(Wait);

    FinalizeOp(self, false, 0, 0, 0, self->internalFlags, /*useNativeOvStatus=*/true, /*allowSignalEvent=*/true);

    // Always retire callerOv immediately; retire nativeOv too unless an IOCP packet will still arrive.
    RetirePendingOp(self, /*eraseNative=*/!self->expectsIocp, /*eraseCaller=*/true);
}

void CALLBACK UdpApcCompletionRoutine(DWORD dwError,
                                      DWORD cbTransferred,
                                      LPWSAOVERLAPPED lpOverlapped,
                                      DWORD dwFlags) {
    auto op = FindAndPopByNativeOv(lpOverlapped);
    if (!op) {
        return;
    }

    DWORD win32Err = (dwError == WSAEMSGSIZE) ? ERROR_MORE_DATA : dwError;
    FinalizeOp(op, dwError == 0, win32Err, dwError, cbTransferred, dwFlags,
               /*useNativeOvStatus=*/false, /*allowSignalEvent=*/false);

    if (op->userCompletionRoutine != nullptr) {
        op->userCompletionRoutine(op->finalWsaError, op->adjustedBytes, op->callerOv, op->finalFlags);
    }
}

bool InitOverlappedOpBridge(const std::shared_ptr<PendingUdpOp>& op,
                            SOCKET s,
                            uint64_t sockGen,
                            const std::shared_ptr<SocketRelaySet>& relaySet,
                            LPOVERLAPPED callerOv,
                            LPWSAOVERLAPPED_COMPLETION_ROUTINE userRoutine) {
    op->sock = s;
    op->sockGen = sockGen;
    op->relaySet = relaySet;
    op->callerOv = callerOv;
    op->userCompletionRoutine = userRoutine;
    op->hasApc = (userRoutine != nullptr);

    if (callerOv != nullptr) {
        callerOv->InternalHigh = 0;
        std::atomic_thread_fence(std::memory_order_release);
        *reinterpret_cast<volatile ULONG_PTR*>(&callerOv->Internal) = kStatusPending;
    }

    // R6: When an APC completion routine is provided, Winsock ignores callerOv->hEvent completely!
    if (op->hasApc) {
        op->userEvent = nullptr;
        op->suppressIocp = false;
        op->expectsIocp = false;
        op->nativeOv.hEvent = nullptr;
        return true;
    }

    if (callerOv != nullptr) {
        HANDLE rawEv = callerOv->hEvent;
        op->suppressIocp = ((reinterpret_cast<ULONG_PTR>(rawEv) & 1ULL) != 0);
        op->userEvent = reinterpret_cast<HANDLE>(reinterpret_cast<ULONG_PTR>(rawEv) & ~1ULL);
    }

    op->expectsIocp = (!op->suppressIocp && IsIocpBoundSocket(reinterpret_cast<HANDLE>(s)));

    // Bridge via privateEvent + ThreadpoolWait whenever caller passed an event OR socket is NOT IOCP-bound
    // (covers event-only F2, hybrid event+IOCP, low-bit hEvent|1, AND polling-only HasOverlappedIoCompleted R3!).
    bool needEventBridge = (op->userEvent != nullptr) || (!op->expectsIocp);
    if (needEventBridge) {
        if (op->userEvent != nullptr) {
            ::ResetEvent(op->userEvent);
        }
        op->privateEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (op->privateEvent == nullptr) {
            return false;
        }
        op->tpWait = ::CreateThreadpoolWait(UdpEventWaitCallback, op.get(), nullptr);
        if (op->tpWait == nullptr) {
            return false;
        }
        op->nativeOv.hEvent = op->suppressIocp
                                  ? reinterpret_cast<HANDLE>(reinterpret_cast<ULONG_PTR>(op->privateEvent) | 1ULL)
                                  : op->privateEvent;
    }
    else {
        op->nativeOv.hEvent = nullptr;
    }

    return true;
}

// ============================================================================
// Hooked Winsock & Kernel32 Functions
// ============================================================================
SOCKET WSAAPI MyWSASocketA(int af, int type, int protocol,
                           LPWSAPROTOCOL_INFOA lpProtocolInfo, GROUP g, DWORD dwFlags) {
    SOCKET sock = pOriginalWSASocketA(af, type, protocol, lpProtocolInfo, g, dwFlags);
    if (sock != INVALID_SOCKET && type == SOCK_DGRAM) {
        NotifyUdpSocketCreated(sock);
    }
    return sock;
}

int WSAAPI MyWSASendTo(
    SOCKET s,
    LPWSABUF lpBuffers,
    DWORD dwBufferCount,
    LPDWORD lpNumberOfBytesSent,
    DWORD dwFlags,
    const struct sockaddr* lpTo,
    int iToLen,
    LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {

    if (!g_voiceProcess.load(std::memory_order_relaxed) || t_inUdpHook || !IsUdpSocketCached(s)) {
        return pOriginalWSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent,
                                  dwFlags, lpTo, iToLen, lpOverlapped, lpCompletionRoutine);
    }

    UdpRuntimeConfig cfg = GetCachedUdpConfig();
    if (cfg.mode == UdpProxyMode::Off || !IsVoiceUdpCandidate(lpTo, iToLen, cfg.allowLoopback)) {
        return pOriginalWSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent,
                                  dwFlags, lpTo, iToLen, lpOverlapped, lpCompletionRoutine);
    }

    if (lpBuffers == nullptr && dwBufferCount > 0) {
        return pOriginalWSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent,
                                  dwFlags, lpTo, iToLen, lpOverlapped, lpCompletionRoutine);
    }

    // Invalid overlapped combination -> let native Winsock validate
    if (lpOverlapped == nullptr && lpCompletionRoutine != nullptr) {
        return pOriginalWSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent,
                                  dwFlags, lpTo, iToLen, lpOverlapped, lpCompletionRoutine);
    }

    ScopedUdpHookGuard guard;

    bool useSocks5 = ShouldUseSocks5ForSocket(s, cfg);
    bool canWrapOv = (lpOverlapped == nullptr) || CanWrapOverlappedUdpSocket(s);

    // Route 2: Try SOCKS5 UDP ASSOCIATE when eligible, unconnected, and safe to wrap
    if (useSocks5 && canWrapOv && !IsConnectedUdpSocket(s)) {
        // Overflow-safe scatter-gather payload size bound BEFORE handshake/allocation/copying
        size_t totalPayload = 0;
        for (DWORD i = 0; i < dwBufferCount; ++i) {
            size_t segLen = lpBuffers[i].len;
            if (segLen > kMaxSocks5UdpPayload - totalPayload) {
                ::WSASetLastError(WSAEMSGSIZE);
                return SOCKET_ERROR;
            }
            totalPayload += segLen;
        }

        uint64_t sockGen = GetSocketGeneration(s);
        auto assoc = GetOrCreateAssociation(s, sockGen, cfg);
        if (assoc) {
            const auto* dstSin = reinterpret_cast<const sockaddr_in*>(lpTo);

            // Synchronous send
            if (lpOverlapped == nullptr) {
                char hdr[kSocks5Ipv4HeaderLen];
                BuildSocks5Ipv4Header(hdr, dstSin);
                std::vector<WSABUF> scatter;
                scatter.reserve(1 + dwBufferCount);
                WSABUF hdrBuf{ static_cast<ULONG>(kSocks5Ipv4HeaderLen), hdr };
                scatter.push_back(hdrBuf);
                for (DWORD i = 0; i < dwBufferCount; ++i) {
                    scatter.push_back(lpBuffers[i]);
                }

                DWORD rawSent = 0;
                int ret = pOriginalWSASendTo(s, scatter.data(), static_cast<DWORD>(scatter.size()),
                                             &rawSent, dwFlags,
                                             reinterpret_cast<const sockaddr*>(&assoc->socksUdpAddr),
                                             sizeof(sockaddr_in), nullptr, nullptr);
                if (ret == 0 && lpNumberOfBytesSent != nullptr) {
                    *lpNumberOfBytesSent = (rawSent >= kSocks5Ipv4HeaderLen)
                                               ? static_cast<DWORD>(rawSent - kSocks5Ipv4HeaderLen)
                                               : 0;
                }
                return ret;
            }

            // Overlapped send (IOCP / Event / Polling / APC) using private nativeOv
            auto slot = GetOrCreateAssocSlot(s, sockGen);
            auto op = std::make_shared<PendingUdpOp>();
            op->isSend = true;
            op->sendHeaderLen = kSocks5Ipv4HeaderLen;
            if (!InitOverlappedOpBridge(op, s, sockGen, slot->relaySet, lpOverlapped, lpCompletionRoutine)) {
                ::WSASetLastError(WSAENOBUFS);
                return SOCKET_ERROR;
            }

            op->internalBuf.resize(kSocks5Ipv4HeaderLen + totalPayload);
            BuildSocks5Ipv4Header(op->internalBuf.data(), dstSin);

            size_t offset = kSocks5Ipv4HeaderLen;
            for (DWORD i = 0; i < dwBufferCount; ++i) {
                if (lpBuffers[i].buf != nullptr && lpBuffers[i].len > 0) {
                    std::memcpy(op->internalBuf.data() + offset, lpBuffers[i].buf, lpBuffers[i].len);
                    offset += lpBuffers[i].len;
                }
            }
            op->internalWsaBuf.buf = op->internalBuf.data();
            op->internalWsaBuf.len = static_cast<ULONG>(op->internalBuf.size());

            RegisterPendingOp(op);

            LPWSAOVERLAPPED_COMPLETION_ROUTINE routine =
                (lpCompletionRoutine != nullptr) ? UdpApcCompletionRoutine : nullptr;

            DWORD rawSent = 0;
            int ret = pOriginalWSASendTo(s, &op->internalWsaBuf, 1, &rawSent, dwFlags,
                                         reinterpret_cast<const sockaddr*>(&assoc->socksUdpAddr),
                                         sizeof(sockaddr_in), &op->nativeOv, routine);

            if (ret == 0) {
                FinalizeOp(op, true, 0, 0, rawSent, 0, /*useNativeOvStatus=*/false, /*allowSignalEvent=*/true);
                if (lpNumberOfBytesSent != nullptr) {
                    *lpNumberOfBytesSent = op->adjustedBytes;
                }
                bool skipPort = IsSkipCompletionPortOnSuccess(reinterpret_cast<HANDLE>(s));
                if (!op->hasApc && (!op->expectsIocp || skipPort)) {
                    RetirePendingOp(op, /*eraseNative=*/true, /*eraseCaller=*/true);
                }
            }
            else {
                int err = ::WSAGetLastError();
                if (err == WSA_IO_PENDING) {
                    if (op->tpWait != nullptr && op->privateEvent != nullptr) {
                        op->tpSelfRef = op;
                        ::SetThreadpoolWait(op->tpWait, op->privateEvent, nullptr);
                    }
                    ::WSASetLastError(WSA_IO_PENDING);
                }
                else {
                    RetirePendingOp(op, /*eraseNative=*/true, /*eraseCaller=*/true);
                    ::WSASetLastError(err);
                }
            }
            return ret;
        }
    }

    if (cfg.mode == UdpProxyMode::Socks5) {
        return pOriginalWSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent,
                                  dwFlags, lpTo, iToLen, lpOverlapped, lpCompletionRoutine);
    }

    // Route 1: Direct UDP DPI Preamble / Decoy (zero overlapped interference!)
    const char* firstData = (dwBufferCount > 0 && lpBuffers != nullptr) ? lpBuffers[0].buf : nullptr;
    size_t firstLen = (dwBufferCount > 0 && lpBuffers != nullptr) ? lpBuffers[0].len : 0;
    g_dpiEngine.MaybeSendPreamble(s, lpTo, iToLen, firstData, firstLen, cfg, pOriginalSendTo);

    return pOriginalWSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent,
                              dwFlags, lpTo, iToLen, lpOverlapped, lpCompletionRoutine);
}

int WSAAPI MySendTo(SOCKET s, const char* buf, int len, int flags,
                    const struct sockaddr* to, int tolen) {
    if (!g_voiceProcess.load(std::memory_order_relaxed) || t_inUdpHook || !IsUdpSocketCached(s)) {
        return pOriginalSendTo(s, buf, len, flags, to, tolen);
    }

    UdpRuntimeConfig cfg = GetCachedUdpConfig();
    if (cfg.mode == UdpProxyMode::Off || !IsVoiceUdpCandidate(to, tolen, cfg.allowLoopback)) {
        return pOriginalSendTo(s, buf, len, flags, to, tolen);
    }

    if (len < 0) {
        return pOriginalSendTo(s, buf, len, flags, to, tolen);
    }

    ScopedUdpHookGuard guard;

    if (ShouldUseSocks5ForSocket(s, cfg) && !IsConnectedUdpSocket(s)) {
        if (static_cast<size_t>(len) > kMaxSocks5UdpPayload) {
            ::WSASetLastError(WSAEMSGSIZE);
            return SOCKET_ERROR;
        }
        uint64_t sockGen = GetSocketGeneration(s);
        auto assoc = GetOrCreateAssociation(s, sockGen, cfg);
        if (assoc) {
            const auto* dstSin = reinterpret_cast<const sockaddr_in*>(to);
            std::vector<char> wrapped(kSocks5Ipv4HeaderLen + static_cast<size_t>(len));
            BuildSocks5Ipv4Header(wrapped.data(), dstSin);
            if (len > 0 && buf != nullptr) {
                std::memcpy(wrapped.data() + kSocks5Ipv4HeaderLen, buf, static_cast<size_t>(len));
            }
            int sent = pOriginalSendTo(s, wrapped.data(), static_cast<int>(wrapped.size()), flags,
                                       reinterpret_cast<const sockaddr*>(&assoc->socksUdpAddr),
                                       sizeof(sockaddr_in));
            if (sent == SOCKET_ERROR) {
                return SOCKET_ERROR;
            }
            return (sent >= static_cast<int>(kSocks5Ipv4HeaderLen))
                       ? (sent - static_cast<int>(kSocks5Ipv4HeaderLen))
                       : 0;
        }
    }

    if (cfg.mode == UdpProxyMode::Socks5) {
        return pOriginalSendTo(s, buf, len, flags, to, tolen);
    }

    g_dpiEngine.MaybeSendPreamble(s, to, tolen, buf, static_cast<size_t>(len), cfg, pOriginalSendTo);
    return pOriginalSendTo(s, buf, len, flags, to, tolen);
}

int WSAAPI MyWSARecvFrom(
    SOCKET s,
    LPWSABUF lpBuffers,
    DWORD dwBufferCount,
    LPDWORD lpNumberOfBytesRecvd,
    LPDWORD lpFlags,
    struct sockaddr* lpFrom,
    LPINT lpFromlen,
    LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {

    if (!g_voiceProcess.load(std::memory_order_relaxed) || t_inUdpHook || !IsUdpSocketCached(s)) {
        return pOriginalWSARecvFrom(s, lpBuffers, dwBufferCount, lpNumberOfBytesRecvd,
                                    lpFlags, lpFrom, lpFromlen, lpOverlapped, lpCompletionRoutine);
    }

    UdpRuntimeConfig cfg = GetCachedUdpConfig();
    if (!ShouldUseSocks5ForSocket(s, cfg)) {
        return pOriginalWSARecvFrom(s, lpBuffers, dwBufferCount, lpNumberOfBytesRecvd,
                                    lpFlags, lpFrom, lpFromlen, lpOverlapped, lpCompletionRoutine);
    }

    if (lpBuffers == nullptr && dwBufferCount > 0) {
        return pOriginalWSARecvFrom(s, lpBuffers, dwBufferCount, lpNumberOfBytesRecvd,
                                    lpFlags, lpFrom, lpFromlen, lpOverlapped, lpCompletionRoutine);
    }

    if (lpOverlapped == nullptr && lpCompletionRoutine != nullptr) {
        return pOriginalWSARecvFrom(s, lpBuffers, dwBufferCount, lpNumberOfBytesRecvd,
                                    lpFlags, lpFrom, lpFromlen, lpOverlapped, lpCompletionRoutine);
    }

    if (lpOverlapped != nullptr && !CanWrapOverlappedUdpSocket(s)) {
        return pOriginalWSARecvFrom(s, lpBuffers, dwBufferCount, lpNumberOfBytesRecvd,
                                    lpFlags, lpFrom, lpFromlen, lpOverlapped, lpCompletionRoutine);
    }

    ScopedUdpHookGuard guard;

    uint64_t sockGen = GetSocketGeneration(s);
    auto slot = GetOrCreateAssocSlot(s, sockGen);

    size_t totalUserCap = 0;
    for (DWORD i = 0; i < dwBufferCount; ++i) {
        size_t seg = lpBuffers[i].len;
        if (seg > kMaxUdpRecvAlloc - totalUserCap) {
            totalUserCap = kMaxUdpRecvAlloc;
            break;
        }
        totalUserCap += seg;
    }
    size_t allocLen = totalUserCap + 512;
    if (allocLen < 2048) allocLen = 2048;
    if (allocLen > kMaxUdpRecvAlloc) allocLen = kMaxUdpRecvAlloc;

    // Synchronous receive (loop to genuinely drop malformed/fragmented relay frames per RFC 1928 §7)
    if (lpOverlapped == nullptr) {
        std::vector<char> tempBuf(allocLen);
        for (int attempt = 0; attempt < 16; ++attempt) {
            WSABUF wbuf{ static_cast<ULONG>(tempBuf.size()), tempBuf.data() };
            sockaddr_storage recvFrom{};
            int recvFromLen = sizeof(recvFrom);
            DWORD rawRecvd = 0;
            DWORD flagsVal = (lpFlags != nullptr) ? *lpFlags : 0;

            int ret = pOriginalWSARecvFrom(s, &wbuf, 1, &rawRecvd, &flagsVal,
                                           reinterpret_cast<sockaddr*>(&recvFrom), &recvFromLen,
                                           nullptr, nullptr);
            int nativeErr = (ret == SOCKET_ERROR) ? ::WSAGetLastError() : 0;
            bool nativeTruncated = (ret == SOCKET_ERROR && nativeErr == WSAEMSGSIZE);
            if (ret == 0 || nativeTruncated) {
                if (nativeTruncated && rawRecvd == 0) {
                    rawRecvd = static_cast<DWORD>(tempBuf.size());
                }
                PendingUdpOp syncOp;
                syncOp.sock = s;
                syncOp.sockGen = sockGen;
                syncOp.relaySet = slot->relaySet;
                syncOp.userBufs.assign(lpBuffers, lpBuffers + dwBufferCount);
                syncOp.userFrom = lpFrom;
                syncOp.userFromLen = lpFromlen;
                syncOp.internalBuf = tempBuf;
                syncOp.internalFrom = recvFrom;
                syncOp.internalFromLen = recvFromLen;

                RecvDecodeOutcome decoded = DecodeRecvPayload(syncOp, rawRecvd, nativeTruncated);
                if (decoded.discardedMalformedRelay) {
                    continue;
                }
                if (lpFlags != nullptr) {
                    *lpFlags = flagsVal;
                }
                if (decoded.addrTooSmall) {
                    ::WSASetLastError(WSAEFAULT);
                    return SOCKET_ERROR;
                }
                if (lpNumberOfBytesRecvd != nullptr) {
                    *lpNumberOfBytesRecvd = decoded.copiedBytes;
                }
                if (decoded.truncated) {
                    ::WSASetLastError(WSAEMSGSIZE);
                    return SOCKET_ERROR;
                }
                return 0;
            }
            if (lpFlags != nullptr) {
                *lpFlags = flagsVal;
            }
            ::WSASetLastError(nativeErr);
            return ret;
        }
        ::WSASetLastError(WSAEWOULDBLOCK);
        return SOCKET_ERROR;
    }

    // Overlapped receive (IOCP / Event / Polling / APC)
    auto op = std::make_shared<PendingUdpOp>();
    op->isSend = false;
    if (!InitOverlappedOpBridge(op, s, sockGen, slot->relaySet, lpOverlapped, lpCompletionRoutine)) {
        ::WSASetLastError(WSAENOBUFS);
        return SOCKET_ERROR;
    }

    op->userBufs.assign(lpBuffers, lpBuffers + dwBufferCount);
    op->userFrom = lpFrom;
    op->userFromLen = lpFromlen;
    op->internalBuf.resize(allocLen);
    op->internalWsaBuf.buf = op->internalBuf.data();
    op->internalWsaBuf.len = static_cast<ULONG>(op->internalBuf.size());
    op->internalFromLen = sizeof(sockaddr_storage);
    op->internalFlags = (lpFlags != nullptr) ? *lpFlags : 0;

    RegisterPendingOp(op);

    LPWSAOVERLAPPED_COMPLETION_ROUTINE routine =
        (lpCompletionRoutine != nullptr) ? UdpApcCompletionRoutine : nullptr;

    DWORD rawRecvd = 0;
    int ret = pOriginalWSARecvFrom(s, &op->internalWsaBuf, 1, &rawRecvd, &op->internalFlags,
                                   reinterpret_cast<sockaddr*>(&op->internalFrom), &op->internalFromLen,
                                   &op->nativeOv, routine);

    if (ret == 0) {
        // Compute logical result BEFORE deciding whether to signal userEvent (R7)!
        FinalizeOp(op, true, 0, 0, rawRecvd, op->internalFlags,
                   /*useNativeOvStatus=*/false, /*allowSignalEvent=*/false);
        if (lpFlags != nullptr) {
            *lpFlags = op->finalFlags;
        }
        bool skipPort = IsSkipCompletionPortOnSuccess(reinterpret_cast<HANDLE>(s));

        if (!op->hasApc && (!op->expectsIocp || skipPort)) {
            RetirePendingOp(op, /*eraseNative=*/true, /*eraseCaller=*/true);
            if (op->finalOk) {
                if (lpNumberOfBytesRecvd != nullptr) {
                    *lpNumberOfBytesRecvd = op->adjustedBytes;
                }
                SignalUserEventIfNeeded(op);
                return 0;
            }
            // Synthetic truncation/error on inline shadow success (R7):
            if (!op->expectsIocp) {
                // Event-only / low-bit / polling-only: match native Windows by reporting WSA_IO_PENDING
                // with callerOv status=STATUS_BUFFER_OVERFLOW and event signalled (never dual error + event!)
                SignalUserEventIfNeeded(op);
                ::WSASetLastError(WSA_IO_PENDING);
                return SOCKET_ERROR;
            }
            // IOCP + FILE_SKIP_COMPLETION_PORT_ON_SUCCESS: no IOCP packet was queued; return immediate error without signalling event
            if (lpNumberOfBytesRecvd != nullptr) {
                *lpNumberOfBytesRecvd = op->adjustedBytes;
            }
            ::WSASetLastError(op->finalWsaError);
            return SOCKET_ERROR;
        }

        // IOCP packet or APC IS queued: if decoded result is an error/truncation (e.g. WSAEMSGSIZE),
        // return SOCKET_ERROR + WSA_IO_PENDING so initiation never contradicts the queued failure completion (DP-F1)!
        if (!op->finalOk) {
            SignalUserEventIfNeeded(op);
            ::WSASetLastError(WSA_IO_PENDING);
            return SOCKET_ERROR;
        }
        if (lpNumberOfBytesRecvd != nullptr) {
            *lpNumberOfBytesRecvd = op->adjustedBytes;
        }
        SignalUserEventIfNeeded(op);
        return 0;
    }

    int err = ::WSAGetLastError();
    if (err == WSA_IO_PENDING) {
        if (op->tpWait != nullptr && op->privateEvent != nullptr) {
            op->tpSelfRef = op;
            ::SetThreadpoolWait(op->tpWait, op->privateEvent, nullptr);
        }
        ::WSASetLastError(WSA_IO_PENDING);
        return SOCKET_ERROR;
    }

    if (err == WSAEMSGSIZE) {
        DWORD prefixBytes = (rawRecvd > 0) ? rawRecvd : static_cast<DWORD>(op->internalBuf.size());
        FinalizeOp(op, false, ERROR_MORE_DATA, WSAEMSGSIZE, prefixBytes, op->internalFlags,
                   /*useNativeOvStatus=*/false, /*allowSignalEvent=*/false);
        if (lpFlags != nullptr) *lpFlags = op->finalFlags;
        if (lpNumberOfBytesRecvd != nullptr) *lpNumberOfBytesRecvd = op->adjustedBytes;
        RetirePendingOp(op, /*eraseNative=*/true, /*eraseCaller=*/true);
        ::WSASetLastError(op->finalWsaError != 0 ? op->finalWsaError : WSAEMSGSIZE);
        return SOCKET_ERROR;
    }

    RetirePendingOp(op, /*eraseNative=*/true, /*eraseCaller=*/true);
    ::WSASetLastError(err);
    return SOCKET_ERROR;
}

int WSAAPI MyRecvFrom(SOCKET s, char* buf, int len, int flags,
                      struct sockaddr* from, int* fromlen) {
    if (!g_voiceProcess.load(std::memory_order_relaxed) || t_inUdpHook || !IsUdpSocketCached(s)) {
        return pOriginalRecvFrom(s, buf, len, flags, from, fromlen);
    }

    UdpRuntimeConfig cfg = GetCachedUdpConfig();
    if (!ShouldUseSocks5ForSocket(s, cfg)) {
        return pOriginalRecvFrom(s, buf, len, flags, from, fromlen);
    }

    if (len < 0) {
        return pOriginalRecvFrom(s, buf, len, flags, from, fromlen);
    }

    ScopedUdpHookGuard guard;

    uint64_t sockGen = GetSocketGeneration(s);
    auto slot = GetOrCreateAssocSlot(s, sockGen);
    size_t userCap = static_cast<size_t>(len);
    size_t allocLen = (std::min)(kMaxUdpRecvAlloc, (std::max)(static_cast<size_t>(2048), userCap + 512));
    std::vector<char> tempBuf(allocLen);
    for (int attempt = 0; attempt < 16; ++attempt) {
        sockaddr_storage recvFrom{};
        int recvFromLen = sizeof(recvFrom);

        int rawRecvd = pOriginalRecvFrom(s, tempBuf.data(), static_cast<int>(tempBuf.size()), flags,
                                         reinterpret_cast<sockaddr*>(&recvFrom), &recvFromLen);
        int nativeErr = (rawRecvd == SOCKET_ERROR) ? ::WSAGetLastError() : 0;
        bool nativeTruncated = (rawRecvd == SOCKET_ERROR && nativeErr == WSAEMSGSIZE);

        if (rawRecvd == SOCKET_ERROR && !nativeTruncated) {
            ::WSASetLastError(nativeErr);
            return SOCKET_ERROR;
        }

        DWORD actualRaw = nativeTruncated ? static_cast<DWORD>(tempBuf.size()) : static_cast<DWORD>(rawRecvd);

        PendingUdpOp syncOp;
        syncOp.sock = s;
        syncOp.sockGen = sockGen;
        syncOp.relaySet = slot->relaySet;
        WSABUF wb{ static_cast<ULONG>(userCap), buf };
        syncOp.userBufs.push_back(wb);
        syncOp.userFrom = from;
        syncOp.userFromLen = fromlen;
        syncOp.internalBuf = tempBuf;
        syncOp.internalFrom = recvFrom;
        syncOp.internalFromLen = recvFromLen;

        RecvDecodeOutcome decoded = DecodeRecvPayload(syncOp, actualRaw, nativeTruncated);
        if (decoded.discardedMalformedRelay) {
            continue;
        }
        if (decoded.addrTooSmall) {
            ::WSASetLastError(WSAEFAULT);
            return SOCKET_ERROR;
        }
        if (decoded.truncated) {
            ::WSASetLastError(WSAEMSGSIZE);
            return SOCKET_ERROR;
        }
        return static_cast<int>(decoded.copiedBytes);
    }
    ::WSASetLastError(WSAEWOULDBLOCK);
    return SOCKET_ERROR;
}

int WSAAPI MyCloseSocket(SOCKET s) {
    if (!t_inUdpHook && s != INVALID_SOCKET) {
        NotifyWsSocketClosed(s);

        uint64_t oldGen = 0;
        {
            std::lock_guard<std::mutex> lock(g_sockMetaMutex);
            oldGen = g_socketGenerations[s];
            g_socketGenerations[s] = oldGen + 1;
            g_udpSocketCache.erase(s);
            g_trackedUdpSockets.erase(s);
            g_pinnedSocks5Policy.erase(s);
            g_skipPortOnSuccessHandles.erase(reinterpret_cast<HANDLE>(s));
            g_iocpBoundSockets.erase(reinterpret_cast<HANDLE>(s));
            g_tpIoSockets.erase(reinterpret_cast<HANDLE>(s));
        }

        std::shared_ptr<UdpAssociation> assocToClose;
        {
            std::lock_guard<std::mutex> lock(g_assocMutex);
            auto it = g_assocSlots.find(s);
            if (it != g_assocSlots.end()) {
                assocToClose = std::move(it->second->current);
                g_assocSlots.erase(it);
            }
        }
        if (assocToClose) {
            assocToClose->CloseControlSocket();
        }

        if (g_pendingOpCount.load(std::memory_order_acquire) > 0) {
            ULONGLONG now = ::GetTickCount64();
            std::lock_guard<std::mutex> lock(g_pendingMutex);
            for (auto& kv : g_nativeOvMap) {
                if (kv.second->sock == s && kv.second->sockGen == oldGen && kv.second->closedAt == 0) {
                    kv.second->closedAt = now;
                }
            }
        }

        g_dpiEngine.OnSocketClosed(s);
    }

    return pOriginalCloseSocket(s);
}

BOOL WINAPI MySetFileCompletionNotificationModes(HANDLE FileHandle, UCHAR Flags) {
    BOOL ok = pOriginalSetFileCompletionNotificationModes(FileHandle, Flags);
    if (ok && (Flags & FILE_SKIP_COMPLETION_PORT_ON_SUCCESS)) {
        DWORD savedErr = ::GetLastError();
        if (IsUdpSocketCached(reinterpret_cast<SOCKET>(FileHandle))) {
            std::lock_guard<std::mutex> lock(g_sockMetaMutex);
            g_skipPortOnSuccessHandles.insert(FileHandle);
        }
        ::SetLastError(savedErr);
    }
    return ok;
}

HANDLE WINAPI MyCreateIoCompletionPort(
    HANDLE FileHandle,
    HANDLE ExistingCompletionPort,
    ULONG_PTR CompletionKey,
    DWORD NumberOfConcurrentThreads) {

    HANDLE res = pOriginalCreateIoCompletionPort(FileHandle, ExistingCompletionPort, CompletionKey, NumberOfConcurrentThreads);
    if (res != nullptr && FileHandle != INVALID_HANDLE_VALUE) {
        DWORD savedErr = ::GetLastError();
        if (IsUdpSocketCached(reinterpret_cast<SOCKET>(FileHandle))) {
            std::lock_guard<std::mutex> lock(g_sockMetaMutex);
            g_iocpBoundSockets.insert(FileHandle);
        }
        ::SetLastError(savedErr);
    }
    return res;
}

PTP_IO WINAPI MyCreateThreadpoolIo(
    HANDLE fl,
    PTP_WIN32_IO_CALLBACK pfnio,
    PVOID pv,
    PTP_CALLBACK_ENVIRON pcbe) {

    PTP_IO res = pOriginalCreateThreadpoolIo(fl, pfnio, pv, pcbe);
    if (res != nullptr && fl != INVALID_HANDLE_VALUE && fl != nullptr) {
        DWORD savedErr = ::GetLastError();
        if (IsUdpSocketCached(reinterpret_cast<SOCKET>(fl))) {
            std::lock_guard<std::mutex> lock(g_sockMetaMutex);
            g_tpIoSockets.insert(fl);
        }
        ::SetLastError(savedErr);
    }
    return res;
}

BOOL WINAPI MyCancelIoEx(HANDLE hFile, LPOVERLAPPED lpOverlapped) {
    if (g_voiceProcess.load(std::memory_order_relaxed) &&
        lpOverlapped != nullptr && g_pendingOpCount.load(std::memory_order_acquire) > 0) {
        auto op = LookupByCallerOvForHandle(lpOverlapped, hFile);
        if (op) {
            return pOriginalCancelIoEx(hFile, &op->nativeOv);
        }
    }
    return pOriginalCancelIoEx(hFile, lpOverlapped);
}

BOOL WINAPI MyGetQueuedCompletionStatus(
    HANDLE CompletionPort,
    LPDWORD lpNumberOfBytesTransferred,
    PULONG_PTR lpCompletionKey,
    LPOVERLAPPED* lpOverlapped,
    DWORD dwMilliseconds) {

    BOOL ok = pOriginalGetQueuedCompletionStatus(CompletionPort, lpNumberOfBytesTransferred,
                                                 lpCompletionKey, lpOverlapped, dwMilliseconds);
    if (g_voiceProcess.load(std::memory_order_relaxed) &&
        lpOverlapped != nullptr && *lpOverlapped != nullptr &&
        g_pendingOpCount.load(std::memory_order_acquire) > 0) {
        DWORD nativeErr = ok ? 0 : ::GetLastError();
        auto op = FindAndPopByNativeOv(*lpOverlapped);
        if (op) {
            DWORD rawBytes = (lpNumberOfBytesTransferred != nullptr)
                                 ? *lpNumberOfBytesTransferred
                                 : static_cast<DWORD>(op->nativeOv.InternalHigh);
            FinalizeOp(op, ok != FALSE, nativeErr, 0, rawBytes, op->internalFlags,
                       /*useNativeOvStatus=*/false, /*allowSignalEvent=*/true);

            *lpOverlapped = op->callerOv;
            if (lpNumberOfBytesTransferred != nullptr) {
                *lpNumberOfBytesTransferred = op->adjustedBytes;
            }
            if (op->finalOk) {
                return TRUE;
            }
            ::SetLastError(op->finalWin32Error != 0 ? op->finalWin32Error : nativeErr);
            return FALSE;
        }
        if (!ok) {
            ::SetLastError(nativeErr);
        }
    }
    return ok;
}

BOOL WINAPI MyGetQueuedCompletionStatusEx(
    HANDLE CompletionPort,
    LPOVERLAPPED_ENTRY lpCompletionPortEntries,
    ULONG ulCount,
    PULONG ulNumEntriesRemoved,
    DWORD dwMilliseconds,
    BOOL fAlertable) {

    BOOL ok = pOriginalGetQueuedCompletionStatusEx(CompletionPort, lpCompletionPortEntries,
                                                   ulCount, ulNumEntriesRemoved,
                                                   dwMilliseconds, fAlertable);
    if (ok && g_voiceProcess.load(std::memory_order_relaxed) &&
        lpCompletionPortEntries != nullptr && ulNumEntriesRemoved != nullptr &&
        g_pendingOpCount.load(std::memory_order_acquire) > 0) {
        DWORD savedErr = ::GetLastError();
        ULONG count = *ulNumEntriesRemoved;
        for (ULONG i = 0; i < count; ++i) {
            LPOVERLAPPED ov = lpCompletionPortEntries[i].lpOverlapped;
            if (ov == nullptr) continue;

            auto op = FindAndPopByNativeOv(ov);
            if (!op) continue;

            uint32_t entryStatus = static_cast<uint32_t>(lpCompletionPortEntries[i].Internal);
            bool entryOk = (entryStatus == kStatusSuccess);
            DWORD entryWin32 = entryOk ? 0 : MapNtStatusToWin32(entryStatus);
            DWORD entryWsa = entryOk ? 0 : MapNtStatusToWsa(entryStatus);
            DWORD rawBytes = lpCompletionPortEntries[i].dwNumberOfBytesTransferred;

            FinalizeOp(op, entryOk, entryWin32, entryWsa, rawBytes, op->internalFlags,
                       /*useNativeOvStatus=*/false, /*allowSignalEvent=*/true);

            lpCompletionPortEntries[i].lpOverlapped = op->callerOv;
            lpCompletionPortEntries[i].dwNumberOfBytesTransferred = op->adjustedBytes;
            lpCompletionPortEntries[i].Internal = op->finalNtStatus;
        }
        ::SetLastError(savedErr);
    }
    return ok;
}

BOOL WINAPI MyGetOverlappedResult(
    HANDLE hFile,
    LPOVERLAPPED lpOverlapped,
    LPDWORD lpNumberOfBytesTransferred,
    BOOL bWait) {

    if (g_voiceProcess.load(std::memory_order_relaxed) &&
        lpOverlapped != nullptr && g_pendingOpCount.load(std::memory_order_acquire) > 0) {
        auto op = LookupByCallerOvForHandle(lpOverlapped, hFile);
        if (op) {
            DWORD rawBytes = 0;
            BOOL ok = pOriginalGetOverlappedResult(hFile, &op->nativeOv, &rawBytes, bWait);
            DWORD nativeErr = ok ? 0 : ::GetLastError();
            if (!ok && (nativeErr == ERROR_IO_INCOMPLETE || nativeErr == ERROR_IO_PENDING)) {
                ::SetLastError(nativeErr);
                return FALSE;
            }
            if (static_cast<uint32_t>(op->nativeOv.Internal) == kStatusPending) {
                ::SetLastError(nativeErr);
                return FALSE;
            }

            FinalizeOp(op, ok != FALSE, nativeErr, 0, rawBytes, op->internalFlags,
                       /*useNativeOvStatus=*/false, /*allowSignalEvent=*/true);
            RetirePendingOp(op, /*eraseNative=*/(!op->hasApc && !op->expectsIocp), /*eraseCaller=*/true);

            if (lpNumberOfBytesTransferred != nullptr) {
                *lpNumberOfBytesTransferred = op->adjustedBytes;
            }
            if (op->finalOk) {
                return TRUE;
            }
            ::SetLastError(op->finalWin32Error != 0 ? op->finalWin32Error : nativeErr);
            return FALSE;
        }
    }
    return pOriginalGetOverlappedResult(hFile, lpOverlapped, lpNumberOfBytesTransferred, bWait);
}

BOOL WINAPI MyGetOverlappedResultEx(
    HANDLE hFile,
    LPOVERLAPPED lpOverlapped,
    LPDWORD lpNumberOfBytesTransferred,
    DWORD dwMilliseconds,
    BOOL bAlertable) {

    if (g_voiceProcess.load(std::memory_order_relaxed) &&
        lpOverlapped != nullptr && g_pendingOpCount.load(std::memory_order_acquire) > 0) {
        auto op = LookupByCallerOvForHandle(lpOverlapped, hFile);
        if (op) {
            DWORD rawBytes = 0;
            BOOL ok = pOriginalGetOverlappedResultEx(hFile, &op->nativeOv, &rawBytes, dwMilliseconds, bAlertable);
            DWORD nativeErr = ok ? 0 : ::GetLastError();
            if (!ok && (nativeErr == ERROR_IO_INCOMPLETE || nativeErr == ERROR_IO_PENDING ||
                        nativeErr == WAIT_TIMEOUT || nativeErr == WAIT_IO_COMPLETION)) {
                ::SetLastError(nativeErr);
                return FALSE;
            }
            if (static_cast<uint32_t>(op->nativeOv.Internal) == kStatusPending) {
                ::SetLastError(nativeErr);
                return FALSE;
            }

            FinalizeOp(op, ok != FALSE, nativeErr, 0, rawBytes, op->internalFlags,
                       /*useNativeOvStatus=*/false, /*allowSignalEvent=*/true);
            RetirePendingOp(op, /*eraseNative=*/(!op->hasApc && !op->expectsIocp), /*eraseCaller=*/true);

            if (lpNumberOfBytesTransferred != nullptr) {
                *lpNumberOfBytesTransferred = op->adjustedBytes;
            }
            if (op->finalOk) {
                return TRUE;
            }
            ::SetLastError(op->finalWin32Error != 0 ? op->finalWin32Error : nativeErr);
            return FALSE;
        }
    }
    return pOriginalGetOverlappedResultEx(hFile, lpOverlapped, lpNumberOfBytesTransferred, dwMilliseconds, bAlertable);
}

BOOL WSAAPI MyWSAGetOverlappedResult(
    SOCKET s,
    LPWSAOVERLAPPED lpOverlapped,
    LPDWORD lpcbTransfer,
    BOOL fWait,
    LPDWORD lpdwFlags) {

    if (g_voiceProcess.load(std::memory_order_relaxed) &&
        lpOverlapped != nullptr && g_pendingOpCount.load(std::memory_order_acquire) > 0) {
        auto op = LookupByCallerOvForHandle(lpOverlapped, reinterpret_cast<HANDLE>(s));
        if (op) {
            DWORD rawBytes = 0;
            DWORD rawFlags = 0;
            BOOL ok = pOriginalWSAGetOverlappedResult(s, &op->nativeOv, &rawBytes, fWait, &rawFlags);
            int wsaErr = ok ? 0 : ::WSAGetLastError();
            if (!ok && (wsaErr == WSA_IO_INCOMPLETE || wsaErr == WSA_IO_PENDING)) {
                ::WSASetLastError(wsaErr);
                return FALSE;
            }
            if (static_cast<uint32_t>(op->nativeOv.Internal) == kStatusPending) {
                ::WSASetLastError(wsaErr);
                return FALSE;
            }

            DWORD win32Err = ok ? 0 : ((wsaErr == WSAEMSGSIZE) ? ERROR_MORE_DATA : static_cast<DWORD>(wsaErr));
            FinalizeOp(op, ok != FALSE, win32Err, static_cast<DWORD>(wsaErr), rawBytes, rawFlags,
                       /*useNativeOvStatus=*/false, /*allowSignalEvent=*/true);
            RetirePendingOp(op, /*eraseNative=*/(!op->hasApc && !op->expectsIocp), /*eraseCaller=*/true);

            if (lpcbTransfer != nullptr) {
                *lpcbTransfer = op->adjustedBytes;
            }
            if (lpdwFlags != nullptr) {
                *lpdwFlags = op->finalFlags;
            }
            if (op->finalOk) {
                return TRUE;
            }
            ::WSASetLastError(op->finalWsaError != 0 ? static_cast<int>(op->finalWsaError) : wsaErr);
            return FALSE;
        }
    }
    return pOriginalWSAGetOverlappedResult(s, lpOverlapped, lpcbTransfer, fWait, lpdwFlags);
}

} // namespace

void NotifyUdpSocketCreated(SOCKET s) {
    if (s == INVALID_SOCKET) {
        return;
    }
    std::lock_guard<std::mutex> lock(g_sockMetaMutex);
    g_trackedUdpSockets.insert(s);
    g_udpSocketCache[s] = true;
}

BOOL APIENTRY InstallUdpHook() {
    std::lock_guard<std::mutex> lock(GetDetoursTransactionMutex());
    if (g_udpHooksInstalled.load(std::memory_order_acquire)) {
        return TRUE;
    }

    UdpRuntimeConfig cfg = GetCachedUdpConfig();
    if (cfg.mode == UdpProxyMode::Off) {
        LogDebug("[UDP] UDP hook disabled at startup (mode=off)");
        return TRUE;
    }

    // Resolve optional modern OS helpers dynamically for Win7 load compatibility
    if (HMODULE hNtdll = ::GetModuleHandleW(L"ntdll.dll")) {
        pNtQueryInformationFile = reinterpret_cast<NtQueryInformationFileFn>(
            ::GetProcAddress(hNtdll, "NtQueryInformationFile"));
    }
    if (HMODULE hKernel32 = ::GetModuleHandleW(L"kernel32.dll")) {
        pOriginalGetOverlappedResultEx = reinterpret_cast<GetOverlappedResultExFn>(
            ::GetProcAddress(hKernel32, "GetOverlappedResultEx"));
    }
    if (HMODULE hWs2 = ::GetModuleHandleW(L"ws2_32.dll")) {
        pGetAddrInfoExW = reinterpret_cast<GetAddrInfoExWFn>(::GetProcAddress(hWs2, "GetAddrInfoExW"));
        pGetAddrInfoExCancel = reinterpret_cast<GetAddrInfoExCancelFn>(::GetProcAddress(hWs2, "GetAddrInfoExCancel"));
        pFreeAddrInfoExW = reinterpret_cast<FreeAddrInfoExWFn>(::GetProcAddress(hWs2, "FreeAddrInfoExW"));
    }

    LONG err = DetourTransactionBegin();
    if (err != NO_ERROR) {
        LogError("[UDP] DetourTransactionBegin failed: %ld", err);
        return FALSE;
    }
    DetourUpdateThread(GetCurrentThread());

    bool attachOk =
        (DetourAttach(reinterpret_cast<void**>(&pOriginalWSASocketA), MyWSASocketA) == NO_ERROR) &&
        (DetourAttach(reinterpret_cast<void**>(&pOriginalWSASendTo), MyWSASendTo) == NO_ERROR) &&
        (DetourAttach(reinterpret_cast<void**>(&pOriginalWSARecvFrom), MyWSARecvFrom) == NO_ERROR) &&
        (DetourAttach(reinterpret_cast<void**>(&pOriginalSendTo), MySendTo) == NO_ERROR) &&
        (DetourAttach(reinterpret_cast<void**>(&pOriginalRecvFrom), MyRecvFrom) == NO_ERROR) &&
        (DetourAttach(reinterpret_cast<void**>(&pOriginalCloseSocket), MyCloseSocket) == NO_ERROR) &&
        (DetourAttach(reinterpret_cast<void**>(&pOriginalGetQueuedCompletionStatus), MyGetQueuedCompletionStatus) == NO_ERROR) &&
        (DetourAttach(reinterpret_cast<void**>(&pOriginalGetQueuedCompletionStatusEx), MyGetQueuedCompletionStatusEx) == NO_ERROR) &&
        (DetourAttach(reinterpret_cast<void**>(&pOriginalGetOverlappedResult), MyGetOverlappedResult) == NO_ERROR) &&
        (DetourAttach(reinterpret_cast<void**>(&pOriginalWSAGetOverlappedResult), MyWSAGetOverlappedResult) == NO_ERROR) &&
        (DetourAttach(reinterpret_cast<void**>(&pOriginalSetFileCompletionNotificationModes), MySetFileCompletionNotificationModes) == NO_ERROR) &&
        (DetourAttach(reinterpret_cast<void**>(&pOriginalCreateIoCompletionPort), MyCreateIoCompletionPort) == NO_ERROR) &&
        (DetourAttach(reinterpret_cast<void**>(&pOriginalCreateThreadpoolIo), MyCreateThreadpoolIo) == NO_ERROR) &&
        (DetourAttach(reinterpret_cast<void**>(&pOriginalCancelIoEx), MyCancelIoEx) == NO_ERROR);

    if (attachOk && pOriginalGetOverlappedResultEx != nullptr) {
        attachOk = (DetourAttach(reinterpret_cast<void**>(&pOriginalGetOverlappedResultEx), MyGetOverlappedResultEx) == NO_ERROR);
    }

    if (!attachOk) {
        DetourTransactionAbort();
        LogError("[UDP] DetourAttach failed while installing UDP hooks");
        return FALSE;
    }

    LONG ret = DetourTransactionCommit();
    if (ret == NO_ERROR) {
        g_udpHooksInstalled.store(true, std::memory_order_release);
        PinProxyModuleForProcessLifetime();
        LogDebug("[UDP] UDP + IOCP hooks installed at startup (mode=%d, socks5=%d, decoy=%d)",
                 static_cast<int>(cfg.mode),
                 (g_hasProxy && g_configProxy.isSocks5) ? 1 : 0,
                 cfg.decoyCount);
        return TRUE;
    }

    LogError("[UDP] Failed to install UDP + IOCP hooks, Detours error: %ld", ret);
    return FALSE;
}

void UninstallUdpHook() {
    std::lock_guard<std::mutex> lock(GetDetoursTransactionMutex());
    if (g_udpHooksInstalled.exchange(false, std::memory_order_acq_rel)) {
        if (DetourTransactionBegin() == NO_ERROR) {
            DetourUpdateThread(GetCurrentThread());

            DetourDetach(reinterpret_cast<void**>(&pOriginalWSASocketA), MyWSASocketA);
            DetourDetach(reinterpret_cast<void**>(&pOriginalWSASendTo), MyWSASendTo);
            DetourDetach(reinterpret_cast<void**>(&pOriginalWSARecvFrom), MyWSARecvFrom);
            DetourDetach(reinterpret_cast<void**>(&pOriginalSendTo), MySendTo);
            DetourDetach(reinterpret_cast<void**>(&pOriginalRecvFrom), MyRecvFrom);
            DetourDetach(reinterpret_cast<void**>(&pOriginalCloseSocket), MyCloseSocket);

            DetourDetach(reinterpret_cast<void**>(&pOriginalGetQueuedCompletionStatus), MyGetQueuedCompletionStatus);
            DetourDetach(reinterpret_cast<void**>(&pOriginalGetQueuedCompletionStatusEx), MyGetQueuedCompletionStatusEx);
            DetourDetach(reinterpret_cast<void**>(&pOriginalGetOverlappedResult), MyGetOverlappedResult);
            if (pOriginalGetOverlappedResultEx != nullptr) {
                DetourDetach(reinterpret_cast<void**>(&pOriginalGetOverlappedResultEx), MyGetOverlappedResultEx);
            }
            DetourDetach(reinterpret_cast<void**>(&pOriginalWSAGetOverlappedResult), MyWSAGetOverlappedResult);
            DetourDetach(reinterpret_cast<void**>(&pOriginalSetFileCompletionNotificationModes), MySetFileCompletionNotificationModes);
            DetourDetach(reinterpret_cast<void**>(&pOriginalCreateIoCompletionPort), MyCreateIoCompletionPort);
            DetourDetach(reinterpret_cast<void**>(&pOriginalCreateThreadpoolIo), MyCreateThreadpoolIo);
            DetourDetach(reinterpret_cast<void**>(&pOriginalCancelIoEx), MyCancelIoEx);

            DetourTransactionCommit();
        }
    }

    std::vector<std::shared_ptr<UdpAssociation>> assocsToClose;
    {
        std::lock_guard<std::mutex> assocLock(g_assocMutex);
        for (auto& kv : g_assocSlots) {
            if (kv.second && kv.second->current) {
                assocsToClose.push_back(std::move(kv.second->current));
            }
        }
        g_assocSlots.clear();
    }
    for (auto& a : assocsToClose) {
        a->CloseControlSocket();
    }

    g_dpiEngine.Reset();
}
