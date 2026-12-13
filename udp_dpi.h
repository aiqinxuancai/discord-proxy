#pragma once

#include <WinSock2.h>
#include <Windows.h>
#include <cstdint>
#include <string>
#include <vector>

enum class UdpProxyMode {
    Auto = 0,   // SOCKS5 -> try UDP ASSOCIATE, fallback to DPI; HTTP/Direct -> DPI
    Socks5 = 1, // Force SOCKS5 UDP ASSOCIATE (fallback to direct on error, never inject DPI)
    Dpi = 2,    // Force direct UDP with DPI preamble/decoy
    Off = 3     // Startup-only disable: do not install UDP hooks
};

struct UdpRuntimeConfig {
    UdpProxyMode mode = UdpProxyMode::Auto;
    std::wstring payloadFilePath;
    int decoyCount = 1;         // 0..8 built-in decoy packets per new flow
    int decoyTtl = 0;           // Reserved; Windows Winsock lacks per-datagram IP_TTL cmsg
    bool allowLoopback = false; // Test-only opt-in via DISCORD_PROXY_ALLOW_LOOPBACK_UDP=1
};

// Return directory containing our loaded version.dll (without trailing backslash).
std::wstring GetVersionDllDirectory();

// Reload UDP runtime configuration from environment variables and optional proxy.ini.
UdpRuntimeConfig LoadUdpRuntimeConfig();

// Check whether destination is a candidate Discord voice UDP endpoint (public IPv4, non-infra port).
bool IsVoiceUdpCandidate(const struct sockaddr* addr, int addrLen, bool allowLoopback);

// Detect Discord IP Discovery (74-byte 0x00 0x01 0x00 0x46) or WebRTC STUN Binding Request.
bool IsVoiceHandshakePacket(const char* data, size_t len);

using RawSendToFn = int (WSAAPI*)(SOCKET s, const char* buf, int len, int flags,
                                  const struct sockaddr* to, int tolen);

// Clean-room UDP first-packet DPI evasion engine (preamble payload + optional decoy burst).
class UdpDpiEngine {
public:
    // Called right before a direct UDP packet is sent. If (s, dst) is a new or expired flow,
    // emits optional hot-loaded custom binary preamble and/or built-in decoy packet(s) via rawSendTo.
    // Must be called WITHOUT holding any Winsock hook locks.
    void MaybeSendPreamble(SOCKET s,
                           const struct sockaddr* to,
                           int toLen,
                           const char* firstBuf,
                           size_t firstBufLen,
                           const UdpRuntimeConfig& cfg,
                           RawSendToFn rawSendTo);

    // Purge flow entries belonging to a closed socket.
    void OnSocketClosed(SOCKET s);

    // Clear all tracked flows (e.g., on uninstall).
    void Reset();

private:
    static std::vector<char> LoadCustomPayload(const std::wstring& configuredPath);
    static std::vector<char> BuildDecoyPacket(uint32_t seqSeed);
    static bool SendPreamblePacket(SOCKET s,
                                   const char* data,
                                   int len,
                                   const struct sockaddr* to,
                                   int toLen,
                                   RawSendToFn rawSendTo);
};
