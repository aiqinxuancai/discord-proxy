#include "udp_dpi.h"
#include "log_utils.h"

#include <ws2tcpip.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <fstream>
#include <map>
#include <mutex>
#include <random>

extern HMODULE g_hModule;

namespace {

constexpr size_t kMaxPreamblePayloadBytes = 1200; // Safe across PPPoE/VPN/IPv6-tunnel MTUs after IP+UDP headers
constexpr ULONGLONG kFlowExpiryMs = 60000;        // Re-arm flow after 60s idle (voice reconnect on reused socket)
constexpr size_t kMaxTrackedFlows = 4096;
constexpr int kMaxPrimingWaitMs = 50;

struct FlowKey {
    SOCKET sock;
    uint32_t dstIpNet;
    uint16_t dstPortNet;

    bool operator<(const FlowKey& other) const {
        if (sock != other.sock) return sock < other.sock;
        if (dstIpNet != other.dstIpNet) return dstIpNet < other.dstIpNet;
        return dstPortNet < other.dstPortNet;
    }
};

struct FlowState {
    ULONGLONG lastTick = 0;
    bool inFlight = false;
    bool primed = false;
};

std::mutex g_flowMutex;
std::condition_variable g_flowCv;
std::map<FlowKey, FlowState> g_primedFlows;
std::atomic<uint32_t> g_decoySeq{ 1 };
std::atomic<bool> g_loggedTtlUnsupported{ false };

std::wstring ToLowerWide(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) {
        if (c >= L'A' && c <= L'Z') return static_cast<wchar_t>(c - L'A' + L'a');
        return c;
    });
    return s;
}

std::wstring TrimWide(const std::wstring& s) {
    size_t start = 0;
    while (start < s.size() && (s[start] == L' ' || s[start] == L'\t' || s[start] == L'\r' || s[start] == L'\n' || s[start] == L'"')) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && (s[end - 1] == L' ' || s[end - 1] == L'\t' || s[end - 1] == L'\r' || s[end - 1] == L'\n' || s[end - 1] == L'"')) {
        --end;
    }
    return s.substr(start, end - start);
}

bool GetRawEnvWide(const wchar_t* name, std::wstring& outValue) {
    DWORD needed = ::GetEnvironmentVariableW(name, nullptr, 0);
    if (needed == 0) {
        return false;
    }
    std::wstring buf(needed, L'\0');
    DWORD written = ::GetEnvironmentVariableW(name, &buf[0], needed);
    if (written == 0 || written >= needed) {
        return false;
    }
    buf.resize(written);
    outValue = TrimWide(buf);
    return !outValue.empty();
}

bool GetIniStringWide(const std::wstring& iniPath, const wchar_t* section, const wchar_t* key, std::wstring& outValue) {
    wchar_t buf[2048] = { 0 };
    DWORD n = ::GetPrivateProfileStringW(section, key, L"", buf, static_cast<DWORD>(_countof(buf)), iniPath.c_str());
    if (n == 0 || n >= _countof(buf) - 1) {
        return false;
    }
    outValue = TrimWide(std::wstring(buf, n));
    return !outValue.empty();
}

int ParseClampedInt(const std::wstring& val, int defaultVal, int minVal, int maxVal) {
    if (val.empty()) return defaultVal;
    try {
        size_t idx = 0;
        int parsed = std::stoi(val, &idx);
        if (idx != val.size()) return defaultVal;
        if (parsed < minVal) return minVal;
        if (parsed > maxVal) return maxVal;
        return parsed;
    }
    catch (...) {
        return defaultVal;
    }
}

UdpProxyMode ParseUdpMode(const std::wstring& modeStr) {
    std::wstring lower = ToLowerWide(modeStr);
    if (lower == L"socks" || lower == L"socks5") return UdpProxyMode::Socks5;
    if (lower == L"dpi" || lower == L"preamble" || lower == L"direct_dpi") return UdpProxyMode::Dpi;
    if (lower == L"off" || lower == L"none" || lower == L"direct" || lower == L"disabled" || lower == L"0") {
        return UdpProxyMode::Off;
    }
    return UdpProxyMode::Auto;
}

bool FileExistsWide(const std::wstring& path) {
    if (path.empty()) return false;
    DWORD attrs = ::GetFileAttributesW(path.c_str());
    return (attrs != INVALID_FILE_ATTRIBUTES) && ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0);
}

bool IsPublicIPv4(uint32_t ipHostOrder, bool allowLoopback) {
    uint8_t a = static_cast<uint8_t>((ipHostOrder >> 24) & 0xFF);
    uint8_t b = static_cast<uint8_t>((ipHostOrder >> 16) & 0xFF);

    if (a == 127) return allowLoopback;                   // 127.0.0.0/8 loopback
    if (a == 0) return false;                             // 0.0.0.0/8 unspecified
    if (a == 10) return false;                            // 10.0.0.0/8 private
    if (a == 100 && (b >= 64 && b <= 127)) return false;  // 100.64.0.0/10 CGNAT
    if (a == 169 && b == 254) return false;               // 169.254.0.0/16 link-local
    if (a == 172 && (b >= 16 && b <= 31)) return false;   // 172.16.0.0/12 private
    if (a == 192 && b == 168) return false;               // 192.168.0.0/16 private
    if (a >= 224) return false;                           // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
    return true;
}

bool IsIgnoredInfraUdpPort(uint16_t portHostOrder) {
    switch (portHostOrder) {
    case 0:
    case 53:   // DNS
    case 67:   // DHCP
    case 68:   // DHCP
    case 123:  // NTP
    case 137:  // NetBIOS
    case 138:  // NetBIOS
    case 443:  // QUIC / HTTP3
    case 1900: // SSDP
    case 5353: // mDNS
        return true;
    default:
        return false;
    }
}

void EnforceFlowTableCapLocked(ULONGLONG now) {
    if (g_primedFlows.size() < kMaxTrackedFlows) {
        return;
    }

    // 1. Sweep expired non-inFlight entries first
    for (auto it = g_primedFlows.begin(); it != g_primedFlows.end(); ) {
        if (!it->second.inFlight && (now - it->second.lastTick) > kFlowExpiryMs) {
            it = g_primedFlows.erase(it);
        }
        else {
            ++it;
        }
    }

    // 2. Hard bound: evict oldest non-inFlight entry until below cap
    while (g_primedFlows.size() >= kMaxTrackedFlows) {
        auto oldest = g_primedFlows.end();
        for (auto it = g_primedFlows.begin(); it != g_primedFlows.end(); ++it) {
            if (it->second.inFlight) continue;
            if (oldest == g_primedFlows.end() || it->second.lastTick < oldest->second.lastTick) {
                oldest = it;
            }
        }
        if (oldest == g_primedFlows.end()) {
            break;
        }
        g_primedFlows.erase(oldest);
    }
}

} // namespace

std::wstring GetVersionDllDirectory() {
    wchar_t pathBuf[MAX_PATH] = { 0 };
    if (g_hModule != nullptr) {
        DWORD len = ::GetModuleFileNameW(g_hModule, pathBuf, MAX_PATH);
        if (len > 0 && len < MAX_PATH) {
            std::wstring full(pathBuf, len);
            size_t pos = full.find_last_of(L"\\/");
            if (pos != std::wstring::npos) {
                return full.substr(0, pos);
            }
        }
    }
    return L".";
}

UdpRuntimeConfig LoadUdpRuntimeConfig() {
    UdpRuntimeConfig cfg;

    std::wstring dllDir = GetVersionDllDirectory();
    std::wstring iniPath = dllDir + L"\\proxy.ini";
    if (!FileExistsWide(iniPath)) {
        iniPath = L".\\proxy.ini";
    }

    std::wstring val;
    if (GetRawEnvWide(L"DISCORD_PROXY_UDP_MODE", val) ||
        GetIniStringWide(iniPath, L"UDP", L"Mode", val)) {
        cfg.mode = ParseUdpMode(val);
    }

    if (GetRawEnvWide(L"DISCORD_PROXY_UDP_PAYLOAD", val) ||
        GetIniStringWide(iniPath, L"UDP", L"PayloadFile", val)) {
        // Resolve relative path against version.dll directory first
        if (val.size() >= 2 && (val[1] == L':' || (val[0] == L'\\' && val[1] == L'\\'))) {
            cfg.payloadFilePath = val;
        }
        else {
            std::wstring candidate = dllDir + L"\\" + val;
            cfg.payloadFilePath = FileExistsWide(candidate) ? candidate : val;
        }
    }
    else {
        // Default discovery next to version.dll
        std::wstring defaultBin = dllDir + L"\\udp_payload.bin";
        if (FileExistsWide(defaultBin)) {
            cfg.payloadFilePath = defaultBin;
        }
    }

    if (GetRawEnvWide(L"DISCORD_PROXY_UDP_DECOY_COUNT", val) ||
        GetIniStringWide(iniPath, L"UDP", L"DecoyCount", val)) {
        cfg.decoyCount = ParseClampedInt(val, 1, 0, 8);
    }

    if (GetRawEnvWide(L"DISCORD_PROXY_UDP_DECOY_TTL", val) ||
        GetIniStringWide(iniPath, L"UDP", L"DecoyTtl", val)) {
        cfg.decoyTtl = ParseClampedInt(val, 0, 0, 64);
    }

    if (GetRawEnvWide(L"DISCORD_PROXY_ALLOW_LOOPBACK_UDP", val)) {
        cfg.allowLoopback = (val == L"1" || ToLowerWide(val) == L"true");
    }

    return cfg;
}

bool IsVoiceUdpCandidate(const struct sockaddr* addr, int addrLen, bool allowLoopback) {
    if (addr == nullptr || addrLen < static_cast<int>(sizeof(sockaddr_in))) {
        return false;
    }
    if (addr->sa_family != AF_INET) {
        return false;
    }
    const auto* sin = reinterpret_cast<const sockaddr_in*>(addr);
    uint32_t ipHost = ntohl(sin->sin_addr.s_addr);
    uint16_t portHost = ntohs(sin->sin_port);
    if (!IsPublicIPv4(ipHost, allowLoopback)) {
        return false;
    }
    if (IsIgnoredInfraUdpPort(portHost)) {
        return false;
    }
    return true;
}

bool IsVoiceHandshakePacket(const char* data, size_t len) {
    if (data == nullptr) return false;
    const auto* b = reinterpret_cast<const uint8_t*>(data);

    // Discord IP Discovery request: 74 bytes, type=0x0001, length=0x0046 (70)
    if (len == 74 && b[0] == 0x00 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x46) {
        return true;
    }

    // RFC 5389 STUN Binding Request: >=20 bytes, type=0x0001, magic cookie 0x2112A442 at offset 4
    if (len >= 20 && b[0] == 0x00 && b[1] == 0x01 &&
        b[4] == 0x21 && b[5] == 0x12 && b[6] == 0xA4 && b[7] == 0x42) {
        return true;
    }

    return false;
}

std::vector<char> UdpDpiEngine::LoadCustomPayload(const std::wstring& configuredPath) {
    std::vector<char> out;
    if (configuredPath.empty() || !FileExistsWide(configuredPath)) {
        return out;
    }

    std::ifstream file(configuredPath.c_str(), std::ios::binary | std::ios::ate);
    if (!file.is_open()) {
        return out;
    }

    std::streamoff size = file.tellg();
    if (size <= 0) {
        return out;
    }

    // Clamp before narrowing to size_t so >4GB files on Win32 never wrap
    size_t readLen = (size > static_cast<std::streamoff>(kMaxPreamblePayloadBytes))
                         ? kMaxPreamblePayloadBytes
                         : static_cast<size_t>(size);

    file.seekg(0, std::ios::beg);
    out.resize(readLen);
    if (!file.read(out.data(), static_cast<std::streamsize>(readLen))) {
        out.clear();
    }
    return out;
}

std::vector<char> UdpDpiEngine::BuildDecoyPacket(uint32_t seqSeed) {
    // Generate a compact benign-looking non-STUN, non-DTLS, non-IP-Discovery UDP decoy payload (48..64 bytes).
    // High bit pattern avoids STUN (00xxxxxx), DTLS (20..63), and RTP/RTCP (128..191) first-byte ranges
    // by picking 0xC0..0xDF (reserved/unrecognized by Discord voice endpoint, safely discarded server-side).
    thread_local std::mt19937 rng([] {
        std::random_device rd;
        return static_cast<uint32_t>(rd() ^ ::GetTickCount() ^ ::GetCurrentThreadId());
    }());

    size_t len = 48 + (rng() % 17); // 48..64 bytes
    std::vector<char> pkt(len);
    for (size_t i = 0; i < len; ++i) {
        pkt[i] = static_cast<char>(rng() & 0xFF);
    }
    pkt[0] = static_cast<char>(0xC0 | (seqSeed & 0x1F));
    pkt[1] = static_cast<char>((seqSeed >> 5) & 0xFF);
    // Ensure offset 4..7 never accidentally equals STUN magic cookie 0x2112A442
    if (len >= 8 && static_cast<uint8_t>(pkt[4]) == 0x21 && static_cast<uint8_t>(pkt[5]) == 0x12) {
        pkt[4] ^= 0x5A;
    }
    return pkt;
}

bool UdpDpiEngine::SendPreamblePacket(SOCKET s,
                                      const char* data,
                                      int len,
                                      const struct sockaddr* to,
                                      int toLen,
                                      RawSendToFn rawSendTo) {
    if (data == nullptr || len <= 0 || rawSendTo == nullptr) {
        return false;
    }
    // Never mutate shared socket options (such as IP_TTL via setsockopt) because
    // concurrent sends on the same UDP socket would race and could inherit a low TTL.
    int sent = rawSendTo(s, data, len, 0, to, toLen);
    return sent > 0;
}

void UdpDpiEngine::MaybeSendPreamble(SOCKET s,
                                     const struct sockaddr* to,
                                     int toLen,
                                     const char* firstBuf,
                                     size_t firstBufLen,
                                     const UdpRuntimeConfig& cfg,
                                     RawSendToFn rawSendTo) {
    if (rawSendTo == nullptr || !IsVoiceUdpCandidate(to, toLen, cfg.allowLoopback)) {
        return;
    }

    if (cfg.decoyTtl > 0 && !g_loggedTtlUnsupported.exchange(true, std::memory_order_acq_rel)) {
        LogDebug("[UDP-DPI] DecoyTtl=%d ignored: Windows Winsock does not support per-datagram IP_TTL without mutating shared socket state",
                 cfg.decoyTtl);
    }

    const auto* sin = reinterpret_cast<const sockaddr_in*>(to);
    FlowKey key{ s, sin->sin_addr.s_addr, sin->sin_port };

    bool shouldPrime = false;
    {
        std::unique_lock<std::mutex> lock(g_flowMutex);

        // If another thread is currently sending the preamble for this exact flow, wait briefly
        // so the preamble hits the wire before the first real application datagram.
        auto existingIt = g_primedFlows.find(key);
        if (existingIt != g_primedFlows.end() && existingIt->second.inFlight) {
            g_flowCv.wait_for(lock, std::chrono::milliseconds(kMaxPrimingWaitMs), [&]() {
                auto it = g_primedFlows.find(key);
                return it == g_primedFlows.end() || !it->second.inFlight;
            });
        }

        ULONGLONG now = ::GetTickCount64();
        auto it = g_primedFlows.find(key);
        if (it == g_primedFlows.end()) {
            EnforceFlowTableCapLocked(now);
            FlowState st;
            st.lastTick = now;
            st.inFlight = true;
            st.primed = false;
            g_primedFlows[key] = st;
            shouldPrime = true;
        }
        else if (it->second.inFlight) {
            // Timed out waiting on another priming attempt; let real packet proceed without double-priming
            shouldPrime = false;
        }
        else if (!it->second.primed || (now - it->second.lastTick) > kFlowExpiryMs) {
            it->second.inFlight = true;
            it->second.lastTick = now;
            shouldPrime = true;
        }
        else {
            it->second.lastTick = now;
            shouldPrime = false;
        }
    }

    if (!shouldPrime) {
        return;
    }

    bool isHandshake = IsVoiceHandshakePacket(firstBuf, firstBufLen);

    int savedWsaErr = ::WSAGetLastError();
    char ipBuf[INET_ADDRSTRLEN] = { 0 };
    ::inet_ntop(AF_INET, &sin->sin_addr, ipBuf, sizeof(ipBuf));

    bool attemptedAny = false;
    bool succeededAny = false;

    // 1. Hot-loaded custom binary preamble (if present)
    std::vector<char> customPayload = LoadCustomPayload(cfg.payloadFilePath);
    if (!customPayload.empty()) {
        attemptedAny = true;
        LogDebug("[UDP-DPI] Sending custom preamble (%zu bytes, handshake=%d) to %s:%u",
                 customPayload.size(),
                 isHandshake ? 1 : 0,
                 ipBuf,
                 static_cast<unsigned>(ntohs(sin->sin_port)));
        if (SendPreamblePacket(s,
                               customPayload.data(),
                               static_cast<int>(customPayload.size()),
                               to,
                               toLen,
                               rawSendTo)) {
            succeededAny = true;
        }
    }

    // 2. Built-in lightweight decoy packet(s)
    int decoysSent = 0;
    for (int i = 0; i < cfg.decoyCount; ++i) {
        attemptedAny = true;
        uint32_t seq = g_decoySeq.fetch_add(1, std::memory_order_relaxed);
        std::vector<char> decoy = BuildDecoyPacket(seq);
        if (SendPreamblePacket(s,
                               decoy.data(),
                               static_cast<int>(decoy.size()),
                               to,
                               toLen,
                               rawSendTo)) {
            ++decoysSent;
            succeededAny = true;
        }
    }

    if (customPayload.empty() && decoysSent > 0) {
        LogDebug("[UDP-DPI] Sent %d built-in decoy packet(s) (handshake=%d) to %s:%u",
                 decoysSent,
                 isHandshake ? 1 : 0,
                 ipBuf,
                 static_cast<unsigned>(ntohs(sin->sin_port)));
    }

    // Publish priming result only after actual send attempt completes
    {
        std::lock_guard<std::mutex> lock(g_flowMutex);
        auto it = g_primedFlows.find(key);
        if (it != g_primedFlows.end()) {
            if (!attemptedAny || succeededAny) {
                it->second.inFlight = false;
                it->second.primed = true;
                it->second.lastTick = ::GetTickCount64();
            }
            else {
                // Preamble send failed -> remove entry so subsequent packet can retry
                g_primedFlows.erase(it);
            }
        }
    }
    g_flowCv.notify_all();

    ::WSASetLastError(savedWsaErr);
}

void UdpDpiEngine::OnSocketClosed(SOCKET s) {
    {
        std::lock_guard<std::mutex> lock(g_flowMutex);
        for (auto it = g_primedFlows.begin(); it != g_primedFlows.end(); ) {
            if (it->first.sock == s) {
                it = g_primedFlows.erase(it);
            }
            else {
                ++it;
            }
        }
    }
    g_flowCv.notify_all();
}

void UdpDpiEngine::Reset() {
    {
        std::lock_guard<std::mutex> lock(g_flowMutex);
        g_primedFlows.clear();
    }
    g_flowCv.notify_all();
}
