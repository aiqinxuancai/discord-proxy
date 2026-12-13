#include "proxy_info.h"
#include <sstream>
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <iomanip>
#include "log_utils.h"

ProxyInfo::ProxyInfo() {
    Reset();
}

void ProxyInfo::Parse(const std::string& url) {
    Reset();

    if (url.empty()) {
        return;
    }

    // Reject control characters or whitespace anywhere in URL
    for (unsigned char c : url) {
        if (c <= 0x20 || c == 0x7F) {
            return;
        }
    }

    ProxyInfo tmp;
    size_t pos = 0;

    // 1. Optional scheme://
    std::string rawScheme = "http";
    size_t schemeSep = url.find("://");
    if (schemeSep != std::string::npos) {
        if (schemeSep == 0) {
            return;
        }
        rawScheme = ToLower(url.substr(0, schemeSep));
        pos = schemeSep + 3;
    }

    int defaultPort = 0;
    if (rawScheme == "http") {
        tmp.protocol = "http";
        defaultPort = 80;
    }
    else if (rawScheme == "https") {
        tmp.protocol = "http";
        defaultPort = 443;
    }
    else if (rawScheme == "socks" || rawScheme == "socks5" || rawScheme == "socks5h") {
        tmp.protocol = "socks5";
        defaultPort = 1080;
    }
    else {
        // Unsupported scheme (e.g., ftp://, socks4://)
        return;
    }

    // Strip optional trailing single slash (e.g., http://127.0.0.1:10808/), reject path/query/fragment
    size_t endPos = url.size();
    if (endPos > pos && url[endPos - 1] == '/') {
        --endPos;
    }
    if (pos >= endPos) {
        return;
    }

    std::string authority = url.substr(pos, endPos - pos);
    if (authority.find_first_of("/?#") != std::string::npos) {
        return;
    }

    // 2. Optional userinfo@
    std::string hostPort = authority;
    size_t atPos = authority.rfind('@');
    if (atPos != std::string::npos) {
        std::string userInfo = authority.substr(0, atPos);
        hostPort = authority.substr(atPos + 1);
        if (userInfo.empty() || hostPort.empty()) {
            return;
        }

        size_t colonPos = userInfo.find(':');
        if (colonPos != std::string::npos) {
            std::string rawUser = userInfo.substr(0, colonPos);
            std::string rawPass = userInfo.substr(colonPos + 1);
            if (rawUser.empty()) {
                return;
            }
            tmp.username = UrlDecode(rawUser);
            tmp.login = tmp.username;
            tmp.password = UrlDecode(rawPass);
            tmp.isAuth = !tmp.username.empty() && !tmp.password.empty();
        }
        else {
            tmp.username = UrlDecode(userInfo);
            tmp.login = tmp.username;
            tmp.isAuth = false;
        }
    }

    // 3. Host and optional :port (IPv4/hostname; bracketed IPv6 rejected if not valid host:port)
    if (hostPort.empty() || hostPort[0] == '[') {
        return;
    }

    size_t portColon = hostPort.rfind(':');
    if (portColon != std::string::npos) {
        // Reject multiple colons (unbracketed IPv6 or malformed)
        if (hostPort.find(':') != portColon) {
            return;
        }
        tmp.host = hostPort.substr(0, portColon);
        std::string portStr = hostPort.substr(portColon + 1);
        if (tmp.host.empty() || portStr.empty() || portStr.size() > 5) {
            return;
        }
        uint32_t parsedPort = 0;
        for (char c : portStr) {
            if (c < '0' || c > '9') {
                return;
            }
            parsedPort = parsedPort * 10u + static_cast<uint32_t>(c - '0');
        }
        if (parsedPort < 1u || parsedPort > 65535u) {
            return;
        }
        tmp.port = static_cast<int>(parsedPort);
    }
    else {
        tmp.host = hostPort;
        tmp.port = defaultPort;
    }

    if (tmp.host.empty() || tmp.port < 1 || tmp.port > 65535) {
        return;
    }

    tmp.isSpecified = true;
    tmp.isHttp = (tmp.protocol == "http");
    tmp.isSocks5 = (tmp.protocol == "socks5");

    *this = std::move(tmp);
    LogDebug("[ProxyInfo] Host=%s Port=%d Protocol=%s Auth=%d",
             host.c_str(), port, protocol.c_str(), isAuth ? 1 : 0);
}

std::string ProxyInfo::GetProxyForceHttp() const {
    if (!isSpecified) {
        return "";
    }
    std::ostringstream oss;
    if (isSocks5) {
        oss << "http://";
        oss << host << ":" << port;
    } else {
        oss << "http://";

        if (isAuth) {
            oss << UrlEncode(username) << ":" << UrlEncode(password) << "@";
        }
        oss << host << ":" << port;
    }

    return oss.str();
}

std::string ProxyInfo::GetProxyNoAuth() const {
    if (!isSpecified) {
        return "";
    }

    std::ostringstream oss;
    oss << protocol << "://";
    oss << host << ":" << port;
    return oss.str();
}

std::string ProxyInfo::ToString() const {
    if (!isSpecified) {
        return "";
    }

    std::ostringstream oss;
    oss << protocol << "://";

    if (isAuth) {
        oss << UrlEncode(username) << ":" << UrlEncode(password) << "@";
    }

    oss << host << ":" << port;
    return oss.str();
}

void ProxyInfo::Reset() {
    isSpecified = false;
    protocol.clear();
    username.clear();
    login.clear();
    password.clear();
    host.clear();
    port = 0;
    isHttp = false;
    isSocks5 = false;
    isAuth = false;
}

int ProxyInfo::GetDefaultPort(const std::string& proto) const {
    if (proto == "http") return 80;
    if (proto == "https") return 443;
    if (proto == "socks5") return 1080;
    return 0;
}

std::string ProxyInfo::ToLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string ProxyInfo::UrlEncode(const std::string& str) {
    std::ostringstream escaped;
    escaped.fill('0');
    escaped << std::hex;

    for (unsigned char c : str) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            escaped << static_cast<char>(c);
        }
        else {
            escaped << '%' << std::setw(2) << static_cast<int>(c);
        }
    }

    return escaped.str();
}

std::string ProxyInfo::UrlDecode(const std::string& str) {
    std::string result;
    for (std::string::size_type i = 0; i < str.length(); ++i) {
        if (str[i] == '%') {
            if (i + 2 < str.length() &&
                std::isxdigit(static_cast<unsigned char>(str[i + 1])) &&
                std::isxdigit(static_cast<unsigned char>(str[i + 2]))) {
                int value = 0;
                std::istringstream is(str.substr(i + 1, 2));
                if (is >> std::hex >> value) {
                    result += static_cast<char>(value);
                    i += 2;
                }
                else {
                    result += str[i];
                }
            }
            else {
                result += str[i];
            }
        }
        else if (str[i] == '+') {
            result += ' ';
        }
        else {
            result += str[i];
        }
    }
    return result;
}
