////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// Headers
#include <WinSock2.h>
#include <Windows.h>
////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
#include <stdio.h>

#include <detver.h>
#include <detours.h>

#include <atomic>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>
#include <map>
#include "socket_manager.h"
#include "proxy_info.h"
#include "encoding_utils.h"
#include "base64.h"
#include "log_utils.h"
#include "ws_hook.h"
#include "udp_hook.h"
#include "udp_dpi.h"

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")

#if _WIN64
extern "C" {
	FARPROC g_GetFileVersionInfoA;
	FARPROC g_GetFileVersionInfoByHandle;
	FARPROC g_GetFileVersionInfoExA;
	FARPROC g_GetFileVersionInfoExW;
	FARPROC g_GetFileVersionInfoSizeA;
	FARPROC g_GetFileVersionInfoSizeExA;
	FARPROC g_GetFileVersionInfoSizeExW;
	FARPROC g_GetFileVersionInfoSizeW;
	FARPROC g_GetFileVersionInfoW;
	FARPROC g_VerFindFileA;
	FARPROC g_VerFindFileW;
	FARPROC g_VerInstallFileA;
	FARPROC g_VerInstallFileW;
	FARPROC g_VerLanguageNameA;
	FARPROC g_VerLanguageNameW;
	FARPROC g_VerQueryValueA;
	FARPROC g_VerQueryValueW;
}
#else
////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// Exported forwarders (Win32)
#pragma comment(linker, "/EXPORT:GetFileVersionInfoA=_AheadLib_GetFileVersionInfoA,@1")
#pragma comment(linker, "/EXPORT:GetFileVersionInfoByHandle=_AheadLib_GetFileVersionInfoByHandle,@2")
#pragma comment(linker, "/EXPORT:GetFileVersionInfoExA=_AheadLib_GetFileVersionInfoExA,@3")
#pragma comment(linker, "/EXPORT:GetFileVersionInfoExW=_AheadLib_GetFileVersionInfoExW,@4")
#pragma comment(linker, "/EXPORT:GetFileVersionInfoSizeA=_AheadLib_GetFileVersionInfoSizeA,@5")
#pragma comment(linker, "/EXPORT:GetFileVersionInfoSizeExA=_AheadLib_GetFileVersionInfoSizeExA,@6")
#pragma comment(linker, "/EXPORT:GetFileVersionInfoSizeExW=_AheadLib_GetFileVersionInfoSizeExW,@7")
#pragma comment(linker, "/EXPORT:GetFileVersionInfoSizeW=_AheadLib_GetFileVersionInfoSizeW,@8")
#pragma comment(linker, "/EXPORT:GetFileVersionInfoW=_AheadLib_GetFileVersionInfoW,@9")
#pragma comment(linker, "/EXPORT:VerFindFileA=_AheadLib_VerFindFileA,@10")
#pragma comment(linker, "/EXPORT:VerFindFileW=_AheadLib_VerFindFileW,@11")
#pragma comment(linker, "/EXPORT:VerInstallFileA=_AheadLib_VerInstallFileA,@12")
#pragma comment(linker, "/EXPORT:VerInstallFileW=_AheadLib_VerInstallFileW,@13")
#pragma comment(linker, "/EXPORT:VerLanguageNameA=_AheadLib_VerLanguageNameA,@14")
#pragma comment(linker, "/EXPORT:VerLanguageNameW=_AheadLib_VerLanguageNameW,@15")
#pragma comment(linker, "/EXPORT:VerQueryValueA=_AheadLib_VerQueryValueA,@16")
#pragma comment(linker, "/EXPORT:VerQueryValueW=_AheadLib_VerQueryValueW,@17")
////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

PVOID g_GetFileVersionInfoA;
PVOID g_GetFileVersionInfoByHandle;
PVOID g_GetFileVersionInfoExA;
PVOID g_GetFileVersionInfoExW;
PVOID g_GetFileVersionInfoSizeA;
PVOID g_GetFileVersionInfoSizeExA;
PVOID g_GetFileVersionInfoSizeExW;
PVOID g_GetFileVersionInfoSizeW;
PVOID g_GetFileVersionInfoW;
PVOID g_VerFindFileA;
PVOID g_VerFindFileW;
PVOID g_VerInstallFileA;
PVOID g_VerInstallFileW;
PVOID g_VerLanguageNameA;
PVOID g_VerLanguageNameW;
PVOID g_VerQueryValueA;
PVOID g_VerQueryValueW;

#define EXTERNC extern "C"
#define NAKED __declspec(naked)
#define EXPORT __declspec(dllexport)

#define ALCPP EXPORT NAKED
#define ALSTD EXTERNC EXPORT NAKED void __stdcall
#define ALCFAST EXTERNC EXPORT NAKED void __fastcall
#define ALCDECL EXTERNC NAKED void __cdecl

#endif

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
namespace DiscordProxy
{
	HMODULE m_hModule = NULL;

	FARPROC WINAPI GetAddress(PCSTR pszProcName, bool optional = false)
	{
		FARPROC fpAddress = GetProcAddress(m_hModule, pszProcName);
		if (fpAddress == NULL && !optional)
		{
			LogError("[DiscordProxy] Failed to resolve real version.dll export: %s", pszProcName);
		}
		return fpAddress;
	}

	inline BOOL WINAPI InitializeAddresses()
	{
		g_GetFileVersionInfoA = GetAddress("GetFileVersionInfoA");
		g_GetFileVersionInfoByHandle = GetAddress("GetFileVersionInfoByHandle");
		g_GetFileVersionInfoExA = GetAddress("GetFileVersionInfoExA", true); // Absent on Win7
		g_GetFileVersionInfoExW = GetAddress("GetFileVersionInfoExW");
		g_GetFileVersionInfoSizeA = GetAddress("GetFileVersionInfoSizeA");
		g_GetFileVersionInfoSizeExA = GetAddress("GetFileVersionInfoSizeExA", true); // Absent on Win7
		g_GetFileVersionInfoSizeExW = GetAddress("GetFileVersionInfoSizeExW");
		g_GetFileVersionInfoSizeW = GetAddress("GetFileVersionInfoSizeW");
		g_GetFileVersionInfoW = GetAddress("GetFileVersionInfoW");
		g_VerFindFileA = GetAddress("VerFindFileA");
		g_VerFindFileW = GetAddress("VerFindFileW");
		g_VerInstallFileA = GetAddress("VerInstallFileA");
		g_VerInstallFileW = GetAddress("VerInstallFileW");
		g_VerLanguageNameA = GetAddress("VerLanguageNameA");
		g_VerLanguageNameW = GetAddress("VerLanguageNameW");
		g_VerQueryValueA = GetAddress("VerQueryValueA");
		g_VerQueryValueW = GetAddress("VerQueryValueW");

		return (g_GetFileVersionInfoA != NULL &&
				g_GetFileVersionInfoW != NULL &&
				g_GetFileVersionInfoSizeA != NULL &&
				g_GetFileVersionInfoSizeW != NULL &&
				g_VerQueryValueA != NULL &&
				g_VerQueryValueW != NULL);
	}

	inline BOOL WINAPI Load()
	{
		wchar_t wzPath[MAX_PATH] = { 0 };
		UINT sysLen = GetSystemDirectoryW(wzPath, MAX_PATH);
		if (sysLen == 0 || sysLen + 13 >= MAX_PATH)
		{
			return FALSE;
		}
		wcscat_s(wzPath, L"\\version.dll");
		m_hModule = LoadLibraryW(wzPath);
		if (m_hModule == NULL)
		{
			LogError(L"[DiscordProxy] Failed to load system version.dll: %s", wzPath);
			return FALSE;
		}
		return InitializeAddresses();
	}
}
using namespace DiscordProxy;
////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

static HMODULE(WINAPI* pMyGetModuleHandleW)(LPCWSTR lpModuleName) = GetModuleHandleW;
static HMODULE(WINAPI* pMyLoadLibraryW)(LPCWSTR lpLibFileName) = LoadLibraryW;
static HMODULE(WINAPI* pMyLoadLibraryExW)(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) = LoadLibraryExW;

static DWORD(WINAPI* pMyGetEnvironmentVariableW)(LPCWSTR lpName, LPWSTR lpBuffer, DWORD nSize) = GetEnvironmentVariableW;
static LSTATUS(WINAPI* pMyRegGetValueW)(
	HKEY hkey,
	LPCWSTR lpSubKey,
	LPCWSTR lpValue,
	DWORD dwFlags,
	LPDWORD pdwType,
	PVOID pvData,
	LPDWORD pcbData
	) = RegGetValueW;

static BOOL(WINAPI* pMyCreateProcessW)(
	LPCWSTR lpApplicationName,
	LPWSTR lpCommandLine,
	LPSECURITY_ATTRIBUTES lpProcessAttributes,
	LPSECURITY_ATTRIBUTES lpThreadAttributes,
	BOOL bInheritHandles,
	DWORD dwCreationFlags,
	LPVOID lpEnvironment,
	LPCWSTR lpCurrentDirectory,
	LPSTARTUPINFOW lpStartupInfo,
	LPPROCESS_INFORMATION lpProcessInformation
	) = CreateProcessW;

wchar_t g_proxy[1024] = { 0 };
bool g_hasProxy = false;
SocketManager g_socketManager;
ProxyInfo g_configProxy;
std::atomic<bool> g_updaterProcess{ false };
std::atomic<bool> g_voiceProcess{ false };
HMODULE g_hModule = NULL;

namespace {

std::atomic<bool> g_coreHooksInstalled{ false };
std::atomic<bool> g_modulePinned{ false };

bool EndsWithPathSegmentCaseInsensitive(LPCWSTR path, LPCWSTR fileName) {
	if (path == nullptr || fileName == nullptr) {
		return false;
	}
	size_t pathLen = wcslen(path);
	size_t fileLen = wcslen(fileName);
	if (pathLen < fileLen) {
		return false;
	}
	if (pathLen > fileLen) {
		wchar_t prev = path[pathLen - fileLen - 1];
		if (prev != L'\\' && prev != L'/') {
			return false;
		}
	}
	return _wcsicmp(path + (pathLen - fileLen), fileName) == 0;
}

bool IsInternetSettingsSubkey(LPCWSTR lpSubKey) {
	if (lpSubKey == nullptr) {
		return false;
	}
	std::wstring sub(lpSubKey);
	while (!sub.empty() && (sub.front() == L'\\' || sub.front() == L'/')) {
		sub.erase(sub.begin());
	}
	while (!sub.empty() && (sub.back() == L'\\' || sub.back() == L'/')) {
		sub.pop_back();
	}
	return _wcsicmp(sub.c_str(), L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings") == 0;
}

std::wstring TrimWideProxy(const std::wstring& s) {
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

// Lightweight Unicode command-line tokenizer (no std::regex, loader-safe).
std::vector<std::wstring> TokenizeCommandLineW(LPCWSTR cmdLine) {
	std::vector<std::wstring> tokens;
	if (cmdLine == nullptr) {
		return tokens;
	}

	const wchar_t* p = cmdLine;
	while (*p != L'\0') {
		while (*p == L' ' || *p == L'\t') {
			++p;
		}
		if (*p == L'\0') {
			break;
		}

		std::wstring tok;
		bool inQuotes = false;
		while (*p != L'\0') {
			if (*p == L'"') {
				inQuotes = !inQuotes;
				++p;
				continue;
			}
			if (!inQuotes && (*p == L' ' || *p == L'\t')) {
				break;
			}
			tok.push_back(*p);
			++p;
		}
		if (!tok.empty()) {
			tokens.push_back(std::move(tok));
		}
	}
	return tokens;
}

bool TryExtractProxyFromSingleSwitch(const std::wstring& tok, std::wstring& outRawProxy) {
	const wchar_t kPrefix[] = L"--proxy-server";
	constexpr size_t kPrefixLen = 14;
	if (tok.size() > kPrefixLen && _wcsnicmp(tok.c_str(), kPrefix, kPrefixLen) == 0 && tok[kPrefixLen] == L'=') {
		size_t valPos = kPrefixLen + 1;
		// Explicitly recognize MyCreateProcessW's historical --proxy-server==<url> wrapper
		if (valPos < tok.size() && tok[valPos] == L'=') {
			++valPos;
		}
		outRawProxy = TrimWideProxy(tok.substr(valPos));
		return !outRawProxy.empty();
	}
	return false;
}

// Supports:
//   --proxy-server=<url>
//   --proxy-server==<url>
//   --proxy-server="<url>"
//   --proxy-server <url>
//   --a=--proxy-server=<url> / -a=--proxy-server=<url> (README Squirrel Update.exe wrapper!)
//   --a="--proxy-server=<url> ..."
bool ExtractProxyFromCommandLineW(LPCWSTR cmdLine, std::wstring& outRawProxy) {
	auto tokens = TokenizeCommandLineW(cmdLine);
	const wchar_t kPrefix[] = L"--proxy-server";
	constexpr size_t kPrefixLen = 14;

	for (size_t i = 0; i < tokens.size(); ++i) {
		const std::wstring& tok = tokens[i];

		if (TryExtractProxyFromSingleSwitch(tok, outRawProxy)) {
			return true;
		}

		if (tok.size() == kPrefixLen && _wcsicmp(tok.c_str(), kPrefix) == 0) {
			if (i + 1 < tokens.size()) {
				outRawProxy = TrimWideProxy(tokens[i + 1]);
				return !outRawProxy.empty();
			}
			return false;
		}

		// Recognize Squirrel Update.exe pass-through argument wrapper: --a=<nested> / -a=<nested> / --process-start-args=<nested>
		std::wstring nested;
		if (tok.size() > 4 && _wcsnicmp(tok.c_str(), L"--a=", 4) == 0) {
			nested = tok.substr(4);
		}
		else if (tok.size() > 3 && _wcsnicmp(tok.c_str(), L"-a=", 3) == 0) {
			nested = tok.substr(3);
		}
		else if (tok.size() > 21 && _wcsnicmp(tok.c_str(), L"--process-start-args=", 21) == 0) {
			nested = tok.substr(21);
		}

		if (!nested.empty()) {
			// Always tokenize nested string first so trailing args (e.g. --a="--proxy-server=... --foo")
			// are never merged into the proxy URL (DP-F7).
			auto subTokens = TokenizeCommandLineW(nested.c_str());
			for (size_t j = 0; j < subTokens.size(); ++j) {
				if (TryExtractProxyFromSingleSwitch(subTokens[j], outRawProxy)) {
					return true;
				}
				if (_wcsicmp(subTokens[j].c_str(), kPrefix) == 0 && j + 1 < subTokens.size()) {
					outRawProxy = TrimWideProxy(subTokens[j + 1]);
					return !outRawProxy.empty();
				}
			}
		}
	}
	return false;
}

bool CommandLineHasProxyServerSwitch(LPCWSTR cmdLine) {
	std::wstring dummy;
	return ExtractProxyFromCommandLineW(cmdLine, dummy);
}

bool ReadEnvStringDynamicW(LPCWSTR envName, std::wstring& outVal) {
	DWORD needed = pMyGetEnvironmentVariableW(envName, nullptr, 0);
	if (needed == 0) {
		return false;
	}
	std::wstring buf(needed, L'\0');
	DWORD written = pMyGetEnvironmentVariableW(envName, &buf[0], needed);
	if (written == 0 || written >= needed) {
		return false;
	}
	buf.resize(written);
	outVal = TrimWideProxy(buf);
	return !outVal.empty();
}

bool ParseCandidateProxyW(const std::wstring& rawWide, ProxyInfo& outInfo, std::string& outUtf8) {
	std::wstring trimmed = TrimWideProxy(rawWide);
	if (trimmed.empty()) {
		return false;
	}
	outUtf8 = WideToUtf8(trimmed);
	outInfo.Parse(outUtf8);
	return outInfo.isSpecified;
}

bool PublishProxyConfig(const ProxyInfo& parsed, const std::string& utf8Raw, bool exportToEnv) {
	if (!parsed.isSpecified) {
		return false;
	}
	std::wstring wide = Utf8toWide(utf8Raw);
	if (wide.size() >= _countof(g_proxy)) {
		return false;
	}
	g_configProxy = parsed;
	wmemcpy(g_proxy, wide.c_str(), wide.size());
	g_proxy[wide.size()] = L'\0';
	g_hasProxy = true;
	if (exportToEnv) {
		SetEnvironmentVariableW(L"DISCORD_PROXY_URL", g_proxy);
	}
	return true;
}

bool IsTargetDiscordExecutable(LPCWSTR exePath) {
	return EndsWithPathSegmentCaseInsensitive(exePath, L"Discord.exe") ||
		   EndsWithPathSegmentCaseInsensitive(exePath, L"DiscordCanary.exe") ||
		   EndsWithPathSegmentCaseInsensitive(exePath, L"DiscordPTB.exe");
}

// Preserve DISCORD_PROXY_URL (with credentials) and DISCORD_PROXY_UDP_* settings when a parent
// launches a child Discord process with an explicit custom lpEnvironment block.
// If the caller provided an ANSI block, converts existing entries from CP_ACP to UTF-16 and
// promotes creationFlags to CREATE_UNICODE_ENVIRONMENT so non-ASCII paths are never corrupted (DP-F6).
LPVOID EnsureDiscordProxyInChildEnv(LPVOID lpEnvironment,
									DWORD& inOutCreationFlags,
									std::vector<wchar_t>& outWideEnv) {
	if (lpEnvironment == nullptr) {
		return lpEnvironment;
	}

	std::vector<std::pair<std::wstring, std::wstring>> desired;
	if (g_hasProxy && g_proxy[0] != L'\0') {
		desired.emplace_back(L"DISCORD_PROXY_URL", std::wstring(g_proxy));
	}
	const LPCWSTR udpEnvNames[] = {
		L"DISCORD_PROXY_UDP_MODE",
		L"DISCORD_PROXY_UDP_PAYLOAD",
		L"DISCORD_PROXY_UDP_DECOY_COUNT"
	};
	for (LPCWSTR name : udpEnvNames) {
		std::wstring val;
		if (ReadEnvStringDynamicW(name, val)) {
			desired.emplace_back(name, std::move(val));
		}
	}
	if (desired.empty()) {
		return lpEnvironment;
	}

	std::vector<std::wstring> existingEntries;
	if ((inOutCreationFlags & CREATE_UNICODE_ENVIRONMENT) != 0) {
		const wchar_t* cur = static_cast<const wchar_t*>(lpEnvironment);
		while (*cur != L'\0') {
			size_t len = wcslen(cur);
			existingEntries.emplace_back(cur, len);
			cur += len + 1;
		}
	}
	else {
		const char* cur = static_cast<const char*>(lpEnvironment);
		while (*cur != '\0') {
			size_t len = std::strlen(cur);
			int wlen = MultiByteToWideChar(CP_ACP, 0, cur, static_cast<int>(len), nullptr, 0);
			if (wlen > 0) {
				std::wstring wEntry(static_cast<size_t>(wlen), L'\0');
				MultiByteToWideChar(CP_ACP, 0, cur, static_cast<int>(len), &wEntry[0], wlen);
				existingEntries.push_back(std::move(wEntry));
			}
			cur += len + 1;
		}
	}

	std::vector<bool> present(desired.size(), false);
	for (const auto& entry : existingEntries) {
		for (size_t i = 0; i < desired.size(); ++i) {
			size_t klen = desired[i].first.size();
			if (entry.size() > klen && entry[klen] == L'=' &&
				_wcsnicmp(entry.c_str(), desired[i].first.c_str(), klen) == 0) {
				present[i] = true;
			}
		}
	}

	std::vector<std::wstring> toAppend;
	for (size_t i = 0; i < desired.size(); ++i) {
		if (!present[i]) {
			toAppend.push_back(desired[i].first + L"=" + desired[i].second);
		}
	}
	if (toAppend.empty()) {
		return lpEnvironment;
	}

	size_t totalChars = 1;
	for (const auto& e : existingEntries) totalChars += e.size() + 1;
	for (const auto& e : toAppend) totalChars += e.size() + 1;
	outWideEnv.reserve(totalChars);

	for (const auto& e : existingEntries) {
		outWideEnv.insert(outWideEnv.end(), e.begin(), e.end());
		outWideEnv.push_back(L'\0');
	}
	for (const auto& e : toAppend) {
		outWideEnv.insert(outWideEnv.end(), e.begin(), e.end());
		outWideEnv.push_back(L'\0');
	}
	outWideEnv.push_back(L'\0');

	inOutCreationFlags |= CREATE_UNICODE_ENVIRONMENT;
	return outWideEnv.data();
}

} // namespace

std::mutex& GetDetoursTransactionMutex() {
	static std::mutex s_detoursMutex;
	return s_detoursMutex;
}

void PinProxyModuleForProcessLifetime() {
	if (g_modulePinned.exchange(true, std::memory_order_acq_rel)) {
		return;
	}
	if (g_hModule != NULL) {
		HMODULE pinned = NULL;
		if (!GetModuleHandleExW(
				GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
				reinterpret_cast<LPCWSTR>(g_hModule),
				&pinned)) {
			g_modulePinned.store(false, std::memory_order_release);
		}
	}
}

// updater.node proxy environment variable hook (compatible with 1.0.9273+ ALL_PROXY)
DWORD WINAPI MyGetEnvironmentVariableW(
	LPCWSTR lpName,
	LPWSTR lpBuffer,
	DWORD nSize) {

	if (g_updaterProcess.load(std::memory_order_acquire) && g_hasProxy && lpName != nullptr) {
		if (lstrcmpiW(lpName, L"ALL_PROXY") == 0 ||
			lstrcmpiW(lpName, L"HTTPS_PROXY") == 0 ||
			lstrcmpiW(lpName, L"HTTP_PROXY") == 0) {

			std::wstring wProxy = Utf8toWide(g_configProxy.GetProxyForceHttp().c_str());
			DWORD needed = static_cast<DWORD>(wProxy.size());
			if (lpBuffer == nullptr || nSize <= needed) {
				return needed + 1;
			}
			wmemcpy(lpBuffer, wProxy.c_str(), needed);
			lpBuffer[needed] = L'\0';
			return needed;
		}
	}

	return pMyGetEnvironmentVariableW(lpName, lpBuffer, nSize);
}

// Prevent Windows system proxy (ProxyEnable=1) from overriding updater.node's ALL_PROXY.
LSTATUS WINAPI MyRegGetValueW(
	HKEY hkey,
	LPCWSTR lpSubKey,
	LPCWSTR lpValue,
	DWORD dwFlags,
	LPDWORD pdwType,
	PVOID pvData,
	LPDWORD pcbData) {

	if (g_updaterProcess.load(std::memory_order_acquire) && g_hasProxy &&
		hkey == HKEY_CURRENT_USER &&
		lpSubKey != nullptr && lpValue != nullptr &&
		lstrcmpiW(lpValue, L"ProxyEnable") == 0 &&
		IsInternetSettingsSubkey(lpSubKey)) {

		DWORD localType = 0;
		LPDWORD typePtr = (pdwType != nullptr) ? pdwType : &localType;
		LSTATUS status = pMyRegGetValueW(hkey, lpSubKey, lpValue, dwFlags, typePtr, pvData, pcbData);
		if (status == ERROR_SUCCESS && *typePtr == REG_DWORD &&
			pvData != nullptr && pcbData != nullptr && *pcbData >= sizeof(DWORD)) {
			*reinterpret_cast<DWORD*>(pvData) = 0;
		}
		return status;
	}

	return pMyRegGetValueW(hkey, lpSubKey, lpValue, dwFlags, pdwType, pvData, pcbData);
}

// Propagate proxy switch, version.dll, and authenticated DISCORD_PROXY_URL to launched Discord processes
BOOL WINAPI MyCreateProcessW(
	LPCWSTR lpApplicationName,
	LPWSTR lpCommandLine,
	LPSECURITY_ATTRIBUTES lpProcessAttributes,
	LPSECURITY_ATTRIBUTES lpThreadAttributes,
	BOOL bInheritHandles,
	DWORD dwCreationFlags,
	LPVOID lpEnvironment,
	LPCWSTR lpCurrentDirectory,
	LPSTARTUPINFOW lpStartupInfo,
	LPPROCESS_INFORMATION lpProcessInformation) {

	std::wstring targetExe;
	if (lpApplicationName != nullptr && lpApplicationName[0] != L'\0') {
		targetExe = lpApplicationName;
	}
	else if (lpCommandLine != nullptr) {
		auto tokens = TokenizeCommandLineW(lpCommandLine);
		if (!tokens.empty()) {
			targetExe = tokens[0];
		}
	}

	if (!targetExe.empty() && IsTargetDiscordExecutable(targetExe.c_str())) {
		std::vector<wchar_t> augWideEnv;
		DWORD effectiveFlags = dwCreationFlags;
		LPVOID effectiveEnv = EnsureDiscordProxyInChildEnv(lpEnvironment, effectiveFlags, augWideEnv);

		if (g_hasProxy && lpCommandLine != nullptr && !CommandLineHasProxyServerSwitch(lpCommandLine)) {
			std::wstring cmd(lpCommandLine);
			cmd.append(L" --proxy-server==");
			cmd.append(Utf8toWide(g_configProxy.GetProxyNoAuth().c_str()));

			size_t lastSlash = targetExe.find_last_of(L"\\/");
			if (lastSlash != std::wstring::npos && g_hModule != NULL) {
				std::wstring targetVersionDll = targetExe.substr(0, lastSlash) + L"\\version.dll";
				wchar_t currentDllPath[MAX_PATH] = { 0 };
				DWORD len = GetModuleFileNameW(g_hModule, currentDllPath, MAX_PATH);
				if (len > 0 && len < MAX_PATH && _wcsicmp(currentDllPath, targetVersionDll.c_str()) != 0) {
					CopyFileW(currentDllPath, targetVersionDll.c_str(), TRUE);
				}
			}

			std::vector<wchar_t> mutableCmd(cmd.begin(), cmd.end());
			mutableCmd.push_back(L'\0');
			return pMyCreateProcessW(lpApplicationName, mutableCmd.data(), lpProcessAttributes, lpThreadAttributes,
									 bInheritHandles, effectiveFlags, effectiveEnv, lpCurrentDirectory,
									 lpStartupInfo, lpProcessInformation);
		}

		if (effectiveEnv != lpEnvironment) {
			return pMyCreateProcessW(lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
									 bInheritHandles, effectiveFlags, effectiveEnv, lpCurrentDirectory,
									 lpStartupInfo, lpProcessInformation);
		}
	}

	return pMyCreateProcessW(lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
							 bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory,
							 lpStartupInfo, lpProcessInformation);
}

// Zero runtime Detours patching: hooks are already installed single-threaded at DllMain;
// OnModuleLoaded only flips atomic activation flags (R10)!
void OnModuleLoaded(LPCWSTR moduleName) {
	if (moduleName == nullptr) {
		return;
	}

	if (!g_updaterProcess.load(std::memory_order_relaxed) &&
		EndsWithPathSegmentCaseInsensitive(moduleName, L"updater.node")) {
		if (!g_updaterProcess.exchange(true, std::memory_order_acq_rel)) {
			LogDebug(L"[DiscordProxy] updater.node loaded (updater hooks activated)");
		}
	}

	if (!g_voiceProcess.load(std::memory_order_relaxed) &&
		EndsWithPathSegmentCaseInsensitive(moduleName, L"discord_voice.node")) {
		if (!g_voiceProcess.exchange(true, std::memory_order_acq_rel)) {
			LogDebug(L"[DiscordProxy] discord_voice.node loaded (UDP hooks activated)");
		}
	}
}

HMODULE WINAPI MyGetModuleHandleW(LPCWSTR lpModuleName) {
	HMODULE hModule = pMyGetModuleHandleW(lpModuleName);
	if (hModule && lpModuleName) {
		OnModuleLoaded(lpModuleName);
	}
	return hModule;
}

HMODULE WINAPI MyLoadLibraryW(LPCWSTR lpLibFileName) {
	HMODULE hModule = pMyLoadLibraryW(lpLibFileName);
	if (hModule && lpLibFileName) {
		OnModuleLoaded(lpLibFileName);
	}
	return hModule;
}

HMODULE WINAPI MyLoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
	HMODULE hModule = pMyLoadLibraryExW(lpLibFileName, hFile, dwFlags);
	if (hModule && lpLibFileName) {
		OnModuleLoaded(lpLibFileName);
	}
	return hModule;
}

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

BOOL APIENTRY LoadProxyConfig() {
	std::wstring cliRawW, envDiscordRawW;
	ProxyInfo cliInfo, envDiscordInfo;
	std::string cliUtf8, envDiscordUtf8;

	bool hasCli = ExtractProxyFromCommandLineW(GetCommandLineW(), cliRawW) &&
				  ParseCandidateProxyW(cliRawW, cliInfo, cliUtf8);
	bool hasEnvDiscord = ReadEnvStringDynamicW(L"DISCORD_PROXY_URL", envDiscordRawW) &&
						 ParseCandidateProxyW(envDiscordRawW, envDiscordInfo, envDiscordUtf8);

	if (hasCli) {
		if (!cliInfo.isAuth && hasEnvDiscord && envDiscordInfo.isAuth &&
			envDiscordInfo.protocol == cliInfo.protocol &&
			_stricmp(envDiscordInfo.host.c_str(), cliInfo.host.c_str()) == 0 &&
			envDiscordInfo.port == cliInfo.port) {
			if (PublishProxyConfig(envDiscordInfo, envDiscordUtf8, /*exportToEnv=*/false)) {
				return TRUE;
			}
		}
		if (PublishProxyConfig(cliInfo, cliUtf8, /*exportToEnv=*/true)) {
			return TRUE;
		}
	}

	if (hasEnvDiscord && PublishProxyConfig(envDiscordInfo, envDiscordUtf8, /*exportToEnv=*/false)) {
		return TRUE;
	}

	const LPCWSTR fallbackEnvs[] = { L"ALL_PROXY", L"HTTPS_PROXY", L"HTTP_PROXY" };
	for (LPCWSTR envName : fallbackEnvs) {
		std::wstring valW;
		ProxyInfo info;
		std::string utf8;
		if (ReadEnvStringDynamicW(envName, valW) && ParseCandidateProxyW(valW, info, utf8)) {
			if (PublishProxyConfig(info, utf8, /*exportToEnv=*/true)) {
				return TRUE;
			}
		}
	}

	std::wstring dllIni = GetVersionDllDirectory() + L"\\proxy.ini";
	wchar_t iniBuf[2048] = { 0 };
	DWORD result = GetPrivateProfileStringW(L"Config", L"Proxy", L"", iniBuf, static_cast<DWORD>(_countof(iniBuf)), dllIni.c_str());
	if (result == 0) {
		result = GetPrivateProfileStringW(L"Config", L"Proxy", L"", iniBuf, static_cast<DWORD>(_countof(iniBuf)), L".\\proxy.ini");
	}
	if (result > 0 && result < _countof(iniBuf) - 1) {
		ProxyInfo iniInfo;
		std::string iniUtf8;
		if (ParseCandidateProxyW(std::wstring(iniBuf, result), iniInfo, iniUtf8)) {
			PublishProxyConfig(iniInfo, iniUtf8, /*exportToEnv=*/true);
		}
	}

	return g_hasProxy ? TRUE : FALSE;
}

BOOL APIENTRY InstallHook() {
	std::lock_guard<std::mutex> lock(GetDetoursTransactionMutex());
	if (g_coreHooksInstalled.load(std::memory_order_acquire)) {
		return TRUE;
	}

	LONG err = DetourTransactionBegin();
	if (err != NO_ERROR) {
		LogError("[DiscordProxy] DetourTransactionBegin failed: %ld", err);
		return FALSE;
	}
	DetourUpdateThread(GetCurrentThread());

	bool attachOk =
		(DetourAttach(reinterpret_cast<void**>(&pMyGetEnvironmentVariableW), MyGetEnvironmentVariableW) == NO_ERROR) &&
		(DetourAttach(reinterpret_cast<void**>(&pMyRegGetValueW), MyRegGetValueW) == NO_ERROR) &&
		(DetourAttach(reinterpret_cast<void**>(&pMyCreateProcessW), MyCreateProcessW) == NO_ERROR) &&
		(DetourAttach(reinterpret_cast<void**>(&pMyLoadLibraryW), MyLoadLibraryW) == NO_ERROR) &&
		(DetourAttach(reinterpret_cast<void**>(&pMyLoadLibraryExW), MyLoadLibraryExW) == NO_ERROR) &&
		(DetourAttach(reinterpret_cast<void**>(&pMyGetModuleHandleW), MyGetModuleHandleW) == NO_ERROR);

	if (!attachOk) {
		DetourTransactionAbort();
		LogError("[DiscordProxy] DetourAttach failed while installing core hooks");
		return FALSE;
	}

	LONG ret = DetourTransactionCommit();
	if (ret == NO_ERROR) {
		g_coreHooksInstalled.store(true, std::memory_order_release);
		PinProxyModuleForProcessLifetime();
		return TRUE;
	}

	LogError("[DiscordProxy] DetourTransactionCommit failed: %ld", ret);
	return FALSE;
}

BOOL APIENTRY UnInstallHook() {
	std::lock_guard<std::mutex> lock(GetDetoursTransactionMutex());
	if (!g_coreHooksInstalled.exchange(false, std::memory_order_acq_rel)) {
		return TRUE;
	}

	LONG ret = NO_ERROR;
	if (DetourTransactionBegin() == NO_ERROR) {
		DetourUpdateThread(GetCurrentThread());
		DetourDetach(reinterpret_cast<void**>(&pMyGetEnvironmentVariableW), MyGetEnvironmentVariableW);
		DetourDetach(reinterpret_cast<void**>(&pMyRegGetValueW), MyRegGetValueW);
		DetourDetach(reinterpret_cast<void**>(&pMyCreateProcessW), MyCreateProcessW);
		DetourDetach(reinterpret_cast<void**>(&pMyGetModuleHandleW), MyGetModuleHandleW);
		DetourDetach(reinterpret_cast<void**>(&pMyLoadLibraryW), MyLoadLibraryW);
		DetourDetach(reinterpret_cast<void**>(&pMyLoadLibraryExW), MyLoadLibraryExW);
		ret = DetourTransactionCommit();
	}

	return ret == NO_ERROR;
}

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// DLL entry point
BOOL WINAPI DllMain(HMODULE hModule, DWORD dwReason, PVOID pvReserved)
{
	if (dwReason == DLL_PROCESS_ATTACH)
	{
		g_hModule = hModule;
		DisableThreadLibraryCalls(hModule);
		BOOL loaded = Load();
		if (!loaded) {
			return FALSE;
		}
		LoadProxyConfig();

		// Install all Detours hooks ONCE while process is single-threaded (R10);
		// updater/voice behavior remains dormant behind 1-instruction atomic checks
		// until updater.node or discord_voice.node loads.
		InstallHook();
		InstallWsHook();
		InstallUdpHook();

		wchar_t forceUdp[16] = { 0 };
		if (pMyGetEnvironmentVariableW(L"DISCORD_PROXY_FORCE_UDP_HOOK", forceUdp, static_cast<DWORD>(_countof(forceUdp))) > 0 &&
			lstrcmpiW(forceUdp, L"1") == 0) {
			g_voiceProcess.store(true, std::memory_order_release);
		}

		return TRUE;
	}
	else if (dwReason == DLL_PROCESS_DETACH)
	{
		(void)pvReserved;
	}

	return TRUE;
}
////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

#if !_WIN64
ALCDECL AheadLib_GetFileVersionInfoA(void)
{
	__asm JMP g_GetFileVersionInfoA;
}

ALCDECL AheadLib_GetFileVersionInfoByHandle(void)
{
	__asm JMP g_GetFileVersionInfoByHandle;
}

ALCDECL AheadLib_GetFileVersionInfoExA(void)
{
	__asm JMP g_GetFileVersionInfoExA;
}

ALCDECL AheadLib_GetFileVersionInfoExW(void)
{
	__asm JMP g_GetFileVersionInfoExW;
}

ALCDECL AheadLib_GetFileVersionInfoSizeA(void)
{
	__asm JMP g_GetFileVersionInfoSizeA;
}

ALCDECL AheadLib_GetFileVersionInfoSizeExA(void)
{
	__asm JMP g_GetFileVersionInfoSizeExA;
}

ALCDECL AheadLib_GetFileVersionInfoSizeExW(void)
{
	__asm JMP g_GetFileVersionInfoSizeExW;
}

ALCDECL AheadLib_GetFileVersionInfoSizeW(void)
{
	__asm JMP g_GetFileVersionInfoSizeW;
}

ALCDECL AheadLib_GetFileVersionInfoW(void)
{
	__asm JMP g_GetFileVersionInfoW;
}

ALCDECL AheadLib_VerFindFileA(void)
{
	__asm JMP g_VerFindFileA;
}

ALCDECL AheadLib_VerFindFileW(void)
{
	__asm JMP g_VerFindFileW;
}

ALCDECL AheadLib_VerInstallFileA(void)
{
	__asm JMP g_VerInstallFileA;
}

ALCDECL AheadLib_VerInstallFileW(void)
{
	__asm JMP g_VerInstallFileW;
}

ALCDECL AheadLib_VerLanguageNameA(void)
{
	__asm JMP g_VerLanguageNameA;
}

ALCDECL AheadLib_VerLanguageNameW(void)
{
	__asm JMP g_VerLanguageNameW;
}

ALCDECL AheadLib_VerQueryValueA(void)
{
	__asm JMP g_VerQueryValueA;
}

ALCDECL AheadLib_VerQueryValueW(void)
{
	__asm JMP g_VerQueryValueW;
}
#endif
