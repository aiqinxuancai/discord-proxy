#pragma once

#include <WinSock2.h>
#include <Windows.h>
#include <mutex>

// Process-wide Detours transaction coordinator shared across dllmain / ws_hook / udp_hook.
std::mutex& GetDetoursTransactionMutex();

// Pin this proxy DLL into the process address space once hooks are active so FreeLibrary
// cannot unmap code or buffers owned by pending Winsock/IOCP/APC operations.
void PinProxyModuleForProcessLifetime();

// RAII thread-local guard so internal sockets (e.g., UDP SOCKS5 TCP control sockets)
// bypass updater.node HTTP-CONNECT->SOCKS5 hook bookkeeping.
struct ScopedWsHookBypass {
	bool prev;
	ScopedWsHookBypass();
	~ScopedWsHookBypass();
};

// Install WebSocket/updater TCP hooks for ws2_32.dll functions (idempotent).
BOOL APIENTRY InstallWsHook();

// Uninstall WebSocket/updater TCP hooks.
void UninstallWsHook();

// Clean up any per-socket fake HTTP response buffer on closesocket.
void NotifyWsSocketClosed(SOCKET s);
