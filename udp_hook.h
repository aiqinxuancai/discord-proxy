#pragma once

#include <WinSock2.h>
#include <Windows.h>

// Install UDP + IOCP hooks once at startup (single-threaded DllMain) and gate active
// interception via g_voiceProcess. Safe to call multiple times (idempotent).
BOOL APIENTRY InstallUdpHook();

// Uninstall UDP hooks and tear down active UDP associations.
void UninstallUdpHook();

// Called from ws_hook.cpp when socket()/WSASocketW() creates a SOCK_DGRAM socket,
// so udp_hook knows which UDP sockets were created under our hooks without double-detouring.
void NotifyUdpSocketCreated(SOCKET s);
