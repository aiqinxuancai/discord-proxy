#pragma once

#include <stdio.h>
#include <windows.h>

void LogDebug(const char* format, ...);

void LogDebug(const wchar_t* format, ...);

void LogError(const char* format, ...);


void LogError(const wchar_t* format, ...);


void LogInfo(const char* format, ...);

void LogInfo(const wchar_t* format, ...);