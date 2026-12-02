/*
 * Minimal stand-in for boot/freeldr/freeldr/include/freeldr.h, enough to compile
 * FreeLoader's INI parser (lib/inifile/parse.c, inifile.c) as a host library for
 * fuzz_freeldr_ini. The loader's temporary heap becomes malloc/free; the list
 * helpers and base types come from the ReactOS host headers (sdk/include/host).
 */
#pragma once
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <typedefs.h>

#define _stricmp strcasecmp
#ifndef RtlZeroMemory
#define RtlZeroMemory(d, l) memset((d), 0, (l))
#endif

static inline PVOID FrLdrTempAlloc(SIZE_T Size, ULONG Tag) { (void)Tag; return malloc(Size); }
static inline VOID FrLdrTempFree(PVOID Ptr, ULONG Tag) { (void)Tag; free(Ptr); }

#include "../../../boot/freeldr/freeldr/include/inifile.h"
