/* Stand-in for FreeLoader's debug.h: debug channels and trace macros compile away. */
#pragma once
#define DBG_DEFAULT_CHANNEL(ch) static const int __freeldr_dbg_channel_unused = 0
#define TRACE(...) do { } while (0)
#define WARN(...)  do { } while (0)
#define ERR(...)   do { } while (0)
#define DbgDumpBuffer(...) do { } while (0)
