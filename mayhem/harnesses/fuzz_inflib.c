/*
 * libFuzzer harness: ReactOS INF parser (sdk/lib/inflib, host build: infcore.c,
 * infget.c, infhostget.c, infhostput.c).
 *
 * The input is an INF file. It is parsed with InfHostOpenFile (from a scratch
 * copy under $TMPDIR); then
 * every section named in the input ("[name]" lines) is enumerated line by line
 * and every field is read back through the string/int/binary/multi-sz getters.
 * (InfHostWriteFile is not called: its Output() overflows the output buffer on
 * ordinary INFs, infput.c:83, which would mask every other finding.)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <typedefs.h>
#include <infhost.h>

#define MAX_SECTIONS 64
#define MAX_NAME 128

static void WalkSection(HINF Inf, const WCHAR *Section)
{
    PINFCONTEXT Ctx = NULL;
    WCHAR Buf[512];
    UCHAR Bin[512];
    ULONG Req;
    unsigned Lines = 0;

    (void)InfHostGetLineCount(Inf, Section);
    if (InfHostFindFirstLine(Inf, Section, NULL, &Ctx) != 0)
        return;
    do {
        LONG Fields = InfHostGetFieldCount(Ctx);
        LONG f;
        WCHAR *Key = NULL, *Data = NULL;
        INT Int;
        InfHostGetData(Ctx, &Key, &Data);
        /*
         * Field 0 (the key) is read through InfHostGetData above: the getters below
         * dereference CacheLine->Key unchecked for FieldIndex 0, which is NULL on
         * every key-less line (infget.c:130 via InfpGetStringField), so they start at 1.
         */
        for (f = 1; f <= Fields && f < 32; f++) {
            InfHostGetStringField(Ctx, f, Buf, sizeof(Buf) / sizeof(Buf[0]), &Req);
            InfHostGetIntField(Ctx, f, &Int);
            InfHostGetBinaryField(Ctx, f, Bin, sizeof(Bin), &Req);
            InfHostGetMultiSzField(Ctx, f, Buf, sizeof(Buf) / sizeof(Buf[0]), &Req);
            InfHostGetDataField(Ctx, f, &Data);
        }
    } while (++Lines < 4096 && InfHostFindNextLine(Ctx, Ctx) == 0);
    InfHostFreeContext(Ctx);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    HINF Inf;
    ULONG ErrorLine = 0;
    WCHAR Sections[MAX_SECTIONS][MAX_NAME];
    int nSections = 0;
    size_t i;

    if (size > 1 << 20)
        return -1;

    /* Section names, gathered from the raw input (ASCII "[name]" lines). */
    for (i = 0; i < size && nSections < MAX_SECTIONS; i++) {
        if (data[i] == '[' && (i == 0 || data[i - 1] == '\n')) {
            size_t j = i + 1, n = 0;
            while (j < size && data[j] != ']' && data[j] != '\n' && n < MAX_NAME - 1)
                Sections[nSections][n++] = data[j++];
            Sections[nSections][n] = 0;
            nSections++;
        }
    }

    /*
     * InfHostOpenBufferedFile is not used: it writes its two terminator WCHARs at
     * FileBuffer[BufferSize] of a (BufferSize + 2)-byte buffer, a heap overflow on
     * every input (infhostgen.c:46). InfHostOpenFile is the entry mkhive uses.
     */
    {
        const char *tmp = getenv("TMPDIR");
        char path[4096];
        int fd;
        snprintf(path, sizeof(path), "%s/fuzz_inflib.XXXXXX", tmp && *tmp ? tmp : "/tmp");
        fd = mkstemp(path);
        if (fd < 0)
            return 0;
        if (write(fd, data, size) != (ssize_t)size) {
            close(fd);
            unlink(path);
            return 0;
        }
        close(fd);

        if (InfHostOpenFile(&Inf, path, 0, &ErrorLine) == 0) {
            for (i = 0; i < (size_t)nSections; i++)
                WalkSection(Inf, Sections[i]);
            WalkSection(Inf, L"Version");
            WalkSection(Inf, L"Strings");

            InfHostCloseFile(Inf);
        }
        unlink(path);
    }
    return 0;
}
