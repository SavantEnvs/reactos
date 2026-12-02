/*
 * libFuzzer harness: hhpcomp's HTML Help project reader (sdk/tools/hhpcomp/hhp_reader.cpp).
 *
 * The input is an .hhp project file. hhpcomp's main() hands the project path to
 * hhp_reader, which opens it with an ifstream, parses the [OPTIONS] key=value
 * section and the [FILES] list, and resolves every listed file with realpath().
 * The reader only takes a path, so the input is written to one scratch file under
 * $TMPDIR (rewritten for every input) and the reader is constructed on it; then the
 * same getters main() calls are read back.
 *
 * Not harnessed: the CHM compiler main() runs afterwards (chmc_init/chmc_add_file).
 * It writes the CHM to a path named by the input ("Compiled file=") and reads the
 * files named in [FILES] from disk, so it would let the fuzzer create files anywhere.
 *
 * hhp_reader reports malformed projects by throwing std::exception (logic_error for a
 * duplicate section, runtime_error from realpath for a missing file). hhpcomp's main()
 * does not catch them; here they are the reader's error return and are caught.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdexcept>
#include <string>

#include "hhp_reader.h"

static char g_path[4096];

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp)
        tmp = "/tmp";
    snprintf(g_path, sizeof(g_path), "%s/fuzz_hhp_XXXXXX.hhp", tmp);
    int fd = mkstemps(g_path, 4);
    if (fd < 0)
        abort();
    close(fd);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_path[0])
        LLVMFuzzerInitialize(NULL, NULL);

    FILE *f = fopen(g_path, "wb");
    if (!f)
        abort();
    if (size && fwrite(data, 1, size, f) != size)
        abort();
    fclose(f);

    try {
        hhp_reader project(g_path);
        volatile size_t sink = 0;
        sink += project.get_title_string().size();
        sink += project.get_contents_file_string().size();
        sink += project.get_index_file_string().size();
        sink += project.get_default_topic_string().size();
        sink += project.get_language_code();
        sink += project.get_compiled_file_string().size();
        for (set<string>::iterator it = project.get_file_pathes_iterator_begin();
             it != project.get_file_pathes_iterator_end(); ++it)
            sink += it->size();
        (void)sink;
    } catch (const std::exception &) {
        /* malformed project: the reader's error return */
    }
    return 0;
}
