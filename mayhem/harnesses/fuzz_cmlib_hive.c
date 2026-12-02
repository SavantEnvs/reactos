/*
 * libFuzzer harness: ReactOS registry hive loader (sdk/lib/cmlib, host build).
 *
 * The input is a registry hive file ("regf" base block + hive bins). It is
 * loaded the way the kernel loads a hive file from disk: HvInitialize(HINIT_FILE)
 * with FileRead callbacks served (bounds-checked) from the fuzz buffer, then
 * validated with CmCheckRegistry, then every key and value reachable from the
 * root cell is enumerated through the cmlib index/value routines.
 */
#include "mkhive.h"
#include <string.h>

typedef struct _FUZZ_HIVE {
    CMHIVE CmHive;           /* must be first: callbacks cast PHHIVE -> this */
} FUZZ_HIVE;

static const UCHAR *g_data;
static size_t g_size;

PVOID NTAPI CmpAllocate(IN SIZE_T Size, IN BOOLEAN Paged, IN ULONG Tag)
{
    return malloc((size_t)Size);
}

VOID NTAPI CmpFree(IN PVOID Ptr, IN ULONG Quota)
{
    free(Ptr);
}

static BOOLEAN NTAPI FuzzFileRead(IN PHHIVE Hive, IN ULONG FileType, IN PULONG FileOffset,
                                  OUT PVOID Buffer, IN SIZE_T BufferLength)
{
    if (FileType != HFILE_TYPE_PRIMARY)
        return FALSE; /* no .log / .alt file */
    if (*FileOffset > g_size || BufferLength > g_size - *FileOffset)
        return FALSE;
    memcpy(Buffer, g_data + *FileOffset, BufferLength);
    return TRUE;
}

static BOOLEAN NTAPI FuzzFileWrite(IN PHHIVE Hive, IN ULONG FileType, IN PULONG FileOffset,
                                   IN PVOID Buffer, IN SIZE_T BufferLength)
{
    return TRUE; /* recovered data is discarded */
}

static BOOLEAN NTAPI FuzzFileSetSize(IN PHHIVE Hive, IN ULONG FileType, IN ULONG FileSize,
                                     IN ULONG OldFileSize)
{
    return TRUE;
}

static BOOLEAN NTAPI FuzzFileFlush(IN PHHIVE Hive, IN ULONG FileType, PLARGE_INTEGER FileOffset,
                                   ULONG Length)
{
    return TRUE;
}

static unsigned g_budget;

static void WalkKey(PHHIVE Hive, HCELL_INDEX Cell, int Depth)
{
    PCM_KEY_NODE Node;
    ULONG i;

    if (Depth > 64 || g_budget == 0 || Cell == HCELL_NIL)
        return;
    g_budget--;

    Node = (PCM_KEY_NODE)HvGetCell(Hive, Cell);
    if (!Node)
        return;

    /* Values */
    if (Node->ValueList.Count && Node->ValueList.List != HCELL_NIL) {
        PHCELL_INDEX List = (PHCELL_INDEX)HvGetCell(Hive, Node->ValueList.List);
        if (List) {
            for (i = 0; i < Node->ValueList.Count && g_budget; i++, g_budget--) {
                PCM_KEY_VALUE Value = (PCM_KEY_VALUE)HvGetCell(Hive, List[i]);
                ULONG Length = 0;
                PVOID Data = NULL;
                BOOLEAN Allocated = FALSE;
                HCELL_INDEX ToRelease = HCELL_NIL;
                if (!Value)
                    continue;
                if (CmpGetValueData(Hive, Value, &Length, &Data, &Allocated, &ToRelease)) {
                    volatile UCHAR sink = 0;
                    /* Length is the value's *claimed* DataLength. Touch the last byte only
                     * within the storage CmpGetValueData actually returned: the inline
                     * Data field for a small value, the data cell (HvGetCellSize) otherwise,
                     * the same bound cmlib's own CmpCopyValue uses (cmvalue.c). */
                    ULONG Avail = 0;
                    if (Data && !Allocated && ToRelease == HCELL_NIL)
                        Avail = sizeof(Value->Data);
                    else if (Data && ToRelease != HCELL_NIL) {
                        LONG CellSize = HvGetCellSize(Hive, Data);
                        Avail = CellSize > 0 ? (ULONG)CellSize : 0;
                    }
                    if (Data && Length && Length <= Avail)
                        sink ^= ((PUCHAR)Data)[Length - 1];
                    (void)sink;
                    if (Allocated)
                        CmpFree(Data, 0);
                    if (ToRelease != HCELL_NIL)
                        HvReleaseCell(Hive, ToRelease);
                }
                HvReleaseCell(Hive, List[i]);
            }
            HvReleaseCell(Hive, Node->ValueList.List);
        }
    }

    /* Subkeys, through the index routines (lf/lh/li/ri) */
    for (i = 0; g_budget; i++) {
        HCELL_INDEX Child = CmpFindSubKeyByNumber(Hive, Node, i);
        if (Child == HCELL_NIL)
            break;
        WalkKey(Hive, Child, Depth + 1);
    }

    /* Name lookup of the key's own first subkey name exercises the hash/compare path */
    if (Node->SubKeyCounts[Stable]) {
        UNICODE_STRING Name;
        RtlInitUnicodeString(&Name, L"SOFTWARE\\Microsoft");
        (void)CmpFindSubKeyByName(Hive, Node, &Name);
    }

    HvReleaseCell(Hive, Cell);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FUZZ_HIVE *Fh;
    NTSTATUS Status;

    g_data = data;
    g_size = size;

    Fh = calloc(1, sizeof(*Fh));
    if (!Fh)
        return 0;

    Status = HvInitialize(&Fh->CmHive.Hive,
                          HINIT_FILE,
                          0,
                          HFILE_TYPE_PRIMARY,
                          NULL,
                          CmpAllocate,
                          CmpFree,
                          FuzzFileSetSize,
                          FuzzFileWrite,
                          FuzzFileRead,
                          FuzzFileFlush,
                          1,
                          NULL);
    if (NT_SUCCESS(Status)) {
        CM_CHECK_REGISTRY_STATUS Check =
            CmCheckRegistry(&Fh->CmHive, CM_CHECK_REGISTRY_PURGE_VOLATILES |
                                         CM_CHECK_REGISTRY_VALIDATE_HIVE);
        if (CM_CHECK_REGISTRY_SUCCESS(Check)) {
            g_budget = 100000;
            WalkKey(&Fh->CmHive.Hive, Fh->CmHive.Hive.BaseBlock->RootCell, 0);
        }
        HvFree(&Fh->CmHive.Hive);
    }
    free(Fh);
    return 0;
}
