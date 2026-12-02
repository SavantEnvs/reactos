/*
 * libFuzzer harness: FreeLoader's freeldr.ini parser (boot/freeldr/freeldr/lib/inifile).
 *
 * The input is a freeldr.ini file. It is parsed with IniParseFile (what
 * IniFileInitialize does with the file read from the boot volume), then read
 * back the way the loader's boot menu and settings code do: every section is
 * opened by name, every setting is read by number with buffers sized by
 * IniGetSectionSetting{Name,Value}Size, well-known settings are looked up by
 * name and modified. IniCleanup and the counters reset all global state after
 * each input.
 */
#include "freeldr.h"

static void WalkSection(ULONG_PTR Id)
{
    ULONG n = IniGetNumSectionItems(Id), i;
    char Buf[256];

    for (i = 0; i < n && i < 4096; i++) {
        ULONG NameSize = IniGetSectionSettingNameSize(Id, i);
        ULONG ValueSize = IniGetSectionSettingValueSize(Id, i);
        PCHAR Name = malloc(NameSize ? NameSize : 1);
        PCHAR Value = malloc(ValueSize ? ValueSize : 1);
        if (Name && Value)
            IniReadSettingByNumber(Id, i, Name, NameSize, Value, ValueSize);
        free(Name);
        free(Value);
    }
    IniReadSettingByName(Id, "DefaultOS", Buf, sizeof(Buf));
    IniReadSettingByName(Id, "TimeOut", Buf, sizeof(Buf));
    IniReadSettingByName(Id, "BootType", Buf, sizeof(Buf));
    IniReadSettingByName(Id, "SystemPath", Buf, 8);
    IniModifySettingValue(Id, "TimeOut", "5");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    PLIST_ENTRY Head, Entry;
    ULONG_PTR Id;
    char Names[64][128];
    int nNames = 0, i;

    if (size > 1 << 20)
        return -1;

    if (IniParseFile((PCSTR)data, (ULONG)size)) {
        Head = IniGetFileSectionListHead();
        for (Entry = Head->Flink; Entry != Head && nNames < 64; Entry = Entry->Flink) {
            PINI_SECTION Section = CONTAINING_RECORD(Entry, INI_SECTION, ListEntry);
            snprintf(Names[nNames++], sizeof(Names[0]), "%s", Section->SectionName);
        }
        for (i = 0; i < nNames; i++)
            if (IniOpenSection(Names[i], &Id))
                WalkSection(Id);
        if (IniOpenSection("FREELOADER", &Id) || IniAddSection("FREELOADER", &Id))
            IniAddSettingValueToSection(Id, "DefaultOS", "ReactOS");
    }

    IniCleanup();
    IniFileSectionCount = 0;
    IniFileSettingCount = 0;
    return 0;
}
