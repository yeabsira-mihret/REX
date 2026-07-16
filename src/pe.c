#include "rex.h"

size_t parse_pe_sections(const unsigned char *data, size_t size, PeSection **out) {
    if (size < sizeof(IMAGE_DOS_HEADER)) return 0;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER*)data;
    if (dos->e_magic != 0x5A4D) return 0;

    size_t nt_off = (size_t)dos->e_lfanew;
    if (nt_off + 4 + sizeof(IMAGE_FILE_HEADER) > size) return 0;
    uint32_t sig = *(const uint32_t*)(data + nt_off);
    if (sig != 0x00004550) return 0;

    const IMAGE_FILE_HEADER *fh = (const IMAGE_FILE_HEADER*)(data + nt_off + 4);
    uint16_t nsec = fh->NumberOfSections;
    size_t sect_off = nt_off + 4 + sizeof(IMAGE_FILE_HEADER) + fh->SizeOfOptionalHeader;

    if (sect_off + (size_t)nsec * sizeof(IMAGE_SECTION_HEADER) > size) return 0;

    const IMAGE_SECTION_HEADER *sh = (const IMAGE_SECTION_HEADER*)(data + sect_off);
    PeSection *arr = malloc(sizeof(PeSection) * nsec);

    for (int i = 0; i < nsec; ++i) {
        memcpy(arr[i].name, sh[i].Name, 8); arr[i].name[8] = '\0';
        arr[i].raw_size = sh[i].SizeOfRawData;
        arr[i].raw_ptr = sh[i].PointerToRawData;
    }
    *out = arr;
    return nsec;
}
