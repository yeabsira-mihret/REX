/*
 * REX - Reverse Engineering Explorer
 * Copyright 2026 Yeabsira Mihret
 * SPDX-License-Identifier: Apache-2.0
 */


/*
 * Hardened PE section-table parser.
 *
 * Design notes (fuzzing-safe):
 *  - All multi-byte fields are read through explicit little-endian byte
 *    readers (rd16/rd32) so no alignment assumptions are made.
 *  - Every offset consumed is bounds-checked against the buffer BEFORE use;
 *    multiplications are safe because nsec <= 65535 and the section header
 *    stride is fixed at 40 bytes.
 *  - Allocation results are checked; *out is always initialized (NULL when
 *    the file is rejected) so callers can free unconditionally.
 */

#include "rex.h"

static uint16_t rd16(const unsigned char *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32(const unsigned char *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const unsigned char *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

/* Data-directory indices used below. */
#define DIR_EXPORT 0
#define DIR_IMPORT 1

/* Section characteristic flags (winnt.h) */
#define SEC_CNT_CODE          0x00000020u
#define SEC_CNT_INIT_DATA     0x00000040u
#define SEC_CNT_UNINIT_DATA   0x00000080u
#define SEC_MEM_NOT_CACHED    0x04000000u
#define SEC_MEM_NOT_PAGED     0x08000000u
#define SEC_MEM_SHARED        0x10000000u
#define SEC_MEM_EXECUTE       0x20000000u
#define SEC_MEM_READ          0x40000000u
#define SEC_MEM_WRITE         0x80000000u

/* Machine types (IMAGE_FILE_MACHINE_*) */
#define MACHINE_I386   0x014cu
#define MACHINE_X64    0x8664u
#define MACHINE_ARM    0x01c0u
#define MACHINE_ARM64  0xaa64u

/* Subsystem types */
#define SUBSYS_UNKNOWN   0u
#define SUBSYS_NATIVE    1u
#define SUBSYS_WINDOWS_GUI 2u
#define SUBSYS_WINDOWS_CUI 3u
#define SUBSYS_POSIX_CUI   7u
#define SUBSYS_WINDOWS_CE_GUI 9u
#define SUBSYS_EFI_APP       10u
#define SUBSYS_EFI_BSD       11u
#define SUBSYS_EFI_ROM       13u
#define SUBSYS_XBOX          14u

/* Defined further down; kept as prototype so parser order is flexible. */
static int get_data_directory(const unsigned char *data, size_t size,
                              uint32_t index, uint32_t *rva, uint32_t *dirsz);
static void section_flags(char *dst, size_t dsize, uint32_t chars);

/*
 * Shared PE header locator used by every directory-walking parser.
 * Validates DOS header, e_lfanew, PE signature and COFF span; fills the
 * COFF offset, optional-header offset/magic/size, section-table offset and
 * section count. Returns 1 when the layout is trustworthy.
 */
static int locate_pe_layout(const unsigned char *data, size_t size,
                            size_t *coff_out, size_t *opt_off, uint16_t *magic,
                            uint16_t *optsz, size_t *sect_off, uint16_t *nsec) {
    if (!data || size < 64) return 0;
    if (rd16(data) != 0x5A4D) return 0;               /* "MZ" */

    size_t nt_off = (size_t)rd32(data + 60);          /* e_lfanew */
    if (nt_off == 0 || nt_off + 4 > size) return 0;
    if (rd32(data + nt_off) != 0x00004550) return 0;  /* "PE\0\0" */

    size_t coff = nt_off + 4;
    if (coff + 20 > size) return 0;

    uint16_t ns  = rd16(data + coff + 2);
    uint16_t osz = rd16(data + coff + 16);
    size_t   so  = coff + 20 + (size_t)osz;
    size_t   spn = (size_t)ns * 40;
    if (so > size || spn > size - so) return 0;

    *coff_out = coff;
    *opt_off  = coff + 20;
    *magic    = rd16(data + coff + 20);
    *optsz    = osz;
    *sect_off = so;
    *nsec     = ns;
    return 1;
}


size_t parse_pe_sections(const unsigned char *data, size_t size, PeSection **out) {
    *out = NULL;
    if (!data || size < 64) return 0;                 /* DOS header minimal span */

    if (rd16(data) != 0x5A4D) return 0;               /* "MZ" */

    uint32_t nt_off_u32 = rd32(data + 60);            /* e_lfanew */
    size_t nt_off = (size_t)nt_off_u32;
    if (nt_off == 0 || nt_off + 4 > size) return 0;   /* nt_off <= size so no overflow */

    if (rd32(data + nt_off) != 0x00004550) return 0;  /* "PE\0\0" */

    size_t coff = nt_off + 4;
    if (coff + 20 > size) return 0;                   /* COFF file header span */

    uint16_t nsec   = rd16(data + coff + 2);          /* NumberOfSections */
    uint16_t optsz  = rd16(data + coff + 16);         /* SizeOfOptionalHeader */

    size_t sect_off = coff + 20 + (size_t)optsz;
    size_t sect_span = (size_t)nsec * 40;             /* fixed 40-byte section entries */
    if ((size_t)nsec == 0 || sect_off > size || sect_span > size - sect_off) return 0;

    PeSection *arr = malloc(sizeof(PeSection) * (size_t)nsec);
    if (!arr) return 0;

    for (size_t i = 0; i < (size_t)nsec; ++i) {
        const unsigned char *sh = data + sect_off + i * 40;
        memcpy(arr[i].name, sh, 8);
        arr[i].name[8] = '\0';                        /* handles non-NUL-padded names */
        arr[i].virt_size = rd32(sh + 8);              /* Misc.VirtualSize */
        arr[i].virt_addr = rd32(sh + 12);             /* VirtualAddress */
        arr[i].raw_size  = rd32(sh + 16);             /* SizeOfRawData */
        arr[i].raw_ptr   = rd32(sh + 20);             /* PointerToRawData */
        arr[i].chars     = rd32(sh + 36);             /* Characteristics */
        section_flags(arr[i].flags, sizeof(arr[i].flags), arr[i].chars);
    }

    *out = arr;
    return (size_t)nsec;
}

/* ------------------------------------------------------------------------ */
/* Import/export table walking (v2.1.0)                                      */
/* ------------------------------------------------------------------------ */

/* Map an RVA into a file offset via the section table. Returns 1 when the
 * RVA lies inside a section with non-empty raw data and the derived file
 * offset fits inside the buffer. */
static int rva_to_offset(const unsigned char *data, size_t size,
                         uint16_t nsec, size_t sect_off, uint32_t rva,
                         size_t *file_off) {
    if (!sect_off || rva == 0) return 0;
    for (size_t i = 0; i < nsec; ++i) {
        const unsigned char *sh = data + sect_off + i * 40;
        uint32_t va    = rd32(sh + 12);               /* VirtualAddress     */
        uint32_t rsize = rd32(sh + 16);               /* SizeOfRawData      */
        uint32_t rptr  = rd32(sh + 20);               /* PointerToRawData   */
        if (rsize == 0 || rptr == 0) continue;
        if (rva < va) continue;
        uint64_t delta = (uint64_t)rva - (uint64_t)va;
        if (delta >= rsize) continue;
        uint64_t fo = (uint64_t)rptr + delta;
        if (fo > size) continue;
        *file_off = (size_t)fo;
        return 1;
    }
    return 0;
}

/* Copy a NUL-terminated name into dst, reading at most limit bytes from a
 * region known to be inside the buffer. Always NUL-terminates. */
static void copy_bounded_name(char *dst, size_t dsize,
                              const unsigned char *src, size_t limit) {
    size_t n = 0;
    while (n < limit && n < dsize - 1 && src[n] != '\0') {
        dst[n] = (char)src[n];
        n++;
    }
    dst[n] = '\0';
}

/* Heap-duplicate an in-bounds name (usable length capped at 191). NULL on
 * OOM; caller checks. */
static char *dup_bounded_name(const unsigned char *src, size_t limit) {
    size_t n = 0;
    while (n < limit && n < 192 && src[n] != '\0') n++;
    char *s = malloc(n + 1);
    if (!s) return NULL;
    memcpy(s, src, n);
    s[n] = '\0';
    return s;
}

/* Decode PE section characteristics into a human-readable string. */
static void section_flags(char *dst, size_t dsize, uint32_t chars) {
    static const struct {
        uint32_t    mask;
        const char *label;
    } k_flags[] = {
        { SEC_CNT_CODE,        "CODE" },
        { SEC_CNT_INIT_DATA,   "INITDATA" },
        { SEC_CNT_UNINIT_DATA, "UNINITDATA" },
        { SEC_MEM_EXECUTE,     "EXEC" },
        { SEC_MEM_READ,        "READ" },
        { SEC_MEM_WRITE,       "WRITE" },
        { SEC_MEM_NOT_CACHED,  "NOTCACHED" },
        { SEC_MEM_NOT_PAGED,   "NOTPAGED" },
        { SEC_MEM_SHARED,      "SHARED" }
    };
    if (!dst || dsize == 0) return;
    size_t pos = 0;
    dst[0] = '\0';
    for (size_t i = 0; i < sizeof(k_flags) / sizeof(k_flags[0]); ++i) {
        if (!(chars & k_flags[i].mask)) continue;
        int n = snprintf(dst + pos, dsize - pos, "%s%s",
                         pos ? " " : "", k_flags[i].label);
        if (n < 0 || (size_t)n >= dsize - pos) {
            pos = dsize - 1;
            break;
        }
        pos += (size_t)n;
    }
}

/* Map machine type to string. */
static void machine_str(char *dst, size_t dsize, uint16_t machine) {
    switch (machine) {
        case MACHINE_I386:  snprintf(dst, dsize, "I386"); break;
        case MACHINE_X64:   snprintf(dst, dsize, "X64");   break;
        case MACHINE_ARM:   snprintf(dst, dsize, "ARM");   break;
        case MACHINE_ARM64: snprintf(dst, dsize, "ARM64"); break;
        default:            snprintf(dst, dsize, "UNKNOWN(%u)", machine); break;
    }
}

/* Map subsystem to string. */
static void subsystem_str(char *dst, size_t dsize, uint16_t subsystem) {
    switch (subsystem) {
        case SUBSYS_NATIVE:        snprintf(dst, dsize, "NATIVE"); break;
        case SUBSYS_WINDOWS_GUI:   snprintf(dst, dsize, "WINDOWS_GUI"); break;
        case SUBSYS_WINDOWS_CUI:   snprintf(dst, dsize, "WINDOWS_CUI"); break;
        case SUBSYS_POSIX_CUI:     snprintf(dst, dsize, "POSIX_CUI"); break;
        case SUBSYS_WINDOWS_CE_GUI:snprintf(dst, dsize, "WINDOWS_CE_GUI"); break;
        case SUBSYS_EFI_APP:       snprintf(dst, dsize, "EFI_APP"); break;
        case SUBSYS_EFI_BSD:       snprintf(dst, dsize, "EFI_BSD"); break;
        case SUBSYS_EFI_ROM:       snprintf(dst, dsize, "EFI_ROM"); break;
        case SUBSYS_XBOX:          snprintf(dst, dsize, "XBOX"); break;
        default:                   snprintf(dst, dsize, "UNKNOWN(%u)", subsystem); break;
    }
}

int parse_pe_header(const unsigned char *data, size_t size, PeHeader *out) {
    if (!out) return 0;
    memset(out, 0, sizeof(*out));

    size_t coff, opt_off, sect_off;
    uint16_t magic, optsz, nsec;
    if (!locate_pe_layout(data, size, &coff, &opt_off, &magic,
                          &optsz, &sect_off, &nsec))
        return 0;
    (void)sect_off;
    (void)nsec;

    if (optsz < 24 || (magic != 0x10Bu && magic != 0x20Bu))
        return 0;

    out->machine         = rd16(data + coff);
    out->timestamp       = rd32(data + coff + 4);
    out->characteristics = rd16(data + coff + 18);
    out->magic           = magic;

    if (optsz >= 20)
        out->entry_point = rd32(data + opt_off + 16);
    if (optsz >= 32) {
        out->image_base = (magic == 0x20Bu)
            ? rd64(data + opt_off + 24)
            : (uint64_t)rd32(data + opt_off + 28);
    }
    if (optsz >= 40) {
        out->section_alignment = rd32(data + opt_off + 32);
        out->file_alignment    = rd32(data + opt_off + 36);
    }
    if (optsz >= 60)
        out->size_of_image = rd32(data + opt_off + 56);
    if (optsz >= 70)
        out->subsystem = rd16(data + opt_off + 68);

    machine_str(out->machine_str, sizeof(out->machine_str), out->machine);
    subsystem_str(out->subsystem_str, sizeof(out->subsystem_str), out->subsystem);
    return 1;
}

/* PE DllCharacteristics bitmasks (winnt.h) */
#define DLLCHAR_HIGH_ENTROPY_VA  0x0020u
#define DLLCHAR_DYNAMIC_BASE     0x0040u
#define DLLCHAR_FORCE_INTEGRITY  0x0080u
#define DLLCHAR_NX_COMPAT        0x0100u
#define DLLCHAR_NO_SEH           0x0400u
#define DLLCHAR_GUARD_CF         0x4000u

int parse_pe_mitigations(const unsigned char *data, size_t size,
                         SecurityMitigations *out) {
    if (!out) return 0;
    memset(out, 0, sizeof(*out));

    size_t coff, opt_off, sect_off;
    uint16_t magic, optsz, nsec;
    if (!locate_pe_layout(data, size, &coff, &opt_off, &magic,
                          &optsz, &sect_off, &nsec))
        return 0;
    (void)coff;
    (void)sect_off;
    (void)nsec;

    if (optsz < 72 || (magic != 0x10Bu && magic != 0x20Bu))
        return 0;

    uint16_t dc = rd16(data + opt_off + 70);
    out->valid           = 1;
    snprintf(out->format, sizeof(out->format), "PE");
    snprintf(out->relro, sizeof(out->relro), "n/a");
    out->dll_chars       = dc;
    out->aslr            = (dc & DLLCHAR_DYNAMIC_BASE)    ? 1 : 0;
    out->high_entropy_va = (dc & DLLCHAR_HIGH_ENTROPY_VA) ? 1 : 0;
    out->force_integrity = (dc & DLLCHAR_FORCE_INTEGRITY) ? 1 : 0;
    out->nx              = (dc & DLLCHAR_NX_COMPAT)       ? 1 : 0;
    out->no_seh          = (dc & DLLCHAR_NO_SEH)          ? 1 : 0;
    out->cfg             = (dc & DLLCHAR_GUARD_CF)        ? 1 : 0;
    out->canary          = 0;
    return 1;
}

/*
 * Exports (by-name list only): module self-name plus each named export with
 * its adjusted ordinal and function RVA.
 */
size_t parse_pe_exports(const unsigned char *data, size_t size,
                        char **out_module, PeExport **out) {
    if (out_module) *out_module = NULL;
    *out = NULL;

    uint32_t dir_rva = 0, dir_sz = 0;
    if (!get_data_directory(data, size, DIR_EXPORT, &dir_rva, &dir_sz))
        return 0;
    (void)dir_sz;                                     /* presence check only */
    if (dir_rva == 0) return 0;

    size_t coff, opt_off, sect_off;
    uint16_t magic, optsz, nsec;
    if (!locate_pe_layout(data, size, &coff, &opt_off, &magic,
                          &optsz, &sect_off, &nsec))
        return 0;

    size_t ent_off = 0;
    if (!rva_to_offset(data, size, nsec, sect_off, dir_rva, &ent_off))
        return 0;
    if (ent_off + 40 > size) return 0;

    const unsigned char *e = data + ent_off;
    uint32_t name_rva   = rd32(e + 12);
    uint32_t ord_base   = rd32(e + 16);
    uint32_t nfuncs     = rd32(e + 24 - 4);           /* NumberOfFunctions */
    uint32_t nnames     = rd32(e + 28 - 4);           /* NumberOfNames     */
    uint32_t eat_rva    = rd32(e + 28);
    uint32_t names_rva  = rd32(e + 32);
    uint32_t ords_rva   = rd32(e + 36);

    /* Module self-name. */
    char *module = NULL;
    if (name_rva) {
        size_t mo = 0;
        if (rva_to_offset(data, size, nsec, sect_off, name_rva, &mo)) {
            size_t lim = size - mo;
            if (lim > 192) lim = 192;
            module = dup_bounded_name(data + mo, lim);
            if (!module) return 0;                    /* OOM               */
        }
    }

    size_t cap = nnames;
    if (cap > MAX_PE_EXPORTS) cap = MAX_PE_EXPORTS;
    PeExport *arr = NULL;
    if (cap) {
        arr = calloc(cap, sizeof(PeExport));
        if (!arr) { free(module); return 0; }
    }

    /* Name-pointer table bases (optional when there are no names). */
    size_t names_off = 0, ords_off = 0, eat_off = 0;
    int have_names  = names_rva &&
                      rva_to_offset(data, size, nsec, sect_off, names_rva,
                                    &names_off);
    int have_ords   = have_names && ords_rva &&
                      rva_to_offset(data, size, nsec, sect_off, ords_rva,
                                    &ords_off);
    int have_eat    = eat_rva &&
                      rva_to_offset(data, size, nsec, sect_off, eat_rva,
                                    &eat_off);

    size_t n = 0;
    for (; n < cap; ++n) {
        if (!have_names || !have_ords || names_off + n * 4 + 4 > size ||
            ords_off + n * 2 + 2 > size)
            break;

        uint32_t nrva = rd32(data + names_off + n * 4);
        char *sname = NULL;
        if (nrva) {
            size_t so = 0;
            if (rva_to_offset(data, size, nsec, sect_off, nrva, &so)) {
                size_t lim = size - so;
                if (lim > 192) lim = 192;
                sname = dup_bounded_name(data + so, lim);
            }
        }

        uint16_t idx   = rd16(data + ords_off + n * 2);
        uint32_t frva  = 0;
        if (have_eat && idx < (uint16_t)(nfuncs ? (nfuncs > 0xFFFF
                                                 ? 0xFFFF : nfuncs) : 0) &&
            eat_off + (size_t)idx * 4 + 4 <= size)
            frva = rd32(data + eat_off + (size_t)idx * 4);

                arr[n].name    = sname;                       /* may be NULL       */
        arr[n].ordinal = (uint16_t)(ord_base + idx);
        arr[n].rva     = frva;
    }

    if (out_module) *out_module = module;
    else          free(module);
    if (n == 0) {                                     /* no usable entries */
        free(arr);
        *out = NULL;
        return 0;
    }
    *out = arr;
    return n;
}

void free_pe_exports(char *module, PeExport *arr, size_t count) {
    if (arr) {
        for (size_t i = 0; i < count; ++i)
            free(arr[i].name);
    }
    free(arr);
    free(module);
}

static int get_data_directory(const unsigned char *data, size_t size,
                              uint32_t index, uint32_t *rva, uint32_t *dirsz) {
    size_t coff, opt_off, sect_off;
    uint16_t magic, optsz, nsec;
    if (!locate_pe_layout(data, size, &coff, &opt_off, &magic,
                          &optsz, &sect_off, &nsec))
        return 0;

    size_t dd_base = (magic == 0x20B) ? 112u : 96u;   /* PE32+ vs PE32 */
    if ((size_t)optsz < dd_base + 8ull * (index + 1))
        return 0;

    const unsigned char *d = data + opt_off + dd_base + 8ull * index;
    if (d + 8 > data + size) return 0;

    *rva   = rd32(d);
    *dirsz = rd32(d + 4);
    return 1;
}

static void pei_purge(PeImportDll *arr, size_t upto) {
    for (size_t i = 0; i < upto; ++i) {
        if (arr[i].funcs) {
            for (size_t j = 0; j < arr[i].func_count; ++j)
                free(arr[i].funcs[j]);
            free(arr[i].funcs);
            arr[i].funcs = NULL;
        }
        arr[i].func_count = 0;
    }
}

void free_pe_imports(PeImportDll *arr, size_t count) {
    if (!arr) return;
    pei_purge(arr, count);
    free(arr);
}

size_t parse_pe_imports(const unsigned char *data, size_t size, PeImportDll **out) {
    *out = NULL;

    uint32_t dir_rva = 0, dir_sz = 0;
    if (!get_data_directory(data, size, DIR_IMPORT, &dir_rva, &dir_sz))
        return 0;
    if (dir_rva == 0) return 0;

    size_t coff, opt_off, sect_off;
    uint16_t magic, optsz, nsec;
    if (!locate_pe_layout(data, size, &coff, &opt_off, &magic,
                          &optsz, &sect_off, &nsec))
        return 0;

    unsigned tw = (magic == 0x20B) ? 8u : 4u;         /* thunk width */

    size_t idt_off = 0;
    if (!rva_to_offset(data, size, nsec, sect_off, dir_rva, &idt_off))
        return 0;

    PeImportDll *arr = calloc(MAX_PE_IMPORT_DLLS, sizeof(PeImportDll));
    if (!arr) return 0;

    size_t ndll = 0;
    for (size_t d = 0; d < MAX_PE_IMPORT_DLLS; ++d) {
        size_t desc = idt_off + d * 20;
        if (desc + 20 > size) break;                  /* IDT outside buffer */

        uint32_t oft = rd32(data + desc);             /* OriginalFirstThunk */
        uint32_t ft  = rd32(data + desc + 16);        /* FirstThunk         */
        uint32_t nm  = rd32(data + desc + 12);        /* Name RVA           */

        if (oft == 0 && ft == 0 && nm == 0) break;    /* null terminator    */
        if (nm == 0) continue;                        /* unusable descriptor*/

        /* DLL name (read span bounded to 128 bytes). */
        size_t nm_off = 0;
        if (rva_to_offset(data, size, nsec, sect_off, nm, &nm_off)) {
            size_t lim = size - nm_off;
            if (lim > 128) lim = 128;
            copy_bounded_name(arr[ndll].dll, sizeof(arr[ndll].dll),
                              data + nm_off, lim);
        }
        if (!arr[ndll].dll[0]) continue;

        char **funcs = calloc(MAX_PE_IMPORT_FUNCS, sizeof(char *));
        if (!funcs) {
            pei_purge(arr, ndll);
            free(arr);
            return 0;                                 /* OOM: abort walk    */
        }

        /* Thunk array: prefer the unbound OriginalFirstThunk. */
        uint32_t thunk_rva = oft ? oft : ft;
        size_t thk_off = 0;
        size_t nf = 0;
        if (thunk_rva &&
            rva_to_offset(data, size, nsec, sect_off, thunk_rva, &thk_off)) {
            for (size_t t = 0; t < MAX_PE_IMPORT_FUNCS; ++t) {
                size_t te = thk_off + t * tw;
                if (te + tw > size) break;
                uint64_t val =
                    (tw == 8) ? rd64(data + te) : (uint64_t)rd32(data + te);
                if (val == 0) break;                  /* thunk terminator   */

                char *fn = NULL;
                int by_ord = (tw == 8) ? (val >> 63) : ((val >> 31) & 1u);
                if (by_ord) {                         /* ordinal import     */
                    fn = malloc(16);
                    if (!fn) break;
                    snprintf(fn, 16, "#%u", (unsigned)(val & 0xFFFFu));
                } else {
                    size_t ibn = 0;
                    if (rva_to_offset(data, size, nsec, sect_off,
                                      (uint32_t)val, &ibn) &&
                        ibn + 2 <= size) {
                        size_t lim = size - ibn - 2;  /* skip 2-byte Hint   */
                        if (lim > 192) lim = 192;
                        fn = dup_bounded_name(data + ibn + 2, lim);
                    }
                }
                if (!fn) break;                       /* OOM / unmapped name*/
                funcs[nf++] = fn;
            }
        }

        arr[ndll].funcs = funcs;
        arr[ndll].func_count = nf;
        ndll++;
    }

    (void)dir_sz;
    if (ndll == 0) {
        free(arr);
        return 0;
    }
    *out = arr;
    return ndll;
}


