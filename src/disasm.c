/*
 * REX - Reverse Engineering Explorer
 * Copyright 2026 Yeabsira Mihret
 * SPDX-License-Identifier: Apache-2.0
 */


/*
 * src/disasm.c
 *
 * Capstone-backed disassembly of the entry region (first bytes of the file),
 * rendered as formatted instruction text. Built only when WITH_CAPSTONE is
 * defined (make CAPSTONE=1, requires libcapstone-dev); otherwise the stub
 * below reports "unavailable".
 */

#include "rex.h"

#ifdef WITH_CAPSTONE

int try_disasm_entry(const unsigned char *data, size_t size, char *outbuf, size_t outlen)
{
    if (!outbuf || outlen == 0) return 0;
    outbuf[0] = '\0';
    if (!data || size < 4) return 0;

    csh handle;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) return 0;
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_OFF);

    cs_insn *insn = NULL;
    size_t count = cs_disasm(handle,
                             data, size > DISASM_LEN ? DISASM_LEN : size,
                             0x1000, 0, &insn);
    if (count == 0) {
        cs_close(&handle);
        return 0;
    }

    size_t used = 0;
    for (size_t i = 0; i < count; ++i) {
        if (used + 1 >= outlen) break;
        int wr = snprintf(outbuf + used, outlen - used,
                          "%s0x%08llx  %-8s %s",
                          i ? "\n" : "",
                          (unsigned long long)insn[i].address,
                          insn[i].mnemonic, insn[i].op_str);
        if (wr < 0) break;
        if ((size_t)wr >= outlen - used) {          /* truncated */
            used = outlen - 1;
            break;
        }
        used += (size_t)wr;
    }
    outbuf[used] = '\0';

    cs_free(insn, count);
    cs_close(&handle);
    return 1;
}

#else /* !WITH_CAPSTONE */

int try_disasm_entry(const unsigned char *data, size_t size, char *outbuf, size_t outlen)
{
    (void)data; (void)size;
    if (outbuf && outlen) outbuf[0] = '\0';
    return 0;
}

#endif /* WITH_CAPSTONE */