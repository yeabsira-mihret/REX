/*
 * REX - Reverse Engineering Explorer
 * Copyright 2026 Yeabsira Mihret
 * SPDX-License-Identifier: Apache-2.0
 */


/*
 * src/yara_scan.c
 *
 * Native YARA scanning support for rex_core.
 *
 * Compiled only when WITH_YARA is defined (build with: make YARA=1,
 * requires libyara-dev >= 4.0). Uses the yr_scanner API which is stable
 * across libyara 4.x/5.x. Scans the in-memory buffer produced by read_file()
 * so no temp copies are needed.
 *
 * On success (*out_text) holds a newline-separated report of matched rule
 * identifiers and the function returns 1. On failure a descriptive message
 * is returned in *out_text and the function returns 0.
 */

#include "rex.h"

#ifdef WITH_YARA

#include <stdarg.h>

/* Growable text buffer fed by the scan callback. */
typedef struct {
    char  *s;
    size_t len;
    size_t cap;
} TextBuf;

static void tb_init(TextBuf *tb) {
    tb->s = NULL; tb->len = 0; tb->cap = 0;
}

static int tb_reserve(TextBuf *tb, size_t need) {
    if (tb->len + need + 1 <= tb->cap) return 1;
    size_t ncap = tb->cap ? tb->cap : 256;
    while (ncap < tb->len + need + 1) ncap *= 2;
    char *ns = realloc(tb->s, ncap);
    if (!ns) return 0;
    tb->s = ns;
    tb->cap = ncap;
    if (tb->len == 0) tb->s[0] = '\0';
    return 1;
}

static void tb_appendf(TextBuf *tb, const char *fmt, ...) {
    if (!tb_reserve(tb, 256)) return;
    va_list ap;
    va_start(ap, fmt);
    int wr = vsnprintf(tb->s + tb->len, tb->cap - tb->len, fmt, ap);
    va_end(ap);
    if (wr < 0) return;
    tb->len += (size_t)wr < (tb->cap - tb->len) ? (size_t)wr : (tb->cap - tb->len - 1);
    tb->s[tb->len] = '\0';
}

/* libyara callback: record every matching rule identifier. */
static void yara_callback(YR_SCAN_CONTEXT *context, int message,
                          void *message_data, void *user_data)
{
    (void)context;
    TextBuf *tb = (TextBuf *)user_data;

    if (message == CALLBACK_MSG_RULE_MATCHING && message_data) {
        YR_RULE *rule = (YR_RULE *)message_data;
        if (rule->identifier && rule->identifier[0])
            tb_appendf(tb, "MATCH %s\n", rule->identifier);
    }
    /* CALLBACK_MSG_TOO_MANY_MATCHES / _SCAN_COMPLETE handled internally. */
}

int run_yara_rules(const char *rules_path, const unsigned char *data,
                   size_t size, char **out_text)
{
    TextBuf tb;
    tb_init(&tb);

    if (!out_text) return 0;
    *out_text = NULL;

    FILE *rf = fopen(rules_path, "rb");
    if (!rf) {
        *out_text = strdup("* yara: cannot open rules file");
        return 0;
    }

    if (yr_initialize() != ERROR_OK) {
        fclose(rf);
        *out_text = strdup("* yara: library initialization failed");
        return 0;
    }

    YR_COMPILER *compiler = NULL;
    YR_RULES *rules = NULL;
    YR_SCANNER *scanner = NULL;

    if (yr_compiler_create(&compiler) != ERROR_OK) {
        fclose(rf);
        yr_finalize();
        *out_text = strdup("* yara: compiler allocation failed");
        return 0;
    }

    int errors = yr_compiler_add_file(compiler, rf, NULL, rules_path);
    fclose(rf);
    rf = NULL;

    if (errors > 0) {
        yr_compiler_destroy(compiler);
        yr_finalize();
        *out_text = strdup("* yara: rules failed to compile");
        return 0;
    }

    if (yr_compiler_get_rules(compiler, &rules) != ERROR_OK) {
        yr_compiler_destroy(compiler);
        yr_finalize();
        *out_text = strdup("* yara: failed to retrieve compiled rules");
        return 0;
    }

    if (yr_scanner_create(rules, &scanner) != ERROR_OK) {
        yr_compiler_destroy(compiler);
        yr_finalize();
        *out_text = strdup("* yara: scanner allocation failed");
        return 0;
    }

    yr_scanner_set_callback(scanner, yara_callback, &tb);
    yr_scanner_set_timeout(scanner, 30);

    int rc = 1;
    if (yr_scanner_scan_mem(scanner, data, size) != ERROR_OK) {
        tb_appendf(&tb, "* yara: scan error occurred\n");
        rc = 0;
    }

    yr_scanner_destroy(scanner);
    yr_compiler_destroy(compiler);   /* owns the compiled YR_RULES */
    yr_finalize();

    if (!tb.s) {
        tb.s = strdup("");           /* zero matches -> empty report */
        if (!tb.s) { *out_text = NULL; return 0; }
    }

    *out_text = tb.s;
    return rc;
}

#else /* !WITH_YARA */

int run_yara_rules(const char *rules_path, const unsigned char *data,
                   size_t size, char **out_text)
{
    (void)rules_path; (void)data; (void)size;
    if (out_text) *out_text = NULL;
    return 0;
}

#endif /* WITH_YARA */