#include "rex.h"

char **extract_ascii(const unsigned char *data, size_t size, size_t *out_count) {
    char **list = NULL; size_t count = 0, cap = 0;
    char tmp[4096]; size_t t = 0;
    for (size_t i = 0; i < size; ++i) {
        unsigned char c = data[i];
        if (isprint(c) && c != '\r' && c != '\t') {
            if (t < sizeof(tmp)-1) tmp[t++] = (char)c;
            else {
                tmp[t] = '\0';
                if (t >= MIN_STR_LEN) {
                    if (count == cap) { cap = cap ? cap*2 : 128; list = realloc(list, cap * sizeof(char*)); }
                    list[count++] = strdup(tmp);
                }
                t = 0;
            }
        } else {
            if (t >= MIN_STR_LEN) {
                tmp[t] = '\0';
                if (count == cap) { cap = cap ? cap*2 : 128; list = realloc(list, cap * sizeof(char*)); }
                list[count++] = strdup(tmp);
            }
            t = 0;
        }
    }
    if (t >= MIN_STR_LEN) {
        tmp[t] = '\0';
        if (count == cap) { cap = cap ? cap*2 : 128; list = realloc(list, cap * sizeof(char*)); }
        list[count++] = strdup(tmp);
    }
    *out_count = count;
    return list;
}

char **extract_utf16le(const unsigned char *data, size_t size, size_t *out_count) {
    char **list = NULL; size_t count = 0, cap = 0;
    char tmp[4096]; size_t t = 0;
    for (size_t i = 0; i + 1 < size; i += 2) {
        uint16_t w = data[i] | (data[i+1] << 8);
        if (w >= 32 && w <= 126) {
            if (t < sizeof(tmp)-1) tmp[t++] = (char)w;
        } else {
            if (t >= MIN_STR_LEN) {
                tmp[t] = '\0';
                if (count == cap) { cap = cap ? cap*2 : 64; list = realloc(list, cap * sizeof(char*)); }
                list[count++] = strdup(tmp);
            }
            t = 0;
        }
    }
    if (t >= MIN_STR_LEN) {
        tmp[t] = '\0';
        if (count == cap) { cap = cap ? cap*2 : 64; list = realloc(list, cap * sizeof(char*)); }
        list[count++] = strdup(tmp);
    }
    *out_count = count;
    return list;
}

int looks_like_ipv4(const char *s) {
    int a,b,c,d;
    if (sscanf(s, "%d.%d.%d.%d", &a,&b,&c,&d) == 4 &&
        a>=0 && a<=255 && b>=0 && b<=255 && c>=0 && c<=255 && d>=0 && d<=255)
        return 1;
    return 0;
}

int looks_like_url(const char *s) {
    if (strstr(s, "http://") || strstr(s, "https://") || strstr(s, "ftp://")) return 1;
    if (strncmp(s, "www.", 4) == 0) return 1;
    if (strchr(s, '.') && strlen(s) > 6 && strchr(s, '/')) return 1;
    return 0;
}

int looks_like_path(const char *s) {
    if ((strchr(s, '/') || strchr(s, '\\')) && strlen(s) > 2) return 1;
    if (strlen(s) > 2 && isalpha(s[0]) && s[1] == ':') return 1;
    return 0;
}

int looks_like_api(const char *s) {
    size_t L = strlen(s);
    if (L < 3 || L > 64) return 0;
    if (isupper((unsigned char)s[0]) && (s[L-1] == 'A' || s[L-1] == 'W')) return 1;
    if (strstr(s, "Create") || strstr(s, "Open") || strstr(s, "Read") || 
        strstr(s, "Write") || strstr(s, "Send") || strstr(s, "Recv")) return 1;
    if (strchr(s, '(') || strchr(s, ')')) return 1;
    return 0;
}
