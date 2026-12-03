#include "crypto.h"

#include <fcntl.h>
#include <stdint.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <unistd.h>

static const char b64url_chars[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

char *gs_b64url_encode(const unsigned char *data, size_t len)
{
    size_t olen = 4 * ((len + 2) / 3);
    char *out = gs_malloc(olen + 1);
    size_t i = 0, o = 0;
    while (i + 2 < len) {
        unsigned v = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
        out[o++] = b64url_chars[(v >> 18) & 63];
        out[o++] = b64url_chars[(v >> 12) & 63];
        out[o++] = b64url_chars[(v >> 6) & 63];
        out[o++] = b64url_chars[v & 63];
        i += 3;
    }
    if (i < len) {
        unsigned v = data[i] << 16;
        int remaining = 1;
        if (i + 1 < len) { v |= data[i + 1] << 8; remaining = 2; }
        out[o++] = b64url_chars[(v >> 18) & 63];
        out[o++] = b64url_chars[(v >> 12) & 63];
        if (remaining == 2) out[o++] = b64url_chars[(v >> 6) & 63];
    }
    out[o] = '\0';
    return out;
}

char *gs_b64_encode(const unsigned char *data, size_t len)
{
    static const char chars[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t olen = 4 * ((len + 2) / 3);
    char *out = gs_malloc(olen + 1);
    size_t i = 0, o = 0;
    while (i + 2 < len) {
        unsigned v = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
        out[o++] = chars[(v >> 18) & 63];
        out[o++] = chars[(v >> 12) & 63];
        out[o++] = chars[(v >> 6) & 63];
        out[o++] = chars[v & 63];
        i += 3;
    }
    if (i < len) {
        unsigned v = data[i] << 16;
        int remaining = 1;
        if (i + 1 < len) { v |= data[i + 1] << 8; remaining = 2; }
        out[o++] = chars[(v >> 18) & 63];
        out[o++] = chars[(v >> 12) & 63];
        out[o++] = remaining == 2 ? chars[(v >> 6) & 63] : '=';
        out[o++] = '=';
    }
    out[o] = '\0';
    return out;
}

static int b64val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
}

int gs_b64url_decode(const char *text, unsigned char **out, size_t *out_len)
{
    if (!text) return -1;
    size_t n = strlen(text);
    while (n && text[n - 1] == '=') n--;
    unsigned char *buf = gs_malloc(n + 4);
    size_t o = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < n; i++) {
        int v = b64val((unsigned char)text[i]);
        if (v < 0) { free(buf); return -1; }
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            buf[o++] = (unsigned char)((acc >> bits) & 0xFF);
            /* Keep only the bits not yet emitted so the accumulator cannot overflow. */
            acc &= bits ? ((uint32_t)1 << bits) - 1 : 0;
        }
    }
    *out = buf;
    *out_len = o;
    return 0;
}

int gs_random_bytes(unsigned char *buf, size_t n)
{
    if (RAND_bytes(buf, (int)n) != 1) {
        gs_error_set("failed to generate random bytes");
        return -1;
    }
    return 0;
}

char *gs_md5_fd(int fd)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_md5(), NULL) != 1) {
        EVP_MD_CTX_free(ctx);
        gs_error_set("failed to initialize MD5");
        return NULL;
    }
    unsigned char buf[65536], digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        if (EVP_DigestUpdate(ctx, buf, (size_t)n) != 1) {
            EVP_MD_CTX_free(ctx);
            gs_error_set("failed to compute MD5");
            return NULL;
        }
    }
    if (n < 0 || EVP_DigestFinal_ex(ctx, digest, &dlen) != 1) {
        EVP_MD_CTX_free(ctx);
        gs_error_set("failed to compute MD5");
        return NULL;
    }
    EVP_MD_CTX_free(ctx);
    char *hex = gs_malloc(dlen * 2 + 1);
    static const char digits[] = "0123456789abcdef";
    for (unsigned int i = 0; i < dlen; i++) {
        hex[i * 2] = digits[digest[i] >> 4];
        hex[i * 2 + 1] = digits[digest[i] & 15];
    }
    hex[dlen * 2] = '\0';
    return hex;
}

void *gs_md5_new(void)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_md5(), NULL) != 1) {
        EVP_MD_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

void gs_md5_update(void *c, const void *data, size_t len)
{
    EVP_MD_CTX *ctx = c;
    EVP_DigestUpdate(ctx, data, len);
}

char *gs_md5_finish(void *c)
{
    EVP_MD_CTX *ctx = c;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    if (EVP_DigestFinal_ex(ctx, digest, &dlen) != 1) { EVP_MD_CTX_free(ctx); return NULL; }
    EVP_MD_CTX_free(ctx);
    char *hex = gs_malloc(dlen * 2 + 1);
    static const char digits[] = "0123456789abcdef";
    for (unsigned int i = 0; i < dlen; i++) {
        hex[i * 2] = digits[digest[i] >> 4];
        hex[i * 2 + 1] = digits[digest[i] & 15];
    }
    hex[dlen * 2] = '\0';
    return hex;
}

char *gs_md5_file(const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    char *md5 = gs_md5_fd(fd);
    close(fd);
    return md5;
}
