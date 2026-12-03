#ifndef GS_CRYPTO_H
#define GS_CRYPTO_H

#include "gshell.h"

/* Base64url without padding (as used by JWT and oauth2's PKCE verifier). */
char *gs_b64url_encode(const unsigned char *data, size_t len);
/* Standard base64 with '+' and '/' and '=' padding. */
char *gs_b64_encode(const unsigned char *data, size_t len);
/* Base64url decode; accepts both padded and unpadded input. */
int gs_b64url_decode(const char *text, unsigned char **out, size_t *out_len);

/* Cryptographically random bytes. */
int gs_random_bytes(unsigned char *buf, size_t n);

/* Lowercase hex MD5 of a file or of an open-file descriptor read fully. */
char *gs_md5_file(const char *path);
char *gs_md5_fd(int fd);
void *gs_md5_new(void);
void gs_md5_update(void *ctx, const void *data, size_t len);
char *gs_md5_finish(void *ctx);

#endif /* GS_CRYPTO_H */
