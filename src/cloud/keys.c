#include "keys.h"

#include "../auth/storage.h"
#include "../utils/crypto.h"
#include "../utils/util.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <sys/stat.h>
#include <unistd.h>

int keymanager_init(KeyManager *km)
{
    memset(km, 0, sizeof(*km));
    km->dir = auth_config_root();
    if (gs_ensure_dir(km->dir, 0700) != 0) { free(km->dir); km->dir = NULL; return -1; }
    return 0;
}

void keymanager_free(KeyManager *km) { free(km->dir); km->dir = NULL; }

char *keymanager_private_path(const KeyManager *km)
{
    return gs_join_path(km->dir, "id_rsa");
}

static uint32_t read_u32be(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static int read_ssh_string(const unsigned char **p, const unsigned char *end, const unsigned char **out, size_t *len)
{
    if (*p + 4 > end) return -1;
    uint32_t n = read_u32be(*p);
    *p += 4;
    if (*p + n > end) return -1;
    *out = *p;
    *len = n;
    *p += n;
    return 0;
}

/* Extract the public key from an unencrypted "OPENSSH PRIVATE KEY" file. */
static char *pub_from_openssh(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) return NULL;
    Str b64;
    str_init(&b64);
    char line[512];
    int in = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "BEGIN OPENSSH PRIVATE KEY")) { in = 1; continue; }
        if (strstr(line, "END OPENSSH PRIVATE KEY")) break;
        if (in) {
            char *t = gs_trim(line);
            str_append(&b64, t);
            free(t);
        }
    }
    fclose(f);
    if (!b64.data) { str_free(&b64); return NULL; }
    unsigned char *raw = NULL;
    size_t raw_len = 0;
    /* gs_b64url_decode accepts '+', '/' and padding as well as '-' and '_'. */
    if (gs_b64url_decode(b64.data, &raw, &raw_len) != 0 || raw_len < 40) {
        str_free(&b64); free(raw); return NULL;
    }
    str_free(&b64);
    const unsigned char *p = raw, *end = raw + raw_len;
    if ((size_t)(end - p) < 15 || memcmp(p, "openssh-key-v1", 15) != 0) { free(raw); return NULL; }
    p += 15;
    const unsigned char *s;
    size_t sl;
    for (int i = 0; i < 3; i++) {
        if (read_ssh_string(&p, end, &s, &sl) != 0) { free(raw); return NULL; }
    }
    if (p + 4 > end || read_u32be(p) != 1) { free(raw); return NULL; }
    p += 4;
    if (read_ssh_string(&p, end, &s, &sl) != 0) { free(raw); return NULL; }
    /* s is the SSH wire-format public key blob. */
    const unsigned char *keytype;
    size_t ktlen;
    const unsigned char *q = s;
    const unsigned char *send = s + sl;
    if (read_ssh_string(&q, send, &keytype, &ktlen) != 0) { free(raw); return NULL; }
    if (ktlen > (size_t)(send - q) || ktlen > INT_MAX) { free(raw); return NULL; }
    char *blob = gs_b64_encode(s, sl);
    char *out = NULL;
    if (asprintf(&out, "%.*s %s", (int)ktlen, keytype, blob) < 0) out = NULL;
    free(blob);
    free(raw);
    return out;
}

static EVP_PKEY *load_pkey(const char *path)
{
    BIO *bio = BIO_new_file(path, "r");
    if (!bio) return NULL;
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return pkey;
}

static char *pub_from_pkey(EVP_PKEY *pkey)
{
    if (!pkey || EVP_PKEY_base_id(pkey) != EVP_PKEY_RSA) return NULL;
    const BIGNUM *n = NULL, *e = NULL;
    RSA *rsa = EVP_PKEY_get1_RSA(pkey);
    if (!rsa) return NULL;
    RSA_get0_key(rsa, &n, &e, NULL);

    Str blob;
    str_init(&blob);
    const char *type = "ssh-rsa";
    uint32_t len = (uint32_t)strlen(type);
    unsigned char hdr[4];
    hdr[0] = (len >> 24) & 0xFF; hdr[1] = (len >> 16) & 0xFF;
    hdr[2] = (len >> 8) & 0xFF; hdr[3] = len & 0xFF;
    str_appendn(&blob, (const char *)hdr, 4);
    str_append(&blob, type);

    int bn_len[] = { BN_num_bytes(e), BN_num_bytes(n) };
    const BIGNUM *bns[] = { e, n };
    for (int i = 0; i < 2; i++) {
        int extra = BN_is_bit_set(bns[i], bn_len[i] * 8 - 1) ? 1 : 0;
        uint32_t mlen = (uint32_t)(bn_len[i] + extra);
        hdr[0] = (mlen >> 24) & 0xFF; hdr[1] = (mlen >> 16) & 0xFF;
        hdr[2] = (mlen >> 8) & 0xFF; hdr[3] = mlen & 0xFF;
        str_appendn(&blob, (const char *)hdr, 4);
        if (extra) str_appendn(&blob, "\0", 1);
        unsigned char *tmp = gs_malloc((size_t)bn_len[i]);
        BN_bn2bin(bns[i], tmp);
        str_appendn(&blob, (const char *)tmp, (size_t)bn_len[i]);
        free(tmp);
    }
    RSA_free(rsa);
    char *b64 = gs_b64_encode((const unsigned char *)blob.data, blob.len);
    str_free(&blob);
    char *out = NULL;
    if (asprintf(&out, "ssh-rsa %s", b64) < 0) out = NULL;
    free(b64);
    return out;
}

static char *pub_from_ssh_keygen(const char *path)
{
    char *qpath = gs_shell_quote(path);
    char *cmd = NULL;
    if (asprintf(&cmd, "ssh-keygen -y -f %s 2>/dev/null", qpath) < 0) cmd = NULL;
    free(qpath);
    if (!cmd) return NULL;
    FILE *p = popen(cmd, "r");
    free(cmd);
    if (!p) return NULL;
    char buf[8192];
    size_t n = fread(buf, 1, sizeof(buf) - 1, p);
    buf[n] = '\0';
    pclose(p);
    return gs_trim(buf);
}

static int write_private_pem(const char *path, EVP_PKEY *pkey)
{
    /* Create with 0600 from the start so the key is never briefly readable. */
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) { gs_error_set("failed to write private key: %s", strerror(errno)); return -1; }
    if (fchmod(fd, 0600) != 0) {
        gs_error_set("failed to set private key permissions: %s", strerror(errno));
        close(fd);
        return -1;
    }
    BIO *bio = BIO_new_fd(fd, BIO_NOCLOSE);
    if (!bio) { close(fd); gs_error_set("failed to write private key"); return -1; }
    RSA *rsa = EVP_PKEY_get1_RSA(pkey);
    int ok = rsa && PEM_write_bio_RSAPrivateKey(bio, rsa, NULL, NULL, 0, NULL, NULL);
    if (rsa) RSA_free(rsa);
    BIO_free(bio);
    close(fd);
    if (!ok) { gs_error_set("failed to encode private key"); return -1; }
    return 0;
}

int keymanager_get_or_create(KeyManager *km, char **priv_path, char **pub_str)
{
    char *priv = keymanager_private_path(km);
    char *pub = gs_join_path(km->dir, "id_rsa.pub");
    *priv_path = NULL;
    *pub_str = NULL;

    FILE *f = fopen(priv, "r");
    if (f) {
        char head[128] = "";
        if (fgets(head, sizeof(head), f)) { /* check key type below */ }
        fclose(f);
        if (strstr(head, "PRIVATE KEY")) {
            char *pubfile = NULL;
            FILE *pf = fopen(pub, "r");
            if (pf) {
                Str s;
                str_init(&s);
                char line[8192];
                while (fgets(line, sizeof(line), pf)) str_append(&s, line);
                fclose(pf);
                pubfile = gs_trim(s.data ? s.data : "");
                str_free(&s);
            }
            if (pubfile && *pubfile) {
                *pub_str = pubfile;
                *priv_path = priv;
                free(pub);
                return 0;
            }
            free(pubfile);
            EVP_PKEY *pkey = load_pkey(priv);
            char *derived = pkey ? pub_from_pkey(pkey) : NULL;
            if (!derived) derived = pub_from_openssh(priv);
            if (!derived) derived = pub_from_ssh_keygen(priv);
            if (pkey) EVP_PKEY_free(pkey);
            if (derived && *derived) {
                Str withnl;
                str_init(&withnl);
                str_append(&withnl, derived);
                str_append(&withnl, "\n");
                gs_write_file(pub, withnl.data, 0644);
                str_free(&withnl);
                *pub_str = derived;
                *priv_path = priv;
                free(pub);
                return 0;
            }
            free(derived);
        }
    }

    /* Generate a new RSA-2048 keypair. */
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *pkey = NULL;
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) <= 0 ||
        EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        gs_error_set("failed to generate rsa key");
        if (ctx) EVP_PKEY_CTX_free(ctx);
        free(priv); free(pub);
        return -1;
    }
    EVP_PKEY_CTX_free(ctx);
    if (write_private_pem(priv, pkey) != 0) {
        EVP_PKEY_free(pkey); free(priv); free(pub); return -1;
    }
    char *derived = pub_from_pkey(pkey);
    EVP_PKEY_free(pkey);
    if (!derived) {
        gs_error_set("failed to convert public key");
        free(priv); free(pub);
        return -1;
    }
    Str withnl;
    str_init(&withnl);
    str_append(&withnl, derived);
    str_append(&withnl, "\n");
    gs_write_file(pub, withnl.data, 0644);
    str_free(&withnl);
    *pub_str = derived;
    *priv_path = priv;
    free(pub);
    return 0;
}
