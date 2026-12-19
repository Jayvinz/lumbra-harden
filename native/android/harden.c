/*
 * libharden.so - native security core for the Android hardening runtime (T4 + A1 + A3).
 *
 * 1. T4 key/decryption core:
 *      The per-build AES-256 master key is embedded in the .so (placeholder bytes patched by the
 *      hardener at packaging time) and never exists in Dalvik/Java memory as a KeyMaterial method.
 *      HKDF-SHA256, AES-256-GCM and GHASH are implemented locally so the library has no external
 *      crypto dependency. Java hands over ciphertext blobs from assets/harden/payload.bin:
 *        - T4.openDex(index, blob, salt)       -> decrypted dex byte[]
 *        - T4.openStrings(blob, salt)          -> decrypted string table byte[]
 *        - AnonFd.createDex(index, blob, salt, dir)
 *              -> decrypts natively and writes straight into a 0600 temp file opened, unlinked and
 *                 returned as an fd (/proc/self/fd/<fd>); route B2 therefore never holds the dex
 *                 plaintext in the Java heap.
 *
 * 2. A1 dynamic native registration:
 *      Only JNI_OnLoad is exported (built with -fvisibility=hidden -s). All JNI methods are bound
 *      with RegisterNatives from JNI_OnLoad, so there are no Java_harden_android_* symbols for a
 *      hooking tool to enumerate.
 *
 * 3. NativeProbe.probe (anti-debug, report-only):
 *      TracerPid across /proc/self/status + every task, /proc/self/maps token scan (frida / gadget
 *      / liblief / riru / xposed / lsposed / liblsp / libzygisk / zygisk - only the matched token
 *      is returned), JNI FindClass check for de/robv/android/xposed/XposedBridge (Xposed-class
 *      detection that a Java-level hook cannot mask), PR_SET_DUMPABLE(0).
 */

#include <jni.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* ------------------------------------------------------------------------------------------ */
/* Embedded master key placeholder (patched per build by harden.core.MasterKeyPatch)          */
/* ------------------------------------------------------------------------------------------ */

static const unsigned char harden_master[32]
        __attribute__((used, section(".harden_master"), aligned(16))) = {
                'L', 'U', 'M', 'B', 'R', 'A', '-', 'H', 'A', 'R', 'D', 'E', 'N', '-', 'M', 'A',
                'S', 'T', 'E', 'R', '-', 'K', 'E', 'Y', '-', '0', '0', '0', '0', '0', '0', '!'
        };

/* ------------------------------------------------------------------------------------------ */
/* SHA-256                                                                                    */
/* ------------------------------------------------------------------------------------------ */

typedef struct {
    uint32_t h[8];
    uint64_t len;
    unsigned char buf[64];
    size_t used;
} Sha256;

static uint32_t rotr32(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

static void sha256_block(Sha256 *ctx, const unsigned char *p) {
    static const uint32_t k[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t) p[i * 4] << 24) | ((uint32_t) p[i * 4 + 1] << 16)
               | ((uint32_t) p[i * 4 + 2] << 8) | p[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->h[0], b = ctx->h[1], c = ctx->h[2], d = ctx->h[3];
    uint32_t e = ctx->h[4], f = ctx->h[5], g = ctx->h[6], h = ctx->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    ctx->h[0] += a;
    ctx->h[1] += b;
    ctx->h[2] += c;
    ctx->h[3] += d;
    ctx->h[4] += e;
    ctx->h[5] += f;
    ctx->h[6] += g;
    ctx->h[7] += h;
}

static void sha256_init(Sha256 *ctx) {
    ctx->h[0] = 0x6a09e667u;
    ctx->h[1] = 0xbb67ae85u;
    ctx->h[2] = 0x3c6ef372u;
    ctx->h[3] = 0xa54ff53au;
    ctx->h[4] = 0x510e527fu;
    ctx->h[5] = 0x9b05688cu;
    ctx->h[6] = 0x1f83d9abu;
    ctx->h[7] = 0x5be0cd19u;
    ctx->len = 0;
    ctx->used = 0;
}

static void sha256_update(Sha256 *ctx, const unsigned char *data, size_t len) {
    ctx->len += len;
    while (len > 0) {
        size_t take = 64 - ctx->used;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->buf + ctx->used, data, take);
        ctx->used += take;
        data += take;
        len -= take;
        if (ctx->used == 64) {
            sha256_block(ctx, ctx->buf);
            ctx->used = 0;
        }
    }
}

static void sha256_final(Sha256 *ctx, unsigned char out[32]) {
    uint64_t bits = ctx->len * 8;
    unsigned char pad = 0x80;
    sha256_update(ctx, &pad, 1);
    unsigned char zero = 0;
    while (ctx->used != 56) {
        sha256_update(ctx, &zero, 1);
    }
    unsigned char lenbuf[8];
    for (int i = 0; i < 8; i++) {
        lenbuf[i] = (unsigned char) (bits >> (56 - i * 8));
    }
    sha256_update(ctx, lenbuf, 8);
    for (int i = 0; i < 8; i++) {
        out[i * 4] = (unsigned char) (ctx->h[i] >> 24);
        out[i * 4 + 1] = (unsigned char) (ctx->h[i] >> 16);
        out[i * 4 + 2] = (unsigned char) (ctx->h[i] >> 8);
        out[i * 4 + 3] = (unsigned char) ctx->h[i];
    }
}

static void hmac_sha256(const unsigned char *key, size_t keyLen,
                        const unsigned char *data, size_t dataLen, unsigned char out[32]) {
    unsigned char k[64];
    memset(k, 0, sizeof(k));
    if (keyLen > 64) {
        Sha256 t;
        sha256_init(&t);
        sha256_update(&t, key, keyLen);
        sha256_final(&t, k);
    } else {
        memcpy(k, key, keyLen);
    }
    unsigned char ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = (unsigned char) (k[i] ^ 0x36);
        opad[i] = (unsigned char) (k[i] ^ 0x5c);
    }
    Sha256 inner;
    sha256_init(&inner);
    sha256_update(&inner, ipad, 64);
    sha256_update(&inner, data, dataLen);
    unsigned char ih[32];
    sha256_final(&inner, ih);

    Sha256 outer;
    sha256_init(&outer);
    sha256_update(&outer, opad, 64);
    sha256_update(&outer, ih, 32);
    sha256_final(&outer, out);
    memset(k, 0, sizeof(k));
    memset(ipad, 0, sizeof(ipad));
    memset(opad, 0, sizeof(opad));
}

static void hkdf_sha256(const unsigned char *master, size_t masterLen, const unsigned char *salt, size_t saltLen,
                        const char *info, unsigned char out[32]) {
    if (saltLen == 0) {
        unsigned char zero[32];
        memset(zero, 0, sizeof(zero));
        salt = zero;
        saltLen = 32;
    }
    unsigned char prk[32];
    hmac_sha256(salt, saltLen, master, masterLen, prk);
    size_t infoLen = strlen(info);
    size_t total = infoLen + 1;
    unsigned char *msg = (unsigned char *) malloc(total);
    if (msg == NULL) {
        memset(out, 0, 32);
        memset(prk, 0, sizeof(prk));
        return;
    }
    memcpy(msg, info, infoLen);
    msg[infoLen] = 0x01;
    hmac_sha256(prk, 32, msg, total, out);
    memset(msg, 0, total);
    free(msg);
    memset(prk, 0, sizeof(prk));
}

/* ------------------------------------------------------------------------------------------ */
/* AES-256                                                                                    */
/* ------------------------------------------------------------------------------------------ */

static const unsigned char aes_sbox[256] = {
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
        0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
        0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
        0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
        0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
        0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
        0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
        0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
        0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
        0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
        0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
        0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
        0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
        0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

static unsigned char xtime(unsigned char x) {
    return (unsigned char) ((x << 1) ^ ((x & 0x80) ? 0x1b : 0));
}

static void aes256_expand(const unsigned char key[32], unsigned char rk[240]) {
    memcpy(rk, key, 32);
    unsigned char rcon = 1;
    for (int i = 8; i < 60; i++) {
        unsigned char temp[4];
        memcpy(temp, rk + (i - 1) * 4, 4);
        if (i % 8 == 0) {
            unsigned char t = temp[0];
            temp[0] = (unsigned char) (aes_sbox[temp[1]] ^ rcon);
            temp[1] = aes_sbox[temp[2]];
            temp[2] = aes_sbox[temp[3]];
            temp[3] = aes_sbox[t];
            rcon = xtime(rcon);
        } else if (i % 8 == 4) {
            for (int j = 0; j < 4; j++) {
                temp[j] = aes_sbox[temp[j]];
            }
        }
        for (int j = 0; j < 4; j++) {
            rk[i * 4 + j] = (unsigned char) (rk[(i - 8) * 4 + j] ^ temp[j]);
        }
    }
}

static void aes256_encrypt_block(const unsigned char rk[240], const unsigned char in[16], unsigned char out[16]) {
    unsigned char s[16];
    for (int i = 0; i < 16; i++) {
        s[i] = (unsigned char) (in[i] ^ rk[i]);
    }
    for (int round = 1; round <= 14; round++) {
        for (int i = 0; i < 16; i++) {
            s[i] = aes_sbox[s[i]];
        }
        /* ShiftRows (column-major state) */
        unsigned char t;
        t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t;
        t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
        if (round != 14) {
            for (int c = 0; c < 4; c++) {
                unsigned char a0 = s[c * 4], a1 = s[c * 4 + 1], a2 = s[c * 4 + 2], a3 = s[c * 4 + 3];
                unsigned char x = (unsigned char) (a0 ^ a1 ^ a2 ^ a3);
                s[c * 4] = (unsigned char) (a0 ^ x ^ xtime((unsigned char) (a0 ^ a1)));
                s[c * 4 + 1] = (unsigned char) (a1 ^ x ^ xtime((unsigned char) (a1 ^ a2)));
                s[c * 4 + 2] = (unsigned char) (a2 ^ x ^ xtime((unsigned char) (a2 ^ a3)));
                s[c * 4 + 3] = (unsigned char) (a3 ^ x ^ xtime((unsigned char) (a3 ^ a0)));
            }
        }
        const unsigned char *roundKey = rk + round * 16;
        for (int i = 0; i < 16; i++) {
            s[i] ^= roundKey[i];
        }
    }
    memcpy(out, s, 16);
}

/* ------------------------------------------------------------------------------------------ */
/* AES-256-GCM                                                                                */
/* ------------------------------------------------------------------------------------------ */

static void ghash_mul(unsigned char x[16], const unsigned char h[16]) {
    unsigned char z[16];
    unsigned char v[16];
    memset(z, 0, 16);
    memcpy(v, h, 16);
    for (int i = 0; i < 128; i++) {
        if ((x[i >> 3] >> (7 - (i & 7))) & 1) {
            for (int j = 0; j < 16; j++) {
                z[j] ^= v[j];
            }
        }
        int lsb = v[15] & 1;
        for (int j = 15; j > 0; j--) {
            v[j] = (unsigned char) ((v[j] >> 1) | (v[j - 1] << 7));
        }
        v[0] = (unsigned char) (v[0] >> 1);
        if (lsb) {
            v[0] ^= 0xe1;
        }
    }
    memcpy(x, z, 16);
}

static void ghash_update(unsigned char x[16], const unsigned char h[16], const unsigned char *data, size_t len) {
    unsigned char block[16];
    while (len > 0) {
        size_t take = len >= 16 ? 16 : len;
        memset(block, 0, 16);
        memcpy(block, data, take);
        for (int i = 0; i < 16; i++) {
            x[i] ^= block[i];
        }
        ghash_mul(x, h);
        data += take;
        len -= take;
    }
}

static int gcm_open(const unsigned char key[32], const unsigned char nonce[12],
                    const unsigned char *cipher, size_t cipherLen,
                    const unsigned char *aad, size_t aadLen,
                    const unsigned char tag[16], unsigned char *out) {
    unsigned char rk[240];
    aes256_expand(key, rk);
    unsigned char h[16];
    memset(h, 0, 16);
    aes256_encrypt_block(rk, h, h);

    unsigned char j0[16];
    memcpy(j0, nonce, 12);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;

    unsigned char x[16];
    memset(x, 0, 16);
    ghash_update(x, h, aad, aadLen);
    ghash_update(x, h, cipher, cipherLen);
    unsigned char lengths[16];
    uint64_t aadBits = (uint64_t) aadLen * 8;
    uint64_t ctBits = (uint64_t) cipherLen * 8;
    for (int i = 0; i < 8; i++) {
        lengths[i] = (unsigned char) (aadBits >> (56 - i * 8));
        lengths[8 + i] = (unsigned char) (ctBits >> (56 - i * 8));
    }
    ghash_update(x, h, lengths, 16);

    unsigned char eJ0[16];
    aes256_encrypt_block(rk, j0, eJ0);
    unsigned char expected[16];
    for (int i = 0; i < 16; i++) {
        expected[i] = (unsigned char) (x[i] ^ eJ0[i]);
    }
    unsigned char diff = 0;
    for (int i = 0; i < 16; i++) {
        diff |= (unsigned char) (expected[i] ^ tag[i]);
    }
    if (diff != 0) {
        memset(rk, 0, sizeof(rk));
        return -1;
    }

    unsigned char ctr[16];
    memcpy(ctr, j0, 16);
    size_t off = 0;
    while (off < cipherLen) {
        int carry = 1;
        for (int i = 15; i >= 12 && carry; i--) {
            int v = (int) ctr[i] + carry;
            ctr[i] = (unsigned char) v;
            carry = v >> 8;
        }
        unsigned char ks[16];
        aes256_encrypt_block(rk, ctr, ks);
        size_t take = cipherLen - off;
        if (take > 16) {
            take = 16;
        }
        for (size_t i = 0; i < take; i++) {
            out[off + i] = (unsigned char) (cipher[off + i] ^ ks[i]);
        }
        off += take;
    }
    memset(rk, 0, sizeof(rk));
    return 0;
}

/* blob = nonce(12) | ciphertext | tag(16) */
static long t4_open_blob(const char *info, const char *aad,
                         const unsigned char *blob, size_t blobLen,
                         const unsigned char *salt, size_t saltLen,
                         unsigned char *out, size_t outCap) {
    if (blob == NULL || blobLen < 28 || out == NULL) {
        return -1;
    }
    size_t ctLen = blobLen - 28;
    if (ctLen > outCap) {
        return -1;
    }
    unsigned char key[32];
    hkdf_sha256(harden_master, sizeof(harden_master), salt, saltLen, info, key);
    int rc = gcm_open(key, blob, blob + 12, ctLen, (const unsigned char *) aad, strlen(aad),
                      blob + 12 + ctLen, out);
    memset(key, 0, sizeof(key));
    if (rc != 0) {
        memset(out, 0, ctLen);
        return -1;
    }
    return (long) ctLen;
}

/* ------------------------------------------------------------------------------------------ */
/* T4 JNI                                                                                     */
/* ------------------------------------------------------------------------------------------ */

static jbyteArray JNICALL t4_openDex(JNIEnv *env, jclass cls, jint index, jbyteArray blob, jbyteArray salt) {
    (void) cls;
    if (blob == NULL || salt == NULL || index < 0) {
        return NULL;
    }
    char info[64];
    char aad[64];
    snprintf(info, sizeof(info), "lumbra-harden/v1/d/%d", (int) index);
    snprintf(aad, sizeof(aad), "lumbra-harden/v1/ad/%d", (int) index);
    jsize blobLen = (*env)->GetArrayLength(env, blob);
    jsize saltLen = (*env)->GetArrayLength(env, salt);
    if (blobLen < 28 || saltLen <= 0) {
        return NULL;
    }
    size_t outCap = (size_t) blobLen - 28;
    unsigned char *plain = (unsigned char *) malloc(outCap > 0 ? outCap : 1);
    if (plain == NULL) {
        return NULL;
    }
    jbyte *blobBytes = (*env)->GetByteArrayElements(env, blob, NULL);
    jbyte *saltBytes = (*env)->GetByteArrayElements(env, salt, NULL);
    long n = -1;
    if (blobBytes != NULL && saltBytes != NULL) {
        n = t4_open_blob(info, aad, (const unsigned char *) blobBytes, (size_t) blobLen,
                         (const unsigned char *) saltBytes, (size_t) saltLen, plain, outCap);
    }
    if (blobBytes != NULL) {
        (*env)->ReleaseByteArrayElements(env, blob, blobBytes, JNI_ABORT);
    }
    if (saltBytes != NULL) {
        (*env)->ReleaseByteArrayElements(env, salt, saltBytes, JNI_ABORT);
    }
    if (n < 0) {
        memset(plain, 0, outCap);
        free(plain);
        return NULL;
    }
    jbyteArray result = (*env)->NewByteArray(env, (jsize) n);
    if (result != NULL) {
        (*env)->SetByteArrayRegion(env, result, 0, (jsize) n, (const jbyte *) plain);
    }
    memset(plain, 0, outCap);
    free(plain);
    return result;
}

static jbyteArray JNICALL t4_openVm(JNIEnv *env, jclass cls, jint index, jbyteArray blob, jbyteArray salt) {
    (void) cls;
    if (blob == NULL || salt == NULL || index < 0) {
        return NULL;
    }
    char info[64];
    char aad[64];
    snprintf(info, sizeof(info), "lumbra-harden/v1/v/%d", (int) index);
    snprintf(aad, sizeof(aad), "lumbra-harden/v1/av/%d", (int) index);
    jsize blobLen = (*env)->GetArrayLength(env, blob);
    jsize saltLen = (*env)->GetArrayLength(env, salt);
    if (blobLen < 28 || saltLen <= 0) {
        return NULL;
    }
    size_t outCap = (size_t) blobLen - 28;
    unsigned char *plain = (unsigned char *) malloc(outCap > 0 ? outCap : 1);
    if (plain == NULL) {
        return NULL;
    }
    jbyte *blobBytes = (*env)->GetByteArrayElements(env, blob, NULL);
    jbyte *saltBytes = (*env)->GetByteArrayElements(env, salt, NULL);
    long n = -1;
    if (blobBytes != NULL && saltBytes != NULL) {
        n = t4_open_blob(info, aad, (const unsigned char *) blobBytes, (size_t) blobLen,
                         (const unsigned char *) saltBytes, (size_t) saltLen, plain, outCap);
    }
    if (blobBytes != NULL) {
        (*env)->ReleaseByteArrayElements(env, blob, blobBytes, JNI_ABORT);
    }
    if (saltBytes != NULL) {
        (*env)->ReleaseByteArrayElements(env, salt, saltBytes, JNI_ABORT);
    }
    if (n < 0) {
        memset(plain, 0, outCap);
        free(plain);
        return NULL;
    }
    jbyteArray result = (*env)->NewByteArray(env, (jsize) n);
    if (result != NULL) {
        (*env)->SetByteArrayRegion(env, result, 0, (jsize) n, (const jbyte *) plain);
    }
    memset(plain, 0, outCap);
    free(plain);
    return result;
}

static jbyteArray JNICALL t4_openStrings(JNIEnv *env, jclass cls, jbyteArray blob, jbyteArray salt) {
    (void) cls;
    if (blob == NULL || salt == NULL) {
        return NULL;
    }
    jsize blobLen = (*env)->GetArrayLength(env, blob);
    jsize saltLen = (*env)->GetArrayLength(env, salt);
    if (blobLen < 28 || saltLen <= 0) {
        return NULL;
    }
    size_t outCap = (size_t) blobLen - 28;
    unsigned char *plain = (unsigned char *) malloc(outCap > 0 ? outCap : 1);
    if (plain == NULL) {
        return NULL;
    }
    jbyte *blobBytes = (*env)->GetByteArrayElements(env, blob, NULL);
    jbyte *saltBytes = (*env)->GetByteArrayElements(env, salt, NULL);
    long n = -1;
    if (blobBytes != NULL && saltBytes != NULL) {
        n = t4_open_blob("lumbra-harden/v1/s", "lumbra-harden/v1/as",
                         (const unsigned char *) blobBytes, (size_t) blobLen,
                         (const unsigned char *) saltBytes, (size_t) saltLen, plain, outCap);
    }
    if (blobBytes != NULL) {
        (*env)->ReleaseByteArrayElements(env, blob, blobBytes, JNI_ABORT);
    }
    if (saltBytes != NULL) {
        (*env)->ReleaseByteArrayElements(env, salt, saltBytes, JNI_ABORT);
    }
    if (n < 0) {
        memset(plain, 0, outCap);
        free(plain);
        return NULL;
    }
    jbyteArray result = (*env)->NewByteArray(env, (jsize) n);
    if (result != NULL) {
        (*env)->SetByteArrayRegion(env, result, 0, (jsize) n, (const jbyte *) plain);
    }
    memset(plain, 0, outCap);
    free(plain);
    return result;
}

/* ------------------------------------------------------------------------------------------ */
/* AnonFd.createDex: native decrypt straight into an unlinked 0600 fd                         */
/* ------------------------------------------------------------------------------------------ */

static jint JNICALL anonfd_createDex(JNIEnv *env, jclass cls, jint index, jbyteArray blob, jbyteArray salt, jstring dir) {
    (void) cls;
    if (blob == NULL || salt == NULL || dir == NULL || index < 0) {
        return -1;
    }
    const char *dirPath = (*env)->GetStringUTFChars(env, dir, NULL);
    if (dirPath == NULL) {
        return -1;
    }
    const char *suffix = "/.harden-XXXXXX";
    size_t dirLen = strlen(dirPath);
    size_t tplLen = dirLen + strlen(suffix) + 1;
    char *tpl = (char *) malloc(tplLen);
    if (tpl == NULL) {
        (*env)->ReleaseStringUTFChars(env, dir, dirPath);
        return -1;
    }
    memcpy(tpl, dirPath, dirLen);
    memcpy(tpl + dirLen, suffix, strlen(suffix) + 1);
    (*env)->ReleaseStringUTFChars(env, dir, dirPath);

    char info[64];
    char aad[64];
    snprintf(info, sizeof(info), "lumbra-harden/v1/d/%d", (int) index);
    snprintf(aad, sizeof(aad), "lumbra-harden/v1/ad/%d", (int) index);
    jsize blobLen = (*env)->GetArrayLength(env, blob);
    jsize saltLen = (*env)->GetArrayLength(env, salt);
    if (blobLen < 28 || saltLen <= 0) {
        free(tpl);
        return -1;
    }
    size_t outCap = (size_t) blobLen - 28;
    unsigned char *plain = (unsigned char *) malloc(outCap > 0 ? outCap : 1);
    if (plain == NULL) {
        free(tpl);
        return -1;
    }
    jbyte *blobBytes = (*env)->GetByteArrayElements(env, blob, NULL);
    jbyte *saltBytes = (*env)->GetByteArrayElements(env, salt, NULL);
    long n = -1;
    if (blobBytes != NULL && saltBytes != NULL) {
        n = t4_open_blob(info, aad, (const unsigned char *) blobBytes, (size_t) blobLen,
                         (const unsigned char *) saltBytes, (size_t) saltLen, plain, outCap);
    }
    if (blobBytes != NULL) {
        (*env)->ReleaseByteArrayElements(env, blob, blobBytes, JNI_ABORT);
    }
    if (saltBytes != NULL) {
        (*env)->ReleaseByteArrayElements(env, salt, saltBytes, JNI_ABORT);
    }
    if (n < 0) {
        memset(plain, 0, outCap);
        free(plain);
        free(tpl);
        return -1;
    }

    int fd = mkstemp(tpl);
    if (fd < 0) {
        memset(plain, 0, outCap);
        free(plain);
        free(tpl);
        return -1;
    }
    int unlinkRc = unlink(tpl);
    free(tpl);
    if (unlinkRc != 0) {
        close(fd);
        memset(plain, 0, outCap);
        free(plain);
        return -1;
    }
    off_t off = 0;
    while (off < (off_t) n) {
        ssize_t w = write(fd, plain + off, (size_t) (n - off));
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            memset(plain, 0, outCap);
            free(plain);
            return -1;
        }
        off += (off_t) w;
    }
    memset(plain, 0, outCap);
    free(plain);
    return (jint) fd;
}

/* ------------------------------------------------------------------------------------------ */
/* NativeProbe.probe (A3)                                                                     */
/* ------------------------------------------------------------------------------------------ */

#define HARDEN_MAX_SIGNALS 8
#define HARDEN_SIGNAL_LEN 256

static void add_sig(char sigs[][HARDEN_SIGNAL_LEN], int *count, const char *fmt, ...) {
    if (*count >= HARDEN_MAX_SIGNALS) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(sigs[*count], HARDEN_SIGNAL_LEN, fmt, ap);
    va_end(ap);
    (*count)++;
}

static int read_tracer_pid(const char *path) {
    FILE *f = fopen(path, "r");
    if (f == NULL) {
        return 0;
    }
    char line[256];
    int tracer = 0;
    while (fgets(line, sizeof(line), f) != NULL) {
        if (strncmp(line, "TracerPid:", 10) == 0) {
            tracer = atoi(line + 10);
            break;
        }
    }
    fclose(f);
    return tracer;
}

static int scan_tracers(void) {
    int tracer = read_tracer_pid("/proc/self/status");
    if (tracer > 0) {
        return tracer;
    }
    DIR *dir = opendir("/proc/self/task");
    if (dir == NULL) {
        return 0;
    }
    struct dirent *e;
    while ((e = readdir(dir)) != NULL) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') {
            continue;
        }
        char path[96];
        snprintf(path, sizeof(path), "/proc/self/task/%s/status", e->d_name);
        tracer = read_tracer_pid(path);
        if (tracer > 0) {
            break;
        }
    }
    closedir(dir);
    return tracer;
}

static int scan_maps(char *out, size_t outSize) {
    // Keep in sync with HardenChecks.INSTRUMENTATION_TOKENS (more specific tokens first).
    static const char *tokens[] = {
            "frida", "gadget", "liblief", "riru", "xposed", "lsposed", "liblsp", "libzygisk", "zygisk"
    };
    FILE *f = fopen("/proc/self/maps", "r");
    if (f == NULL) {
        return 0;
    }
    char line[512];
    int found = 0;
    while (fgets(line, sizeof(line), f) != NULL) {
        for (size_t i = 0; i < sizeof(tokens) / sizeof(tokens[0]); i++) {
            if (strstr(line, tokens[i]) != NULL) {
                size_t len = strlen(tokens[i]);
                if (len >= outSize) {
                    len = outSize - 1;
                }
                memcpy(out, tokens[i], len);
                out[len] = '\0';
                found = 1;
                break;
            }
        }
        if (found) {
            break;
        }
    }
    fclose(f);
    return found;
}

// Xposed / EdXposed / LSPosed put the Xposed API classes on the boot class path, so FindClass
// resolves de/robv/android/xposed/XposedBridge without any module targeting this app. Done inside
// JNI so hooking the Java-side XposedDetect cannot hide it.
static int xposed_class_present(JNIEnv *env) {
    static const char *classes[] = {
            "de/robv/android/xposed/XposedBridge",
            "de/robv/android/xposed/XposedHelpers",
    };
    for (size_t i = 0; i < sizeof(classes) / sizeof(classes[0]); i++) {
        jclass c = (*env)->FindClass(env, classes[i]);
        if (c != NULL) {
            (*env)->DeleteLocalRef(env, c);
            return 1;
        }
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
    }
    return 0;
}

static jobjectArray JNICALL nativeprobe_probe(JNIEnv *env, jclass cls) {
    (void) cls;
    char sigs[HARDEN_MAX_SIGNALS][HARDEN_SIGNAL_LEN];
    int count = 0;

    (void) prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);

    int tracer = scan_tracers();
    if (tracer > 0) {
        add_sig(sigs, &count, "tracer-pid:%d", tracer);
    }
    char matched[64];
    if (scan_maps(matched, sizeof(matched))) {
        add_sig(sigs, &count, "maps-hit:%.60s", matched);
    }
    if (xposed_class_present(env)) {
        add_sig(sigs, &count, "xposed-class");
    }

    jclass strCls = (*env)->FindClass(env, "java/lang/String");
    if (strCls == NULL) {
        return NULL;
    }
    jobjectArray arr = (*env)->NewObjectArray(env, count, strCls, NULL);
    if (arr == NULL) {
        return NULL;
    }
    for (int i = 0; i < count; i++) {
        jstring s = (*env)->NewStringUTF(env, sigs[i]);
        if (s != NULL) {
            (*env)->SetObjectArrayElement(env, arr, i, s);
            (*env)->DeleteLocalRef(env, s);
        }
    }
    return arr;
}

/* ------------------------------------------------------------------------------------------ */
/* A1: JNI_OnLoad + RegisterNatives                                                           */
/* ------------------------------------------------------------------------------------------ */

static JNINativeMethod t4_methods[] = {
        { "openDex", "(I[B[B)[B", (void *) t4_openDex },
        { "openStrings", "([B[B)[B", (void *) t4_openStrings },
        { "openVm", "(I[B[B)[B", (void *) t4_openVm },
};

static JNINativeMethod anonfd_methods[] = {
        { "createDex", "(I[B[BLjava/lang/String;)I", (void *) anonfd_createDex },
};

static JNINativeMethod probe_methods[] = {
        { "probe", "()[Ljava/lang/String;", (void *) nativeprobe_probe },
};

static int register_all(JNIEnv *env, const char *className, JNINativeMethod *methods, int count) {
    jclass cls = (*env)->FindClass(env, className);
    if (cls == NULL) {
        return -1;
    }
    if ((*env)->RegisterNatives(env, cls, methods, count) != JNI_OK) {
        return -1;
    }
    (*env)->DeleteLocalRef(env, cls);
    return 0;
}

__attribute__((visibility("default")))
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void) reserved;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **) &env, JNI_VERSION_1_6) != JNI_OK || env == NULL) {
        return JNI_ERR;
    }
    if (register_all(env, "harden/android/T4", t4_methods, (int) (sizeof(t4_methods) / sizeof(t4_methods[0]))) != 0) {
        return JNI_ERR;
    }
    if (register_all(env, "harden/android/AnonFd", anonfd_methods,
                     (int) (sizeof(anonfd_methods) / sizeof(anonfd_methods[0]))) != 0) {
        return JNI_ERR;
    }
    if (register_all(env, "harden/android/NativeProbe", probe_methods,
                     (int) (sizeof(probe_methods) / sizeof(probe_methods[0]))) != 0) {
        return JNI_ERR;
    }
    return JNI_VERSION_1_6;
}
