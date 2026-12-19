// The C witness for bc-test-data's pqc/crypto/frodo/rejection/reference-witness.txt: generates
// every row of one FrodoKEM parameter set and decapsulates it with the reference implementation's
// crypto_kem_dec (github.com/microsoft/PQCrypto-LWEKE). Built by run.sh against the reference's
// own sources, once per parameter set, with -DAPI_H, -DDEC, -DW_N (𝑛), -DSALTED for a salted set
// and the matrix generator's macro, and -I to the reference's common/sha3 for fips202.h; this file
// contains no reference code of its own.
//
//   witness SET FILE.rsp JAVA_ROWS
//
// SET names the set as bc-test-data's file does (frodokem976shake); JAVA_ROWS holds the rows of
// bc-java-rejections.txt (beside that file) for every set, one "file count offset mask" per
// line. Prints one line per row:
//
//   file kind count sk_offset sk_mask ct_offset ct_mask ss accepted
//
// with offsets in bytes of the whole private key and ciphertext, masks and ss in hex, kind one of
// java, edge, seeded, control, key, key-ct, and accepted 1 if decapsulation took k' at step 16 and
// 0 if it took s. The C cannot be asked which it took, so it decapsulates each row again with bit
// 0 of s flipped: an accepted ciphertext's secret, SHAKE(c || k'), does not depend on s, and a
// rejected one's, SHAKE(c || s), does. The rows, per set, all on the file's first three cases, no
// two alike (an edge or seeded row equal to an earlier row has its bit, or its offset and bit,
// drawn again):
//   java     every row of bc-java-rejections.txt for the file, in its order;
//   edge     the first and last byte of c1, c2 and the salt (the salt for salted sets only), a
//            random bit each; edge e is on case e mod 3, so each part's two edges are on two
//            different cases;
//   seeded   enough rows to make 64 tampered ciphertexts with the two kinds above, row s on part
//            s mod PARTS (c1, c2, the salt) and case (s div PARTS) mod 3, so that every part is
//            tampered on every case, at offsets drawn from the stream below, each one random bit
//            except every eighth, which is 0xff;
//   control  the untampered ciphertext of each case (mask 0);
//   key      8 rows with one byte of S^T in the private key changed, each decapsulating the
//            untampered ciphertext (key) and the ciphertext with one random bit changed (key-ct).
// Offsets, masks and cases come from SHAKE256(LABEL || 0x00 || SET), read four bytes at a time,
// little-endian.

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include API_H
#include "fips202.h"

int DEC(unsigned char *ss, const unsigned char *ct, const unsigned char *sk);

// 𝑛 is the build's; log 𝑞 and 𝑛̄ are the same for every FrodoKEM-976 and -1344 set.
#define W_LOGQ 16
#define W_NBAR 8

#define LABEL "bc-rust D56 FrodoKEM reference witness rows v1"
#define CASES 3
#define TAMPERED 64
#define KEY_ROWS 8
#define STREAM_LEN 16384

#ifdef SALTED
#define PARTS 3
#else
#define PARTS 2
#endif

static unsigned char stream[STREAM_LEN];
static size_t stream_pos;

static uint32_t next_u32(void) {
    if (stream_pos + 4 > STREAM_LEN) {
        fprintf(stderr, "stream exhausted\n");
        exit(2);
    }
    uint32_t v = (uint32_t)stream[stream_pos] | (uint32_t)stream[stream_pos + 1] << 8 |
                 (uint32_t)stream[stream_pos + 2] << 16 | (uint32_t)stream[stream_pos + 3] << 24;
    stream_pos += 4;
    return v;
}

static unsigned char random_bit(void) { return (unsigned char)(1u << (next_u32() % 8)); }

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

// Decodes the hex after "name = " on line into out, which must take exactly len bytes; returns 1
// if the line is that field, 0 if it is another line, and exits on a malformed field.
static int field(const char *line, const char *name, unsigned char *out, size_t len) {
    size_t n = strlen(name);
    if (strncmp(line, name, n) != 0 || strncmp(line + n, " = ", 3) != 0) return 0;
    const char *p = line + n + 3;
    for (size_t i = 0; i < len; i++, p += 2) {
        if (hexval(p[0]) < 0 || hexval(p[1]) < 0) {
            fprintf(stderr, "%s: malformed\n", name);
            exit(2);
        }
        out[i] = (unsigned char)(hexval(p[0]) * 16 + hexval(p[1]));
    }
    if (hexval(p[0]) >= 0) {
        fprintf(stderr, "%s: too long\n", name);
        exit(2);
    }
    return 1;
}

static unsigned char sks[CASES][CRYPTO_SECRETKEYBYTES];
static unsigned char cts[CASES][CRYPTO_CIPHERTEXTBYTES];

struct row {
    const char *kind;
    int count;
    size_t sk_offset, ct_offset;
    unsigned char sk_mask, ct_mask;
};

static struct row rows[TAMPERED + CASES + 2 * KEY_ROWS];
static int nrows;

static int seen(int count, size_t ct_offset, unsigned char ct_mask) {
    for (int i = 0; i < nrows; i++)
        if (rows[i].count == count && rows[i].ct_offset == ct_offset && rows[i].ct_mask == ct_mask &&
            rows[i].sk_mask == 0)
            return 1;
    return 0;
}

static void add(const char *kind, int count, size_t sk_offset, unsigned char sk_mask, size_t ct_offset,
                unsigned char ct_mask) {
    rows[nrows++] = (struct row){kind, count, sk_offset, ct_offset, sk_mask, ct_mask};
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: witness SET FILE.rsp JAVA_ROWS\n");
        return 2;
    }
    const char *set = argv[1];
    char file[64];
    snprintf(file, sizeof file, "%s.rsp", set);

    // The first three cases' private keys and ciphertexts.
    FILE *f = fopen(argv[2], "r");
    if (!f) {
        perror(argv[2]);
        return 2;
    }
    size_t cap = 2 * (CRYPTO_SECRETKEYBYTES + CRYPTO_CIPHERTEXTBYTES) + 4096;
    char *line = malloc(cap);
    int have_sk = 0, have_ct = 0;
    while (fgets(line, (int)cap, f) && (have_sk < CASES || have_ct < CASES)) {
        if (have_sk < CASES && field(line, "sk", sks[have_sk], CRYPTO_SECRETKEYBYTES)) have_sk++;
        else if (have_ct < CASES && field(line, "ct", cts[have_ct], CRYPTO_CIPHERTEXTBYTES)) have_ct++;
    }
    fclose(f);
    if (have_sk != CASES || have_ct != CASES) {
        fprintf(stderr, "%s: fewer than %d cases\n", argv[2], CASES);
        return 2;
    }

    // The ciphertext's parts: c1, c2 and, for salted sets, the salt.
    const size_t c1 = W_LOGQ * W_N * W_NBAR / 8;
    const size_t c2 = W_LOGQ * W_NBAR * W_NBAR / 8;
    const size_t start[3] = {0, c1, c1 + c2};
    const size_t len[3] = {c1, c2, CRYPTO_CIPHERTEXTBYTES - c1 - c2};
    if (start[PARTS - 1] + len[PARTS - 1] != CRYPTO_CIPHERTEXTBYTES || (PARTS == 2 && len[2] != 0)) {
        fprintf(stderr, "ciphertext layout\n");
        return 2;
    }

    unsigned char seed[sizeof LABEL + 64];
    size_t seed_len = sizeof LABEL; // LABEL and its terminating 0x00
    memcpy(seed, LABEL, sizeof LABEL);
    memcpy(seed + seed_len, set, strlen(set));
    seed_len += strlen(set);
    shake256(stream, STREAM_LEN, seed, seed_len);

    // java
    FILE *j = fopen(argv[3], "r");
    if (!j) {
        perror(argv[3]);
        return 2;
    }
    char jfile[64];
    int jcount;
    size_t joffset;
    unsigned int jmask;
    while (fscanf(j, "%63s %d %zu %x", jfile, &jcount, &joffset, &jmask) == 4)
        if (strcmp(jfile, file) == 0) add("java", jcount, 0, 0, joffset, (unsigned char)jmask);
    fclose(j);
    if (nrows == 0) {
        fprintf(stderr, "no java rows for %s\n", file);
        return 2;
    }

    // edge
    int edges = 0;
    for (int p = 0; p < PARTS; p++) {
        size_t at[2] = {start[p], start[p] + len[p] - 1};
        for (int k = 0; k < 2; k++, edges++) {
            unsigned char mask;
            do mask = random_bit();
            while (seen(edges % CASES, at[k], mask));
            add("edge", edges % CASES, 0, 0, at[k], mask);
        }
    }

    // seeded
    for (int s = 0; nrows < TAMPERED; s++) {
        int p = s % PARTS, count = (s / PARTS) % CASES;
        size_t offset;
        unsigned char mask;
        do {
            offset = start[p] + next_u32() % len[p];
            mask = (s % 8 == 7) ? 0xff : random_bit();
        } while (seen(count, offset, mask));
        add("seeded", count, 0, 0, offset, mask);
    }

    // control
    for (int c = 0; c < CASES; c++) add("control", c, 0, 0, 0, 0);

    // key: S^T is 2·𝑛·𝑛̄ bytes after 𝑠 and the public key; check that 𝑝𝑘ℎ follows it.
    const size_t s_t = CRYPTO_BYTES + CRYPTO_PUBLICKEYBYTES, s_t_len = 2 * W_N * W_NBAR;
    if (s_t + s_t_len + CRYPTO_BYTES != CRYPTO_SECRETKEYBYTES) {
        fprintf(stderr, "private key layout\n");
        return 2;
    }
    for (int k = 0; k < KEY_ROWS; k++) {
        size_t sk_offset;
        unsigned char sk_mask;
        switch (k) {
        case 0: sk_offset = s_t; sk_mask = 0x01; break;                 // low byte of the first coefficient
        case 1: sk_offset = s_t + s_t_len - 1; sk_mask = 0x80; break;   // sign bit of the last
        case 2:
        case 3: sk_offset = s_t + (next_u32() % s_t_len & ~(size_t)1); sk_mask = 0x01; break; // ±1
        case 7: sk_offset = s_t + next_u32() % s_t_len; sk_mask = 0xff; break;
        default: sk_offset = s_t + next_u32() % s_t_len; sk_mask = random_bit(); break;
        }
        size_t ct_offset = next_u32() % CRYPTO_CIPHERTEXTBYTES;
        unsigned char ct_mask = random_bit();
        add("key", k % CASES, sk_offset, sk_mask, 0, 0);
        add("key-ct", k % CASES, sk_offset, sk_mask, ct_offset, ct_mask);
    }

    for (int i = 0; i < nrows; i++) {
        struct row *r = &rows[i];
        static unsigned char sk[CRYPTO_SECRETKEYBYTES], ct[CRYPTO_CIPHERTEXTBYTES];
        static unsigned char ss[CRYPTO_BYTES], again[CRYPTO_BYTES];
        memcpy(sk, sks[r->count], sizeof sk);
        memcpy(ct, cts[r->count], sizeof ct);
        sk[r->sk_offset] ^= r->sk_mask;
        ct[r->ct_offset] ^= r->ct_mask;
        memset(ss, 0xa5, sizeof ss);
        if (DEC(ss, ct, sk) != 0) {
            fprintf(stderr, "row %d: crypto_kem_dec failed\n", i);
            return 1;
        }
        // s is the private key's first CRYPTO_BYTES; no row changes it.
        sk[0] ^= 1;
        memset(again, 0x5a, sizeof again);
        if (DEC(again, ct, sk) != 0) {
            fprintf(stderr, "row %d: crypto_kem_dec failed with s changed\n", i);
            return 1;
        }
        printf("%s %s %d %zu %02x %zu %02x ", file, r->kind, r->count, r->sk_offset, r->sk_mask, r->ct_offset,
               r->ct_mask);
        for (size_t b = 0; b < CRYPTO_BYTES; b++) printf("%02x", ss[b]);
        printf(" %d\n", memcmp(ss, again, CRYPTO_BYTES) == 0);
    }
    return 0;
}
