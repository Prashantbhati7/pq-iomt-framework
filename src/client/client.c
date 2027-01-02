/* IoMT client in C. Wire-compatible with run_qses.py (secure variant).
 *
 * Environment: HMAC_KEY (64 hex chars), QSES_HOST, QSES_PORT, CLIENT_ID,
 * SERVER_ID, INTERVAL (seconds), COUNT (readings to send, 0 = forever).
 */
#define _POSIX_C_SOURCE 200809L
#include <netdb.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

/* sizes, identical to the Python protocol files */
#define SIG_PK 1312
#define SIG_SK 2560
#define SIG 2420
#define KEM_PK 800
#define KEM_SK 1632
#define KEM_CT 768
#define NONCE 16
#define TELEMETRY 100
#define META 32
#define HMACLEN 32
#define CONTENT (TELEMETRY + META)
#define PACKET (CONTENT + SIG + HMACLEN)   /* 2584 */
#define LINK (4 + 12 + PACKET + 16)        /* 2616 */
#define INFO "sensor-qses-session"

static OQS_SIG *signer;
static uint8_t sig_pk[SIG_PK], sig_sk[SIG_SK];

static void die(const char *msg) { fprintf(stderr, "error: %s\n", msg); exit(1); }
#define CHECK(cond, msg) do { if (!(cond)) die(msg); } while (0)

static void put32(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (24 - 8 * i));
}
static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static uint32_t random32(void) {
    uint8_t b[4];
    CHECK(RAND_bytes(b, 4) == 1, "random");
    return get32(b);
}

/* ---- framing: 4-byte length, then data ---- */

static void send_all(int fd, const uint8_t *p, size_t n) {
    while (n) {
        ssize_t w = send(fd, p, n, 0);
        CHECK(w > 0, "connection lost while sending");
        p += w, n -= (size_t)w;
    }
}
static void recv_all(int fd, uint8_t *p, size_t n) {
    while (n) {
        ssize_t r = recv(fd, p, n, 0);
        CHECK(r > 0, "connection closed");
        p += r, n -= (size_t)r;
    }
}
static void send_msg(int fd, const uint8_t *data, size_t n) {
    uint8_t len[4];
    put32(len, (uint32_t)n);
    send_all(fd, len, 4);
    send_all(fd, data, n);
}
static size_t recv_msg(int fd, uint8_t *buf, size_t max) {
    uint8_t len[4];
    recv_all(fd, len, 4);
    size_t n = get32(len);
    CHECK(n <= max, "message too large");
    recv_all(fd, buf, n);
    return n;
}

static int connect_to_qses(const char *host, const char *port) {
    struct addrinfo hints = {0}, *list, *a;
    hints.ai_socktype = SOCK_STREAM;
    for (;;) {
        if (getaddrinfo(host, port, &hints, &list) == 0) {
            for (a = list; a; a = a->ai_next) {
                int fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
                if (fd < 0) continue;
                if (connect(fd, a->ai_addr, a->ai_addrlen) == 0) {
                    freeaddrinfo(list);
                    return fd;
                }
                close(fd);
            }
            freeaddrinfo(list);
        }
        puts("waiting for QSES...");
        sleep(2);
    }
}

/* ---- crypto helpers ---- */

static void sha3_256(const uint8_t *data, size_t n, uint8_t out[32]) {
    CHECK(EVP_Digest(data, n, out, NULL, EVP_sha3_256(), NULL) == 1, "sha3");
}

/* ML-DSA-44 over SHA3-256(data), as the Python code does */
static void sign_hashed(const uint8_t *data, size_t n, uint8_t sig[SIG]) {
    uint8_t digest[32];
    size_t len = 0;
    sha3_256(data, n, digest);
    CHECK(OQS_SIG_sign(signer, sig, &len, digest, 32, sig_sk) == OQS_SUCCESS && len == SIG, "sign");
}

static void hkdf_sha256(const uint8_t *ss, size_t ss_len, const uint8_t *salt,
                        size_t salt_len, uint8_t key[32]) {
    size_t len = 32;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    CHECK(c && EVP_PKEY_derive_init(c) == 1
          && EVP_PKEY_CTX_set_hkdf_md(c, EVP_sha256()) == 1
          && EVP_PKEY_CTX_set1_hkdf_salt(c, salt, (int)salt_len) == 1
          && EVP_PKEY_CTX_set1_hkdf_key(c, ss, (int)ss_len) == 1
          && EVP_PKEY_CTX_add1_hkdf_info(c, (const unsigned char *)INFO, (int)strlen(INFO)) == 1
          && EVP_PKEY_derive(c, key, &len) == 1, "hkdf");
    EVP_PKEY_CTX_free(c);
}

static void gcm_encrypt(const uint8_t key[32], const uint8_t iv[12],
                        const uint8_t *aad, int aad_len,
                        const uint8_t *in, int n, uint8_t *out, uint8_t tag[16]) {
    int len = 0;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    CHECK(c && EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, iv) == 1
          && EVP_EncryptUpdate(c, NULL, &len, aad, aad_len) == 1
          && EVP_EncryptUpdate(c, out, &len, in, n) == 1
          && EVP_EncryptFinal_ex(c, out + len, &len) == 1
          && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1, "aes-gcm");
    EVP_CIPHER_CTX_free(c);
}

/* ---- handshake (once per session) ---- */

static uint32_t handshake(int fd, uint32_t client_id, const uint8_t qses_pk[SIG_PK],
                          uint8_t key[32]) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_512);
    CHECK(kem, "ML-KEM-512 not available");
    uint8_t n_i[NONCE], pk[KEM_PK], sk[KEM_SK], ss[32];

    CHECK(RAND_bytes(n_i, NONCE) == 1, "random");
    CHECK(OQS_KEM_keypair(kem, pk, sk) == OQS_SUCCESS, "kem keypair");

    /* signed bytes: "HELLO" | id | n_i | pk_kem */
    uint8_t signed_hello[5 + 4 + NONCE + KEM_PK];
    memcpy(signed_hello, "HELLO", 5);
    put32(signed_hello + 5, client_id);
    memcpy(signed_hello + 9, n_i, NONCE);
    memcpy(signed_hello + 9 + NONCE, pk, KEM_PK);

    /* wire: the same without "HELLO", then the signature */
    uint8_t hello[4 + NONCE + KEM_PK + SIG];
    memcpy(hello, signed_hello + 5, sizeof signed_hello - 5);
    sign_hashed(signed_hello, sizeof signed_hello, hello + sizeof signed_hello - 5);
    send_msg(fd, hello, sizeof hello);

    /* reply: n_q | session_id | ct | signature */
    uint8_t reply[NONCE + 4 + KEM_CT + SIG];
    CHECK(recv_msg(fd, reply, sizeof reply) == sizeof reply, "bad reply length");
    const uint8_t *n_q = reply, *sid = reply + NONCE, *ct = sid + 4, *sig_q = ct + KEM_CT;

    /* signed bytes: "REPLY" | id | n_i | n_q | session_id | ct */
    uint8_t signed_reply[5 + 4 + NONCE + NONCE + 4 + KEM_CT], digest[32];
    memcpy(signed_reply, "REPLY", 5);
    put32(signed_reply + 5, client_id);
    memcpy(signed_reply + 9, n_i, NONCE);
    memcpy(signed_reply + 9 + NONCE, reply, NONCE + 4 + KEM_CT);
    sha3_256(signed_reply, sizeof signed_reply, digest);
    CHECK(OQS_SIG_verify(signer, digest, 32, sig_q, SIG, qses_pk) == OQS_SUCCESS,
          "invalid QSES reply signature");

    CHECK(OQS_KEM_decaps(kem, ss, ct, sk) == OQS_SUCCESS, "decaps");
    uint8_t salt[2 * NONCE];
    memcpy(salt, n_i, NONCE);
    memcpy(salt + NONCE, n_q, NONCE);
    hkdf_sha256(ss, sizeof ss, salt, sizeof salt, key);

    OQS_MEM_cleanse(sk, sizeof sk);
    OQS_MEM_cleanse(ss, sizeof ss);
    OQS_KEM_free(kem);
    return get32(sid);
}

int main(void) {
    const char *hex = getenv("HMAC_KEY"), *e;
    const char *host = (e = getenv("QSES_HOST")) ? e : "localhost";
    const char *port = (e = getenv("QSES_PORT")) ? e : "9001";
    uint32_t client_id = (e = getenv("CLIENT_ID")) ? (uint32_t)strtoul(e, NULL, 10) : 7;
    uint32_t server_id = (e = getenv("SERVER_ID")) ? (uint32_t)strtoul(e, NULL, 10) : 1;
    unsigned interval = (e = getenv("INTERVAL")) ? (unsigned)strtoul(e, NULL, 10) : 5;
    unsigned long count = (e = getenv("COUNT")) ? strtoul(e, NULL, 10) : 0;

    uint8_t hmac_key[32];
    CHECK(hex && strlen(hex) == 64, "HMAC_KEY must be 64 hex characters");
    for (int i = 0; i < 32; i++) {
        unsigned v;
        CHECK(sscanf(hex + 2 * i, "%2x", &v) == 1, "HMAC_KEY is not hex");
        hmac_key[i] = (uint8_t)v;
    }

    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    OQS_init();
    signer = OQS_SIG_new(OQS_SIG_alg_ml_dsa_44);
    CHECK(signer, "ML-DSA-44 not available");
    CHECK(OQS_SIG_keypair(signer, sig_pk, sig_sk) == OQS_SUCCESS, "sig keypair");

    int fd = connect_to_qses(host, port);

    /* enrollment */
    uint8_t welcome[SIG_PK + 4], device[4 + SIG_PK], status[256];
    CHECK(recv_msg(fd, welcome, sizeof welcome) == sizeof welcome, "bad welcome");
    uint32_t qses_nonce = get32(welcome + SIG_PK);
    put32(device, client_id);
    memcpy(device + 4, sig_pk, SIG_PK);
    send_msg(fd, device, sizeof device);
    size_t n = recv_msg(fd, status, sizeof status);
    CHECK(n == 2 && memcmp(status, "OK", 2) == 0, "enrollment refused");

    uint8_t key[32];
    uint32_t link_sid = handshake(fd, client_id, welcome, key);
    puts("session established");

    uint32_t meta_sid = random32();
    for (uint32_t seq = 1; count == 0 || seq <= count; seq++) {
        uint8_t packet[PACKET] = {0}, link[LINK];
        uint8_t *meta = packet + TELEMETRY, *sig = packet + CONTENT, *mac = sig + SIG;

        int bpm = 65 + (int)(random32() % 31);
        snprintf((char *)packet, TELEMETRY, "Heart rate: %d", bpm);

        struct timespec t;
        clock_gettime(CLOCK_REALTIME, &t);
        uint64_t ms = (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;

        /* ">IIQIIII" */
        put32(meta, client_id);
        put32(meta + 4, seq);
        put32(meta + 8, (uint32_t)(ms >> 32));
        put32(meta + 12, (uint32_t)ms);
        put32(meta + 16, random32());
        put32(meta + 20, qses_nonce);
        put32(meta + 24, meta_sid);
        put32(meta + 28, server_id);

        sign_hashed(packet, CONTENT, sig);
        CHECK(HMAC(EVP_sha3_256(), hmac_key, 32, packet, CONTENT, mac, NULL), "hmac");

        /* session_id | iv | ciphertext | tag, session_id authenticated */
        put32(link, link_sid);
        CHECK(RAND_bytes(link + 4, 12) == 1, "random");
        gcm_encrypt(key, link + 4, link, 4, packet, PACKET, link + 16, link + 16 + PACKET);
        send_msg(fd, link, LINK);

        n = recv_msg(fd, status, sizeof status);
        printf("sent 'Heart rate: %d' -> %.*s\n", bpm, (int)n, (char *)status);
        if (count == 0 || seq < count) sleep(interval);
    }

    OQS_MEM_cleanse(key, sizeof key);
    OQS_MEM_cleanse(sig_sk, sizeof sig_sk);
    OQS_SIG_free(signer);
    OQS_destroy();
    close(fd);
    return 0;
}