#include <stdint.h>
#include <limits.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <curl/curl.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#endif

typedef struct {
    int64_t num;
    int64_t den;
} nmc_rat;

void nmc_rt_init(int32_t argc, char** argv) {
    (void)argc;
    (void)argv;
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
        fprintf(stderr, "[NUMLIC RUNTIME TRAP] E5001NC: HTTPS runtime initialization failed\n");
        exit(1);
    }
#if defined(_WIN32)
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
}

void nmc_rt_shutdown(int32_t exit_code) {
    (void)exit_code;
    curl_global_cleanup();
#if defined(_WIN32)
    WSACleanup();
#endif
    fflush(stdout);
    fflush(stderr);
}

void nmc_rt_panic(const char* msg, int32_t nc_code) {
    fprintf(stderr, "[NUMLIC RUNTIME TRAP] E%04dNC: %s\n",
            nc_code, msg ? msg : "runtime invariant violated");
    nmc_rt_shutdown(1);
    exit(1);
}

int64_t nmc_fence_enter(const char* fence_label, int32_t perm_mask) {
    (void)fence_label;
    if (perm_mask < 1 || perm_mask > 3) {
        nmc_rt_panic("Invalid permission mask", 4031);
    }
    return perm_mask;
}

void nmc_fence_exit(int64_t fence_token) {
    (void)fence_token;
}

int nmc_sec_verify_cap(const char* sec_id, int32_t required_perm) {
    (void)sec_id;
    return required_perm >= 1 && required_perm <= 3;
}

void nmc_state_transition(int32_t src_state, int32_t dst_state) {
    (void)src_state;
    if (dst_state < 0) {
        nmc_rt_panic("TRANS target state invalid", 4009);
    }
}

void nmc_show(const char* text) {
    if (text) {
        puts(text);
    }
}

void nmc_show_i64(int64_t value) {
    printf("%" PRId64 "\n", value);
}

void nmc_show_f64(double value) {
    printf("%.15g\n", value);
}

typedef struct {
    char* data;
    size_t length;
} nmc_http_buffer;

static size_t nmc_http_write(void* data, size_t size, size_t count, void* context) {
    if (size != 0 && count > SIZE_MAX / size) return 0;
    size_t incoming = size * count;
    nmc_http_buffer* response = (nmc_http_buffer*)context;
    if (incoming > 16 * 1024 * 1024 - response->length) return 0;
    if (incoming > SIZE_MAX - response->length - 1) return 0;
    char* grown = (char*)realloc(response->data, response->length + incoming + 1);
    if (!grown) return 0;
    memcpy(grown + response->length, data, incoming);
    response->length += incoming;
    grown[response->length] = '\0';
    response->data = grown;
    return incoming;
}

char* nmc_http_get(const char* url) {
    CURL* handle = curl_easy_init();
    if (!handle) nmc_rt_panic("Unable to create HTTPS request", 5001);
    nmc_http_buffer response = {(char*)calloc(1, 1), 0};
    if (!response.data) {
        curl_easy_cleanup(handle);
        nmc_rt_panic("Unable to allocate HTTPS response", 5001);
    }
    CURLcode status = curl_easy_setopt(handle, CURLOPT_URL, url);
    if (status == CURLE_OK) status = curl_easy_setopt(handle, CURLOPT_WRITEFUNCTION, nmc_http_write);
    if (status == CURLE_OK) status = curl_easy_setopt(handle, CURLOPT_WRITEDATA, &response);
    if (status == CURLE_OK) status = curl_easy_setopt(handle, CURLOPT_FOLLOWLOCATION, 1L);
    if (status == CURLE_OK) status = curl_easy_setopt(handle, CURLOPT_PROTOCOLS_STR, "http,https");
    if (status == CURLE_OK) status = curl_easy_setopt(handle, CURLOPT_REDIR_PROTOCOLS_STR, "https");
    if (status == CURLE_OK) status = curl_easy_setopt(handle, CURLOPT_CONNECTTIMEOUT, 10L);
    if (status == CURLE_OK) status = curl_easy_setopt(handle, CURLOPT_TIMEOUT, 30L);
    if (status == CURLE_OK) status = curl_easy_setopt(handle, CURLOPT_NOSIGNAL, 1L);
    if (status == CURLE_OK) status = curl_easy_setopt(handle, CURLOPT_FAILONERROR, 1L);
    if (status == CURLE_OK) status = curl_easy_perform(handle);
    if (status != CURLE_OK) {
        char message[256];
        snprintf(message, sizeof(message), "HTTPS request failed: %s", curl_easy_strerror(status));
        curl_easy_cleanup(handle);
        free(response.data);
        nmc_rt_panic(message, 5001);
    }
    curl_easy_cleanup(handle);
    if (memchr(response.data, '\0', response.length)) {
        free(response.data);
        nmc_rt_panic("SOCKET GET supports text responses, not binary data", 5001);
    }
    return response.data;
}

void nmc_http_free(char* response) {
    free(response);
}

typedef struct {
    uint32_t state[8];
    uint64_t bit_length;
    uint8_t block[64];
    size_t block_length;
} nmc_sha256_state;

static uint32_t nmc_sha_rotr(uint32_t value, uint32_t count) {
    return (value >> count) | (value << (32 - count));
}

static uint32_t nmc_sha_sigma0(uint32_t value) {
    return nmc_sha_rotr(value, 7) ^ nmc_sha_rotr(value, 18) ^ (value >> 3);
}

static uint32_t nmc_sha_sigma1(uint32_t value) {
    return nmc_sha_rotr(value, 17) ^ nmc_sha_rotr(value, 19) ^ (value >> 10);
}

static uint32_t nmc_sha_capsigma0(uint32_t value) {
    return nmc_sha_rotr(value, 2) ^ nmc_sha_rotr(value, 13) ^ nmc_sha_rotr(value, 22);
}

static uint32_t nmc_sha_capsigma1(uint32_t value) {
    return nmc_sha_rotr(value, 6) ^ nmc_sha_rotr(value, 11) ^ nmc_sha_rotr(value, 25);
}

static uint32_t nmc_sha_major(uint32_t a, uint32_t b, uint32_t c) {
    return (a & b) ^ (a & c) ^ (b & c);
}

static uint32_t nmc_sha_choose(uint32_t e, uint32_t f, uint32_t g) {
    return (e & f) ^ ((~e) & g);
}

static void nmc_sha256_transform(nmc_sha256_state* state, const uint8_t block[64]) {
    static const uint32_t constants[64] = {
        0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
        0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
        0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
        0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
        0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
        0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
        0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
        0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
    };
    uint32_t words[64];
    for (size_t i = 0; i < 16; ++i) {
        words[i] = ((uint32_t)block[i * 4] << 24) |
                   ((uint32_t)block[i * 4 + 1] << 16) |
                   ((uint32_t)block[i * 4 + 2] << 8) |
                   (uint32_t)block[i * 4 + 3];
    }
    for (size_t i = 16; i < 64; ++i) {
        words[i] = nmc_sha_sigma1(words[i - 2]) + words[i - 7] +
                   nmc_sha_sigma0(words[i - 15]) + words[i - 16];
    }
    uint32_t a = state->state[0], b = state->state[1], c = state->state[2], d = state->state[3];
    uint32_t e = state->state[4], f = state->state[5], g = state->state[6], h = state->state[7];
    for (size_t i = 0; i < 64; ++i) {
        uint32_t temp1 = h + nmc_sha_capsigma1(e) + nmc_sha_choose(e, f, g) + constants[i] + words[i];
        uint32_t temp2 = nmc_sha_capsigma0(a) + nmc_sha_major(a, b, c);
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    state->state[0] += a; state->state[1] += b; state->state[2] += c; state->state[3] += d;
    state->state[4] += e; state->state[5] += f; state->state[6] += g; state->state[7] += h;
}

char* nmc_sha256_hex(const char* text) {
    nmc_sha256_state state = {
        {0x6a09e667U,0xbb67ae85U,0x3c6ef372U,0xa54ff53aU,0x510e527fU,0x9b05688cU,0x1f83d9abU,0x5be0cd19U},
        0, {0}, 0
    };
    const uint8_t* bytes = (const uint8_t*)(text ? text : "");
    size_t length = text ? strlen(text) : 0;
    for (size_t i = 0; i < length; ++i) {
        state.block[state.block_length++] = bytes[i];
        if (state.block_length == 64) {
            nmc_sha256_transform(&state, state.block);
            state.bit_length += 512;
            state.block_length = 0;
        }
    }
    state.bit_length += (uint64_t)state.block_length * 8;
    state.block[state.block_length++] = 0x80;
    if (state.block_length > 56) {
        while (state.block_length < 64) state.block[state.block_length++] = 0;
        nmc_sha256_transform(&state, state.block);
        state.block_length = 0;
    }
    while (state.block_length < 56) state.block[state.block_length++] = 0;
    for (size_t i = 0; i < 8; ++i) {
        state.block[63 - i] = (uint8_t)(state.bit_length >> (i * 8));
    }
    nmc_sha256_transform(&state, state.block);
    char* digest = (char*)malloc(65);
    if (!digest) nmc_rt_panic("SHA256 allocation failed", 5001);
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < 8; ++i) {
        for (size_t j = 0; j < 4; ++j) {
            uint8_t byte = (uint8_t)(state.state[i] >> (24 - j * 8));
            digest[i * 8 + j * 2] = hex[byte >> 4];
            digest[i * 8 + j * 2 + 1] = hex[byte & 0xf];
        }
    }
    digest[64] = '\0';
    return digest;
}

int64_t nmc_hash_equal(const char* left, const char* right) {
    if (!left || !right) return 0;
    size_t left_length = strlen(left);
    size_t right_length = strlen(right);
    unsigned char difference = (unsigned char)(left_length == right_length ? 0 : 1);
    size_t length = left_length > right_length ? left_length : right_length;
    for (size_t i = 0; i < length; ++i) {
        unsigned char a = i < left_length ? (unsigned char)left[i] : 0;
        unsigned char b = i < right_length ? (unsigned char)right[i] : 0;
        difference |= (unsigned char)(a ^ b);
    }
    return difference == 0;
}

int64_t nmc_int_div_floor(int64_t numerator, int64_t denominator) {
    if (denominator == 0) nmc_rt_panic("Integer division by zero", 4001);
    if (numerator == INT64_MIN && denominator == -1) {
        nmc_rt_panic("Integer division overflow", 5011);
    }
    int64_t quotient = numerator / denominator;
    int64_t remainder = numerator % denominator;
    if (remainder != 0 && ((remainder < 0) != (denominator < 0))) {
        quotient -= 1;
    }
    return quotient;
}

int64_t nmc_int_rem(int64_t numerator, int64_t denominator) {
    if (denominator == 0) nmc_rt_panic("Integer remainder by zero", 4001);
    if (numerator == INT64_MIN && denominator == -1) return 0;
    return numerator % denominator;
}

int64_t nmc_int_abs(int64_t value) {
    if (value == INT64_MIN) nmc_rt_panic("Integer absolute-value overflow", 5011);
    return value < 0 ? -value : value;
}

static int64_t gcd_i64(int64_t a, int64_t b) {
    if (a < 0) a = -a;
    if (b < 0) b = -b;
    while (b != 0) {
        int64_t temp = b;
        b = a % b;
        a = temp;
    }
    return a == 0 ? 1 : a;
}

nmc_rat nmc_rat_from_i64(int64_t num, int64_t den) {
    if (den == 0) nmc_rt_panic("Division by zero", 4022);
    if (num == INT64_MIN || den == INT64_MIN) {
        nmc_rt_panic("Rational magnitude overflow", 5011);
    }
    if (den < 0) {
        num = -num;
        den = -den;
    }
    int64_t gcd = gcd_i64(num, den);
    nmc_rat result = {num / gcd, den / gcd};
    return result;
}

nmc_rat nmc_rat_div(nmc_rat a, nmc_rat b) {
    if (b.num == 0) nmc_rt_panic("Exact division by zero", 4022);
    __int128 num = (__int128)a.num * (__int128)b.den;
    __int128 den = (__int128)a.den * (__int128)b.num;
    if (num < INT64_MIN || num > INT64_MAX || den < INT64_MIN || den > INT64_MAX) {
        nmc_rt_panic("Rational arithmetic overflow", 5011);
    }
    return nmc_rat_from_i64((int64_t)num, (int64_t)den);
}
