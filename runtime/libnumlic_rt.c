#include <stdint.h>
#include <limits.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
#if defined(_WIN32)
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
}

void nmc_rt_shutdown(int32_t exit_code) {
    (void)exit_code;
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
