#pragma once
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#if defined(__GNUC__) || defined(__clang__)
    #define COTP_API __attribute__((visibility("default")))
    #define COTP_WUR __attribute__((warn_unused_result))
#else
    #define COTP_API
    #define COTP_WUR
#endif

#define COTP_VERSION_MAJOR  4
#define COTP_VERSION_MINOR  3
#define COTP_VERSION_PATCH  0
#define COTP_VERSION_STRING "4.3.0"
#define COTP_VERSION_NUMBER ((COTP_VERSION_MAJOR * 10000) + (COTP_VERSION_MINOR * 100) + COTP_VERSION_PATCH)

#define COTP_SHA1   0
#define COTP_SHA256 1
#define COTP_SHA512 2

#define MIN_DIGITS 4
#define MAX_DIGITS 10

// YAOTP (Yandex.Key) fixed parameters.
#define COTP_YAOTP_PERIOD         30
#define COTP_YAOTP_DIGITS         8
#define COTP_YAOTP_MIN_PIN_LENGTH 4
#define COTP_YAOTP_MAX_PIN_LENGTH 16

typedef enum cotp_error {
    NO_ERROR = 0,
    VALID,
    WCRYPT_VERSION_MISMATCH,
    INVALID_B32_INPUT,
    INVALID_ALGO,
    INVALID_DIGITS,
    INVALID_PERIOD,
    MEMORY_ALLOCATION_ERROR,
    INVALID_USER_INPUT,
    EMPTY_STRING,
    MISSING_LEADING_ZERO,
    INVALID_COUNTER,
    WHMAC_ERROR,
    INVALID_YAOTP_SECRET_LENGTH,
    INVALID_YAOTP_SECRET_CRC,
    INVALID_YAOTP_PIN
} cotp_error_t;

// Opaque context for repeated OTP computations (optional ergonomic API)
typedef struct cotp_ctx cotp_ctx;

#ifdef __cplusplus
extern "C" {
#endif

#ifdef COTP_ENABLE_VALIDATION
/**
 * validate_totp_in_window
 *
 * Validates a user-provided TOTP code within a symmetric time window (in periods) around a timestamp.
 * Returns 1 if it matches for any offset in [-window, +window], 0 otherwise.
 * On success and match, sets matched_delta to the offset that matched (may be 0). On general failure, returns 0 and sets err_code.
 * Negative windows use their magnitude. Magnitudes above 1024 return INVALID_USER_INPUT.
 * This helper is stateless. Verifiers must enforce single use and rate limiting.
 */
COTP_API COTP_WUR int validate_totp_in_window(const char* user_code,
                            const char* base32_encoded_secret,
                            long        timestamp,
                            int         digits,
                            int         period,
                            int         sha_algo,
                            int         window,
                            int*        matched_delta,
                            cotp_error_t* err_code);

/**
 * cotp_ctx_validate_totp
 *
 * Context-API wrapper around validate_totp_in_window. Uses ctx->digits, ctx->period, ctx->algo.
 * Returns 1 on match, 0 otherwise (or on error). NULL ctx => INVALID_USER_INPUT, returns 0.
 */
COTP_API COTP_WUR int cotp_ctx_validate_totp(cotp_ctx* ctx,
                            const char*   user_code,
                            const char*   base32_encoded_secret,
                            long          timestamp,
                            int           window,
                            int*          matched_delta,
                            cotp_error_t* err);
/** Fixed-width variant that accepts timestamps through INT64_MAX. */
COTP_API COTP_WUR int validate_totp_in_window64(const char *user_code, const char *secret,
    int64_t timestamp, int digits, int period, int algo, int window,
    int *matched_delta, cotp_error_t *err);

#endif

/**
 * cotp_strerror
 *
 * Returns a static, NUL-terminated description of the given error code.
 * The returned pointer must NOT be freed. Always returns a non-NULL string;
 * unknown values map to "unknown error".
 */
COTP_API COTP_WUR const char *cotp_strerror(cotp_error_t err);

/**
 * cotp_secure_memzero
 *
 * Wipes `len` bytes at `ptr` in a way the compiler must not elide. Use to scrub
 * secret material (decoded keys, OTP buffers, secret strings the caller owns)
 * before freeing or returning. Safe to call with ptr == NULL or len == 0.
 */
COTP_API void cotp_secure_memzero(void *ptr, size_t len);

/**
 * cotp_timing_safe_memcmp
 *
 * Constant-time byte comparison. Returns 0 if the two buffers are equal,
 * non-zero otherwise. The runtime is independent of where the first differing
 * byte sits, so it is safe for comparing OTPs, MACs, or other secret-derived
 * tokens. Length itself is treated as public; the caller must ensure both
 * buffers have at least `len` accessible bytes.
 */
COTP_API COTP_WUR int cotp_timing_safe_memcmp(const void *a, const void *b, size_t len);

// Context helpers
COTP_API COTP_WUR cotp_ctx* cotp_ctx_create(int digits, int period, int sha_algo);
COTP_API void               cotp_ctx_free(cotp_ctx* ctx);
COTP_API COTP_WUR char*     cotp_ctx_totp_at(cotp_ctx* ctx, const char* base32_encoded_secret, long timestamp, cotp_error_t* err);
COTP_API COTP_WUR char*     cotp_ctx_totp(cotp_ctx* ctx, const char* base32_encoded_secret, cotp_error_t* err);
COTP_API COTP_WUR char*     cotp_ctx_hotp(cotp_ctx* ctx, const char* base32_encoded_secret, long counter, cotp_error_t* err);
// Steam variants ignore ctx->digits and ctx->algo (Steam fixes both); only ctx->period is used.
COTP_API COTP_WUR char*     cotp_ctx_steam_totp(cotp_ctx* ctx, const char* base32_encoded_secret, cotp_error_t* err);
COTP_API COTP_WUR char*     cotp_ctx_steam_totp_at(cotp_ctx* ctx, const char* base32_encoded_secret, long timestamp, cotp_error_t* err);
// YAOTP variants ignore ctx->{digits,period,algo} entirely (all fixed by the algorithm).
// The PIN is supplied per-call; libcotp does not retain it. The caller owns the PIN buffer
// and is responsible for wiping it (cotp_secure_memzero) after use.
COTP_API COTP_WUR char*     cotp_ctx_yaotp(cotp_ctx* ctx, const char* base32_encoded_secret, const char* pin, cotp_error_t* err);
COTP_API COTP_WUR char*     cotp_ctx_yaotp_at(cotp_ctx* ctx, const char* base32_encoded_secret, const char* pin, long timestamp, cotp_error_t* err);

/**
 * base32_encode
 *
 * Ownership: returns a newly allocated, NUL-terminated string on success; caller must free() it.
 * On error: returns NULL and sets err_code.
 */
COTP_API COTP_WUR char    *base32_encode     (const uint8_t *user_data,
                            size_t        data_len,
                            cotp_error_t *err_code);

/**
 * base32_decode
 *
 * Reads at most data_len characters, stopping early at a NUL in that span.
 * Returns a heap buffer with decoded bytes followed by a NUL. The caller must free() it.
 * Use cotp_base32_decode_bytes for an explicit decoded length.
 * On error: returns NULL and sets err_code.
 */
COTP_API COTP_WUR uint8_t *base32_decode     (const char   *user_data_untrimmed,
                            size_t        data_len,
                            cotp_error_t *err_code);

/** Encode exactly len bytes, including any NULs. Caller frees the result. */
COTP_API COTP_WUR char *cotp_base32_encode_bytes(const uint8_t *data, size_t len, cotp_error_t *err);

/** Decode exactly len ASCII characters. Accepts padded or unpadded Base32 with zero
 * pad bits, including lowercase. Whitespace and NUL in the input span are invalid.
 * Caller frees the result. out_len, if supplied, excludes the extra terminating NUL.
 */
COTP_API COTP_WUR uint8_t *cotp_base32_decode_bytes(const char *text, size_t len,
                                                   size_t *out_len, cotp_error_t *err);

/**
 * is_string_valid_b32
 *
 * Checks whether a string is valid Base32 (ignoring ASCII spaces). Does not allocate.
 */
COTP_API COTP_WUR bool     is_string_valid_b32 (const char *user_data);

/**
 * get_hotp
 *
 * Ownership: returns a newly allocated, zero-padded OTP string of requested width; caller must free().
 * On error: returns NULL and sets err_code.
 */
COTP_API COTP_WUR char    *get_hotp          (const char   *base32_encoded_secret,
                            long          counter,
                            int           digits,
                            int           sha_algo,
                            cotp_error_t *err_code);

/**
 * get_totp
 *
 * Ownership: returns a newly allocated, zero-padded OTP string; caller must free().
 * On error: returns NULL and sets err_code.
 */
COTP_API COTP_WUR char    *get_totp          (const char   *base32_encoded_secret,
                            int           digits,
                            int           period,
                            int           sha_algo,
                            cotp_error_t *err_code);

/**
 * get_steam_totp
 *
 * Ownership: returns a newly allocated Steam-style OTP string; caller must free().
 * On error: returns NULL and sets err_code.
 */
COTP_API COTP_WUR char    *get_steam_totp    (const char   *base32_encoded_secret,
                            int          period,
                            cotp_error_t *err_code);

/**
 * get_totp_at
 *
 * Ownership: returns a newly allocated, zero-padded OTP string; caller must free().
 * On error: returns NULL and sets err_code.
 */
COTP_API COTP_WUR char    *get_totp_at       (const char   *base32_encoded_secret,
                            long          time,
                            int           digits,
                            int           period,
                            int           sha_algo,
                            cotp_error_t *err_code);

/**
 * get_steam_totp_at
 *
 * Ownership: returns a newly allocated Steam-style OTP string; caller must free().
 * On error: returns NULL and sets err_code.
 */
COTP_API COTP_WUR char    *get_steam_totp_at (const char   *base32_encoded_secret,
                            long          timestamp,
                            int           period,
                            cotp_error_t *err_code);

/**
 * get_yaotp / get_yaotp_at
 *
 * Generates a YAOTP (Yandex.Key) code: 8 lowercase letters from alphabet 'a'..'z', period 30 s.
 * The secret must be a base32-encoded Yandex-format blob (key + userId + pinLength + CRC-13);
 * its decoded length is at least 26 bytes. The PIN must be a NUL-terminated string of ASCII
 * digits whose length matches the value encoded inside the secret (see cotp_yaotp_secret_pin_length).
 *
 * Ownership: returns a newly allocated 9-byte NUL-terminated code; caller must free().
 * On error: returns NULL and sets err_code (INVALID_YAOTP_SECRET_LENGTH / _CRC, INVALID_YAOTP_PIN,
 * INVALID_B32_INPUT, MEMORY_ALLOCATION_ERROR, WHMAC_ERROR).
 *
 * The caller owns the PIN buffer and should wipe it after use. libcotp wipes
 * its temporary PIN copy during key derivation.
 */
COTP_API COTP_WUR char    *get_yaotp         (const char   *base32_encoded_secret,
                            const char   *pin,
                            cotp_error_t *err_code);

COTP_API COTP_WUR char    *get_yaotp_at      (const char   *base32_encoded_secret,
                            const char   *pin,
                            long          timestamp,
                            cotp_error_t *err_code);

/** Fixed-width OTP generators. Timestamps are non-negative UNIX seconds. */
COTP_API COTP_WUR char *get_hotp_u64(const char *secret, uint64_t counter,
                                   int digits, int algo, cotp_error_t *err);
COTP_API COTP_WUR char *get_totp_at64(const char *secret, int64_t timestamp,
                                    int digits, int period, int algo, cotp_error_t *err);
COTP_API COTP_WUR char *get_steam_totp_at64(const char *secret, int64_t timestamp,
                                          int period, cotp_error_t *err);
COTP_API COTP_WUR char *get_yaotp_at64(const char *secret, const char *pin,
                                     int64_t timestamp, cotp_error_t *err);

/** Generate a YAOTP code from an exactly 16-byte raw key and a 4–16 digit PIN. */
COTP_API COTP_WUR char *get_yaotp_raw_at(const uint8_t *key, size_t key_len, const char *pin,
                                       int64_t timestamp, cotp_error_t *err);

/**
 * cotp_yaotp_secret_pin_length
 *
 * Returns the PIN length (4..16) encoded inside a Yandex-format YAOTP secret. Useful for UIs
 * that need to render the PIN-entry field before the user enters anything.
 * Returns -1 on error and sets *err_code.
 */
COTP_API COTP_WUR int      cotp_yaotp_secret_pin_length (const char   *base32_encoded_secret,
                            cotp_error_t *err_code);

/**
 * otp_to_int
 *
 * Converts a digit string (e.g., from get_totp/get_hotp) to an integer. If leading zeros are present,
 * the returned integer will naturally drop them; err_code is set to MISSING_LEADING_ZERO in that case.
 * On invalid input returns -1 and sets err_code to INVALID_USER_INPUT.
 */
COTP_API COTP_WUR int64_t  otp_to_int        (const char   *otp,
                            cotp_error_t *err_code);

// otpauth:// URI parser/builder (Google Authenticator de-facto format).
typedef enum {
    COTP_OTPAUTH_TOTP = 0,
    COTP_OTPAUTH_HOTP = 1
} cotp_otpauth_type;

typedef struct {
    cotp_otpauth_type type;
    char *issuer;       // owned, may be NULL
    char *account;      // owned, may be NULL
    char *secret;       // owned, base32-encoded; non-NULL on successful parse
    int   algo;         // COTP_SHA1 / COTP_SHA256 / COTP_SHA512
    int   digits;       // 4-10
    int   period;       // 1-120 (TOTP only)
    long  counter;      // >= 0 (HOTP only)
} cotp_otpauth_uri;

/**
 * cotp_otpauth_uri_parse
 *
 * Parses an otpauth:// URI. On success, returns a heap-allocated struct that the caller must
 * release via cotp_otpauth_uri_free(). Defaults for missing query parameters: algorithm=SHA1,
 * digits=6, period=30. For HOTP the `counter` parameter is required.
 * Returns NULL on error and sets *err. Unknown query keys are silently ignored.
 * If both label-issuer ("Issuer:Account") and "&issuer=" query parameter are present, the label-issuer wins.
 */
COTP_API COTP_WUR cotp_otpauth_uri *cotp_otpauth_uri_parse (const char    *uri,
                                                           cotp_error_t  *err);

/** Parse an account label with either separator form from the Google Key URI format.
 * Rejects conflicting issuers, duplicate known parameters, fragments, empty accounts,
 * malformed Base32, and digit counts other than 6 or 8.
 */
COTP_API COTP_WUR cotp_otpauth_uri *cotp_otpauth_uri_parse_strict(const char *uri, cotp_error_t *err);

/**
 * cotp_otpauth_uri_build
 *
 * Builds an otpauth:// URI from the given struct. Returns a newly allocated NUL-terminated string
 * the caller must free(). Validates fields with the same bounds as get_hotp/get_totp_at; returns
 * NULL with *err set on validation failure or allocation error.
 */
COTP_API COTP_WUR char *cotp_otpauth_uri_build (const cotp_otpauth_uri *u,
                                                cotp_error_t           *err);

/**
 * cotp_otpauth_uri_free
 *
 * Releases a struct returned by cotp_otpauth_uri_parse(). NULL-safe. Securely zeroes the
 * `secret` field before freeing.
 */
COTP_API void cotp_otpauth_uri_free (cotp_otpauth_uri *u);

// YAOTP (Yandex.Key) otpauth URI parser/builder.
// Lives in a separate struct from cotp_otpauth_uri to avoid bloating the standard URI type
// with Yandex-specific opaque pass-throughs (track_id, uid).
typedef struct {
    char *secret;     // owned, base32-encoded Yandex-format blob; non-NULL on successful parse
    char *account;    // owned, may be NULL (maps to the "name" parameter in Yandex URIs)
    char *issuer;     // owned, may be NULL
    char *track_id;   // owned opaque pass-through, may be NULL
    char *uid;        // owned opaque pass-through, may be NULL
    int   pin_length; // 4..16
} cotp_yaotp_uri;

/**
 * cotp_yaotp_uri_parse
 *
 * Parses an `otpauth://yaotp/<account>?secret=...&pin_length=N[&issuer=...][&track_id=...][&uid=...]` URI.
 * On success, returns a heap-allocated struct that the caller must release via cotp_yaotp_uri_free().
 * pin_length must be present and in [COTP_YAOTP_MIN_PIN_LENGTH, COTP_YAOTP_MAX_PIN_LENGTH].
 * Returns NULL on error and sets *err.
 */
COTP_API COTP_WUR cotp_yaotp_uri *cotp_yaotp_uri_parse (const char   *uri,
                                                        cotp_error_t *err);

/**
 * cotp_yaotp_uri_build
 *
 * Builds an `otpauth://yaotp/...` URI from the given struct. Returns a newly allocated NUL-terminated
 * string the caller must free(). Returns NULL with *err set on validation failure or allocation error.
 */
COTP_API COTP_WUR char *cotp_yaotp_uri_build (const cotp_yaotp_uri *u,
                                              cotp_error_t         *err);

/**
 * cotp_yaotp_uri_free
 *
 * Releases a struct returned by cotp_yaotp_uri_parse(). NULL-safe. Securely zeroes the
 * `secret` field before freeing.
 */
COTP_API void cotp_yaotp_uri_free (cotp_yaotp_uri *u);

/** Validate the checksummed secret and require agreement with the URI PIN length. */
COTP_API COTP_WUR cotp_yaotp_uri *cotp_yaotp_uri_parse_strict(const char *uri, cotp_error_t *err);
COTP_API COTP_WUR char *cotp_yaotp_uri_build_strict(const cotp_yaotp_uri *u, cotp_error_t *err);

/** Import a checksummed secret or a 16-byte raw key. An optional Base32 `pin` field
 * is decoded into a separate allocation. Pass a non-NULL output pointer, initialized
 * by this function. If a PIN is returned, wipe it before freeing it.
 */
COTP_API COTP_WUR cotp_yaotp_uri *cotp_yaotp_uri_import(const char *uri, char **pin, cotp_error_t *err);

#ifdef __cplusplus
}
#endif
