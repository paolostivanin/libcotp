#include <criterion/criterion.h>
#include <string.h>
#include <limits.h>
#include "../src/cotp.h"

Test(totp_rfc6238, test_8_digits_sha1) {
    const char *K = "12345678901234567890";
    const int64_t counter[] = {59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000};
    const char *expected_totp[] = {"94287082", "07081804", "14050471", "89005924", "69279037", "65353130"};

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_error_t err;
    char *totp;
    for (int i = 0; i < 6; i++) {
        if (counter[i] > LONG_MAX) continue;
        totp = get_totp_at (K_base32, counter[i], 8, 30, COTP_SHA1, &err);
        cr_expect_str_eq (totp, expected_totp[i], "Expected %s to be equal to %s\n", totp, expected_totp[i]);
        free (totp);
    }
    free (K_base32);
}


Test(totp_rfc6238, test_8_digits_sha1_toint) {
    const char *K = "12345678901234567890";
    const int64_t counter[] = {59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000};
    const int64_t expected_totp[] = {94287082, 7081804, 14050471, 89005924, 69279037, 65353130};

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_error_t err;
    for (int i = 0; i < 6; i++) {
        if (counter[i] > LONG_MAX) continue;
        char *totp_str = get_totp_at (K_base32, counter[i], 8, 30, COTP_SHA1, &err);
        int64_t totp = otp_to_int (totp_str, &err);
        cr_expect_eq (totp, expected_totp[i], "Expected %08ld to be equal to %08ld\n", totp, expected_totp[i]);
        free (totp_str);
    }
    free (K_base32);
}


Test(totp_rfc6238, test_10_digits_sha1) {
    const char *K = "12345678901234567890";
    const long counter = 1234567890;
    const char *expected_totp = "0689005924";

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_error_t err;
    char *totp = get_totp_at (K_base32, counter, 10, 30, COTP_SHA1, &err);
    cr_expect_str_eq (totp, expected_totp, "Expected %s to be equal to %s\n", totp, expected_totp);
    free (totp);
    free (K_base32);
}


Test(totp_rfc6238, test_10_digits_sha1_toint) {
    const char *K = "12345678901234567890";
    const long counter = 1234567890;
    int64_t expected_totp = 689005924;

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_error_t err;
    char *totp_str = get_totp_at (K_base32, counter, 10, 30, COTP_SHA1, &err);
    int64_t totp = otp_to_int (totp_str, &err);
    cr_expect_eq (totp, expected_totp, "Expected %010ld to be equal to %010ld\n", totp, expected_totp);

    free (totp_str);
    free (K_base32);
}


Test(totp_rfc6238, test_8_digits_sha256) {
    const char *K = "12345678901234567890123456789012";
    const int64_t counter[] = {59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000};
    const char *expected_totp[] = {"46119246", "68084774", "67062674", "91819424", "90698825", "77737706"};

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_error_t err;
    char *totp;
    for (int i = 0; i < 6; i++) {
        if (counter[i] > LONG_MAX) continue;
        totp = get_totp_at (K_base32, counter[i], 8, 30, COTP_SHA256, &err);
        cr_expect_str_eq (totp, expected_totp[i], "Expected %s to be equal to %s\n", totp, expected_totp[i]);
        free (totp);
    }
    free (K_base32);
}


Test(totp_rfc6238, test_8_digits_sha512) {
    const char *K = "1234567890123456789012345678901234567890123456789012345678901234";
    const int64_t counter[] = {59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000};
    const char *expected_totp[] = {"90693936", "25091201", "99943326", "93441116", "38618901", "47863826"};

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen (K) + 1, &cotp_err);

    cotp_error_t err;
    char *totp;
    for (int i = 0; i < 6; i++) {
        if (counter[i] > LONG_MAX) continue;
        totp = get_totp_at (K_base32, counter[i], 8, 30, COTP_SHA512, &err);
        cr_expect_str_eq (totp, expected_totp[i], "Expected %s to be equal to %s\n", totp, expected_totp[i]);
        free (totp);
    }
    free (K_base32);
}


Test(hotp_rfc, test_6_digits) {
    const char *K = "12345678901234567890";
    const int counter[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
    const char *expected_hotp[] = {"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"};

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_error_t err;
    char *hotp;
    for (int i = 0; i < 10; i++) {
        hotp = get_hotp (K_base32, counter[i], 6, COTP_SHA1, &err);
        cr_expect_str_eq (hotp, expected_hotp[i], "Expected %s to be equal to %s\n", hotp, expected_hotp[i]);
        free (hotp);
    }
    free (K_base32);
}


Test(hotp_rfc, test_wrong_digits_2) {
    const char *K = "this is a secret";

    cotp_error_t err;
    char *totp = get_totp (K, 2, 30, COTP_SHA1, &err);

    cr_expect_eq (err, INVALID_DIGITS, "Expected %d to be equal to %d\n", err, INVALID_DIGITS);
    cr_assert_null (totp);

    free (totp);
}


Test(hotp_rfc, test_wrong_digits_16) {
    const char *K = "this is a secret";

    cotp_error_t err;
    char *totp = get_totp (K, 16, 30, COTP_SHA1, &err);

    cr_expect_eq (err, INVALID_DIGITS, "Expected %d to be equal to %d\n", err, INVALID_DIGITS);
    cr_assert_null (totp);

    free (totp);
}


Test(hotp_rfc, test_period_zero) {
    const char *K = "this is a secret";

    cotp_error_t err;
    char *totp = get_totp (K, 6, 0, COTP_SHA1, &err);

    cr_expect_eq (err, INVALID_PERIOD, "Expected %d to be equal to %d\n", err, INVALID_PERIOD);
    cr_assert_null (totp);

    free (totp);
}


Test(hotp_rfc, test_totp_wrong_negative) {
    const char *K = "this is a secret";

    cotp_error_t err;
    char *totp = get_totp (K, 6, -20, COTP_SHA1, &err);

    cr_expect_eq (err, INVALID_PERIOD, "Expected %d to be equal to %d\n", err, INVALID_PERIOD);
    cr_assert_null (totp);

    free (totp);
}


Test(hotp_rfc, test_hotp_wrong_negative) {
    const char *K = "this is a secret";

    cotp_error_t err;
    char *hotp = get_hotp (K, -6, 8, COTP_SHA1, &err);

    cr_expect_eq (err, INVALID_COUNTER, "Expected %d to be equal to %d\n", err, INVALID_COUNTER);
    cr_assert_null (hotp);
}


Test(totp_generic, test_secret_with_space) {
    const char *K = "hxdm vjec jjws rb3h wizr 4ifu gftm xboz";
    const char *expected_totp = "488431";

    cotp_error_t err;
    char *totp = get_totp_at (K, 1506268800, 6, 30, COTP_SHA1, &err);
    cr_expect_str_eq (totp, expected_totp, "Expected %s to be equal to %s\n", totp, expected_totp);

    free (totp);
}


Test(totp_generic, test_fail_invalid_b32_input) {
    const char *K = "This input is not valid!";

    cotp_error_t err;
    char *totp = get_totp (K, 6, 30, COTP_SHA1, &err);

    cr_expect_eq (err, INVALID_B32_INPUT, "Expected %d to be equal to %d\n", err, INVALID_B32_INPUT);
    cr_assert_null (totp);
}


Test(totp_generic, test_fail_invalid_algo) {
    const char *K = "base32secret";

    int MD5 = 3;
    cotp_error_t err;
    char *totp = get_totp (K, 6, 30, MD5, &err);

    cr_expect_eq (err, INVALID_ALGO, "Expected %d to be equal to %d\n", err, INVALID_ALGO);
    cr_assert_null (totp);
}


Test(totp_generic, test_steam_totp) {
    const char *secret = "ON2XAZLSMR2XAZLSONSWG4TFOQ======";
    const char *expected_totp = "YRGQJ";
    long timestamp = 3000030;

    cotp_error_t err;
    char *totp = get_steam_totp_at (secret, timestamp, 30, &err);
    cr_expect_str_eq (totp, expected_totp, "Expected %s to be equal to %s\n", totp, expected_totp);

    free (totp);
}


Test(totp_generic, test_steam_totp_input_b64) {
    const char *b64_encoded_secret = "VGhpcyBpbnB1dCBpcyBub3QgdmFsaWQhCg==";

    cotp_error_t err;
    char *totp = get_steam_totp (b64_encoded_secret, 30, &err);
    cr_expect_null (totp, "Expected totp to be null");
    cr_expect_eq (err, INVALID_B32_INPUT, "Expected %d to be equal to %d\n", err, INVALID_B32_INPUT);
    cr_assert_null (totp);
}


Test(totp_rfc6238, test_60seconds) {
    const char *K = "12345678901234567890";
    const char *expected_totp = "360094";

    cotp_error_t cotp_err;
    char *secret_base32 = base32_encode ((const uint8_t *)K, strlen (K)+1, &cotp_err);

    cotp_error_t err;
    char *totp = get_totp_at (secret_base32, 1111111109, 6, 60, COTP_SHA1,  &err);
    cr_expect_str_eq (totp, expected_totp, "Expected %s to be equal to %s\n", totp, expected_totp);

    free (totp);
    free (secret_base32);
}


Test(totp_int, test_err_is_missing_zero) {
    const char *K = "12345678901234567890";
    const long counter = 1234567890;
    int64_t expected_totp = 689005924;

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_error_t err;
    char *totp_str = get_totp_at (K_base32, counter, 10, 30, COTP_SHA1, &err);
    int64_t totp = otp_to_int (totp_str, &err);
    cr_expect_eq (err, MISSING_LEADING_ZERO, "Expected %d to be equal to %d\n", err, MISSING_LEADING_ZERO);

    free (totp_str);
    free (K_base32);
}


Test(totp_int, test_err_invalid_input) {
    const char *K = "12345678901234567890";

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_error_t err;
    int64_t totp = otp_to_int ("124", &err);
    cr_expect_eq (err, INVALID_USER_INPUT, "Expected %d to be equal to %d\n", err, INVALID_USER_INPUT);
    cr_expect_eq (totp, -1, "Expected %ld to be equal to %d\n", totp, -1);

    free (K_base32);
}


Test(totp_int, test_err_invalid_characters) {
    cotp_error_t err;
    int64_t totp = otp_to_int ("12a4", &err);

    cr_expect_eq (err, INVALID_USER_INPUT, "Expected %d to be equal to %d\n", err, INVALID_USER_INPUT);
    cr_expect_eq (totp, -1, "Expected %ld to be equal to %d\n", totp, -1);
}


Test(totp_generic, test_null_secret) {
    cotp_error_t err;
    char *totp = get_totp (NULL, 6, 30, COTP_SHA1, &err);

    cr_expect_eq (err, INVALID_USER_INPUT, "Expected %d to be equal to %d\n", err, INVALID_USER_INPUT);
    cr_assert_null (totp);
}


Test(totp_generic, test_empty_secret) {
    cotp_error_t err;
    char *totp = get_totp ("", 6, 30, COTP_SHA1, &err);

    cr_expect_eq (err, EMPTY_STRING, "Expected %d to be equal to %d\n", err, EMPTY_STRING);
    cr_assert_null (totp);
}


Test(totp_boundary, test_min_digits) {
    const char *K = "12345678901234567890";

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_error_t err;
    char *totp = get_totp_at (K_base32, 59, 4, 30, COTP_SHA1, &err);
    cr_expect_eq (err, NO_ERROR, "Expected %d to be equal to %d\n", err, NO_ERROR);
    cr_assert_not_null (totp);
    cr_expect_eq (strlen(totp), 4, "Expected length 4, got %zu\n", strlen(totp));

    free (totp);
    free (K_base32);
}


Test(totp_boundary, test_max_digits) {
    const char *K = "12345678901234567890";
    const char *expected_totp = "0689005924";

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_error_t err;
    char *totp = get_totp_at (K_base32, 1234567890, 10, 30, COTP_SHA1, &err);
    cr_expect_eq (err, NO_ERROR, "Expected %d to be equal to %d\n", err, NO_ERROR);
    cr_assert_not_null (totp);
    cr_expect_eq (strlen(totp), 10, "Expected length 10, got %zu\n", strlen(totp));
    cr_expect_str_eq (totp, expected_totp, "Expected %s to be equal to %s\n", totp, expected_totp);

    free (totp);
    free (K_base32);
}


Test(totp_boundary, test_min_period) {
    const char *K = "12345678901234567890";

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_error_t err;
    char *totp = get_totp_at (K_base32, 59, 6, 1, COTP_SHA1, &err);
    cr_expect_eq (err, NO_ERROR, "Expected %d to be equal to %d\n", err, NO_ERROR);
    cr_assert_not_null (totp);

    free (totp);
    free (K_base32);
}


Test(totp_boundary, test_max_period) {
    const char *K = "12345678901234567890";

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_error_t err;
    char *totp = get_totp_at (K_base32, 59, 6, 120, COTP_SHA1, &err);
    cr_expect_eq (err, NO_ERROR, "Expected %d to be equal to %d\n", err, NO_ERROR);
    cr_assert_not_null (totp);

    free (totp);
    free (K_base32);
}


Test(totp_boundary, test_period_over_max) {
    const char *K = "12345678901234567890";

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_error_t err;
    char *totp = get_totp_at (K_base32, 59, 6, 121, COTP_SHA1, &err);
    cr_expect_eq (err, INVALID_PERIOD, "Expected %d to be equal to %d\n", err, INVALID_PERIOD);
    cr_assert_null (totp);

    free (K_base32);
}


Test(totp_boundary, test_digits_below_min) {
    const char *K = "12345678901234567890";

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_error_t err;
    char *totp = get_totp_at (K_base32, 59, 3, 30, COTP_SHA1, &err);
    cr_expect_eq (err, INVALID_DIGITS, "Expected %d to be equal to %d\n", err, INVALID_DIGITS);
    cr_assert_null (totp);

    free (K_base32);
}


Test(totp_boundary, test_digits_above_max) {
    const char *K = "12345678901234567890";

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_error_t err;
    char *totp = get_totp_at (K_base32, 59, 11, 30, COTP_SHA1, &err);
    cr_expect_eq (err, INVALID_DIGITS, "Expected %d to be equal to %d\n", err, INVALID_DIGITS);
    cr_assert_null (totp);

    free (K_base32);
}


// Context API tests (T2)
Test(ctx_api, test_create_valid) {
    cotp_ctx *ctx = cotp_ctx_create (6, 30, COTP_SHA1);
    cr_assert_not_null (ctx);
    cotp_ctx_free (ctx);
}


Test(ctx_api, test_create_all_algos) {
    cotp_ctx *ctx1 = cotp_ctx_create (6, 30, COTP_SHA1);
    cotp_ctx *ctx2 = cotp_ctx_create (6, 30, COTP_SHA256);
    cotp_ctx *ctx3 = cotp_ctx_create (6, 30, COTP_SHA512);
    cr_assert_not_null (ctx1);
    cr_assert_not_null (ctx2);
    cr_assert_not_null (ctx3);
    cotp_ctx_free (ctx1);
    cotp_ctx_free (ctx2);
    cotp_ctx_free (ctx3);
}


Test(ctx_api, test_create_invalid_digits) {
    cotp_ctx *ctx = cotp_ctx_create (3, 30, COTP_SHA1);
    cr_assert_null (ctx);

    ctx = cotp_ctx_create (11, 30, COTP_SHA1);
    cr_assert_null (ctx);
}


Test(ctx_api, test_create_invalid_period) {
    cotp_ctx *ctx = cotp_ctx_create (6, 0, COTP_SHA1);
    cr_assert_null (ctx);

    ctx = cotp_ctx_create (6, -1, COTP_SHA1);
    cr_assert_null (ctx);

    ctx = cotp_ctx_create (6, 121, COTP_SHA1);
    cr_assert_null (ctx);
}


Test(ctx_api, test_create_invalid_algo) {
    cotp_ctx *ctx = cotp_ctx_create (6, 30, 3);
    cr_assert_null (ctx);

    ctx = cotp_ctx_create (6, 30, -1);
    cr_assert_null (ctx);
}


Test(ctx_api, test_totp_at) {
    const char *K = "12345678901234567890";
    const char *expected_totp = "94287082";

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_ctx *ctx = cotp_ctx_create (8, 30, COTP_SHA1);
    cr_assert_not_null (ctx);

    cotp_error_t err;
    char *totp = cotp_ctx_totp_at (ctx, K_base32, 59, &err);
    cr_expect_eq (err, NO_ERROR, "Expected %d to be equal to %d\n", err, NO_ERROR);
    cr_expect_str_eq (totp, expected_totp, "Expected %s to be equal to %s\n", totp, expected_totp);

    free (totp);
    cotp_ctx_free (ctx);
    free (K_base32);
}


Test(ctx_api, test_null_ctx) {
    cotp_error_t err;
    char *totp = cotp_ctx_totp_at (NULL, "secret", 59, &err);
    cr_expect_eq (err, INVALID_USER_INPUT, "Expected %d to be equal to %d\n", err, INVALID_USER_INPUT);
    cr_assert_null (totp);

    totp = cotp_ctx_totp (NULL, "secret", &err);
    cr_expect_eq (err, INVALID_USER_INPUT, "Expected %d to be equal to %d\n", err, INVALID_USER_INPUT);
    cr_assert_null (totp);
}


Test(ctx_api, test_free_null) {
    cotp_ctx_free (NULL);
}


Test(ctx_api, test_totp_current) {
    // Positive happy-path test for cotp_ctx_totp (current-time variant).
    // We compute the bare and ctx versions back-to-back; the race window of
    // crossing a 30s boundary between the two calls is negligible for a unit test.
    const char *K = "12345678901234567890";

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_ctx *ctx = cotp_ctx_create (6, 30, COTP_SHA1);
    cr_assert_not_null (ctx);

    cotp_error_t err1 = NO_ERROR, err2 = NO_ERROR;
    char *bare    = get_totp     (K_base32, 6, 30, COTP_SHA1, &err1);
    char *via_ctx = cotp_ctx_totp (ctx, K_base32, &err2);

    cr_expect_eq (err1, NO_ERROR);
    cr_expect_eq (err2, NO_ERROR);
    cr_assert_not_null (bare);
    cr_assert_not_null (via_ctx);
    cr_expect_str_eq (bare, via_ctx);
    cr_expect_eq (strlen (via_ctx), 6);

    free (bare);
    free (via_ctx);
    cotp_ctx_free (ctx);
    free (K_base32);
}


Test(ctx_api, test_hotp) {
    // RFC 4226 Appendix D: counter=0 => "755224"
    const char *K = "12345678901234567890";

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_ctx *ctx = cotp_ctx_create (6, 30, COTP_SHA1);
    cr_assert_not_null (ctx);

    cotp_error_t err = NO_ERROR;
    char *hotp = cotp_ctx_hotp (ctx, K_base32, 0, &err);
    cr_expect_eq (err, NO_ERROR);
    cr_expect_str_eq (hotp, "755224");

    free (hotp);
    cotp_ctx_free (ctx);
    free (K_base32);
}


Test(ctx_api, test_hotp_null_ctx) {
    cotp_error_t err = NO_ERROR;
    char *hotp = cotp_ctx_hotp (NULL, "secret", 0, &err);
    cr_expect_null (hotp);
    cr_expect_eq (err, INVALID_USER_INPUT);
}


Test(ctx_api, test_steam_totp_at) {
    const char *secret = "ON2XAZLSMR2XAZLSONSWG4TFOQ======";
    cotp_ctx *ctx = cotp_ctx_create (5, 30, COTP_SHA1);
    cr_assert_not_null (ctx);

    cotp_error_t err = NO_ERROR;
    char *totp = cotp_ctx_steam_totp_at (ctx, secret, 3000030, &err);
    cr_expect_eq (err, NO_ERROR);
    cr_expect_str_eq (totp, "YRGQJ");

    free (totp);
    cotp_ctx_free (ctx);
}


Test(ctx_api, test_steam_totp_null_ctx) {
    cotp_error_t err = NO_ERROR;
    char *totp = cotp_ctx_steam_totp (NULL, "secret", &err);
    cr_expect_null (totp);
    cr_expect_eq (err, INVALID_USER_INPUT);

    err = NO_ERROR;
    totp = cotp_ctx_steam_totp_at (NULL, "secret", 0, &err);
    cr_expect_null (totp);
    cr_expect_eq (err, INVALID_USER_INPUT);
}


#ifdef COTP_ENABLE_VALIDATION
Test(ctx_api, test_validate_totp) {
    const char *K = "12345678901234567890";

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_ctx *ctx = cotp_ctx_create (8, 30, COTP_SHA1);
    cr_assert_not_null (ctx);

    cotp_error_t err = NO_ERROR;
    char *totp = cotp_ctx_totp_at (ctx, K_base32, 59, &err);
    cr_assert_not_null (totp);

    int matched_delta = -999;
    int result = cotp_ctx_validate_totp (ctx, totp, K_base32, 59, 1, &matched_delta, &err);
    cr_expect_eq (result, 1);
    cr_expect_eq (matched_delta, 0);
    cr_expect_eq (err, VALID);

    // Validate at one period later with window=1 must still match at delta=-1
    matched_delta = -999;
    result = cotp_ctx_validate_totp (ctx, totp, K_base32, 89, 1, &matched_delta, &err);
    cr_expect_eq (result, 1);
    cr_expect_eq (matched_delta, -1);

    free (totp);
    cotp_ctx_free (ctx);
    free (K_base32);
}


Test(ctx_api, test_validate_totp_null_ctx) {
    cotp_error_t err = NO_ERROR;
    int matched_delta = 42;
    int result = cotp_ctx_validate_totp (NULL, "12345678", "secret", 59, 1, &matched_delta, &err);
    cr_expect_eq (result, 0);
    cr_expect_eq (err, INVALID_USER_INPUT);
    cr_expect_eq (matched_delta, 0);
}
#endif


// Regression: very large counter must not cause UB in HMAC/truncation pipeline.
Test(hotp_rfc, test_large_counter) {
    const char *K = "12345678901234567890";

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    cotp_error_t err = NO_ERROR;
    char *hotp = get_hotp (K_base32, LONG_MAX, 6, COTP_SHA1, &err);
    cr_expect_eq (err, NO_ERROR, "Expected NO_ERROR for LONG_MAX counter, got %d\n", err);
    cr_assert_not_null (hotp);
    cr_expect_eq (strlen(hotp), 6, "Expected 6-digit OTP, got %zu\n", strlen(hotp));

    free (hotp);
    free (K_base32);
}


// Regression (C1): the counter must be encoded as exactly 8 big-endian bytes,
// independent of sizeof(long) and host endianness. Known answers computed with
// an independent HMAC-SHA1 implementation for the RFC 4226 Appendix D secret.
// Counters representable by 32-bit long run on both ILP32 and LP64; wider
// counters add coverage for truncation and sign/width bugs on LP64.
Test(hotp_rfc, test_counter_big_endian_known_answers) {
    const char *K = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    struct {
        long        counter;
        const char *expected;
    } vectors[] = {
        { 0L,           "755224" },
        { 1L,           "287082" },
        { 2147483647L,  "223505" },
#if LONG_MAX > 2147483647L
        { 4294967295L,  "117190" },
        { 4294967296L,  "999456" },
        { 4294967297L,  "108930" },
        { 12345678901L, "814677" },
        { LONG_MAX,     "181742" },
#endif
    };

    for (size_t i = 0; i < sizeof (vectors) / sizeof (vectors[0]); i++) {
        cotp_error_t err = NO_ERROR;
        char *hotp = get_hotp (K, vectors[i].counter, 6, COTP_SHA1, &err);
        cr_assert_not_null (hotp, "counter=%ld", vectors[i].counter);
        cr_expect_eq (err, NO_ERROR, "counter=%ld", vectors[i].counter);
        cr_expect_str_eq (hotp, vectors[i].expected,
                          "counter=%ld", vectors[i].counter);
        free (hotp);
    }
}


// Regression (H4): negative timestamps are rejected consistently, including
// values whose truncated counter would be 0 (-1 .. -period+1).
Test(totp_boundary, test_negative_timestamp_rejected) {
    const char *K = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const long bad[] = { -1, -29, -30, -31, -1000, LONG_MIN };

    for (size_t i = 0; i < sizeof (bad) / sizeof (bad[0]); i++) {
        cotp_error_t err = NO_ERROR;
        char *totp = get_totp_at (K, bad[i], 6, 30, COTP_SHA1, &err);
        cr_expect_null (totp, "timestamp=%ld", bad[i]);
        cr_expect_eq (err, INVALID_COUNTER, "timestamp=%ld", bad[i]);
    }

    cotp_error_t err = NO_ERROR;
    char *steam = get_steam_totp_at (K, -1, 30, &err);
    cr_expect_null (steam);
    cr_expect_eq (err, INVALID_COUNTER);
}


// Regression: 10-digit OTP must be exactly 10 digits (no negative/sign artefacts).
Test(totp_boundary, test_10_digits_no_sign_artefact) {
    const char *K = "12345678901234567890";

    cotp_error_t cotp_err;
    char *K_base32 = base32_encode ((const uint8_t *)K, strlen(K)+1, &cotp_err);

    // Sweep several timestamps to exercise different bin_code values.
    const long timestamps[] = {1, 31, 61, 1234567890, 2000000000,
#if LONG_MAX > 2147483647L
                               20000000000L,
#endif
    };
    for (size_t i = 0; i < sizeof (timestamps) / sizeof (timestamps[0]); i++) {
        cotp_error_t err = NO_ERROR;
        char *totp = get_totp_at (K_base32, timestamps[i], 10, 30, COTP_SHA1, &err);
        cr_assert_not_null (totp);
        cr_expect_eq (strlen(totp), 10, "Expected 10-digit length, got %zu for ts=%ld\n", strlen(totp), timestamps[i]);
        cr_expect_neq (totp[0], '-', "OTP must not start with '-' (ts=%ld got %s)\n", timestamps[i], totp);
        for (int k = 0; k < 10; k++) {
            cr_expect (totp[k] >= '0' && totp[k] <= '9', "OTP[%d] must be a digit, got '%c' for ts=%ld\n", k, totp[k], timestamps[i]);
        }
        free (totp);
    }
    free (K_base32);
}

Test(otp_fixed_width, full_counter_and_post_2038_timestamp)
{
    const char *secret = "AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQT";
    cotp_error_t err;
    char *code = get_hotp_u64(secret, UINT64_MAX, 6, COTP_SHA1, &err);
    cr_assert_not_null(code);
    cr_expect_str_eq(code, "266461");
    free(code);

    code = get_totp_at64(secret, INT64_C(2200000000), 6, 30, COTP_SHA1, &err);
    cr_assert_not_null(code);
    cr_expect_str_eq(code, "781566");
    free(code);
}

Test(otp_secret, reject_zero_decoded_bytes)
{
    cotp_error_t err;
    char *code = get_totp_at("J", 59, 6, 30, COTP_SHA1, &err);
    cr_expect_null(code);
    cr_expect_eq(err, INVALID_B32_INPUT);
    free(code);

    code = get_steam_totp_at(" J ", 59, 30, &err);
    cr_expect_null(code);
    cr_expect_eq(err, INVALID_B32_INPUT);
    free(code);
}

Test(otp_secret, long_hmac_key)
{
    uint8_t key[8192];
    memset(key, 'a', sizeof(key));
    cotp_error_t err;
    char *secret = cotp_base32_encode_bytes(key, sizeof(key), &err);
    cr_assert_not_null(secret);

    char *code = get_hotp(secret, 0, 6, COTP_SHA512, &err);
    cr_assert_not_null(code);
    cr_expect_str_eq(code, "165993");
    free(code);
    free(secret);
}
