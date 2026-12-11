#include <criterion/criterion.h>
#include <string.h>
#include <ctype.h>
#include "../src/cotp.h"

// Round-trip helper: encode raw -> base32, then decode back, compare
static void roundtrip_check(const char* raw)
{
    cotp_error_t err = 0;
    size_t raw_len = strlen(raw) + 1; // keep terminating NUL like other tests
    char* b32 = base32_encode((const uint8_t*)raw, raw_len, &err);
    cr_expect_not_null(b32);
    cr_expect_eq(err, 0);

    uint8_t* decoded = base32_decode(b32, strlen(b32) + 1, &err);
    cr_expect_not_null(decoded);
    cr_expect_eq(err, 0);
    cr_expect_arr_eq(decoded, raw, raw_len);

    free(b32);
    free(decoded);
}

Test(base32_roundtrip, small_corpus)
{
    roundtrip_check("");
    roundtrip_check("a");
    roundtrip_check("ab");
    roundtrip_check("abc");
    roundtrip_check("abcd");
    roundtrip_check("abcde");
    roundtrip_check("abcdef");
    roundtrip_check("abcdefg");
    roundtrip_check("abcdefgh");
}

Test(base32_decoder, accepts_spaces_and_case)
{
    // These variants should decode to the same bytes
    const char* raw = "hello world";
    cotp_error_t err = 0;
    char* b32_norm = base32_encode((const uint8_t*)raw, strlen(raw) + 1, &err);
    cr_expect_eq(err, 0);

    // introduce spaces and lower case
    char messy[256];
    size_t L = strlen(b32_norm);
    size_t j = 0;
    for (size_t i = 0; i < L; ++i) {
        char c = b32_norm[i];
        // insert a space occasionally
        if (i % 4 == 0) messy[j++] = ' ';
        messy[j++] = (char) (i % 2 == 0 ? c : (char)tolower((unsigned char)c));
    }
    messy[j] = '\0';

    uint8_t* d1 = base32_decode(b32_norm, strlen(b32_norm) + 1, &err);
    cr_expect_eq(err, 0);
    uint8_t* d2 = base32_decode(messy, strlen(messy) + 1, &err);
    cr_expect_eq(err, 0);
    cr_expect_str_eq((char*)d1, (char*)d2);

    free(b32_norm);
    free(d1);
    free(d2);
}

Test(base32_roundtrip, bounded_input_and_binary_trailing_zero)
{
    const char slice[] = {'M', 'Y'};
    cotp_error_t err;
    uint8_t *decoded = base32_decode(slice, sizeof(slice), &err);
    cr_assert_not_null(decoded);
    cr_expect_eq(err, NO_ERROR);
    cr_expect_eq(decoded[0], 'f');
    free(decoded);

    const uint8_t binary[] = {'f', 0};
    char *encoded = cotp_base32_encode_bytes(binary, sizeof(binary), &err);
    cr_assert_not_null(encoded);
    cr_expect_str_eq(encoded, "MYAA====");

    size_t len;
    decoded = cotp_base32_decode_bytes(encoded, strlen(encoded), &len, &err);
    cr_assert_not_null(decoded);
    cr_expect_eq(len, sizeof(binary));
    cr_expect_arr_eq(decoded, binary, sizeof(binary));
    free(decoded);
    free(encoded);

    encoded = base32_encode(binary, sizeof(binary), &err);
    cr_assert_not_null(encoded);
    cr_expect_str_eq(encoded, "MY======");
    free(encoded);
}

Test(base32_roundtrip, strict_rejects_noncanonical_final_bits_and_truncated_quanta)
{
    const char *invalid[] = {"MZ", "M", "MZX", "MZXW6Y", "MY ", "MY====="};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
        size_t len = 42;
        cotp_error_t err;
        uint8_t *decoded = cotp_base32_decode_bytes(invalid[i], strlen(invalid[i]), &len, &err);
        cr_expect_null(decoded);
        cr_expect_eq(err, INVALID_B32_INPUT);
        cr_expect_eq(len, 0);
        free(decoded);
    }
}
