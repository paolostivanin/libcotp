#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "cotp.h"

static bool same_field(const char *a, const char *b)
{
    return strcmp(a ? a : "", b ? b : "") == 0;
}

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size) {
    if (size > 4096) return 0;
    char *s = malloc (size + 1);
    if (!s) return 0;
    memcpy (s, data, size);
    s[size] = '\0';

    cotp_otpauth_uri *strict = cotp_otpauth_uri_parse_strict(s, NULL);
    cotp_otpauth_uri_free(strict);

    cotp_error_t err;
    cotp_otpauth_uri *u = cotp_otpauth_uri_parse (s, &err);
    if (u) {
        char *rebuilt = cotp_otpauth_uri_build (u, &err);
        if (rebuilt) {
            cotp_otpauth_uri *u2 = cotp_otpauth_uri_parse (rebuilt, &err);
            if (!u2 || u->type != u2->type || u->algo != u2->algo || u->digits != u2->digits ||
                (u->type == COTP_OTPAUTH_TOTP && u->period != u2->period) ||
                (u->type == COTP_OTPAUTH_HOTP && u->counter != u2->counter) ||
                !same_field(u->secret, u2->secret) || !same_field(u->issuer, u2->issuer) ||
                !same_field(u->account, u2->account)) abort();
            cotp_otpauth_uri_free (u2);
            cotp_secure_memzero(rebuilt, strlen(rebuilt));
            free (rebuilt);
        }
        cotp_otpauth_uri_free (u);
    }

    free (s);
    return 0;
}
