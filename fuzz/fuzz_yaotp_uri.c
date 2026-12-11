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

    char *import_pin;
    cotp_yaotp_uri *imported = cotp_yaotp_uri_import(s, &import_pin, NULL);
    cotp_yaotp_uri_free(imported);
    if (import_pin) cotp_secure_memzero(import_pin, strlen(import_pin));
    free(import_pin);

    cotp_error_t err;
    cotp_yaotp_uri *u = cotp_yaotp_uri_parse (s, &err);
    if (u) {
        char *rebuilt = cotp_yaotp_uri_build (u, &err);
        if (rebuilt) {
            cotp_yaotp_uri *u2 = cotp_yaotp_uri_parse (rebuilt, &err);
            if (!u2 || u->pin_length != u2->pin_length ||
                !same_field(u->track_id, u2->track_id) || !same_field(u->uid, u2->uid) ||
                !same_field(u->secret, u2->secret) || !same_field(u->issuer, u2->issuer) ||
                !same_field(u->account, u2->account)) abort();
            cotp_yaotp_uri_free (u2);
            cotp_secure_memzero(rebuilt, strlen(rebuilt));
            free (rebuilt);
        }
        // Exercise the generator boundary with the parsed secret.
        if (u->pin_length >= COTP_YAOTP_MIN_PIN_LENGTH &&
            u->pin_length <= COTP_YAOTP_MAX_PIN_LENGTH) {
            char pin[COTP_YAOTP_MAX_PIN_LENGTH + 1];
            for (int i = 0; i < u->pin_length; i++) pin[i] = '0';
            pin[u->pin_length] = '\0';
            char *code = get_yaotp_at (u->secret, pin, 1581064020L, &err);
            free (code);
        }
        cotp_yaotp_uri_free (u);
    }

    // Also drive the generator with the raw input as a candidate secret.
    char *code = get_yaotp_at (s, "0000", 1581064020L, &err);
    free (code);

    free (s);
    return 0;
}
