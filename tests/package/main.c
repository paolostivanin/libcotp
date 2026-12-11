#include <stdlib.h>
#include <cotp.h>

#if COTP_VERSION_NUMBER < 40300 || !defined(COTP_ENABLE_VALIDATION)
#error "Expected libcotp 4.3 with validation enabled"
#endif

int main(void)
{
    const char *secret = "AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQT";
    cotp_error_t err;
    char *code = get_totp_at64(secret, INT64_C(2200000000), 6, 30, COTP_SHA1, &err);
    if (!code) return 1;
    int match = validate_totp_in_window64(code, secret, INT64_C(2200000000),
                                         6, 30, COTP_SHA1, 0, NULL, &err);
    free(code);
    return match && err == VALID ? 0 : 1;
}
