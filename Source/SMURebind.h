// SMURebind.h - minimal fishhook-style symbol rebinding (lazy/non-lazy pointers) for app-bundle images.
#ifndef SMU_REBIND_H
#define SMU_REBIND_H

#ifdef __cplusplus
extern "C" {
#endif

struct smu_rebinding {
    const char *name;        // C symbol name WITHOUT the leading underscore, e.g. "getaddrinfo"
    void       *replacement;
};

/// Rebinds the given symbols in the main executable and in every image that lives inside
/// the .app bundle (including images loaded later). System libraries are left untouched.
void smu_rebind_symbols(const struct smu_rebinding *list, int count);

#ifdef __cplusplus
}
#endif
#endif
