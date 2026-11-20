// SMUGameLog.m — перехват собственных сообщений игры (NSLog / printf / puts / fputs / fprintf в stdout/stderr)
// и копирование "интересных" строк (сеть, Gaia, ошибки, TLS) в smu_mock.log с префиксом "GAME:".
// Нужен для диагностики: по этим строкам видно, почему клиент не принимает ответы сервера.
#import <Foundation/Foundation.h>
#import "SMUCommon.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <stdatomic.h>

#define SMU_INTERPOSE2(replacement, replacee)                                                     \
    __attribute__((used)) static struct { const void *rep; const void *old; }                     \
        _smu_interpose2_##replacee __attribute__((section("__DATA,__interpose"))) = {             \
            (const void *)(unsigned long)&replacement, (const void *)(unsigned long)&replacee }

static __thread int tInHook;          // защита от рекурсии (наш лог сам пишет через NSLog)
static atomic_int gCount;             // всего записано строк
#define SMU_MAX_GAME_LINES 8000
#define SMU_UNFILTERED_FIRST 40       // первые N строк пишем без фильтра, чтобы видеть, что игра вообще говорит

static BOOL smu_interesting(const char *s) {
    static const char *keys[] = {
        "gaia", "eve.", "datacenter", "data center", "http", "ssl", "tls", "cert", "curl", "json",
        "error", "fail", "connect", "server", "config", "login", "janus", "hestia", "pandora",
        "socket", "timeout", "offline", "network", "reachab", "purchase", "transaction", "store",
        "portal", "event", "profile", "sync", "download", NULL};
    for (int i = 0; keys[i]; i++) if (strcasestr(s, keys[i])) return YES;
    return NO;
}

static void smu_record(const char *src, const char *msg) {
    if (!msg) return;
    // шум интерфейсного движка (Flash/Scaleform), к сети отношения не имеет
    if (strstr(msg, "call_method()") || strstr(msg, "Charmap") || strstr(msg, "Encoding:") ||
        strstr(msg, "addDisplayObject") || strstr(msg, "no tag loader")) return;
    int n = atomic_fetch_add(&gCount, 1);
    if (n >= SMU_MAX_GAME_LINES) return;
    // Полный режим: пишем всё, что игра говорит (кроме шума выше), чтобы увидеть реакцию на нажатия кнопок.
    (void)smu_interesting;
    char buf[480];
    snprintf(buf, sizeof buf, "%s", msg);
    size_t l = strlen(buf);
    while (l > 0 && (buf[l - 1] == '\n' || buf[l - 1] == '\r')) buf[--l] = 0;
    SMULog(@"GAME(%s): %s", src, buf);
}

// --- NSLog ---
static void smu_NSLog(NSString *format, ...) {
    va_list ap;
    if (tInHook) {
        va_start(ap, format);
        NSLogv(format, ap);
        va_end(ap);
        return;
    }
    tInHook = 1;
    @autoreleasepool {
        va_start(ap, format);
        NSString *s = [[NSString alloc] initWithFormat:format arguments:ap];
        va_end(ap);
        smu_record("NSLog", s.UTF8String);
    }
    va_start(ap, format);
    NSLogv(format, ap);
    va_end(ap);
    tInHook = 0;
}

// --- printf / puts / fputs / fprintf ---
static int smu_printf(const char *fmt, ...) {
    va_list ap;
    int r;
    if (!tInHook) {
        tInHook = 1;
        char buf[1024];
        va_start(ap, fmt);
        vsnprintf(buf, sizeof buf, fmt, ap);
        va_end(ap);
        smu_record("printf", buf);
        va_start(ap, fmt);
        r = vprintf(fmt, ap);
        va_end(ap);
        tInHook = 0;
        return r;
    }
    va_start(ap, fmt);
    r = vprintf(fmt, ap);
    va_end(ap);
    return r;
}

static int smu_puts(const char *s) {
    if (!tInHook) {
        tInHook = 1;
        smu_record("puts", s);
        int r = puts(s);
        tInHook = 0;
        return r;
    }
    return puts(s);
}

static int smu_fputs(const char *s, FILE *f) {
    if (!tInHook && (f == stderr || f == stdout)) {
        tInHook = 1;
        smu_record("fputs", s);
        int r = fputs(s, f);
        tInHook = 0;
        return r;
    }
    return fputs(s, f);
}

static int smu_fprintf(FILE *f, const char *fmt, ...) {
    va_list ap;
    int r;
    if (!tInHook && (f == stderr || f == stdout)) {
        tInHook = 1;
        char buf[1024];
        va_start(ap, fmt);
        vsnprintf(buf, sizeof buf, fmt, ap);
        va_end(ap);
        smu_record("fprintf", buf);
        va_start(ap, fmt);
        r = vfprintf(f, fmt, ap);
        va_end(ap);
        tInHook = 0;
        return r;
    }
    va_start(ap, fmt);
    r = vfprintf(f, fmt, ap);
    va_end(ap);
    return r;
}

SMU_INTERPOSE2(smu_NSLog, NSLog);
SMU_INTERPOSE2(smu_printf, printf);
SMU_INTERPOSE2(smu_puts, puts);
SMU_INTERPOSE2(smu_fputs, fputs);
SMU_INTERPOSE2(smu_fprintf, fprintf);
