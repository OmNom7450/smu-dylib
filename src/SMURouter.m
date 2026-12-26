#import "SMURouter.h"
#import "SMUCommon.h"
#import "SMUProfile.h"
#import "SMUGameData.h"

@implementation SMUResponse
@end

static SMUResponse *SMUJSONResponse(id obj);  // определена ниже

// ---- Запись места падения игры ----
// Обработчик SIGSEGV/SIGBUS/SIGILL/SIGABRT пишет в Documents/smu_crash.txt адреса (за вычетом слайда основного образа, т.е. как в
// дизассемблере 0x1xxxxxxxx) и копирует их в smu_mock.log при следующем запуске. Так причина вылета видна без отчёта .ips.
#import <signal.h>
#import <sys/stat.h>
#import <stdarg.h>
#import <dlfcn.h>
#import <unistd.h>
#import <fcntl.h>
#import <execinfo.h>
#import <sys/ucontext.h>
#import <mach-o/dyld.h>
static int gCrashFd = -1;
static void SMUCrashHandler(int sig, siginfo_t *info, void *uctx) {
    char b[1024]; int n = 0;
    intptr_t sl = _dyld_get_image_vmaddr_slide(0);
    void *bt[24]; int cnt = backtrace(bt, 24);
    n = snprintf(b, sizeof b, "CRASH sig=%d addr=0x%lx slide=0x%lx frames=%d\n", sig, (unsigned long)info->si_addr, (unsigned long)sl, cnt);
    if (gCrashFd >= 0) write(gCrashFd, b, n);
    for (int i = 0; i < cnt; i++) {
        n = snprintf(b, sizeof b, "  #%d 0x%lx (static 0x%lx)\n", i, (unsigned long)bt[i], (unsigned long)((intptr_t)bt[i] - sl));
        if (gCrashFd >= 0) write(gCrashFd, b, n);
    }
    /* r121: ищем в стеке упавшего потока строку "load object mesh ..." (буфер sprintf в кадре CObject-загрузчика) */
    if (uctx) {
        ucontext_t *uc = (ucontext_t *)uctx;
        const char *p0 = (const char *)(uintptr_t)uc->uc_mcontext->__ss.__sp;
        int found = 0;
        for (size_t off = 0; off < 0x2000 && found < 3; off++) {
            const char *q = p0 + off;
            if (q[0] == 'l' && memcmp(q, "load object mesh", 16) == 0) {
                char o[300]; int m = snprintf(o, sizeof o, "MESH(stack+0x%zx): %.200s", off, q);
                if (m > 0 && gCrashFd >= 0) { write(gCrashFd, o, m); write(gCrashFd, "\n", 1); }
                found++;
            }
        }
        if (!found && gCrashFd >= 0) { const char *nf = "MESH: not found in stack\n"; write(gCrashFd, nf, strlen(nf)); }
    }
    if (gCrashFd >= 0) fsync(gCrashFd);
    signal(sig, SIG_DFL); raise(sig);
}
static NSUncaughtExceptionHandler *gSMUPrevExcHandler = NULL;
// Необработанное NSException: пишем имя, причину и адреса возврата (минус слайд) в smu_crash.txt — по ним видно, что именно бросило исключение.
static void SMUExceptionHandler(NSException *e) {
    @try {
        NSMutableString *t = [NSMutableString stringWithFormat:@"EXCEPTION %@: %@\n", e.name, e.reason];
        intptr_t sl = _dyld_get_image_vmaddr_slide(0);
        for (NSNumber *a in e.callStackReturnAddresses) [t appendFormat:@"  ret 0x%lx (static 0x%lx)\n", (unsigned long)a.unsignedLongLongValue, (unsigned long)((intptr_t)a.unsignedLongLongValue - sl)];
        NSData *d = [t dataUsingEncoding:NSUTF8StringEncoding];
        if (gCrashFd >= 0) { write(gCrashFd, d.bytes, d.length); fsync(gCrashFd); }
    } @catch (...) {}
    if (gSMUPrevExcHandler) gSMUPrevExcHandler(e);
}
// C++ terminate (игра бросает C++-исключение, которое никто не ловит -> abort): пишем тип исключения в smu_crash.txt.
static void (*gSMUPrevTerminate)(void) = NULL;
static void SMUTerminateHandler(void) {
    void *(*cur)(void) = (void *(*)(void))dlsym(RTLD_DEFAULT, "__cxa_current_exception_type");
    void *ti = cur ? cur() : NULL;
    const char *nm = ti ? *(const char **)((char *)ti + 8) : "(нет активного C++ исключения)";
    char b[300]; int n = snprintf(b, sizeof b, "TERMINATE: C++ exception type=%s\n", nm);
    if (gCrashFd >= 0) { write(gCrashFd, b, n); fsync(gCrashFd); }
    if (gSMUPrevTerminate) gSMUPrevTerminate(); else abort();
}
static NSString *SMUCrashPath(void) {
    NSString *d = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    return [d stringByAppendingPathComponent:@"smu_crash.txt"];
}
__attribute__((constructor)) static void SMUInstallCrashHandler(void) {
    @autoreleasepool {
        gCrashFd = open(SMUCrashPath().fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND, 0644);
    }
    struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_sigaction = SMUCrashHandler; sa.sa_flags = SA_SIGINFO; sigemptyset(&sa.sa_mask);
    { void *(*sett)(void (*)(void)) = (void *(*)(void (*)(void)))dlsym(RTLD_DEFAULT, "_ZSt13set_terminatePFvvE"); if (sett) gSMUPrevTerminate = (void (*)(void))sett(SMUTerminateHandler); }
    gSMUPrevExcHandler = NSGetUncaughtExceptionHandler(); NSSetUncaughtExceptionHandler(&SMUExceptionHandler);
    int sigs[] = {SIGSEGV, SIGBUS, SIGILL, SIGABRT, SIGTRAP};
    for (size_t i = 0; i < sizeof sigs / sizeof sigs[0]; i++) sigaction(sigs[i], &sa, NULL);
}
// Переносит запись о падении предыдущего запуска в основной лог.
static void SMUReportPreviousCrash(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *t = [NSString stringWithContentsOfFile:SMUCrashPath() encoding:NSUTF8StringEncoding error:nil];
        if (t.length) {
            SMULog(@"=== ПАДЕНИЕ В ПРОШЛОМ ЗАПУСКЕ ===\n%@", t);
            ftruncate(gCrashFd, 0);
        }
    });
}


static NSString *SMUContentTypeForFile(NSString *file) {
    NSString *ext = file.pathExtension.lowercaseString;
    if ([ext isEqualToString:@"json"]) return @"application/json; charset=utf-8";
    if ([ext isEqualToString:@"txt"])  return @"text/plain; charset=utf-8";
    return @"application/octet-stream";
}

static NSArray<NSString *> *SMUKnownFiles(void) {
    return @[@"start.json", @"special_missions.json", @"shop_catalog.json", @"events.json",
             @"levels_2099_1.dat", @"levels_2099_2.dat", @"levels_2099_3.dat", @"levels_symbiote.dat",
             @"strings_2099.dat", @"strings_symbiote.dat"];
}

// JSON-файлы маленькие — кэшируем. .dat (по 6 МБ) читаем через mmap.
static NSData *SMULoadResource(NSString *file) {
    static NSMutableDictionary *cache;
    static dispatch_once_t once;
    static dispatch_queue_t q;
    dispatch_once(&once, ^{
        cache = [NSMutableDictionary dictionary];
        q = dispatch_queue_create("smu.router.cache", DISPATCH_QUEUE_SERIAL);
    });
    __block NSData *d = nil;
    dispatch_sync(q, ^{
        d = cache[file];
        if (d) return;
        NSString *p = SMUResourcePath(file);
        if (!p) return;
        d = [NSData dataWithContentsOfFile:p options:NSDataReadingMappedIfSafe error:nil];
        if (d) cache[file] = d;
    });
    return d;
}

static SMUResponse *SMUMakeResponse(NSInteger status, NSString *ct, NSData *body) {
    SMUResponse *r = [SMUResponse new];
    r.status = status;
    r.contentType = ct;
    r.body = body ?: [NSData data];
    return r;
}

static SMUResponse *SMUFileResponse(NSString *file) {
    // start.json отдаём с актуальным балансом игрока (после покупок), а не с исходным.
    if ([file isEqualToString:@"start.json"] && SMULoadResource(file)) {
        return SMUJSONResponse([[SMUProfile shared] startDocumentConsumingMail:YES]);
    }
    NSData *d = SMULoadResource(file);
    if (!d) {
        SMULog(@"resource missing in bundle: %@", file);
        return nil;
    }
    return SMUMakeResponse(200, SMUContentTypeForFile(file), d);
}

static SMUResponse *SMUJSONResponse(id obj) {
    NSData *d = [NSJSONSerialization dataWithJSONObject:obj options:0 error:nil];
    return SMUMakeResponse(200, @"application/json; charset=utf-8", d);
}


// ---- Шифрование портала (найдено в бинарнике) ----
// Запрос:  params = base64( TEA(ключ A, 32 раунда, блоки по 8 байт, ECB, добивка нулями) ) от JSON + "\n".
// Ответ (предположение, по декодеру 0x1001bd53c): base64( XXTEA(ключ B) ), нулевая добивка до кратности 4.
static const uint32_t kSMUKeyA[4] = {2524, 9534, 4591, 7218};
static const uint32_t kSMUKeyB[4] = {1765, 0, 0, 1765};

static NSData *SMUTEADecrypt(NSData *in) {
    NSMutableData *out = [NSMutableData dataWithLength:in.length - in.length % 8];
    const uint32_t *src = in.bytes; uint32_t *dst = out.mutableBytes;
    for (NSUInteger i = 0; i + 1 < in.length / 4; i += 2) {
        uint32_t v0 = src[i], v1 = src[i + 1], sum = 0x9e3779b9u * 32;
        for (int r = 0; r < 32; r++) {
            v1 -= (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + kSMUKeyA[(sum >> 11) & 3]);
            sum -= 0x9e3779b9u;
            v0 -= (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + kSMUKeyA[sum & 3]);
        }
        dst[i] = v0; dst[i + 1] = v1;
    }
    return out;
}

static NSData *SMUTEAEncrypt(NSData *in) {
    NSUInteger n = (in.length + 7) / 8 * 8;
    NSMutableData *buf = [NSMutableData dataWithLength:n];
    [buf replaceBytesInRange:NSMakeRange(0, in.length) withBytes:in.bytes];
    uint32_t *d = buf.mutableBytes;
    for (NSUInteger i = 0; i + 1 < n / 4; i += 2) {
        uint32_t v0 = d[i], v1 = d[i + 1], sum = 0;
        for (int r = 0; r < 32; r++) {
            v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + kSMUKeyA[sum & 3]);
            sum += 0x9e3779b9u;
            v1 += (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + kSMUKeyA[(sum >> 11) & 3]);
        }
        d[i] = v0; d[i + 1] = v1;
    }
    return buf;
}

static NSData *SMUXXTEAEncrypt(NSData *in) {
    NSUInteger bytes = MAX((in.length + 3) / 4 * 4, (NSUInteger)8);
    NSMutableData *buf = [NSMutableData dataWithLength:bytes];
    [buf replaceBytesInRange:NSMakeRange(0, in.length) withBytes:in.bytes];
    uint32_t *v = buf.mutableBytes; uint32_t n = (uint32_t)(bytes / 4);
    uint32_t rounds = 6 + 52 / n, sum = 0, z = v[n - 1], y, e;
    while (rounds-- > 0) {
        sum += 0x9e3779b9u; e = (sum >> 2) & 3;
        for (uint32_t p = 0; p < n; p++) {
            y = v[(p + 1) % n];
            v[p] += (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((sum ^ y) + (kSMUKeyB[(p & 3) ^ e] ^ z));
            z = v[p];
        }
    }
    return buf;
}

// Расшифровывает params из тела запроса (encrypt=&params=<urlencoded base64>) в словарь; nil, если не вышло.
static NSDictionary *SMUDecodePortalBody(NSData *body, NSString *query) {
    NSString *all = [NSString stringWithFormat:@"%@&%@", query ?: @"",
                     body ? ([[NSString alloc] initWithData:body encoding:NSUTF8StringEncoding] ?: @"") : @""];
    for (NSString *kv in [all componentsSeparatedByString:@"&"]) {
        if (![kv hasPrefix:@"params="]) continue;
        NSString *v = [[kv substringFromIndex:7] stringByReplacingOccurrencesOfString:@"+" withString:@"%2B"];
        v = v.stringByRemovingPercentEncoding;
        NSData *raw = [[NSData alloc] initWithBase64EncodedString:v options:NSDataBase64DecodingIgnoreUnknownCharacters];
        if (!raw.length) return nil;
        NSData *pt = SMUTEADecrypt(raw);
        NSString *str = [[NSString alloc] initWithData:pt encoding:NSUTF8StringEncoding];
        str = [str stringByTrimmingCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@"\0\n "]];
        SMULog(@"   portal request plaintext: %@", str);
        NSData *j = [str dataUsingEncoding:NSUTF8StringEncoding];
        id o = j ? [NSJSONSerialization JSONObjectWithData:j options:0 error:nil] : nil;
        return [o isKindOfClass:[NSDictionary class]] ? o : nil;
    }
    return nil;
}

// Ответ портала: режим portal_resp_mode в smu_mock.json (0 — обычный JSON [по умолчанию: в запросе "encrypt=" пустой, обработчик разбирает тело ответа как JSON], 1 — base64(XXTEA B),
// 2 — base64(TEA A)).
static SMUResponse *SMUPortalResponseRaw(id obj);

// ---- Проверка апгрейда ранга на стороне сервера (догадка: ранг 1 + 100 карт + 150 пузырьков -> ранг 2) ----
// Состояние берём из последнего Backup.php: Inventory.Costumes["id"]="id:карты:ранг:время:множитель,...", Profile.Coins.
static NSMutableDictionary *gSMUBackup = nil;
static NSString *SMUBackupPath(void) {
    NSString *d = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    return [d stringByAppendingPathComponent:@"smu_backup.json"];
}
// Backup.php игра присылает не при каждом запуске, поэтому копию храним на диске и поднимаем при необходимости.
static void SMUSaveBackup(void) {
    if (!gSMUBackup) return;
    NSData *d = [NSJSONSerialization dataWithJSONObject:gSMUBackup options:0 error:nil];
    if (d) [d writeToFile:SMUBackupPath() atomically:YES];
}
static void SMULoadBackupIfNeeded(void) {
    if (gSMUBackup) return;
    NSData *d = [NSData dataWithContentsOfFile:SMUBackupPath()];
    if (!d) return;
    id o = [NSJSONSerialization JSONObjectWithData:d options:NSJSONReadingMutableContainers error:nil];
    if ([o isKindOfClass:[NSMutableDictionary class]]) { gSMUBackup = o; SMULog(@"   -> Backup поднят с диска: coins=%@", gSMUBackup[@"Profile"][@"Coins"]);
        id bc = gSMUBackup[@"Inventory"][@"Costumes"];
        if ([bc isKindOfClass:[NSDictionary class]]) { NSMutableDictionary *m2 = [bc mutableCopy]; BOOL ch = NO;
            for (NSString *kk in bc) if ([kk hasPrefix:@"Piece_"]) { [m2 removeObjectForKey:kk]; ch = YES; }
            if (ch) { gSMUBackup[@"Inventory"][@"Costumes"] = m2; SMULog(@"   -> Backup: удалены ошибочные Piece_* из Costumes"); } } }
}
// Оригинальная таблица Ranks из GameData.json: индекс 0 — обычные (_C), индекс 1 — необычные (_UC).
// Duplicates[r] / DuplicatesSoft[r] — карты / пузырьки для повышения с ранга r на r+1 (-1 — дальше нельзя), RankPower[r-1] — множитель
// на ранге r, StaminaAmount[r-1] — выносливость, VialExtraDuplicate — пузырьков за лишнюю карту на максимальном ранге.
static NSDictionary *SMURanksTable(NSInteger idx) {
    static NSArray *t = nil;
    if (!t) t = [NSJSONSerialization JSONObjectWithData:[kSMURanksJSON dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
    if (idx < 0 || idx >= (NSInteger)t.count) idx = 0;
    return t[idx];
}
// Редкость по суффиксу id: _C — 1 (Ranks[0]), _UC — 2 (Ranks[1]), _R1.._R5 — 3..7 (Ranks[2..6]).
static NSInteger SMURarityIndex(NSString *sid) {
    if ([sid hasSuffix:@"_UC"]) return 1;
    NSRange r = [sid rangeOfString:@"_R" options:NSBackwardsSearch];
    if (r.location != NSNotFound && sid.length - r.location == 3) { unichar c = [sid characterAtIndex:r.location + 2]; if (c >= '1' && c <= '5') return 1 + (c - '0'); }
    return 0;
}
// Правило повышения костюма sid с ранга rank: {cards, coins, power (новый множитель), dpower (прирост)}; nil — максимальный ранг.
static NSDictionary *SMURankRuleFor(NSString *sid, NSInteger rank) {
    NSDictionary *t = SMURanksTable(SMURarityIndex(sid));
    if (rank < 1 || rank >= (NSInteger)[t[@"Duplicates"] count]) return nil;
    NSInteger c = [t[@"Duplicates"][rank] integerValue], m = [t[@"DuplicatesSoft"][rank] integerValue];
    if (c < 0) return nil;
    double np = [t[@"RankPower"][rank] doubleValue], op = [t[@"RankPower"][rank - 1] doubleValue];
    return @{@"cards": @(c), @"coins": @(m), @"power": @(np), @"dpower": @(np - op)};
}

// ---- Применение апгрейда прямо в памяти игры ----
// Из разбора бинарника: обработчик кнопки «Повышение рейтинга» (0x10055f244) берёт выбранный костюм как
// *( *(menu+0x528) + 0x10 ), где menu = глобальная переменная 0x101bae630. В объекте костюма: +0x10 — карты (int),
// +0x18 — ранг (int, сеттер 0x100792050), +0x28 — множитель (float, сеттер 0x100792068). Ветка туториала в том же обработчике
// сама ставит ранг 2 и множитель 3.0, т.е. игра меняет эти поля именно так. Адреса считаются от слайда основного образа.
#import <mach/mach.h>
#import <malloc/malloc.h>
#import <mach-o/dyld.h>
static BOOL SMURead(uintptr_t addr, void *buf, size_t len) {
    vm_size_t got = 0;
    return vm_read_overwrite(mach_task_self(), (vm_address_t)addr, len, (vm_address_t)buf, &got) == KERN_SUCCESS && got == len;
}

// ---- Поиск значений в памяти игры (для баланса пузырьков и командной силы) ----
// Файл Documents/smu_scan.txt: строки "int 17288" или "float 11.0". При следующем запросе портала dylib ищет значение в
// записываемой памяти процесса, пишет в лог число совпадений и адреса (после первого поиска следующие сужают набор:
// измени значение в игре, напиши новое число в файл — останутся адреса, где значение изменилось). Файл после разбора
// переименовывается в smu_scan.done.
static NSMutableArray<NSNumber *> *gScanCand = nil;
static BOOL gScanIsFloat = NO;
static BOOL gScanAutoDone = NO;
static uintptr_t gCoinAddr = 0, gPowerAddr = 0;
static int32_t gCoinExpected = 0;   // значение, которое было по адресу баланса при фиксации   // адреса, зафиксированные поиском (kind coins/power)
static void SMUScanIfRequested(BOOL autoMode) {
    NSString *dir = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *fp = [dir stringByAppendingPathComponent:@"smu_scan.txt"];
    BOOL autoCoins = NO;
    NSString *txt = [NSString stringWithContentsOfFile:fp encoding:NSUTF8StringEncoding error:nil];
    if (txt) {
        [[NSFileManager defaultManager] removeItemAtPath:[dir stringByAppendingPathComponent:@"smu_scan.done"] error:nil];
        [[NSFileManager defaultManager] moveItemAtPath:fp toPath:[dir stringByAppendingPathComponent:@"smu_scan.done"] error:nil];
    } else if (NO && autoMode && !gScanAutoDone) {   // автопоиск по числу отключён: ложно находил запись со значением 17
        // Автоматический поиск при первом апгрейде: баланс пузырьков с экрана (17288) — переопределяется ключом "scan_coins".
        gScanAutoDone = YES;
        id sc = SMUConfig()[@"scan_coins"];
        long cv = [sc isKindOfClass:[NSNumber class]] ? (long)[sc integerValue] : 17288L;
        NSString *saved = [NSString stringWithContentsOfFile:[dir stringByAppendingPathComponent:@"smu_coins.txt"] encoding:NSUTF8StringEncoding error:nil];
        if (saved.integerValue > 0) cv = (long)saved.integerValue;   // последний известный баланс после наших списаний
        txt = [NSString stringWithFormat:@"coins %ld", cv];
        autoCoins = YES;
    } else return;
    NSArray *w = [[txt stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    if (w.count < 2) { SMULog(@"   -> scan: неверный формат файла (нужно: int N или float F)"); return; }
    NSString *kind = [w[0] lowercaseString];
    BOOL isF = [kind isEqualToString:@"float"] || [kind isEqualToString:@"power"];
    int32_t iv = (int32_t)[w[1] integerValue]; float fv = [w[1] floatValue];
    uint32_t bits; if (isF) memcpy(&bits, &fv, 4); else memcpy(&bits, &iv, 4);
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    NSMutableArray *hits = [NSMutableArray array];
    if (gScanCand && gScanIsFloat == isF) {
        for (NSNumber *n in gScanCand) { uint32_t v = 0; if (SMURead((uintptr_t)n.unsignedLongLongValue, &v, 4) && v == bits) [hits addObject:n]; }
        SMULog(@"   -> scan %@ %@: из %lu адресов осталось %lu", w[0], w[1], (unsigned long)gScanCand.count, (unsigned long)hits.count);
    } else {
        vm_address_t addr = 0;
        while (hits.count < 200000) {
            vm_size_t size = 0; vm_region_basic_info_data_64_t info; mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t obj;
            if (vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &cnt, &obj) != KERN_SUCCESS) break;
            if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE) && size < (512u << 20)) {
                const uint8_t *base = (const uint8_t *)addr; size_t chunk = 1 << 20;
                uint8_t *buf = malloc(chunk);
                for (size_t off = 0; off < size; off += chunk) {
                    size_t n = MIN(chunk, size - off); vm_size_t got = 0;
                    if (vm_read_overwrite(mach_task_self(), (vm_address_t)(base + off), n, (vm_address_t)buf, &got) != KERN_SUCCESS) continue;
                    for (size_t i = 0; i + 4 <= got; i += 4) { if (*(uint32_t *)(buf + i) == bits) [hits addObject:@((unsigned long long)((uintptr_t)base + off + i))]; }
                }
                free(buf);
            }
            addr += size;
        }
        SMULog(@"   -> scan %@ %@: найдено %lu адресов", w[0], w[1], (unsigned long)hits.count);
    }
    gScanCand = hits; gScanIsFloat = isF;
    if (autoCoins && hits.count > 1) {
        // В двух запусках подряд баланс лежал в записи с одинаковым окружением: [.., 1, -1902721984, 1, БАЛАНС, ..].
        NSMutableArray *sig = [NSMutableArray array];
        for (NSNumber *n in hits) {
            int32_t nb[4] = {0};
            if (SMURead((uintptr_t)n.unsignedLongLongValue - 12, nb, 12) && nb[0] == 1 && nb[1] == -1902721984 && nb[2] == 1) [sig addObject:n];
        }
        SMULog(@"   -> scan: по сигнатуре записи подходит %lu из %lu", (unsigned long)sig.count, (unsigned long)hits.count);
        if (sig.count == 1) hits = sig;
    }
    if (hits.count == 1 && ([kind isEqualToString:@"coins"] || [kind isEqualToString:@"power"])) {
        uintptr_t a = (uintptr_t)[hits[0] unsignedLongLongValue];
        if ([kind isEqualToString:@"coins"]) { gCoinAddr = a; gCoinExpected = iv; } else gPowerAddr = a;
        SMULog(@"   -> scan: адрес %@ зафиксирован: 0x%lx (образ%+ld)", kind, (unsigned long)a, (long)(a - (uintptr_t)slide));
    }
    NSUInteger lim = MIN((NSUInteger)80, hits.count);
    for (NSUInteger i = 0; i < lim; i++) {
        uintptr_t a = (uintptr_t)[hits[i] unsignedLongLongValue];
        int32_t nb[10] = {0}; SMURead(a - 16, nb, 40);
        SMULog(@"      0x%lx (образ%+ld) соседи[-4..+5]: %d %d %d %d | %d | %d %d %d %d %d", (unsigned long)a, (long)(a - (uintptr_t)slide),
               nb[0], nb[1], nb[2], nb[3], nb[4], nb[5], nb[6], nb[7], nb[8], nb[9]);
    }
}

// ---- Поиск баланса по структуре профиля игрока ----
// Из разбора парсера профиля (0x100383xxx, массив/объект "inventory"): cash, coins, keys и lootbox_1..3 лежат в объекте профиля подряд
// обычными int: ... [cash][coins +0x100][keys +0x104][lootbox_1][lootbox_2][lootbox_3] ... (сеттеры 0x1003862a8/0x10038635c/0x100386408).
// Из последнего Backup.php берём Cash, Coins, Keys и ищем в памяти последовательность [Cash, Coins, Keys, 0, 0, 0].
static uintptr_t SMUFindCoinsByProfileLayout(int32_t cash, int32_t coins, int32_t keys, int *count) {
    NSMutableArray *hits = [NSMutableArray array], *loose = [NSMutableArray array];
    vm_address_t addr = 0;
    while (hits.count < 50 && loose.count < 50) {
        vm_size_t size = 0; vm_region_basic_info_data_64_t info; mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t obj;
        if (vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &cnt, &obj) != KERN_SUCCESS) break;
        if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE) && size < (512u << 20)) {
            size_t chunk = 1 << 20; uint8_t *buf = malloc(chunk + 32);
            for (size_t off = 0; off < size; off += chunk) {
                size_t n = MIN(chunk + 32, (size_t)size - off); vm_size_t got = 0;
                if (vm_read_overwrite(mach_task_self(), addr + off, n, (vm_address_t)buf, &got) != KERN_SUCCESS) continue;
                for (size_t i = 0; i + 24 <= got && i < chunk; i += 4) {
                    const int32_t *w = (const int32_t *)(buf + i);
                    if (w[0] == cash && w[1] == coins && w[2] == keys && w[3] == 0 && w[4] == 0 && w[5] == 0)
                        [hits addObject:@((unsigned long long)(addr + off + i + 4))];
                    // Запасное условие: Backup.php приходит редко, и реальный баланс уже мог измениться. Тогда ищем по Cash, Keys, нулям лутбоксов
                    // и семи разумным float силы перед ними (base+0xd8..0xf4 = адрес Cash - 0x24).
                    else if (i >= 36 && w[0] == cash && w[2] == keys && w[3] == 0 && w[4] == 0 && w[5] == 0 && w[1] >= 0 && w[1] < 100000000) {
                        const float *pf = (const float *)(buf + i - 36); BOOL ok = YES, pos = NO;
                        for (int k = 0; k < 7; k++) { if (!(pf[k] >= 0 && pf[k] < 100000)) ok = NO; if (pf[k] > 0) pos = YES; }
                        if (ok && pos) [loose addObject:@((unsigned long long)(addr + off + i + 4))];
                    }
                }
            }
            free(buf);
        }
        addr += size;
    }
    if (hits.count == 0 && loose.count == 1) { SMULog(@"   -> профиль найден по запасному условию (баланс отличается от Backup)"); hits = loose; }
    else if (hits.count == 0) SMULog(@"   -> запасное условие: найдено %lu кандидатов", (unsigned long)loose.count);
    if (count) *count = (int)hits.count;
    return hits.count == 1 ? (uintptr_t)[hits[0] unsignedLongLongValue] : 0;
}
// Поиск профиля без Backup.php (в этом запуске он мог не прийти): [7 float силы][Cash][Coins][Keys][0][0][0].
// Силы — неотрицательные кратные 0.5, хотя бы одна > 0; баланс 0..1e8. Если кандидат один (или несколько — берём первый и пишем в лог), возвращаем адрес Coins.
static uintptr_t SMUFindProfileHeuristic(int *count) {
    NSMutableArray *hits = [NSMutableArray array];
    vm_address_t addr = 0;
    while (hits.count < 2000) {
        vm_size_t size = 0; vm_region_basic_info_data_64_t info; mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t obj;
        if (vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &cnt, &obj) != KERN_SUCCESS) break;
        if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE) && size < (512u << 20)) {
            size_t chunk = 1 << 20; uint8_t *buf = malloc(chunk + 64);
            for (size_t off = 0; off < size; off += chunk) {
                size_t n = MIN(chunk + 64, (size_t)size - off); vm_size_t got = 0;
                if (vm_read_overwrite(mach_task_self(), addr + off, n, (vm_address_t)buf, &got) != KERN_SUCCESS) continue;
                for (size_t i = 36; i + 24 <= got && i < chunk + 36; i += 4) {
                    const int32_t *w = (const int32_t *)(buf + i);
                    if (!(w[1] > 0 && w[3] == 0 && w[4] == 0 && w[5] == 0 && w[0] >= 0 && w[0] < 1000000 && w[1] >= 0 && w[1] < 100000000 && w[2] >= 0 && w[2] < 10000)) continue;
                    const float *pf = (const float *)(buf + i - 36); BOOL ok = YES, pos = NO;
                    for (int k = 0; k < 7; k++) {
                        float v = pf[k];
                        if (!(v >= 0 && v < 100000) || v * 2 != floorf(v * 2)) { ok = NO; break; }
                        if (v > 0) pos = YES;
                    }
                    if (ok && pos) [hits addObject:@((unsigned long long)(addr + off + i + 4))];
                }
            }
            free(buf);
        }
        addr += size;
    }
    // Отбор. В рабочей памяти много «похожих» структур, поэтому первый попавшийся адрес брать нельзя. Признаки настоящего профиля:
    // Coins > 0; в начале объекта (адрес баланса - 0x100) указатель на таблицу виртуальных методов внутри образа игры; Cash/Keys
    // как в последней копии Backup.php; баланс близок к известному. Каждый кандидат пишется в лог — по нему видно, что нашлось.
    NSDictionary *rp = [gSMUBackup[@"Profile"] isKindOfClass:[NSDictionary class]] ? gSMUBackup[@"Profile"] : nil;
    intptr_t sl = _dyld_get_image_vmaddr_slide(0);
    uintptr_t lo = (uintptr_t)(0x100000000LL + sl), hi = (uintptr_t)(0x102000000LL + sl);
    int32_t ref = rp ? (int32_t)[rp[@"Coins"] integerValue] : -1;
    NSMutableArray *vt = [NSMutableArray array], *plain = [NSMutableArray array];
    int shown = 0;
    for (NSNumber *h in hits) {
        uintptr_t ca = (uintptr_t)h.unsignedLongLongValue; int32_t w[3] = {0}; uintptr_t v0 = 0;
        if (!SMURead(ca - 4, w, 12)) continue; // w[0]=Cash, w[1]=Coins, w[2]=Keys
        SMURead(ca - 0x100, &v0, 8);
        BOOL hasVt = v0 >= lo && v0 < hi, bkOK = !rp || (w[0] == (int32_t)[rp[@"Cash"] integerValue] && w[2] == (int32_t)[rp[@"Keys"] integerValue]);
        if (shown++ < 15) SMULog(@"      кандидат 0x%lx: cash=%d coins=%d keys=%d vtable=%@ backup=%@", (unsigned long)ca, w[0], w[1], w[2], hasVt ? @"да" : @"нет", bkOK ? @"совпадает" : @"нет");
        if (w[1] <= 0) continue;
        if (hasVt) [vt addObject:h]; else if (bkOK) [plain addObject:h];
    }
    NSArray *good = vt.count ? vt : plain;
    SMULog(@"      кандидатов профиля: всего %lu, с vtable %lu, по Backup %lu", (unsigned long)hits.count, (unsigned long)vt.count, (unsigned long)plain.count);
    if (count) *count = (int)good.count;
    if (!good.count) return 0;
    if (good.count == 1) return (uintptr_t)[good[0] unsignedLongLongValue];
    if (ref < 0) return 0;
    uintptr_t best = 0; long bd = LONG_MAX;
    for (NSNumber *h in good) { int32_t c = 0; SMURead((uintptr_t)h.unsignedLongLongValue, &c, 4); long d = labs((long)c - ref); if (d < bd) { bd = d; best = (uintptr_t)h.unsignedLongLongValue; } }
    if (bd > MAX(5000, ref / 2)) { SMULog(@"      лучший кандидат слишком далёк от Backup (разница %ld) — не использую", bd); return 0; }
    return best;
}
static int gPowerSlot = -1; // слот Common среди 7 float силы; запоминаем между запусками
static void SMUSavePowerSlot(int slot) {
    if (slot < 0 || slot == gPowerSlot) return;
    gPowerSlot = slot; [[NSUserDefaults standardUserDefaults] setInteger:slot forKey:@"smu_power_slot"];
}
static int SMULoadPowerSlot(void) {
    if (gPowerSlot < 0 && [[NSUserDefaults standardUserDefaults] objectForKey:@"smu_power_slot"]) gPowerSlot = (int)[[NSUserDefaults standardUserDefaults] integerForKey:@"smu_power_slot"];
    return gPowerSlot;
}
static NSString *SMUReadStdString(uintptr_t sp);

static int32_t SMULeagueForPower(double power) {
    // Лига по командной силе: [порог лиги i, следующий порог) -> лига i. Лиги 0..15, от 11000 — лига 15.
    static const double kThresholds[16] = {
        0.0, 30.0, 80.0, 140.0, 205.0, 280.0, 390.0, 500.0,
        610.0, 720.0, 830.0, 1200.0, 2000.0, 4000.0, 7000.0, 11000.0
    };
    int32_t lg = 0;
    for (int32_t i = 1; i < 16; i++) {
        if (power >= kThresholds[i]) lg = i;
    }
    return lg;
}

static void SMUUpdateCurrentLeague(double totalPower) {
    if (totalPower < 0) return;
    int32_t newLeague = SMULeagueForPower(totalPower);
    SMULoadBackupIfNeeded();
    NSMutableDictionary *bp = [gSMUBackup[@"Profile"] isKindOfClass:[NSMutableDictionary class]] ? gSMUBackup[@"Profile"] : nil;
    int32_t oldLeague = bp ? [bp[@"_current_league"] intValue] : 0;
    if (bp) {
        bp[@"_current_league"] = @(newLeague);
        SMUSaveBackup();
    }
    SMULog(@"   -> _current_league обновлён: %d -> %d (сила %.1f)", oldLeague, newLeague, totalPower);
    // Живая лига в памяти игры. Из разбора: корень игры = getSp().a (0x10017d4b0); объект профиля — shared_ptr в [root+0x960]
    // (геттер 0x10058a3a8); текущая лига — int32 [profile+0x334] (геттер 0x100389828 `ldr w0,[x0,#0x334]`), ею пользуется экран
    // рангов/акций (LeagueIndex -> объект лиги). ([root+0x498] — не лига, это язык.) Лигу только повышаем.
    {
        typedef struct { uint64_t a, b, c; } SMULgBig;
        intptr_t sl = _dyld_get_image_vmaddr_slide(0);
        SMULgBig (*getSp)(void) = (SMULgBig (*)(void))(0x10017d4b0 + sl);
        uintptr_t root = (uintptr_t)getSp().a, prof = 0; int32_t cur = -1, pc = -1;
        if (root && SMURead(root + 0x960, &prof, 8) && prof && SMURead(prof + 0x334, &cur, 4) && cur >= 0 && cur < 32) {
            SMURead(prof + 0x100, &pc, 4);
            if (newLeague > cur) {
                *(int32_t *)(prof + 0x334) = newLeague;
                SMULog(@"   -> лига в памяти игры [profile+0x334] (профиль 0x%lx, coins там=%d): %d -> %d", (unsigned long)prof, pc, cur, newLeague);
            } else SMULog(@"   -> лига в памяти игры уже %d (расчётная %d)", cur, newLeague);
        } else SMULog(@"   -> лига в памяти не прочитана (root=0x%lx profile=0x%lx значение %d)", (unsigned long)root, (unsigned long)prof, cur);
    }
}

// Возвращает nil при успехе; при нехватке ресурсов ставит *refused = YES и возвращает причину; иначе — причину, по которой памяти не касались.
static NSInteger gRUCoins = -1; static double gRUPower = -1; // итог последнего RankUp для ответа сервера
static uintptr_t SMUProfileCoinsAddr(void);
static NSString *SMUApplyRankUpInGame(BOOL *refused) {
    gRUCoins = -1; gRUPower = -1;
    SMULoadBackupIfNeeded();
    { uintptr_t pa = SMUProfileCoinsAddr(); // профиль игры по корню игры [root+0x960]: баланс и сила находятся надёжно
      if (pa) { if (pa != gCoinAddr) SMULog(@"   -> RankUp: профиль найден по объекту игры (баланс 0x%lx)", (unsigned long)pa); gCoinAddr = pa; } }
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    uintptr_t menu = 0, holder = 0, obj = 0;
    if (!SMURead(0x101bae630 + slide, &menu, 8) || !menu) return @"меню не найдено";
    if (!SMURead(menu + 0x528, &holder, 8) || !holder) return @"нет выбранного костюма (holder)";
    if (!SMURead(holder + 0x10, &obj, 8) || !obj) return @"нет выбранного костюма (obj)";
    // +0x10 в прошлом логе был -1, поэтому карты — в +0x14 (сеттер 0x100792040, туториал обнуляет это поле при апгрейде).
    int32_t f10 = 0, cards = 0, rank = 0; float mult = 0;
    if (!SMURead(obj + 0x10, &f10, 4) || !SMURead(obj + 0x14, &cards, 4) || !SMURead(obj + 0x18, &rank, 4) || !SMURead(obj + 0x28, &mult, 4))
        return @"объект костюма недоступен";
    SMULog(@"   -> костюм в памяти: +0x10=%d, карты(+0x14)=%d, ранг=%d, x%.2f", f10, cards, rank, mult);
    NSString *curSid = nil;
    { uintptr_t df = 0; if (SMURead(obj, &df, 8) && df) curSid = SMUReadStdString(df + 8); }
    if (!curSid) curSid = @"Costume_X_C";
    SMULog(@"   -> костюм: %@ (таблица Ranks[%ld])", curSid, (long)SMURarityIndex(curSid));
    if (rank < 1 || rank > 9 || mult < 1.0f || mult > 20.0f || cards < 0 || cards > 100000)
        return [NSString stringWithFormat:@"странные значения (ранг %d, x%.2f, карты %d) — не трогаю", rank, mult, cards];
    NSDictionary *rule = SMURankRuleFor(curSid, rank);
    if (!rule) { if (refused) *refused = YES; return [NSString stringWithFormat:@"костюм уже на максимальном ранге (%d)", rank]; }
    int32_t needC = rule ? (int32_t)[rule[@"cards"] integerValue] : 0, needM = rule ? (int32_t)[rule[@"coins"] integerValue] : 0;
    if (cards < needC) {
        if (refused) *refused = YES;
        return [NSString stringWithFormat:@"не хватает карт: %d/%d", cards, needC];
    }
    // Пузырьки: если адрес зафиксирован поиском (smu_scan.txt: "coins N"), проверяем и списываем прямо в памяти игры.
    if (!gCoinAddr && [gSMUBackup[@"Profile"] isKindOfClass:[NSDictionary class]]) {
        NSDictionary *bp = gSMUBackup[@"Profile"]; int nh = 0;
        uintptr_t a = SMUFindCoinsByProfileLayout((int32_t)[bp[@"Cash"] integerValue], (int32_t)[bp[@"Coins"] integerValue], (int32_t)[bp[@"Keys"] integerValue], &nh);
        SMULog(@"   -> поиск баланса по структуре профиля [Cash=%@, Coins=%@, Keys=%@, 0,0,0]: найдено %d", bp[@"Cash"], bp[@"Coins"], bp[@"Keys"], nh);
        if (a) { gCoinAddr = a; gCoinExpected = (int32_t)[bp[@"Coins"] integerValue]; SMULog(@"   -> баланс найден: 0x%lx", (unsigned long)a); }
    }
    if (!gCoinAddr) {
        int nh = 0; uintptr_t a = SMUFindProfileHeuristic(&nh);
        SMULog(@"   -> поиск профиля без Backup.php: кандидатов %d", nh);
        if (a) { gCoinAddr = a; SMULog(@"   -> баланс найден: 0x%lx", (unsigned long)a); }
    }
    int32_t liveCoins = 0;
    BOOL haveLive = gCoinAddr && SMURead(gCoinAddr, &liveCoins, 4);
    if (haveLive && (liveCoins < 0 || liveCoins > 100000000)) {
        // В прошлом логе по найденному адресу через секунду стояло 17 вместо 17288 — это не баланс. Такой адрес не используем.
        SMULog(@"   -> адрес баланса не подтвердился: там %d — пузырьки не трогаю", liveCoins);
        gCoinAddr = 0; haveLive = NO;
    }
    if (haveLive) {
        if (liveCoins < needM) {
            if (refused) *refused = YES;
            return [NSString stringWithFormat:@"не хватает пузырьков: %d/%d", liveCoins, needM];
        }
    }
    NSMutableDictionary *prof = [gSMUBackup[@"Profile"] isKindOfClass:[NSMutableDictionary class]] ? gSMUBackup[@"Profile"] : nil;
    if (!haveLive && prof) {
        NSInteger coins = [prof[@"Coins"] integerValue];
        if (coins < needM) {
            if (refused) *refused = YES;
            return [NSString stringWithFormat:@"не хватает пузырьков: %ld/%d (по Backup.php)", (long)coins, needM];
        }
        prof[@"Coins"] = @(coins - needM); gRUCoins = coins - needM;
    } else if (!haveLive) {
        SMULog(@"   -> пузырьки не проверены: адрес баланса не найден и Backup.php не приходил");
    }
    int32_t ncards = cards - needC, nrank = rank + 1;
    float nmult = [rule[@"power"] floatValue];
    *(int32_t *)(obj + 0x14) = ncards;
    *(int32_t *)(obj + 0x18) = nrank;
    *(float *)(obj + 0x28) = nmult;
    if (haveLive) { gRUCoins = liveCoins - needM; *(int32_t *)gCoinAddr = liveCoins - needM; gCoinExpected = liveCoins - needM;
        { NSString *d = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
          [[NSString stringWithFormat:@"%d", liveCoins - needM] writeToFile:[d stringByAppendingPathComponent:@"smu_coins.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil]; } SMULog(@"   -> пузырьки: %d -> %d", liveCoins, liveCoins - needM); }
    // Командная сила = сумма 7 float по рарностям в объекте профиля: base+0xd8 .. base+0xf4 (геттер 0x100386de0 «inventory_power_sum»),
    // где base = адрес баланса - 0x100. Слот обычной редкости определяем по значению из Backup.php (_inventoryPower.Common).
    // Профиль игры по корню игры [root+0x960]: если баланс другим способом не найден, силу всё равно меняем (адрес баланса после блока силы возвращаем как был).
    uintptr_t savedCoinAddr = gCoinAddr;
    if (!gCoinAddr) { uintptr_t pa = SMUProfileCoinsAddr(); if (pa) { gCoinAddr = pa; SMULog(@"   -> сила: профиль найден по объекту игры (баланс 0x%lx)", (unsigned long)pa); } }
    if (!gPowerAddr && gCoinAddr) {
        uintptr_t base = gCoinAddr - 0x100; float fl[7] = {0};
        if (SMURead(base + 0xd8, fl, 28)) {
            NSDictionary *ip = [gSMUBackup[@"Profile"] isKindOfClass:[NSDictionary class]] ? gSMUBackup[@"Profile"][@"_inventoryPower"] : nil;
            float want = [ip[@"Common"] floatValue];
            int pick = -1, nz = 0;
            for (int i = 0; i < 7; i++) { if (fl[i] != 0) nz++; if (pick < 0 && want > 0 && fl[i] == want) pick = i; }
            if (pick < 0 && nz == 1) for (int i = 0; i < 7; i++) if (fl[i] != 0) pick = i;
            if (pick < 0 && SMULoadPowerSlot() >= 0 && fl[SMULoadPowerSlot()] > 0) pick = SMULoadPowerSlot();
            if (pick < 0 && want > 0) { float best = 1e9f; for (int i = 0; i < 7; i++) if (fl[i] > 0 && fabsf(fl[i] - want) < best) { best = fabsf(fl[i] - want); pick = i; } }
            SMULog(@"   -> сила по рарностям: %.1f %.1f %.1f %.1f %.1f %.1f %.1f (Common из Backup: %.1f) -> слот %d", fl[0], fl[1], fl[2], fl[3], fl[4], fl[5], fl[6], want, pick);
            // Слоты идут по редкости, Common — слот 0 (подтверждено: 11.0 в слоте 0, _R5 19.0 в слоте 6). Если по Backup не определился — слот 0.
            if (pick < 0) { pick = 0; SMULog(@"   -> сила: слот Common по Backup не определён — беру слот 0"); }
            if (pick < 0) { pick = 0; SMULog(@"   -> сила: слот Common по Backup не определён — беру слот 0 (порядок слотов по редкости подтверждён логом)"); }
            if (pick >= 0) { gPowerAddr = base + 0xd8 + 4 * pick; SMUSavePowerSlot(pick); }
        }
    }
    float pw = 0;
    float dpw = [rule[@"dpower"] floatValue];
    uintptr_t padr = gPowerAddr; NSInteger ridx = SMURarityIndex(curSid);
    // Слоты 7 float силы идут по редкости: Common, Uncommon, Rare1..Rare5. Слот Common известен (gPowerAddr); остальные — по смещению,
    // только если Common лежит в слоте 0 (иначе порядок не подтверждён и силу не трогаем).
    if (ridx > 0) padr = (gCoinAddr && SMULoadPowerSlot() == 0) ? gCoinAddr - 0x100 + 0xd8 + 4 * (uintptr_t)ridx : 0;
    if (padr && SMURead(padr, &pw, 4)) { *(float *)padr = pw + dpw; SMULog(@"   -> командная сила (редкость %ld): %.1f -> %.1f", (long)ridx, pw, pw + dpw); }
    else if (ridx > 0) SMULog(@"   -> командная сила: слот редкости %ld не подтверждён — не меняю", (long)ridx);
    { // общая командная сила для ответа сервера
      NSMutableDictionary *bp0 = [gSMUBackup[@"Profile"] isKindOfClass:[NSMutableDictionary class]] ? gSMUBackup[@"Profile"] : nil;
      float fl[7] = {0}; double tot = -1;
      if (gCoinAddr && SMURead(gCoinAddr - 0x100 + 0xd8, fl, 28)) { tot = 0; for (int i = 0; i < 7; i++) tot += fl[i]; }
      else if (bp0) { NSMutableDictionary *ip = [bp0[@"_inventoryPower"] isKindOfClass:[NSMutableDictionary class]] ? bp0[@"_inventoryPower"] : nil;
        if (ip) { NSString *k = ridx == 0 ? @"Common" : ridx == 1 ? @"Uncommon" : [NSString stringWithFormat:@"Rare%ld", (long)ridx - 1];
          ip[k] = @([ip[k] doubleValue] + dpw); tot = 0; for (id kk in ip) tot += [ip[kk] doubleValue]; SMUSaveBackup(); SMULog(@"   -> сила по Backup: %@ += %.1f, всего %.1f", k, dpw, tot); } }
      gRUPower = tot;
      if (gRUPower >= 0) SMUUpdateCurrentLeague(gRUPower); }
    // Держим сохранённую копию в актуальном состоянии: следующий запуск без Backup.php всё равно найдёт профиль.
    { NSMutableDictionary *bp = [gSMUBackup[@"Profile"] isKindOfClass:[NSMutableDictionary class]] ? gSMUBackup[@"Profile"] : nil;
      int32_t lc = 0; if (bp && gCoinAddr && SMURead(gCoinAddr, &lc, 4)) bp[@"Coins"] = @(lc);
      NSMutableDictionary *ip = [bp[@"_inventoryPower"] isKindOfClass:[NSMutableDictionary class]] ? bp[@"_inventoryPower"] : nil;
      float np = 0; if (ip && gPowerAddr && SMURead(gPowerAddr, &np, 4)) ip[@"Common"] = @(np);
      SMUSaveBackup(); }
    if (!savedCoinAddr) gCoinAddr = 0;
    SMULog(@"   -> RankUp в памяти игры: ранг %d->%d, x%.1f->x%.1f, карты %d->%d", rank, nrank, mult, nmult, cards, ncards);
    return nil;
}

// Ваучеры на порталы из ежедневного бонуса ("Portal_X:N" = N бесплатных открытий портала X). Хранятся на устройстве.
static NSInteger SMUPortalVoucherCount(NSString *name) {
    NSDictionary *d = [[NSUserDefaults standardUserDefaults] dictionaryForKey:@"smu_portal_vouchers"];
    return [d[name] integerValue];
}
static void SMUPortalVoucherAdd(NSString *name, NSInteger delta) {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSMutableDictionary *d = [[ud dictionaryForKey:@"smu_portal_vouchers"] mutableCopy] ?: [NSMutableDictionary dictionary];
    NSInteger v = MAX(0, [d[name] integerValue] + delta);
    if (v > 0) d[name] = @(v); else [d removeObjectForKey:name];
    [ud setObject:d forKey:@"smu_portal_vouchers"]; [ud synchronize];
    SMULog(@"   -> ваучеры порталов: %@ = %ld", name, (long)v);
}

// Оплата открытия портала: Portal_Standard_00 — 3000 пузырьков (Coins), Portal_Premium_00 — 25 ISO-8 (Cash).
// Баланс ищем в памяти игры (Cash = адрес Coins - 4); если не нашли — берём из копии Backup.php. Возвращает nil при успехе или причину отказа.
// Баланс напрямую по объекту профиля игры: root = getSp().a (0x10017d4b0), профиль — shared_ptr в [root+0x960], coins = [profile+0x100],
// cash = [profile+0xfc] (подтверждено логом: «coins там=55542» совпало с Backup.php). Не требует Backup.php.
static uintptr_t SMUProfileCoinsAddr(void) {
    typedef struct { uint64_t a, b, c; } SMUSpBig;
    intptr_t sl = _dyld_get_image_vmaddr_slide(0);
    SMUSpBig (*getSp)(void) = (SMUSpBig (*)(void))(0x10017d4b0 + sl);
    uintptr_t root = (uintptr_t)getSp().a, prof = 0; int32_t coins = -1, cash = -1;
    if (!root || !SMURead(root + 0x960, &prof, 8) || !prof) return 0;
    if (!SMURead(prof + 0x100, &coins, 4) || !SMURead(prof + 0xfc, &cash, 4)) return 0;
    if (coins < 0 || coins >= 100000000 || cash < 0 || cash >= 1000000) return 0;
    return prof + 0x100;
}

static NSString *SMUChargePortal(NSString *portal) {
    static NSDictionary *tbl = nil;
    if (!tbl) tbl = @{@"Portal_Premium_00": @[@YES, @25], @"Portal_Standard_00": @[@NO, @3000],
                      @"Portal_Premium_01": @[@YES, @25], @"Portal_Standard_01": @[@NO, @3000],
                      @"Portal_Standard_02": @[@NO, @3000], @"Portal_Standard_03": @[@NO, @3000],
                      @"Portal_Premium_02": @[@YES, @25], @"Portal_Premium_03": @[@NO, @25],
                      @"Portal_Standard_04": @[@NO, @3000], @"Portal_Premium_04": @[@YES, @25],
                      @"Portal_Standard_05": @[@NO, @3000], @"Portal_Premium_05": @[@YES, @25],
                      @"Portal_Standard_06": @[@NO, @3000], @"Portal_Premium_06": @[@YES, @25],
                      @"Portal_Standard_07": @[@NO, @3000], @"Portal_Premium_07": @[@YES, @25],
                      @"Portal_Standard_08": @[@NO, @3000], @"Portal_Premium_08": @[@YES, @25],
                      @"Portal_Standard_09": @[@NO, @3000], @"Portal_Premium_09": @[@YES, @25],
                      @"Portal_Standard_10": @[@NO, @3000], @"Portal_Premium_10": @[@YES, @25],
                      @"Portal_Standard_11": @[@NO, @3000], @"Portal_Premium_11": @[@YES, @25],
                      @"Portal_Standard_12": @[@NO, @3000], @"Portal_Premium_12": @[@YES, @25],
                      @"Portal_Standard_13": @[@NO, @3000], @"Portal_Premium_13": @[@YES, @25],
                      @"Portal_Standard_14": @[@NO, @3000], @"Portal_Premium_14": @[@YES, @25],
                      @"Portal_Standard_15": @[@NO, @3000], @"Portal_Premium_15": @[@YES, @25],
                      @"Portal_Vip_Platinum": @[@YES, @130], @"Portal_Vip_Gold": @[@YES, @100], @"Portal_Vip_Silver": @[@YES, @75]};
    NSArray *pr = tbl[portal];
    if (!pr) return nil;
    BOOL cash = [pr[0] boolValue];
    int32_t cost = (int32_t)[pr[1] intValue];
    SMULoadBackupIfNeeded();
    NSMutableDictionary *bp = [gSMUBackup[@"Profile"] isKindOfClass:[NSMutableDictionary class]] ? gSMUBackup[@"Profile"] : nil;
    if (!gCoinAddr && bp) {
        int nh = 0; uintptr_t a = SMUFindCoinsByProfileLayout((int32_t)[bp[@"Cash"] integerValue], (int32_t)[bp[@"Coins"] integerValue], (int32_t)[bp[@"Keys"] integerValue], &nh);
        if (a) { gCoinAddr = a; gCoinExpected = (int32_t)[bp[@"Coins"] integerValue]; }
    }
    if (!gCoinAddr) { uintptr_t pa = SMUProfileCoinsAddr(); if (pa) { gCoinAddr = pa; SMULog(@"   -> баланс найден по объекту профиля игры: 0x%lx", (unsigned long)pa); } }
    if (!gCoinAddr) { int nh = 0; uintptr_t a = SMUFindProfileHeuristic(&nh); if (a) gCoinAddr = a; }
    int32_t coins = 0, ca = 0; BOOL live = NO;
    if (gCoinAddr && SMURead(gCoinAddr, &coins, 4) && SMURead(gCoinAddr - 4, &ca, 4) && coins >= 0 && coins < 100000000 && ca >= 0 && ca < 1000000) live = YES;
    if (live) {
        int32_t have = cash ? ca : coins;
        if (have < cost) return [NSString stringWithFormat:@"не хватает %@: %d/%d", cash ? @"ISO-8" : @"пузырьков", have, cost];
        *(int32_t *)(cash ? gCoinAddr - 4 : gCoinAddr) = have - cost;
        if (bp) { bp[cash ? @"Cash" : @"Coins"] = @(have - cost); SMUSaveBackup(); }
        SMULog(@"   -> портал %@: списано %d %@ (%d -> %d, память игры)", portal, cost, cash ? @"ISO-8" : @"пузырьков", have, have - cost);
        return nil;
    }
    if (bp) {
        NSInteger have = [bp[cash ? @"Cash" : @"Coins"] integerValue];
        if (have < cost) return [NSString stringWithFormat:@"не хватает %@: %ld/%d (по Backup.php)", cash ? @"ISO-8" : @"пузырьков", (long)have, cost];
        bp[cash ? @"Cash" : @"Coins"] = @(have - cost); SMUSaveBackup();
        SMULog(@"   -> портал %@: баланс в памяти не найден, списано по копии Backup.php: %ld -> %ld", portal, (long)have, (long)have - cost);
        return nil;
    }
    SMULog(@"   -> портал %@: баланс не найден ни в памяти, ни в Backup.php — оплата не проверена", portal);
    return nil;
}

// Начисление валюты в память игры (и в копию Backup.php): cash — ISO-8, иначе пузырьки.
static NSInteger gSMUReviveIdx = 0; static NSTimeInterval gSMUReviveLast = 0;   // сколько раз уже возрождались на этом уровне (индекс в GameData.Revival)
static NSString *SMUAddCurrency(BOOL cash, int32_t amount) {
    SMULoadBackupIfNeeded();
    NSMutableDictionary *bp = [gSMUBackup[@"Profile"] isKindOfClass:[NSMutableDictionary class]] ? gSMUBackup[@"Profile"] : nil;
    if (!gCoinAddr && bp) {
        int nh = 0; uintptr_t a = SMUFindCoinsByProfileLayout((int32_t)[bp[@"Cash"] integerValue], (int32_t)[bp[@"Coins"] integerValue], (int32_t)[bp[@"Keys"] integerValue], &nh);
        if (a) { gCoinAddr = a; gCoinExpected = (int32_t)[bp[@"Coins"] integerValue]; }
    }
    if (!gCoinAddr) { uintptr_t pa = SMUProfileCoinsAddr(); if (pa) { gCoinAddr = pa; SMULog(@"   -> баланс найден по объекту профиля игры: 0x%lx", (unsigned long)pa); } }
    if (!gCoinAddr) { int nh = 0; uintptr_t a = SMUFindProfileHeuristic(&nh); if (a) gCoinAddr = a; }
    int32_t coins = 0, ca = 0;
    if (gCoinAddr && SMURead(gCoinAddr, &coins, 4) && SMURead(gCoinAddr - 4, &ca, 4) && coins >= 0 && coins < 100000000 && ca >= 0 && ca < 1000000) {
        int32_t have = cash ? ca : coins;
        *(int32_t *)(cash ? gCoinAddr - 4 : gCoinAddr) = have + amount;
        if (bp) { bp[cash ? @"Cash" : @"Coins"] = @(have + amount); SMUSaveBackup(); }
        SMULog(@"   -> начислено %d %@ (%d -> %d, память игры)", amount, cash ? @"ISO-8" : @"пузырьков", have, have + amount);
        return nil;
    }
    return @"баланс в памяти игры не найден";
}

typedef struct { uint64_t a, b, c; } SMUBig;
// Уровни командной силы (TierTitle). Из разбора: менеджер = 0x1003d7390(); контейнер = менеджер + 0x2a8; уровни — массив по 0x50 байт
// в [контейнер+8], имя уровня — std::string в начале элемента (его копирует 0x1001f99d4 в поле TierTitle). Пока только дамп в лог.
static void SMUDumpTiers(void) {
    static int dumps = 0; if (dumps >= 2) return;
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    uintptr_t (*getMgr)(void) = (uintptr_t (*)(void))(0x1003d7390 + slide);
    uintptr_t mgr = getMgr(); if (!mgr) return;
    uintptr_t cont = mgr + 0x2a8, b = 0, e = 0;
    if (!SMURead(cont + 8, &b, 8) || !SMURead(cont + 16, &e, 8) || !b || e < b || (e - b) > 0x50 * 64) { if (dumps++ == 0) SMULog(@"   -> уровни силы: массив не найден (mgr=0x%lx)", (unsigned long)mgr); return; }
    dumps++;
    SMULog(@"   -> уровни силы: mgr=0x%lx массив=0x%lx элементов=%lu", (unsigned long)mgr, (unsigned long)b, (unsigned long)((e - b) / 0x50));
    for (uintptr_t a = b; a < e; a += 0x50) {
        uint8_t w[0x50] = {0}; SMURead(a, w, 0x50);
        NSString *nm = SMUReadStdString(a);
        NSMutableString *hx = [NSMutableString string]; for (int i = 0x18; i < 0x50; i += 4) [hx appendFormat:@"%08x ", *(uint32_t *)(w + i)];
        SMULog(@"      уровень %lu: имя=\"%@\" поля+0x18: %@", (unsigned long)((a - b) / 0x50), nm, hx);
    }
    SMULogFlush();
}

static NSString *SMUReadStdString(uintptr_t sp);
// ---- Портал подкрепления: таймер ----
// Из разбора загрузчика 0x1006dd1e8 (и краш-репорта): менеджер инвентаря M = 0x1003d7444() хранит два вектора shared_ptr по 16 байт —
// [M+0xb0,+0xb8) и [M+0xc8,+0xd0). Элемент H: [H] = внутренний объект I (имя: 0x100228d18(I) -> std::string*), [H+0x28] = менеджер таймера
// (vtable 0x101917458, map по +0x38). Для Portal_Timer_NN: сеттер 0x1003eaf28(mgr, имя, время) и ResetTime = int32 по ([I+0x148])+0xc.
// Все указатели проверяются перед вызовом (прошлый вариант падал на чужом объекте).
static BOOL SMUPtrOK(uintptr_t a) { return a > 0x100000000ULL && a < 0x300000000000ULL && (a & 7) == 0; }

static void SMUGrantRewardString(NSString *rw, NSMutableDictionary *iv);
// Награда по порядку: N-я собранная в месяце (не по числу). Февраль: високосность (y%4==0 && y%100!=0) || y%400==0 -> 29, иначе 28.
// Возврат: inventory-словарь при выдаче, иначе nil и причина в *why.
static NSCalendar *SMUUTCCalendar(void) {
    NSCalendar *c = [NSCalendar calendarWithIdentifier:NSCalendarIdentifierGregorian]; c.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0]; return c;
}
static NSDictionary *SMUDailyBonusClaim(NSString **why) {
    static NSDictionary *bonus = nil;
    if (!bonus) bonus = [NSJSONSerialization JSONObjectWithData:[kSMUDailyBonusJSON dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
    NSDateComponents *dc = [SMUUTCCalendar() components:(NSCalendarUnitYear | NSCalendarUnitMonth | NSCalendarUnitDay) fromDate:[NSDate date]];
    NSInteger y = dc.year, mo = dc.month, day = dc.day;
    static const int mdays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    BOOL leap = ((y % 4 == 0 && y % 100 != 0) || (y % 400 == 0));
    NSInteger maxDays = (mo == 2) ? (leap ? 29 : 28) : mdays[mo - 1];
    NSArray *days = bonus[[NSString stringWithFormat:@"%ld", (long)mo]];
    NSString *today = [NSString stringWithFormat:@"%04ld-%02ld-%02ld", (long)y, (long)mo, (long)day];
    NSString *month = [today substringToIndex:7];
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    // Состояние _loginRewards = "ГГГГ-ММ-ДД N": дата последнего получения и число собранных наград в этом месяце.
    NSString *st = [ud stringForKey:@"smu_loginrewards"] ?: @"";
    NSArray *sp = [st componentsSeparatedByString:@" "];
    NSString *lastDate = sp.count == 2 ? sp[0] : @"";
    NSInteger count = sp.count == 2 ? MAX(0, [sp[1] integerValue]) : 0;
    // Разблокировка следующей награды — через 24 часа после предыдущего получения (метка времени smu_login_ts).
    // Старое состояние без метки (автовыдача прошлых версий) считаем не полученным: награду можно забрать кнопкой.
    double lastTs = [ud doubleForKey:@"smu_login_ts"], nowTs = [[NSDate date] timeIntervalSince1970];
    BOOL legacy = (lastTs <= 0 && st.length > 0);
    if (legacy) { lastDate = @""; count = MAX(0, count - 1); }
    if (![lastDate hasPrefix:month]) count = 0;   // новый месяц — сброс собранных наград
    if (![days isKindOfClass:[NSArray class]]) { *why = @"нет данных месяца"; return nil; }
    // Панель игры открывает кнопку «Забрать» по смене календарной даты (UTC), поэтому по умолчанию следующая награда
    // доступна со сменой даты. Строгие 24 часа — ключ "daily_bonus_hours": 24 в smu_mock.json.
    id dbh = SMUConfig()[@"daily_bonus_hours"];
    BOOL strict = [dbh isKindOfClass:[NSNumber class]] && [dbh doubleValue] > 0;
    BOOL waitMore = strict ? (lastTs > 0 && nowTs < lastTs + [dbh doubleValue] * 3600.0)
                           : (lastTs > 0 && [lastDate isEqualToString:today]);
    { id rp = SMUConfig()[@"daily_bonus_repeat"]; if ([rp isKindOfClass:[NSNumber class]] && [rp boolValue]) waitMore = NO; }  // по умолчанию без дневного замка: кнопка выдаёт следующую награду по порядку  // для проверки: сколько угодно раз в день
    if (waitMore) { *why = @"награда за этот день уже получена"; SMULog(@"   -> следующая награда: %@", strict ? @"через заданное число часов после прошлой" : @"со сменой даты (UTC)"); return nil; }
    if (count < 0 || count >= maxDays || count >= (NSInteger)days.count) { *why = @"все награды месяца уже собраны"; return nil; }
    SMULoadBackupIfNeeded(); SMUAddCurrency(YES, 0);   // поиск адреса баланса в памяти (если ещё не найден)
    // Баланс в памяти ещё не найден (например, сразу после переустановки, до первого Backup.php): награду всё равно засчитываем,
    // а ISO-8 / пузырьки откладываем и начисляем, как только адрес найден (SMUApplyPendingRewards).
    [ud setObject:[NSString stringWithFormat:@"%@ %ld", today, (long)(count + 1)] forKey:@"smu_loginrewards"]; [ud setDouble:nowTs forKey:@"smu_login_ts"]; [ud synchronize];
    SMULoadBackupIfNeeded(); SMUAddCurrency(YES, 0);
    NSMutableDictionary *iv = [NSMutableDictionary dictionary];
    for (NSString *rw in days[count]) SMUGrantRewardString(rw, iv);
    int32_t lc = 0, lca = 0;
    if (gCoinAddr && SMURead(gCoinAddr, &lc, 4) && SMURead(gCoinAddr - 4, &lca, 4)) { iv[@"coins"] = @(lc); iv[@"cash"] = @(lca); }
    NSMutableDictionary *bp = [gSMUBackup[@"Profile"] isKindOfClass:[NSMutableDictionary class]] ? gSMUBackup[@"Profile"] : nil;
    if (bp && iv[@"coins"]) { bp[@"Coins"] = iv[@"coins"]; bp[@"Cash"] = iv[@"cash"]; SMUSaveBackup(); }
    SMULog(@"   -> ежедневный бонус %@: награда №%ld из %ld (_loginRewards=\"%@ %ld\"), %@", today, (long)(count + 1), (long)maxDays, today, (long)(count + 1), days[count]);
    return iv;
}

// Автовыдача за заход в игру: не раньше чем через 12 с после первого запроса (игра загрузилась), выполняется на главном потоке.
static void SMUDailyBonusOnLogin(void) {
    static CFAbsoluteTime t0 = 0, last = 0; static BOOL done = NO;
    // Автовыдача отключена: награду выдаёт кнопка «Забрать» (ClaimLoginReward.php), иначе к её нажатию награда дня уже «получена».
    // Вернуть автовыдачу: "daily_auto": true в smu_mock.json.
    if (![SMUConfig()[@"daily_auto"] boolValue]) return;
    if (done) return;
    CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
    if (!t0) t0 = now;
    if (now - t0 < 12.0 || now - last < 5.0) return;
    last = now;
    dispatch_async(dispatch_get_main_queue(), ^{
        NSString *why = nil;
        NSDictionary *iv = SMUDailyBonusClaim(&why);
        if (iv) done = YES;
        else if ([why isEqualToString:@"награда за этот день уже получена"] || [why isEqualToString:@"все награды месяца уже собраны"]) { done = YES; SMULog(@"   -> ежедневный бонус: %@", why); }
        else { static int n = 0; if (n++ < 3) SMULog(@"   -> ежедневный бонус не выдан: %@", why); }
    });
}

// Серверные часы игры (нужны Паучьим операциям): объект C = [root+0x268], +0x58 «синхронизированы», +0x60 серверное время (мс),
// +0x68 локальный тик, +0x70 текущее серверное время (мс). Остаток операции = конец - [C+0x70]/1000, а при +0x58 == 0 остаток равен 0
// и операция завершается сразу. Если синхронизации не было — ставим время вручную и дальше обновляем +0x70 сами.
// Начисление отложенных наград (ISO-8 / пузырьки), когда адрес баланса в памяти найден.
static void SMUApplyPendingRewards(void) {
    if (!gCoinAddr) return;
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    for (NSString *pk in @[@"smu_pending_cash", @"smu_pending_coins"]) {
        NSInteger n = [ud integerForKey:pk]; if (n <= 0) continue;
        BOOL cash = [pk isEqualToString:@"smu_pending_cash"];
        NSString *e = SMUAddCurrency(cash, (int32_t)n);
        [ud removeObjectForKey:pk]; [ud synchronize];
        SMULog(@"   -> отложенная награда начислена: +%ld %@ (%@)", (long)n, cash ? @"ISO-8" : @"пузырьков", e ?: @"ok");
    }
}
static void SMUFixServerClock(void) {
    static CFAbsoluteTime last = 0, t0 = 0;
    CFAbsoluteTime nowT = CFAbsoluteTimeGetCurrent();
    if (!t0) t0 = nowT;
    // без начальной задержки: список наград за вход игра разбирает по серверным часам сразу после GetGameData, часы должны быть выставлены раньше
    if (nowT - last < 0.5) return;
    last = nowT;
    dispatch_async(dispatch_get_main_queue(), ^{
        intptr_t slide = _dyld_get_image_vmaddr_slide(0);
        typedef struct { uint64_t a, b, c; } SMUCBig;
        SMUCBig (*getSp)(void) = (SMUCBig (*)(void))(0x10017d4b0 + slide);
        uintptr_t root = (uintptr_t)getSp().a, C = 0; uint8_t sy = 9; uint64_t t60 = 0, t68 = 0, t70 = 0;
        SMUApplyPendingRewards();
        { // Состояние наград за вход в памяти игры: строка _loginRewards профиля (profile+0x1d8, std::string «ГГГГ-ММ-ДД N»).
          // Документ профиля с сервера игра не разбирает, поэтому без записи в память панель считает награды не полученными
          // (стрелка на 1-й карточке, галочек нет). Раскладка libc++ (arm64): короткая строка — символы с +0, длина в байте +0x17
          // (старший бит 0). Пишем только в короткую форму.
            uintptr_t pfl = 0; uint8_t sz = 0xff;
            NSString *want = [[NSUserDefaults standardUserDefaults] stringForKey:@"smu_loginrewards"];
            id rpt = SMUConfig()[@"daily_bonus_repeat"]; BOOL repeatMode = [rpt isKindOfClass:[NSNumber class]] && [rpt boolValue];
            NSArray *wp = [want componentsSeparatedByString:@" "];
            if (wp.count == 2 && SMUPtrOK(root) && SMURead(root + 0x960, &pfl, 8) && SMUPtrOK(pfl) && SMURead(pfl + 0x1d8 + 0x17, &sz, 1) && sz < 0x80) {
                NSString *ds = wp[0];
                if (repeatMode) { // без дневного замка кнопка должна оставаться активной: дата — вчера (если сегодня не 1-е число)
                    NSDateFormatter *f = [[NSDateFormatter alloc] init]; f.dateFormat = @"yyyy-MM-dd";
                    f.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0]; f.locale = [[NSLocale alloc] initWithLocaleIdentifier:@"en_US_POSIX"];
                    NSString *yd = [f stringFromDate:[NSDate dateWithTimeIntervalSinceNow:-86400.0]];
                    NSString *td = [f stringFromDate:[NSDate date]];
                    ds = ([yd hasPrefix:[td substringToIndex:7]]) ? yd : td;
                }
                NSString *w2 = [NSString stringWithFormat:@"%@ %@", ds, wp[1]];
                const char *w = w2.UTF8String; size_t wl = strlen(w); char cur[24] = {0};
                BOOL same = (sz == wl) && SMURead(pfl + 0x1d8, cur, sz) && memcmp(cur, w, sz) == 0;
                static int wlog = 0;
                if (!same && wl >= 12 && wl <= 22) {
                    uint8_t buf[24] = {0}; memcpy(buf, w, wl); buf[23] = (uint8_t)wl;
                    memcpy((void *)(pfl + 0x1d8), buf, 24);
                    if (wlog++ < 12) SMULog(@"   -> _loginRewards в памяти игры: \"%@\" записано (было %u симв.)", w2, sz);
                }
            }
        }
        { // Окно «Необходимо обновить игру»: OLSManagerSpider (это и есть root) держит состояние [root+0x3dc] (1 — обязательное, 2 —
          // необязательное обновление) и флаг [root+0x3e1]; UPDATE (0x1005837ec) выставляет их по тексту ответа с "required"
          // (0x100583a00), окно показывает 0x1005849e8. Гасим состояние быстрым таймером на главном потоке, пока оно не показано.
            static dispatch_source_t updTimer = nil; static int updLog = 0;
            if (!updTimer && SMUPtrOK(root)) {
                updTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
                dispatch_source_set_timer(updTimer, DISPATCH_TIME_NOW, 8 * NSEC_PER_MSEC, 2 * NSEC_PER_MSEC);
                uintptr_t rt = root;
                dispatch_source_set_event_handler(updTimer, ^{
                    int32_t st = 0;
                    if (SMURead(rt + 0x3dc, &st, 4) && (st == 1 || st == 2)) {
                        *(int32_t *)(rt + 0x3dc) = 0; *(uint8_t *)(rt + 0x3e1) = 0;
                        if (updLog++ < 20) SMULog(@"   -> окно обновления игры подавлено (состояние было %d)", st);
                    }
                });
                dispatch_resume(updTimer);
                SMULog(@"   -> защита от окна «обновить игру» включена (root=0x%lx)", (unsigned long)rt);
            }
        }
        static BOOL ours = NO; static int dg = 0, bad = 0;
        { // Диагностика: сколько дней наград за вход игра разобрала из GameData.LoginReward (менеджер X+0x3a0, вектор [+8,+0x10), элемент 0x28 байт)
            uintptr_t X = 0, vb = 0, ve = 0; static long lastN = -2; static int lg = 0;
            if (SMUPtrOK(root) && SMURead(root + 0x9a0, &X, 8) && SMUPtrOK(X) && SMURead(X + 0x3a0 + 8, &vb, 8) && SMURead(X + 0x3a0 + 0x10, &ve, 8)) {
                long n = (ve >= vb && (ve - vb) % 0x28 == 0) ? (long)((ve - vb) / 0x28) : -1;
                if (n != lastN && lg++ < 8) { SMULog(@"   -> награды за вход в памяти игры: %ld дней (X=0x%lx begin=0x%lx end=0x%lx)", n, (unsigned long)X, (unsigned long)vb, (unsigned long)ve); SMULogFlush(); }
                lastN = n;
            }
        }
        { // Панель «Ежедневный бонус» рисует сетку только если «срок профиля» [profile+0x60] ещё не истёк (0x100382374: now > [+0x60] -> «ЗАГРУЗКА…»).
          // Игра продлевает срок после синхронизации профиля с сервером (+0x68 = 15 мин), в моке её нет — продлеваем сами, как это делает игра.
            uintptr_t pf = 0; uint64_t pe = 0, pttl = 0; uint8_t pj = 0xff; static int lp = 0; static uint64_t lastExt = 0;
            if (SMUPtrOK(root) && SMURead(root + 0x960, &pf, 8) && SMUPtrOK(pf) && SMURead(pf + 0x60, &pe, 8) && SMURead(pf + 0x68, &pttl, 8)) {
                SMURead(pf + 0x48, &pj, 1);
                // Документ профиля [+0x48] — Json::Value (jsoncpp: тип в байте +8 => pf+0x50). Тип 0 = null: панель считает профиль пустым (0x100382374)
                // и пишет «ЗАГРУЗКА…». Ответ сервера с документом профиля в моке не доходит до этого поля, поэтому кладём пустой JSON-объект
                // тем же способом, каким игра чистит поле (0x100382478: ctor 0x1012fd358, swap 0x1012fdb44, dtor 0x1012fd3f4), только с типом objectValue (7).
                uint8_t jt = 0xff; static int jl = 0;
                if (SMURead(pf + 0x50, &jt, 1) && jt == 0) {
                    void (*jctor)(void *, int) = (void (*)(void *, int))(0x1012fd358 + slide);
                    void (*jswap)(void *, void *) = (void (*)(void *, void *))(0x1012fdb44 + slide);
                    void (*jdtor)(void *) = (void (*)(void *))(0x1012fd3f4 + slide);
                    uint64_t tmpv[8] = {0};
                    jctor(tmpv, 7);
                    jswap((void *)(pf + 0x48), tmpv);
                    jdtor(tmpv);
                    uint8_t jt2 = 0xff; SMURead(pf + 0x50, &jt2, 1);
                    if (jl++ < 6) { SMULog(@"   -> профиль 0x%lx: документ профиля [+0x48] был null (тип 0) -> пустой объект, тип теперь %u — панель «Ежедневный бонус» перестаёт ждать загрузку", (unsigned long)pf, jt2); SMULogFlush(); }
                }
                uint64_t nm2 = (uint64_t)([[NSDate date] timeIntervalSince1970] * 1000.0);
                if (pe < nm2 + 30000 && pttl < 86400000ULL * 365) {
                    uint64_t ne = nm2 + (pttl ? pttl : 900000ULL);
                    *(uint64_t *)(pf + 0x60) = ne;
                    if (lp++ < 6) { SMULog(@"   -> профиль 0x%lx: срок данных [+0x60] %llu < now %llu (ttl=%llu, json-тип=%u) -> продлён до %llu", (unsigned long)pf, pe, nm2, pttl, pj, ne); SMULogFlush(); }
                    lastExt = nm2;
                }
            }
        }
        if (SMUPtrOK(root) && SMURead(root + 0x268, &C, 8) && SMUPtrOK(C) && SMURead(C + 0x58, &sy, 1) && SMURead(C + 0x60, &t60, 8) && SMURead(C + 0x68, &t68, 8) && SMURead(C + 0x70, &t70, 8)) {
            uint64_t nowms = (uint64_t)([[NSDate date] timeIntervalSince1970] * 1000.0);
            if (dg++ < 4) { SMULog(@"   -> часы игры: C=0x%lx synced=%u t60=%llu t68=%llu t70=%llu (сейчас %llu мс)", (unsigned long)C, sy, t60, t68, t70, nowms); SMULogFlush(); }
            if (sy == 0 || ours) {
                uint64_t (*tick)(void) = (uint64_t (*)(void))(0x10039f1c0 + slide);
                if (!ours) { *(uint64_t *)(C + 0x60) = nowms; *(uint64_t *)(C + 0x68) = tick(); }
                *(uint64_t *)(C + 0x70) = nowms; *(uint8_t *)(C + 0x58) = 1;
                if (!ours) { ours = YES; SMULog(@"   -> серверные часы игры были не синхронизированы — выставил текущее время (%llu мс)", nowms); SMULogFlush(); }
            }
        } else if (bad++ < 3) { SMULog(@"   -> часы игры: объект не готов (root=0x%lx C=0x%lx)", (unsigned long)root, (unsigned long)C); SMULogFlush(); }
    });
}

// Портал-ваучер в магазине: игра строит вкладку «Специальный» только из 52 записей (вектор менеджера M+0xc8), а определения Uncommon/Rare/Epic
// создаёт при загрузке GameData, но в список не кладёт. Поэтому показываем ваучер ПОДМЕНОЙ определения в видимой записи Portal_Mystery
// (запись H: [+0]=указатель на определение I, [+8]=его блок счётчиков = I-0x18, [+0x10]=счётчик «Забрать: N»).
// Подтверждено на устройстве: Mystery → Titan_ALL показывается как обычная карточка с красной кнопкой «Забрать: N».
static NSMutableDictionary *gPokeFound;          // имя → адрес определения (найдено в куче)
static uintptr_t gPokeMysH, gPokeMysI, gPokeVipH;   // gPokeVipH — штатная запись Portal_Vip_Silver (вкладка VIP)           // запись и исходное определение Mystery
static BOOL gPokeReady;
// ВИТРИНА (эксперимент): порталы со скриншотов Android-мода показываем при старте. Видимых записей типа «Специальный» у игры всего две,
// поэтому занимаем неиспользуемые записи Portal_Standard_11..15: их определение подменяется на специальное — вкладка определяет по определению.
static NSArray *SMUShowcase(void) { return @[]; }
static NSArray *SMUShowcaseSlots(void) { return @[]; }   // отдельные слоты не работают (вкладка берёт только записи своего списка) — витрина идёт очередью на месте Mystery
static NSMutableDictionary *gHNames;   // H записи → имя портала (все 52)
static NSMutableDictionary *gSlotH, *gSlotOrig, *gSlotShown;   // слот → H / исходное I / что показано
static NSString *gPokeShown;                     // оставлено для совместимости
static NSMutableDictionary *gPokeOrigSlotI;      // запасной H -> исходный I (чтобы безопасно вернуть при обнулении ваучеров)

// Привести запись Mystery в соответствие с ваучерами: показать первый портал с ваучером > 0, иначе вернуть Mystery.
static void SMUPokeApply(void) {
    if (!gPokeReady || !gPokeMysH) return;
    if (gPokeVipH) {   // Vip_Silver — настоящая запись: ваучер = её счётчик «Забрать: N» (0 — обычная карточка с ценой)
        int32_t nv = (int32_t)SMUPortalVoucherCount(@"Portal_Vip_Silver"), cur = -1; SMURead(gPokeVipH + 0x10, &cur, 4);
        if (cur != nv) { *(int32_t *)(gPokeVipH + 0x10) = nv; SMULog(@"   -> портал-ваучер: Portal_Vip_Silver счётчик %d -> %d", cur, nv); }
    }
    {   // витрина: каждому порталу — свой слот
        NSArray *sc = SMUShowcase(), *sl = SMUShowcaseSlots();
        for (NSUInteger k = 0; k < sc.count && k < sl.count; k++) {
            NSString *pn = sc[k][0], *slot = sl[k]; uintptr_t SH = (uintptr_t)[gSlotH[slot] unsignedLongLongValue];
            if (!SH || !gPokeFound[pn]) continue;
            NSInteger c = SMUPortalVoucherCount(pn);
            if (c > 0) {
                if (![gSlotShown[slot] isEqualToString:pn]) {
                    uintptr_t I2 = (uintptr_t)[gPokeFound[pn] unsignedLongLongValue];
                    uint64_t strong = 0; SMURead(I2 - 0x18 + 8, &strong, 8); *(uint64_t *)(I2 - 0x18 + 8) = strong + 1;
                    *(uint64_t *)(SH) = I2; *(uint64_t *)(SH + 8) = I2 - 0x18; gSlotShown[slot] = pn;
                }
                *(int32_t *)(SH + 0x10) = (int32_t)c;
                SMULog(@"   -> витрина: %@ показан на месте %@, «Забрать: %ld»", pn, slot, (long)c);
            } else if (gSlotShown[slot]) {
                uintptr_t oi = (uintptr_t)[gSlotOrig[slot] unsignedLongLongValue];
                *(uint64_t *)(SH) = oi; *(uint64_t *)(SH + 8) = oi - 0x18; *(int32_t *)(SH + 0x10) = 0; [gSlotShown removeObjectForKey:slot];
                SMULog(@"   -> витрина: %@ закончился, слот %@ возвращён", pn, slot);
            }
        }
    }
    // Держим MYSTERY BOX нетронутым, чтобы он не скрывался
    if (gPokeMysI) {
        uint64_t curMysI = 0;
        if (SMURead(gPokeMysH, &curMysI, 8) && curMysI != gPokeMysI) {
            *(uint64_t *)(gPokeMysH) = gPokeMysI;
            *(uint64_t *)(gPokeMysH + 8) = gPokeMysI - 0x18;
            *(int32_t *)(gPokeMysH + 0x10) = 0;
        }
    }

    // Собираем ВСЕ порталы с ваучером > 0 (без break — не «по одному»)
    NSMutableArray<NSDictionary *> *active = [NSMutableArray array];
    NSMutableArray *cands = [@[@"Portal_Uncommon", @"Portal_Rare", @"Portal_Epic", @"Portal_Legendary"] mutableCopy];
    for (NSArray *sc in SMUShowcase()) {
        if (![cands containsObject:sc[0]]) [cands addObject:sc[0]];
    }
    for (NSString *nm in cands) {
        NSInteger c = SMUPortalVoucherCount(nm);
        if (c > 0 && gPokeFound[nm]) {
            [active addObject:@{@"name": nm, @"count": @(c)}];
        }
    }

    // Берём доступные слоты H (кроме Mystery и Vip_Silver), отсортированные сверху вниз по адресу
    NSMutableArray<NSNumber *> *slots = [NSMutableArray array];
    for (NSNumber *hNum in gHNames) {
        uintptr_t hv = (uintptr_t)hNum.unsignedLongLongValue;
        if (hv == gPokeMysH || hv == gPokeVipH) continue;
        NSString *hn = gHNames[hNum];
        if ([hn hasPrefix:@"Portal_Standard_"] || [hn hasPrefix:@"Portal_Special_"] || [hn hasPrefix:@"Portal_Unlimited_"]) {
            [slots addObject:hNum];
        }
    }
    [slots sortUsingComparator:^NSComparisonResult(NSNumber *a, NSNumber *b) {
        return [a compare:b]; // если в UI порядок снизу вверх, поменяй на [b compare:a]
    }];

    for (NSUInteger i = 0; i < slots.count; i++) {
        uintptr_t H = (uintptr_t)slots[i].unsignedLongLongValue;
        if (i < active.count) {
            NSString *nm = active[i][@"name"];
            int32_t cnt = (int32_t)[active[i][@"count"] integerValue];
            uintptr_t I2 = (uintptr_t)[gPokeFound[nm] unsignedLongLongValue];
            uint64_t strong = 0;
            SMURead(I2 - 0x18 + 8, &strong, 8);
            *(uint64_t *)(I2 - 0x18 + 8) = strong + 1;
            *(uint64_t *)(H) = I2;
            *(uint64_t *)(H + 8) = I2 - 0x18;
            *(int32_t *)(H + 0x10) = cnt;
            SMULog(@"   -> портал-ваучер [слот %lu, H=0x%lx]: %@ («Забрать: %d»)", (unsigned long)i, (unsigned long)H, nm, cnt);
        } else {
            NSNumber *origNum = gPokeOrigSlotI[slots[i]];
            if (origNum) {
                uintptr_t oi = (uintptr_t)origNum.unsignedLongLongValue;
                *(uint64_t *)(H) = oi;
                *(uint64_t *)(H + 8) = oi - 0x18;
            }
            *(int32_t *)(H + 0x10) = 0;
        }
    }
    gPokeShown = active.count ? active.firstObject[@"name"] : nil;
    SMULogFlush();
}
static void SMUPokeConsume(NSString *pn) {   // после открытия ваучер уже списан — обновляем карточку
    if (gPokeShown && [pn isEqualToString:gPokeShown]) SMUPokeApply();
    else if (SMUPortalVoucherCount(pn) >= 0) SMUPokeApply();
}

// Однократно после загрузки: находим запись Mystery и определения Uncommon/Rare/Epic в куче (по vtable любого портала), подготавливаем их.
static void SMUR5InitAll(void);
static void SMUR5RestoreAll(void);
// Паучья операция переживает перезапуск игры: состояние (Id, timeStart/timeEnd — абсолютное время) лежит в настройках (smu_ops_state);
// после запуска игры пишем его в профиль в памяти (как при старте операции), поэтому на экране остаётся ровно столько, сколько реально осталось.
static void SMUOpsRestoreMemory(void) {
    NSDictionary *st = [[NSUserDefaults standardUserDefaults] objectForKey:@"smu_ops_state"];
    if (![st isKindOfClass:[NSDictionary class]] || [st[@"Id"] integerValue] <= 0) return;
    long sid = [st[@"Id"] integerValue], ts = [st[@"timeStart"] longValue], te = [st[@"timeEnd"] longValue], nowS = (long)time(NULL);
    typedef struct { uint64_t a, b, c; } SMUOpsSp3;
    intptr_t sl = _dyld_get_image_vmaddr_slide(0);
    SMUOpsSp3 (*getSp)(void) = (SMUOpsSp3 (*)(void))(0x10017d4b0 + sl);
    uintptr_t root = (uintptr_t)getSp().a, prof = 0; int32_t idv = 0;
    if (!root || !SMURead(root + 0x960, &prof, 8) || !prof || !SMURead(prof + 0x290, &idv, 4)) return;
    if (idv == (int32_t)sid) return; // уже на месте
    *(int32_t *)(prof + 0x290) = (int32_t)sid; *(int32_t *)(prof + 0x2b8) = (int32_t)(te - ts);
    *(double *)(prof + 0x2c0) = (double)te; *(double *)(prof + 0x2c8) = (double)ts;
    *(int32_t *)(prof + 0x2d4) = (int32_t)(sid / 100) - 1; *(int32_t *)(prof + 0x2d0) = -1;
    SMULog(@"   -> SpideyOps: операция %ld восстановлена после запуска, осталось %ld с", sid, MAX(0L, te - nowS)); SMULogFlush();
}
static void SMUPortalPoke(uintptr_t M, void *(*getName)(void *)) {
    static BOOL done = NO; if (done) return;
    uintptr_t b = 0, e = 0;
    if (!SMURead(M + 0xc8, &b, 8) || !SMURead(M + 0xd0, &e, 8) || !SMUPtrOK(b) || e < b || e - b > 16 * 4096) return;
    uint64_t vtI = 0; uintptr_t mysH = 0, mysI = 0, vipH = 0;
    for (uintptr_t el = b; el < e; el += 16) {
        uintptr_t H = 0, I = 0;
        if (!SMURead(el, &H, 8) || !SMUPtrOK(H) || !SMURead(H, &I, 8) || !SMUPtrOK(I)) continue;
        uint64_t v = 0; if (!SMURead(I, &v, 8) || v < 0x100000000ULL) continue;
        void *nm = getName((void *)I); if (!SMUPtrOK((uintptr_t)nm)) continue;
        NSString *name = SMUReadStdString((uintptr_t)nm); if (!name) continue;
        if (!vtI) vtI = v;
        if (!gHNames) gHNames = [NSMutableDictionary dictionary];
        if (!gPokeOrigSlotI) gPokeOrigSlotI = [NSMutableDictionary dictionary];
        gHNames[@(H)] = name;
        if (!gPokeOrigSlotI[@(H)]) gPokeOrigSlotI[@(H)] = @(I);
        if ([name isEqualToString:@"Portal_Mystery"]) { mysH = H; mysI = I; }
        if ([name isEqualToString:@"Portal_Vip_Silver"]) vipH = H;
        if ([SMUShowcaseSlots() containsObject:name]) { if (!gSlotH) { gSlotH = [NSMutableDictionary dictionary]; gSlotOrig = [NSMutableDictionary dictionary]; gSlotShown = [NSMutableDictionary dictionary]; }
            gSlotH[name] = @(H); gSlotOrig[name] = @(I); }
    }
    if (!vtI || !mysH) return;
    done = YES;
    NSMutableArray *want = [@[@"Portal_Uncommon", @"Portal_Rare", @"Portal_Epic", @"Portal_Legendary"] mutableCopy];
    for (NSArray *sc in SMUShowcase()) [want addObject:sc[0]];
    NSMutableDictionary *found = [NSMutableDictionary dictionary];
    vm_address_t addr = 0;
    while (found.count < want.count) {
        vm_size_t size = 0; vm_region_basic_info_data_64_t info; mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t obj;
        if (vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &cnt, &obj) != KERN_SUCCESS) break;
        if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE) && size < (512u << 20)) {
            size_t chunk = 1 << 20; uint8_t *buf = malloc(chunk);
            for (size_t off = 0; off < size && found.count < want.count; off += chunk) {
                size_t n = MIN(chunk, (size_t)size - off); vm_size_t got = 0;
                if (vm_read_overwrite(mach_task_self(), addr + off, n, (vm_address_t)buf, &got) != KERN_SUCCESS) continue;
                for (size_t i = 0; i + 8 <= got; i += 8) {
                    if (*(uint64_t *)(buf + i) != vtI) continue;
                    uintptr_t cand = (uintptr_t)addr + off + i;
                    uint64_t refs = 0; if (!SMURead(cand - 0x18 + 8, &refs, 8) || refs > 100000) continue;
                    uint64_t cvt = 0; if (!SMURead(cand - 0x18, &cvt, 8) || cvt < 0x100000000ULL) continue;
                    void *nm = getName((void *)cand); if (!SMUPtrOK((uintptr_t)nm)) continue;
                    NSString *name = SMUReadStdString((uintptr_t)nm);
                    if (name && [want containsObject:name] && !found[name]) found[name] = @(cand);
                }
            }
            free(buf);
        }
        addr += size;
    }
    // определения «загрузочных» порталов неполные: у видимых по +0x20 копия имени (std::string) и [+0x140]=1 — дописываем
    for (NSString *w in found) {
        uintptr_t I2 = (uintptr_t)[found[w] unsignedLongLongValue];
        uint64_t z[3] = {0, 0, 0}; SMURead(I2 + 0x20, z, 24);
        if (!z[0] && !z[1] && !z[2]) { uint64_t c[3]; if (SMURead(I2 + 8, c, 24) && (((uint8_t *)c)[23] & 0x80) == 0) memcpy((void *)(I2 + 0x20), c, 24); }
        uint64_t f140 = 0; if (SMURead(I2 + 0x140, &f140, 8) && f140 == 0) *(uint64_t *)(I2 + 0x140) = 1;
    }
    gPokeFound = found; gPokeMysH = mysH; gPokeMysI = mysI; gPokeVipH = vipH; gPokeReady = YES;
    // ЭКСПЕРИМЕНТ «витрина»: при каждом старте досыпаем ваучеры до начального количества
    for (NSArray *sc in SMUShowcase()) { NSInteger have = SMUPortalVoucherCount(sc[0]), want0 = [sc[1] integerValue]; if (have < want0) SMUPortalVoucherAdd(sc[0], want0 - have); }
    // РАЗВЕДКА СПИСКОВ (только чтение): ищем в куче массивы из 16-байтовых элементов, первое слово которых — указатель H известной записи.
    // По именам видно, из каких порталов состоит каждый список (список вкладки «Специальный» и т.д.). Отключается ключом smu_scan_off.
    if (![[NSUserDefaults standardUserDefaults] objectForKey:@"smu_scan_off"]) {
      NSDictionary *hnames = [gHNames copy];
      dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{   // в фоне, чтобы игра не подвисала; не дольше 8 секунд
        CFAbsoluteTime t0 = CFAbsoluteTimeGetCurrent();
        NSMutableSet *starts = [NSMutableSet set]; int lists = 0; vm_address_t ad = 0;
        while (lists < 4 && CFAbsoluteTimeGetCurrent() - t0 < 8.0) {
            vm_size_t size = 0; vm_region_basic_info_data_64_t info; mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t obj;
            if (vm_region_64(mach_task_self(), &ad, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &cnt, &obj) != KERN_SUCCESS) break;
            if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE) && size < (512u << 20)) {
                size_t chunk = 1 << 20; uint8_t *buf = malloc(chunk);
                for (size_t off = 0; off < size && lists < 4 && CFAbsoluteTimeGetCurrent() - t0 < 8.0; off += chunk) {
                    size_t n = MIN(chunk, (size_t)size - off); vm_size_t got = 0;
                    if (vm_read_overwrite(mach_task_self(), ad + off, n, (vm_address_t)buf, &got) != KERN_SUCCESS) continue;
                    for (size_t i = 0; i + 8 <= got && lists < 4; i += 8) {
                        uint64_t w = *(uint64_t *)(buf + i); if (w < 0x100000000ULL || !hnames[@(w)]) continue;
                        uintptr_t at = (uintptr_t)ad + off + i, st = at; uint64_t x = 0;
                        while (st >= 16 && SMURead(st - 16, &x, 8) && hnames[@(x)]) st -= 16;
                        if ([starts containsObject:@(st)]) continue; [starts addObject:@(st)];
                        size_t cap = malloc_size((void *)st) / 16; if (cap < 2 || cap > 128) continue;
                        NSMutableString *nm = [NSMutableString string]; int known = 0;
                        for (size_t k = 0; k < cap; k++) {   // ВСЕ места списка: имя записи или «?адрес»
                            uint64_t h = 0, c = 0; SMURead(st + k * 16, &h, 8); SMURead(st + k * 16 + 8, &c, 8);
                            NSString *nn = hnames[@(h)];
                            if (nn) { known++; [nm appendFormat:@"%@ ", [nn stringByReplacingOccurrencesOfString:@"Portal_" withString:@""]]; }
                            else [nm appendFormat:@"?%llx/%llx ", (unsigned long long)h, (unsigned long long)c];
                        }
                        if (known >= 2) { lists++; SMULog(@"   -> СПИСОК 0x%lx: мест %lu, известных записей %d: %@", (unsigned long)st, (unsigned long)cap, known, nm); }
                    }
                }
                free(buf);
            }
            ad += size;
        }
        SMULog(@"   -> РАЗВЕДКА СПИСКОВ: найдено %d, %.1f с", lists, CFAbsoluteTimeGetCurrent() - t0); SMULogFlush();
      });
    }
    SMULog(@"   -> портал-ваучер: готово (Mystery H=0x%lx, найдено определений: %@)", (unsigned long)mysH, [found allKeys]); SMULogFlush();
    for (NSNumber *dl in @[@6.0, @12.0, @25.0]) dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)([dl doubleValue] * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ SMUR5InitAll(); SMUR5RestoreAll(); });
    for (NSNumber *dl in @[@4.0, @10.0, @20.0, @40.0, @70.0]) dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)([dl doubleValue] * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ SMUOpsRestoreMemory(); });
    SMUPokeApply();
}

static void SMUFixTimerPortals(void) {
    static CFAbsoluteTime last = 0, t0 = 0;
    CFAbsoluteTime nowT = CFAbsoluteTimeGetCurrent();
    if (!t0) t0 = nowT;
    if (nowT - t0 < 12.0 || nowT - last < 5.0) return;   // не трогаем игру, пока она грузится
    last = nowT;
    dispatch_async(dispatch_get_main_queue(), ^{
        intptr_t slide = _dyld_get_image_vmaddr_slide(0);
        void *(*getMgr)(void) = (void *(*)(void))(0x1003d7444 + slide);
        void *(*getName)(void *) = (void *(*)(void *))(0x100228d18 + slide);
        void (*setTs)(void *, void *, int64_t) = (void (*)(void *, void *, int64_t))(0x1003eaf28 + slide);
        uint64_t vt = 0x101917458ULL + (uint64_t)slide;
        static NSMutableSet *logged; if (!logged) logged = [NSMutableSet set];
        uintptr_t M = (uintptr_t)getMgr();
        if (!SMUPtrOK(M)) return;
        // Вкладка «Специальный» (список строит 0x10079d618) пропускает Portal_Timer_*, пока [profile+0x200] == -1 (геттер 0x100389838).
        // Профиль: getSp().a = 0x10017d4b0, shared_ptr в [root+0x960]. Ставим «время последнего открытия» = давно, и портал попадает в список.
        {
            typedef struct { uint64_t a, b, c; } SMUTBig;
            SMUTBig (*getSp)(void) = (SMUTBig (*)(void))(0x10017d4b0 + slide);
            uintptr_t root = (uintptr_t)getSp().a, prof = 0; int64_t tsv = 0;
            if (SMUPtrOK(root) && SMURead(root + 0x960, &prof, 8) && SMUPtrOK(prof) && SMURead(prof + 0x200, &tsv, 8) && tsv == -1) {
                *(int64_t *)(prof + 0x200) = (int64_t)time(NULL) - 86400;
                SMULog(@"   -> профиль 0x%lx: [+0x200] (время таймерного портала) -1 -> сутки назад — портал подкрепления появится во вкладке «Специальный»", (unsigned long)prof);
                SMULogFlush();
            }
        }
        SMUPortalPoke(M, getName);   // портал-ваучер: один раз находим запись Mystery и определения Uncommon/Rare/Epic
        int seen = 0, vipSeen = 0;
        for (int vi = 0; vi < 2; vi++) {
            uintptr_t b = 0, e = 0;
            if (!SMURead(M + (vi ? 0xc8 : 0xb0), &b, 8) || !SMURead(M + (vi ? 0xd0 : 0xb8), &e, 8) || !SMUPtrOK(b) || e < b || e - b > 16 * 4096) continue;
            for (uintptr_t el = b; el < e; el += 16) {
                uintptr_t H = 0, I = 0;
                if (!SMURead(el, &H, 8) || !SMUPtrOK(H) || !SMURead(H, &I, 8) || !SMUPtrOK(I)) continue;
                uint64_t ivt = 0; if (!SMURead(I, &ivt, 8) || ivt < 0x100000000ULL) continue;
                void *nm = getName((void *)I);
                if (!SMUPtrOK((uintptr_t)nm)) continue;
                NSString *name = SMUReadStdString((uintptr_t)nm);
                {   // ДИАГНОСТИКА: дамп полей определения портала (I) и записи (H) — сравниваем видимые порталы в «Специальный» и невидимые.
                    static NSMutableSet *dumped; if (!dumped) dumped = [NSMutableSet set];
                    static int vecCnt[2]; static NSMutableString *allNames[2];
                    if (!allNames[vi]) allNames[vi] = [NSMutableString string];
                    NSArray *want = @[@"Portal_Uncommon", @"Portal_Rare", @"Portal_Epic", @"Portal_Legendary", @"Portal_Special_01", @"Portal_Special_02", @"Portal_Timer_00", @"Portal_Mystery", @"Portal_Unlimited_01", @"Portal_Standard_00", @"Portal_Vip_Silver", @"Portal_Event_01"];
                    if ([want containsObject:name] && ![dumped containsObject:name]) {
                        [dumped addObject:name];
                        NSMutableString *d = [NSMutableString string];
                        for (int o = 0; o < 0x170; o += 8) { uint64_t w = 0; if (SMURead(I + o, &w, 8)) [d appendFormat:@"%x:%llx ", o, w]; }
                        SMULog(@"   -> DUMP I %@ vec=%d I=0x%lx: %@", name, vi, (unsigned long)I, d);
                        NSMutableString *dh = [NSMutableString string];
                        for (int o = 0; o < 0x40; o += 8) { uint64_t w = 0; if (SMURead(H + o, &w, 8)) [dh appendFormat:@"%x:%llx ", o, w]; }
                        SMULog(@"   -> DUMP H %@ vec=%d H=0x%lx: %@", name, vi, (unsigned long)H, dh); SMULogFlush();
                    }
                    if (![dumped containsObject:[NSString stringWithFormat:@"n%d:%@", vi, name]] && vecCnt[vi] < 400) {
                        [dumped addObject:[NSString stringWithFormat:@"n%d:%@", vi, name]]; vecCnt[vi]++;
                        if ([name hasPrefix:@"Portal_"] && ![name hasPrefix:@"Portal_Event_"]) [allNames[vi] appendFormat:@"%@ ", name];
                        [allNames[vi] appendFormat:@"%@ ", name];
                        if (el + 16 >= e) { static BOOL sumDone[2]; if (!sumDone[vi]) { sumDone[vi] = YES; SMULog(@"   -> ВЕКТОР %d итого: элементов в векторе %lu, различных имён %d: %@", vi, (unsigned long)((e - b) / 16), vecCnt[vi], allNames[vi]); } }
                        if (NO) SMULog(@"   -> портал-вектор %d: уже %d имён; не-Event: %@", vi, vecCnt[vi], allNames[vi]);
                    }
                }
                if ([name hasPrefix:@"Portal_Vip"]) {
                    // VIP-порталы: экран (0x100798xxx) блокирует кнопку, если у определения стоит флаг «только платящим» (байт I+0xc8, геттер 0x10018a638)
                    // и пользователь не платящий (is_pau == 0, см. 0x10039e0c0). Снимаем флаг у самих определений VIP-порталов.
                    uint8_t fl = 0;
                    if (SMURead(I + 0xc8, &fl, 1) && fl != 0) {
                        *(uint8_t *)(I + 0xc8) = 0;
                        SMULog(@"   -> VIP-портал %@ (I=0x%lx): флаг «только платящим» [+0xc8] %u -> 0 — разблокирован", name, (unsigned long)I, fl); SMULogFlush();
                    }
                    vipSeen++;
                    continue;
                }
                if (![name hasPrefix:@"Portal_Timer_"]) continue;
                seen++;
                uintptr_t tm = 0; uint64_t tvt = 0;
                if (!SMURead(H + 0x28, &tm, 8) || !SMUPtrOK(tm) || !SMURead(tm, &tvt, 8) || tvt != vt) {
                    NSString *k = [name stringByAppendingString:@"/nomgr"];
                    if (![logged containsObject:k]) { [logged addObject:k]; SMULog(@"   -> таймер портала %@: у H=0x%lx нет менеджера таймера (поле=0x%lx) — пропуск", name, (unsigned long)H, (unsigned long)tm); SMULogFlush(); }
                    continue;
                }
                uintptr_t mapB = 0; if (!SMURead(tm + 0x38, &mapB, 8) || !SMUPtrOK(mapB)) continue;
                setTs((void *)tm, nm, (int64_t)time(NULL) - 86400);
                uintptr_t h2 = 0, o2 = 0, td = 0; int32_t rt = -1;
                if (SMURead(tm + 8, &h2, 8) && SMUPtrOK(h2) && SMURead(h2, &o2, 8) && SMUPtrOK(o2) && SMURead(o2 + 0x148, &td, 8) && SMUPtrOK(td) && SMURead(td + 0xc, &rt, 4) && rt > 0 && rt < 100000) {
                    *(int32_t *)(td + 0xc) = 0;
                    SMULog(@"   -> %@: ResetTime %d -> 0", name, rt); SMULogFlush();
                }
                if (![logged containsObject:name]) { [logged addObject:name]; SMULog(@"   -> таймер портала %@: время последнего открытия сброшено (H=0x%lx mgr=0x%lx)", name, (unsigned long)H, (unsigned long)tm); SMULogFlush(); }
            }
        }
        if (!vipSeen && ![logged containsObject:@"/novip"]) { [logged addObject:@"/novip"]; SMULog(@"   -> VIP-порталы (Portal_Vip*) в векторах менеджера инвентаря не найдены"); SMULogFlush(); }
        if (!seen && ![logged containsObject:@"/none"]) { [logged addObject:@"/none"]; SMULog(@"   -> таймер портала: Portal_Timer_* в векторах менеджера инвентаря не найдены"); SMULogFlush(); }
    });
}

// Сброс ежедневных заданий раз в 24 часа. Из разбора: корень игры = getSp().a (0x10017d4b0); массив заданий — [root+0x18],
// три элемента по 16 байт {объект, ctrl} (Bronze, Silver, Gold); у задания +0x18 тип, +0x44 цель, +0x48 статус (0 идёт, 2 выполнено, 3 забрано).
// Значение (Value) игра считает по своей дневной статистике, поэтому здесь сбрасывается статус.
static BOOL SMUResetDailyChallenges(void) {
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    SMUBig (*getSp)(void) = (SMUBig (*)(void))(0x10017d4b0 + slide);
    SMUBig sp = getSp();
    // Менеджер заданий = [root+0x9a0] + 0x278 (0x1003d7390 -> 0x1007b0f38), массив заданий — [менеджер+0x18]
    uintptr_t root = (uintptr_t)sp.a, arr = 0, x9a0 = 0;
    if (root && SMURead(root + 0x9a0, &x9a0, 8) && SMUPtrOK(x9a0)) root = x9a0 + 0x278; else root = 0;
    static int dumped = 0; BOOL dump = dumped < 3;
    if (dump) { dumped++; SMULog(@"      задания: root=0x%lx", (unsigned long)root); }
    if (!root || !SMURead(root + 0x18, &arr, 8) || !SMUPtrOK(arr)) { if (dump) SMULog(@"      задания: массив заданий не читается (менеджер=0x%lx)", (unsigned long)root); return NO; }
    if (dump) SMULog(@"      задания: массив=0x%lx", (unsigned long)arr);
    uintptr_t objs[3]; int32_t st[3], ty[3], tg[3]; BOOL ok = YES;
    for (int i = 0; i < 3; i++) {
        objs[i] = 0; st[i] = ty[i] = tg[i] = -9;
        if (!SMURead(arr + 16 * i, &objs[i], 8) || !objs[i]) { if (dump) SMULog(@"      задания: элемент %d пуст/не читается", i); ok = NO; continue; }
        SMURead(objs[i] + 0x48, &st[i], 4); SMURead(objs[i] + 0x18, &ty[i], 4); SMURead(objs[i] + 0x44, &tg[i], 4);
        if (dump) {
            uint32_t w[20] = {0}; SMURead(objs[i], w, 80);
            SMULog(@"      задания: [%d] obj=0x%lx статус=%d тип=%d цель=%d | слова: %x %x %x %x %x %x %x %x %x %x %x %x %x %x %x %x %x %x %x %x", i, (unsigned long)objs[i], st[i], ty[i], tg[i],
                   w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9], w[10], w[11], w[12], w[13], w[14], w[15], w[16], w[17], w[18], w[19]);
        }
        if (st[i] < 0 || st[i] > 3 || ty[i] < 0 || ty[i] > 0x1a || tg[i] <= 0 || tg[i] > 10000000) ok = NO;
    }
    if (dump) SMULogFlush();
    if (!ok) return NO;
    // Value хранится в дневной статистике по типу задания: обнуляем родным сеттером игры 0x1007aa328(задание, float); статус пишем как 0x1007a9c30 (+0x48).
    uintptr_t o0 = objs[0], o1 = objs[1], o2 = objs[2];
    void (^doReset)(void) = ^{
        void (*setValue)(uintptr_t, float) = (void (*)(uintptr_t, float))(0x1007aa328 + slide);
        uintptr_t os[3] = {o0, o1, o2};
        for (int i = 0; i < 3; i++) { *(int32_t *)(os[i] + 0x48) = 1; setValue(os[i], 0.0f); }
    };
    if ([NSThread isMainThread]) doReset(); else dispatch_sync(dispatch_get_main_queue(), doReset);
    SMULog(@"   -> задания сброшены: статусы %d/%d/%d -> 1, Value -> 0.0 (цели %d/%d/%d)", st[0], st[1], st[2], tg[0], tg[1], tg[2]);
    return YES;
}
// Согласование балансов: живые значения в памяти игры (cash = gCoinAddr-4, coins = gCoinAddr; они же уходят в inventory.cash/coins)
// считаются эталоном. Если Profile.Cash / Profile.Coins в копии Backup отличаются — приравниваем их к памяти.
static void SMUSyncBalances(void) {
    if (!gCoinAddr) return;
    int32_t cash = 0, coins = 0;
    if (!SMURead(gCoinAddr - 4, &cash, 4) || !SMURead(gCoinAddr, &coins, 4) || cash < 0 || coins < 0 || cash > 100000000 || coins > 1000000000) return;
    NSMutableDictionary *bp = [gSMUBackup[@"Profile"] isKindOfClass:[NSMutableDictionary class]] ? gSMUBackup[@"Profile"] : nil;
    if (!bp) return;
    BOOL ch = NO;
    if ([bp[@"Cash"] integerValue] != cash) { SMULog(@"   -> синхронизация: Profile.Cash %@ -> %d", bp[@"Cash"], cash); bp[@"Cash"] = @(cash); ch = YES; }
    if ([bp[@"Coins"] integerValue] != coins) { SMULog(@"   -> синхронизация: Profile.Coins %@ -> %d", bp[@"Coins"], coins); bp[@"Coins"] = @(coins); ch = YES; }
    if (ch) SMUSaveBackup();
}
// Сброс дневного лимита золотых врагов. Из разбора (0x10048e2e0..0x10048e32c): при загрузке профиля [profile+0x3e4] = min(Profile.DailyDefeatedYellowEnemies, значение
// из хранилища по ключу "DailyDefeatedYellowEnemiesCount" за сегодняшнюю дату); профиль = shared_ptr в [root+0x960]. Обнуляем счётчик в памяти.
static BOOL SMUResetYellowLimit(void) {
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    SMUBig (*getSp)(void) = (SMUBig (*)(void))(0x10017d4b0 + slide);
    uintptr_t root = (uintptr_t)getSp().a, prof = 0; int32_t cur = -1;
    // Загрузчик 0x10048ddc0 вызывается с this = [root+0x530] (0x100492214 -> 0x1005961f4), а не с профилем из [root+0x960].
    BOOL okp = SMUPtrOK(root) && SMURead(root + 0x530, &prof, 8) && SMUPtrOK(prof) && SMURead(prof + 0x3e4, &cur, 4) && cur >= 0 && cur <= 100000;
    static int diag = 0;
    if (!okp) { if (diag++ < 3) { SMULog(@"   -> лимит золотых врагов: объект не готов (root=0x%lx [root+0x530]=0x%lx счётчик=%d)", (unsigned long)root, (unsigned long)prof, cur); SMULogFlush(); } return NO; }
    uintptr_t a = prof + 0x3e4;
    dispatch_async(dispatch_get_main_queue(), ^{
        int32_t c0 = 0; if (SMURead(a, &c0, 4) && c0 != 0) *(int32_t *)a = 0;
    });
    for (NSNumber *dl in @[@2.0, @5.0, @9.0]) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(dl.doubleValue * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            int32_t c1 = 0; if (SMURead(a, &c1, 4) && c1 == cur && cur != 0) { *(int32_t *)a = 0; SMULog(@"   -> лимит золотых врагов откатился к %d — обнуляю снова", c1); }
        });
    }
    SMULog(@"   -> лимит золотых врагов сброшен: DailyDefeatedYellowEnemies %d -> 0 (объект 0x%lx)", cur, (unsigned long)prof);
    return YES;
}
static void SMUDailyResetTick(void) {
    // Сброс при смене суток по UTC (так же считает таймер «Осталось» в игре); при первом запуске новой сборки — сразу.
    static BOOL pending = NO;
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    long day = (long)floor([[NSDate date] timeIntervalSince1970] / 86400.0), last = (long)[ud integerForKey:@"smu_dc_day"];
    { long ly = (long)[ud integerForKey:@"smu_yl2_day"];
      static BOOL ylNote = NO; if (ly == day && !ylNote) { ylNote = YES; SMULog(@"   -> золотые враги: сегодня (сутки %ld) лимит уже сбрасывался", day); }
      if (ly != day && SMUResetYellowLimit()) { [ud setInteger:day forKey:@"smu_yl2_day"]; [ud synchronize]; SMULog(@"   -> золотые враги: сутки %ld (были %ld)", day, ly); } }
    if (last == day) return;
    if (SMUResetDailyChallenges()) { [ud setInteger:day forKey:@"smu_dc_day"]; [ud synchronize]; pending = NO; SMULog(@"   -> задания: сутки %ld (были %ld)", day, last); }
    else if (!pending) { pending = YES; SMULog(@"   -> задания: пора сбросить (сутки %ld, были %ld), но объекты заданий пока не готовы — повторю при следующем запросе", day, last); }
}

// Названия уровней командной силы показываются из таблицы локализации (в русской игре «Новичок» и «Стажёр»). Ищем эти строки UTF-8
// в памяти (целиком, между нулевыми байтами) и переписываем на месте, не меняя длину: «Новичок» (14 байт) -> «Rookie» + пробелы,
// «Стажёр» (12 байт) -> «Intermediate» (12 байт).
static int SMUPatchLeagueText(void) {
    static int gotA = 0, gotB = 0;
    const char *srcA = "\xD0\x9D\xD0\xBE\xD0\xB2\xD0\xB8\xD1\x87\xD0\xBE\xD0\xBA"; // Новичок
    const char *srcB = "\xD0\xA1\xD1\x82\xD0\xB0\xD0\xB6\xD1\x91\xD1\x80";           // Стажёр
    const char dstA[15] = "Rookie        ", dstB[13] = "Intermediate";
    vm_address_t addr = 0;
    while (1) {
        vm_size_t size = 0; vm_region_basic_info_data_64_t info; mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t obj;
        if (vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &cnt, &obj) != KERN_SUCCESS) break;
        if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE) && size < (512u << 20)) {
            size_t chunk = 1 << 20; uint8_t *buf = malloc(chunk + 64);
            for (size_t off = 0; off < size; off += chunk) {
                size_t n = MIN(chunk + 64, (size_t)size - off); vm_size_t got = 0;
                if (vm_read_overwrite(mach_task_self(), addr + off, n, (vm_address_t)buf, &got) != KERN_SUCCESS) continue;
                for (size_t i = 1; i + 16 <= got && i < chunk + 1; i++) {
                    if (buf[i] != 0xD0) continue;
                    BOOL isA = memcmp(buf + i, srcA, 14) == 0, isB = !isA && memcmp(buf + i, srcB, 12) == 0;
                    if (!isA && !isB) continue;
                    size_t L = isA ? 14 : 12;
                    if (buf[i - 1] != 0 || buf[i + L] != 0) continue; // только строка целиком
                    vm_write(mach_task_self(), (vm_address_t)(addr + off + i), (vm_offset_t)(isA ? dstA : dstB), (mach_msg_type_number_t)L);
                    if (isA) gotA++; else gotB++;
                    SMULog(@"   -> TierTitle: текст «%@» переписан по адресу 0x%lx", isA ? @"Новичок" : @"Стажёр", (unsigned long)(addr + off + i));
                }
            }
            free(buf);
        }
        addr += size;
    }
    return (gotA > 0 ? 1 : 0) + (gotB > 0 ? 1 : 0);
}

// Диагностика TierTitle: ищем в памяти объекты уровней командной силы (Leagues): два float подряд RangeStart/RangeEnd
// (4.0/29.9 и 30.0/79.9) по смещениям +0x18/+0x1c (так их читает 0x1001f99e8/0x1001f99f0). Логируем объект и строку по +0.
static void SMUScanTierObjects(void) {
    static BOOL done = NO; static int tries = 0; if (done || ++tries > 15) return;
    if (SMUPatchLeagueText() >= 2) done = YES;
    const float pairs[2][2] = {{4.0f, 29.9f}, {30.0f, 79.9f}};
    uint32_t keys[2][2]; memcpy(keys, pairs, sizeof keys);
    vm_address_t addr = 0; int found = 0, patched = 0;
    while (found < 12) {
        vm_size_t size = 0; vm_region_basic_info_data_64_t info; mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t obj;
        if (vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &cnt, &obj) != KERN_SUCCESS) break;
        if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE) && size < (512u << 20)) {
            size_t chunk = 1 << 20; uint8_t *buf = malloc(chunk + 64);
            for (size_t off = 0; off < size && found < 12; off += chunk) {
                size_t n = MIN(chunk + 64, (size_t)size - off); vm_size_t got = 0;
                if (vm_read_overwrite(mach_task_self(), addr + off, n, (vm_address_t)buf, &got) != KERN_SUCCESS) continue;
                for (size_t i = 0x18; i + 8 <= got && i < chunk + 0x18 && found < 12; i += 4) {
                    uint32_t a = *(uint32_t *)(buf + i), b = *(uint32_t *)(buf + i + 4);
                    for (int k = 0; k < 2; k++) if (a == keys[k][0] && b == keys[k][1]) {
                        uintptr_t o = addr + off + i - 0x18; uint32_t w[16] = {0}; SMURead(o, w, 64);
                        NSString *nm = SMUReadStdString(o);
                        found++;
                        // Название уровня — ключ локализации std::string (+0: ptr, +8: размер, +0x10: ёмкость|бит 63). Подменяем текст ключа на
                        // готовое название (если ключа нет в таблице, игра показывает сам текст). <30 — Rookie, 30..79.9 — Intermediate.
                        // Подмена ключа даёт в игре «error» (таблица локализации не знает такой ключ), поэтому возвращаем исходные ключи;
                        // сам текст меняется ниже, в таблице локализации (SMUPatchLeagueText).
                        NSString *orig = ([nm isEqualToString:@"Rookie"] && pairs[k][0] == 4.0f) ? @"STATICUI.LEAGUE_1_NAME.text" : ([nm isEqualToString:@"Intermediate"] && pairs[k][0] == 30.0f) ? @"STATICUI.LEAGUE_2_NAME.text" : nil;
                        uintptr_t dp = 0, cap = 0;
                        if (orig && SMURead(o, &dp, 8) && SMURead(o + 0x10, &cap, 8) && (cap >> 63) && dp && orig.length < (cap & 0x7fffffffffffffffULL)) {
                            const char *cs = orig.UTF8String; size_t L = strlen(cs); uint64_t nl = L;
                            vm_write(mach_task_self(), (vm_address_t)dp, (vm_offset_t)cs, (mach_msg_type_number_t)(L + 1));
                            vm_write(mach_task_self(), (vm_address_t)(o + 8), (vm_offset_t)&nl, 8);
                            SMULog(@"   -> TierTitle: ключ объекта 0x%lx возвращён: %@", (unsigned long)o, orig);
                        }
                    }
                }
            }
            free(buf);
        }
        addr += size;
    }
    SMULog(@"   -> TierTitle: найдено объектов %d, переименовано %d", found, patched); SMULogFlush();
}

// ---- Выдача награды портала прямо в памяти игры ----
// Менеджер инвентаря: функция 0x1003d7444. Вектор костюмов — mgr+0x38 (элементы по 16 байт: shared_ptr {obj, ctrl}).
// Имя костюма: obj+0 -> def, std::string по def+8 (геттер 0x100228d18). Поля костюма: +0x14 карты, +0x18 ранг, +0x28 множитель.
// Если костюма нет — вызываем загрузчик 0x1006dc588(mgr, std::string*) со строкой "имя:карты:ранг:время:множитель,..." для ВСЕХ костюмов
// (загрузчик собирает список заново из переданной строки).

// Командная сила по рарностям: 7 float в профиле base+0xd8..0xf4, порядок как в Backup _inventoryPower (Common, Rare1..5, Uncommon).
// Слот Common определяем по значению из Backup; Uncommon — слот 6 (если Common оказался в слоте 0, порядок совпадает с Backup).
static void SMUAddTeamPower(NSInteger ridx, float delta) {
    SMULoadBackupIfNeeded();
    { uintptr_t pa = SMUProfileCoinsAddr(); // профиль игры по корню игры [root+0x960]: надёжнее поиска по памяти
      if (pa) { if (pa != gCoinAddr) SMULog(@"   -> сила: профиль найден по объекту игры (баланс 0x%lx)", (unsigned long)pa); gCoinAddr = pa; } }
    NSDictionary *bp = [gSMUBackup[@"Profile"] isKindOfClass:[NSDictionary class]] ? gSMUBackup[@"Profile"] : nil;
    if (!gCoinAddr && bp) {
        int nh = 0; uintptr_t a = SMUFindCoinsByProfileLayout((int32_t)[bp[@"Cash"] integerValue], (int32_t)[bp[@"Coins"] integerValue], (int32_t)[bp[@"Keys"] integerValue], &nh);
        if (a) { gCoinAddr = a; gCoinExpected = (int32_t)[bp[@"Coins"] integerValue]; }
    }
    SMULoadBackupIfNeeded();
    if (!gCoinAddr) { int nh = 0; uintptr_t a = SMUFindProfileHeuristic(&nh); if (a) gCoinAddr = a; }
    if (!gCoinAddr) { SMULog(@"   -> сила: профиль в памяти не найден — не меняю"); return; }
    uintptr_t base = gCoinAddr - 0x100; float fl[7] = {0};
    if (!SMURead(base + 0xd8, fl, 28)) return;
    float want = [bp[@"_inventoryPower"][@"Common"] floatValue];
    int c = -1, nz = 0;
    for (int i = 0; i < 7; i++) { if (fl[i] != 0) nz++; if (c < 0 && want > 0 && fl[i] == want) c = i; }
    if (c < 0 && nz == 1) for (int i = 0; i < 7; i++) if (fl[i] != 0) c = i;
    if (c < 0 && SMULoadPowerSlot() >= 0 && fl[SMULoadPowerSlot()] > 0) c = SMULoadPowerSlot();
    if (c < 0 && want > 0) { float best = 1e9f; for (int i = 0; i < 7; i++) if (fl[i] > 0 && fabsf(fl[i] - want) < best) { best = fabsf(fl[i] - want); c = i; } }
    int slot = ridx > 0 ? (c == 0 ? (int)ridx : -1) : c;
    SMULog(@"   -> сила по рарностям: %.1f %.1f %.1f %.1f %.1f %.1f %.1f (Common из Backup %.1f, слот Common %d) -> слот %d", fl[0], fl[1], fl[2], fl[3], fl[4], fl[5], fl[6], want, c, slot);
    // Порядок слотов — по редкости (Common, Uncommon, Rare1..Rare5): подтверждён логом (Common 11.0 в слоте 0, _R5 19.0 в слоте 6).
    // Если слот Common по Backup определить не удалось — берём слот по индексу редкости.
    if (slot < 0 && ridx >= 0 && ridx < 7) { slot = (int)ridx; SMULog(@"   -> сила: слот по индексу редкости %ld", (long)ridx); }
    if (slot < 0) return;
    *(float *)(base + 0xd8 + 4 * slot) = fl[slot] + delta;
    SMULog(@"   -> командная сила (слот %d): %.1f -> %.1f", slot, fl[slot], fl[slot] + delta);
    double tot = delta;
    for (int i = 0; i < 7; i++) tot += fl[i];
    SMUUpdateCurrentLeague(tot);
}
static NSString *SMUReadStdString(uintptr_t sp) {
    uint8_t b17 = 0; if (!SMURead(sp + 0x17, &b17, 1)) return nil;
    uintptr_t ptr = sp; size_t len = b17;
    if (b17 & 0x80) { if (!SMURead(sp, &ptr, 8) || !SMURead(sp + 8, &len, 8)) return nil; }
    if (len == 0 || len > 128) return nil;
    char buf[129] = {0}; if (!SMURead(ptr, buf, len)) return nil;
    return [NSString stringWithUTF8String:buf];
}
// Есть ли в базе определений игры костюм с таким именем. Из разбора краша: загрузчик создаёт объект и ищет определение по имени
// (0x1007b0760: менеджер данных из 0x10017d4b0 -> 0x100596270, ключ — std::string); если определения нет, указатель нулевой и
// 0x1007938ec падает на чтении def+0x1e0. Возвращает 1 — есть, 0 — нет.
static int SMUCostumeDefExists(NSString *name, intptr_t slide) {
    SMUBig (*getSp)(void) = (SMUBig (*)(void))(0x10017d4b0 + slide);
    void *(*getDefMgr)(void *) = (void *(*)(void *))(0x100596270 + slide);
    SMUBig (*look)(void *, void *) = (SMUBig (*)(void *, void *))(0x1007b0760 + slide);
    SMUBig sp = getSp();
    void *dm = getDefMgr((void *)(uintptr_t)sp.a);
    if (!dm) return -1;
    NSData *d = [name dataUsingEncoding:NSUTF8StringEncoding];
    char *mem = malloc(d.length + 1); memcpy(mem, d.bytes, d.length); mem[d.length] = 0;
    uint64_t key[3] = { (uint64_t)(uintptr_t)mem, (uint64_t)d.length, (uint64_t)(d.length + 1) | (1ULL << 63) };
    SMUBig r = look(dm, key);
    free(mem);
    return r.a ? 1 : 0;
}
// Количество расходника в памяти игры: менеджер инвентаря 0x1003d7444, поиск предмета по имени 0x1006db98c(mgr, std::string*)
// -> shared_ptr {obj, ctrl}; счётчик — int32 по obj+0x10 (геттер 0x1002cf5a0). Возвращает адрес счётчика или 0.
static uintptr_t SMUConsumableCountAddr(NSString *name) {
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    void *(*getMgr)(void) = (void *(*)(void))(0x1003d7444 + slide);
    SMUBig (*look)(void *, void *) = (SMUBig (*)(void *, void *))(0x1006db98c + slide);
    __block uintptr_t res = 0;
    void (^go)(void) = ^{
        void *mgr = getMgr(); if (!mgr) return;
        NSData *d = [name dataUsingEncoding:NSUTF8StringEncoding];
        char *mem = malloc(d.length + 1); memcpy(mem, d.bytes, d.length); mem[d.length] = 0;
        uint64_t key[3] = { (uint64_t)(uintptr_t)mem, (uint64_t)d.length, (uint64_t)(d.length + 1) | (1ULL << 63) };
        SMUBig r = look(mgr, key);
        free(mem);
        if (r.a) res = (uintptr_t)r.a + 0x10;
    };
    if ([NSThread isMainThread]) go(); else dispatch_sync(dispatch_get_main_queue(), go);
    return res;
}
// Уровень усиления в памяти игры: менеджер 0x1003d7444, поиск по имени 0x1006dbc04(mgr, std::string*) -> shared_ptr {obj, ctrl};
// уровень — int32 по obj+0 (геттер 0x1005e4754). Имена: Powerup_Hammer / _Magneto / _Shield / _StatsMultiplier.
// Выдача одной награды вида "cash:N" / "coins:N" / "Consumable_X:N" (Portal_* пока только в лог). Значения в памяти страхуются от отката в 2/5/9 с.
static NSString *SMUGrantCostumeInGame(NSString *name, NSInteger amount);
// Поиск определения портала по Name в GameData.json (Portals/*/…, в том числе Special и Vip).
static NSDictionary *SMUFindPortalDef(id o, NSString *name) {
    if ([o isKindOfClass:[NSDictionary class]]) {
        if ([o[@"Name"] isEqualToString:name] && o[@"RewardObject"]) return o;
        for (id v in [o allValues]) { NSDictionary *r = SMUFindPortalDef(v, name); if (r) return r; }
    } else if ([o isKindOfClass:[NSArray class]]) {
        for (id v in o) { NSDictionary *r = SMUFindPortalDef(v, name); if (r) return r; }
    }
    return nil;
}
// Награда-портал из ежедневного бонуса ("Portal_X:N"): N раз открываем портал по его таблице из GameData.json —
// по одному взвешенному выбору из каждой непустой группы RewardObject; костюм выдаётся тем же путём, что и при открытии портала.
// OpenPortal.php и SMUGrantCostumeNow не изменяются, вызывается только готовая обёртка SMUGrantCostumeInGame.
static void SMUGrantPortalReward(NSString *pname, int32_t n) {
    // Награда-портал ежедневного бонуса ("Portal_X:N"): N раз открываем портал сразу — по одному выбору из каждой непустой группы RewardObject.
    // Режим «уникальность»: костюмы, которые бонус уже выдавал (smu_portal_given), пропускаем, пока в группе есть невыданные; когда выданы все — выбор по весам.
    static id gd = nil;
    if (!gd) { NSData *d = SMULoadResource(@"GameData.json"); gd = d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:nil] : @0; }
    if ([pname isEqualToString:@"Portal_Uncommon"] || [pname isEqualToString:@"Portal_Rare"] || [pname isEqualToString:@"Portal_Epic"] || [pname isEqualToString:@"Portal_Legendary"] || [pname isEqualToString:@"Portal_Vip_Silver"] || [pname isEqualToString:@"Portal_Vip_Gold"] || [pname isEqualToString:@"Portal_Vip_Platinum"] || [pname isEqualToString:@"Portal_Titan"] || [pname isEqualToString:@"Portal_Titan1"] || [pname isEqualToString:@"Portal_Titan2"] || [pname isEqualToString:@"Portal_Titan3"] || [pname isEqualToString:@"Portal_Titan4"] || [pname isEqualToString:@"Portal_Titan5"] || [pname isEqualToString:@"Portal_Titan6"] || [pname isEqualToString:@"Portal_Titan_ALL"] || [pname isEqualToString:@"Portal_Unlimited_08"] || [pname isEqualToString:@"Portal_Unlimited_09"] || [pname isEqualToString:@"Portal_Unlimited_10"] || [pname isEqualToString:@"Portal_Unlimited_11"] || [pname isEqualToString:@"Portal_Unlimited_12"] || [pname isEqualToString:@"Portal_Unlimited_13"]) {   // вместо костюма — сам портал: карточка «Забрать: N» во вкладке «Специальный»
        SMUPortalVoucherAdd(pname, MAX((int32_t)n, (int32_t)1));
        SMULog(@"   -> ежедневный бонус: выдан портал %@ x%d (карточка в «Специальный»)", pname, (int)MAX((int32_t)n, (int32_t)1));
        SMUPokeApply();
        return;
    }
    NSDictionary *def = [gd isKindOfClass:[NSDictionary class]] ? SMUFindPortalDef(gd[@"Portals"] ?: gd, pname) : nil;
    if (!def) { id ex = [NSJSONSerialization JSONObjectWithData:[kSMUExtraSpecialJSON dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil]; def = SMUFindPortalDef(ex, pname); }
    NSArray *groups = [def[@"RewardObject"] isKindOfClass:[NSArray class]] ? def[@"RewardObject"] : nil;
    if (!groups) { SMULog(@"   -> ежедневный бонус: портал %@ не найден в GameData.json — награда не выдана", pname); return; }
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSMutableArray *given = [[ud arrayForKey:@"smu_portal_given"] mutableCopy] ?: [NSMutableArray array];
    for (int32_t i = 0; i < MAX((int32_t)n, (int32_t)1); i++) {
        for (id g in groups) {
            if (![g isKindOfClass:[NSArray class]] || [g count] == 0) continue;
            NSMutableArray *cand = [NSMutableArray array];
            for (NSArray *e in g) {
                if (![e isKindOfClass:[NSArray class]] || e.count < 2) continue;
                NSString *nm = [[e[0] componentsSeparatedByString:@":"] firstObject];
                if (![nm hasPrefix:@"Costume_"] || ![given containsObject:nm]) [cand addObject:e];
            }
            BOOL allGiven = (cand.count == 0);
            if (allGiven) for (NSArray *e in g) if ([e isKindOfClass:[NSArray class]] && e.count >= 2) [cand addObject:e];
            if (!cand.count) continue;
            double tot = 0; for (NSArray *e in cand) tot += [e[1] doubleValue];
            double r = ((double)arc4random() / (double)UINT32_MAX) * tot, acc = 0; NSString *pick = nil;
            for (NSArray *e in cand) { acc += [e[1] doubleValue]; pick = e[0]; if (r <= acc) break; }
            NSArray *pp = [pick componentsSeparatedByString:@":"];
            if (pp.count != 2) continue;
            NSInteger cnt = [pp[1] integerValue];
            if ([pp[0] hasPrefix:@"Costume_"]) {
                NSString *e = SMUGrantCostumeInGame(pp[0], cnt);
                SMULog(@"   -> ежедневный бонус: портал %@ -> костюм %@ x%ld%@%@", pname, pp[0], (long)cnt, allGiven ? @" (все уже выдавались — повтор)" : @" (уникальный)", e ? [@" — ОШИБКА: " stringByAppendingString:e] : @"");
                if (!e && ![given containsObject:pp[0]]) [given addObject:pp[0]];
            } else {
                SMULog(@"   -> ежедневный бонус: портал %@ -> %@", pname, pick);
                NSMutableDictionary *tmp = [NSMutableDictionary dictionary];
                SMUGrantRewardString(pick, tmp);
            }
        }
    }
    [ud setObject:given forKey:@"smu_portal_given"]; [ud synchronize];
}
static void SMUGrantRewardString(NSString *rw, NSMutableDictionary *iv) {
    NSArray *pr = [rw componentsSeparatedByString:@":"];
    if (pr.count != 2) return;
    int32_t n = (int32_t)[pr[1] intValue]; NSString *k = pr[0];
    if ([k isEqualToString:@"coins"] || [k isEqualToString:@"cash"]) {
        BOOL cash = [k isEqualToString:@"cash"];
        NSString *e = SMUAddCurrency(cash, n);
        if (!gCoinAddr) {
            NSUserDefaults *pud = [NSUserDefaults standardUserDefaults]; NSString *pk = cash ? @"smu_pending_cash" : @"smu_pending_coins";
            [pud setInteger:[pud integerForKey:pk] + n forKey:pk]; [pud synchronize];
            SMULog(@"   -> ежедневный бонус: +%d %@ отложено (баланс в памяти ещё не найден)", n, cash ? @"ISO-8" : @"пузырьков");
            return;
        }
        if (!e && gCoinAddr) {
            uintptr_t ca = cash ? gCoinAddr - 4 : gCoinAddr; int32_t now = 0; SMURead(ca, &now, 4); int32_t was = now - n, want = now;
            for (NSNumber *dl in @[@2.0, @5.0, @9.0]) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(dl.doubleValue * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    int32_t cur = 0; if (SMURead(ca, &cur, 4) && cur == was) { *(int32_t *)ca = want; SMULog(@"   -> %@ откатились к %d — выставляю %d", k, cur, want); }
                });
            }
        }
        SMULog(@"   -> ежедневный бонус: +%d %@ (%@)", n, cash ? @"ISO-8" : @"пузырьков", e ?: @"ok");
    } else if ([k hasPrefix:@"Consumable_"]) {
        uintptr_t ca = SMUConsumableCountAddr(k); int32_t c0 = 0;
        if (ca && SMURead(ca, &c0, 4) && c0 >= 0 && c0 < 100000) {
            *(int32_t *)ca = c0 + n; int32_t was = c0, want = c0 + n;
            SMULog(@"   -> ежедневный бонус: %@ %d -> %d", k, c0, c0 + n);
            for (NSNumber *dl in @[@2.0, @5.0, @9.0]) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(dl.doubleValue * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    int32_t cur = 0; if (SMURead(ca, &cur, 4) && cur == was) { *(int32_t *)ca = want; SMULog(@"   -> %@ откатился к %d — выставляю %d", k, cur, want); }
                });
            }
        } else SMULog(@"   -> ежедневный бонус: %@ — счётчик в памяти не найден", k);
    } else if ([k hasPrefix:@"Portal_"]) {
        SMUGrantPortalReward(k, n);
    } else SMULog(@"   -> ежедневный бонус: награда %@ не поддерживается (пропущена)", rw);
}

// ДИАГНОСТИКА акций: список событий менеджера событий игры (вектор по менеджеру+0x120, элементы по 16 байт: указатель на событие + счётчик).
// Менеджер даёт функция 0x1003d6de0; Id события — строка по событие+0x10. Пишем в лог, сколько событий игра разобрала из ответа GetEvents.
// ===== Особая акция (SocialMap): привязка ресурсов к текущей главе =====
// Глава считается так же, как для события в GetEvents: events.json -> Special {Epoch, PeriodDays, Order}; сейчас идёт Order[(недель с Epoch) % N].
// Файлы: symbiote -> levels_symbiote.dat + strings_symbiote.dat; 2099_1/2/3 -> levels_2099_N.dat + strings_2099.dat.
// Первая миссия главы и контрольные суммы файлов берутся из special_missions.json (Chapters[глава].First, Levels[глава], Strings[глава|"2099"]).
static uint32_t SMUCRC32Data(NSData *d) {
    static uint32_t t[256]; static dispatch_once_t o;
    dispatch_once(&o, ^{ for (uint32_t i = 0; i < 256; i++) { uint32_t c = i; for (int k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1); t[i] = c; } });
    uint32_t c = 0xFFFFFFFFu; const uint8_t *p = (const uint8_t *)d.bytes;
    for (NSUInteger i = 0; i < d.length; i++) c = t[(c ^ p[i]) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}
// Доступность особой акции: _current_league >= 2 (лига «Experienced», сила команды от 80). Без привязки к Rookie.
static BOOL SMUSpecialLeagueOK(void) {
    // Лига = max(живая лига игры [profile+0x334], копия профиля _current_league): копия обновляется только при RankUp и может отставать.
    id bp = gSMUBackup[@"Profile"];
    NSInteger bk = [bp isKindOfClass:[NSDictionary class]] ? [bp[@"_current_league"] integerValue] : 0, live = -1;
    {
        typedef struct { uint64_t a, b, c; } SMULgBig2;
        SMULgBig2 (*getSp)(void) = (SMULgBig2 (*)(void))(0x10017d4b0 + _dyld_get_image_vmaddr_slide(0));
        uintptr_t root = (uintptr_t)getSp().a, prof = 0; int32_t cur = -1;
        if (root && SMURead(root + 0x960, &prof, 8) && prof && SMURead(prof + 0x334, &cur, 4) && cur >= 0 && cur < 32) live = cur;
    }
    static NSInteger lastB = -99, lastL = -99;
    if (bk != lastB || live != lastL) { lastB = bk; lastL = live; SMULog(@"   -> лига для особой акции: в игре=%ld (-1 = не прочитана), в копии профиля=%ld, нужно >= 2", (long)live, (long)bk); }
    return MAX(bk, live) >= 2;
}
// r128: 2099 пока отключена (визуально не готова). Включается "enable_2099": true в smu_mock.json; код 2099 не тронут.
static NSArray *SMUSpecialOrder(NSArray *ord) {
    id e = SMUConfig()[@"enable_2099"];
    if ([e isKindOfClass:[NSNumber class]] && [e boolValue]) return ord;
    NSMutableArray *r = [NSMutableArray array];
    for (id c in ord) if ([c isKindOfClass:[NSString class]] && [c isEqualToString:@"symbiote"]) [r addObject:c];
    return r;
}
static NSDictionary *SMUSpecialInfo(void) {
    NSData *ed = SMULoadResource(@"events.json");
    id ev = ed ? [NSJSONSerialization JSONObjectWithData:ed options:0 error:nil] : nil;
    NSDictionary *sp = [ev isKindOfClass:[NSDictionary class]] && [ev[@"Special"] isKindOfClass:[NSDictionary class]] ? ev[@"Special"] : nil;
    NSArray *ord = [sp[@"Order"] isKindOfClass:[NSArray class]] ? SMUSpecialOrder(sp[@"Order"]) : nil;
    if (!ord.count) return nil;
    NSDateFormatter *d2 = [NSDateFormatter new]; d2.dateFormat = @"yyyy-MM-dd"; d2.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0]; d2.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    NSDate *epd = [d2 dateFromString:sp[@"Epoch"] ?: @"2026-10-19"];
    double sep = epd ? [epd timeIntervalSince1970] : 1792368000.0, sper = MAX(1, [sp[@"PeriodDays"] integerValue]) * 86400.0;
    double now = [[NSDate date] timeIntervalSince1970];
    NSInteger sc = now < sep ? 0 : (NSInteger)floor((now - sep) / sper);
    NSString *ck = ord[(NSUInteger)(sc % (NSInteger)ord.count)];
    NSString *lv = [NSString stringWithFormat:@"levels_%@.dat", ck];
    NSString *st = [ck isEqualToString:@"symbiote"] ? @"strings_symbiote.dat" : @"strings_2099.dat";
    id first = nil; int64_t wantL = 0, wantS = 0; BOOL hasL = NO, hasS = NO;
    NSData *md = SMULoadResource(@"special_missions.json");
    id sm = md ? [NSJSONSerialization JSONObjectWithData:md options:0 error:nil] : nil;
    if ([sm isKindOfClass:[NSDictionary class]]) {
        id c1 = [sm[@"Chapters"] isKindOfClass:[NSDictionary class]] ? sm[@"Chapters"][ck] : nil;
        if ([c1 isKindOfClass:[NSDictionary class]]) first = c1[@"First"];
        id l1 = [sm[@"Levels"] isKindOfClass:[NSDictionary class]] ? sm[@"Levels"][ck] : nil;
        id s1 = [sm[@"Strings"] isKindOfClass:[NSDictionary class]] ? sm[@"Strings"][[ck isEqualToString:@"symbiote"] ? @"symbiote" : @"2099"] : nil;
        if (l1) { wantL = [l1 longLongValue]; hasL = YES; } if (s1) { wantS = [s1 longLongValue]; hasS = YES; }
    }
    if (!first) first = [sp[@"Chapters"] isKindOfClass:[NSDictionary class]] ? sp[@"Chapters"][ck] : nil;
    static NSString *logged;   // подробный отчёт один раз на главу
    if (!logged || ![logged isEqualToString:ck]) {
        logged = ck;
        NSData *ld = SMULoadResource(lv), *sd = SMULoadResource(st);
        NSString *lc = !ld ? @"ФАЙЛА НЕТ" : !hasL ? @"CRC в манифесте нет" : ((int32_t)SMUCRC32Data(ld) == (int32_t)wantL ? @"CRC совпал" : @"CRC НЕ совпал");
        NSString *sc2 = !sd ? @"ФАЙЛА НЕТ" : !hasS ? @"CRC в манифесте нет" : ((int32_t)SMUCRC32Data(sd) == (int32_t)wantS ? @"CRC совпал" : @"CRC НЕ совпал");
        SMULog(@"   -> особая акция: глава %@ (№%ld) → %@ [%@], %@ [%@], первая миссия %@, лига>=2: %@", ck, (long)sc, lv, lc, st, sc2, first ?: @"?", SMUSpecialLeagueOK() ? @"да" : @"нет");
    }
    return @{@"key": ck, @"index": @(sc), @"levels": lv, @"strings": st, @"first": first ?: @0};
}

// r111: подмена файлов игры levels.bar / spiderman_strings.bar на levels_<глава>.dat / strings_2099.dat из smu_server для глав 2099_*.
// Игра грузит их из data_final при старте (без запросов к серверу), поэтому ответ мока на них не влияет. Перехват fopen/open/stat (dyld interpose).
// Для главы symbiote файлы не трогаем. Смена главы вступает в силу после перезапуска игры.
static const char *SMUBarRedirect(const char *path, char *buf, size_t n) {
    if (!path) return path;
    size_t L = strlen(path); BOOL isLv = NO, isSt = NO;
    if (L >= 10 && strcmp(path + L - 10, "levels.bar") == 0 && (L == 10 || path[L - 11] == '/')) isLv = YES;
    else if (L >= 21 && strcmp(path + L - 21, "spiderman_strings.bar") == 0 && (L == 21 || path[L - 22] == '/')) isSt = YES;
    static __thread int busy;
    if (!isLv && !isSt && L >= 15 && strncmp(path + L - 14, "file", 4) == 0 && path[L - 15] == '/' && strcmp(path + L - 4, ".dat") == 0) {
        // r113: игра хранит levels.bar / spiderman_strings.bar как data_final/fileNNNNNN.dat — определяем по размеру оригинала
        static __thread int busy2; struct stat sb;
        if (!busy2 && stat(path, &sb) == 0) {
            if (sb.st_size == 6102442) isLv = YES; else if (sb.st_size == 3566676) isSt = YES;
            else if (sb.st_size >= 1000000 && sb.st_size <= 12000000) { // r114: архив строк узнаём по сигнатуре "QM\x06\x08" и имени "spiderman_text_" в заголовке (размер у каждой версии свой)
                static NSMutableDictionary *sig; static dispatch_once_t o3; dispatch_once(&o3, ^{ sig = [NSMutableDictionary dictionary]; });
                NSString *key = [NSString stringWithUTF8String:path]; NSNumber *hit;
                @synchronized (sig) { hit = sig[key]; }
                if (!hit) {
                    unsigned char hb[96]; ssize_t got = 0; int fd = open(path, O_RDONLY);
                    if (fd >= 0) { got = read(fd, hb, sizeof hb); close(fd); }
                    BOOL ok = got >= 64 && hb[0] == 'Q' && hb[1] == 'M' && hb[2] == 6 && hb[3] == 8 && memmem(hb, (size_t)got, "spiderman_text_", 15) != NULL;
                    hit = @(ok); @synchronized (sig) { sig[key] = hit; }
                    if (ok) { busy2 = 1; @autoreleasepool { SMULog(@"   -> DIAG архив строк (QM/spiderman_text_) найден: %@ размер %lld", key.lastPathComponent, (long long)sb.st_size); } busy2 = 0; }
                }
                if ([hit boolValue]) isSt = YES;
            }
            static NSMutableSet *big; static dispatch_once_t o2; dispatch_once(&o2, ^{ big = [NSMutableSet set]; });
            if (sb.st_size > 1000000) { busy2 = 1; @autoreleasepool { NSString *ps = [NSString stringWithUTF8String:path]; BOOL fresh = NO; @synchronized (big) { if (![big containsObject:ps]) { [big addObject:ps]; fresh = YES; } } if (fresh) SMULog(@"   -> DIAG файл игры %@ размер %lld%@", ps.lastPathComponent, (long long)sb.st_size, isLv ? @" (= levels)" : isSt ? @" (= strings)" : @""); } busy2 = 0; }
        }
    }
    if (!isLv && !isSt) { // r112 диагностика: какие файлы игра открывает из data_final / *.bar / *.dat (первые 120 разных путей)
        if (!busy && (strstr(path, "data_final") || strstr(path, ".bar") || strstr(path, "levels") || strstr(path, "strings"))) {
            busy = 1;
            @autoreleasepool {
                static NSMutableSet *seen; static int cnt = 0; static dispatch_once_t o; dispatch_once(&o, ^{ seen = [NSMutableSet set]; });
                NSString *ps = [NSString stringWithUTF8String:path];
                BOOL fresh = NO; @synchronized (seen) { if (ps && cnt < 120 && ![seen containsObject:ps]) { [seen addObject:ps]; cnt++; fresh = YES; } }
                if (fresh && ![ps containsString:@"smu_"] ) SMULog(@"   -> DIAG игра открывает: %@", ps);
            }
            busy = 0;
        }
        return path;
    }
    if (busy) return path;
    busy = 1;
    const char *res = path;
    @autoreleasepool {
        NSDictionary *inf = SMUSpecialInfo();
        NSString *ck = inf[@"key"];
        static int lg = 0;
        if (ck.length && ![ck isEqualToString:@"symbiote"]) {
            NSString *p = SMUResourcePath(isLv ? inf[@"levels"] : inf[@"strings"]);
            if (p.length && [[NSFileManager defaultManager] fileExistsAtPath:p]) {
                strlcpy(buf, p.UTF8String, n); res = buf;
                if (lg++ < 12) SMULog(@"   -> файл игры подменён (глава %@): %s -> %@", ck, path, p);
            } else if (lg++ < 12) SMULog(@"   -> файл игры НЕ подменён (нет файла для главы %@): %s", ck, path);
        } else if (lg++ < 4) SMULog(@"   -> файл игры %s оставлен как есть (глава %@)", path, ck ?: @"?");
    }
    busy = 0;
    return res;
}
static FILE *smu_bar_fopen(const char *path, const char *mode) { char b[1024]; return fopen(SMUBarRedirect(path, b, sizeof b), mode); }
static int smu_bar_open(const char *path, int flags, ...) {
    char b[1024]; mode_t m = 0;
    if (flags & O_CREAT) { va_list ap; va_start(ap, flags); m = (mode_t)va_arg(ap, int); va_end(ap); }
    return open(SMUBarRedirect(path, b, sizeof b), flags, m);
}
static int smu_bar_stat(const char *path, struct stat *st) { char b[1024]; return stat(SMUBarRedirect(path, b, sizeof b), st); }
static int smu_bar_access(const char *path, int mode) { char b[1024]; return access(SMUBarRedirect(path, b, sizeof b), mode); }
#define SMU_INTERPOSE_BAR(rep, old) __attribute__((used)) static struct { const void *r; const void *o; } _smu_bar_##old __attribute__((section("__DATA,__interpose"))) = { (const void *)(unsigned long)&rep, (const void *)(unsigned long)&old }
SMU_INTERPOSE_BAR(smu_bar_fopen, fopen);
SMU_INTERPOSE_BAR(smu_bar_open, open);
SMU_INTERPOSE_BAR(smu_bar_stat, stat);
SMU_INTERPOSE_BAR(smu_bar_access, access);
/* r120 ДИАГНОСТИКА: игра формирует строки "load object mesh %s ..." через sprintf, но лог-приёмник их не пишет.
   Перехватываем sprintf (variadic -> vsprintf) и пишем в smu_mock.log имя меша; последняя такая строка перед вылетом = виновник. */
static int smu_bar_sprintf(char *buf, const char *fmt, ...) {
    static __thread int inl = 0;
    va_list ap; va_start(ap, fmt);
    int r = vsprintf(buf, fmt, ap);
    va_end(ap);
    if (!inl && fmt && fmt[0] == 'l' && strncmp(fmt, "load object mesh", 16) == 0) {
        inl = 1;
        static int cnt = 0;
        if (cnt++ < 3000) SMULog(@"GAME mesh: %s", buf);
        inl = 0;
    }
    return r;
}
SMU_INTERPOSE_BAR(smu_bar_sprintf, sprintf);

/* r122 ДИАГНОСТИКА: ищем имена моделей 2099 в контейнерах data_final (имена в QM-контейнере лежат открытым текстом).
   Результат в smu_mock.log строками "SCAN ...". Работает в фоне через 10 секунд после старта, один раз. */
static void SMUScanDataFinal(void) {
    @autoreleasepool {
        NSString *dir = [[[NSBundle mainBundle] bundlePath] stringByAppendingPathComponent:@"data_final"];
        NSArray *fs = [[[NSFileManager defaultManager] contentsOfDirectoryAtPath:dir error:NULL] sortedArrayUsingSelector:@selector(compare:)];
        SMULog(@"SCAN: старт, файлов %lu", (unsigned long)fs.count);
        /* r126: считаем имена *.bdae в каждом файле (проверка, что имена хранятся открытым текстом) и выводим имена, содержащие "2099"/"VenomWorld" */
        const size_t CH = 4u << 20, OV = 128;
        char *buf = (char *)malloc(CH + OV);
        NSMutableSet *seen = [NSMutableSet set]; NSMutableString *allList = [NSMutableString string];
        for (NSString *fn in fs) {
            if (![fn hasPrefix:@"file"] || ![fn hasSuffix:@".dat"]) continue;
            FILE *fp = fopen([[dir stringByAppendingPathComponent:fn] fileSystemRepresentation], "rb");
            if (!fp) continue;
            int nb = 0, n2099 = 0, nvw = 0; size_t keep = 0; long base = 0; NSMutableSet *perFile = [NSMutableSet set];
            NSMutableArray *ex = [NSMutableArray array];
            for (;;) {
                size_t r = fread(buf + keep, 1, CH, fp);
                if (r == 0) break;
                size_t tot = keep + r;
                for (size_t i = 5; i + 1 <= tot; i++) {
                    if (buf[i] == 'b' && i + 4 < tot + 0 && memcmp(buf + i - 1, ".bdae", 5) == 0) {
                        size_t e = i + 4; size_t st = i - 1;
                        while (st > 0 && (isalnum((unsigned char)buf[st - 1]) || buf[st - 1] == '_' || buf[st - 1] == '-')) st--;
                        if (e > tot || i < OV / 4 && st == 0) continue;
                        nb++;
                        char nm[130]; size_t ln = e - st + 0; if (ln > 120) ln = 120; memcpy(nm, buf + st, ln); nm[ln] = 0;
                        { NSString *kk = [NSString stringWithUTF8String:nm]; if (kk && ![perFile containsObject:kk]) { [perFile addObject:kk]; [allList appendFormat:@"%@\t%@\n", fn, kk]; } }
                        if (strstr(nm, "2099")) { n2099++; NSString *k = [NSString stringWithUTF8String:nm]; if (k && ![seen containsObject:k] && seen.count < 80) { [seen addObject:k]; [ex addObject:k]; } }
                        else if (strstr(nm, "VenomWorld")) nvw++;
                    }
                }
                keep = tot > OV ? OV : tot;
                memmove(buf, buf + tot - keep, keep);
                base += (long)(tot - keep);
            }
            fclose(fp);
            if (nb) SMULog(@"SCAN %@: bdae=%d с \"2099\"=%d VenomWorld=%d %@", fn, nb, n2099, nvw, ex.count ? [ex componentsJoinedByString:@","] : @"");
        }
        free(buf);
        { /* r127: полный список имён .bdae по архивам -> Documents/smu_bdae_list.txt */
            NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
            NSString *lp = [docs stringByAppendingPathComponent:@"smu_bdae_list.txt"];
            BOOL okw = [allList writeToFile:lp atomically:YES encoding:NSUTF8StringEncoding error:NULL];
            SMULog(@"SCAN: список моделей записан в %@ (%lu байт, ok=%d)", lp, (unsigned long)allList.length, okw);
        }
        SMULog(@"SCAN: готово");
    }
}
__attribute__((constructor)) static void SMUScanStart(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC), dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{ SMUScanDataFinal(); });
}

static void SMUEventsDiag(const char *tag) {
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    void *(*getEm)(void) = (void *(*)(void))(0x1003d6de0 + slide);
    __block uintptr_t em = 0;
    void (^go)(void) = ^{ em = (uintptr_t)getEm(); };
    if ([NSThread isMainThread]) go(); else dispatch_sync(dispatch_get_main_queue(), go);
    uintptr_t b = 0, e = 0;
    if (!em || !SMURead(em + 0x120, &b, 8) || !SMURead(em + 0x128, &e, 8) || e < b || (e - b) / 16 > 1000) {
        SMULog(@"   -> события в памяти игры (%s): менеджер не читается (em=0x%lx)", tag, (unsigned long)em); return;
    }
    NSMutableString *ids = [NSMutableString string];
    for (uintptr_t el = b; el < e && el < b + 16 * 20; el += 16) {
        uintptr_t ob = 0; if (!SMURead(el, &ob, 8) || !ob) continue;
        NSString *id1 = SMUReadStdString(ob + 0x10);
        uint32_t ty = 0; uint8_t f238 = 0, f239 = 0; SMURead(ob + 8, &ty, 4); SMURead(ob + 0x238, &f238, 1); SMURead(ob + 0x239, &f239, 1);
        // «Дней осталось»: виртуальный метод события +0x18 (0x1003d4ce8) — по нему игра решает, годится ли событие для слота особой акции (>= 1).
        long days = -9999; { uintptr_t vt = 0, fn = 0; if (SMURead(ob, &vt, 8) && vt && SMURead(vt + 0x18, &fn, 8) && fn) {
            __block long dv = 0; long (*cf)(void *) = (long (*)(void *))fn; void *obp = (void *)ob;
            void (^cb)(void) = ^{ dv = cf(obp); }; if ([NSThread isMainThread]) cb(); else dispatch_sync(dispatch_get_main_queue(), cb); days = dv; SMULog(@"   -> vtable события %@: vt=0x%lx метод+0x18=0x%lx (без слайда)", id1 ?: @"?", (unsigned long)(vt - slide), (unsigned long)(fn - slide)); } }
        uint64_t tS = 0, tE = 0; SMURead(ob + 0x28, &tS, 8); SMURead(ob + 0x30, &tE, 8);
        [ids appendFormat:@"%@(тип %u, дней=%ld, ф238=%u, ф239=%u, старт=%llu, конец=%llu) ", id1 ?: @"?", ty, days, f238, f239, (unsigned long long)tS, (unsigned long long)tE];
    }
    {   // внутренний список менеджера +0xb8 (узлы: next=[node], shared_ptr события=[node+0x28]) — из него слот выбирает кандидата
        uintptr_t nd = 0; SMURead(em + 0xb8, &nd, 8); NSMutableString *bl = [NSMutableString string]; int cnt = 0;
        while (nd && cnt < 30) { uintptr_t evp = 0, nx = 0; SMURead(nd + 0x28, &evp, 8); SMURead(nd, &nx, 8);
            NSString *bid = evp ? SMUReadStdString(evp + 0x10) : nil; uint32_t bty = 0; if (evp) SMURead(evp + 8, &bty, 4);
            [bl appendFormat:@"%@(тип %u) ", bid ?: @"?", bty]; cnt++; nd = nx; }
        SMULog(@"   -> список +0xb8 (%s): %d шт. [%@]", tag, cnt, bl);
    }
    {   // слот «особой акции» менеджера (+0x180/+0x188: shared_ptr) — из него кнопка ОСОБАЯ АКЦИЯ берёт событие (0x100365510)
        uintptr_t sp0 = 0, sp1 = 0; SMURead(em + 0x180, &sp0, 8); SMURead(em + 0x188, &sp1, 8);
        NSString *sid = sp0 ? SMUReadStdString(sp0 + 0x10) : nil;
        SMULog(@"   -> слот особой акции (%s): ptr=0x%lx id=%@", tag, (unsigned long)sp0, sid ?: @"(пусто)");
    }
    SMULog(@"   -> события в памяти игры (%s): %lu шт. [%@]", tag, (unsigned long)((e - b) / 16), ids);
}
static uintptr_t SMUPowerupLevelAddr(NSString *name) {
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    void *(*getMgr)(void) = (void *(*)(void))(0x1003d7444 + slide);
    SMUBig (*look)(void *, void *) = (SMUBig (*)(void *, void *))(0x1006dbc04 + slide);
    __block uintptr_t res = 0;
    void (^go)(void) = ^{
        void *mgr = getMgr(); if (!mgr) return;
        NSData *d = [name dataUsingEncoding:NSUTF8StringEncoding];
        char *mem = malloc(d.length + 1); memcpy(mem, d.bytes, d.length); mem[d.length] = 0;
        uint64_t key[3] = { (uint64_t)(uintptr_t)mem, (uint64_t)d.length, (uint64_t)(d.length + 1) | (1ULL << 63) };
        SMUBig r = look(mgr, key);
        free(mem);
        if (r.a) res = (uintptr_t)r.a;
    };
    if ([NSThread isMainThread]) go(); else dispatch_sync(dispatch_get_main_queue(), go);
    return res;
}
static void SMUStoreCostumeLine(NSString *sid, NSString *line);
static NSString *SMUGrantCostumeNow(NSString *name, NSInteger amount, BOOL allowAdd) {
    SMULog(@"   -> портал: выдача %@ x%ld — начало", name, (long)amount); SMULogFlush();
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    void *(*getMgr)(void) = (void *(*)(void))(0x1003d7444 + slide);
    uintptr_t mgr = (uintptr_t)getMgr();
    SMULog(@"      менеджер инвентаря: 0x%lx", (unsigned long)mgr); SMULogFlush();
    if (!mgr) return @"менеджер инвентаря не найден";
    uintptr_t b = 0, e = 0;
    if (!SMURead(mgr + 0x38, &b, 8) || !SMURead(mgr + 0x40, &e, 8) || !b || e < b || (e - b) / 16 > 5000) return @"вектор костюмов не читается";
    NSMutableString *all = [NSMutableString string];
    uintptr_t found = 0;
    for (uintptr_t it = b; it < e; it += 16) {
        uintptr_t obj = 0, def = 0;
        if (!SMURead(it, &obj, 8) || !obj || !SMURead(obj, &def, 8) || !def) continue;
        NSString *n = SMUReadStdString(def + 8);
        if (!n) continue;
        int32_t cards = 0, rank = 0; float mult = 0;
        SMURead(obj + 0x14, &cards, 4); SMURead(obj + 0x18, &rank, 4); SMURead(obj + 0x28, &mult, 4);
        if ([n isEqualToString:name]) found = obj;
        SMULog(@"      костюм в памяти: %@ карты=%d ранг=%d x%.1f", n, cards, rank, mult);
        { // хвост «,seed,20» берём из последней копии Backup.php, если она есть
            NSString *bs = [gSMUBackup[@"Inventory"][@"Costumes"] isKindOfClass:[NSDictionary class]] ? gSMUBackup[@"Inventory"][@"Costumes"][n] : nil;
            NSString *tail = @"";
            if ([bs isKindOfClass:[NSString class]]) { NSArray *tp = [bs componentsSeparatedByString:@","]; (void)tp; /* запятая в записи ломает загрузчик: он режет строку по "," на записи */ }
            [all appendFormat:@"%@:%d:%d:%ld:%.6f%@,", n, cards, rank, (long)time(NULL), mult, tail]; }
    }
    if (found) {
        int32_t cards = 0, rk = 0; SMURead(found + 0x14, &cards, 4); SMURead(found + 0x18, &rk, 4);
        if (!SMURankRuleFor(name, rk)) {
            // Максимальный ранг: лишние карты превращаются в пузырьки (VialExtraDuplicate за карту).
            int32_t extra = (int32_t)(amount * [SMURanksTable(SMURarityIndex(name))[@"VialExtraDuplicate"] integerValue]);
            SMULoadBackupIfNeeded();
            if (!gCoinAddr) { int nh = 0; uintptr_t a = SMUFindProfileHeuristic(&nh); if (a) gCoinAddr = a; }
            int32_t lc = 0;
            if (gCoinAddr && SMURead(gCoinAddr, &lc, 4) && lc >= 0 && lc < 100000000) { *(int32_t *)gCoinAddr = lc + extra; SMULog(@"   -> портал: %@ на максимальном ранге, %ld карт -> %d пузырьков (%d -> %d)", name, (long)amount, extra, lc, lc + extra); }
            else SMULog(@"   -> портал: %@ на максимальном ранге, карты -> %d пузырьков, но баланс в памяти не найден", name, extra);
            return nil;
        }
        *(int32_t *)(found + 0x14) = cards + (int32_t)amount;
        SMULog(@"   -> портал: костюм %@ уже есть, карты %d -> %d", name, cards, (int)(cards + amount));
        { // Сразу пишем костюм в inventory.Costumes профиля сервера (строка ID:cards:rank:timestamp:spidey_power,seed,stamina)
          int32_t rk2 = 0; float m2 = 0; SMURead(found + 0x18, &rk2, 4); SMURead(found + 0x28, &m2, 4);
          NSString *old = [[SMUProfile shared] costumeLineForId:name]; NSString *tail = nil;
          if (!old) { id c = gSMUBackup[@"Inventory"][@"Costumes"]; if ([c isKindOfClass:[NSDictionary class]]) old = c[name]; }
          if (old) { NSArray *tp = [old componentsSeparatedByString:@","]; if (tp.count >= 3) tail = [NSString stringWithFormat:@"%@,%@", tp[1], tp[2]]; }
          if (!tail) tail = [NSString stringWithFormat:@"%u,%ld", 1000000 + arc4random_uniform(9000000), (long)[SMURanksTable(SMURarityIndex(name))[@"StaminaAmount"][0] integerValue]];
          NSString *ln = [NSString stringWithFormat:@"%@:%d:%d:%ld:%.6f,%@", name, cards + (int32_t)amount, rk2, (long)time(NULL), m2, tail];
          SMUStoreCostumeLine(name, ln); SMULog(@"   -> inventory.Costumes[%@] = %@", name, ln); }
        return nil;
    }
    SMULogFlush();
    if (!allowAdd) return @"NEW";
    if (!all.length) return @"список костюмов пуст — не рискую";
    { int ex = SMUCostumeDefExists(name, slide);
      SMULog(@"      определение костюма %@ в базе игры: %@", name, ex == 1 ? @"есть" : (ex == 0 ? @"НЕТ" : @"не проверено")); SMULogFlush();
      if (ex == 0) return @"в базе игры нет определения этого костюма (иначе игра вылетит) — нужно настоящее имя из данных игры"; }
    float newMult = [SMURanksTable(SMURarityIndex(name))[@"RankPower"][0] floatValue];
    [all appendFormat:@"%@:0:1:%ld:%.6f", name, (long)time(NULL), newMult];
    NSData *d = [all dataUsingEncoding:NSUTF8StringEncoding];
    char *mem = malloc(d.length + 1); memcpy(mem, d.bytes, d.length); mem[d.length] = 0;
    uint64_t sw[3] = { (uint64_t)(uintptr_t)mem, (uint64_t)d.length, (uint64_t)(d.length + 1) | (1ULL << 63) };
    // раскладка libc++ (long): [0]=ptr, [8]=size, [16]=cap|1<<63
    void (*load)(uintptr_t, void *) = (void (*)(uintptr_t, void *))(0x1006dc588 + slide);
    SMULog(@"      вызываю загрузчик костюмов, строка: %@", all); SMULogFlush();
    void *swp = (void *)sw;
    void (^go)(void) = ^{ load(mgr, swp); };
    if ([NSThread isMainThread]) go(); else dispatch_sync(dispatch_get_main_queue(), go);
    SMULog(@"   -> портал: костюма %@ не было, добавлен (карты %ld, ранг 1, x%.1f)", name, (long)amount, newMult);
    for (NSNumber *dl in @[@0.2, @1.5, @4.0]) dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)([dl doubleValue] * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ SMUR5RestoreAll(); }); // загрузчик перечитывает всех — возвращаем состояние _R5
    // карты выдаём отдельно, после регистрации (в строке для нового паука 0 карт — как в сохранении игры)
    { uintptr_t b2 = 0, e2 = 0; SMURead(mgr + 0x38, &b2, 8); SMURead(mgr + 0x40, &e2, 8);
      for (uintptr_t it = b2; it && it < e2; it += 16) { uintptr_t o = 0, df = 0;
          if (!SMURead(it, &o, 8) || !o || !SMURead(o, &df, 8) || !df) continue;
          if ([SMUReadStdString(df + 8) isEqualToString:name]) { int32_t cc = 0; SMURead(o + 0x14, &cc, 4); *(int32_t *)(o + 0x14) = cc + (int32_t)amount; SMULog(@"      карты нового костюма: %d -> %d", cc, (int)(cc + amount)); break; } } }
    SMUAddTeamPower(SMURarityIndex(name), newMult);
    return nil;
}
// ---- Регистрация нового костюма через JSON-профиль (без вызова нативного загрузчика, который роняет игру) ----
// Строка костюма: "ID:cards:rank:timestamp:spidey_power,seed,stamina" (spidey_power = RankPower[0], stamina = StaminaAmount[0] из Ranks).
// Запись идёт в inventory["Costumes"] (не "_inventory") профиля сервера, копию Backup.php и документ профиля, который отдаётся игре.
static NSString *SMUNewCostumeLine(NSString *sid) {
    NSDictionary *t = SMURanksTable(SMURarityIndex(sid));
    return [NSString stringWithFormat:@"%@:0:1:%ld:%.6f,%u,%ld", sid, (long)time(NULL), [t[@"RankPower"][0] doubleValue],
            1000000 + arc4random_uniform(9000000), (long)[t[@"StaminaAmount"][0] integerValue]];
}
static void SMUStoreCostumeLine(NSString *sid, NSString *line) {
    [[SMUProfile shared] setCostumeLine:line forId:sid];
    SMULoadBackupIfNeeded();
    NSMutableDictionary *inv = [gSMUBackup[@"Inventory"] isKindOfClass:[NSMutableDictionary class]] ? gSMUBackup[@"Inventory"] : nil;
    if (inv) {
        NSMutableDictionary *c = [inv[@"Costumes"] isKindOfClass:[NSDictionary class]] ? [inv[@"Costumes"] mutableCopy] : [NSMutableDictionary dictionary];
        c[sid] = line; inv[@"Costumes"] = c; SMUSaveBackup();
    }
}
// Возвращает строку костюма для ответа портала. Новый — создаётся (0 карт, ранг 1); уже записанный — +amount карт (на максимальном
// ранге вместо карт — пузырьки, *vials). memoryOwned: костюм уже есть в памяти игры (карты там прибавлены отдельно).
static NSString *SMUPortalRegisterCostume(NSString *sid, NSInteger amount, BOOL memoryOwned, NSInteger *vials) {
    NSString *line = [[SMUProfile shared] costumeLineForId:sid];
    if (!line) { SMULoadBackupIfNeeded(); id c = gSMUBackup[@"Inventory"][@"Costumes"]; if ([c isKindOfClass:[NSDictionary class]]) line = c[sid]; }
    if (!line) {
        line = SMUNewCostumeLine(sid);
        SMUStoreCostumeLine(sid, line);
        SMULog(@"   -> портал: НОВЫЙ костюм записан в профиль: %@", line);
        return line;
    }
    NSMutableArray *parts = [[line componentsSeparatedByString:@":"] mutableCopy];
    if (parts.count < 5) return line;
    NSInteger cards = [parts[1] integerValue], rank = [parts[2] integerValue];
    if (!SMURankRuleFor(sid, rank)) {
        if (vials) *vials = amount * [SMURanksTable(SMURarityIndex(sid))[@"VialExtraDuplicate"] integerValue];
        SMULog(@"   -> портал: %@ на максимальном ранге — карты в пузырьки: %ld", sid, (long)(vials ? *vials : 0));
        return line;
    }
    parts[1] = @(cards + amount).stringValue;
    line = [parts componentsJoinedByString:@":"];
    SMUStoreCostumeLine(sid, line);
    SMULog(@"   -> портал: %@ уже есть в профиле, карты %ld -> %ld", sid, (long)cards, (long)(cards + amount));
    return line;
}
// Если костюм уже есть — карты прибавляются сразу. Если нет — загрузчик костюмов вызывается через 3 секунды на главном потоке,
// когда анимация портала уже идёт (загрузчик рассылает событие «инвентарь изменился», во время запроса это опасно).
static NSString *SMUGrantCostumeInGame(NSString *name, NSInteger amount) {
    NSString *r = SMUGrantCostumeNow(name, amount, NO);
    // Паука нет в памяти игры (или память не прочиталась) — записываем в inventory.Costumes сразу, в момент запроса открытия портала.
    if (r && ![r isEqualToString:@"NEW"]) { SMULog(@"   -> портал: память игры недоступна (%@) — костюм записываю в профиль", r); SMUPortalRegisterCostume(name, amount, NO, NULL); return r; }
    if (![r isEqualToString:@"NEW"]) return r;
    SMUPortalRegisterCostume(name, amount, NO, NULL); // безопасная регистрация через JSON-профиль
    SMULog(@"   -> портал: костюма %@ нет, добавлю через 3 сек", name); SMULogFlush();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        NSString *e = SMUGrantCostumeNow(name, amount, YES);
        if (e) SMULog(@"   -> портал: выдача не удалась: %@", e);
        SMULogFlush();
    });
    return nil;
}
// Безграничные (_R5): строка 6 секций "ID:cards:rank:ts:power:xp,seed,stamina". Только профиль JSON — память игры и загрузчик не трогаем.
static NSInteger SMUR5Pieces(NSString *sid) {
    NSString *line = [[SMUProfile shared] costumeLineForId:sid];
    NSArray *p = line ? [line componentsSeparatedByString:@":"] : nil;
    return p.count >= 6 ? [p[5] integerValue] : 0;   // "0.000000:950,seed,20" -> 950
}
// pieces — число фрагментов (в настоящих сохранениях хранится в 6-й секции: "ID:0:0:0:0.000000:950,seed,20"); unlock — собран (ранг 1, множитель 19).
static NSInteger gR5CardsAdd = 0;   // сколько карт добавить при ближайшей записи строки
static void SMUR5Register(NSString *sid, NSInteger pieces, BOOL unlock) {
    NSString *line = [[SMUProfile shared] costumeLineForId:sid];
    NSMutableArray *p = line ? [[line componentsSeparatedByString:@":"] mutableCopy] : nil;
    if (p.count == 5) { // собранный герой: "ID:cards:rank:ts:power,seed,stamina" -> разворачиваем в 6 секций
        NSArray *t5 = [p[4] componentsSeparatedByString:@","];
        NSString *pw = t5.count > 0 ? t5[0] : @"0.000000";
        NSString *tl5 = t5.count > 2 ? [NSString stringWithFormat:@"0,%@,%@", t5[1], t5[2]] : @"0,1234567,20";
        p[4] = pw; [p addObject:tl5];
    }
    if (p.count < 6) p = [NSMutableArray arrayWithArray:@[sid, @"0", @"0", @"0", @"0.000000", [NSString stringWithFormat:@"0,%u,20", 1000000 + arc4random_uniform(9000000)]]];
    if (gR5CardsAdd > 0) { p[1] = [NSString stringWithFormat:@"%ld", (long)([p[1] integerValue] + gR5CardsAdd)]; gR5CardsAdd = 0; }
    NSArray *tail = [p[5] componentsSeparatedByString:@","];
    NSString *seed = tail.count > 1 ? tail[1] : [NSString stringWithFormat:@"%u", 1000000 + arc4random_uniform(9000000)];
    NSString *st = tail.count > 2 ? tail[2] : @"20";
    p[5] = [NSString stringWithFormat:@"%ld,%@,%@", (long)pieces, seed, st];
    if (unlock) {
        double rp = [SMURanksTable(SMURarityIndex(sid))[@"RankPower"][0] doubleValue];
        p[2] = @"1"; p[3] = @"0"; p[4] = [NSString stringWithFormat:@"%.6f", rp];
    } else { p[2] = @"0"; p[3] = @"0"; p[4] = @"0.000000"; }   // не собран: ранг 0 (выдача могла записать ранг 1)
    // Собранный герой без остатка хранится 5-секционно, как у остальных: "ID:0:1:0:19.000000,seed,20" (6-я секция — только пока фрагменты > 0).
    if ([p[2] integerValue] >= 1 && pieces <= 0) { p[4] = [NSString stringWithFormat:@"%@,%@,%@", p[4], seed, st]; [p removeLastObject]; }
    NSString *nl = [p componentsJoinedByString:@":"];
    SMUStoreCostumeLine(sid, nl);
    SMULog(@"   -> R5: %@ = %@", sid, nl);
}
// Подгоняем объект героя в памяти игры под запись профиля (загрузчик создаёт его с рангом 1): ранг/множитель/карты выставляем после регистрации.
static BOOL SMUR5ApplyMem(NSString *name, int32_t rank, float mult, BOOL initR) {
        intptr_t slide = _dyld_get_image_vmaddr_slide(0);
        void *(*getMgr)(void) = (void *(*)(void))(0x1003d7444 + slide);
        uintptr_t mgr = (uintptr_t)getMgr(), b = 0, e = 0;
        if (!mgr || !SMURead(mgr + 0x38, &b, 8) || !SMURead(mgr + 0x40, &e, 8) || !b || e < b) { SMULog(@"   -> R5: память не прочиталась (%@)", name); return NO; }
        uintptr_t target = 0; NSMutableDictionary *objs = [NSMutableDictionary dictionary];
        for (uintptr_t it = b; it < e; it += 16) { uintptr_t o = 0, df = 0;
            if (!SMURead(it, &o, 8) || !o || !SMURead(o, &df, 8) || !df) continue;
            NSString *n = SMUReadStdString(df + 8);
            if ([n hasSuffix:@"_R5"]) objs[n] = @(o);
            if ([n isEqualToString:name]) target = o; }
        if (!target) { SMULog(@"   -> R5: %@ в памяти игры пока нет", name); return NO; }
        { NSArray *cp = [[[SMUProfile shared] costumeLineForId:name] componentsSeparatedByString:@":"]; *(int32_t *)(target + 0x14) = cp.count > 1 ? (int32_t)[cp[1] integerValue] : 0; } *(int32_t *)(target + 0x18) = rank; *(float *)(target + 0x28) = mult;
        SMULog(@"   -> R5: %@ в памяти: ранг %d, x%.1f", name, rank, mult);
        // Фрагменты героя: поле +0x10 объекта костюма (геттер 0x100791ff8, сеттер 0x100792030; интерфейс показывает Pieces-[+0x10], PiecesCurrent/PiecesMax).
        // [+0x10] = Pieces - фрагменты (сколько НЕ хватает; -1 = ещё не задано). Игра сама заполняет его, когда разбирает строку костюма
        // "ID:cards:rank:ts:power:ФРАГМЕНТЫ,seed,stamina" из ответа портала, и при изменении запускает анимацию прогресса карточки
        // (0x1007926c8 -> PlayCardProgressAnimation). Поэтому заранее его НЕ трогаем — только задаём, если он так и остался -1.
        { int32_t cur = 0; SMURead(target + 0x10, &cur, 4);
          if ((initR || cur < 0) && cur == -1) { int32_t v = (int32_t)SMUR5Pieces(name); *(int32_t *)(target + 0x10) = v;
              SMULog(@"   -> R5: %@ [+0x10] -1 -> %d (фрагментов %ld)", name, v, (long)SMUR5Pieces(name)); }
          else SMULog(@"   -> R5: %@ [+0x10] = %d (не трогаю)", name, cur); }
        SMULogFlush();
    return YES;
}
// Фрагменты всегда начинаются с 0 (а не с -1 «не задано»): у каждого героя _R5 в памяти [+0x10] = 1000 - фрагменты из профиля.
static void SMUR5InitAll(void) {
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    void *(*getMgr)(void) = (void *(*)(void))(0x1003d7444 + slide);
    uintptr_t mgr = (uintptr_t)getMgr(), b = 0, e = 0; int n = 0;
    if (!mgr || !SMURead(mgr + 0x38, &b, 8) || !SMURead(mgr + 0x40, &e, 8) || !b || e < b) return;
    for (uintptr_t it = b; it < e; it += 16) { uintptr_t o = 0, df = 0;
        if (!SMURead(it, &o, 8) || !o || !SMURead(o, &df, 8) || !df) continue;
        NSString *nm = SMUReadStdString(df + 8);
        if (![nm hasSuffix:@"_R5"]) continue;
        int32_t cur = 0; if (!SMURead(o + 0x10, &cur, 4)) continue;
        int32_t want = (int32_t)SMUR5Pieces(nm);
        if (cur != want) { *(int32_t *)(o + 0x10) = want; n++; } }
    if (n) SMULog(@"   -> R5: счётчик фрагментов синхронизирован с профилем у героев: %d", n);
}
// После вызова загрузчика костюмов (он перечитывает всех героев) возвращаем каждому _R5 состояние из профиля:
// ранг/множитель по списку собранных (smu_r5_unlocked), карты из профиля, счётчик фрагментов 1000 - фрагменты.
static BOOL SMUR5IsCollected(NSString *sid) { // собран = в профиле строка с рангом >= 1 (список в NSUserDefaults мог остаться от старого профиля)
    NSArray *q = [[[SMUProfile shared] costumeLineForId:sid] componentsSeparatedByString:@":"];
    return q.count > 2 && [q[2] integerValue] >= 1;
}
static void SMUR5RestoreAll(void) {
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    void *(*getMgr)(void) = (void *(*)(void))(0x1003d7444 + slide);
    uintptr_t mgr = (uintptr_t)getMgr(), b = 0, e = 0; int n = 0;
    if (!mgr || !SMURead(mgr + 0x38, &b, 8) || !SMURead(mgr + 0x40, &e, 8) || !b || e < b) return;
    NSArray *ul = [[NSUserDefaults standardUserDefaults] arrayForKey:@"smu_r5_unlocked"] ?: @[];
    for (uintptr_t it = b; it < e; it += 16) { uintptr_t o = 0, df = 0;
        if (!SMURead(it, &o, 8) || !o || !SMURead(o, &df, 8) || !df) continue;
        NSString *nm = SMUReadStdString(df + 8);
        if (![nm hasSuffix:@"_R5"]) continue;
        BOOL unl = SMUR5IsCollected(nm); (void)ul;
        int32_t rk = unl ? 1 : 0; float mu = unl ? [SMURanksTable(SMURarityIndex(nm))[@"RankPower"][0] floatValue] : 0.0f;
        NSArray *cp = [[[SMUProfile shared] costumeLineForId:nm] componentsSeparatedByString:@":"];
        int32_t cards = cp.count > 1 ? (int32_t)[cp[1] integerValue] : 0, want = (int32_t)SMUR5Pieces(nm);
        *(int32_t *)(o + 0x14) = cards; *(int32_t *)(o + 0x18) = rk; *(float *)(o + 0x28) = mu; *(int32_t *)(o + 0x10) = want; n++; }
    SMULog(@"   -> R5: после загрузчика состояние восстановлено у героев: %d", n); SMULogFlush();
}
// Первый ранг Безграничного героя (_R5): командная сила +RankPower[0] (19) — в памяти игры (слот редкости) и в сохранённом Backup.
static double SMUR5AddTeamPower(NSString *sid) {
    float add = (float)[SMURanksTable(SMURarityIndex(sid))[@"RankPower"][0] doubleValue]; NSInteger ridx = SMURarityIndex(sid);
    SMUAddTeamPower(ridx, add);
    double tot = -1; float fl[7] = {0};
    if (gCoinAddr && SMURead(gCoinAddr - 0x100 + 0xd8, fl, 28)) { tot = 0; for (int i = 0; i < 7; i++) tot += fl[i]; }
    NSMutableDictionary *bp = [gSMUBackup[@"Profile"] isKindOfClass:[NSMutableDictionary class]] ? gSMUBackup[@"Profile"] : nil;
    NSMutableDictionary *ip = [bp[@"_inventoryPower"] isKindOfClass:[NSMutableDictionary class]] ? bp[@"_inventoryPower"] : nil;
    if (ip) { NSString *k = ridx == 0 ? @"Common" : ridx == 1 ? @"Uncommon" : [NSString stringWithFormat:@"Rare%ld", (long)ridx - 1];
        ip[k] = @([ip[k] doubleValue] + add); SMUSaveBackup(); if (tot < 0) { tot = 0; for (id kk in ip) tot += [ip[kk] doubleValue]; } }
    SMULog(@"   -> R5: %@ первый ранг: командная сила +%.1f, всего %.1f", sid, add, tot);
    return tot;
}
// Обычные награды портала (не фрагменты): загрузчик костюмов перечитывает всех героев, и у _R5 со счётчиком >= 1 игра запускает
// анимацию карточного прогресса. Обнуляем счётчик у _R5 на время загрузки и возвращаем его из профиля после.
static void SMUR5QuietDuringLoad(void) {
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    void *(*getMgr)(void) = (void *(*)(void))(0x1003d7444 + slide);
    uintptr_t mgr = (uintptr_t)getMgr(), b = 0, e = 0; int n = 0;
    if (mgr && SMURead(mgr + 0x38, &b, 8) && SMURead(mgr + 0x40, &e, 8) && b && e >= b)
        for (uintptr_t it = b; it < e; it += 16) { uintptr_t o = 0, df = 0;
            if (!SMURead(it, &o, 8) || !o || !SMURead(o, &df, 8) || !df) continue;
            NSString *nm = SMUReadStdString(df + 8); if (![nm hasSuffix:@"_R5"]) continue;
            *(int32_t *)(o + 0x10) = 0; n++; }
    if (n) SMULog(@"   -> R5: обычная награда портала — счётчик у %d героев _R5 временно 0 (без анимации прогресса)", n);
    for (NSNumber *dl in @[@3.4, @4.5, @6.0, @9.0]) dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)([dl doubleValue] * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ SMUR5RestoreAll(); });
}
// Регистрация героя _R5 в памяти игры СВОИМ вызовом загрузчика (SMUGrantCostumeNow не используется): герой в прогрессе — строка
// "ID:0:0:0:0.000000" (ранг 0, сила 0), собранный — "ID:0:1:0:19.000000". Остальные герои передаются как есть из памяти.
static void SMUR5LoadInGame(NSString *name, BOOL collected) {
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    void *(*getMgr)(void) = (void *(*)(void))(0x1003d7444 + slide);
    uintptr_t mgr = (uintptr_t)getMgr(), b = 0, e = 0;
    if (!mgr || !SMURead(mgr + 0x38, &b, 8) || !SMURead(mgr + 0x40, &e, 8) || !b || e < b || (e - b) / 16 > 5000) { SMULog(@"   -> R5: загрузчик: список героев не читается (%@)", name); return; }
    NSMutableString *all = [NSMutableString string]; int have = 0;
    for (uintptr_t it = b; it < e; it += 16) { uintptr_t o = 0, df = 0;
        if (!SMURead(it, &o, 8) || !o || !SMURead(o, &df, 8) || !df) continue;
        NSString *n = SMUReadStdString(df + 8); if (!n) continue;
        if ([n isEqualToString:name]) { SMULog(@"   -> R5: %@ уже в памяти игры — обновляю состояние", name); dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ SMUR5RestoreAll(); }); return; }
        int32_t cards = 0, rank = 0; float mult = 0;
        SMURead(o + 0x14, &cards, 4); SMURead(o + 0x18, &rank, 4); SMURead(o + 0x28, &mult, 4);
        // у _R5 время всегда 0 (как в сохранении), иначе игра считает героя открытым
        [all appendFormat:@"%@:%d:%d:%ld:%.6f,", n, cards, rank, [n hasSuffix:@"_R5"] ? 0L : (long)time(NULL), mult]; have++; }
    // Загрузчик ПЕРЕСОБИРАЕТ список из строки: в ней обязаны быть ВСЕ герои (иначе пропадают костюмы), а новый — в конце.
    if (!have) return;
    if (SMUCostumeDefExists(name, slide) == 0) { SMULog(@"   -> R5: в базе игры нет определения %@", name); return; }
    float pw = collected ? [SMURanksTable(SMURarityIndex(name))[@"RankPower"][0] floatValue] : 0.0f;
    [all appendFormat:@"%@:0:%d:0:%.6f", name, collected ? 1 : 0, pw];
    NSData *d = [all dataUsingEncoding:NSUTF8StringEncoding];
    char *mem = malloc(d.length + 1); memcpy(mem, d.bytes, d.length); mem[d.length] = 0;
    uint64_t *sw = (uint64_t *)calloc(3, 8); sw[0] = (uint64_t)(uintptr_t)mem; sw[1] = d.length; sw[2] = (uint64_t)(d.length + 1) | (1ULL << 63);
    void (*load)(uintptr_t, void *) = (void (*)(uintptr_t, void *))(0x1006dc588 + slide);
    SMULog(@"   -> R5: регистрирую %@ в игре (%@)", name, collected ? @"собран" : @"в прогрессе"); SMULogFlush();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        // Разбор записи без 6-й секции: анимацию прогресса игра запускает только если у героя в памяти счётчик >= 1.
        // Поэтому на время вызова загрузчика обнуляем счётчик у _R5 (анимации не будет), а сразу после возвращаем из профиля.
        { uintptr_t b2 = 0, e2 = 0; SMURead(mgr + 0x38, &b2, 8); SMURead(mgr + 0x40, &e2, 8); int pre = 0;
          for (uintptr_t it = b2; b2 && e2 >= b2 && it < e2; it += 16) { uintptr_t o = 0, df = 0;
            if (!SMURead(it, &o, 8) || !o || !SMURead(o, &df, 8) || !df) continue;
            NSString *n = SMUReadStdString(df + 8); if (![n hasSuffix:@"_R5"]) continue;
            *(int32_t *)(o + 0x10) = 0; pre++; }
          SMULog(@"   -> R5: перед загрузчиком счётчик у %d героев временно 0", pre); }
        load(mgr, sw); SMULog(@"   -> R5: %@ зарегистрирован в игре", name); SMUR5RestoreAll(); SMULogFlush();
        for (NSNumber *dl in @[@0.2, @1.5, @4.0]) dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)([dl doubleValue] * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ SMUR5RestoreAll(); });
    });
}
// Сразу (анимация карточек портала читает +0x10 в момент показа награды) и ещё раз через 5 с (после регистрации загрузчиком).
static void SMUR5MemSet(NSString *name, int32_t rank, float mult) {
    SMUR5ApplyMem(name, rank, mult, NO);
    for (NSNumber *dl in @[@1.5, @3.0]) dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)([dl doubleValue] * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        intptr_t sl = _dyld_get_image_vmaddr_slide(0); void *(*gm)(void) = (void *(*)(void))(0x1003d7444 + sl);
        uintptr_t mg = (uintptr_t)gm(), bb = 0, ee = 0;
        if (!mg || !SMURead(mg + 0x38, &bb, 8) || !SMURead(mg + 0x40, &ee, 8)) return;
        for (uintptr_t it = bb; it < ee; it += 16) { uintptr_t o = 0, df = 0;
            if (!SMURead(it, &o, 8) || !o || !SMURead(o, &df, 8) || !df) continue;
            if ([SMUReadStdString(df + 8) isEqualToString:name]) { int32_t r = 0, rk = 0; SMURead(o + 0x10, &r, 4); SMURead(o + 0x18, &rk, 4);
                SMULog(@"   -> R5: через %.1f с %@: [+0x10]=%d ранг=%d", [dl doubleValue], name, r, rk); break; } }
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ SMUR5ApplyMem(name, rank, mult, YES); });
}
// Игровой разбор строки костюма (Costume::ParseFromStrings, 0x1007921bc): сам обновляет ранг/карты/множитель/фрагменты и, если [+0x10]
// изменилось, ставит в очередь попап прогресса карточки (0x1007926c8 -> Init/PlayCardProgressAnimation).
static void SMUMakeStd(uint8_t *dst, NSString *str) {
    const char *c = str.UTF8String; size_t n = strlen(c); memset(dst, 0, 24);
    if (n <= 22) { memcpy(dst, c, n); dst[23] = (uint8_t)n; }
    else { char *b = (char *)malloc(n + 1); memcpy(b, c, n + 1); *(char **)dst = b; *(uint64_t *)(dst + 8) = n; *(uint64_t *)(dst + 16) = ((uint64_t)(n + 1)) | 0x8000000000000000ULL; }
}
// Анимация прогресса карточки: напрямую то, что делает игра при получении фрагментов — ShowCardProgress(имя, выпало, стало_всего)
// (0x1007926c8) ставит событие POPUP_CARD_PROGRESS; попап сам задаёт PiecesAmount/PiecesCurrent/PiecesMax и запускает Init/PlayCardProgressAnimation.
static BOOL SMUR5InMemory(NSString *name) {
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    void *(*getMgr)(void) = (void *(*)(void))(0x1003d7444 + slide);
    uintptr_t mgr = (uintptr_t)getMgr(), b = 0, e = 0;
    if (!mgr || !SMURead(mgr + 0x38, &b, 8) || !SMURead(mgr + 0x40, &e, 8) || !b || e < b) return NO;
    for (uintptr_t it = b; it < e; it += 16) { uintptr_t o = 0, df = 0;
        if (!SMURead(it, &o, 8) || !o || !SMURead(o, &df, 8) || !df) continue;
        if ([SMUReadStdString(df + 8) isEqualToString:name]) return YES; }
    return NO;
}
static void SMUR5Animate(NSString *name, NSInteger oldPieces, NSInteger amount, double base) {
    // Этапами по 1000: PiecesCount (было) + выпавшее до 1000/1000 -> анимация -> (карта/разблокировка) -> счётчик 0 -> остаток следующим этапом.
    NSMutableArray *steps = [NSMutableArray array];
    NSInteger cur = MAX(oldPieces, 0), rem = MAX(amount, 0);
    while (rem > 0 && steps.count < 12) {
        NSInteger take = MIN(rem, 1000 - cur);
        if (take <= 0) { cur = 0; continue; }
        cur += take; rem -= take;
        [steps addObject:@[@(take), @(cur)]];
        if (cur >= 1000) cur = 0;   // собрана карта — счётчик сбрасывается
    }
    for (NSUInteger k = 0; k < steps.count; k++) {
        NSInteger take = [steps[k][0] integerValue], tot = [steps[k][1] integerValue];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)((base + 4.5 * k) * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            intptr_t slide = _dyld_get_image_vmaddr_slide(0);
            uint8_t *nm = (uint8_t *)calloc(1, 24); SMUMakeStd(nm, name);
            void (*show)(void *, int, int) = (void (*)(void *, int, int))(0x1007926c8 + slide);
            // Игра показывает «было» = 1000 - арг3 - выпало, значит арг3 = сколько ещё НЕ хватает до 1000 (а не накопленное): тогда полоска стартует ровно с (tot - take).
            show(nm, (int)take, (int)(1000 - tot));
            SMULog(@"   -> R5: анимация прогресса %@ (этап %lu): выпало %ld, стало %ld/1000 (старт %ld)%@", name, (unsigned long)k + 1, (long)take, (long)tot, (long)(tot - take), tot >= 1000 ? @" — карта/разблокировка" : @"");
            SMULogFlush();
        });
    }
    // После последнего этапа анимации (она сама пишет [+0x10] героя) — «Моя команда»: PiecesCount = Piece_*_R5 из профиля.
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)((1.2 + 4.5 * steps.count + 1.0) * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ SMUR5RestoreAll(); });
}
static id gdvForPieces(void) {
    static id g = nil; if (!g) { NSData *dd = SMULoadResource(@"GameData.json"); g = dd ? [NSJSONSerialization JSONObjectWithData:dd options:0 error:nil] : @0; }
    return g;
}
// Возвращает nil, если апгрейд разрешён (и применяет его к сохранённому состоянию), иначе — причину отказа.
static NSString *SMUCheckAndApplyRankUp(NSString *sid) {
    NSMutableDictionary *inv = gSMUBackup[@"Inventory"], *prof = gSMUBackup[@"Profile"];
    NSString *cs = [inv[@"Costumes"] isKindOfClass:[NSDictionary class]] ? inv[@"Costumes"][sid] : nil;
    if (![cs isKindOfClass:[NSString class]] || ![prof isKindOfClass:[NSDictionary class]]) {
        SMULog(@"   -> RankUp: нет данных Backup.php (%@) — проверка пропущена", gSMUBackup ? @"костюма нет в копии" : @"копии ещё нет");
        return nil; // нет данных — не блокируем
    }
    NSMutableArray *parts = [[cs componentsSeparatedByString:@":"] mutableCopy];
    if (parts.count < 5) return nil;
    NSInteger cards = [parts[1] integerValue], rank = [parts[2] integerValue], coins = [prof[@"Coins"] integerValue];
    NSDictionary *rule = SMURankRuleFor(sid, rank);
    if (!rule) return [NSString stringWithFormat:@"нет правила для ранга %ld (максимальный ранг)", (long)rank];
    NSInteger needC = [rule[@"cards"] integerValue], needM = [rule[@"coins"] integerValue];
    if (cards < needC || coins < needM)
        return [NSString stringWithFormat:@"не хватает: карты %ld/%ld, пузырьки %ld/%ld", (long)cards, (long)needC, (long)coins, (long)needM];
    parts[1] = @(cards - needC).stringValue;
    parts[2] = @(rank + 1).stringValue;
    // Пятое поле начинается с множителя очков ("2.000000,846638503,20"): на ранге 1 он 2.0, на ранге 2 — 3.0 (экран показывает «X2 -> X3»).
    { NSMutableArray *t = [[parts[4] componentsSeparatedByString:@","] mutableCopy];
      if (t.count) { t[0] = [NSString stringWithFormat:@"%.6f", [rule[@"power"] doubleValue]]; parts[4] = [t componentsJoinedByString:@","]; } }
    NSMutableDictionary *c = [inv[@"Costumes"] mutableCopy];
    c[sid] = [parts componentsJoinedByString:@":"];
    inv[@"Costumes"] = c;
    prof[@"Coins"] = @(coins - needM);
    SMULog(@"   -> RankUp OK %@: ранг %ld->%ld, карты %ld->%ld, пузырьки %ld->%ld", sid, (long)rank, (long)rank + 1,
           (long)cards, (long)(cards - needC), (long)coins, (long)(coins - needM));
    return nil;
}

// Общая оболочка ответа портала (разобрана по обработчику 0x1005a76d8): {"success":true,"srequestID":<эхо>,
// "seshat":<документ профиля>}. Раньше документ профиля отдавался «голым», поэтому игра его не применяла.
static SMUResponse *SMUPortalReply(NSDictionary *preq, NSDictionary *doc, NSDictionary *extra) {
    // По умолчанию — «старый» безопасный формат (как в сборках, где игра не падала): документ профиля без
    // обёртки и без "success". Ответ с "success":true заставляет игру разбирать данные альянса/ранга, которых
    // у нас нет, и она падает. Обёртка включается ключом "portal_envelope": true в smu_mock.json.
    id pe = SMUConfig()[@"portal_envelope"];
    if (![pe isKindOfClass:[NSNumber class]] || ![pe boolValue]) {
        NSMutableDictionary *l = doc ? [doc mutableCopy] : [NSMutableDictionary dictionary];
        [l removeObjectForKey:@"_mail"];
        if (extra) [l addEntriesFromDictionary:extra];
        // srequestID в ответе — МАССИВ id обработанных запросов (разбор 0x1005a796c: перебор элементов и подтверждение
        // каждого запроса в очереди клиента). Скаляр игра игнорировала, и запрос оставался неподтверждённым.
        if (preq[@"srequestID"]) l[@"srequestID"] = @[preq[@"srequestID"]];
        l[@"GameVersion"] = @"4.6.0";
        return SMUPortalResponseRaw(l);
    }
    NSMutableDictionary *o = [NSMutableDictionary dictionaryWithDictionary:extra ?: @{}];
    o[@"success"] = @YES;
    if (preq[@"srequestID"]) o[@"srequestID"] = preq[@"srequestID"];
    // Профиль в seshat игра применяет, и с ним она периодически падает (опросы альянса, RankUp, старт).
    // Пока заглушка: профиль в ответах не отдаём. Включить обратно: "portal_seshat": true в smu_mock.json.
    id ps = SMUConfig()[@"portal_seshat"];
    if (doc && ![ps isKindOfClass:[NSNumber class]]) doc = nil;
    if (doc && ![ps boolValue]) doc = nil;
    if (doc) {
        // «_mail» — наш собственный ключ (не из формата игры), игра на нём падает: в seshat не отдаём.
        NSMutableDictionary *d = [doc mutableCopy];
        [d removeObjectForKey:@"_mail"];
        o[@"seshat"] = d;
    }
    return SMUPortalResponseRaw(o);
}
static SMUResponse *SMUPortalResponseRaw(id obj) {
    NSData *j = [NSJSONSerialization dataWithJSONObject:obj options:0 error:nil];
    id m = SMUConfig()[@"portal_resp_mode"];
    NSInteger mode = [m isKindOfClass:[NSNumber class]] ? [m integerValue] : 0;
    if (mode == 0) return SMUMakeResponse(200, @"application/json; charset=utf-8", j);
    NSData *enc = mode == 2 ? SMUTEAEncrypt(j) : SMUXXTEAEncrypt(j);
    NSData *b64 = [[enc base64EncodedStringWithOptions:0] dataUsingEncoding:NSUTF8StringEncoding];
    SMULog(@"   portal response mode %ld, %lu B", (long)mode, (unsigned long)b64.length);
    return SMUMakeResponse(200, @"text/plain; charset=utf-8", b64);
}

// Заглушка для проверки соединения / профиля (GenericXPlayer_v1.php и любые непонятные запросы).
// ВНИМАНИЕ: реальный формат ответа оригинального сервера мне неизвестен, это предположение.
// Поля можно переопределить через "stub" в smu_mock.json.
static SMUResponse *SMUStubResponse(BOOL withProfile) {
    long long now = (long long)[[NSDate date] timeIntervalSince1970];
    NSMutableDictionary *o = [NSMutableDictionary dictionaryWithDictionary:@{
        @"result": @"ok",
        @"status": @0,
        @"error": @0,
        @"server_time": @(now),
        @"time": @(now),
        @"message": @"SMULocalMock offline stub",
    }];
    if (withProfile && SMULoadResource(@"start.json")) {
        o[@"profile"] = [[SMUProfile shared] startDocumentConsumingMail:NO];
    }
    // Флаги Olympus (OLS*): игра читает их как строки "true"/"false"; OLSMandatoryUpdate=true даёт окно "обновите игру".
    o[@"OLSMandatoryUpdate"] = @"false";
    o[@"OLSBannedFromGame"] = @"false";
    o[@"OLSBannedFromSocial"] = @"false";
    o[@"needClientUpdate"] = @NO;
    o[@"isNeedUpdateOlympus"] = @NO;
    id override = SMUConfig()[@"stub"];
    if ([override isKindOfClass:[NSDictionary class]]) [o addEntriesFromDictionary:override];
    return SMUJSONResponse(o);
}

@implementation SMURouter

+ (SMUResponse *)responseForMethod:(NSString *)method
                              path:(NSString *)path
                             query:(NSString *)query
                              body:(NSData *)body {
    SMUReportPreviousCrash();
    SMUDailyResetTick();
    SMUFixTimerPortals();
    SMUFixServerClock();
    SMUDailyBonusOnLogin();
    { // Паучья операция: восстановление в память профиля не зависит от экрана порталов — запускаем с первого запроса игры, пока не восстановилось
      static dispatch_once_t opsOnce; dispatch_once(&opsOnce, ^{
        for (NSNumber *dl in @[@3.0, @6.0, @10.0, @15.0, @25.0, @40.0, @70.0, @120.0]) dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)([dl doubleValue] * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ SMUOpsRestoreMemory(); });
      }); }
    SMUSyncBalances();
    SMUDumpTiers();
    // SMUScanTierObjects(); // подмена TierTitle отключена: игра вместо неизвестного ключа локализации показывает «error»
    NSString *lastRaw = path.lastPathComponent ?: @"";
    NSString *last = lastRaw.lowercaseString;
    NSString *bodyStr = @"";
    if (body.length && body.length < 4096) {
        bodyStr = [[NSString alloc] initWithData:body encoding:NSUTF8StringEncoding] ?: @"";
    }
    // Строка для поиска ключевых слов: путь + query (+ короткое текстовое тело POST).
    NSString *hay = [[NSString stringWithFormat:@"%@?%@ %@", path, query ?: @"", bodyStr] lowercaseString];
    // "appstore" в пути конфигурации (…:ios:appstore) не должен срабатывать как слово "store".
    hay = [hay stringByReplacingOccurrencesOfString:@"appstore" withString:@""];
    if (bodyStr.length) {
        SMULog(@"   body: %@", bodyStr.length > 400 ? [bodyStr substringToIndex:400] : bodyStr);
    }

    SMULog(@"%@ %@%@%@ (%lu B body)", method, path, query.length ? @"?" : @"", query ?: @"",
           (unsigned long)body.length);

    if ([path isEqualToString:@"/__smu/ping"]) {
        return SMUJSONResponse(@{@"pong": @YES});
    }
    if ([path isEqualToString:@"/__smu/profile"]) {
        return SMUJSONResponse([[SMUProfile shared] snapshot]);
    }

    // 1. Пользовательские правила из smu_mock.json: {"routes":[{"match":"substr","file":"x.json"}]}
    id routes = SMUConfig()[@"routes"];
    if ([routes isKindOfClass:[NSArray class]]) {
        for (id rule in routes) {
            if (![rule isKindOfClass:[NSDictionary class]]) continue;
            NSString *m = rule[@"match"], *f = rule[@"file"];
            if ([m isKindOfClass:[NSString class]] && [f isKindOfClass:[NSString class]] &&
                m.length && [hay containsString:m.lowercaseString]) {
                SMUResponse *r = SMUFileResponse(f);
                if (r) return r;
            }
        }
    }

    // 2. Точное имя файла в пути (с расширением или без): /xxx/levels_2099_1.dat
    NSString *lastNoExt = last.stringByDeletingPathExtension;
    for (NSString *f in SMUKnownFiles()) {
        if ([last isEqualToString:f] || [lastNoExt isEqualToString:f.stringByDeletingPathExtension]) {
            NSString *serve = f;
            if ([f hasPrefix:@"levels_"] || [f hasPrefix:@"strings_"]) {   // ресурсы особой акции — по текущей главе
                NSDictionary *si = SMUSpecialInfo();
                NSString *cur = si[[f hasPrefix:@"levels_"] ? @"levels" : @"strings"];
                if (cur && ![cur isEqualToString:f]) { SMULog(@"   -> запрошен %@, сейчас глава %@ -> отдаю %@", f, si[@"key"], cur); serve = cur; }
            }
            SMUResponse *r = SMUFileResponse(serve);
            if (r) return r;
        }
    }

    // 2b. Eve: /config/<id>:<build>:<ver>:ios:appstore/datacenters?country=..
    // ВНИМАНИЕ: формат ответа оригинала неизвестен — это предположение. Заменить можно через "routes"
    // в smu_mock.json: {"match":"datacenters","file":"my_datacenters.json"}.
    // Формат взят из описания офлайн-сервера другой игры Gameloft на том же Eve/Gaia
    // (github.com/Swarce/mcvs-offline, docs/protocol/auth.md) и совпадает с полями клиента
    // (preferred, country_code). Для этой игры не проверено.
    NSString *lp = path.lowercaseString;
    // Документ профиля (GET /storage/profiles/.../myprofile): игра кладёт ответ в профиль (+0x48) и разбирает его поля (0x1003829b0).
    // Пока документа нет, профиль «пуст» и панель «Ежедневный бонус» вечно пишет «ЗАГРУЗКА…» (0x100382374). Отдаём ТОЛЬКО _loginRewards:
    // остальные поля (inventory и т.д.) не трогаем, чтобы не затереть баланс данными из start.json.
    if ([lp containsString:@"/storage/profiles/"] && [lp hasSuffix:@"/myprofile"]) {
        NSString *lr = [[SMUProfile shared] startDocumentConsumingMail:NO][@"_loginRewards"];
        NSMutableDictionary *pd = [NSMutableDictionary dictionary];
        if ([lr isKindOfClass:[NSString class]]) pd[@"_loginRewards"] = lr;
        SMULog(@"   -> myprofile: отдан документ профиля только с _loginRewards=%@", lr ?: @"(нет)");
        return SMUJSONResponse(pd);
    }
    if ([lp hasSuffix:@"/datacenters"]) {
        // Формат ответа для этой версии клиента неизвестен, поэтому варианты перебираются: при каждом
        // новом запросе (т.е. запуске игры) отдаётся следующий вариант. Номер пишется в лог.
        // Зафиксировать вариант: "datacenters_variant": N в smu_mock.json.
        NSString *cc = @"US";
        for (NSString *kv in [(query ?: @"") componentsSeparatedByString:@"&"]) {
            if ([kv hasPrefix:@"country="] && kv.length > 8) cc = [kv substringFromIndex:8];
        }
        // Формат восстановлен из бинарника игры (разбор записи датацентра, функция 0x100cae0ac):
        // обязательные поля записи — name (string), status (string), preferred (bool),
        // country_code (string), _datacenter_id (string). Без любого из них запись отбрасывается.
        NSDictionary *e1 = @{@"name": @"smu", @"status": @"ACTIVE", @"preferred": @YES,
                             @"country_code": @"US", @"_datacenter_id": @"smu"};
        NSDictionary *e2 = @{@"name": @"smu", @"status": @"active", @"preferred": @YES,
                             @"country_code": cc, @"_datacenter_id": @"1"};
        NSArray *variants = @[
            @[e1],                      // 0 — основной (по умолчанию)
            @[e2],                      // 1 — status в нижнем регистре, числовой id
            @{@"datacenters": @[e1]},   // 2 — обёртка в объект
        ];
        NSUInteger idx = 0;
        id fixed = SMUConfig()[@"datacenters_variant"];
        if ([fixed isKindOfClass:[NSNumber class]]) idx = [fixed unsignedIntegerValue] % variants.count;
        SMULog(@"   -> eve datacenters VARIANT %lu of %lu (country=%@)", (unsigned long)idx,
               (unsigned long)variants.count, cc);
        return SMUJSONResponse(variants[idx]);
    }
    if ([lp containsString:@"/datacenters/"] && [lp hasSuffix:@"/urls"]) {
        SMULog(@"   -> eve datacenters/urls");
        NSMutableDictionary *m = [NSMutableDictionary dictionary];
        for (NSString *k in @[@"pandora", @"game_portal", @"ads_agency", @"marketing_site",
                              @"ecomm_api_root", @"crm_iap", @"etsv2", @"storage", @"auth",
                              @"janus", @"hestia", @"hermes", @"osiris", @"olympus", @"iris",
                              @"matchmaker", @"lottery", @"schedule", @"transaction", @"alerts",
                              @"social", @"seshat", @"kairos", @"ofc", @"gllive"]) {
            // Лог показал: клиент авторизации сам добавляет "https://" к адресу из этого списка (получался хост "https").
            // Поэтому для таких сервисов отдаём адрес без схемы и без хвостового "/". Четыре сервиса, чьи запросы
            // уже ходили на нужный хост с полным адресом, оставляем как есть.
            BOOL fullUrl = [@[@"pandora", @"game_portal", @"ads_agency", @"marketing_site"] containsObject:k];
            m[k] = fullUrl ? [NSString stringWithFormat:@"https://eve.gameloft.com/%@/", k]
                           : [NSString stringWithFormat:@"eve.gameloft.com/%@", k];
        }
        id extra = SMUConfig()[@"urls"];  // можно дополнить/переопределить в smu_mock.json
        if ([extra isKindOfClass:[NSDictionary class]]) [m addEntriesFromDictionary:extra];
        return SMUJSONResponse(m);
    }
    // Авторизация Gaia (Janus): GET .../authenticate?password=... и POST .../authorize (OAuth2 password grant).
    // Формат ответа угадан по стандартному OAuth2; реальный формат игры проверяется по логу.
    // Облачное сохранение Gaia: пустая JSON-заглушка скачивалась игрой как «сохранение» и записывалась в
    // Documents/GameSave.dat; со второго запуска игра разбирала этот мусор (отсюда окно «обновите игру»).
    // Сохранения на сервере нет — отвечаем 404, игра ничего не пишет и играет с локальными данными.
    if ([lp hasPrefix:@"/storage/data/me/gamesave"] && [method caseInsensitiveCompare:@"GET"] == NSOrderedSame) {
        SMULog(@"   -> GameSave.dat: облачного сохранения нет -> 404");
        return SMUMakeResponse(404, @"text/plain; charset=utf-8", [NSData data]);
    }
    // Социальные запросы Gaia: пустая заглушка-объект читалась игрой как заявка в друзья от 1970 года (во «Входящих»),
    // а ответ на её принятие/отклонение вызывал окно «обновите игру». Отдаём пустые списки.
    if ([lp hasPrefix:@"/social/accounts/me/requests"] || [lp hasPrefix:@"/social/accounts/me/connections"]) {
        BOOL isGet = [method caseInsensitiveCompare:@"GET"] == NSOrderedSame;
        SMULog(@"   -> social %@ %@ -> %@", method, lp, isGet ? @"[]" : @"{}");
        return SMUJSONResponse(isGet ? (id)@[] : (id)@{});
    }
    if ([lp hasSuffix:@"/authenticate"]) {
        SMULog(@"   -> auth authenticate");
        return SMUJSONResponse(@{@"status": @"ok"});
    }
    if ([lp hasSuffix:@"/authorize"]) {
        NSString *scope = @"";
        for (NSString *kv in [bodyStr componentsSeparatedByString:@"&"]) {
            if ([kv hasPrefix:@"scope="]) scope = [[[kv substringFromIndex:6] stringByReplacingOccurrencesOfString:@"+" withString:@" "] stringByRemovingPercentEncoding] ?: @"";
        }
        SMULog(@"   -> auth authorize (token)");
        return SMUJSONResponse(@{@"access_token": @"smu_local_token", @"token_type": @"Bearer",
                                 @"expires_in": @86400, @"scope": scope});
    }
    // Pandora locate: /…/locate/<service> или /…/locate?service=<service> -> URL обычным текстом.
    if ([lp containsString:@"/locate"]) {
        NSString *svc = nil;
        for (NSString *kv in [(query ?: @"") componentsSeparatedByString:@"&"]) {
            if ([kv hasPrefix:@"service="]) svc = [[kv substringFromIndex:8] stringByRemovingPercentEncoding];
        }
        if (!svc.length) {
            NSRange r = [lp rangeOfString:@"/locate/"];
            if (r.location != NSNotFound) svc = [path substringFromIndex:r.location + r.length];
        }
        svc = [svc stringByTrimmingCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@"/"]];
        SMULog(@"   -> pandora locate '%@'", svc);
        // Формат ответа Pandora-locate неизвестен, поэтому на каждом запуске игры пробуем следующий вариант
        // (счётчик в Documents/smu_locate_variant.txt). Лог пишет, какой вариант был в запуске.
        static NSUInteger locIdx;
        static dispatch_once_t locOnce;
        dispatch_once(&locOnce, ^{
            NSArray *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
            NSString *p = dirs.count ? [dirs[0] stringByAppendingPathComponent:@"smu_locate_variant.txt"] : nil;
            NSUInteger n = p ? (NSUInteger)[[NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil] integerValue] : 0;
            locIdx = 0; (void)n;  // вариант 0 (голый хост): клиент сам добавляет схему
            [[NSString stringWithFormat:@"%lu", (unsigned long)(n + 1)] writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil];
        });
        NSArray *locVariants = @[@"eve.gameloft.com", @"https://eve.gameloft.com", @"eve.gameloft.com:443", @"https://eve.gameloft.com:443"];
        NSString *u = locVariants[locIdx];
        SMULog(@"   -> locate VARIANT %lu: %@", (unsigned long)locIdx, u);
        return SMUMakeResponse(200, @"text/plain; charset=utf-8", [u dataUsingEncoding:NSUTF8StringEncoding]);
    }

    // 2c. Покупка: в запросе (путь/query/тело) встречается ID из shop_catalog.json.
    // ВНИМАНИЕ: реальный формат запроса и ответа игры неизвестен — формат ответа здесь предположение.
    {
        BOOL looksLikePurchase = [method isEqualToString:@"POST"] || [hay containsString:@"purchase"] ||
                                 [hay containsString:@"buy"] || [hay containsString:@"transaction"];
        if (looksLikePurchase) {
            NSString *raw = [NSString stringWithFormat:@"%@ %@ %@", path, query ?: @"", bodyStr];
            NSString *itemId = [[SMUProfile shared] catalogItemInText:raw];
            if (itemId) {
                NSDictionary *res = [[SMUProfile shared] purchaseItem:itemId];
                BOOL ok = [res[@"ok"] boolValue];
                NSMutableDictionary *o = [NSMutableDictionary dictionaryWithDictionary:res];
                [o removeObjectForKey:@"ok"];
                o[@"item"] = itemId;
                o[@"result"] = ok ? @"ok" : @"error";
                o[@"status"] = ok ? @0 : @402;
                o[@"error"] = ok ? @0 : (res[@"error"] ?: @"error");
                return SMUJSONResponse(o);
            }
        }
    }

    // 2c. Портал игры (пути взяты из таблицы запросов в бинарнике: /game_portal/.../api/v460/<Группа>/<Метод>.php).
    // Тела запросов зашифрованы (encrypt=&params=...), формат ответов игры неизвестен — отдаём сохранённые файлы
    // как есть и пишем в лог, что ответила игра, чтобы уточнить на следующем шаге.
    {
        NSDictionary *preq = [lp containsString:@"/api/v"] ? SMUDecodePortalBody(body, query) : nil;
        // Портал подкрепления (бесплатный, таймерный): пул зависит от лиги — _current_league N -> Portal_Timer_NN (0..15).
        // Подменяем имя портала в разобранном запросе до обработчиков (сами обработчики не меняются), валюта не списывается.
        if ([preq[@"portal_name"] isKindOfClass:[NSString class]] && [preq[@"portal_name"] hasPrefix:@"Portal_Timer_"]) {
            SMULoadBackupIfNeeded();
            id bpf = gSMUBackup[@"Profile"]; NSInteger lg = [bpf isKindOfClass:[NSDictionary class]] ? [bpf[@"_current_league"] integerValue] : 0;
            NSString *tn = [NSString stringWithFormat:@"Portal_Timer_%02ld", (long)MAX(0, MIN(lg, 15))];
            NSMutableDictionary *mp = [preq mutableCopy]; mp[@"portal_name"] = tn;
            SMULog(@"   -> портал подкрепления: %@ -> %@ (лига %ld), бесплатно", preq[@"portal_name"], tn, (long)lg);
            preq = mp;
        }
        if (preq) SMUScanIfRequested(NO);
        if ([lp hasSuffix:@"/common/backup.php"] && [preq[@"data"] isKindOfClass:[NSDictionary class]]) {
            // Глубокая изменяемая копия состояния игрока для проверки апгрейдов.
            NSData *bd = [NSJSONSerialization dataWithJSONObject:preq[@"data"] options:0 error:nil];
            gSMUBackup = bd ? [NSJSONSerialization JSONObjectWithData:bd options:NSJSONReadingMutableContainers error:nil] : nil;
            gSMUBackup[@"GameVersion"] = @"4.6.0";
                        SMULog(@"   -> backup stored: coins=%@", gSMUBackup[@"Profile"][@"Coins"]);
            SMUSaveBackup();
            SMUSyncBalances();
            // Ответ без success=1 игра считает ошибкой синхронизации (возможное «обновите игру»): отдаём успех.
            NSMutableDictionary *brv = [NSMutableDictionary dictionaryWithObject:@1 forKey:@"success"];
            if (preq[@"srequestID"]) brv[@"srequestID"] = @[preq[@"srequestID"]];
            return SMUPortalResponseRaw(brv);
        }
        if ([lp hasSuffix:@"/validation/rankup.php"]) {
            SMUScanIfRequested(YES);
            { // Безграничные (_R5) с рангом 0: «разблокировка» из фрагментов (1000 фрагментов = герой). _C/_UC/_R1-R4 идут прежним путём.
              NSString *r5 = [preq[@"spider_id"] isKindOfClass:[NSString class]] ? preq[@"spider_id"] : @"";
              NSString *rl = [r5 hasSuffix:@"_R5"] ? [[SMUProfile shared] costumeLineForId:r5] : nil;
              NSArray *rp = [rl componentsSeparatedByString:@":"];
              if (rl && rp.count >= 3 && [rp[2] integerValue] < 1) {
                  NSInteger pc = SMUR5Pieces(r5);
                  NSMutableDictionary *o = [NSMutableDictionary dictionaryWithObject:@(pc >= 1000 ? 1 : 0) forKey:@"success"];
                  if (pc >= 1000) {
                      SMUR5Register(r5, pc - 1000, YES);
                      { NSMutableArray *ul2 = [([[NSUserDefaults standardUserDefaults] arrayForKey:@"smu_r5_unlocked"] ?: @[]) mutableCopy];
                        if (![ul2 containsObject:r5]) { [ul2 addObject:r5]; [[NSUserDefaults standardUserDefaults] setObject:ul2 forKey:@"smu_r5_unlocked"]; } }
                      SMUR5MemSet(r5, 1, (float)[SMURanksTable(SMURarityIndex(r5))[@"RankPower"][0] doubleValue]);
                      { double tp = SMUR5AddTeamPower(r5); if (tp >= 0) o[@"team_power"] = @(tp); }
                      SMULog(@"   -> RankUp %@ (R5): разблокирован, списано 1000 фрагментов, остаток %ld", r5, (long)(pc - 1000));
                  } else { o[@"error"] = @1; SMULog(@"   -> RankUp %@ (R5): отказ, фрагментов %ld/1000", r5, (long)pc); }
                  if (preq[@"srequestID"]) o[@"srequestID"] = @[preq[@"srequestID"]];
                  return SMUPortalResponseRaw(o);
              } }
            SMUScanIfRequested(YES);
            id ap = SMUConfig()[@"rankup_apply"];
            if (![ap isKindOfClass:[NSNumber class]] || [ap boolValue]) {
                BOOL refused = NO;
                NSString *err = SMUApplyRankUpInGame(&refused);
                if (refused) {
                    SMULog(@"   -> RankUp ОТКАЗ: %@", err);
                    NSMutableDictionary *e = [NSMutableDictionary dictionaryWithDictionary:@{@"success": @0, @"error": @1}];
                    if (preq[@"srequestID"]) e[@"srequestID"] = @[preq[@"srequestID"]];
                    return SMUPortalResponseRaw(e);
                }
                if (err) SMULog(@"   -> RankUp в памяти игры не применён: %@", err);
            }
            NSMutableDictionary *doc = [[[SMUProfile shared] startDocumentConsumingMail:NO] mutableCopy];
            NSDictionary *pr = [[SMUProfile shared] purchaseItem:@"Consumable_Rankup"];
            SMULog(@"   -> portal RankUp spider=%@ free=%@ -> %@", preq[@"spider_id"], preq[@"is_free"], pr[@"ok"]);
            id rm = SMUConfig()[@"rankup_mode"];
            NSInteger rmode = [rm isKindOfClass:[NSNumber class]] ? [rm integerValue] : 4;
            SMULog(@"   -> RankUp response mode %ld", (long)rmode);
            if (rmode >= 5 && rmode <= 7) {
                // Опыты с наградами. Из разбора 0x1005a7808/0x100590da8/0x10057c3f8: в ответе верхнего уровня
                // может быть "processedRewards": список наград {"item":<имя>,"Amount":<число>}; игра выдаёт их по имени,
                // а имена "rankup_costume"/"levelup_costume" обрабатываются особо. Какой вариант применяет ранг — неизвестно.
                NSString *sid = [preq[@"spider_id"] isKindOfClass:[NSString class]] ? preq[@"spider_id"] : @"";
                NSArray *rw = rmode == 5 ? @[@{@"item": sid, @"Amount": @1}]
                            : rmode == 6 ? @[@{@"item": @"rankup_costume", @"Amount": @1}]
                                         : @[@{@"item": @"rankup_costume", @"Amount": @1, @"costume": sid}];
                NSMutableDictionary *o5 = [NSMutableDictionary dictionaryWithDictionary:@{@"success": @1, @"processedRewards": rw}];
                if (preq[@"srequestID"]) o5[@"srequestID"] = @[preq[@"srequestID"]];
                SMULog(@"   -> RankUp reward variant %ld: %@", (long)rmode, rw);
                return SMUPortalResponseRaw(o5);
            }
            if (rmode == 4) {
                // Разбор обработчика ответов (0x1005a76d8): флаг успеха берётся из "success" ТОЛЬКО если это
                // целое число (булево true не засчитывается), поэтому отдаём 1, а не true. Подъём ранга и списание
                // игра затем делает у себя локально (колбэк RankUp 0x100562fd0).
                NSMutableDictionary *o4 = [NSMutableDictionary dictionaryWithDictionary:@{@"success": @1}];
                if (gRUCoins >= 0) o4[@"inventory"] = @{@"coins": @(gRUCoins)};
                if (gRUPower >= 0) {
                    o4[@"team_power"] = @(gRUPower);
                    o4[@"_current_league"] = @(SMULeagueForPower(gRUPower));
                }
                SMULog(@"   -> RankUp ответ: inventory.coins=%ld team_power=%.1f", (long)gRUCoins, gRUPower);
                if (preq[@"srequestID"]) o4[@"srequestID"] = @[preq[@"srequestID"]];
                return SMUPortalResponseRaw(o4);
            }
            if (rmode == 1) {
                NSMutableDictionary *d1 = [doc mutableCopy]; [d1 removeObjectForKey:@"_mail"];
                NSMutableDictionary *o1 = [NSMutableDictionary dictionaryWithDictionary:@{@"success": @YES, @"seshat": d1}];
                if (preq[@"srequestID"]) o1[@"srequestID"] = preq[@"srequestID"];
                return SMUPortalResponseRaw(o1);
            }
            if (rmode == 2) {
                NSMutableDictionary *e = [NSMutableDictionary dictionaryWithDictionary:@{@"success": @NO, @"error": @1}];
                if (preq[@"srequestID"]) e[@"srequestID"] = preq[@"srequestID"];
                return SMUPortalResponseRaw(e);
            }
            NSMutableDictionary *rx = [NSMutableDictionary dictionary];
            if (gRUCoins >= 0) {
                // пузырьки лежат в inventory (не _inventory) -> coins; командная сила — team_power
                NSMutableDictionary *iv = [doc[@"inventory"] isKindOfClass:[NSDictionary class]] ? [doc[@"inventory"] mutableCopy] : [NSMutableDictionary dictionary];
                iv[@"coins"] = @(gRUCoins); rx[@"inventory"] = iv;
            }
            if (gRUPower >= 0) rx[@"team_power"] = @(gRUPower);
            SMULog(@"   -> RankUp ответ: inventory.coins=%ld team_power=%.1f", (long)gRUCoins, gRUPower);
            return SMUPortalReply(preq, doc, rx);  // по умолчанию — «старый» безопасный формат
        }
        NSString *pf = nil;
        if ([lp hasSuffix:@"/portaldata/getgamedata.php"])          pf = @"special_missions.json";
        else if ([lp hasSuffix:@"/portaldata/getevents.php"])       pf = @"events.json";
        else if ([lp hasSuffix:@"/portaldata/getlocalization.php"]) { NSDictionary *si = SMUSpecialInfo(); pf = si[@"strings"] ?: @"strings_2099.dat"; }
        if (pf) {
            SMULog(@"   -> portal %@ -> %@", lp.lastPathComponent, pf);
            SMUResponse *r = SMUFileResponse(pf);
            if (r && [pf isEqualToString:@"events.json"]) {
                // Ротация событий: 6 ключей из Pool на полные 72 часа (3 суток) от первого запуска; по истечении окна — следующие 6 по кругу.
                // Начало окна хранится в NSUserDefaults (smu_ev_start); пропущенные окна пропускаются целиком, начало сдвигается кратно 72 ч.
                id ev = [NSJSONSerialization JSONObjectWithData:r.body options:NSJSONReadingMutableContainers error:nil];
                NSMutableArray *pool = [ev isKindOfClass:[NSMutableDictionary class]] && [ev[@"Pool"] isKindOfClass:[NSMutableArray class]] ? ev[@"Pool"] : nil;
                if (pool.count) {
                    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
                    const double per = 72.0 * 3600.0; const NSInteger act = 6;
                    // Окна выровнены по полуночи UTC: 3 суток от 2026-01-05 00:00 UTC (Rotation.Epoch); акции заканчиваются в 00:00 UTC.
                    double now = [[NSDate date] timeIntervalSince1970], st; NSInteger cyc;
                    { const double ep = 1767571200.0; if (now < ep) { st = ep; cyc = 0; } else { cyc = (NSInteger)floor((now - ep) / per); st = ep + cyc * per; } }
                    // Смена окна — прогресс и полученные вехи прошлых окон сбрасываются (ключи smu_evp_/smu_evc_ другого окна удаляются).
                    for (NSString *uk in [[ud dictionaryRepresentation] allKeys]) {
                        if (([uk hasPrefix:@"smu_evp_"] || [uk hasPrefix:@"smu_evc_"]) && ![uk hasSuffix:[NSString stringWithFormat:@"_%ld", (long)cyc]]) { [ud removeObjectForKey:uk]; SMULog(@"   -> акции: прогресс прошлого окна сброшен (%@)", uk); }
                    }
                    [ud setDouble:st forKey:@"smu_ev_start"]; [ud setInteger:cyc forKey:@"smu_ev_cycle"]; [ud synchronize];
                    NSMutableArray *sel = [NSMutableArray array]; NSMutableString *keys = [NSMutableString string];
                    for (NSInteger i = 0; i < act && i < (NSInteger)pool.count; i++) {
                        id it = pool[(NSUInteger)((cyc * act + i) % (NSInteger)pool.count)]; [sel addObject:it];
                        if ([it isKindOfClass:[NSDictionary class]]) [keys appendFormat:@"%@ ", it[@"Key"]];
                    }
                    ev[@"Pool"] = sel;
                    {   // ОПЫТ: события в формате игры: верхний ключ "events" (из бинарника), General.Name = тип события ("Regular"), Id — строка, даты "yyyy-MM-dd HH:mm:ss".
                        NSDateFormatter *df = [NSDateFormatter new]; df.dateFormat = @"yyyy-MM-dd HH:mm:ss"; df.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0]; df.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
                        NSString *sd = [df stringFromDate:[NSDate dateWithTimeIntervalSince1970:st]], *ed = [df stringFromDate:[NSDate dateWithTimeIntervalSince1970:st + per]];
                        NSDictionary *add = [ev[@"Addition"] isKindOfClass:[NSDictionary class]] ? ev[@"Addition"] : @{};
                        // Вехи: Progression.Leagues[] = {Amount, Reward[]}; места: Leaderboard.Leagues[] = {Size, MinValue, MaxValue, Rewards[]} (разбор 0x10034489c / 0x1002ed6bc).
                        NSArray *(^msList)(id) = ^NSArray *(id ms) {
                            NSMutableArray *o = [NSMutableArray array];
                            if ([ms isKindOfClass:[NSArray class]]) for (id m in ms) if ([m isKindOfClass:[NSArray class]] && [m count] >= 2) [o addObject:@{@"Amount": m[0], @"Reward": m[1]}];
                            return o; };
                        NSMutableArray *rkList = [NSMutableArray array];
                        if ([ev[@"Ranking"] isKindOfClass:[NSArray class]]) for (id r in ev[@"Ranking"]) if ([r isKindOfClass:[NSDictionary class]]) {
                            NSInteger mn = [r[@"MinValue"] integerValue], mx = [r[@"MaxValue"] integerValue];
                            [rkList addObject:@{@"Size": @(mx - mn + 1), @"MinValue": @(mn), @"MaxValue": @(mx), @"Rewards": r[@"Rewards"] ?: @[]}]; }
                        NSMutableArray *gev = [NSMutableArray array]; NSInteger first = [ev[@"Rotation"][@"FirstId"] integerValue];
                        for (NSUInteger i = 0; i < sel.count; i++) {
                            NSDictionary *it = sel[i]; if (![it isKindOfClass:[NSDictionary class]]) continue;
                            NSMutableDictionary *ad = [add mutableCopy]; ad[@"MissionId"] = it[@"MissionId"] ?: @0;
                            NSDictionary *tx = [it[@"Texts"] isKindOfClass:[NSDictionary class]] ? (it[@"Texts"][@"en"] ?: it[@"Texts"][@"pt"]) : @{};
                            [gev addObject:@{@"General": @{@"Id": [NSString stringWithFormat:@"%ld", (long)(first + cyc * act + (NSInteger)i)], @"StartDate": sd, @"EndDate": ed, @"Name": @"Regular", @"GatchaName": it[@"Key"] ?: @"", @"LocalizationId": it[@"Key"] ?: @"",
                                                          @"BannerImage": it[@"Banner"] ?: @"", @"Countries": @"", @"MinSpiderPower": @0, @"MaxSpiderPower": @99999999, @"Priority": @(i)},
                                             @"Addition": ad, @"DefaultTexts": tx ?: @{},
                                             @"Progression": @{@"Unit": it[@"Unit"] ?: @"", @"Leagues": msList(it[@"Milestones"])},
                                             @"Leaderboard": @{@"Unit": it[@"Unit"] ?: @"", @"Rule": it[@"Rule"] ?: @"Max", @"SizeTotal": @100, @"Leagues": rkList}}];
                        }
                        NSMutableDictionary *evAll = [NSMutableDictionary dictionaryWithObject:gev forKey:@"Regular"];
                        {   // ОСОБАЯ АКЦИЯ (events.json -> Special): многодневная, глава меняется каждые PeriodDays суток по кругу Order; отдельная кнопка «Особая акция».
                            NSDictionary *sp = [ev[@"Special"] isKindOfClass:[NSDictionary class]] ? ev[@"Special"] : nil;
                            NSArray *ord = [sp[@"Order"] isKindOfClass:[NSArray class]] ? SMUSpecialOrder(sp[@"Order"]) : nil;
                            NSInteger spLeague = SMUSpecialLeagueOK() ? 2 : 0;
                            if (sp && ord.count && ![sp[@"Disabled"] boolValue] && spLeague < 2) SMULog(@"   -> особая акция не выдана: лига < 2 (см. строку «лига для особой акции»)");
                            if (sp && ord.count && ![sp[@"Disabled"] boolValue] && spLeague >= 2) {   // особая акция = тип SocialMap (4): события этого типа игра кладёт в отдельную карту (+0xa8), из неё берётся слот кнопки «Особая акция» (0x1003649e0)
                                NSDateFormatter *d2 = [NSDateFormatter new]; d2.dateFormat = @"yyyy-MM-dd"; d2.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0]; d2.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
                                NSDate *epd = [d2 dateFromString:sp[@"Epoch"] ?: @"2026-10-19"];
                                double sep = epd ? [epd timeIntervalSince1970] : 1792368000.0;
                                double sper = MAX(1, [sp[@"PeriodDays"] integerValue]) * 86400.0;
                                NSInteger sc = now < sep ? 0 : (NSInteger)floor((now - sep) / sper);
                                double sst = sep + sc * sper;
                                NSString *ck2 = ord[(NSUInteger)(sc % (NSInteger)ord.count)];
                                NSDictionary *ch = [sp[@"Chapters"] isKindOfClass:[NSDictionary class]] ? sp[@"Chapters"] : @{};
                                NSDictionary *tt = [sp[@"Texts"][ck2] isKindOfClass:[NSDictionary class]] ? sp[@"Texts"][ck2] : @{};
                                NSString *title = tt[@"en"] ?: tt[@"pt"] ?: ck2;
                                // special_missions.json (smu_server): Chapters[<глава>].First — первая миссия главы; иначе берём Chapters из events.json.
                                id smj = nil; { NSData *smd = SMULoadResource(@"special_missions.json"); if (smd) smj = [NSJSONSerialization JSONObjectWithData:smd options:0 error:nil]; }
                                id smf = [smj isKindOfClass:[NSDictionary class]] && [smj[@"Chapters"] isKindOfClass:[NSDictionary class]] && [smj[@"Chapters"][ck2] isKindOfClass:[NSDictionary class]] ? smj[@"Chapters"][ck2][@"First"] : nil;
                                if (smf) { NSMutableDictionary *chm = [ch mutableCopy]; chm[ck2] = smf; ch = chm; }
                                SMULog(@"   -> особая акция: special_missions.json %@, миссия главы %@ = %@", smj ? @"прочитан" : @"НЕ НАЙДЕН", ck2, smf ?: @"(из events.json)");
                                NSMutableDictionary *ad2 = [add mutableCopy]; ad2[@"MissionId"] = ch[ck2] ?: @0;
                                NSString *sd2 = [df stringFromDate:[NSDate dateWithTimeIntervalSince1970:sst]], *ed2 = [df stringFromDate:[NSDate dateWithTimeIntervalSince1970:sst + sper]];
                                // Ключ "Multi" (разбор 0x10029ca00): МАССИВ «дней» события; у MultiDay игра отбрасывает акцию, если дней < 3 или > 7.
                                // День = {MultydayParams{Cost,DayID}, Addition, DefaultTexts, Progression{Unit,Leagues}} (0x1003e01a0).
                                NSMutableArray *multi = [NSMutableArray array];
                                {
                                    NSArray *mls = msList(sp[@"Milestones"]);
                                    NSArray *irw = [sp[@"IssueRewards"] isKindOfClass:[NSArray class]] ? sp[@"IssueRewards"] : @[];
                                    NSUInteger nd = MIN(7, MAX(3, mls.count));
                                    for (NSUInteger di = 0; di < nd; di++) {
                                        NSDictionary *lg = mls.count ? mls[MIN(di, mls.count - 1)] : @{@"Amount": @1, @"Reward": @[]};
                                        NSMutableDictionary *dl = [lg mutableCopy];
                                        if (di < irw.count && [irw[di] isKindOfClass:[NSArray class]] && ![dl[@"Reward"] count]) dl[@"Reward"] = irw[di];
                                        [multi addObject:@{@"MultydayParams": @{@"Cost": @0, @"DayID": [NSString stringWithFormat:@"%lu", (unsigned long)(di + 1)]},
                                                           @"Addition": ad2,
                                                           @"DefaultTexts": @{@"Title": title, @"BannerText": title, @"BriefDesc": title, @"DialogText": title, @"ProgRwdTitle": @"Milestone rewards", @"RulesDesc": title, @"ObjTitle": title, @"ObjDesc": title},
                                                           @"Progression": @{@"Unit": @"Missions", @"Leagues": @[dl]}}];
                                    }
                                }
                                (void)multi; NSDictionary *mev = @{@"active": @YES, @"locked": @NO, @"SocialEventData": @{@"issue_rewards": ([sp[@"IssueRewards"] isKindOfClass:[NSArray class]] ? sp[@"IssueRewards"] : @[]), @"milestone_reward": ^NSArray *{ NSMutableArray *mr = [NSMutableArray array]; for (NSDictionary *m in msList(sp[@"Milestones"])) [mr addObject:@{@"episode": @([m[@"Amount"] integerValue]), @"reward": m[@"Reward"] ?: @[], @"reward1": @[]}]; return mr; }(), @"episodes": ^NSArray *{ NSMutableArray *ea = [NSMutableArray array]; NSInteger f0 = [[SMUSpecialInfo()[@"first"] description] integerValue]; if (f0 > 0) for (NSInteger q = 0; q < ([ck2 isEqualToString:@"symbiote"] ? 16 : 13); q++) [ea addObject:@(f0 + q)]; return ea; }(), @"special_episodes": ^NSArray *{ if (![ck2 isEqualToString:@"symbiote"]) return @[@4, @7, @11]; NSMutableArray *sa = [NSMutableArray array]; for (id mm in ([sp[@"Milestones"] isKindOfClass:[NSArray class]] ? sp[@"Milestones"] : @[])) if ([mm isKindOfClass:[NSArray class]] && [mm count]) [sa addObject:@([mm[0] integerValue])]; return sa; }()}, @"General": @{@"Id": [NSString stringWithFormat:@"%ld", (long)([sp[@"FirstId"] integerValue] + sc)], @"StartDate": sd2, @"EndDate": ed2, @"Name": @"SocialMap", @"GatchaName": ck2, @"LocalizationId": ck2,
                                                                    @"BannerImage": sp[@"Banner"] ?: @"", @"Countries": @"", @"MinSpiderPower": @0, @"MaxSpiderPower": @99999999, @"Priority": @0},
                                                      @"Addition": ad2,
                                                      @"DefaultTexts": @{@"Title": title, @"BannerText": title, @"BriefDesc": title, @"DialogText": title, @"ProgRwdTitle": @"Milestone rewards", @"RulesDesc": title, @"ObjTitle": title, @"ObjDesc": title},
                                                      @"Progression": @{@"Unit": @"Missions", @"Leagues": msList(sp[@"Milestones"])},
                                                      @"Leaderboard": @{@"Unit": @"Missions", @"Rule": @"Max", @"SizeTotal": @100, @"Leagues": @[]}};
                                evAll[@"SocialMap"] = @[mev];
                                { // Смена окна особой акции: прогресс прошлой главы (счётчики, медальки, полученные награды) сбрасывается сразу, не дожидаясь забега.
                                  NSUserDefaults *udw = [NSUserDefaults standardUserDefaults]; NSString *lastW = [udw stringForKey:@"smu_spm_window"], *curW = [NSString stringWithFormat:@"%ld", (long)sc];
                                  if (![lastW isEqualToString:curW]) {
                                      NSInteger nrm = 0;
                                      for (NSString *uk in [[udw dictionaryRepresentation] allKeys]) if ([uk hasPrefix:@"smu_spm_"] && ![uk isEqualToString:@"smu_spm_window"]) { [udw removeObjectForKey:uk]; nrm++; }
                                      [udw setObject:curW forKey:@"smu_spm_window"]; [udw synchronize];
                                      SMULog(@"   -> особая акция: окно сменилось (%@ -> %@), глава %@; прогресс прошлой акции сброшен (ключей: %ld)", lastW ?: @"-", curW, ck2, (long)nrm);
                                  } }
                                SMULog(@"   -> особая акция: глава %@ (миссия %@), окно %ld, ещё %.0f ч", ck2, ch[ck2], (long)sc, (sst + sper - now) / 3600.0);
                            }
                        }
                        ev[@"events"] = evAll;   // разбор 0x10036225c: events — ОБЪЕКТ, значение каждого ключа — МАССИВ событий   // обработчик ответа GetEvents (0x10059d11c) разбирает данные, только если ответ помечен успешным
                        ev[@"success"] = @1;
                    }
                    NSMutableDictionary *rot = [ev[@"Rotation"] isKindOfClass:[NSMutableDictionary class]] ? ev[@"Rotation"] : nil;
                    if (rot) { rot[@"Start"] = @((long long)st); rot[@"End"] = @((long long)(st + per)); rot[@"Cycle"] = @(cyc); }
                    NSData *o2 = [NSJSONSerialization dataWithJSONObject:ev options:0 error:nil];
                    for (NSNumber *dl in @[@4.0, @10.0, @20.0]) dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(dl.doubleValue * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ SMUEventsDiag([[NSString stringWithFormat:@"%.0f с", dl.doubleValue] UTF8String]); });
                    if (o2) { r.body = o2; SMULog(@"   -> GetEvents: окно %ld, осталось %.0f ч, ключи: %@", (long)cyc, (st + per - now) / 3600.0, keys); }
                }
            }
            if (r && [pf isEqualToString:@"special_missions.json"]) {
                NSArray *loginYears = nil;
                // Награды за вход: игра берёт из GameData.LoginReward запись с Year/Month == текущей (gmtime) и без неё пишет «нет наград».
                // Строим записи для текущего и следующего года из DailyBonus.json (в феврале невисокосного года лишний 29-й день отбрасываем).
                id bb = [NSJSONSerialization JSONObjectWithData:r.body options:NSJSONReadingMutableContainers error:nil];
                if ([bb isKindOfClass:[NSMutableDictionary class]]) {
                    NSDictionary *bn = [NSJSONSerialization JSONObjectWithData:[kSMUDailyBonusJSON dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
                    NSCalendar *gc = [NSCalendar calendarWithIdentifier:NSCalendarIdentifierGregorian]; gc.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0];
                    NSInteger yy = [gc component:NSCalendarUnitYear fromDate:[NSDate date]];
                    NSMutableArray *years = [NSMutableArray array];
                    static const int md[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
                    for (NSInteger Y = yy - 1; Y <= yy + 1; Y++) {
                        BOOL lp2 = ((Y % 4 == 0 && Y % 100 != 0) || (Y % 400 == 0));
                        NSMutableArray *ms = [NSMutableArray array];
                        for (int m = 1; m <= 12; m++) {
                            NSArray *dl = bn[[NSString stringWithFormat:@"%d", m]]; if (![dl isKindOfClass:[NSArray class]]) continue;
                            NSInteger cap = (m == 2) ? (lp2 ? 29 : 28) : md[m - 1];
                            NSMutableArray *ds = [NSMutableArray array];
                            for (NSInteger i = 0; i < (NSInteger)dl.count && i < cap; i++) [ds addObject:@{@"Rewards": dl[i]}];
                            [ms addObject:@{@"Month": @(m), @"Days": ds}];
                        }
                        [years addObject:@{@"Year": @(Y), @"Monthes": ms}];
                    }
                    bb[@"LoginReward"] = years; loginYears = years;

                    { // Контрольные суммы ресурсов: Base.Levels/Base.Strings должны соответствовать ТЕКУЩЕЙ главе, иначе игра держит файлы прошлой акции (смена «не до конца»).
                      NSDictionary *sinfo = SMUSpecialInfo(); NSString *sck = sinfo[@"key"];
                      id bcf = SMUConfig()[@"base_crc_by_chapter"]; // по умолчанию ВЫКЛ (r104): включается "base_crc_by_chapter": true в smu_mock.json
                      if ((!bcf || ([bcf isKindOfClass:[NSNumber class]] && [bcf boolValue])) && sck.length && [bb[@"Levels"] isKindOfClass:[NSDictionary class]] && [bb[@"Strings"] isKindOfClass:[NSDictionary class]]) {
                          id lc = bb[@"Levels"][sck], sc2 = bb[@"Strings"][[sck isEqualToString:@"symbiote"] ? @"symbiote" : @"2099"];
                          NSMutableDictionary *bs = [bb[@"Base"] isKindOfClass:[NSDictionary class]] ? [bb[@"Base"] mutableCopy] : [NSMutableDictionary dictionary];
                          if (lc) bs[@"Levels"] = lc; if (sc2) bs[@"Strings"] = sc2;
                          bb[@"Base"] = bs;
                          SMULog(@"   -> GetGameData: Base.Levels=%@ Base.Strings=%@ (глава %@)", lc, sc2, sck);
                      } }
                    NSData *o2 = [NSJSONSerialization dataWithJSONObject:bb options:0 error:nil];
                    if (o2) { r.body = o2; SMULog(@"   -> GetGameData: LoginReward для %ld-%ld годов (по DailyBonus.json)", (long)(yy - 1), (long)(yy + 1)); }
                }
                // Порталы вкладки Special: если рядом лежит smu_server/special_portals.json (файл SpecialPortals.json: {"Special":[...]}),
                // добавляем его в GameData ответа как Portals.Special — игра получает все порталы из файла.
                NSData *sp = SMULoadResource(@"special_portals.json");
                id base = [NSJSONSerialization JSONObjectWithData:r.body options:NSJSONReadingMutableContainers error:nil];
                id spj = sp ? [NSJSONSerialization JSONObjectWithData:sp options:0 error:nil] : nil;
                id list = [spj isKindOfClass:[NSDictionary class]] ? spj[@"Special"] : spj;
                if ([base isKindOfClass:[NSMutableDictionary class]] && [list isKindOfClass:[NSArray class]]) {
                    NSMutableDictionary *pt = [base[@"Portals"] isKindOfClass:[NSMutableDictionary class]] ? base[@"Portals"] : [NSMutableDictionary dictionary];
                    pt[@"Special"] = list; base[@"Portals"] = pt;
                    NSData *out = [NSJSONSerialization dataWithJSONObject:base options:0 error:nil];
                    if (out) { SMULog(@"   -> GetGameData: добавлено порталов Special: %lu (ответ %lu байт)", (unsigned long)[list count], (unsigned long)out.length); r.body = out; }
                } else if (!sp) SMULog(@"   -> GetGameData: special_portals.json не найден в data_final — порталы Special не добавлены");
                // Игра разбирает ответ GetGameData из ключа "sections" (корневые ключи она не читает) — дублируем данные туда.
                // Если рядом лежит полный GameData.json, отдаём его целиком (с нашими LoginReward/Special), иначе — только LoginReward.
                {
                    id root2 = [NSJSONSerialization JSONObjectWithData:r.body options:NSJSONReadingMutableContainers error:nil];
                    if ([root2 isKindOfClass:[NSMutableDictionary class]]) {
                        NSData *gdd = SMULoadResource(@"GameData.json");
                        id fullGD = gdd ? [NSJSONSerialization JSONObjectWithData:gdd options:NSJSONReadingMutableContainers error:nil] : nil;
                        BOOL full = [fullGD isKindOfClass:[NSMutableDictionary class]];
                        NSMutableDictionary *secs = full ? (NSMutableDictionary *)fullGD : [NSMutableDictionary dictionary];
                        if (!full) {
                            // Неполный "sections" ломает справочники игры (панель зависает на «ЗАГРУЗКА...») — не отдаём его вовсе.
                            SMULog(@"   -> GetGameData: GameData.json не найден в data_final — положите туда полный GameData.json, иначе награды за вход не появятся");
                            return r;
                        }
                        if (loginYears) secs[@"LoginReward"] = loginYears;
                        { // r116 (перенесено после загрузки полного GameData): у миссий акции 2099 в GameData пустой LocalizationID -> ключ "MISSION.TITLE_.text" не находится (заголовок "error"). Берём ключ из EditorName: ISSUE_2099_B1 -> 2099_B1 (как у ISSUE_VW_B1 -> VW_B1).
                        id msl = secs[@"Missions"]; int fixedN = 0;
                        if ([msl isKindOfClass:[NSArray class]]) for (id mo in msl) {
                            if (![mo isKindOfClass:[NSMutableDictionary class]]) continue;
                            NSString *en = mo[@"EditorName"], *lid = mo[@"LocalizationID"];
                            if (![en isKindOfClass:[NSString class]] || ![en hasPrefix:@"ISSUE_2099"] || ([lid isKindOfClass:[NSString class]] && lid.length)) continue;
                            NSString *k = [en substringFromIndex:6];
                            NSRange gm = [k rangeOfString:@"M" options:NSBackwardsSearch];
                            if (gm.location != NSNotFound && gm.location > 0 && [k characterAtIndex:gm.location - 1] != '_') k = [NSString stringWithFormat:@"%@_%@", [k substringToIndex:gm.location], [k substringFromIndex:gm.location]];
                            mo[@"LocalizationID"] = k; fixedN++;
                        }
                        if (fixedN) SMULog(@"   -> GetGameData: LocalizationID для %d миссий 2099 заполнен из EditorName", fixedN);
                        id spo = SMUConfig()[@"special_objectives"]; // r118: "special_objectives": false в smu_mock.json отключает подстановку целей (для поиска причины крэша)
                        if (!spo || ([spo isKindOfClass:[NSNumber class]] && [spo boolValue])) { // r117: цели миссий 2099 в GameData — заглушки (HighScore, цель 1, IsActive=false): медали пустые, описание целей не показывается.
                          // special_missions.json.Objectives[<id миссии>] = {Template, Unit, Goal}: берём цели миссии-шаблона (322…337) и подставляем Unit/Goal в первую цель.
                            NSData *smd = SMULoadResource(@"special_missions.json");
                            id smj2 = smd ? [NSJSONSerialization JSONObjectWithData:smd options:0 error:nil] : nil;
                            NSDictionary *objm = [smj2 isKindOfClass:[NSDictionary class]] && [smj2[@"Objectives"] isKindOfClass:[NSDictionary class]] ? smj2[@"Objectives"] : nil;
                            NSDictionary *locm = [smj2 isKindOfClass:[NSDictionary class]] && [smj2[@"Localization"] isKindOfClass:[NSDictionary class]] ? smj2[@"Localization"] : nil;
                            NSMutableDictionary *byId = [NSMutableDictionary dictionary];
                            if ([msl isKindOfClass:[NSArray class]]) for (id mo in msl) if ([mo isKindOfClass:[NSDictionary class]] && mo[@"MissionID"]) byId[[mo[@"MissionID"] description]] = mo;
                            int objN = 0, locN = 0; id uo = SMUConfig()[@"objective_units_2099"]; BOOL unitsOn = !uo || ([uo isKindOfClass:[NSNumber class]] && [uo boolValue]); /* r124: по умолчанию включено; "objective_units_2099": false отключает */ // r118: Unit/Goal 2099 из special_missions.json — только по "objective_units_2099": true в smu_mock.json (r117 с ними вылетала)
                            for (NSString *mid in objm) {
                                NSMutableDictionary *tm = byId[mid]; NSDictionary *od = objm[mid];
                                if (![tm isKindOfClass:[NSMutableDictionary class]] || ![od isKindOfClass:[NSDictionary class]]) continue;
                                NSDictionary *src = byId[[od[@"Template"] description]];
                                NSArray *tobj = [src[@"Objectives"] isKindOfClass:[NSArray class]] ? src[@"Objectives"] : nil;
                                if (!tobj.count) continue;
                                NSMutableArray *no = [NSMutableArray array];
                                for (id t in tobj) { NSMutableDictionary *c = [t isKindOfClass:[NSDictionary class]] ? [t mutableCopy] : [NSMutableDictionary dictionary]; c[@"IsActive"] = @YES; [no addObject:c]; }
                                if (unitsOn) { if (od[@"Unit"]) no[0][@"Unit"] = od[@"Unit"]; if (od[@"Goal"]) no[0][@"Goal"] = od[@"Goal"]; }
                                tm[@"Objectives"] = no; objN++;
                                /* r125: из шаблона (322…337) берём только EnergyRequired (+ Objectives выше). LocalizationID остаётся 2099 (из EditorName -> ключи strings_2099.dat). Уровень миссии НЕ меняем.
                                   Опция "template_levels_2099": true в smu_mock.json дополнительно копирует из шаблона LevelIndex и др. (для проверки гипотезы о вылете из-за уровня 2099). */
                                if (src[@"EnergyRequired"]) tm[@"EnergyRequired"] = src[@"EnergyRequired"];
                                id tl = SMUConfig()[@"template_levels_2099"];
                                if ([tl isKindOfClass:[NSNumber class]] && [tl boolValue]) for (NSString *fk in @[@"LevelIndex", @"StartSegmentName", @"StartBGMName", @"StartAmbName", @"StartCinematicList", @"Weather", @"PowerupSpawnSkipMin", @"PowerupSpawnSkipMax", @"Type", @"InternalType", @"Costume", @"MissionGlotID", @"SpeakerPickup"]) if (src[fk]) tm[fk] = src[fk];
                            }
                            for (NSString *mid in locm) { NSMutableDictionary *tm = byId[mid]; if ([tm isKindOfClass:[NSMutableDictionary class]] && [locm[mid] isKindOfClass:[NSString class]]) { tm[@"LocalizationID"] = locm[mid]; locN++; } }
                            if (objN || locN) SMULog(@"   -> GetGameData: цели 2099 из special_missions.json: миссий %d, Localization: %d", objN, locN);
                        }
                    }
                        // «Special Event» в UnlockFeatures оставлен как есть ("Experienced" = _current_league >= 2): без подмены на Rookie.
                        // Версия данных должна совпадать с версией клиента (4.6.0c), иначе игра показывает «Требуется обновиться до последней версии».
                        {
                            NSString *cid = [preq[@"client_id"] isKindOfClass:[NSString class]] ? preq[@"client_id"] : nil;
                            if (cid.length < 8) cid = @"1765:53919:4.6.0c:ios:appstore";
                            if (full) SMULog(@"   -> GetGameData: Version в GameData.json был %@ -> %@", secs[@"Version"], cid);
                            secs[@"Version"] = @{@"Version": cid};
                        }
                        if (full && [list isKindOfClass:[NSArray class]]) {
                            NSMutableDictionary *pt2 = [secs[@"Portals"] isKindOfClass:[NSMutableDictionary class]] ? secs[@"Portals"] : [NSMutableDictionary dictionary];
                            pt2[@"Special"] = list; secs[@"Portals"] = pt2;
                        }
                        root2[@"sections"] = secs;
    root2[@"GameVersion"] = @"4.6.0";   // версия игры (как в Backup игры); Version/Version в секциях — полная строка сборки
                        // Колбэк GetGameData (0x1007b3828) разбирает "sections" только при флаге успеха; флаг берётся из целого "success" (как у RankUp).
                        root2[@"success"] = @1;
                        NSData *o3 = [NSJSONSerialization dataWithJSONObject:root2 options:0 error:nil];
                        if (o3) { r.body = o3; SMULog(@"   -> GetGameData: sections добавлен (%@, ответ %lu байт)", full ? @"полный GameData.json" : @"только LoginReward — положите GameData.json в data_final для полного набора", (unsigned long)o3.length); }
                    }
                }
            }
            if (r) return r;
        }
        if ([lp containsString:@"/updateprofile/"] && [lp hasSuffix:@"inventory.php"]) {
            SMULog(@"   -> portal inventory (%@)", lp.lastPathComponent);
            // Игра разбирает ответ как документ профиля (ключи _config_version, _inventory, _pending_rewards,
            // _srequests, total_spent … — как в start.json). Отдаём его с актуальным балансом; письмо — один раз.
            return SMUPortalReply(preq, [[SMUProfile shared] startDocumentConsumingMail:YES], nil);
        }
        if ([lp hasSuffix:@"/messages/inboxrequest.php"]) {
            SMULog(@"   -> portal inbox");
            NSDictionary *st = [[SMUProfile shared] startDocumentConsumingMail:YES];
            // Формат писем игры неизвестен, а ответ с «messages» ронял игру при запуске — письма не отдаём
            // (ключ "inbox_messages": true в smu_mock.json включает старое поведение для опытов).
            id im = SMUConfig()[@"inbox_messages"];
            if ([im isKindOfClass:[NSNumber class]] && [im boolValue])
                return SMUPortalReply(preq, nil, @{@"status": @0, @"messages": st[@"_mail"] ?: @[]});
            return SMUPortalReply(preq, nil, @{@"status": @0, @"messages": @[]});
        }
        if ([lp hasSuffix:@"/validation/consumeenergy.php"]) {
            // Вход в уровень: игра шлёт {spiders:[...], stamina:N, srequestID} и ждёт подтверждения списания энергии.
            // Как и у RankUp, подтверждением служит {"success":1 (целое число), "srequestID":[id]}.
            SMULog(@"   -> portal ConsumeEnergy stamina=%@ spiders=%@ -> success:1", preq[@"stamina"], preq[@"spiders"]);
            NSMutableDictionary *r = [NSMutableDictionary dictionaryWithObject:@1 forKey:@"success"];
            if (preq[@"srequestID"]) r[@"srequestID"] = @[preq[@"srequestID"]];
            return SMUPortalResponseRaw(r);
        }
        if ([lp hasSuffix:@"/validation/openportal.php"]) {
            // Колбэк OpenPortal (0x1003a5654) читает из ответа "processedRewards" и по первой награде показывает анимацию/выдачу.
            // Пузырьки не списываем (по просьбе). Награда: случайный костюм из "portal_costumes" (по умолчанию — известные id).
            // Пул «Standard Rookie» по экрану игры: четыре обычных по 100 карт и два необычных по 45 карт.
            // id необычных («Человек-Паук» и «Бен Рейли») неизвестны — добавь в smu_mock.json: "portal_pool": [{"item":"Costume_..._U","amount":45}].
            // Пул из GameData.json (Portal_Standard_00, RewardObject): "id:карты" и вес выпадения (сумма 100).
            // Пул берём из GameData.json по portal_name (Standard и Premium, все уровни); неизвестный портал — Standard_00.
            static NSDictionary *allPools = nil;
            if (!allPools) allPools = [NSJSONSerialization JSONObjectWithData:[kSMUPortalPoolsJSON dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
            NSString *pn = [preq[@"portal_name"] isKindOfClass:[NSString class]] ? preq[@"portal_name"] : @"Portal_Standard_00";
            BOOL useVoucher = SMUPortalVoucherCount(pn) > 0;   // ваучер из ежедневного бонуса: открытие без списания
            if (useVoucher) SMULog(@"   -> OpenPortal %@: ваучер — списание пропущено", pn);
            { NSString *pe = useVoucher ? nil : SMUChargePortal(pn);
              if (pe) {
                  SMULog(@"   -> portal OpenPortal %@ ОТКАЗ: %@", pn, pe);
                  NSMutableDictionary *e = [NSMutableDictionary dictionaryWithDictionary:@{@"success": @0, @"error": @1}];
                  if (preq[@"srequestID"]) e[@"srequestID"] = @[preq[@"srequestID"]];
                  return SMUPortalResponseRaw(e);
              } }
            NSArray *raw = allPools[pn];
            if (![raw isKindOfClass:[NSArray class]] || !raw.count) {   // портал Special (Uncommon/Rare/Epic/Titan…, в т.ч. подставленный в магазин): пул из GameData.json
                static id gdv = nil; if (!gdv) { NSData *dd = SMULoadResource(@"GameData.json"); gdv = dd ? [NSJSONSerialization JSONObjectWithData:dd options:0 error:nil] : @0; }
                NSDictionary *def = [gdv isKindOfClass:[NSDictionary class]] ? SMUFindPortalDef(gdv[@"Portals"] ?: gdv, pn) : nil;
                if (!def) { id ex = [NSJSONSerialization JSONObjectWithData:[kSMUExtraSpecialJSON dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil]; def = SMUFindPortalDef(ex, pn); }
                for (id g in def[@"RewardObject"]) if ([g isKindOfClass:[NSArray class]] && [g count]) { raw = g; break; }
            }
            if (![raw isKindOfClass:[NSArray class]] || !raw.count) { SMULog(@"   -> портал %@: пула нет в GameData, беру Portal_Standard_00", pn); raw = allPools[@"Portal_Standard_00"]; }
            NSMutableArray *pool = [NSMutableArray array];
            for (NSArray *e in raw) {
                NSArray *ia = [e[0] componentsSeparatedByString:@":"];
                if (ia.count == 2) [pool addObject:@{@"item": ia[0], @"amount": @([ia[1] integerValue]), @"w": e[1]}];
            }
            double total = 0; for (NSDictionary *e in pool) total += [e[@"w"] doubleValue];
            double roll = total * ((double)arc4random() / 4294967296.0); NSDictionary *pick = pool.lastObject;
            for (NSDictionary *e in pool) { roll -= [e[@"w"] doubleValue]; if (roll < 0) { pick = e; break; } }
            NSString *item = pick[@"item"]; NSNumber *amt = [pick[@"amount"] isKindOfClass:[NSNumber class]] ? pick[@"amount"] : @100;
            NSMutableDictionary *rv = [NSMutableDictionary dictionaryWithDictionary:@{
                @"success": @1,
                @"processedRewards": @[@{@"item": item, @"Amount": amt, @"quantity": amt}]}];
            if (preq[@"srequestID"]) rv[@"srequestID"] = @[preq[@"srequestID"]];
            BOOL isPiece = [item hasPrefix:@"Piece_"];
            if (isPiece) {
                // Фрагменты героя _R5 хранятся в 6-й секции строки костюма ("ID:0:0:0:0.000000:950,seed,20"), как в настоящем сохранении.
                // 1000 фрагментов = 1 карта: списывается 1000, остаток сохраняется.
                NSString *hero = nil;
                id gd2 = gdvForPieces();
                NSArray *chars = [gd2 isKindOfClass:[NSDictionary class]] ? gd2[@"Characters"] : nil;
                for (NSDictionary *ch in chars)
                    if ([ch[@"PieceName"] isEqual:item]) { hero = ch[@"Name"]; break; }
                NSInteger oldPc = hero ? SMUR5Pieces(hero) : 0;
                NSInteger tot = (hero ? SMUR5Pieces(hero) : 0) + [amt integerValue];
                NSInteger need = 1000;
                { NSString *pl0 = hero ? [[SMUProfile shared] costumeLineForId:hero] : nil;
                  NSArray *pp0 = [pl0 componentsSeparatedByString:@":"];
                  (void)pp0;
                  NSMutableArray *ul = [([[NSUserDefaults standardUserDefaults] arrayForKey:@"smu_r5_unlocked"] ?: @[]) mutableCopy];
                  BOOL had = hero && SMUR5IsCollected(hero);   // собран только если мы сами его собрали (1000 фрагментов / RankUp)
                  NSInteger cardsOut = hero ? tot / need : 0;      // каждые 1000 фрагментов = 1 карта, независимо от того, собран ли герой
                  BOOL now = !had && cardsOut > 0;                 // первая карта делает героя собранным
                  tot -= cardsOut * need;
                  NSInteger cardsAdd = had ? cardsOut : MAX(cardsOut - 1, 0);   // у уже собранного все карты идут в «cards»
                  BOOL unl = had || now;
                  gR5CardsAdd = cardsAdd;
                  if (now && ![ul containsObject:hero]) { [ul addObject:hero]; [[NSUserDefaults standardUserDefaults] setObject:ul forKey:@"smu_r5_unlocked"]; }
                  if (hero) {
                      // Герой _R5 пишется ТОЛЬКО в сохранение (профиль + ответ портала). В память игры (загрузчик костюмов) не добавляем —
                      // игра прочитает его из сохранения сама (при следующем входе).
                      if (![[SMUProfile shared] costumeLineForId:hero]) { [[SMUProfile shared] setCostumeLine:[NSString stringWithFormat:@"%@:0:0:0:0.000000:0,%u,20", hero, 1000000 + arc4random_uniform(9000000)] forId:hero]; }
                      // Только что собранный герой (первая карта) регистрируется в игре, чтобы появиться в «Моей команде» сразу;
                      // герои в карточном прогрессе (не собраны) в память не попадают. Строка профиля — после выдачи.
                      // Собранный герой (ранг 1) — ещё и в память игры, чтобы он сразу появился в «Моей команде».
                      // Герой в прогрессе (ранг 0) остаётся ТОЛЬКО в сохранении: загрузчик делал бы его открытым.
                      SMUR5Register(hero, tot, unl);              // строка профиля
                      if (now) SMUR5AddTeamPower(hero);           // первый ранг: +19 к командной силе
                      SMUR5LoadInGame(hero, unl);                 // и в «Мою команду»: прогресс — ранг 0, собран — ранг 1
                      // Попап прогресса пишет счётчик в объект героя из памяти: если героя ещё нет, анимацию запускаем после регистрации (загрузчик через 3 с),
                      // иначе счётчик попадёт в чужой объект. Поэтому: герой уже в памяти — 1.2 с, новый — 5.5 с.
                      SMUR5Animate(hero, oldPc, [amt integerValue], SMUR5InMemory(hero) ? 1.2 : 5.5);
                      if (cardsOut > 0) SMULog(@"   -> портал: фрагменты %@ -> карт %ld (%@), списано %ld, остаток %ld", item, (long)cardsOut, now ? @"герой собран" : @"+карты героя", (long)(cardsOut * need), (long)tot);
                  } }
                SMULog(@"   -> портал: фрагменты %@ = %ld", item, (long)tot);
                { NSString *hl = hero ? [[SMUProfile shared] costumeLineForId:hero] : nil;
                  if (hl) rv[@"inventory"] = @{@"Costumes": @{hero: hl}};
                  SMULog(@"   -> R5: ответ портала inventory = %@", rv[@"inventory"]); }
            } else {
            SMUR5QuietDuringLoad();
            { NSString *ge = SMUGrantCostumeInGame(item, [amt integerValue]); if (ge) SMULog(@"   -> портал: выдача не удалась: %@", ge); }
            }
            if (useVoucher) SMUPortalVoucherAdd(pn, -1);
            SMUPokeConsume(pn);
            { // Обновлённая строка костюма из профиля сервера — в ответ портала (отключить: "portal_return_inventory": false)
              NSString *cl = isPiece ? nil : [[SMUProfile shared] costumeLineForId:item];
              id ri = SMUConfig()[@"portal_return_inventory"];
              if (cl && !([ri isKindOfClass:[NSNumber class]] && ![ri boolValue])) { rv[@"inventory"] = @{@"Costumes": @{item: cl}}; SMULog(@"   -> в ответе портала inventory.Costumes: %@", cl); } }
            SMULog(@"   -> portal OpenPortal %@ content_id=%@ -> награда %@ x%@ ", preq[@"portal_name"], preq[@"content_id"], item, amt);
            return SMUPortalResponseRaw(rv);
        }
        if ([lp hasSuffix:@"/validation/claimdailychallengereward.php"]) {
            // Награды заданий: Bronze — 200 пузырьков, Silver — 1000 пузырьков, Gold — 3 ISO-8 (как в OlsManager.DailyChallenge.Reward).
            NSString *tp = [preq[@"type"] isKindOfClass:[NSString class]] ? preq[@"type"] : @"";
            BOOL cash = [tp isEqualToString:@"Gold"]; int32_t amt = cash ? 3 : [tp isEqualToString:@"Silver"] ? 1000 : [tp isEqualToString:@"Bronze"] ? 200 : 0;
            // Игра берёт баланс из ответа: inventory.coins / inventory.cash (абсолютные значения). Начисляем в память и отдаём итог.
            NSString *er = amt ? SMUAddCurrency(cash, amt) : @"неизвестный тип награды";
            NSMutableDictionary *rv = [NSMutableDictionary dictionaryWithObject:@1 forKey:@"success"];
            int32_t lc = 0, lca = 0; NSMutableDictionary *iv = [NSMutableDictionary dictionary];
            if (!er && gCoinAddr && SMURead(gCoinAddr, &lc, 4) && SMURead(gCoinAddr - 4, &lca, 4)) { iv[@"coins"] = @(lc); iv[@"cash"] = @(lca); }
            else if (amt) { NSDictionary *bp = gSMUBackup[@"Profile"]; if ([bp isKindOfClass:[NSDictionary class]]) { iv[@"coins"] = @([bp[@"Coins"] integerValue] + (cash ? 0 : amt)); iv[@"cash"] = @([bp[@"Cash"] integerValue] + (cash ? amt : 0)); } }
            if (iv.count) rv[@"inventory"] = iv;
            SMULog(@"   -> portal ClaimDailyChallengeReward type=%@ challenge=%@ -> %@; inventory=%@", tp, preq[@"challenge"], er ?: @"выдано", iv);
            if (preq[@"srequestID"]) rv[@"srequestID"] = @[preq[@"srequestID"]];
            return SMUPortalResponseRaw(rv);
        }
        if ([lp hasSuffix:@"/validation/buyitems.php"]) {
            // Покупка расходника за ISO-8 (запрос: {"item":"Consumable_X"}, по одной штуке). Цены заданы пользователем.
            static NSDictionary *prices = nil;
            if (!prices) prices = @{@"Consumable_Alliance_Token": @7, @"Consumable_ComboAttack": @2, @"Consumable_HeightenedSense": @5, @"Consumable_Hunter": @1};
            NSString *item = [preq[@"item"] isKindOfClass:[NSString class]] ? preq[@"item"] : @"";
            int32_t price = (int32_t)[prices[item] intValue];
            NSMutableDictionary *rv = [NSMutableDictionary dictionaryWithObject:@1 forKey:@"success"];
            if (preq[@"srequestID"]) rv[@"srequestID"] = @[preq[@"srequestID"]];
            if ([item hasPrefix:@"Powerup_"]) {
                // Улучшение усиления: запрос "Powerup_X_N" = перейти на уровень N. Уровень 1 -> 2 стоит 12500 пузырьков.
                NSRange us = [item rangeOfString:@"_" options:NSBackwardsSearch];
                NSString *base = us.location != NSNotFound ? [item substringToIndex:us.location] : item;
                int32_t target = us.location != NSNotFound ? (int32_t)[[item substringFromIndex:us.location + 1] intValue] : 0;
                BOOL moreCr = [base isEqualToString:@"Powerup_MoreCredits"];   // Бонус пузырьков: каждый уровень — 75 ISO-8
                if (target < 2 || target > 6) { SMULog(@"   -> portal BuyItems %@: цена для уровня %d не задана — оставляю как есть", item, target); return SMUPortalResponseRaw(rv); }
                // Цена уровня N (с N-1): 2 — 12500, 3 — 30000, 4 — 80000 пузырьков; 5 — 28, 6 — 60 ISO-8.
                static const int32_t kPuCost[7] = {0, 0, 12500, 30000, 80000, 28, 60};
                const int32_t pc = moreCr ? 75 : kPuCost[target]; const BOOL pcash = moreCr || target >= 5;
                SMUAddCurrency(YES, 0);
                int32_t coins = -1, cashv = -1; if (gCoinAddr) { SMURead(gCoinAddr, &coins, 4); SMURead(gCoinAddr - 4, &cashv, 4); }
                int32_t have = pcash ? cashv : coins;
                if (have < pc) {
                    SMULog(@"   -> portal BuyItems %@ ОТКАЗ: не хватает %@ (%d/%d)", item, pcash ? @"ISO-8" : @"пузырьков", have, pc);
                    NSMutableDictionary *e = [NSMutableDictionary dictionaryWithDictionary:@{@"success": @0, @"error": @1}];
                    if (preq[@"srequestID"]) e[@"srequestID"] = @[preq[@"srequestID"]];
                    return SMUPortalResponseRaw(e);
                }
                uintptr_t la = SMUPowerupLevelAddr(base); int32_t lv = 0;
                if (!la || !SMURead(la, &lv, 4) || lv < 0 || lv > 100) { SMULog(@"   -> %@: уровень в памяти игры не найден (addr=0x%lx) — не списываю", base, (unsigned long)la); return SMUPortalResponseRaw(rv); }
                if (lv >= target) { SMULog(@"   -> %@: уже уровень %d — без списания", base, lv); return SMUPortalResponseRaw(rv); }
                NSString *er = SMUAddCurrency(pcash, -pc);
                *(int32_t *)la = target;
                int32_t was = have, want = have - pc; uintptr_t cad = pcash ? gCoinAddr - 4 : gCoinAddr;
                for (NSNumber *dl in @[@2.0, @5.0, @9.0]) {
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(dl.doubleValue * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                        int32_t cur = 0;
                        if (cad && !er && SMURead(cad, &cur, 4) && cur == was) { *(int32_t *)cad = want; SMULog(@"   -> пузырьки откатились к %d — выставляю %d", cur, want); }
                        if (SMURead(la, &cur, 4) && cur < target) { *(int32_t *)la = target; SMULog(@"   -> %@ откатился к %d — выставляю %d", base, cur, target); }
                    });
                }
                NSMutableDictionary *bp = [gSMUBackup[@"Profile"] isKindOfClass:[NSMutableDictionary class]] ? gSMUBackup[@"Profile"] : nil;
                if (bp) { bp[base] = @(target); SMUSaveBackup(); }
                int32_t cash = 0; if (gCoinAddr) SMURead(gCoinAddr - 4, &cash, 4);
                rv[@"inventory"] = @{@"coins": @(pcash ? coins : want), @"cash": @(pcash ? want : cash), base: @(target)};
                SMULog(@"   -> portal BuyItems %@: -%d %@ (%d -> %d), %@ уровень %d -> %d (%@)", item, pc, pcash ? @"ISO-8" : @"пузырьков", have, want, base, lv, target, er ?: @"ok");
                return SMUPortalResponseRaw(rv);
            }
            if (!price) { SMULog(@"   -> portal BuyItems %@: цена неизвестна — оставляю как есть", item); return SMUPortalResponseRaw(rv); }
            SMUAddCurrency(YES, 0);   // находит адрес баланса (если ещё не найден)
            int32_t cash = -1, coins = 0;
            if (gCoinAddr) { SMURead(gCoinAddr - 4, &cash, 4); SMURead(gCoinAddr, &coins, 4); }
            if (cash < 0) { NSDictionary *bp = gSMUBackup[@"Profile"]; if ([bp isKindOfClass:[NSDictionary class]]) cash = (int32_t)[bp[@"Cash"] integerValue]; }
            if (cash < price) {
                SMULog(@"   -> portal BuyItems %@ ОТКАЗ: не хватает ISO-8 (%d/%d)", item, cash, price);
                NSMutableDictionary *e = [NSMutableDictionary dictionaryWithDictionary:@{@"success": @0, @"error": @1}];
                if (preq[@"srequestID"]) e[@"srequestID"] = @[preq[@"srequestID"]];
                return SMUPortalResponseRaw(e);
            }
            NSString *er = gCoinAddr ? SMUAddCurrency(YES, -price) : nil;
            if (!er && gCoinAddr) {
                uintptr_t ca = gCoinAddr - 4; int32_t was = cash, want = cash - price;
                for (NSNumber *dl in @[@2.0, @5.0, @9.0]) {
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(dl.doubleValue * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                        int32_t cur = 0;
                        if (SMURead(ca, &cur, 4) && cur == was) { *(int32_t *)ca = want; SMULog(@"   -> ISO-8 откатился к %d — выставляю %d снова", cur, want); }
                    });
                }
            }
            { // +1 штука в памяти игры (счётчик предмета), с повторной проверкой на откат
              uintptr_t ca = SMUConsumableCountAddr(item); int32_t c0 = 0;
              if (ca && SMURead(ca, &c0, 4) && c0 >= 0 && c0 < 100000) {
                  *(int32_t *)ca = c0 + 1;
                  SMULog(@"   -> %@ в памяти игры: %d -> %d", item, c0, c0 + 1);
                  int32_t was = c0, want = c0 + 1;
                  for (NSNumber *dl in @[@2.0, @5.0, @9.0]) {
                      dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(dl.doubleValue * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                          int32_t cur = 0;
                          if (SMURead(ca, &cur, 4) && cur == was) { *(int32_t *)ca = want; SMULog(@"   -> %@ откатился к %d — выставляю %d", item, cur, want); }
                      });
                  }
              } else SMULog(@"   -> %@: счётчик в памяти игры не найден (addr=0x%lx)", item, (unsigned long)ca);
            }
            // Количество расходника ведём в копии Backup (Inventory.Consumables).
            NSMutableDictionary *inv = [gSMUBackup[@"Inventory"] isKindOfClass:[NSMutableDictionary class]] ? gSMUBackup[@"Inventory"] : nil;
            NSMutableDictionary *cons = [inv[@"Consumables"] isKindOfClass:[NSMutableDictionary class]] ? inv[@"Consumables"] : nil;
            NSInteger cnt = [cons[item] integerValue] + 1;
            if (cons) { cons[item] = @(cnt); SMUSaveBackup(); }
            NSMutableDictionary *iv = [NSMutableDictionary dictionaryWithDictionary:@{@"cash": @(cash - price), @"coins": @(coins), item: @(cnt)}];
            iv[@"Consumables"] = @{item: @(cnt)};
            rv[@"inventory"] = iv;
            SMULog(@"   -> portal BuyItems %@: -%d ISO-8 (%d -> %d), штук теперь %ld (%@) inventory=%@", item, price, cash, cash - price, (long)cnt, er ?: @"ok", iv);
            return SMUPortalResponseRaw(rv);
        }
        if ([lp hasSuffix:@"/validation/revive.php"]) {
            // Платное возрождение: цена в ISO-8 = GameData.Revival[n], n = номер возрождения на уровне (0 — первое).
            // Если игра шлёт номер сама — берём его, иначе считаем сами (счётчик сбрасывается при конце уровня или после 15 мин тишины).
            static const int kRevival[45] = {1,2,3,3,4,5,7,10,13,16,20,25,66,75,84,94,105,116,127,139,152,165,178,192,207,222,237,253,270,287,302,322,341,360,379,399,420,441,462,484,507,530,553,577,602};
            NSTimeInterval nowT = [[NSDate date] timeIntervalSince1970];
            if (gSMUReviveLast > 0 && nowT - gSMUReviveLast > 900) gSMUReviveIdx = 0;
            NSInteger idx = gSMUReviveIdx;
            for (NSString *k in @[@"revives", @"reviveCount", @"revive_count", @"count", @"times", @"numRevives"]) {
                id v = preq[k]; if ([v isKindOfClass:[NSNumber class]] || [v isKindOfClass:[NSString class]]) { idx = [v integerValue]; break; }
            }
            if (idx < 0) idx = 0; if (idx > 44) idx = 44;
            int price = kRevival[idx];
            SMUAddCurrency(YES, 0);
            int32_t cash = -1, coins = 0;
            if (gCoinAddr) { SMURead(gCoinAddr - 4, &cash, 4); SMURead(gCoinAddr, &coins, 4); }
            if (cash < 0) { NSDictionary *bp = gSMUBackup[@"Profile"]; if ([bp isKindOfClass:[NSDictionary class]]) cash = (int32_t)[bp[@"Cash"] integerValue]; }
            SMULog(@"   -> portal Revive: параметры=%@, возрождение №%ld, цена %d ISO-8, баланс %d", preq, (long)idx + 1, price, cash);
            if (cash < price) {
                SMULog(@"   -> portal Revive ОТКАЗ: не хватает ISO-8 (%d/%d)", cash, price);
                NSMutableDictionary *e = [NSMutableDictionary dictionaryWithDictionary:@{@"success": @0, @"error": @1}];
                if (preq[@"srequestID"]) e[@"srequestID"] = @[preq[@"srequestID"]];
                return SMUPortalResponseRaw(e);
            }
            NSString *er = gCoinAddr ? SMUAddCurrency(YES, -price) : nil;
            if (!er && gCoinAddr) {
                uintptr_t ca = gCoinAddr - 4; int32_t was = cash, want = cash - price;
                for (NSNumber *dl in @[@2.0, @5.0, @9.0]) {
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(dl.doubleValue * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                        int32_t cur = 0;
                        if (SMURead(ca, &cur, 4) && cur == was) { *(int32_t *)ca = want; SMULog(@"   -> ISO-8 откатился к %d — выставляю %d", cur, want); }
                    });
                }
            }
            gSMUReviveIdx = idx + 1; gSMUReviveLast = nowT;
            NSMutableDictionary *bp = [gSMUBackup[@"Profile"] isKindOfClass:[NSMutableDictionary class]] ? gSMUBackup[@"Profile"] : nil;
            if (bp) { bp[@"Cash"] = @(cash - price); SMUSaveBackup(); }
            NSMutableDictionary *rv = [NSMutableDictionary dictionaryWithObject:@1 forKey:@"success"];
            int32_t lc = 0, lca = 0;
            if (gCoinAddr && SMURead(gCoinAddr, &lc, 4) && SMURead(gCoinAddr - 4, &lca, 4)) rv[@"inventory"] = @{@"coins": @(lc), @"cash": @(lca)};
            else rv[@"inventory"] = @{@"coins": @(coins), @"cash": @(cash - price)};
            if (preq[@"srequestID"]) rv[@"srequestID"] = @[preq[@"srequestID"]];
            SMULog(@"   -> portal Revive: -%d ISO-8 (%d -> %d) (%@) inventory=%@", price, cash, cash - price, er ?: @"ok", rv[@"inventory"]);
            return SMUPortalResponseRaw(rv);
        }
        if ([lp hasSuffix:@"/validation/yellowenemy.php"]) {
            // Золотой враг: GameData.Gameplay.YellowEnemiesCashAward = 1 ISO-8 за убийство (дневной лимит YellowEnemiesDailyMax = 1 не применяем).
            // Ключ "yellow_enemy_cash" в smu_mock.json меняет сумму (0 — отключить).
            id yc = SMUConfig()[@"yellow_enemy_cash"];
            int32_t amt = [yc isKindOfClass:[NSNumber class]] ? [yc intValue] : 1;
            int32_t cashBefore = -1; { int32_t cb = 0; if (amt > 0 && gCoinAddr && SMURead(gCoinAddr - 4, &cb, 4)) cashBefore = cb; }
            NSString *er = amt > 0 ? SMUAddCurrency(YES, amt) : @"отключено";
            if (!er && cashBefore >= 0) {
                uintptr_t ca = gCoinAddr - 4; int32_t was = cashBefore, want = cashBefore + amt;
                for (NSNumber *dl in @[@2.0, @5.0, @9.0]) {
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(dl.doubleValue * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                        int32_t cur = 0;
                        if (SMURead(ca, &cur, 4) && cur == was) { *(int32_t *)ca = want; SMULog(@"   -> ISO-8 откатился к %d — выставляю %d снова", cur, want); }
                    });
                }
            }
            NSMutableDictionary *rv = [NSMutableDictionary dictionaryWithObject:@1 forKey:@"success"];
            int32_t lc = 0, lca = 0;
            if (!er && gCoinAddr && SMURead(gCoinAddr, &lc, 4) && SMURead(gCoinAddr - 4, &lca, 4)) rv[@"inventory"] = @{@"coins": @(lc), @"cash": @(lca)};
            SMULog(@"   -> portal YellowEnemy -> +%d ISO-8 (%@) inventory=%@", amt, er ?: @"выдано", rv[@"inventory"]);
            if (preq[@"srequestID"]) rv[@"srequestID"] = @[preq[@"srequestID"]];
            return SMUPortalResponseRaw(rv);
        }
        if ([lp hasSuffix:@"/validation/claimloginreward.php"]) {
            // Если игра всё же шлёт запрос на получение: тот же расчёт, тот же защитный «один раз в день».
            NSMutableDictionary *rv = [NSMutableDictionary dictionaryWithObject:@1 forKey:@"success"];
            if (preq[@"srequestID"]) rv[@"srequestID"] = @[preq[@"srequestID"]];
            SMULog(@"   -> portal ClaimLoginReward: параметры=%@", preq);
            NSString *why = nil;
            NSDictionary *iv = SMUDailyBonusClaim(&why);
            if (!iv && ![why isEqualToString:@"награда за этот день уже получена"] && ![why isEqualToString:@"баланс в памяти ещё не найден"]) {
                SMULog(@"   -> ежедневный бонус ОТКАЗ: %@", why);
                NSMutableDictionary *e = [NSMutableDictionary dictionaryWithDictionary:@{@"success": @0, @"error": @1}];
                if (preq[@"srequestID"]) e[@"srequestID"] = @[preq[@"srequestID"]];
                return SMUPortalResponseRaw(e);
            }
            if (!iv && [why isEqualToString:@"награда за этот день уже получена"]) {
                // Отказ (success:0) игра воспринимает как ошибку и повторяет запрос десятки раз, кнопка остаётся. Отвечаем успехом
                // без новой награды: только текущие балансы — игра закрывает получение, повторы прекращаются.
                int32_t lc = 0, lca = 0; NSMutableDictionary *inv = [NSMutableDictionary dictionary];
                if (gCoinAddr && SMURead(gCoinAddr, &lc, 4) && SMURead(gCoinAddr - 4, &lca, 4)) { inv[@"coins"] = @(lc); inv[@"cash"] = @(lca); }
                SMULog(@"   -> ежедневный бонус: уже получен сегодня — отвечаю success:1 без новой награды");
                rv[@"inventory"] = inv;
                return SMUPortalResponseRaw(rv);
            }
            if (!iv) { SMULog(@"   -> ежедневный бонус: %@", why); NSMutableDictionary *e = [NSMutableDictionary dictionaryWithDictionary:@{@"success": @0, @"error": @1}]; if (preq[@"srequestID"]) e[@"srequestID"] = @[preq[@"srequestID"]]; return SMUPortalResponseRaw(e); }
            rv[@"inventory"] = iv;
            return SMUPortalResponseRaw(rv);
        }
        if ([lp hasSuffix:@"/validation/spideyopsstart.php"]) {
            // Старт операции: запоминаем её в документе профиля (_spideyOps), чтобы игра помнила активную операцию и таймер.
            static NSDictionary *opsTimes = nil, *opsRew = nil;
            if (!opsTimes) opsTimes = [NSJSONSerialization JSONObjectWithData:[kSMUSpideyOpsTimesJSON dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
            if (!opsRew) opsRew = [NSJSONSerialization JSONObjectWithData:[kSMUSpideyOpsJSON dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
            NSString *oid = [NSString stringWithFormat:@"%@", preq[@"id"] ?: @""];
            long mins = [opsTimes[oid] longValue];
            long nowS = (long)[[NSDate date] timeIntervalSince1970];
            if (mins > 0) {
                NSDictionary *st = @{@"Id": @([oid integerValue]), @"timeStart": @(nowS), @"timeEnd": @(nowS + mins * 60),
                                     @"Reward": opsRew[oid] ?: @[], @"index": @(-1)};
                [[NSUserDefaults standardUserDefaults] setObject:st forKey:@"smu_ops_state"]; [[NSUserDefaults standardUserDefaults] synchronize];
                SMULog(@"   -> portal SpideyOpsStart id=%@: %ld мин, конец через %ld с — записано в _spideyOps", oid, mins, mins * 60);
                // Клиент после ответа «success» сам таймер не знает: Id он ставит у себя, а timeStart/timeEnd читает только из документа профиля
                // при следующей загрузке (разбор 0x10038xxx: объект профиля [+0x290]=Id, [+0x2b8]=длительность, [+0x2c0]=timeEnd, [+0x2c8]=timeStart, double).
                // Поэтому пишем их прямо в профиль в памяти (с логом значений до/после), иначе таймер на экране стоит на заглушке.
                { long sid2 = [oid integerValue], dur = mins * 60, ns2 = nowS;
                  for (NSNumber *dl in @[@0.3, @1.5, @5.0]) dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)([dl doubleValue] * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    typedef struct { uint64_t a, b, c; } SMUOpsSp;
                    intptr_t sl = _dyld_get_image_vmaddr_slide(0);
                    SMUOpsSp (*getSp)(void) = (SMUOpsSp (*)(void))(0x10017d4b0 + sl);
                    uintptr_t root = (uintptr_t)getSp().a, prof = 0; int32_t idv = 0, durv = 0; double te = 0, ts = 0;
                    if (!root || !SMURead(root + 0x960, &prof, 8) || !prof) { SMULog(@"   -> SpideyOps: профиль в памяти не найден"); return; }
                    SMURead(prof + 0x290, &idv, 4); SMURead(prof + 0x2b8, &durv, 4); SMURead(prof + 0x2c0, &te, 8); SMURead(prof + 0x2c8, &ts, 8); { int32_t am = 0; SMURead(prof + 0x2d4, &am, 4); SMULog(@"   -> SpideyOps: m_ActiveMissionID в памяти = %d", am); }
                    SMULog(@"   -> SpideyOps в памяти ДО (%.1f с): Id=%d длит=%d timeEnd=%.0f timeStart=%.0f (сейчас %ld)", [dl doubleValue], idv, durv, te, ts, (long)time(NULL));
                    if (idv == (int32_t)sid2 || idv <= 0) {
                        *(int32_t *)(prof + 0x290) = (int32_t)sid2; *(int32_t *)(prof + 0x2b8) = (int32_t)dur;
                        *(double *)(prof + 0x2c0) = (double)(ns2 + dur); *(double *)(prof + 0x2c8) = (double)ns2;
                        // Индекс активной миссии (m_ActiveMissionID меню операций читается из [профиль+0x2d4] = Id/100 - 1, как в разборе документа профиля 0x100384cdc).
                        *(int32_t *)(prof + 0x2d4) = (int32_t)(sid2 / 100) - 1; *(int32_t *)(prof + 0x2d0) = -1;
                        SMULog(@"   -> SpideyOps: записано в память профиля: Id=%ld, длит=%ld, timeEnd=%ld, timeStart=%ld, m_ActiveMissionID=%d", sid2, dur, ns2 + dur, ns2, (int)(sid2 / 100) - 1);
                    } else SMULog(@"   -> SpideyOps: в профиле другая операция (Id=%d) — не трогаю", idv);
                  }); }
            } else SMULog(@"   -> portal SpideyOpsStart id=%@: длительность неизвестна", oid);
            NSMutableDictionary *rv = [NSMutableDictionary dictionaryWithObject:@1 forKey:@"success"];
            if (preq[@"srequestID"]) rv[@"srequestID"] = @[preq[@"srequestID"]];
            return SMUPortalResponseRaw(rv);
        }
        if ([lp hasSuffix:@"/validation/spideyops.php"]) {
            // Паучьи операции: успех/провал игра решает сама (шанс по формуле SpideyOps_*), в запросе завершения: id операции,
            // reward_part = 0.25 только при ПРОВАЛЕ (тогда наград не даём), doRush = 1 и minutesRemain при ускорении за ISO-8.
            // Стоимость ускорения как в игре: max(1, ConversionB * minutes^ConversionE) = 0.12 * мин^0.947.
            static NSDictionary *opsRewards = nil;
            if (!opsRewards) opsRewards = [NSJSONSerialization JSONObjectWithData:[kSMUSpideyOpsJSON dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
            NSString *oid = [NSString stringWithFormat:@"%@", preq[@"id"] ?: @""];
            // reward_part игра шлёт при каждом завершении (в логе всегда 0.250) — это не признак провала. Начисляем обещанную награду
            // операции из GameData (SpideyOps[Id].OpsReward) целиком.
            BOOL failed = NO;
            if (preq[@"reward_part"]) SMULog(@"   -> portal SpideyOps id=%@: reward_part=%@ (не влияет, награда по OpsReward полностью)", preq[@"id"] ?: @"", preq[@"reward_part"]);
            BOOL rush = [preq[@"doRush"] integerValue] > 0;
            NSMutableDictionary *rv = [NSMutableDictionary dictionaryWithObject:@1 forKey:@"success"];
            if (preq[@"srequestID"]) rv[@"srequestID"] = @[preq[@"srequestID"]];
            SMULoadBackupIfNeeded();
            SMUAddCurrency(YES, 0);
            [[NSUserDefaults standardUserDefaults] removeObjectForKey:@"smu_ops_state"]; [[NSUserDefaults standardUserDefaults] synchronize];
            if (rush) {
                double mins = MAX(0.0, [preq[@"minutesRemain"] doubleValue]);
                int32_t rc = (int32_t)MAX(1.0, floor(0.12 * pow(mins, 0.947)));
                int32_t cash = -1; if (gCoinAddr) SMURead(gCoinAddr - 4, &cash, 4);
                if (cash < rc) {
                    SMULog(@"   -> portal SpideyOps id=%@ ускорение ОТКАЗ: не хватает ISO-8 (%d/%d)", oid, cash, rc);
                    NSMutableDictionary *e = [NSMutableDictionary dictionaryWithDictionary:@{@"success": @0, @"error": @1}];
                    if (preq[@"srequestID"]) e[@"srequestID"] = @[preq[@"srequestID"]];
                    return SMUPortalResponseRaw(e);
                }
                NSString *re = SMUAddCurrency(YES, -rc);
                if (!re && gCoinAddr) {
                    uintptr_t ca = gCoinAddr - 4; int32_t was = cash, want = cash - rc;
                    for (NSNumber *dl in @[@2.0, @5.0, @9.0]) {
                        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(dl.doubleValue * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                            int32_t cur = 0; if (SMURead(ca, &cur, 4) && cur == was) { *(int32_t *)ca = want; SMULog(@"   -> ISO-8 откатился к %d — выставляю %d", cur, want); }
                        });
                    }
                }
                SMULog(@"   -> portal SpideyOps id=%@ ускорение: -%d ISO-8 (осталось %.0f мин) (%@)", oid, rc, mins, re ?: @"ok");
            }
            // Операция завершена: сбрасываем её состояние в профиле в памяти (Id, длительность, timeEnd/timeStart, индекс миссии) — иначе игра
            // считает операцию всё ещё завершённой и шлёт SpideyOps.php повторно. Повторяем после ответа (игра может переписать поля).
            for (NSNumber *dl in @[@0.2, @1.5, @4.0]) dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)([dl doubleValue] * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                typedef struct { uint64_t a, b, c; } SMUOpsSp2;
                intptr_t sl = _dyld_get_image_vmaddr_slide(0);
                SMUOpsSp2 (*getSp)(void) = (SMUOpsSp2 (*)(void))(0x10017d4b0 + sl);
                uintptr_t root = (uintptr_t)getSp().a, prof = 0;
                if (!root || !SMURead(root + 0x960, &prof, 8) || !prof) return;
                *(int32_t *)(prof + 0x290) = 0; *(int32_t *)(prof + 0x2b8) = 0; *(double *)(prof + 0x2c0) = 0; *(double *)(prof + 0x2c8) = 0;
                *(int32_t *)(prof + 0x2d0) = -1; *(int32_t *)(prof + 0x2d4) = -1;
                SMULog(@"   -> SpideyOps: состояние операции в памяти сброшено (Id=0, индекс -1)"); SMULogFlush();
            });
            NSMutableDictionary *iv = [NSMutableDictionary dictionary];
            if (failed) {
                SMULog(@"   -> portal SpideyOps id=%@: ПРОВАЛ — наград нет", oid);
            } else if (![opsRewards[oid] isKindOfClass:[NSArray class]]) {
                SMULog(@"   -> portal SpideyOps id=%@: операции нет в GameData — наград нет", oid);
            } else {
                for (NSString *rw in opsRewards[oid]) {
                    NSArray *pr = [rw componentsSeparatedByString:@":"];
                    if (pr.count != 2) continue;
                    int32_t n = (int32_t)[pr[1] intValue];
                    if ([pr[0] isEqualToString:@"coins"]) {
                        NSString *ce = SMUAddCurrency(NO, n);
                        if (!ce && gCoinAddr) {
                            int32_t now = 0; SMURead(gCoinAddr, &now, 4); uintptr_t ca = gCoinAddr; int32_t was = now - n, want = now;
                            for (NSNumber *dl in @[@2.0, @5.0, @9.0]) {
                                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(dl.doubleValue * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                                    int32_t cur = 0; if (SMURead(ca, &cur, 4) && cur == was) { *(int32_t *)ca = want; SMULog(@"   -> пузырьки откатились к %d — выставляю %d", cur, want); }
                                });
                            }
                        }
                        SMULog(@"   -> portal SpideyOps id=%@: +%d пузырьков (%@)", oid, n, ce ?: @"ok");
                    } else if ([pr[0] hasPrefix:@"Consumable_"]) {
                        NSString *item = pr[0]; uintptr_t ca = SMUConsumableCountAddr(item); int32_t c0 = 0;
                        if (ca && SMURead(ca, &c0, 4) && c0 >= 0 && c0 < 100000) {
                            *(int32_t *)ca = c0 + n; int32_t was = c0 + n - n, want = c0 + n;
                            SMULog(@"   -> portal SpideyOps id=%@: %@ %d -> %d", oid, item, c0, c0 + n);
                            for (NSNumber *dl in @[@2.0, @5.0, @9.0]) {
                                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(dl.doubleValue * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                                    int32_t cur = 0; if (SMURead(ca, &cur, 4) && cur == was) { *(int32_t *)ca = want; SMULog(@"   -> %@ откатился к %d — выставляю %d", item, cur, want); }
                                });
                            }
                        } else SMULog(@"   -> portal SpideyOps: %@ счётчик в памяти не найден", item);
                        NSMutableDictionary *inv = [gSMUBackup[@"Inventory"] isKindOfClass:[NSMutableDictionary class]] ? gSMUBackup[@"Inventory"] : nil;
                        NSMutableDictionary *cons = [inv[@"Consumables"] isKindOfClass:[NSMutableDictionary class]] ? inv[@"Consumables"] : nil;
                        if (cons) { cons[item] = @([cons[item] integerValue] + n); SMUSaveBackup(); iv[item] = cons[item]; }
                    }
                }
            }
            { int32_t lc = 0, lca = 0;
              if (gCoinAddr && SMURead(gCoinAddr, &lc, 4) && SMURead(gCoinAddr - 4, &lca, 4)) { iv[@"coins"] = @(lc); iv[@"cash"] = @(lca); }
              NSMutableDictionary *bp = [gSMUBackup[@"Profile"] isKindOfClass:[NSMutableDictionary class]] ? gSMUBackup[@"Profile"] : nil;
              if (bp && iv[@"coins"]) { bp[@"Coins"] = iv[@"coins"]; bp[@"Cash"] = iv[@"cash"]; SMUSaveBackup(); } }
            if (iv.count) rv[@"inventory"] = iv;
            SMULog(@"   -> portal SpideyOps id=%@ завершена (%@) inventory=%@", oid, failed ? @"провал" : @"успех", iv);
            return SMUPortalResponseRaw(rv);
        }
        if ([lp containsString:@"/validation/"]) {
            // Остальные методы Validation (завершение уровня и т.п.) — тем же подтверждением {"success":1,"srequestID":[id]}.
            SMULog(@"   -> portal validation %@ -> success:1 (params: %@)", lp.lastPathComponent, preq);
            NSMutableDictionary *rv = [NSMutableDictionary dictionaryWithObject:@1 forKey:@"success"];
            if (preq[@"srequestID"]) rv[@"srequestID"] = @[preq[@"srequestID"]];
            return SMUPortalResponseRaw(rv);
        }
        if ([lp hasSuffix:@"/infinitemode/posttime_world2099.php"]) {
            // Забег особой акции (World 2099 / Symbiote World): events.json -> Special. Прогресс = число РАЗНЫХ пройденных миссий (issue) в окне акции.
            // Milestones [[N,[награды]]…] — награда при N пройденных миссиях; IssueRewards[i] — награда за i-ю впервые пройденную миссию окна.
            SMULog(@"   -> portal PostTime_World2099: event_id=%@ issue=%@ episodeId=%@ objIndex=%@", preq[@"event_id"], preq[@"issue"], preq[@"episodeId_2099"], preq[@"objIndex"]);
            NSDictionary *spx = nil; double sep = 0, sper = 0;
            { NSData *evd = SMULoadResource(@"events.json"); id evj = evd ? [NSJSONSerialization JSONObjectWithData:evd options:0 error:nil] : nil;
              if ([evj isKindOfClass:[NSDictionary class]] && [evj[@"Special"] isKindOfClass:[NSDictionary class]]) spx = evj[@"Special"]; }
            NSMutableDictionary *ex = [NSMutableDictionary dictionary]; NSMutableArray *procRw = [NSMutableArray array]; NSInteger msEpisode = -1;
            if (spx && [preq[@"issue"] integerValue] > 0 && [[NSString stringWithFormat:@"%@", preq[@"event_id"] ?: @""] integerValue] >= [spx[@"FirstId"] integerValue] && ![spx[@"Disabled"] boolValue]) {
                NSDateFormatter *dfs = [NSDateFormatter new]; dfs.dateFormat = @"yyyy-MM-dd"; dfs.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0]; dfs.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
                sep = [[dfs dateFromString:spx[@"Epoch"] ?: @"2026-10-19"] timeIntervalSince1970]; sper = MAX(1, [spx[@"PeriodDays"] integerValue]) * 86400.0;
                const double nw = [[NSDate date] timeIntervalSince1970];
                NSInteger sc = nw < sep ? 0 : (NSInteger)floor((nw - sep) / sper);
                NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
                // Смена окна — прогресс прошлых окон сбрасывается.
                for (NSString *uk in [[ud dictionaryRepresentation] allKeys]) if ([uk hasPrefix:@"smu_spm_"] && ![uk hasSuffix:[NSString stringWithFormat:@"_%ld", (long)sc]]) [ud removeObjectForKey:uk];
                NSString *mk = [NSString stringWithFormat:@"smu_spm_done_%ld", (long)sc], *ck = [NSString stringWithFormat:@"smu_spm_claimed_%ld", (long)sc];
                NSMutableArray *done = [[ud arrayForKey:mk] mutableCopy] ?: [NSMutableArray array];
                NSNumber *iss = @([preq[@"issue"] integerValue]);
                NSMutableDictionary *iv = [NSMutableDictionary dictionary]; int nNew = 0;
                SMULoadBackupIfNeeded(); SMUAddCurrency(YES, 0);
                if (![done containsObject:iss]) { [done addObject:iss]; [ud setObject:done forKey:mk]; }
                // «Награды выпуска» (3 медальки): IssueRewards[k-1] выдаётся, когда k-я медалька (цель k) получена во ВСЕХ миссиях главы (100%).
                {
                    NSString *ok = [NSString stringWithFormat:@"smu_spm_obj_%ld", (long)sc], *rk = [NSString stringWithFormat:@"smu_spm_irw_%ld", (long)sc];
                    NSMutableDictionary *od = [[ud dictionaryForKey:ok] mutableCopy] ?: [NSMutableDictionary dictionary];
                    NSMutableArray *have = [od[iss.stringValue] mutableCopy] ?: [NSMutableArray array];
                    if ([preq[@"objIndex"] isKindOfClass:[NSArray class]]) for (id oi in preq[@"objIndex"]) if (![have containsObject:oi]) [have addObject:oi];
                    od[iss.stringValue] = have; [ud setObject:od forKey:ok];
                    NSInteger total = 16; { NSData *smd = SMULoadResource(@"special_missions.json"); id smj = smd ? [NSJSONSerialization JSONObjectWithData:smd options:0 error:nil] : nil;
                        if ([smj isKindOfClass:[NSDictionary class]] && [smj[@"Objectives"] isKindOfClass:[NSDictionary class]]) { NSMutableSet *tp = [NSMutableSet set]; for (NSString *kk in smj[@"Objectives"]) { id t = smj[@"Objectives"][kk][@"Template"]; if (t) [tp addObject:t]; } if (tp.count) total = (NSInteger)tp.count; } }
                    NSMutableArray *irc = [[ud arrayForKey:rk] mutableCopy] ?: [NSMutableArray array];
                    NSArray *irw = [spx[@"IssueRewards"] isKindOfClass:[NSArray class]] ? spx[@"IssueRewards"] : @[];
                    for (NSUInteger k = 0; k < irw.count && k < 3; k++) {
                        NSInteger cnt = 0; for (NSString *mid in od) if ([od[mid] containsObject:@(k + 1)]) cnt++;
                        if (cnt >= total && ![irc containsObject:@(k)] && [irw[k] isKindOfClass:[NSArray class]]) {
                            [irc addObject:@(k)]; nNew++;
                            for (NSString *r in irw[k]) SMUGrantRewardString(r, iv);
                            SMULog(@"   -> особая акция: медалька %lu выполнена во всех %ld миссиях (100%%) — награда выпуска %@", (unsigned long)k + 1, (long)total, irw[k]);
                        }
                    }
                    [ud setObject:irc forKey:rk];
                    SMULog(@"   -> особая акция: медальки по миссиям %@", od);
                }
                NSMutableArray *claimed = [[ud arrayForKey:ck] mutableCopy] ?: [NSMutableArray array];
                NSArray *ms = [spx[@"Milestones"] isKindOfClass:[NSArray class]] ? spx[@"Milestones"] : @[];
                for (NSUInteger m = 0; m < ms.count; m++) {
                    NSArray *mm = ms[m]; if (![mm isKindOfClass:[NSArray class]] || mm.count < 2) continue;
                    NSInteger epiReach = [preq[@"episodeId_2099"] respondsToSelector:@selector(integerValue)] ? [preq[@"episodeId_2099"] integerValue] : 0; // номер узла карты, как у игры (с 0): веха N открывается на узле N
                    if ((double)MAX((NSInteger)done.count, epiReach) >= [mm[0] doubleValue] && ![claimed containsObject:@(m)]) {
                        [claimed addObject:@(m)]; nNew++;
                        for (NSString *r in ([mm[1] isKindOfClass:[NSArray class]] ? mm[1] : @[])) SMUGrantRewardString(r, iv);
                        // Опыт r99: награда дипломата также отдаётся в ответе как "processedRewards" [{item,Amount}] — игра показывает такие награды (как OpenPortal) и может открыть дипломат.
                        for (NSString *r in ([mm[1] isKindOfClass:[NSArray class]] ? mm[1] : @[])) {
                            NSArray *pp = [r componentsSeparatedByString:@":"]; if (!pp.count || ![pp[0] length]) continue;
                            NSNumber *am = pp.count > 1 ? @([pp[1] integerValue]) : @1;
                            [procRw addObject:@{@"item": pp[0], @"Amount": am, @"quantity": am}];
                        }
                        msEpisode = [mm[0] integerValue];
                        SMULog(@"   -> особая акция: веха %lu достигнута (%lu >= %@) — награда %@", (unsigned long)m + 1, (unsigned long)done.count, mm[0], mm[1]);
                    }
                }
                [ud setObject:claimed forKey:ck]; [ud synchronize];
                SMULog(@"   -> особая акция: пройдено миссий в окне %ld: %lu, новых наград: %d", (long)sc, (unsigned long)done.count, nNew);
                int32_t lc = 0, lca = 0;
                if (nNew && gCoinAddr && SMURead(gCoinAddr, &lc, 4) && SMURead(gCoinAddr - 4, &lca, 4)) {
                    NSMutableDictionary *doc0 = [[[SMUProfile shared] startDocumentConsumingMail:NO] mutableCopy];
                    NSMutableDictionary *iv2 = [doc0[@"inventory"] isKindOfClass:[NSDictionary class]] ? [doc0[@"inventory"] mutableCopy] : [NSMutableDictionary dictionary];
                    iv2[@"coins"] = @(lc); iv2[@"cash"] = @(lca); ex[@"inventory"] = iv2;
                }
            }
            SMULog(@"   -> [диагностика r98] ПОЛНЫЙ запрос PostTime_World2099: %@", preq);
            { NSDictionary *dd = [[SMUProfile shared] startDocumentConsumingMail:NO]; NSMutableDictionary *dx = [dd mutableCopy] ?: [NSMutableDictionary dictionary]; [dx addEntriesFromDictionary:ex];
              SMULog(@"   -> [диагностика r98] ключи ответа: %@; extra=%@", [[dx allKeys] sortedArrayUsingSelector:@selector(compare:)], ex); }
            if (procRw.count) {
                // Обработчик ответа игры (0x10058fb8c): берёт из ответа "episodeId_2099" (строкой), "objIndex", "mission_type" и "progression_rewards";
                // если эпизод есть среди milestone_reward события — открывает окно «S.H.I.E.L.D. BRIEFCASE OPENED!» (0x100520b48) со списком наград.
                ex[@"episodeId_2099"] = [NSString stringWithFormat:@"%ld", (long)msEpisode];
                if (preq[@"objIndex"]) ex[@"objIndex"] = preq[@"objIndex"];
                if (preq[@"mission_type"]) ex[@"mission_type"] = preq[@"mission_type"];
                ex[@"progression_rewards"] = procRw;
                // Колбэк 0x10059b6e8 вызывает 0x10058fb8c с флагом успеха только если оба байта результата ненулевые: как у RankUp/ConsumeEnergy нужен "success":1 (целое) и srequestID массивом.
                ex[@"success"] = @1; if (preq[@"srequestID"]) ex[@"srequestID"] = @[preq[@"srequestID"]];
                SMULog(@"   -> особая акция: дипломат (эпизод %ld): progression_rewards в ответе: %@", (long)msEpisode, procRw); }
            return SMUPortalReply(preq, [[SMUProfile shared] startDocumentConsumingMail:NO], ex);
        }
        if ([lp hasSuffix:@"/infinitemode/posttime_event.php"]) {
            // Конец забега в акции: считаем прогресс по показателю события (Unit/Rule из events.json) и выдаём награды новых вех (Pool[].Milestones).
            SMULog(@"   -> portal PostTime_Event: параметры=%@", preq);
            NSData *evd = SMULoadResource(@"events.json");
            id evj = evd ? [NSJSONSerialization JSONObjectWithData:evd options:0 error:nil] : nil;
            NSArray *pool = [evj isKindOfClass:[NSDictionary class]] && [evj[@"Pool"] isKindOfClass:[NSArray class]] ? evj[@"Pool"] : nil;
            NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
            NSInteger firstId = [evj[@"Rotation"][@"FirstId"] integerValue], cyc = 0;
            { const double ep = 1767571200.0, nw = [[NSDate date] timeIntervalSince1970]; if (nw >= ep) cyc = (NSInteger)floor((nw - ep) / (72.0 * 3600.0)); }
            NSDictionary *ev = nil; NSInteger evIdx = -1;
            for (NSInteger i = 0; pool.count && i < 6 && i < (NSInteger)pool.count; i++) {
                NSDictionary *it = pool[(NSUInteger)((cyc * 6 + i) % (NSInteger)pool.count)];
                NSString *sid = [NSString stringWithFormat:@"%ld", (long)(firstId + cyc * 6 + i)];
                BOOL idHit = NO; for (NSString *k in @[@"event_id", @"eventId", @"EventId", @"id", @"event"]) if (preq[k] && [[NSString stringWithFormat:@"%@", preq[k]] isEqualToString:sid]) idHit = YES;
                if (idHit || [preq[@"issue"] integerValue] == [it[@"MissionId"] integerValue] || [[NSString stringWithFormat:@"%@", preq[@"mission_id"]] integerValue] == [it[@"MissionId"] integerValue]) { ev = it; evIdx = i; break; }
            }
            NSMutableDictionary *rv = [NSMutableDictionary dictionaryWithObject:@1 forKey:@"success"];
            if (preq[@"srequestID"]) rv[@"srequestID"] = @[preq[@"srequestID"]];
            NSMutableDictionary *ex = [NSMutableDictionary dictionary];
            if (!ev) { SMULog(@"   -> PostTime_Event: событие не определено (issue=%@) — награды не выдаю", preq[@"issue"]); return SMUPortalReply(preq, [[SMUProfile shared] startDocumentConsumingMail:NO], ex); }
            NSString *unit = ev[@"Unit"] ?: @"", *rule = ev[@"Rule"] ?: @"Sum";
            double val = 0; NSArray *keys = nil;
            if ([unit isEqualToString:@"HighScore"]) keys = @[@"score"];
            else if ([unit isEqualToString:@"EnemyKills"]) keys = @[@"ekilled"];
            else if ([unit isEqualToString:@"BossKills"]) keys = @[@"bkilled"];
            else if ([unit isEqualToString:@"TravelDistance"]) keys = @[@"total_distance"];
            else if ([unit isEqualToString:@"CollectCoin"]) keys = @[@"vialsCollected"];
            else if ([unit isEqualToString:@"HighCombo"]) keys = @[@"maxCombo", @"max_combo", @"highCombo", @"combo", @"combos", @"high_combo"];
            else if ([unit isEqualToString:@"Precision"]) keys = @[@"precision", @"precisionRings", @"rings", @"precisionCount"];
            // Игра сама присылает значение забега для показателя акции в score_progression (из лога: HighCombo -> 36) — берём его в первую очередь.
            if (preq[@"score_progression"]) keys = @[@"score_progression"];
            NSString *usedKey = nil; for (NSString *k in keys) if (preq[k]) { val = [preq[k] doubleValue]; usedKey = k; break; }
            NSString *pk = [NSString stringWithFormat:@"smu_evp_%@_%ld", ev[@"Key"], (long)cyc], *ck = [NSString stringWithFormat:@"smu_evc_%@_%ld", ev[@"Key"], (long)cyc];
            double prog = [ud doubleForKey:pk];
            prog = [rule isEqualToString:@"Max"] ? MAX(prog, val) : prog + val;
            [ud setDouble:prog forKey:pk];
            NSMutableArray *claimed = [[ud arrayForKey:ck] mutableCopy] ?: [NSMutableArray array];
            SMULoadBackupIfNeeded(); SMUAddCurrency(YES, 0);
            NSMutableDictionary *iv = [NSMutableDictionary dictionary]; int nNew = 0;
            NSArray *ms = [ev[@"Milestones"] isKindOfClass:[NSArray class]] ? ev[@"Milestones"] : @[];
            for (NSUInteger m = 0; m < ms.count; m++) {
                NSArray *mm = ms[m]; if (![mm isKindOfClass:[NSArray class]] || mm.count < 2) continue;
                if (prog >= [mm[0] doubleValue] && ![claimed containsObject:@(m)]) {
                    [claimed addObject:@(m)]; nNew++;
                    for (NSString *r in ([mm[1] isKindOfClass:[NSArray class]] ? mm[1] : @[])) SMUGrantRewardString(r, iv);
                    SMULog(@"   -> акция %@: веха %lu достигнута (%.0f >= %@) — награда %@", ev[@"Key"], (unsigned long)m + 1, prog, mm[0], mm[1]);
                }
            }
            [ud setObject:claimed forKey:ck]; [ud synchronize];
            SMULog(@"   -> акция %@ (%@/%@): значение забега %.1f (поле %@), прогресс %.1f, новых вех %d", ev[@"Key"], unit, rule, val, usedKey ?: @"НЕ НАЙДЕНО", prog, nNew);
            int32_t lc = 0, lca = 0;
            if (gCoinAddr && SMURead(gCoinAddr, &lc, 4) && SMURead(gCoinAddr - 4, &lca, 4)) {
                NSMutableDictionary *doc0 = [[[SMUProfile shared] startDocumentConsumingMail:NO] mutableCopy];
                NSMutableDictionary *iv2 = [doc0[@"inventory"] isKindOfClass:[NSDictionary class]] ? [doc0[@"inventory"] mutableCopy] : [NSMutableDictionary dictionary];
                iv2[@"coins"] = @(lc); iv2[@"cash"] = @(lca); ex[@"inventory"] = iv2;
            }
            return SMUPortalReply(preq, [[SMUProfile shared] startDocumentConsumingMail:NO], ex);
        }
        if ([lp hasSuffix:@"/infinitemode/posttime_infinitemode.php"] && ![preq[@"mission_type"] isEqual:@"Infinite"]) {
            // Конец сюжетного уровня (из лога: mission_type=Story, issue, objIndex=[выполненные цели], vialsCollected). Награда ISO-8 — ключ
            // "story_level_cash" в smu_mock.json (по умолчанию 1). Начисляем в память игры и отдаём итоговый баланс в inventory.coins/cash.
            // issue в запросе = MissionID из GameData.Missions (21 = ISSUE_01_B_01); objIndex — выполненные цели, нумерация с 1.
            // ISO-8 даём по целям, у которых в таблице есть cash.
            gSMUReviveIdx = 0;
            static NSDictionary *mr = nil;
            if (!mr) mr = [NSJSONSerialization JSONObjectWithData:[kSMUMissionRewardsJSON dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
            NSArray *rows = mr[[NSString stringWithFormat:@"%@", preq[@"issue"]]];
            int32_t amt = 0;
            if ([rows isKindOfClass:[NSArray class]] && [preq[@"objIndex"] isKindOfClass:[NSArray class]])
                for (id oi in preq[@"objIndex"]) { NSInteger k = [oi integerValue] - 1; if (k >= 0 && k < (NSInteger)rows.count) { NSArray *rw = rows[k]; if ([rw isKindOfClass:[NSArray class]] && rw.count) amt += (int32_t)[rw[0] integerValue]; } }
            { // Награда за завершение выпуска (Gameplay.IssueNCompleteReward): последняя (босс) миссия выпуска, один раз на выпуск.
              static const int kFinalIds[6] = {25, 50, 75, 111, 159, 208}, kIssueCash[6] = {6, 10, 15, 20, 25, 30};
              NSInteger mid = [preq[@"issue"] integerValue];
              for (int q = 0; q < 6; q++) if (mid == kFinalIds[q]) {
                  NSString *key = [NSString stringWithFormat:@"smu_issue_reward_%d", q + 1];
                  if (![[NSUserDefaults standardUserDefaults] boolForKey:key]) {
                      amt += kIssueCash[q]; [[NSUserDefaults standardUserDefaults] setBool:YES forKey:key]; [[NSUserDefaults standardUserDefaults] synchronize];
                      SMULog(@"   -> выпуск %d завершён: +%d ISO-8 (Issue%dCompleteReward)", q + 1, kIssueCash[q], q + 1);
                  } else SMULog(@"   -> выпуск %d: награда за завершение уже выдавалась", q + 1);
              } }
            { // Награда за завершение выпуска (GameData.Gameplay.Issue1..6CompleteReward): финальный босс выпуска, MissionID 25/50/75/111/159/208.
              // Один раз на выпуск (флаг в NSUserDefaults).
              static const int kFinal[6] = {25, 50, 75, 111, 159, 208}, kRew[6] = {6, 10, 15, 20, 25, 30};
              int mid = [preq[@"issue"] intValue];
              for (int n = 0; n < 6; n++) if (kFinal[n] == mid) {
                  NSString *key = [NSString stringWithFormat:@"smu_issue_done_%d", n + 1];
                  NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
                  if ([ud boolForKey:key]) SMULog(@"   -> выпуск %d уже завершён ранее — награда за выпуск не повторяется", n + 1);
                  else { amt += kRew[n]; [ud setBool:YES forKey:key]; [ud synchronize]; SMULog(@"   -> завершён выпуск %d (босс %d): +%d ISO-8", n + 1, mid, kRew[n]); }
              }
            }
            int32_t cashBefore = -1; { int32_t cb = 0; if (amt > 0 && gCoinAddr && SMURead(gCoinAddr - 4, &cb, 4)) cashBefore = cb; }
            NSString *er = amt > 0 ? SMUAddCurrency(YES, amt) : @"в целях нет ISO-8";
            if (!er && amt > 0) {
                // В прошлом логе игра сама перезаписала ISO-8 старым значением (в Backup через 2 с снова 12) — после конца уровня она
                // восстанавливает баланс из своей копии. Поэтому через 2, 5 и 9 секунд проверяем и, если значение откатилось, ставим заново.
                uintptr_t ca = gCoinAddr - 4; int32_t was = cashBefore, want = cashBefore + amt;
                for (NSNumber *dl in @[@2.0, @5.0, @9.0]) {
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(dl.doubleValue * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                        int32_t cur = 0;
                        if (was >= 0 && SMURead(ca, &cur, 4) && cur == was) { *(int32_t *)ca = want; SMULog(@"   -> ISO-8 откатился к %d — выставляю %d снова", cur, want); }
                    });
                }
            }
            NSMutableDictionary *ex = [NSMutableDictionary dictionary]; int32_t lc = 0, lca = 0;
            if (!er && gCoinAddr && SMURead(gCoinAddr, &lc, 4) && SMURead(gCoinAddr - 4, &lca, 4)) {
                NSMutableDictionary *doc0 = [[[SMUProfile shared] startDocumentConsumingMail:NO] mutableCopy];
                NSMutableDictionary *iv = [doc0[@"inventory"] isKindOfClass:[NSDictionary class]] ? [doc0[@"inventory"] mutableCopy] : [NSMutableDictionary dictionary];
                iv[@"coins"] = @(lc); iv[@"cash"] = @(lca); ex[@"inventory"] = iv;
            }
            SMULog(@"   -> portal сюжетный уровень issue=%@ objIndex=%@ vials=%@ -> +%d ISO-8 (%@) inventory=%@", preq[@"issue"], preq[@"objIndex"], preq[@"vialsCollected"], amt, er ?: @"выдано", ex[@"inventory"]);
            return SMUPortalReply(preq, [[SMUProfile shared] startDocumentConsumingMail:NO], ex);
        }
        if ([lp containsString:@"/infinitemode/"] ||
            [lp containsString:@"/alliances/"]) {
            if ([lp containsString:@"/infinitemode/"]) gSMUReviveIdx = 0;
            SMULog(@"   -> portal action -> profile document (%@)", lp.lastPathComponent);
            return SMUPortalReply(preq, [[SMUProfile shared] startDocumentConsumingMail:NO], nil);
        }
        if ([lp containsString:@"ingamenews.php"] || [lp containsString:@"iphoneloading.php"]) {
            SMULog(@"   -> news/loading empty");
            return SMUJSONResponse(@{});
        }
    }

    // 3. Ключевые слова.
    NSString *file = nil;
    if ([hay containsString:@"special"] || [hay containsString:@"mission"]) {
        file = @"special_missions.json";
    } else if ([hay containsString:@"shop"] || [hay containsString:@"catalog"] ||
               [hay containsString:@"store"] || [hay containsString:@"price"]) {
        file = @"shop_catalog.json";
    } else if ([hay containsString:@"event"]) {
        file = @"events.json";
    } else if ([hay containsString:@"string"] || [hay containsString:@"locali"]) {
        file = [SMUSpecialInfo()[@"strings"] copy] ?: ([hay containsString:@"symbiote"] ? @"strings_symbiote.dat" : @"strings_2099.dat");
    } else if ([hay containsString:@"level"]) {
        // текущая глава особой акции; если её определить нельзя — по имени в запросе (как раньше)
        file = [SMUSpecialInfo()[@"levels"] copy];
        if (!file) {
            if ([hay containsString:@"symbiote"])      file = @"levels_symbiote.dat";
            else if ([hay containsString:@"2099_2"])   file = @"levels_2099_2.dat";
            else if ([hay containsString:@"2099_3"])   file = @"levels_2099_3.dat";
            else                                       file = @"levels_2099_1.dat";
        }
    } else if ([last containsString:@"start"]) {
        file = @"start.json";
    }
    if (file) {
        SMULog(@"   -> %@", file);
        SMUResponse *r = SMUFileResponse(file);
        if (r) return r;
    }

    // 4. GenericXPlayer / профиль: заглушка + профиль из start.json.
    if ([hay containsString:@"genericxplayer"] || [hay containsString:@"profile"] ||
        [hay containsString:@"player"] || [hay containsString:@"start"]) {
        return SMUStubResponse(YES);
    }

    // 5. Всё остальное — "ok"-заглушка, чтобы клиент не зависал. Запрос попадёт в лог.
    SMULog(@"UNMAPPED request -> generic stub: %@", path);
    return SMUStubResponse(NO);
}

@end
