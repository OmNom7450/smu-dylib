#import "SMURouter.h"
#import "SMUCommon.h"
#import "SMUProfile.h"
#import <mach/mach.h>
#import <mach-o/dyld.h>

@implementation SMUResponse
@end

static SMUResponse *SMUJSONResponse(id obj);  // определена ниже
static NSString *SMUCheckAndApplyRankUp(NSString *sid);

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

// Расшифровывает params из тела запроса (encrypt=¶ms=<urlencoded base64>) в словарь; nil, если не вышло.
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

typedef NS_ENUM(NSInteger, SMUItemRarity) {
    SMUItemRarityCommon = 0,
    SMUItemRarityUncommon = 1,
    SMUItemRarityRare = 2,
    SMUItemRarityEpic = 3,
    SMUItemRarityLegendary = 4,
    SMUItemRarityUnknown = 99
};

static NSString *SMURarityKey(SMUItemRarity rarity) {
    switch (rarity) {
        case SMUItemRarityCommon:    return @"common";
        case SMUItemRarityUncommon:  return @"uncommon";
        case SMUItemRarityRare:      return @"rare";
        case SMUItemRarityEpic:      return @"epic";
        case SMUItemRarityLegendary: return @"legendary";
        default:                     return @"unknown";
    }
}

static SMUItemRarity SMUDetectSpiderRarity(NSString *spiderId, NSString *spec, float currentMult, int32_t currentRank) {
    id cfgRarity = SMUConfig()[@"spider_rarity"];
    if ([cfgRarity isKindOfClass:[NSDictionary class]] && spiderId.length > 0) {
        id explicitVal = cfgRarity[spiderId];
        if ([explicitVal isKindOfClass:[NSString class]]) {
            NSString *s = [explicitVal lowercaseString];
            if ([s isEqualToString:@"common"] || [s isEqualToString:@"normal"]) return SMUItemRarityCommon;
            if ([s isEqualToString:@"uncommon"]) return SMUItemRarityUncommon;
            if ([s isEqualToString:@"rare"]) return SMUItemRarityRare;
            if ([s isEqualToString:@"epic"]) return SMUItemRarityEpic;
            if ([s isEqualToString:@"legendary"]) return SMUItemRarityLegendary;
        } else if ([explicitVal isKindOfClass:[NSNumber class]]) {
            return (SMUItemRarity)[explicitVal integerValue];
        }
    }

    NSString *lowerId = [spiderId ?: @"" lowercaseString];
    NSString *lowerSpec = [spec ?: @"" lowercaseString];
    NSString *combined = [NSString stringWithFormat:@"%@ %@", lowerId, lowerSpec];
    if ([combined containsString:@"legendary"] || [combined containsString:@"leg_"]) return SMUItemRarityLegendary;
    if ([combined containsString:@"epic"] || [combined containsString:@"ep_"]) return SMUItemRarityEpic;
    if ([combined containsString:@"rare"] && ![combined containsString:@"uncommon"]) return SMUItemRarityRare;
    if ([combined containsString:@"uncommon"] || [combined containsString:@"unc_"]) return SMUItemRarityUncommon;

    // По умолчанию для базового сценария при ранге 1 и множителе около 2.0 считаем редкость обычной (Common).
    if (currentRank <= 1 && currentMult > 0.0f && currentMult <= 2.5f) {
        return SMUItemRarityCommon;
    }
    return SMUItemRarityCommon;
}

// Возвращает шаг повышения паучьей силы (множителя) и командной силы для заданной редкости и ранга.
static void SMURarityPowerDeltas(SMUItemRarity rarity,
                                   NSInteger fromRank,
                                   float *outSpiderPowerDelta,
                                   float *outTeamPowerDelta) {
    float spiderDelta = 0.0f;
    float teamDelta = 0.0f;

    NSString *rKey = SMURarityKey(rarity);
    NSString *rankKey = [NSString stringWithFormat:@"%ld", (long)fromRank];

    // Переопределение через smu_mock.json:
    // "rankup_power_deltas": { "common": { "1": { "spider": 1.0, "team": 1.0 } }, "rare": { "1": { "spider": ..., "team": ... } } }
    id cfgDeltas = SMUConfig()[@"rankup_power_deltas"];
    if ([cfgDeltas isKindOfClass:[NSDictionary class]]) {
        id byRarity = cfgDeltas[rKey] ?: cfgDeltas[[NSString stringWithFormat:@"%ld", (long)rarity]];
        if ([byRarity isKindOfClass:[NSDictionary class]]) {
            id entry = byRarity[rankKey] ?: byRarity[@"default"];
            if ([entry isKindOfClass:[NSDictionary class]]) {
                if ([entry[@"spider"] respondsToSelector:@selector(floatValue)]) {
                    spiderDelta = [entry[@"spider"] floatValue];
                }
                if ([entry[@"team"] respondsToSelector:@selector(floatValue)]) {
                    teamDelta = [entry[@"team"] floatValue];
                }
                if (outSpiderPowerDelta) *outSpiderPowerDelta = spiderDelta;
                if (outTeamPowerDelta) *outTeamPowerDelta = teamDelta;
                return;
            }
        }
    }

    // Повышение на +1.0f применяется исключительно для обычной редкости (SMUItemRarityCommon).
    // Для остальных редкостей линейный +1.0f не применяется, пока не заданы точные значения редкости.
    if (rarity == SMUItemRarityCommon) {
        spiderDelta = 1.0f;
        teamDelta = 1.0f;
    } else {
        spiderDelta = 0.0f;
        teamDelta = 0.0f;
    }

    if (outSpiderPowerDelta) *outSpiderPowerDelta = spiderDelta;
    if (outTeamPowerDelta) *outTeamPowerDelta = teamDelta;
}

static NSDictionary *SMURankRule(NSInteger rank) {
    // По умолчанию известно только правило ранг 1 -> 2: 100 карт, 150 пузырьков. Переопределение: "rankup_rules" в smu_mock.json,
    // например {"1":{"cards":100,"coins":150},"2":{"cards":200,"coins":300}}.
    id r = SMUConfig()[@"rankup_rules"];
    if ([r isKindOfClass:[NSDictionary class]]) {
        id x = r[[NSString stringWithFormat:@"%ld", (long)rank]];
        if ([x isKindOfClass:[NSDictionary class]]) return x;
    }
    // Обычная редкость (по экранам игры): ранг 1->2 — 100 карт и 150 пузырьков (x2->x3), ранг 2->3 — 200 карт и 300 пузырьков (x3->x4);
    // ранг 3 (три звезды) — максимальный. Цены других редкостей неизвестны.
    if (rank == 1) return @{@"cards": @100, @"coins": @150};
    if (rank == 2) return @{@"cards": @200, @"coins": @300};
    return nil;
}

// ---- Применение апгрейда прямо в памяти игры ----
// Из разбора бинарника: обработчик кнопки «Повышение рейтинга» (0x10055f244) берёт выбранный костюм как
// *( *(menu+0x528) + 0x10 ), где menu = глобальная переменная 0x101bae630. В объекте костюма: +0x10 — карты (int),
// +0x18 — ранг (int, сеттер 0x100792050), +0x28 — множитель (float, сеттер 0x100792068). Ветка туториала в том же обработчике
// сама ставит ранг 2 и множитель 3.0, т.е. игра меняет эти поля именно так. Адреса считаются от слайда основного образа.
static BOOL SMURead(uintptr_t addr, void *buf, size_t len) {
    vm_size_t got = 0;
    return vm_read_overwrite(mach_task_self(), (vm_address_t)addr, len, (vm_address_t)buf, &got) == KERN_SUCCESS && got == len;
}

static BOOL SMUWrite(uintptr_t addr, const void *buf, size_t len) {
    if (!addr || !buf || len == 0) return NO;
    kern_return_t kr = vm_write(mach_task_self(), (vm_address_t)addr, (vm_offset_t)buf, (mach_msg_type_number_t)len);
    if (kr == KERN_SUCCESS) return YES;
    kr = vm_protect(mach_task_self(), (vm_address_t)addr, (vm_size_t)len, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) return NO;
    return vm_write(mach_task_self(), (vm_address_t)addr, (vm_offset_t)buf, (mach_msg_type_number_t)len) == KERN_SUCCESS;
}

static NSString *SMUDocumentsDir(void) {
    return NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
}

static void SMUWriteCoinsPersistenceFile(long coins) {
    NSString *d = SMUDocumentsDir();
    if (!d.length) return;
    NSString *val = [NSString stringWithFormat:@"%ld", MAX(0L, coins)];
    [val writeToFile:[d stringByAppendingPathComponent:@"smu_coins.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

// Извлекает актуальный баланс пузырьков (Coins) из SMUProfile / gSMUBackup / smu_coins.txt / конфига.
static long SMUResolveCurrentCoinsFromProfile(void) {
    NSDictionary *snap = [[SMUProfile shared] snapshot];
    NSArray *coinKeys = @[@"Coins", @"coins", @"Bubbles", @"bubbles", @"currency_coins", @"soft_currency"];
    if ([snap isKindOfClass:[NSDictionary class]]) {
        NSDictionary *prof = [snap[@"Profile"] isKindOfClass:[NSDictionary class]] ? snap[@"Profile"] : nil;
        for (NSString *k in coinKeys) {
            if ([prof[k] respondsToSelector:@selector(longValue)]) {
                long v = [prof[k] longValue];
                if (v >= 0) return v;
            }
            if ([snap[k] respondsToSelector:@selector(longValue)]) {
                long v = [snap[k] longValue];
                if (v >= 0) return v;
            }
        }
        NSDictionary *doc = [snap[@"startDocument"] isKindOfClass:[NSDictionary class]] ? snap[@"startDocument"] : snap;
        NSDictionary *inv = [doc[@"_inventory"] isKindOfClass:[NSDictionary class]] ? doc[@"_inventory"] : nil;
        for (NSString *k in coinKeys) {
            if ([inv[k] respondsToSelector:@selector(longValue)]) {
                long v = [inv[k] longValue];
                if (v >= 0) return v;
            }
        }
    }
    if ([gSMUBackup[@"Profile"] isKindOfClass:[NSDictionary class]]) {
        id bCoins = gSMUBackup[@"Profile"][@"Coins"];
        if ([bCoins respondsToSelector:@selector(longValue)]) {
            long v = [bCoins longValue];
            if (v >= 0) return v;
        }
    }
    NSDictionary *startDoc = [[SMUProfile shared] startDocumentConsumingMail:NO];
    if ([startDoc isKindOfClass:[NSDictionary class]]) {
        NSDictionary *inv = [startDoc[@"_inventory"] isKindOfClass:[NSDictionary class]] ? startDoc[@"_inventory"] : nil;
        for (NSString *k in coinKeys) {
            if ([inv[k] respondsToSelector:@selector(longValue)]) {
                long v = [inv[k] longValue];
                if (v >= 0) return v;
            }
        }
        if ([startDoc[@"Coins"] respondsToSelector:@selector(longValue)]) {
            long v = [startDoc[@"Coins"] longValue];
            if (v >= 0) return v;
        }
    }
    NSString *d = SMUDocumentsDir();
    if (d.length) {
        NSString *saved = [NSString stringWithContentsOfFile:[d stringByAppendingPathComponent:@"smu_coins.txt"] encoding:NSUTF8StringEncoding error:nil];
        NSInteger parsed = saved.integerValue;
        if (parsed > 0) return (long)parsed;
    }
    id sc = SMUConfig()[@"scan_coins"];
    if ([sc isKindOfClass:[NSNumber class]]) {
        return [sc longValue];
    }
    return 0L;
}

// Синхронизирует списанные пузырьки (и при необходимости ранг/карты) с gSMUBackup, SMUProfile и smu_coins.txt.
static void SMUSyncCoinsAndProfileAfterRankUp(long newCoins,
                                              NSString *spiderId,
                                              SMUItemRarity rarity,
                                              float spiderPowerDelta,
                                              NSInteger newRank,
                                              NSInteger remainingCards) {
    long clampedCoins = MAX(0L, newCoins);
    if (![gSMUBackup isKindOfClass:[NSMutableDictionary class]]) {
        gSMUBackup = [NSMutableDictionary dictionary];
    }
    NSMutableDictionary *prof = [gSMUBackup[@"Profile"] isKindOfClass:[NSMutableDictionary class]]
        ? gSMUBackup[@"Profile"]
        : [NSMutableDictionary dictionary];
    prof[@"Coins"] = @(clampedCoins);
    gSMUBackup[@"Profile"] = prof;

    if (spiderId.length > 0) {
        NSMutableDictionary *inv = [gSMUBackup[@"Inventory"] isKindOfClass:[NSMutableDictionary class]]
            ? gSMUBackup[@"Inventory"]
            : [NSMutableDictionary dictionary];
        NSMutableDictionary *costumes = [inv[@"Costumes"] isKindOfClass:[NSMutableDictionary class]]
            ? [inv[@"Costumes"] mutableCopy]
            : [NSMutableDictionary dictionary];
        NSString *existing = costumes[spiderId];
        if ([existing isKindOfClass:[NSString class]]) {
            NSMutableArray *parts = [[existing componentsSeparatedByString:@":"] mutableCopy];
            if (parts.count >= 3) {
                parts[1] = @(MAX(0L, (long)remainingCards)).stringValue;
                parts[2] = @(newRank).stringValue;
                if (parts.count >= 5) {
                    NSMutableArray *t = [[parts[4] componentsSeparatedByString:@","] mutableCopy];
                    if (t.count > 0 && rarity == SMUItemRarityCommon) {
                        t[0] = [NSString stringWithFormat:@"%.6f", [t[0] doubleValue] + (double)spiderPowerDelta];
                        parts[4] = [t componentsJoinedByString:@","];
                    }
                }
                costumes[spiderId] = [parts componentsJoinedByString:@":"];
                inv[@"Costumes"] = costumes;
                gSMUBackup[@"Inventory"] = inv;
            }
        }
        if (rarity == SMUItemRarityCommon) {
            SMUCheckAndApplyRankUp(spiderId);
        }
        // Повторно фиксируем итоговый баланс пузырьков после возможного применения в SMUCheckAndApplyRankUp.
        prof[@"Coins"] = @(clampedCoins);
    }

    // Синхронизируем баланс с SMUProfile (через покупку/списание или snapshot/startDocument).
    NSDictionary *snapBefore = [[SMUProfile shared] snapshot];
    long profCoinsBefore = 0;
    if ([snapBefore isKindOfClass:[NSDictionary class]] && [snapBefore[@"Profile"] isKindOfClass:[NSDictionary class]]) {
        profCoinsBefore = [snapBefore[@"Profile"][@"Coins"] longValue];
    }
    if (profCoinsBefore > clampedCoins) {
        long delta = profCoinsBefore - clampedCoins;
        NSString *rawDelta = [NSString stringWithFormat:@"coins_%ld", delta];
        NSString *matchedItem = [[SMUProfile shared] catalogItemInText:rawDelta];
        if (matchedItem) {
            [[SMUProfile shared] purchaseItem:matchedItem];
        }
    }
    [[SMUProfile shared] startDocumentConsumingMail:NO];
    SMUWriteCoinsPersistenceFile(clampedCoins);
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
static int32_t gCoinExpected = 0;   // значение, которое было по адресу баланса при фиксации
static float gPowerExpected = 0.0f;

static NSArray<NSNumber *> *SMUFind32BitMatchesInWritableMemory(uint32_t targetBits, NSArray<NSNumber *> *candidates, BOOL isFloat) {
    NSMutableArray *hits = [NSMutableArray array];
    if (candidates && gScanIsFloat == isFloat) {
        for (NSNumber *n in candidates) {
            uint32_t v = 0;
            if (SMURead((uintptr_t)n.unsignedLongLongValue, &v, 4) && v == targetBits) {
                [hits addObject:n];
            }
        }
        return hits;
    }

    vm_address_t addr = 0;
    while (hits.count < 200000) {
        vm_size_t size = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj;
        if (vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &cnt, &obj) != KERN_SUCCESS) break;
        if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE) && size < (512u << 20)) {
            const uint8_t *base = (const uint8_t *)addr;
            size_t chunk = 1 << 20;
            uint8_t *buf = malloc(chunk);
            if (buf) {
                for (size_t off = 0; off < size; off += chunk) {
                    size_t n = MIN(chunk, size - off);
                    vm_size_t got = 0;
                    if (vm_read_overwrite(mach_task_self(), (vm_address_t)(base + off), n, (vm_address_t)buf, &got) != KERN_SUCCESS) continue;
                    for (size_t i = 0; i + 4 <= got; i += 4) {
                        if (*(uint32_t *)(buf + i) == targetBits) {
                            [hits addObject:@((unsigned long long)((uintptr_t)base + off + i))];
                        }
                    }
                }
                free(buf);
            }
        }
        addr += size;
    }
    return hits;
}

// Автопоиск адреса баланса пузырьков по текущему профилю и сигнатуре [1, -1902721984, 1, БАЛАНС].
static BOOL SMUAutoLocateCoinAddress(void) {
    if (gCoinAddr != 0) {
        int32_t cur = 0;
        if (SMURead(gCoinAddr, &cur, 4) && cur == gCoinExpected) {
            return YES;
        }
        gCoinAddr = 0;
    }
    long profileCoins = SMUResolveCurrentCoinsFromProfile();
    if (profileCoins <= 0) {
        SMULog(@"   -> auto coins scan: не удалось определить положительный баланс из профиля (coins=%ld)", profileCoins);
        return NO;
    }
    int32_t targetVal = (int32_t)profileCoins;
    uint32_t bits = 0;
    memcpy(&bits, &targetVal, 4);
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);

    NSArray<NSNumber *> *hits = SMUFind32BitMatchesInWritableMemory(bits, nil, NO);
    NSMutableArray<NSNumber *> *sigHits = [NSMutableArray array];
    for (NSNumber *n in hits) {
        uintptr_t a = (uintptr_t)n.unsignedLongLongValue;
        if (a < 12) continue;
        int32_t nb[3] = {0};
        if (SMURead(a - 12, nb, 12) && nb[0] == 1 && nb[1] == -1902721984 && nb[2] == 1) {
            [sigHits addObject:n];
        }
    }
    SMULog(@"   -> auto coins scan (баланс=%d): совпадений=%lu, по сигнатуре [1,-1902721984,1]=%lu",
           targetVal, (unsigned long)hits.count, (unsigned long)sigHits.count);

    if (sigHits.count >= 1) {
        uintptr_t chosen = (uintptr_t)sigHits[0].unsignedLongLongValue;
        gCoinAddr = chosen;
        gCoinExpected = targetVal;
        SMULog(@"   -> адрес coins зафиксирован по профилю+сигнатуре: 0x%lx (образ%+ld), значение=%d",
               (unsigned long)gCoinAddr, (long)(gCoinAddr - (uintptr_t)slide), gCoinExpected);
        return YES;
    }
    return NO;
}

// Вычисляет текущую командную силу по активной команде/костюмам в памяти и профиле, либо находит float-адрес в памяти.
static float SMUEstimateActiveTeamPower(void) {
    id cfgPow = SMUConfig()[@"scan_power"];
    if ([cfgPow isKindOfClass:[NSNumber class]]) {
        float v = [cfgPow floatValue];
        if (v > 0.0f) return v;
    }

    float sumPower = 0.0f;
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    uintptr_t menu = 0;
    if (SMURead(0x101bae630 + slide, &menu, 8) && menu) {
        // Пробуем прочитать массив активного отряда (типично 3 слота по 8 байт указателей на объекты костюмов).
        for (uintptr_t slotOff = 0x528; slotOff <= 0x548; slotOff += 0x8) {
            uintptr_t holder = 0, obj = 0;
            if (SMURead(menu + slotOff, &holder, 8) && holder && SMURead(holder + 0x10, &obj, 8) && obj) {
                float mult = 0.0f;
                int32_t rank = 0;
                if (SMURead(obj + 0x28, &mult, 4) && SMURead(obj + 0x18, &rank, 4)) {
                    if (mult >= 1.0f && mult <= 20.0f && rank >= 1 && rank <= 5) {
                        sumPower += mult;
                    }
                }
            }
        }
    }
    if (sumPower > 0.0f) {
        return sumPower;
    }

    // Резервный расчёт по костюмам из gSMUBackup.
    NSDictionary *costumes = [gSMUBackup[@"Inventory"][@"Costumes"] isKindOfClass:[NSDictionary class]]
        ? gSMUBackup[@"Inventory"][@"Costumes"]
        : nil;
    if (costumes.count > 0) {
        NSUInteger counted = 0;
        for (NSString *cid in costumes) {
            NSString *spec = costumes[cid];
            if (![spec isKindOfClass:[NSString class]]) continue;
            NSArray *parts = [spec componentsSeparatedByString:@":"];
            if (parts.count >= 5) {
                NSArray *t = [parts[4] componentsSeparatedByString:@","];
                float m = t.count > 0 ? [t[0] floatValue] : 0.0f;
                if (m >= 1.0f && m <= 20.0f) {
                    sumPower += m;
                    counted++;
                    if (counted >= 3) break;
                }
            }
        }
    }
    return sumPower;
}

static BOOL SMUAutoLocateOrUpdatePowerAddressWithDelta(BOOL applyDeltaIfFound, float teamPowerDelta) {
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    if (gPowerAddr != 0) {
        float cur = 0.0f;
        if (SMURead(gPowerAddr, &cur, 4) && cur > 0.0f && cur < 1000000.0f) {
            if (applyDeltaIfFound) {
                if (fabsf(teamPowerDelta) > 0.0001f) {
                    float nextVal = cur + teamPowerDelta;
                    if (SMUWrite(gPowerAddr, &nextVal, 4)) {
                        gPowerExpected = nextVal;
                        SMULog(@"   -> командная сила (0x%lx): %.2f -> %.2f (delta=%.2f)",
                               (unsigned long)gPowerAddr, cur, nextVal, teamPowerDelta);
                        return YES;
                    }
                } else {
                    gPowerExpected = cur;
                    SMULog(@"   -> командная сила (0x%lx): редкий/необычный паук — авто-прибавка +1.0f пропущена (текущее=%.2f)",
                           (unsigned long)gPowerAddr, cur);
                    return YES;
                }
            } else {
                gPowerExpected = cur;
                return YES;
            }
        }
        gPowerAddr = 0;
    }

    float targetPower = SMUEstimateActiveTeamPower();
    if (targetPower <= 0.0f) {
        return NO;
    }

    uint32_t bits = 0;
    memcpy(&bits, &targetPower, 4);
    NSArray<NSNumber *> *hits = SMUFind32BitMatchesInWritableMemory(bits, nil, YES);
    SMULog(@"   -> auto power scan (оценка=%.2f): совпадений=%lu", targetPower, (unsigned long)hits.count);

    for (NSNumber *n in hits) {
        uintptr_t cand = (uintptr_t)n.unsignedLongLongValue;
        float val = 0.0f;
        if (SMURead(cand, &val, 4) && fabsf(val - targetPower) < 0.001f) {
            gPowerAddr = cand;
            gPowerExpected = val;
            SMULog(@"   -> адрес power зафиксирован: 0x%lx (образ%+ld), значение=%.2f",
                   (unsigned long)gPowerAddr, (long)(gPowerAddr - (uintptr_t)slide), val);
            if (applyDeltaIfFound) {
                if (fabsf(teamPowerDelta) > 0.0001f) {
                    float nextVal = val + teamPowerDelta;
                    if (SMUWrite(gPowerAddr, &nextVal, 4)) {
                        gPowerExpected = nextVal;
                        SMULog(@"   -> командная сила (0x%lx): %.2f -> %.2f (delta=%.2f)",
                               (unsigned long)gPowerAddr, val, nextVal, teamPowerDelta);
                    }
                } else {
                    SMULog(@"   -> командная сила (0x%lx): редкий/необычный паук — авто-прибавка +1.0f пропущена (значение=%.2f)",
                           (unsigned long)gPowerAddr, val);
                }
            }
            return YES;
        }
    }
    return NO;
}

static void SMUScanIfRequested(BOOL autoMode) {
    NSString *dir = SMUDocumentsDir();
    NSString *fp = [dir stringByAppendingPathComponent:@"smu_scan.txt"];
    BOOL autoCoins = NO;
    NSString *txt = [NSString stringWithContentsOfFile:fp encoding:NSUTF8StringEncoding error:nil];
    if (txt) {
        [[NSFileManager defaultManager] removeItemAtPath:[dir stringByAppendingPathComponent:@"smu_scan.done"] error:nil];
        [[NSFileManager defaultManager] moveItemAtPath:fp toPath:[dir stringByAppendingPathComponent:@"smu_scan.done"] error:nil];
    } else if (autoMode && !gScanAutoDone) {
        gScanAutoDone = YES;
        long cv = SMUResolveCurrentCoinsFromProfile();
        if (cv <= 0) {
            id sc = SMUConfig()[@"scan_coins"];
            cv = [sc isKindOfClass:[NSNumber class]] ? [sc integerValue] : 0L;
        }
        if (cv <= 0) {
            SMULog(@"   -> scan: баланс пузырьков равен 0 или не найден в профиле — автоскан пропущен");
            return;
        }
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
        hits = [SMUFind32BitMatchesInWritableMemory(bits, gScanCand, isF) mutableCopy];
        SMULog(@"   -> scan %@ %@: из %lu адресов осталось %lu", w[0], w[1], (unsigned long)gScanCand.count, (unsigned long)hits.count);
    } else {
        hits = [SMUFind32BitMatchesInWritableMemory(bits, nil, isF) mutableCopy];
        SMULog(@"   -> scan %@ %@: найдено %lu адресов", w[0], w[1], (unsigned long)hits.count);
    }
    gScanCand = hits; gScanIsFloat = isF;
    if (autoCoins && hits.count > 1) {
        // В двух запусках подряд баланс лежал в записи с одинаковым окружением: [.., 1, -1902721984, 1, БАЛАНС, ..].
        NSMutableArray *sig = [NSMutableArray array];
        for (NSNumber *n in hits) {
            uintptr_t addrVal = (uintptr_t)n.unsignedLongLongValue;
            if (addrVal < 12) continue;
            int32_t nb[3] = {0};
            if (SMURead(addrVal - 12, nb, 12) && nb[0] == 1 && nb[1] == -1902721984 && nb[2] == 1) [sig addObject:n];
        }
        SMULog(@"   -> scan: по сигнатуре записи подходит %lu из %lu", (unsigned long)sig.count, (unsigned long)hits.count);
        if (sig.count >= 1) hits = sig;
    }
    if (hits.count >= 1 && ([kind isEqualToString:@"coins"] || [kind isEqualToString:@"power"])) {
        uintptr_t a = (uintptr_t)[hits[0] unsignedLongLongValue];
        if ([kind isEqualToString:@"coins"]) { gCoinAddr = a; gCoinExpected = iv; }
        else { gPowerAddr = a; gPowerExpected = fv; }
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

// Возвращает nil при успехе; при нехватке ресурсов ставит *refused = YES и возвращает причину; иначе — причину, по которой памяти не касались.
static NSString *SMUApplyRankUpInGame(BOOL *refused) {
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
    if (rank < 1 || rank > 3 || mult < 1.0f || mult > 10.0f || cards < 0 || cards > 100000)
        return [NSString stringWithFormat:@"странные значения (ранг %d, x%.2f, карты %d) — не трогаю", rank, mult, cards];
    if (rank >= 3) { if (refused) *refused = YES; return @"костюм уже на максимальном ранге (3)"; }
    NSDictionary *rule = SMURankRule(rank);
    int32_t needC = rule ? (int32_t)[rule[@"cards"] integerValue] : 0;
    int32_t needM = rule ? (int32_t)[rule[@"coins"] integerValue] : 0;
    if (cards < needC) {
        if (refused) *refused = YES;
        return [NSString stringWithFormat:@"не хватает карт: %d/%d", cards, needC];
    }

    if (gCoinAddr == 0) {
        SMUAutoLocateCoinAddress();
    }

    int32_t liveCoins = 0;
    BOOL haveLive = (gCoinAddr != 0) && SMURead(gCoinAddr, &liveCoins, 4);
    if (haveLive && gCoinExpected != 0 && liveCoins != gCoinExpected) {
        // Проверяем сигнатуру [1, -1902721984, 1, liveCoins] перед сбросом адреса: если значение актуально — обновляем gCoinExpected.
        int32_t nb[3] = {0};
        if (gCoinAddr >= 12 && SMURead(gCoinAddr - 12, nb, 12) && nb[0] == 1 && nb[1] == -1902721984 && nb[2] == 1 && liveCoins >= 0) {
            SMULog(@"   -> баланс по адресу 0x%lx обновился: %d -> %d", (unsigned long)gCoinAddr, gCoinExpected, liveCoins);
            gCoinExpected = liveCoins;
        } else {
            SMULog(@"   -> адрес баланса не подтвердился: там %d, ожидалось %d — пересканирую", liveCoins, gCoinExpected);
            gCoinAddr = 0;
            haveLive = NO;
            if (SMUAutoLocateCoinAddress()) {
                haveLive = (gCoinAddr != 0) && SMURead(gCoinAddr, &liveCoins, 4);
            }
        }
    }

    long profileCoins = SMUResolveCurrentCoinsFromProfile();
    long effectiveCoins = haveLive ? (long)liveCoins : profileCoins;
    if (effectiveCoins < (long)needM) {
        if (refused) *refused = YES;
        return [NSString stringWithFormat:@"не хватает пузырьков: %ld/%d", effectiveCoins, needM];
    }

    NSString *spiderId = nil;
    NSString *spiderSpec = nil;
    if ([gSMUBackup[@"Inventory"][@"Costumes"] isKindOfClass:[NSDictionary class]]) {
        NSDictionary *costumes = gSMUBackup[@"Inventory"][@"Costumes"];
        NSString *targetRankStr = [NSString stringWithFormat:@"%d", rank];
        NSString *targetCardsStr = [NSString stringWithFormat:@"%d", cards];
        for (NSString *cid in costumes) {
            NSString *spec = costumes[cid];
            if (![spec isKindOfClass:[NSString class]]) continue;
            NSArray *parts = [spec componentsSeparatedByString:@":"];
            if (parts.count >= 3 && [parts[1] isEqualToString:targetCardsStr] && [parts[2] isEqualToString:targetRankStr]) {
                spiderId = cid;
                spiderSpec = spec;
                break;
            }
        }
    }

    SMUItemRarity rarity = SMUDetectSpiderRarity(spiderId, spiderSpec, mult, rank);
    float spiderPowerDelta = 0.0f;
    float teamPowerDelta = 0.0f;
    SMURarityPowerDeltas(rarity, (NSInteger)rank, &spiderPowerDelta, &teamPowerDelta);
    SMULog(@"   -> редкость костюма=%@ (id=%@), дельта силы паука=%.2f, дельта командной силы=%.2f",
           SMURarityKey(rarity), spiderId ?: @"-", spiderPowerDelta, teamPowerDelta);

    int32_t ncards = cards - needC;
    int32_t nrank = rank + 1;
    float nmult = mult + spiderPowerDelta;
    long finalCoins = MAX(0L, effectiveCoins - (long)needM);

    SMUWrite(obj + 0x14, &ncards, 4);
    SMUWrite(obj + 0x18, &nrank, 4);
    if (fabsf(spiderPowerDelta) > 0.0001f) {
        SMUWrite(obj + 0x28, &nmult, 4);
    }

    if (haveLive) {
        int32_t wCoins = (int32_t)finalCoins;
        if (SMUWrite(gCoinAddr, &wCoins, 4)) {
            gCoinExpected = wCoins;
            SMULog(@"   -> пузырьки в памяти (0x%lx): %d -> %d", (unsigned long)gCoinAddr, liveCoins, wCoins);
        }
    }

    // Всегда синхронизируем списанные пузырьки и новый ранг в gSMUBackup / SMUProfile / smu_coins.txt.
    SMUSyncCoinsAndProfileAfterRankUp(finalCoins, spiderId, rarity, spiderPowerDelta, (NSInteger)nrank, (NSInteger)ncards);

    // Командная сила: применяем дельту исключительно для обычной редкости (или явно настроенной в конфиге).
    if (!SMUAutoLocateOrUpdatePowerAddressWithDelta(YES, teamPowerDelta)) {
        float pw = 0.0f;
        if (gPowerAddr && SMURead(gPowerAddr, &pw, 4)) {
            if (fabsf(teamPowerDelta) > 0.0001f) {
                float npw = pw + teamPowerDelta;
                if (SMUWrite(gPowerAddr, &npw, 4)) {
                    gPowerExpected = npw;
                    SMULog(@"   -> командная сила: %.1f -> %.1f", pw, npw);
                }
            }
        } else {
            float est = SMUEstimateActiveTeamPower();
            if (est > 0.0f) {
                SMULog(@"   -> командная сила отряда (оценка): %.1f (дельта=%.2f)", est, teamPowerDelta);
            }
        }
    }

    SMULog(@"   -> RankUp в памяти игры: ранг %d->%d, x%.2f->x%.2f, карты %d->%d, пузырьки=%ld",
           rank, nrank, mult, nmult, cards, ncards, finalCoins);
    return nil;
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
    NSDictionary *rule = SMURankRule(rank);
    if (!rule) return [NSString stringWithFormat:@"нет правила для ранга %ld", (long)rank];
    NSInteger needC = [rule[@"cards"] integerValue], needM = [rule[@"coins"] integerValue];
    if (cards < needC || coins < needM)
        return [NSString stringWithFormat:@"не хватает: карты %ld/%ld, пузырьки %ld/%ld", (long)cards, (long)needC, (long)coins, (long)needM];
    parts[1] = @(cards - needC).stringValue;
    parts[2] = @(rank + 1).stringValue;
    // Пятое поле начинается с множителя очков ("2.000000,846638503,20"): на ранге 1 он 2.0, на ранге 2 — 3.0 (экран показывает «X2 -> X3»).
    { NSMutableArray *t = [[parts[4] componentsSeparatedByString:@","] mutableCopy];
      if (t.count) { t[0] = [NSString stringWithFormat:@"%.6f", [t[0] doubleValue] + 1.0]; parts[4] = [t componentsJoinedByString:@","]; } }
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
    id override = SMUConfig()[@"stub"];
    if ([override isKindOfClass:[NSDictionary class]]) [o addEntriesFromDictionary:override];
    return SMUJSONResponse(o);
}

@implementation SMURouter

+ (SMUResponse *)responseForMethod:(NSString *)method
                              path:(NSString *)path
                             query:(NSString *)query
                              body:(NSData *)body {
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
            SMUResponse *r = SMUFileResponse(f);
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
    // Тела запросов зашифрованы (encrypt=¶ms=...), формат ответов игры неизвестен — отдаём сохранённые файлы
    // как есть и пишем в лог, что ответила игра, чтобы уточнить на следующем шаге.
    {
        NSDictionary *preq = [lp containsString:@"/api/v"] ? SMUDecodePortalBody(body, query) : nil;
        if (preq) SMUScanIfRequested(NO);
        if ([lp hasSuffix:@"/common/backup.php"] && [preq[@"data"] isKindOfClass:[NSDictionary class]]) {
            // Глубокая изменяемая копия состояния игрока для проверки апгрейдов.
            NSData *bd = [NSJSONSerialization dataWithJSONObject:preq[@"data"] options:0 error:nil];
            gSMUBackup = bd ? [NSJSONSerialization JSONObjectWithData:bd options:NSJSONReadingMutableContainers error:nil] : nil;
            SMULog(@"   -> backup stored: coins=%@", gSMUBackup[@"Profile"][@"Coins"]);
            if ([gSMUBackup[@"Profile"][@"Coins"] respondsToSelector:@selector(longValue)]) {
                SMUWriteCoinsPersistenceFile([gSMUBackup[@"Profile"][@"Coins"] longValue]);
            }
        }
        if ([lp hasSuffix:@"/validation/rankup.php"]) {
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
            return SMUPortalReply(preq, doc, nil);  // по умолчанию — «старый» безопасный формат
        }
        NSString *pf = nil;
        if ([lp hasSuffix:@"/portaldata/getgamedata.php"])          pf = @"special_missions.json";
        else if ([lp hasSuffix:@"/portaldata/getevents.php"])       pf = @"events.json";
        else if ([lp hasSuffix:@"/portaldata/getlocalization.php"]) pf = @"strings_2099.dat";
        if (pf) {
            SMULog(@"   -> portal %@ -> %@", lp.lastPathComponent, pf);
            SMUResponse *r = SMUFileResponse(pf);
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
        if ([lp containsString:@"/validation/"]) {
            // Остальные методы Validation (завершение уровня и т.п.) — тем же подтверждением {"success":1,"srequestID":[id]}.
            SMULog(@"   -> portal validation %@ -> success:1 (params: %@)", lp.lastPathComponent, preq);
            NSMutableDictionary *rv = [NSMutableDictionary dictionaryWithObject:@1 forKey:@"success"];
            if (preq[@"srequestID"]) rv[@"srequestID"] = @[preq[@"srequestID"]];
            return SMUPortalResponseRaw(rv);
        }
        if ([lp containsString:@"/infinitemode/"] ||
            [lp containsString:@"/alliances/"]) {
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
        file = [hay containsString:@"symbiote"] ? @"strings_symbiote.dat" : @"strings_2099.dat";
    } else if ([hay containsString:@"level"]) {
        if ([hay containsString:@"symbiote"])      file = @"levels_symbiote.dat";
        else if ([hay containsString:@"2099_2"])   file = @"levels_2099_2.dat";
        else if ([hay containsString:@"2099_3"])   file = @"levels_2099_3.dat";
        else                                       file = @"levels_2099_1.dat";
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