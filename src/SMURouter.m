#import "SMURouter.h"
#import "SMUCommon.h"
#import "SMUProfile.h"

@implementation SMUResponse
@end

static SMUResponse *SMUJSONResponse(id obj);  // определена ниже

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
    // Тела запросов зашифрованы (encrypt=&params=...), формат ответов игры неизвестен — отдаём сохранённые файлы
    // как есть и пишем в лог, что ответила игра, чтобы уточнить на следующем шаге.
    {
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
            return SMUJSONResponse([[SMUProfile shared] startDocumentConsumingMail:YES]);
        }
        if ([lp hasSuffix:@"/messages/inboxrequest.php"]) {
            SMULog(@"   -> portal inbox");
            NSDictionary *st = [[SMUProfile shared] startDocumentConsumingMail:YES];
            return SMUJSONResponse(@{@"status": @0, @"messages": st[@"_mail"] ?: @[]});
        }
        if ([lp containsString:@"/validation/"] || [lp containsString:@"/infinitemode/"] ||
            [lp containsString:@"/alliances/"]) {
            SMULog(@"   -> portal action -> profile document (%@)", lp.lastPathComponent);
            return SMUJSONResponse([[SMUProfile shared] startDocumentConsumingMail:NO]);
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
