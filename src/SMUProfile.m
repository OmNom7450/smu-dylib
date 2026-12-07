#import "SMUProfile.h"
#import "SMUCommon.h"

@implementation SMUProfile {
    NSDictionary *_catalog;
    NSDictionary *_start;
    NSMutableDictionary *_inventory;
    NSMutableDictionary *_purchases;
    NSMutableArray *_delivered;   // id уже доставленных писем из start.json
    NSString *_path;
}

+ (instancetype)shared {
    static SMUProfile *s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        s = [SMUProfile new];
        [s load];
    });
    return s;
}

- (NSDictionary *)readJSONFile:(NSString *)file {
    NSString *p = SMUResourcePath(file);
    if (!p) return nil;
    NSData *d = [NSData dataWithContentsOfFile:p];
    if (!d) return nil;
    id o = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
    return [o isKindOfClass:[NSDictionary class]] ? o : nil;
}

- (void)load {
    _catalog = [self readJSONFile:@"shop_catalog.json"] ?: @{};
    _start = [self readJSONFile:@"start.json"] ?: @{};

    NSArray *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    _path = dirs.count ? [dirs[0] stringByAppendingPathComponent:@"smu_profile.json"] : nil;

    NSDictionary *saved = nil;
    if (_path) {
        NSData *d = [NSData dataWithContentsOfFile:_path];
        id o = d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:nil] : nil;
        if ([o isKindOfClass:[NSDictionary class]]) saved = o;
    }
    NSDictionary *inv = [saved[@"inventory"] isKindOfClass:[NSDictionary class]] ? saved[@"inventory"] : nil;
    if (!inv) {
        inv = [_start[@"inventory"] isKindOfClass:[NSDictionary class]] ? _start[@"inventory"] : @{};
        SMULog(@"profile: created from start.json inventory");
    }
    _inventory = [NSMutableDictionary dictionaryWithDictionary:inv];
    { // чистка мусора r17: осколки "Piece_*" ошибочно попали в Costumes (такого костюма в игре нет)
        NSDictionary *cs = [_inventory[@"Costumes"] isKindOfClass:[NSDictionary class]] ? _inventory[@"Costumes"] : nil;
        NSMutableDictionary *cm = nil;
        for (NSString *kk in cs) if ([kk hasPrefix:@"Piece_"]) { if (!cm) cm = [cs mutableCopy]; [cm removeObjectForKey:kk]; }
        if (cm) { _inventory[@"Costumes"] = cm; SMULog(@"profile: удалены ошибочные Piece_* из Costumes"); }
    }
    { // r37: однократный сброс тестовых фрагментов/рангов Безграничных (_R5) — все начинают с 0 фрагментов, ранг 0
        NSUserDefaults *udr = [NSUserDefaults standardUserDefaults];
        if (![udr boolForKey:@"smu_r5_reset_v37"]) {
            NSMutableDictionary *cm = [_inventory[@"Costumes"] isKindOfClass:[NSDictionary class]] ? [_inventory[@"Costumes"] mutableCopy] : [NSMutableDictionary dictionary];
            for (NSString *kk in [cm allKeys]) if ([kk hasSuffix:@"_R5"]) {
                NSArray *pp = [cm[kk] componentsSeparatedByString:@":"];
                NSString *seed = @"1234567", *st = @"20";
                NSString *tail = pp.count >= 6 ? pp[5] : (pp.count == 5 ? pp[4] : nil);   // "N,seed,stamina" (6 секций) или "power,seed,stamina" (5)
                NSArray *t2 = [tail componentsSeparatedByString:@","];
                if (t2.count > 2) { seed = t2[1]; st = t2[2]; }
                cm[kk] = [NSString stringWithFormat:@"%@:0:0:0:0.000000:0,%@,%@", kk, seed, st];
            }
            _inventory[@"Costumes"] = cm;
            [udr removeObjectForKey:@"smu_r5_unlocked"]; [udr setBool:YES forKey:@"smu_r5_reset_v37"]; [udr synchronize];
            SMULog(@"profile: r37 — фрагменты и ранг Безграничных сброшены (0 фрагментов, ранг 0)");
        }
    }
    { // миграция r22: ключи "Piece_X" в inventory -> 6-я секция строки "Costume_X" (как в настоящем сохранении)
        NSMutableDictionary *cm = [_inventory[@"Costumes"] isKindOfClass:[NSDictionary class]] ? [_inventory[@"Costumes"] mutableCopy] : [NSMutableDictionary dictionary];
        for (NSString *kk in [_inventory allKeys]) {
            if (![kk hasPrefix:@"Piece_"]) continue;
            NSString *hero = [@"Costume_" stringByAppendingString:[kk substringFromIndex:6]];
            NSMutableArray *pp = [[(cm[hero] ?: @"") componentsSeparatedByString:@":"] mutableCopy];
            if (pp.count >= 6 && [pp[5] integerValue] == 0) {
                NSArray *tl = [pp[5] componentsSeparatedByString:@","];
                pp[5] = [NSString stringWithFormat:@"%ld,%@,%@", (long)[_inventory[kk] integerValue], tl.count > 1 ? tl[1] : @"1234567", tl.count > 2 ? tl[2] : @"20"];
                cm[hero] = [pp componentsJoinedByString:@":"];
            }
            [_inventory removeObjectForKey:kk];
        }
        _inventory[@"Costumes"] = cm;
    }
    NSDictionary *pur = [saved[@"purchases"] isKindOfClass:[NSDictionary class]] ? saved[@"purchases"] : @{};
    _purchases = [NSMutableDictionary dictionaryWithDictionary:pur];
    NSArray *dl = [saved[@"mail_delivered"] isKindOfClass:[NSArray class]] ? saved[@"mail_delivered"] : @[];
    _delivered = [NSMutableArray arrayWithArray:dl];
    SMULog(@"profile: %lu catalog items, inventory=%@", (unsigned long)_catalog.count, _inventory);
    [self save];
}

- (void)save {  // вызывать под @synchronized(self)
    if (!_path) return;
    NSDictionary *d = @{@"inventory": _inventory, @"purchases": _purchases, @"mail_delivered": _delivered};
    NSData *data = [NSJSONSerialization dataWithJSONObject:d options:NSJSONWritingPrettyPrinted error:nil];
    [data writeToFile:_path atomically:YES];
}

- (NSString *)costumeLineForId:(NSString *)sid {
    @synchronized (self) { id c = _inventory[@"Costumes"]; return [c isKindOfClass:[NSDictionary class]] ? c[sid] : nil; }
}

- (void)setCostumeLine:(NSString *)line forId:(NSString *)sid {
    @synchronized (self) {
        NSMutableDictionary *c = [_inventory[@"Costumes"] isKindOfClass:[NSDictionary class]] ? [_inventory[@"Costumes"] mutableCopy] : [NSMutableDictionary dictionary];
        c[sid] = line; _inventory[@"Costumes"] = c;
        [self save];
    }
}

// Фрагменты героя: inventory["Piece_ID"] = 0..999 (1000 фрагментов = 1 карта, списывается 1000, остаток сохраняется).
- (NSInteger)pieceCountForId:(NSString *)pid {
    @synchronized (self) { return [_inventory[pid] integerValue]; }
}
- (void)setPieceCount:(NSInteger)n forId:(NSString *)pid {
    @synchronized (self) { _inventory[pid] = @(MAX(n, 0)); [self save]; }
}

- (NSDictionary *)inventory {
    @synchronized (self) { return [_inventory copy]; }
}

// inventory для ответов игре: баланс (coins, cash, keys, lootbox_*) + порталы-награды "Portal_Uncommon": 1, "Portal_Rare", "Portal_Epic", "Portal_Vip_Silver" (ваучеры).
- (NSDictionary *)inventoryWithPortals {
    return [_inventory copy];   // порталы в inventory не пишем: игра их не принимает, а лишние ключи ломали ответы
}

- (NSDictionary *)startDocumentConsumingMail:(BOOL)consume {
    @synchronized (self) {
        NSMutableDictionary *m = [NSMutableDictionary dictionaryWithDictionary:_start];
        m[@"inventory"] = [self inventoryWithPortals];
        // VIP-порталы открываются по тратам игрока: всегда отдаём total_spent = 1.99 и total_transactions = 1.
        m[@"total_spent"] = @1.99; m[@"total_transactions"] = @1;
        { // Ежедневный бонус: "_loginRewards" = "ГГГГ-ММ-ДД N" (дата последнего получения, число собранных наград); в новом месяце N = 0.
            NSString *lr = [[NSUserDefaults standardUserDefaults] stringForKey:@"smu_loginrewards"];
            NSArray *sp = [lr componentsSeparatedByString:@" "];
            if (sp.count == 2 && [sp[0] length] == 10) {
                NSDateFormatter *f = [[NSDateFormatter alloc] init]; f.dateFormat = @"yyyy-MM"; f.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0]; f.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
                NSString *cur = [f stringFromDate:[NSDate date]];
                m[@"_loginRewards"] = [sp[0] hasPrefix:cur] ? lr : [NSString stringWithFormat:@"%@ 0", sp[0]];
            }
        }
        { // Активная Паучья операция (ключ "_spideyOps" разбирает игра: Id, timeStart, timeEnd, Reward, index); хранится в настройках между запусками.
            id ops = [[NSUserDefaults standardUserDefaults] objectForKey:@"smu_ops_state"];
            if ([ops isKindOfClass:[NSDictionary class]] && [ops[@"Id"] integerValue] > 0) m[@"_spideyOps"] = ops;
        }
        NSMutableArray *mail = [NSMutableArray array];
        BOOL changed = NO;
        NSArray *all = [_start[@"_mail"] isKindOfClass:[NSArray class]] ? _start[@"_mail"] : @[];
        for (id item in all) {
            NSString *mid = [item isKindOfClass:[NSDictionary class]] ? item[@"id"] : nil;
            if (![mid isKindOfClass:[NSString class]] || [_delivered containsObject:mid]) continue;
            [mail addObject:item];
            if (consume) { [_delivered addObject:mid]; changed = YES; }
        }
        m[@"_mail"] = mail;
        if (changed) {
            [self save];
            SMULog(@"start.json: mail delivered once: %@", _delivered);
        }
        return m;
    }
}

- (NSString *)catalogItemInText:(NSString *)text {
    if (!text.length) return nil;
    NSString *t = [text stringByRemovingPercentEncoding] ?: text;
    static NSRegularExpression *re;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        re = [NSRegularExpression regularExpressionWithPattern:@"[A-Za-z0-9_]+" options:0 error:nil];
    });
    __block NSString *found = nil;
    [re enumerateMatchesInString:t options:0 range:NSMakeRange(0, t.length)
                      usingBlock:^(NSTextCheckingResult *m, NSMatchingFlags f, BOOL *stop) {
        NSString *tok = [t substringWithRange:m.range];
        if (_catalog[tok]) { found = tok; *stop = YES; }
    }];
    return found;
}

- (NSDictionary *)purchaseItem:(NSString *)itemId {
    @synchronized (self) {
        NSDictionary *e = [_catalog[itemId] isKindOfClass:[NSDictionary class]] ? _catalog[itemId] : nil;
        if (!e) return @{@"ok": @NO, @"error": @"unknown_item"};
        // "dynamic": true — цену задаёт сама игра (она списывает у себя), сервер только подтверждает покупку.
        if ([e[@"dynamic"] boolValue]) {
            _purchases[itemId] = @([_purchases[itemId] longLongValue] + 1);
            [self save];
            SMULog(@"purchase %@ OK (dynamic price, game decides)", itemId);
            return @{@"ok": @YES, @"price": @0, @"currency": e[@"currency"] ?: @"coins",
                     @"balance": _inventory[e[@"currency"] ?: @"coins"] ?: @0, @"inventory": [self inventoryWithPortals]};
        }
        long long amount = [e[@"amount"] longLongValue];
        NSString *cur = [e[@"currency"] isKindOfClass:[NSString class]] ? e[@"currency"] : @"";
        long long bal = [_inventory[cur] longLongValue];
        if (bal < amount) {
            SMULog(@"purchase %@ DENIED: need %lld %@, have %lld", itemId, amount, cur, bal);
            return @{@"ok": @NO, @"error": @"insufficient_funds", @"price": @(amount),
                     @"currency": cur, @"balance": @(bal), @"inventory": [self inventoryWithPortals]};
        }
        _inventory[cur] = @(bal - amount);
        _purchases[itemId] = @([_purchases[itemId] longLongValue] + 1);
        [self save];
        SMULog(@"purchase %@ OK: -%lld %@ -> %lld", itemId, amount, cur, bal - amount);
        return @{@"ok": @YES, @"price": @(amount), @"currency": cur,
                 @"balance": @(bal - amount), @"inventory": [self inventoryWithPortals]};
    }
}

- (NSDictionary *)snapshot {
    @synchronized (self) {
        return @{@"inventory": [self inventoryWithPortals], @"purchases": [_purchases copy]};
    }
}
@end
