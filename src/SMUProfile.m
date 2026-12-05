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

- (NSDictionary *)inventory {
    @synchronized (self) { return [_inventory copy]; }
}

- (NSDictionary *)applyTestPortalsToInventory:(NSDictionary *)baseInventory {
    NSMutableDictionary *inv = [NSMutableDictionary dictionaryWithDictionary:baseInventory ?: @{}];

    NSArray<NSString *> *allKnownPortals = @[
        @"Portal_Uncommon", @"Portal_Rare", @"Portal_Epic", @"Portal_Vip_Silver",
        @"Portal_Premium_01",
        @"Portal_Unlimited_08", @"Portal_Unlimited_09", @"Portal_Unlimited_10",
        @"Portal_Unlimited_11", @"Portal_Unlimited_12", @"Portal_Unlimited_13",
        @"Portal_Titan", @"Portal_Titan1", @"Portal_Titan2", @"Portal_Titan3",
        @"Portal_Titan4", @"Portal_Titan5", @"Portal_Titan6",
        @"Portal_Titan_ALL", @"Portal_Legendary"
    ];

    for (NSString *portalId in allKnownPortals) {
        if (!inv[portalId]) {
            inv[portalId] = @0;
        }
    }

    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    BOOL testOff = [[ud objectForKey:@"smu_portal_test_off"] boolValue];

    NSDictionary<NSString *, NSNumber *> *testPortals = testOff ? @{} : @{
        @"Portal_Uncommon": @1,
        @"Portal_Rare": @1,
        @"Portal_Epic": @1,
        @"Portal_Vip_Silver": @1,
        @"Portal_Titan": @1,
        @"Portal_Titan6": @1,
        @"Portal_Unlimited_08": @1,
        @"Portal_Titan_ALL": @1
    };

    for (NSString *portalId in testPortals) {
        inv[portalId] = testPortals[portalId];
    }

    NSDictionary *vouchers = [ud dictionaryForKey:@"smu_portal_vouchers"];
    for (NSString *portalId in vouchers) {
        NSInteger count = [vouchers[portalId] integerValue];
        if (count > 0) {
            inv[portalId] = @(count);
        }
    }

    static BOOL testLogged;
    if (!testLogged) {
        testLogged = YES;
        SMULog(@"   -> ТЕСТ inventory: Uncommon=%@ Rare=%@ Epic=%@ Vip_Silver=%@ Titan=%@ Titan6=%@ Unlimited_08=%@ Titan_ALL=%@",
               inv[@"Portal_Uncommon"], inv[@"Portal_Rare"], inv[@"Portal_Epic"], inv[@"Portal_Vip_Silver"],
               inv[@"Portal_Titan"], inv[@"Portal_Titan6"], inv[@"Portal_Unlimited_08"], inv[@"Portal_Titan_ALL"]);
    }

    return [inv copy];
}

// inventory для ответов игре: баланс (coins, cash, keys, lootbox_*) + тестовые порталы в копии стартового документа.
- (NSDictionary *)inventoryWithPortals {
    return [_inventory copy];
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

        // ТЕСТ (как в Android-моде): порталы только в inventory стартового документа, без записи в _inventory/балансы/покупки.
        m[@"inventory"] = [self applyTestPortalsToInventory:m[@"inventory"]];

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