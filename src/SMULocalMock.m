// SMULocalMock.m — точка входа dylib. Запускается автоматически при загрузке образа.
#import <Foundation/Foundation.h>
#import "SMUCommon.h"
#import "SMUServer.h"
#import "SMUHooks.h"
#import "SMUProfile.h"
#import <objc/runtime.h>
#import <objc/message.h>
#import <unistd.h>

// ---- Быстрое действие «Clear Cache» (долгое нажатие на иконку) ----
// UIKit отдельно не линкуется: всё через рантайм (NSClassFromString / objc_msgSend).
static NSString *const kSMUClearType = @"smu.clearcache";

static void SMUSetupQuickAction(void);

static void SMUClearCache(void) {
    NSArray *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    if (!dirs.count) return;
    for (NSString *f in @[@"smu_locate_variant.txt", @"smu_mock.log", @"smu_profile.json"]) {
        [[NSFileManager defaultManager] removeItemAtPath:[dirs[0] stringByAppendingPathComponent:f] error:nil];
    }
    // Профиль в памяти иначе перезапишет файл снова — завершаем приложение, следующий запуск будет чистым.
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ _exit(0); });
}

static BOOL SMUIsClearItem(id item) {
    if (!item) return NO;
    NSString *t = ((id (*)(id, SEL))objc_msgSend)(item, sel_registerName("type"));
    return [t isEqualToString:kSMUClearType];
}

static IMP gOrigPerform;
static void SMUPerformAction(id self, SEL _cmd, id app, id item, void (^done)(BOOL)) {
    if (SMUIsClearItem(item)) { SMUClearCache(); if (done) done(YES); return; }
    if (gOrigPerform) ((void (*)(id, SEL, id, id, void (^)(BOOL)))gOrigPerform)(self, _cmd, app, item, done);
    else if (done) done(NO);
}

static void SMUSetupQuickAction(void) {
    Class appC = NSClassFromString(@"UIApplication");
    if (!appC) return;
    id app = ((id (*)(Class, SEL))objc_msgSend)(appC, sel_registerName("sharedApplication"));
    Class itemC = NSClassFromString(@"UIMutableApplicationShortcutItem");
    Class iconC = NSClassFromString(@"UIApplicationShortcutIcon");
    if (!app || !itemC || !iconC) return;
    id icon = ((id (*)(Class, SEL, NSInteger))objc_msgSend)(iconC, sel_registerName("iconWithType:"), 29 /* Update */);
    id item = ((id (*)(id, SEL, NSString *, NSString *, id, id, id))objc_msgSend)(
        [itemC alloc], sel_registerName("initWithType:localizedTitle:localizedSubtitle:icon:userInfo:"),
        kSMUClearType, @"Clear Cache", nil, icon, nil);
    ((void (*)(id, SEL, NSArray *))objc_msgSend)(app, sel_registerName("setShortcutItems:"), @[item]);

    // Обработчик действия в делегате приложения (если метода нет — добавляем, если есть — оборачиваем).
    id delegate = ((id (*)(id, SEL))objc_msgSend)(app, sel_registerName("delegate"));
    if (delegate) {
        Class dc = object_getClass(delegate);
        SEL sel = sel_registerName("application:performActionForShortcutItem:completionHandler:");
        Method m = class_getInstanceMethod(dc, sel);
        if (m) { gOrigPerform = method_setImplementation(m, (IMP)SMUPerformAction); }
        else class_addMethod(dc, sel, (IMP)SMUPerformAction, "v@:@@@?");
    }
}

// Игра после первого запуска сохраняет GameData в кэш (GameData_Hash.json + файлы разделов) и при втором запуске разбирает его ещё до ответа
// сервера, после чего показывает «Требуется обновиться до последней версии». Без файла GameData_Hash.json кэш считается недействительным
// (0x1007ad59c) и игра ведёт себя как при первом запуске — берёт данные из ответа GetGameData мока. Удаляем только этот файл.
static void SMUDropGameDataCache(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *home = NSHomeDirectory();
    int n = 0;
    for (NSString *sub in @[@"Documents", @"Library", @"tmp"]) {
        NSString *root = [home stringByAppendingPathComponent:sub];
        NSDirectoryEnumerator *en = [fm enumeratorAtPath:root];
        NSString *rel;
        while ((rel = [en nextObject])) {
            if ([rel.lastPathComponent isEqualToString:@"GameData_Hash.json"]) {
                NSString *full = [root stringByAppendingPathComponent:rel];
                if ([fm removeItemAtPath:full error:nil]) { n++; SMULog(@"кэш GameData: удалён %@", full); }
            }
        }
    }
    if (!n) SMULog(@"кэш GameData: GameData_Hash.json не найден (удалять нечего)");
}

// Диагностика: что лежит в песочнице игры при старте (сравнить 1-й и 2-й запуск: появившееся между ними
// состояние и вызывает окно «обновите игру»).
static void SMUDumpState(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *home = NSHomeDirectory();
    int n = 0;
    for (NSString *sub in @[@"Documents", @"Library"]) {
        NSString *root = [home stringByAppendingPathComponent:sub];
        NSDirectoryEnumerator *en = [fm enumeratorAtPath:root];
        NSString *rel;
        while ((rel = [en nextObject]) && n < 400) {
            if ([rel containsString:@"Caches/com.apple"] || [rel containsString:@"WebKit"]) continue;
            NSDictionary *at = [fm attributesOfItemAtPath:[root stringByAppendingPathComponent:rel] error:nil];
            if ([at.fileType isEqualToString:NSFileTypeDirectory]) continue;
            SMULog(@"state: %@/%@ %llu B %@", sub, rel, at.fileSize, at.fileModificationDate);
            n++;
        }
    }
    NSDictionary *d = [[NSUserDefaults standardUserDefaults] dictionaryRepresentation];
    for (NSString *k in [d.allKeys sortedArrayUsingSelector:@selector(compare:)]) {
        if ([k hasPrefix:@"Apple"] || [k hasPrefix:@"NS"] || [k hasPrefix:@"AK"] || [k hasPrefix:@"com.apple"]) continue;
        NSString *v = [[d[k] description] stringByReplacingOccurrencesOfString:@"\n" withString:@" "];
        if (v.length > 120) v = [v substringToIndex:120];
        SMULog(@"defaults: %@ = %@", k, v);
    }
}

// Файлы Documents/GameSave.dat и backupSaveFile.dat, записанные игрой из нашей JSON-заглушки (старые сборки), удаляем.
static void SMUDropStubSaves(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    for (NSString *n in @[@"GameSave.dat", @"backupSaveFile.dat"]) {
        NSString *path = [[NSHomeDirectory() stringByAppendingPathComponent:@"Documents"] stringByAppendingPathComponent:n];
        NSData *d = [NSData dataWithContentsOfFile:path];
        if (d.length > 0 && d.length < 400 && ((const char *)d.bytes)[0] == '{') {
            if ([fm removeItemAtPath:path error:nil]) SMULog(@"сохранение-заглушка удалено: %@ (%lu B)", n, (unsigned long)d.length);
        }
    }
}

// Однократно: состояние бонуса за сегодня откатывается на «вчера», чтобы награду дня можно было забрать кнопкой и увидеть выдачу.
static void SMUResetTodayClaimOnce(void) {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    if ([ud boolForKey:@"smu_login_reset_v5"]) return;
    [ud setBool:YES forKey:@"smu_login_reset_v5"];
    // v4: отсчёт наград начинается с 1-й, как маркер в панели игры (игра при запуске показывает маркер на первой карточке).
    [ud removeObjectForKey:@"smu_loginrewards"]; [ud removeObjectForKey:@"smu_login_ts"]; [ud synchronize];
    SMULog(@"бонус: отсчёт наград сброшен — первая кнопка выдаст награду №1");
    if (YES) return;
    NSString *st = [ud stringForKey:@"smu_loginrewards"];
    NSArray *p = [st componentsSeparatedByString:@" "];
    if (p.count != 2) { [ud synchronize]; return; }
    NSDateFormatter *f = [[NSDateFormatter alloc] init];
    f.dateFormat = @"yyyy-MM-dd"; f.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0]; f.locale = [[NSLocale alloc] initWithLocaleIdentifier:@"en_US_POSIX"];
    NSString *today = [f stringFromDate:[NSDate date]];
    long n = [p[1] integerValue];
    if ([p[0] isEqualToString:today] && n >= 1) {
        NSDate *yd = [NSDate dateWithTimeIntervalSinceNow:-86400.0];
        [ud setObject:[NSString stringWithFormat:@"%@ %ld", [f stringFromDate:yd], n - 1] forKey:@"smu_loginrewards"];
        [ud setDouble:[yd timeIntervalSince1970] forKey:@"smu_login_ts"];
        SMULog(@"бонус: награда за сегодня откатана на вчера (один раз), можно забрать кнопкой: день %ld", n);
    }
    [ud synchronize];
}

__attribute__((constructor))
static void SMULocalMockInit(void) {
    @autoreleasepool {
        SMULoadConfig();
        SMULog(@"СБОРКА мода: r123 ТЕСТ (2099: миссии symbiote 322+, карта и строки 2099) от " __DATE__ " " __TIME__);
        SMUDropGameDataCache();
        { // Диагностика r105: где у игры лежат файлы уровней/строк (levels_*, strings_*, *.lvc, MenuMap) — в бандле и в Documents.
            NSFileManager *fmx = [NSFileManager defaultManager]; NSInteger nl = 0, nshown = 0;
            for (NSString *root in @[[[NSBundle mainBundle] bundlePath], NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject ?: @""]) {
                if (!root.length) continue;
                NSDirectoryEnumerator *en = [fmx enumeratorAtPath:root]; NSString *rel;
                while ((rel = [en nextObject])) {
                    NSString *lc = rel.lowercaseString; BOOL lvc = [lc hasSuffix:@".lvc"];
                    if (lvc) { nl++; if (![lc containsString:@"menumap"]) continue; }
                    if (lvc || [lc.lastPathComponent hasPrefix:@"levels"] || [lc.lastPathComponent hasPrefix:@"strings"] || [lc containsString:@"spiderman_text"] || [lc hasSuffix:@".dat"] && ([lc containsString:@"level"] || [lc containsString:@"string"] || [lc containsString:@"local"])) {
                        if (nshown++ < 60) { NSDictionary *at = [fmx attributesOfItemAtPath:[root stringByAppendingPathComponent:rel] error:nil]; SMULog(@"файл игры: %@/%@ (%llu B)", [root hasSuffix:@"Documents"] ? @"Documents" : @"Bundle", rel, [at fileSize]); }
                    }
                }
            }
            SMULog(@"файлов .lvc в бандле/Documents: %ld", (long)nl);
        }
        SMUDropStubSaves();
        SMUResetTodayClaimOnce();
        SMUDumpState();
        if (!SMUServerStart()) {
            SMULog(@"server did not start; hooks NOT installed (requests go to the network as usual)");
            return;
        }
        [SMUProfile shared];  // создаёт/читает Documents/smu_profile.json
        SMUInstallHooks();
        SMULog(@"ready. bundle=%@", [[NSBundle mainBundle] bundleIdentifier]);
        [[NSNotificationCenter defaultCenter] addObserverForName:@"UIApplicationDidFinishLaunchingNotification"
                                                          object:nil queue:[NSOperationQueue mainQueue]
                                                      usingBlock:^(NSNotification *n) {
            // Запуск прямо через «Clear Cache» (приложение было закрыто).
            id launched = n.userInfo[@"UIApplicationLaunchOptionsShortcutItemKey"];
            if (SMUIsClearItem(launched)) { SMUClearCache(); return; }
            SMUSetupQuickAction();
        }];
    }
}
