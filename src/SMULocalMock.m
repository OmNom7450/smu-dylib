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

static NSString *const kSMUToggleType = @"smu.togglenew";
static NSString *SMUToggleFlagPath(void) {
    NSArray *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    return dirs.count ? [dirs[0] stringByAppendingPathComponent:@"smu_enable_add_new.txt"] : nil;
}
static BOOL SMUToggleIsOn(void) { NSString *p = SMUToggleFlagPath(); return p && [[NSFileManager defaultManager] fileExistsAtPath:p]; }
static void SMUToggleFlip(void) {
    NSString *p = SMUToggleFlagPath(); if (!p) return;
    if (SMUToggleIsOn()) [[NSFileManager defaultManager] removeItemAtPath:p error:nil];
    else [@"1" writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil];
}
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

static BOOL SMUIsToggleItem(id item) {
    if (!item) return NO;
    NSString *t = ((id (*)(id, SEL))objc_msgSend)(item, sel_registerName("type"));
    return [t isEqualToString:kSMUToggleType];
}

static BOOL SMUIsClearItem(id item) {
    if (!item) return NO;
    NSString *t = ((id (*)(id, SEL))objc_msgSend)(item, sel_registerName("type"));
    return [t isEqualToString:kSMUClearType];
}

static IMP gOrigPerform;
static void SMUPerformAction(id self, SEL _cmd, id app, id item, void (^done)(BOOL)) {
    if (SMUIsClearItem(item)) { SMUClearCache(); if (done) done(YES); return; }
    if (SMUIsToggleItem(item)) { SMUToggleFlip(); SMUSetupQuickAction(); if (done) done(YES); return; }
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
    id icon2 = ((id (*)(Class, SEL, NSInteger))objc_msgSend)(iconC, sel_registerName("iconWithType:"), SMUToggleIsOn() ? 5 /* Confirmation */ : 0 /* Compose */);
    id item2 = ((id (*)(id, SEL, NSString *, NSString *, id, id, id))objc_msgSend)(
        [itemC alloc], sel_registerName("initWithType:localizedTitle:localizedSubtitle:icon:userInfo:"),
        kSMUToggleType, SMUToggleIsOn() ? @"Новые пауки: ВКЛ" : @"Новые пауки: ВЫКЛ", @"нажми, чтобы переключить", icon2, nil);
    ((void (*)(id, SEL, NSArray *))objc_msgSend)(app, sel_registerName("setShortcutItems:"), @[item, item2]);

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

__attribute__((constructor))
static void SMULocalMockInit(void) {
    @autoreleasepool {
        SMULoadConfig();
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
            if (SMUIsToggleItem(launched)) SMUToggleFlip();
            SMUSetupQuickAction();
        }];
    }
}
