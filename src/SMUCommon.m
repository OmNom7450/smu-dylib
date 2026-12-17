#import "SMUCommon.h"

static NSDictionary *gCfg;
static NSArray<NSString *> *gHosts;
static uint16_t gHttpPort;
static uint16_t gTlsPort;
static dispatch_queue_t gLogQueue;

NSString *SMUResourcePath(NSString *fileName) {
    NSBundle *b = [NSBundle mainBundle];
    NSString *name = fileName.stringByDeletingPathExtension;
    NSString *ext = fileName.pathExtension;
    if ([fileName isEqualToString:@"events.json"]) {
        // events.json ищем ТОЛЬКО в smu_server: одноимённый файл в data_final — зашифрованный файл самой игры, его не трогаем.
        NSString *q = [b pathForResource:name ofType:ext inDirectory:@"smu_server"];
        if (!q) {
            NSArray *dd = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
            NSString *c = dd.count ? [[dd.firstObject stringByAppendingPathComponent:@"smu_server"] stringByAppendingPathComponent:fileName] : nil;
            if (c && [[NSFileManager defaultManager] fileExistsAtPath:c]) q = c;
        }
        static BOOL logged = NO; if (!logged) { logged = YES; SMULog(@"events.json: %@", q ?: @"НЕ НАЙДЕН в smu_server"); }
        return q;
    }
    if ([fileName isEqualToString:@"special_missions.json"] || [fileName hasPrefix:@"levels_"] || [fileName hasPrefix:@"strings_"]) {
        // Файлы особой акции (special_missions.json, levels_*.dat, strings_*.dat): сначала smu_server, при отсутствии — прежний порядок поиска.
        NSString *q = [b pathForResource:name ofType:ext inDirectory:@"smu_server"];
        if (!q) {
            NSArray *dd = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
            NSString *c = dd.count ? [[dd.firstObject stringByAppendingPathComponent:@"smu_server"] stringByAppendingPathComponent:fileName] : nil;
            if (c && [[NSFileManager defaultManager] fileExistsAtPath:c]) q = c;
        }
        if (q) { SMULogOnce([@"smu_server: " stringByAppendingString:fileName]); return q; }
    }
    // Основная папка ресурсов — data_final (затем корень, затем старая smu_server — для совместимости).
    NSString *p = [b pathForResource:name ofType:ext inDirectory:@"data_final"];
    if (!p) p = [b pathForResource:name ofType:ext];
    if (!p) p = [b pathForResource:name ofType:ext inDirectory:@"smu_server"];
    if (!p) {
        NSArray *dd = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        NSFileManager *fm = [NSFileManager defaultManager];
        for (NSString *sub in @[@"data_final", @"smu_server"]) {
            NSString *c = [[dd.firstObject stringByAppendingPathComponent:sub] stringByAppendingPathComponent:fileName];
            if (dd.count && [fm fileExistsAtPath:c]) { p = c; break; }
        }
    }
    return p;
}

void SMULog(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[SMULocalMock] %@", msg);

    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gLogQueue = dispatch_queue_create("smu.log", DISPATCH_QUEUE_SERIAL);
    });
    dispatch_async(gLogQueue, ^{
        @autoreleasepool {
            NSArray *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
            if (dirs.count == 0) return;
            NSString *path = [dirs[0] stringByAppendingPathComponent:@"smu_mock.log"];
            NSFileManager *fm = [NSFileManager defaultManager];
            NSDictionary *attr = [fm attributesOfItemAtPath:path error:nil];
            static BOOL fresh = NO;   // новый запуск игры — новый лог (иначе начало запуска стирается при переполнении)
            if (!fresh) { fresh = YES; [fm removeItemAtPath:path error:nil]; attr = nil; }
            if ([attr fileSize] > 12 * 1024 * 1024) [fm removeItemAtPath:path error:nil];
            if (![fm fileExistsAtPath:path]) [fm createFileAtPath:path contents:nil attributes:nil];
            NSFileHandle *h = [NSFileHandle fileHandleForWritingAtPath:path];
            if (!h) return;
            [h seekToEndOfFile];
            NSString *line = [NSString stringWithFormat:@"%@ %@\n", [NSDate date], msg];
            [h writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
            [h closeFile];
        }
    });
}

void SMULogFlush(void) {
    if (gLogQueue) dispatch_sync(gLogQueue, ^{});
}

void SMULogOnce(NSString *key) {
    static NSMutableSet *seen;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ seen = [NSMutableSet set]; });
    BOOL isNew = NO;
    @synchronized (seen) {
        if (seen.count < 2000 && ![seen containsObject:key]) {
            [seen addObject:key];
            isNew = YES;
        }
    }
    if (isNew) SMULog(@"%@", key);
}

void SMULoadConfig(void) {
    NSDictionary *d = nil;
    NSString *p = SMUResourcePath(@"smu_mock.json");
    if (p) {
        NSData *x = [NSData dataWithContentsOfFile:p];
        if (x) {
            id o = [NSJSONSerialization JSONObjectWithData:x options:0 error:nil];
            if ([o isKindOfClass:[NSDictionary class]]) d = o;
        }
    }
    gCfg = d ?: @{};

    NSMutableArray *hosts = [NSMutableArray arrayWithObject:@"gameloft.com"];
    id extra = gCfg[@"hosts"];
    if ([extra isKindOfClass:[NSArray class]]) {
        for (id h in extra) {
            if ([h isKindOfClass:[NSString class]] && [(NSString *)h length]) {
                [hosts addObject:[(NSString *)h lowercaseString]];
            }
        }
    }
    gHosts = hosts;
}

NSDictionary *SMUConfig(void) { return gCfg ?: @{}; }

uint16_t SMUHttpPort(void) { return gHttpPort; }
uint16_t SMUTlsPort(void) { return gTlsPort; }
void SMUSetPorts(uint16_t http, uint16_t tls) { gHttpPort = http; gTlsPort = tls; }

BOOL SMUHostIsRedirected(NSString *host) {
    if (host.length == 0) return NO;
    NSString *h = host.lowercaseString;
    for (NSString *s in gHosts) {
        if ([h isEqualToString:s] || [h hasSuffix:[@"." stringByAppendingString:s]]) return YES;
    }
    return NO;
}

BOOL SMUHostIsRedirectedC(const char *host) {
    if (!host || !*host) return NO;
    return SMUHostIsRedirected([NSString stringWithUTF8String:host]);
}

BOOL SMUHostIsLoopback(NSString *host) {
    NSString *h = host.lowercaseString;
    return [h isEqualToString:@"127.0.0.1"] || [h isEqualToString:@"localhost"] || [h isEqualToString:@"::1"];
}
