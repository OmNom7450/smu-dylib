#import "SMUHooks.h"
#import "SMUCommon.h"
#import <objc/runtime.h>
#import <Security/Security.h>
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <string.h>
#include <execinfo.h>
#include <mach-o/dyld.h>

static NSString *const kSMUHandledKey = @"SMUHandled";

#pragma mark - Delegate внутренней сессии (доверие только к loopback)

@interface SMUInternalSessionDelegate : NSObject <NSURLSessionDelegate>
@end

@implementation SMUInternalSessionDelegate
- (void)URLSession:(NSURLSession *)session
    didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge
      completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential *))completionHandler {
    NSURLProtectionSpace *ps = challenge.protectionSpace;
    // Принимаем самоподписанный сертификат ТОЛЬКО от собственного локального сервера.
    // Любой другой хост проходит стандартную проверку системы.
    if ([ps.authenticationMethod isEqualToString:NSURLAuthenticationMethodServerTrust] &&
        ps.serverTrust && SMUHostIsLoopback(ps.host)) {
        completionHandler(NSURLSessionAuthChallengeUseCredential,
                          [NSURLCredential credentialForTrust:ps.serverTrust]);
        return;
    }
    completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
}
@end


// Режим «без внешней сети»: всё, что не наш сервер и не loopback (реклама, аналитика, соцсети), отвечает сразу ошибкой.
// Иначе при отсутствии/плохом интернете игра висит на DNS и таймаутах этих запросов. Вернуть реальную сеть можно
// ключом "allow_external_network": true в smu_mock.json.
static BOOL SMUHostIsLoopbackC(const char *h) { return h && (!strcmp(h, "127.0.0.1") || !strcmp(h, "localhost") || !strcmp(h, "::1")); }
static BOOL SMUBlockExternal(void) {
    static BOOL v; static dispatch_once_t once;
    dispatch_once(&once, ^{
        id c = SMUConfig()[@"allow_external_network"];
        v = !([c isKindOfClass:[NSNumber class]] && [c boolValue]);
    });
    return v;
}

#pragma mark - NSURLProtocol

@implementation SMUURLProtocol {
    NSURLSessionDataTask *_task;
}

+ (NSURLSession *)internalSession {
    static NSURLSession *s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.protocolClasses = @[];  // чтобы не зациклиться на самом себе
        cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
        cfg.timeoutIntervalForRequest = 60;
        cfg.connectionProxyDictionary = @{};  // без системного прокси: локальный сервер всегда напрямую
        s = [NSURLSession sessionWithConfiguration:cfg
                                          delegate:[SMUInternalSessionDelegate new]
                                     delegateQueue:nil];
    });
    return s;
}

+ (BOOL)canInitWithRequest:(NSURLRequest *)request {
    NSURL *u = request.URL;
    NSString *scheme = u.scheme.lowercaseString;
    if (![scheme isEqualToString:@"http"] && ![scheme isEqualToString:@"https"]) return NO;
    if ([NSURLProtocol propertyForKey:kSMUHandledKey inRequest:request]) return NO;
    if (SMUHttpPort() == 0) return NO;
    if (!SMUHostIsLoopback(u.host)) {
        SMULogOnce([NSString stringWithFormat:@"DIAG url-request: %@://%@%@", scheme, u.host, u.path ?: @""]);
    }
    if (SMUHostIsRedirected(u.host)) return YES;
    return SMUBlockExternal() && !SMUHostIsLoopback(u.host);
}

+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request { return request; }

- (void)startLoading {
    NSURL *orig = self.request.URL;
    if (!SMUHostIsRedirected(orig.host) && !SMUHostIsLoopback(orig.host)) {
        [self.client URLProtocol:self didFailWithError:[NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorNotConnectedToInternet userInfo:nil]];
        return;
    }
    NSURLComponents *c = [NSURLComponents componentsWithURL:orig resolvingAgainstBaseURL:NO];
    c.scheme = @"http";
    c.host = @"127.0.0.1";
    c.port = @(SMUHttpPort());

    NSMutableURLRequest *r = [self.request mutableCopy];
    r.URL = c.URL;
    if (!r.HTTPBody && self.request.HTTPBodyStream) {
        NSInputStream *in = self.request.HTTPBodyStream;
        NSMutableData *data = [NSMutableData data];
        uint8_t buf[8192];
        [in open];
        for (;;) {
            NSInteger n = [in read:buf maxLength:sizeof buf];
            if (n <= 0) break;
            [data appendBytes:buf length:(NSUInteger)n];
        }
        [in close];
        r.HTTPBodyStream = nil;
        r.HTTPBody = data;
    }
    if (orig.host) [r setValue:orig.host forHTTPHeaderField:@"Host"];
    [NSURLProtocol setProperty:@YES forKey:kSMUHandledKey inRequest:r];

    __weak typeof(self) weakSelf = self;
    _task = [[SMUURLProtocol internalSession] dataTaskWithRequest:r
                                                completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        SMUURLProtocol *me = weakSelf;
        if (!me) return;
        id<NSURLProtocolClient> client = me.client;
        if (err || ![resp isKindOfClass:[NSHTTPURLResponse class]]) {
            [client URLProtocol:me didFailWithError:err ?: [NSError errorWithDomain:NSURLErrorDomain
                                                                               code:NSURLErrorBadServerResponse
                                                                           userInfo:nil]];
            return;
        }
        NSHTTPURLResponse *h = (NSHTTPURLResponse *)resp;
        NSHTTPURLResponse *out = [[NSHTTPURLResponse alloc] initWithURL:orig
                                                             statusCode:h.statusCode
                                                            HTTPVersion:@"HTTP/1.1"
                                                           headerFields:h.allHeaderFields];
        [client URLProtocol:me didReceiveResponse:out cacheStoragePolicy:NSURLCacheStorageNotAllowed];
        if (data.length) [client URLProtocol:me didLoadData:data];
        [client URLProtocolDidFinishLoading:me];
    }];
    [_task resume];
}

- (void)stopLoading {
    [_task cancel];
    _task = nil;
}

@end

#pragma mark - Swizzling (NSURLSession / NSURLSessionConfiguration)

static void SMUPrependProtocol(NSURLSessionConfiguration *cfg) {
    NSArray *cur = cfg.protocolClasses;
    if ([cur containsObject:[SMUURLProtocol class]]) return;
    NSMutableArray *m = [NSMutableArray arrayWithObject:[SMUURLProtocol class]];
    if (cur) [m addObjectsFromArray:cur];
    cfg.protocolClasses = m;
}

static void SMUSwizzleConfigFactory(SEL sel) {
    Class meta = object_getClass([NSURLSessionConfiguration class]);
    Method m = class_getClassMethod([NSURLSessionConfiguration class], sel);
    if (!m) return;
    IMP orig = method_getImplementation(m);
    IMP neu = imp_implementationWithBlock(^NSURLSessionConfiguration *(id self_) {
        NSURLSessionConfiguration *c = ((NSURLSessionConfiguration * (*)(id, SEL))orig)(self_, sel);
        SMUPrependProtocol(c);
        return c;
    });
    class_replaceMethod(meta, sel, neu, method_getTypeEncoding(m));
}

static void SMUSwizzleSessionFactory(void) {
    SEL sel = @selector(sessionWithConfiguration:delegate:delegateQueue:);
    Class meta = object_getClass([NSURLSession class]);
    Method m = class_getClassMethod([NSURLSession class], sel);
    if (!m) return;
    IMP orig = method_getImplementation(m);
    IMP neu = imp_implementationWithBlock(^NSURLSession *(id self_, NSURLSessionConfiguration *cfg,
                                                           id<NSURLSessionDelegate> del, NSOperationQueue *q) {
        NSURLSessionConfiguration *copy = [cfg copy] ?: cfg;
        if (copy.identifier == nil) SMUPrependProtocol(copy);  // background-сессии кастомные протоколы не поддерживают
        return ((NSURLSession * (*)(id, SEL, NSURLSessionConfiguration *, id, NSOperationQueue *))orig)(
            self_, sel, copy, del, q);
    });
    class_replaceMethod(meta, sel, neu, method_getTypeEncoding(m));
}

#pragma mark - dyld interpose (getaddrinfo / gethostbyname / connect)

#define SMU_INTERPOSE(replacement, replacee)                                                      \
    __attribute__((used)) static struct { const void *rep; const void *old; }                     \
        _smu_interpose_##replacee __attribute__((section("__DATA,__interpose"))) = {              \
            (const void *)(unsigned long)&replacement, (const void *)(unsigned long)&replacee }

static int smu_getaddrinfo(const char *node, const char *service,
                           const struct addrinfo *hints, struct addrinfo **res) {
    if (node) {
        SMULogOnce([NSString stringWithFormat:@"DIAG getaddrinfo: %s service=%s", node, service ?: "-"]);
        // Диагностика: кто в игре запрашивает странный хост "https". Пишем адреса вызывающих функций
        // относительно основного образа (по ним я найду функцию в бинарнике).
        if (strcmp(node, "https") == 0) {
            void *bt[12];
            int n = backtrace(bt, 12);
            intptr_t slide = _dyld_get_image_vmaddr_slide(0);
            NSMutableString *m = [NSMutableString stringWithString:@"DIAG caller-of-https:"];
            for (int i = 1; i < n; i++) [m appendFormat:@" %#lx", (unsigned long)((intptr_t)bt[i] - slide)];
            SMULogOnce(m);
        }
    }
    // Игра (встроенный curl) зачем-то запрашивает хост "https" — видимо, разбирает адрес не так, как ожидается.
    // Отправляем и его на наш сервер: тогда в логе будет видно, КАКОЙ путь она запрашивает у этого "хоста".
    if (node && SMUHttpPort() && (SMUHostIsRedirectedC(node) || strcmp(node, "https") == 0)) {
        return getaddrinfo("127.0.0.1", service, hints, res);
    }
    if (node && SMUBlockExternal() && !SMUHostIsLoopbackC(node)) return EAI_NONAME;
    return getaddrinfo(node, service, hints, res);
}

static struct hostent *smu_gethostbyname(const char *name) {
    if (name) {
        SMULogOnce([NSString stringWithFormat:@"DIAG gethostbyname: %s", name]);
    }
    if (name && SMUHttpPort() && SMUHostIsRedirectedC(name)) {
        return gethostbyname("127.0.0.1");
    }
    if (name && SMUBlockExternal() && !SMUHostIsLoopbackC(name)) { h_errno = HOST_NOT_FOUND; return NULL; }
    return gethostbyname(name);
}

// После подмены DNS клиент подключается к 127.0.0.1:80 / :443 — переводим на порты нашего сервера.
static int smu_connect(int s, const struct sockaddr *addr, socklen_t len) {
    if (addr && (addr->sa_family == AF_INET || addr->sa_family == AF_INET6)) {
        char ip[INET6_ADDRSTRLEN] = "?";
        int port = 0;
        if (addr->sa_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
            const struct sockaddr_in *a4 = (const struct sockaddr_in *)addr;
            inet_ntop(AF_INET, &a4->sin_addr, ip, sizeof ip);
            port = ntohs(a4->sin_port);
        } else if (addr->sa_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
            const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)addr;
            inet_ntop(AF_INET6, &a6->sin6_addr, ip, sizeof ip);
            port = ntohs(a6->sin6_port);
        }
        SMULogOnce([NSString stringWithFormat:@"DIAG connect: %s:%d", ip, port]);
    }
    if (addr && addr->sa_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
        struct sockaddr_in in;
        memcpy(&in, addr, sizeof in);
        if (in.sin_addr.s_addr == htonl(INADDR_LOOPBACK)) {
            uint16_t p = ntohs(in.sin_port);
            uint16_t np = 0;
            if (p == 80 && SMUHttpPort()) np = SMUHttpPort();
            else if (p == 443 && SMUTlsPort()) np = SMUTlsPort();
            if (np) {
                in.sin_port = htons(np);
                return connect(s, (const struct sockaddr *)&in, sizeof in);
            }
        }
    }
    if (addr && SMUBlockExternal() && ((addr->sa_family == AF_INET && ((const struct sockaddr_in *)addr)->sin_addr.s_addr != htonl(INADDR_LOOPBACK)) ||
                                         (addr->sa_family == AF_INET6 && !IN6_IS_ADDR_LOOPBACK(&((const struct sockaddr_in6 *)addr)->sin6_addr)))) {
        errno = ENETUNREACH; return -1;
    }
    return connect(s, addr, len);
}

SMU_INTERPOSE(smu_getaddrinfo, getaddrinfo);
SMU_INTERPOSE(smu_gethostbyname, gethostbyname);
SMU_INTERPOSE(smu_connect, connect);

#pragma mark - Entry

void SMUInstallHooks(void) {
    [NSURLProtocol registerClass:[SMUURLProtocol class]];  // NSURLConnection + sharedSession
    SMUSwizzleConfigFactory(@selector(defaultSessionConfiguration));
    SMUSwizzleConfigFactory(@selector(ephemeralSessionConfiguration));
    SMUSwizzleSessionFactory();
    SMULog(@"hooks installed");
}
