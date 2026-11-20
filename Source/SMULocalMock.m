// SMULocalMock.m
// Offline local mock for the closed Gameloft backend of Spider-Man Unlimited (personal preservation use).
//
//  1. Starts a loopback HTTP server (127.0.0.1:8080) that serves the archived .json/.dat files.
//  2. Redirects traffic aimed at *.gameloft.com to that server:
//       - NSURLProtocol (NSURLConnection / NSURLSession.sharedSession / registered sessions)
//       - method swizzling of +[NSURLSession sessionWithConfiguration:...] so custom sessions are covered
//       - getaddrinfo / gethostbyname / connect rebinding for native (C/C++) networking code
//  3. Accepts the self-served loopback endpoint in NSURLSession auth challenges (loopback hosts ONLY).
//
// No jailbreak, no Substrate: loaded via __attribute__((constructor)) when the dylib is injected.

#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <objc/runtime.h>

#include <arpa/inet.h>
#include <dlfcn.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdarg.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#import "SMULocalMock.h"
#include "SMUHTTPServer.h"
#include "SMURebind.h"

#pragma mark - Logging / shared helpers

static uint16_t g_activePort;

uint16_t SMUActivePort(void) { return g_activePort; }

BOOL SMUIsGameloftHost(const char *host) {
    if (!host || !*host) return NO;
    char h[256];
    size_t n = strlen(host);
    if (n >= sizeof h) return NO;
    for (size_t i = 0; i < n; i++) h[i] = (char)((host[i] >= 'A' && host[i] <= 'Z') ? host[i] + 32 : host[i]);
    h[n] = 0;
    if (n > 0 && h[n - 1] == '.') h[--n] = 0;
    static const char kDomain[] = "gameloft.com";
    const size_t dl = sizeof kDomain - 1;
    if (n == dl) return strcmp(h, kDomain) == 0;
    return n > dl && h[n - dl - 1] == '.' && strcmp(h + n - dl, kDomain) == 0;
}

static BOOL SMUIsLoopbackHost(NSString *host) {
    return [host isEqualToString:@"127.0.0.1"] || [host isEqualToString:@"localhost"] || [host isEqualToString:@"::1"];
}

static pthread_mutex_t g_logLock = PTHREAD_MUTEX_INITIALIZER;
static FILE *g_logFile;

static NSString *SMUDocumentsDir(void) {
    NSArray *p = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    return p.firstObject ?: NSTemporaryDirectory();
}

void SMULog(const char *fmt, ...) {
    char line[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    NSLog(@"[SMULocalMock] %s", line);

    pthread_mutex_lock(&g_logLock);
    if (!g_logFile) {
        NSString *path = [SMUDocumentsDir() stringByAppendingPathComponent:@"SMULocalMock.log"];
        struct stat st;
        const char *mode = (stat(path.fileSystemRepresentation, &st) == 0 && st.st_size > 1024 * 1024) ? "w" : "a";
        g_logFile = fopen(path.fileSystemRepresentation, mode);
    }
    if (g_logFile) {
        time_t t = time(NULL);
        char ts[32];
        strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", localtime(&t));
        fprintf(g_logFile, "%s %s\n", ts, line);
        fflush(g_logFile);
    }
    pthread_mutex_unlock(&g_logLock);
}

static void SMUServerLog(const char *line) { SMULog("%s", line); }

#pragma mark - Local server + routes

// The archived files. Route keys are the file stems, so requests such as /start, /start.json or
// /whatever/events.php?x=1 all resolve. Edit/extend via smu_routes.json (see README).
static const struct { const char *file; const char *type; } kFiles[] = {
    {"start.json",             "application/json"},
    {"special_missions.json",  "application/json"},
    {"shop_catalog.json",      "application/json"},
    {"events.json",            "application/json"},
    {"levels_2099_1.dat",      "application/octet-stream"},
    {"levels_2099_2.dat",      "application/octet-stream"},
    {"levels_2099_3.dat",      "application/octet-stream"},
    {"levels_symbiote.dat",    "application/octet-stream"},
    {"strings_2099.dat",       "application/octet-stream"},
    {"strings_symbiote.dat",   "application/octet-stream"},
};

// Looks in: <app>/, <app>/smu_server/, Documents/, Documents/smu_server/
static NSString *SMUFindResource(NSString *name) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *res = [[NSBundle mainBundle] resourcePath];
    NSString *docs = SMUDocumentsDir();
    NSArray<NSString *> *dirs = @[res ?: @"", [res stringByAppendingPathComponent:@"smu_server"],
                                  docs, [docs stringByAppendingPathComponent:@"smu_server"]];
    NSString *viaBundle = [[NSBundle mainBundle] pathForResource:name.stringByDeletingPathExtension
                                                          ofType:name.pathExtension];
    if (viaBundle) return viaBundle;
    for (NSString *d in dirs) {
        NSString *p = [d stringByAppendingPathComponent:name];
        BOOL isDir = NO;
        if ([fm fileExistsAtPath:p isDirectory:&isDir] && !isDir) return p;
    }
    return nil;
}

static NSString *SMUContentTypeForName(NSString *name) {
    NSString *ext = name.pathExtension.lowercaseString;
    if ([ext isEqualToString:@"json"]) return @"application/json";
    if ([ext isEqualToString:@"txt"] || [ext isEqualToString:@"php"]) return @"text/plain";
    if ([ext isEqualToString:@"xml"]) return @"application/xml";
    return @"application/octet-stream";
}

// Optional smu_routes.json:
// { "aliases": { "some/real/path.php": "start.json" },
//   "inline":  { "GenericXPlayer_v1": { "contentType": "application/json", "body": "{...}" } } }
static void SMULoadRouteOverrides(void) {
    NSString *path = SMUFindResource(@"smu_routes.json");
    if (!path) return;
    NSData *data = [NSData dataWithContentsOfFile:path];
    id root = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    if (![root isKindOfClass:[NSDictionary class]]) { SMULog("smu_routes.json is not a JSON object, ignored"); return; }

    NSDictionary *aliases = root[@"aliases"];
    if ([aliases isKindOfClass:[NSDictionary class]]) {
        [aliases enumerateKeysAndObjectsUsingBlock:^(id key, id val, BOOL *stop) {
            if (![key isKindOfClass:[NSString class]] || ![val isKindOfClass:[NSString class]]) return;
            NSString *file = SMUFindResource(val);
            if (!file) { SMULog("alias %s -> %s: file not found", [key UTF8String], [val UTF8String]); return; }
            smu_http_add_file_route([key UTF8String], file.fileSystemRepresentation,
                                    SMUContentTypeForName(val).UTF8String);
            SMULog("alias %s -> %s", [key UTF8String], [val UTF8String]);
        }];
    }
    NSDictionary *inl = root[@"inline"];
    if ([inl isKindOfClass:[NSDictionary class]]) {
        [inl enumerateKeysAndObjectsUsingBlock:^(id key, id val, BOOL *stop) {
            if (![key isKindOfClass:[NSString class]] || ![val isKindOfClass:[NSDictionary class]]) return;
            NSString *body = val[@"body"];
            if (![body isKindOfClass:[NSString class]]) return;
            NSString *ct = [val[@"contentType"] isKindOfClass:[NSString class]] ? val[@"contentType"] : @"application/json";
            smu_http_add_inline_route([key UTF8String], body.UTF8String, ct.UTF8String);
            SMULog("inline route %s", [key UTF8String]);
        }];
    }
}

static void SMUStartServer(void) {
    int found = 0;
    for (size_t i = 0; i < sizeof kFiles / sizeof kFiles[0]; i++) {
        NSString *name = @(kFiles[i].file);
        NSString *path = SMUFindResource(name);
        if (!path) { SMULog("MISSING resource: %s (copy it into SpiderMan.app)", kFiles[i].file); continue; }
        smu_http_add_file_route(name.stringByDeletingPathExtension.UTF8String, path.fileSystemRepresentation, kFiles[i].type);
        found++;
    }
    SMULog("%d/%zu resource files located", found, sizeof kFiles / sizeof kFiles[0]);
    SMULoadRouteOverrides();

    for (int i = 0; i < SMU_PORT_ATTEMPTS; i++) {
        uint16_t port = (uint16_t)(SMU_DEFAULT_PORT + i);
        if (smu_http_start(port, SMUServerLog) == 0) { g_activePort = port; return; }
    }
    SMULog("FAILED to bind any port in %d..%d", SMU_DEFAULT_PORT, SMU_DEFAULT_PORT + SMU_PORT_ATTEMPTS - 1);
}

#pragma mark - NSURLProtocol redirect

static NSString *const kSMUHandledKey = @"SMURedirectHandled";
static NSString *const kSMUInternalHeader = @"X-SMU-Internal";

@interface SMURedirectProtocol : NSURLProtocol <NSURLSessionDataDelegate>
@property (nonatomic, strong) NSURLSession *session;
@property (nonatomic, strong) NSURLSessionDataTask *task;
@end

@implementation SMURedirectProtocol

+ (BOOL)canInitWithRequest:(NSURLRequest *)request {
    NSURL *url = request.URL;
    NSString *scheme = url.scheme.lowercaseString;
    if (![scheme isEqualToString:@"http"] && ![scheme isEqualToString:@"https"]) return NO;
    if ([NSURLProtocol propertyForKey:kSMUHandledKey inRequest:request]) return NO;
    if (g_activePort == 0) return NO;
    return SMUIsGameloftHost(url.host.UTF8String);
}

+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request { return request; }

- (void)startLoading {
    NSURLComponents *c = [NSURLComponents componentsWithURL:self.request.URL resolvingAgainstBaseURL:NO];
    c.scheme = @"http";
    c.user = nil;
    c.password = nil;
    c.host = @SMU_LOOPBACK_HOST;
    c.port = @(g_activePort);
    NSURL *target = c.URL;
    if (!target) {
        [self.client URLProtocol:self didFailWithError:[NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorBadURL userInfo:nil]];
        return;
    }

    NSMutableURLRequest *req = [self.request mutableCopy];
    req.URL = target;
    if (req.HTTPBodyStream) {
        NSMutableData *body = [NSMutableData data];
        NSInputStream *in = req.HTTPBodyStream;
        [in open];
        uint8_t buf[8192];
        NSInteger n;
        while ((n = [in read:buf maxLength:sizeof buf]) > 0) [body appendBytes:buf length:(NSUInteger)n];
        [in close];
        req.HTTPBodyStream = nil;
        req.HTTPBody = body;
    }
    [NSURLProtocol setProperty:@YES forKey:kSMUHandledKey inRequest:req];
    SMULog("redirect %s %s -> %s", req.HTTPMethod.UTF8String, self.request.URL.absoluteString.UTF8String, target.absoluteString.UTF8String);

    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.protocolClasses = @[];                      // never re-enter this protocol
    cfg.HTTPAdditionalHeaders = @{kSMUInternalHeader: @"1"};
    cfg.timeoutIntervalForRequest = 30;
    cfg.connectionProxyDictionary = @{};            // loopback must never go through a system proxy
    self.session = [NSURLSession sessionWithConfiguration:cfg delegate:self delegateQueue:nil];
    self.task = [self.session dataTaskWithRequest:req];
    [self.task resume];
}

- (void)stopLoading {
    [self.task cancel];
    [self.session invalidateAndCancel];
    self.task = nil;
    self.session = nil;
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)task
    didReceiveResponse:(NSURLResponse *)response
     completionHandler:(void (^)(NSURLSessionResponseDisposition))done {
    NSURLResponse *out = response;
    if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
        NSHTTPURLResponse *h = (NSHTTPURLResponse *)response;
        NSHTTPURLResponse *mapped = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL
                                                                statusCode:h.statusCode
                                                               HTTPVersion:@"HTTP/1.1"
                                                              headerFields:h.allHeaderFields];
        if (mapped) out = mapped;
    }
    [self.client URLProtocol:self didReceiveResponse:out cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    done(NSURLSessionResponseAllow);
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)task didReceiveData:(NSData *)data {
    [self.client URLProtocol:self didLoadData:data];
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
    if (error) {
        if (error.code == NSURLErrorCancelled) return;
        [self.client URLProtocol:self didFailWithError:error];
    } else {
        [self.client URLProtocolDidFinishLoading:self];
    }
}

// Redirects from our own server are not expected; do not follow them blindly.
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task
    willPerformHTTPRedirection:(NSHTTPURLResponse *)response newRequest:(NSURLRequest *)request
             completionHandler:(void (^)(NSURLRequest *))done {
    done(request);
}

@end

#pragma mark - NSURLSession swizzling + loopback trust

static NSMutableSet<NSValue *> *g_patchedDelegates;

// Adds/wraps -URLSession:didReceiveChallenge:completionHandler: so that a server-trust challenge
// for a loopback host (127.0.0.1 / localhost / ::1) is accepted. Everything else is untouched.
static void SMUPatchDelegate(id delegate) {
    if (!delegate) return;
    Class cls = object_getClass(delegate);
    const char *image = class_getImageName(cls);
    if (!image || !strstr(image, ".app/")) return;      // only classes shipped with the app

    @synchronized ([NSURLSession class]) {
        if (!g_patchedDelegates) g_patchedDelegates = [NSMutableSet set];
        NSValue *key = [NSValue valueWithPointer:(__bridge const void *)cls];
        if ([g_patchedDelegates containsObject:key]) return;
        [g_patchedDelegates addObject:key];
    }

    SEL sel = @selector(URLSession:didReceiveChallenge:completionHandler:);
    Method m = class_getInstanceMethod(cls, sel);
    IMP orig = m ? method_getImplementation(m) : NULL;
    const char *types = m ? method_getTypeEncoding(m) : "v@:@@@?";

    IMP repl = imp_implementationWithBlock(^(id self_, NSURLSession *s, NSURLAuthenticationChallenge *ch,
                                             void (^done)(NSURLSessionAuthChallengeDisposition, NSURLCredential *)) {
        NSURLProtectionSpace *ps = ch.protectionSpace;
        if ([ps.authenticationMethod isEqualToString:NSURLAuthenticationMethodServerTrust] &&
            ps.serverTrust && SMUIsLoopbackHost(ps.host)) {
            SecTrustRef trust = ps.serverTrust;
            SecTrustEvaluateWithError(trust, NULL);
            CFDataRef exceptions = SecTrustCopyExceptions(trust);
            if (exceptions) { SecTrustSetExceptions(trust, exceptions); CFRelease(exceptions); }
            done(NSURLSessionAuthChallengeUseCredential, [NSURLCredential credentialForTrust:trust]);
            return;
        }
        if (orig) ((void (*)(id, SEL, id, id, id))orig)(self_, sel, s, ch, done);
        else done(NSURLSessionAuthChallengePerformDefaultHandling, nil);
    });
    class_replaceMethod(cls, sel, repl, types);
}

static NSURLSessionConfiguration *SMUPatchedConfig(NSURLSessionConfiguration *c) {
    if (!c || c.HTTPAdditionalHeaders[kSMUInternalHeader]) return c;
    if (c.protocolClasses.firstObject == [SMURedirectProtocol class]) return c;
    NSURLSessionConfiguration *copy = [c copy];
    NSMutableArray *classes = [NSMutableArray arrayWithObject:[SMURedirectProtocol class]];
    for (Class k in c.protocolClasses) if (k != [SMURedirectProtocol class]) [classes addObject:k];
    copy.protocolClasses = classes;
    return copy;
}

static void SMUSwizzleSessionFactory(void) {
    Class cls = [NSURLSession class];

    SEL s3 = @selector(sessionWithConfiguration:delegate:delegateQueue:);
    Method m3 = class_getClassMethod(cls, s3);
    if (m3) {
        IMP orig3 = method_getImplementation(m3);
        method_setImplementation(m3, imp_implementationWithBlock(^id(id self_, NSURLSessionConfiguration *c, id d, NSOperationQueue *q) {
            SMUPatchDelegate(d);
            return ((id (*)(id, SEL, id, id, id))orig3)(self_, s3, SMUPatchedConfig(c), d, q);
        }));
    }

    SEL s1 = @selector(sessionWithConfiguration:);
    Method m1 = class_getClassMethod(cls, s1);
    if (m1) {
        IMP orig1 = method_getImplementation(m1);
        method_setImplementation(m1, imp_implementationWithBlock(^id(id self_, NSURLSessionConfiguration *c) {
            return ((id (*)(id, SEL, id))orig1)(self_, s1, SMUPatchedConfig(c));
        }));
    }
}

#pragma mark - Socket-level redirection (native networking)

static int (*orig_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static struct hostent *(*orig_gethostbyname)(const char *);
static int (*orig_connect)(int, const struct sockaddr *, socklen_t);

static int smu_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    if (node && g_activePort && SMUIsGameloftHost(node)) {
        char port[8];
        snprintf(port, sizeof port, "%u", g_activePort);
        struct addrinfo h;
        memset(&h, 0, sizeof h);
        if (hints) h = *hints;
        h.ai_family = AF_INET;                      // the mock server is IPv4 loopback only
        h.ai_flags &= ~(AI_ADDRCONFIG | AI_V4MAPPED);
        if (h.ai_socktype == 0) h.ai_socktype = SOCK_STREAM;
        SMULog("getaddrinfo %s:%s -> 127.0.0.1:%s", node, service ? service : "-", port);
        return orig_getaddrinfo(SMU_LOOPBACK_HOST, port, &h, res);
    }
    return orig_getaddrinfo(node, service, hints, res);
}

static struct hostent *smu_gethostbyname(const char *name) {
    if (name && g_activePort && SMUIsGameloftHost(name)) {
        SMULog("gethostbyname %s -> 127.0.0.1", name);
        return orig_gethostbyname(SMU_LOOPBACK_HOST);
    }
    return orig_gethostbyname(name);
}

// A client that resolved us to 127.0.0.1 but still dials :80 / :443 is sent to the mock port.
static int smu_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    if (addr && g_activePort && addr->sa_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
        uint16_t port = ntohs(in->sin_port);
        if (in->sin_addr.s_addr == htonl(INADDR_LOOPBACK) && (port == 80 || port == 443)) {
            struct sockaddr_in fixed = *in;
            fixed.sin_port = htons(g_activePort);
            SMULog("connect 127.0.0.1:%u -> :%u", port, g_activePort);
            return orig_connect(fd, (const struct sockaddr *)&fixed, sizeof fixed);
        }
    }
    return orig_connect(fd, addr, len);
}

static void SMUInstallSocketHooks(void) {
    orig_getaddrinfo   = dlsym(RTLD_DEFAULT, "getaddrinfo");
    orig_gethostbyname = dlsym(RTLD_DEFAULT, "gethostbyname");
    orig_connect       = dlsym(RTLD_DEFAULT, "connect");
    if (!orig_getaddrinfo || !orig_gethostbyname || !orig_connect) {
        SMULog("dlsym failed for a networking symbol; socket hooks disabled");
        return;
    }
    struct smu_rebinding list[] = {
        {"getaddrinfo",   (void *)smu_getaddrinfo},
        {"gethostbyname", (void *)smu_gethostbyname},
        {"connect",       (void *)smu_connect},
    };
    smu_rebind_symbols(list, (int)(sizeof list / sizeof list[0]));
}

#pragma mark - Entry point

__attribute__((constructor))
static void SMUBoot(void) {
    @autoreleasepool {
        SMULog("loading (pid %d)", getpid());
        SMUStartServer();
        if (!g_activePort) return;                  // server failed: leave the app untouched
        [NSURLProtocol registerClass:[SMURedirectProtocol class]];
        SMUSwizzleSessionFactory();
        SMUInstallSocketHooks();
        SMULog("ready on http://%s:%u", SMU_LOOPBACK_HOST, g_activePort);
    }
}
