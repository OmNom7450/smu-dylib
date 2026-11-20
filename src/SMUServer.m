#import "SMUServer.h"
#import "SMUCommon.h"
#import "SMURouter.h"
#import <Security/Security.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"  // SecureTransport (iOS 13+ deprecated, but works)

#define SMU_MAX_HEADER   (64 * 1024)
#define SMU_MAX_BODY     (4 * 1024 * 1024)
#define SMU_SEND_CHUNK   (64 * 1024)

typedef struct {
    int fd;
    SSLContextRef ssl;
} SMUConn;

static SecIdentityRef gIdentity;

#pragma mark - Low-level I/O (plain / TLS)

static OSStatus SMUSSLRead(SSLConnectionRef c, void *data, size_t *len) {
    int fd = (int)(intptr_t)c;
    size_t want = *len, got = 0;
    while (got < want) {
        ssize_t n = read(fd, (char *)data + got, want - got);
        if (n > 0) { got += (size_t)n; continue; }
        *len = got;
        if (n == 0) return errSSLClosedGraceful;
        if (errno == EINTR) { continue; }
        return errSSLClosedAbort;
    }
    return noErr;
}

static OSStatus SMUSSLWrite(SSLConnectionRef c, const void *data, size_t *len) {
    int fd = (int)(intptr_t)c;
    size_t want = *len, sent = 0;
    while (sent < want) {
        ssize_t n = write(fd, (const char *)data + sent, want - sent);
        if (n > 0) { sent += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        *len = sent;
        return errSSLClosedAbort;
    }
    return noErr;
}

static ssize_t SMUConnRead(SMUConn *c, void *buf, size_t len) {
    if (c->ssl) {
        size_t processed = 0;
        OSStatus st = SSLRead(c->ssl, buf, len, &processed);
        if (processed > 0) return (ssize_t)processed;
        (void)st;
        return st == errSSLClosedGraceful ? 0 : -1;
    }
    ssize_t n;
    do { n = read(c->fd, buf, len); } while (n < 0 && errno == EINTR);
    return n;
}

static BOOL SMUConnWriteAll(SMUConn *c, const void *buf, size_t len) {
    if (c->ssl) {
        size_t off = 0;
        while (off < len) {
            size_t processed = 0;
            OSStatus st = SSLWrite(c->ssl, (const char *)buf + off, len - off, &processed);
            off += processed;
            if (st != noErr && processed == 0) return NO;
        }
        return YES;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(c->fd, (const char *)buf + off, len - off);
        if (n > 0) { off += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        return NO;
    }
    return YES;
}

#pragma mark - HTTP

static NSString *SMUReason(NSInteger s) {
    switch (s) {
        case 200: return @"OK";
        case 206: return @"Partial Content";
        case 400: return @"Bad Request";
        case 404: return @"Not Found";
        case 405: return @"Method Not Allowed";
        case 411: return @"Length Required";
        case 413: return @"Payload Too Large";
        case 416: return @"Range Not Satisfiable";
        default:  return @"Internal Server Error";
    }
}

static BOOL SMURespond(SMUConn *c, NSInteger status, NSString *ct, NSData *body,
                       BOOL isHead, NSString *rangeHeader, BOOL keepAlive) {
    NSUInteger total = body.length, from = 0, to = total;
    NSString *contentRange = nil;

    if (rangeHeader.length && status == 200 && [rangeHeader hasPrefix:@"bytes="]) {
        NSArray *parts = [[rangeHeader substringFromIndex:6] componentsSeparatedByString:@"-"];
        BOOL ok = NO;
        if (parts.count == 2 && total > 0) {
            NSString *a = parts[0], *b = parts[1];
            long long s, e, tot = (long long)total;
            if (a.length) {
                s = a.longLongValue;
                e = b.length ? b.longLongValue : tot - 1;
            } else {
                long long suf = b.longLongValue;
                s = suf > tot ? 0 : tot - suf;
                e = tot - 1;
            }
            if (e >= tot) e = tot - 1;
            if (s >= 0 && s <= e && s < tot) {
                from = (NSUInteger)s;
                to = (NSUInteger)e + 1;
                status = 206;
                contentRange = [NSString stringWithFormat:@"bytes %lld-%lld/%lu", s, e, (unsigned long)total];
                ok = YES;
            }
        }
        if (!ok) {
            status = 416;
            contentRange = [NSString stringWithFormat:@"bytes */%lu", (unsigned long)total];
            from = to = 0;
            body = [NSData data];
            isHead = YES;
        }
    }

    NSUInteger sendLen = to - from;
    NSMutableString *h = [NSMutableString string];
    [h appendFormat:@"HTTP/1.1 %ld %@\r\n", (long)status, SMUReason(status)];
    [h appendFormat:@"Content-Type: %@\r\n", ct ?: @"application/octet-stream"];
    [h appendFormat:@"Content-Length: %lu\r\n", (unsigned long)(status == 416 ? 0 : sendLen)];
    [h appendString:@"Accept-Ranges: bytes\r\n"];
    if (contentRange) [h appendFormat:@"Content-Range: %@\r\n", contentRange];
    [h appendString:@"Server: SMULocalMock\r\n"];
    [h appendString:@"Cache-Control: no-store\r\n"];
    [h appendFormat:@"Connection: %@\r\n\r\n", keepAlive ? @"keep-alive" : @"close"];

    NSData *hd = [h dataUsingEncoding:NSUTF8StringEncoding];
    if (!SMUConnWriteAll(c, hd.bytes, hd.length)) return NO;
    if (isHead || status == 416) return YES;

    const uint8_t *base = (const uint8_t *)body.bytes;
    NSUInteger off = from;
    while (off < to) {
        NSUInteger n = MIN((NSUInteger)SMU_SEND_CHUNK, to - off);
        if (!SMUConnWriteAll(c, base + off, n)) return NO;
        off += n;
    }
    return YES;
}

static void SMUServeConnection(int fd, BOOL tls) {
    @autoreleasepool {
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        struct timeval tv = {30, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

        SMUConn c = {fd, NULL};
        if (tls) {
            if (!gIdentity) { close(fd); return; }
            c.ssl = SSLCreateContext(NULL, kSSLServerSide, kSSLStreamType);
            SSLSetIOFuncs(c.ssl, SMUSSLRead, SMUSSLWrite);
            SSLSetConnection(c.ssl, (SSLConnectionRef)(intptr_t)fd);
            NSArray *certs = @[(__bridge id)gIdentity];
            SSLSetCertificate(c.ssl, (__bridge CFArrayRef)certs);
            OSStatus st = SSLHandshake(c.ssl);
            if (st != noErr) {
                SMULog(@"TLS handshake failed: %d", (int)st);
                SSLClose(c.ssl);
                CFRelease(c.ssl);
                close(fd);
                return;
            }
        }

        int served = 0;
        if (tls) SMULog(@"TLS handshake OK (fd=%d)", fd);
        NSMutableData *buf = [NSMutableData data];
        NSData *crlf2 = [NSData dataWithBytes:"\r\n\r\n" length:4];
        uint8_t tmp[16 * 1024];

        for (;;) {
            // --- заголовки ---
            NSRange hr;
            while ((hr = [buf rangeOfData:crlf2 options:0 range:NSMakeRange(0, buf.length)]).location == NSNotFound) {
                if (buf.length > SMU_MAX_HEADER) goto done;
                ssize_t n = SMUConnRead(&c, tmp, sizeof tmp);
                if (n <= 0) {
                    SMULog(@"conn%s fd=%d closed while waiting for request: %s (served=%d)", tls ? "(TLS)" : "",
                           fd, n == 0 ? "peer closed" : strerror(errno), served);
                    goto done;
                }
                [buf appendBytes:tmp length:(NSUInteger)n];
            }
            NSString *head = [[NSString alloc] initWithData:[buf subdataWithRange:NSMakeRange(0, hr.location)]
                                                   encoding:NSISOLatin1StringEncoding];
            NSUInteger headerEnd = hr.location + hr.length;
            NSArray<NSString *> *lines = [head componentsSeparatedByString:@"\r\n"];
            NSArray<NSString *> *rl = [lines.firstObject componentsSeparatedByString:@" "];
            if (rl.count < 2) {
                SMURespond(&c, 400, @"text/plain", [@"bad request" dataUsingEncoding:NSUTF8StringEncoding], NO, nil, NO);
                goto done;
            }
            NSString *method = rl[0].uppercaseString;
            NSString *target = rl[1];
            NSString *version = rl.count > 2 ? rl[2] : @"HTTP/1.0";

            NSMutableDictionary<NSString *, NSString *> *hdrs = [NSMutableDictionary dictionary];
            for (NSUInteger i = 1; i < lines.count; i++) {
                NSRange colon = [lines[i] rangeOfString:@":"];
                if (colon.location == NSNotFound) continue;
                NSString *k = [[lines[i] substringToIndex:colon.location] lowercaseString];
                NSString *v = [[lines[i] substringFromIndex:colon.location + 1]
                               stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
                hdrs[k] = v;
            }

            BOOL keepAlive = [version isEqualToString:@"HTTP/1.1"];
            NSString *conn = hdrs[@"connection"].lowercaseString;
            if ([conn containsString:@"close"]) keepAlive = NO;
            if ([conn containsString:@"keep-alive"]) keepAlive = YES;

            // --- тело ---
            NSUInteger clen = 0;
            if (hdrs[@"transfer-encoding"].length) {
                // chunked-запросы не разбираем: тело роутеру не нужно. Отвечаем и закрываем соединение.
                keepAlive = NO;
            } else if (hdrs[@"content-length"].length) {
                long long l = hdrs[@"content-length"].longLongValue;
                if (l < 0 || l > SMU_MAX_BODY) {
                    SMURespond(&c, 413, @"text/plain", [NSData data], NO, nil, NO);
                    goto done;
                }
                clen = (NSUInteger)l;
            }
            if ([hdrs[@"expect"].lowercaseString isEqualToString:@"100-continue"] && buf.length < headerEnd + clen) {
                const char *cont = "HTTP/1.1 100 Continue\r\n\r\n";
                SMUConnWriteAll(&c, cont, strlen(cont));
            }
            while (buf.length < headerEnd + clen) {
                ssize_t n = SMUConnRead(&c, tmp, sizeof tmp);
                if (n <= 0) goto done;
                [buf appendBytes:tmp length:(NSUInteger)n];
            }
            NSData *body = [buf subdataWithRange:NSMakeRange(headerEnd, clen)];
            [buf replaceBytesInRange:NSMakeRange(0, headerEnd + clen) withBytes:NULL length:0];

            // --- путь / query ---
            NSString *pathPart = target, *query = @"";
            if ([target hasPrefix:@"http://"] || [target hasPrefix:@"https://"]) {
                NSURLComponents *uc = [NSURLComponents componentsWithString:target];
                pathPart = uc.percentEncodedPath ?: @"/";
                query = uc.percentEncodedQuery ?: @"";
            } else {
                NSRange q = [target rangeOfString:@"?"];
                if (q.location != NSNotFound) {
                    pathPart = [target substringToIndex:q.location];
                    query = [target substringFromIndex:q.location + 1];
                }
            }
            NSString *path = [pathPart stringByRemovingPercentEncoding] ?: pathPart;
            if (path.length == 0) path = @"/";

            BOOL isHead = [method isEqualToString:@"HEAD"];
            SMUResponse *r;
            if ([method isEqualToString:@"OPTIONS"]) {
                r = [SMUResponse new]; r.status = 200; r.contentType = @"text/plain"; r.body = [NSData data];
            } else {
                r = [SMURouter responseForMethod:method path:path query:query body:body];
            }
            BOOL sent = SMURespond(&c, r.status, r.contentType, r.body, isHead, hdrs[@"range"], keepAlive);
            served++;
            SMULog(@"   <- %ld %@ %lu B sent=%@ keepAlive=%@", (long)r.status, r.contentType,
                   (unsigned long)r.body.length, sent ? @"yes" : @"FAILED", keepAlive ? @"yes" : @"no");
            if (!sent) goto done;
            if (!keepAlive) goto done;
        }
    done:
        if (c.ssl) { SSLClose(c.ssl); CFRelease(c.ssl); }
        close(fd);
    }
}

#pragma mark - Listening sockets

static int SMUListen(uint16_t *portInOut, int tries) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
    for (int i = 0; i < tries; i++) {
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_len = sizeof a;
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);  // ТОЛЬКО 127.0.0.1, наружу не слушаем
        a.sin_port = htons((uint16_t)(*portInOut + i));
        if (bind(fd, (struct sockaddr *)&a, sizeof a) == 0) {
            if (listen(fd, 32) == 0) {
                *portInOut = (uint16_t)(*portInOut + i);
                return fd;
            }
            break;
        }
    }
    close(fd);
    return -1;
}

// iOS закрывает сокеты приложения, когда оно уходит в фон (accept -> EBADF). Поэтому при ошибке
// слушающий сокет открывается заново на том же порту, а не останавливается навсегда.
static void SMUAcceptLoop(int lfd, uint16_t port, BOOL tls) {
    dispatch_queue_t workers = dispatch_queue_create(tls ? "smu.tls.workers" : "smu.http.workers",
                                                     DISPATCH_QUEUE_CONCURRENT);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        int fdListen = lfd;
        for (;;) {
            int fd = accept(fdListen, NULL, NULL);
            if (fd < 0) {
                if (errno == EINTR || errno == ECONNABORTED) continue;
                SMULog(@"accept failed (%d) on port %u -> re-listening", errno, port);
                close(fdListen);
                fdListen = -1;
                while (fdListen < 0) {
                    uint16_t p = port;
                    fdListen = SMUListen(&p, 1);  // строго тот же порт
                    if (fdListen < 0) [NSThread sleepForTimeInterval:1.0];
                }
                SMULog(@"listener on port %u restored", port);
                continue;
            }
            dispatch_async(workers, ^{ SMUServeConnection(fd, tls); });
        }
    });
}

// Загружает TLS-идентичность из pocket.p12 (если он лежит в бандле и в smu_mock.json задан p12_password).
static BOOL SMULoadIdentity(void) {
    // Сначала собственный сертификат smu_tls.p12 (пароль по умолчанию "smu"), затем pocket.p12.
    NSString *p = SMUResourcePath(@"smu_tls.p12");
    id pw = SMUConfig()[@"p12_password"];
    if (p) {
        if (![pw isKindOfClass:[NSString class]]) pw = @"smu";
    } else {
        p = SMUResourcePath(@"pocket.p12");
        if (!p) {
            SMULog(@"no smu_tls.p12 / pocket.p12 in bundle -> TLS listener disabled");
            return NO;
        }
        if (![pw isKindOfClass:[NSString class]]) {
            SMULog(@"pocket.p12 found, but 'p12_password' is not set in smu_mock.json -> TLS listener disabled");
            return NO;
        }
    }
    SMULog(@"TLS identity file: %@", p.lastPathComponent);
    NSData *d = [NSData dataWithContentsOfFile:p];
    if (!d) return NO;
    CFArrayRef items = NULL;
    OSStatus st = SecPKCS12Import((__bridge CFDataRef)d,
                                  (__bridge CFDictionaryRef)@{(__bridge id)kSecImportExportPassphrase: pw},
                                  &items);
    if (st != errSecSuccess || !items || CFArrayGetCount(items) == 0) {
        SMULog(@"SecPKCS12Import failed: %d -> TLS listener disabled", (int)st);
        if (items) CFRelease(items);
        return NO;
    }
    NSDictionary *first = (__bridge NSDictionary *)CFArrayGetValueAtIndex(items, 0);
    SecIdentityRef ident = (__bridge SecIdentityRef)first[(__bridge id)kSecImportItemIdentity];
    if (ident) gIdentity = (SecIdentityRef)CFRetain(ident);
    CFRelease(items);
    return gIdentity != NULL;
}

BOOL SMUServerStart(void) {
    id cp = SMUConfig()[@"port"];
    uint16_t http = [cp isKindOfClass:[NSNumber class]] ? (uint16_t)[cp intValue] : SMU_DEFAULT_HTTP_PORT;
    int hfd = SMUListen(&http, 10);
    if (hfd < 0) {
        SMULog(@"cannot bind HTTP port %u..+9", http);
        return NO;
    }
    SMUAcceptLoop(hfd, http, NO);

    uint16_t tlsPort = 0;
    if (SMULoadIdentity()) {
        id tp = SMUConfig()[@"tls_port"];
        tlsPort = [tp isKindOfClass:[NSNumber class]] ? (uint16_t)[tp intValue] : SMU_DEFAULT_TLS_PORT;
        int tfd = SMUListen(&tlsPort, 10);
        if (tfd >= 0) SMUAcceptLoop(tfd, tlsPort, YES);
        else { tlsPort = 0; SMULog(@"cannot bind TLS port"); }
    }
    SMUSetPorts(http, tlsPort);
    SMULog(@"server listening on 127.0.0.1:%u (TLS: %u)", http, tlsPort);
    return YES;
}
