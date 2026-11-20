// SMUHTTPServer.c - tiny loopback-only HTTP/1.1 server (see header).
#include "SMUHTTPServer.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifdef MSG_NOSIGNAL
#define SMU_SEND_FLAGS MSG_NOSIGNAL
#else
#define SMU_SEND_FLAGS 0
#endif

#define SMU_MAX_ROUTES 128
#define SMU_HDR_MAX    16384
#define SMU_BODY_KEEP  65536

typedef struct {
    char  key[256];
    char  file[1024];
    char  ctype[96];
    char *inline_body;
    size_t inline_len;
    int   used;
} smu_route;

static smu_route       g_routes[SMU_MAX_ROUTES];
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static smu_log_fn      g_log;
static int             g_listen_fd = -1;
static volatile int    g_running;
static pthread_t       g_accept_thread;

static void logf_(const char *fmt, ...) {
    if (!g_log) return;
    char line[768];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    g_log(line);
}

/* ---------- path normalisation / routing ---------- */

// lower-case, strip query/fragment, leading+trailing '/', and the last extension.
static void normalize(const char *in, char *out, size_t cap) {
    size_t n = 0;
    while (*in == '/') in++;
    for (; *in && *in != '?' && *in != '#' && n + 1 < cap; in++)
        out[n++] = (char)tolower((unsigned char)*in);
    while (n > 0 && out[n - 1] == '/') n--;
    out[n] = 0;
    char *slash = strrchr(out, '/');
    char *dot = strrchr(out, '.');
    if (dot && (!slash || dot > slash) && dot != out + (slash ? slash - out + 1 : 0))
        *dot = 0;
}

static int key_matches(const char *req, const char *key) {
    if (strcmp(req, key) == 0) return 1;
    size_t rl = strlen(req), kl = strlen(key);
    return rl > kl && req[rl - kl - 1] == '/' && strcmp(req + rl - kl, key) == 0;
}

static int add_route(const char *key, const char *file, const char *body, const char *ctype) {
    char nk[256];
    normalize(key, nk, sizeof nk);
    if (!nk[0]) return -1;
    pthread_mutex_lock(&g_lock);
    int slot = -1;
    for (int i = 0; i < SMU_MAX_ROUTES; i++) {
        if (g_routes[i].used && strcmp(g_routes[i].key, nk) == 0) { slot = i; break; }
        if (!g_routes[i].used && slot < 0) slot = i;
    }
    if (slot < 0) { pthread_mutex_unlock(&g_lock); return -1; }
    smu_route *r = &g_routes[slot];
    free(r->inline_body);
    memset(r, 0, sizeof *r);
    snprintf(r->key, sizeof r->key, "%s", nk);
    snprintf(r->ctype, sizeof r->ctype, "%s", ctype ? ctype : "application/octet-stream");
    if (file) snprintf(r->file, sizeof r->file, "%s", file);
    if (body) {
        r->inline_len = strlen(body);
        r->inline_body = malloc(r->inline_len + 1);
        if (!r->inline_body) { memset(r, 0, sizeof *r); pthread_mutex_unlock(&g_lock); return -1; }
        memcpy(r->inline_body, body, r->inline_len + 1);
    }
    r->used = 1;
    pthread_mutex_unlock(&g_lock);
    return 0;
}

int smu_http_add_file_route(const char *key, const char *filepath, const char *ct) {
    return (key && filepath) ? add_route(key, filepath, NULL, ct) : -1;
}
int smu_http_add_inline_route(const char *key, const char *body, const char *ct) {
    return (key && body) ? add_route(key, NULL, body, ct) : -1;
}

// Copies the matching route (so no lock is held while sending). Returns 1 if found.
static int find_route(const char *path, smu_route *out, char **body_copy) {
    char np[1024];
    normalize(path, np, sizeof np);
    int found = 0;
    *body_copy = NULL;
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < SMU_MAX_ROUTES && !found; i++) {
        smu_route *r = &g_routes[i];
        if (r->used && key_matches(np, r->key)) {
            *out = *r;
            if (r->inline_body) {
                *body_copy = malloc(r->inline_len + 1);
                if (*body_copy) memcpy(*body_copy, r->inline_body, r->inline_len + 1);
            }
            found = 1;
        }
    }
    pthread_mutex_unlock(&g_lock);
    return found;
}

/* ---------- socket helpers ---------- */

static int send_all(int fd, const void *buf, size_t len) {
    const char *p = buf;
    while (len) {
        ssize_t n = send(fd, p, len, SMU_SEND_FLAGS);
        if (n < 0) { if (errno == EINTR) continue; return -1; }
        p += n; len -= (size_t)n;
    }
    return 0;
}

static const char *reason(int code) {
    switch (code) {
        case 200: return "OK";
        case 204: return "No Content";
        case 206: return "Partial Content";
        case 400: return "Bad Request";
        case 404: return "Not Found";
        case 416: return "Range Not Satisfiable";
        default:  return "Internal Server Error";
    }
}

static int send_head(int fd, int code, const char *ctype, long long len, const char *extra) {
    char h[768];
    int n = snprintf(h, sizeof h,
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %lld\r\n"
        "Accept-Ranges: bytes\r\n"
        "Cache-Control: no-store\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "Connection: close\r\n"
        "Server: SMULocalMock\r\n"
        "%s\r\n",
        code, reason(code), ctype, len, extra ? extra : "");
    return send_all(fd, h, (size_t)n);
}

static void send_text(int fd, int code, const char *ctype, const char *body, int head_only) {
    size_t len = body ? strlen(body) : 0;
    if (send_head(fd, code, ctype, (long long)len, NULL) == 0 && !head_only && len)
        send_all(fd, body, len);
}

/* ---------- placeholder responses ---------- */

// Used for any path without a route (e.g. GenericXPlayer_v1.php connectivity/profile calls).
// The real GenericXPlayer wire format is unknown, so this is a deliberately neutral "ok".
static void make_stub(char *out, size_t cap) {
    long now = (long)time(NULL);
    snprintf(out, cap,
        "{\"status\":\"ok\",\"result\":0,\"error\":0,\"code\":0,"
        "\"timestamp\":%ld,\"server_time\":%ld,\"data\":{}}", now, now);
}

/* ---------- file serving ---------- */

static int parse_range(const char *hdr, long long size, long long *from, long long *to) {
    if (strncasecmp(hdr, "bytes=", 6) != 0) return 0;
    const char *p = hdr + 6;
    if (strchr(p, ',')) return 0;                       // multi-range: ignore, send whole file
    char *end;
    if (*p == '-') {                                    // suffix range
        long long n = strtoll(p + 1, &end, 10);
        if (end == p + 1 || n <= 0) return -1;
        if (n > size) n = size;
        *from = size - n; *to = size - 1;
        return 1;
    }
    long long a = strtoll(p, &end, 10);
    if (end == p || *end != '-') return 0;
    long long b = (end[1] == 0 || end[1] == '\r') ? size - 1 : strtoll(end + 1, NULL, 10);
    if (a >= size || a < 0) return -1;
    if (b >= size) b = size - 1;
    if (b < a) return -1;
    *from = a; *to = b;
    return 1;
}

static int serve_file(int fd, const smu_route *r, const char *range_hdr, int head_only, int *status) {
    int f = open(r->file, O_RDONLY);
    struct stat st;
    if (f < 0 || fstat(f, &st) != 0 || !S_ISREG(st.st_mode)) {
        if (f >= 0) close(f);
        *status = 404;
        send_text(fd, 404, "application/json", "{\"error\":\"file not found\"}", head_only);
        return -1;
    }
    long long size = st.st_size, from = 0, to = size - 1;
    int code = 200;
    char extra[160] = "";
    if (range_hdr && size > 0) {
        int pr = parse_range(range_hdr, size, &from, &to);
        if (pr < 0) {
            close(f);
            snprintf(extra, sizeof extra, "Content-Range: bytes */%lld\r\n", size);
            *status = 416;
            send_head(fd, 416, "text/plain", 0, extra);
            return 0;
        }
        if (pr == 1) {
            code = 206;
            snprintf(extra, sizeof extra, "Content-Range: bytes %lld-%lld/%lld\r\n", from, to, size);
        }
    }
    long long len = size ? to - from + 1 : 0;
    *status = code;
    if (send_head(fd, code, r->ctype, len, extra) == 0 && !head_only && len > 0) {
        char buf[65536];
        long long left = len, off = from;
        while (left > 0) {
            size_t want = left > (long long)sizeof buf ? sizeof buf : (size_t)left;
            ssize_t n = pread(f, buf, want, (off_t)off);
            if (n <= 0) break;
            if (send_all(fd, buf, (size_t)n) != 0) break;
            off += n; left -= n;
        }
    }
    close(f);
    return 0;
}

/* ---------- connection handling ---------- */

static const char *header_value(const char *hdrs, const char *name) {
    size_t nl = strlen(name);
    for (const char *p = strstr(hdrs, "\r\n"); p; p = strstr(p + 2, "\r\n")) {
        if (strncasecmp(p + 2, name, nl) == 0 && p[2 + nl] == ':') {
            const char *v = p + 3 + nl;
            while (*v == ' ' || *v == '\t') v++;
            return v;
        }
    }
    return NULL;
}

static void handle(int fd) {
    struct timeval tv = {10, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
#ifdef SO_NOSIGPIPE
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif

    char *buf = malloc(SMU_HDR_MAX + SMU_BODY_KEEP + 1);
    if (!buf) return;
    size_t have = 0;
    char *hend = NULL;
    while (!hend && have < SMU_HDR_MAX) {
        ssize_t n = recv(fd, buf + have, SMU_HDR_MAX - have, 0);
        if (n <= 0) { free(buf); return; }
        have += (size_t)n;
        buf[have] = 0;
        hend = strstr(buf, "\r\n\r\n");
    }
    if (!hend) { send_text(fd, 400, "text/plain", "bad request", 0); free(buf); return; }
    *hend = 0;                       // buf now holds request line + headers only
    char *body = hend + 4;
    size_t body_have = have - (size_t)(body - buf);

    char method[16] = "", target[1024] = "";
    if (sscanf(buf, "%15s %1023s", method, target) != 2) {
        send_text(fd, 400, "text/plain", "bad request", 0); free(buf); return;
    }
    int head_only = strcmp(method, "HEAD") == 0;

    // Drain request body (needed so the client does not see a reset).
    const char *cl = header_value(buf, "Content-Length");
    const char *te = header_value(buf, "Transfer-Encoding");
    const char *ex = header_value(buf, "Expect");
    if (ex && strncasecmp(ex, "100-continue", 12) == 0)
        send_all(fd, "HTTP/1.1 100 Continue\r\n\r\n", 25);
    long long remaining = cl ? strtoll(cl, NULL, 10) : 0;
    long long total_body = body_have;
    if (remaining > 0 || (te && strncasecmp(te, "chunked", 7) == 0)) {
        char tmp[8192];
        int chunked = !(remaining > 0);
        while (chunked ? !(body_have >= 5 && memcmp(body + body_have - 5, "0\r\n\r\n", 5) == 0)
                       : total_body < remaining) {
            ssize_t n = recv(fd, tmp, sizeof tmp, 0);
            if (n <= 0) break;
            if (body_have + (size_t)n <= SMU_BODY_KEEP) { memcpy(body + body_have, tmp, (size_t)n); body_have += (size_t)n; }
            else if (chunked && n >= 5) { memcpy(body, tmp + n - 5, 5); body_have = 5; }
            total_body += n;
            if (total_body > (64LL << 20)) break;
        }
    }

    // Split path/query.
    char path[1024];
    snprintf(path, sizeof path, "%s", target);
    const char *range = header_value(buf, "Range");

    int status = 200;
    const char *how = "stub";

    if (strcmp(method, "OPTIONS") == 0) {
        send_head(fd, 204, "text/plain", 0,
                  "Allow: GET, HEAD, POST, OPTIONS\r\nAccess-Control-Allow-Methods: GET, HEAD, POST, OPTIONS\r\nAccess-Control-Allow-Headers: *\r\n");
        status = 204; how = "options";
    } else {
        smu_route r;
        char *inline_copy = NULL;
        if (find_route(path, &r, &inline_copy)) {
            if (inline_copy) {
                how = "inline";
                send_text(fd, 200, r.ctype, inline_copy, head_only);
            } else {
                how = "file";
                serve_file(fd, &r, range, head_only, &status);
            }
        } else {
            char stub[512];
            make_stub(stub, sizeof stub);
            send_text(fd, 200, "application/json", stub, head_only);
        }
        free(inline_copy);
    }
    logf_("%s %s -> %d (%s, body=%lldB)", method, target, status, how, total_body);
    free(buf);
}

static void *conn_thread(void *arg) {
    int fd = (int)(intptr_t)arg;
    handle(fd);
    shutdown(fd, SHUT_WR);
    // Let the peer finish reading before closing (avoids RST truncating big responses).
    char sink[512];
    struct timeval tv = {1, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    while (recv(fd, sink, sizeof sink, 0) > 0) {}
    close(fd);
    return NULL;
}

static void *accept_loop(void *unused) {
    (void)unused;
    while (g_running) {
        int c = accept(g_listen_fd, NULL, NULL);
        if (c < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            if (!g_running) break;
            usleep(20000);
            continue;
        }
        pthread_t t;
        pthread_attr_t a;
        pthread_attr_init(&a);
        pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&a, 512 * 1024);
        if (pthread_create(&t, &a, conn_thread, (void *)(intptr_t)c) != 0) close(c);
        pthread_attr_destroy(&a);
    }
    return NULL;
}

int smu_http_start(uint16_t port, smu_log_fn log) {
    if (g_running) return 0;
    g_log = log;
    signal(SIGPIPE, SIG_IGN);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 64) != 0) {
        close(fd);
        return -1;
    }
    g_listen_fd = fd;
    g_running = 1;
    if (pthread_create(&g_accept_thread, NULL, accept_loop, NULL) != 0) {
        g_running = 0; close(fd); g_listen_fd = -1;
        return -1;
    }
    logf_("listening on 127.0.0.1:%u", port);
    return 0;
}

void smu_http_stop(void) {
    if (!g_running) return;
    g_running = 0;
    shutdown(g_listen_fd, SHUT_RDWR);
    close(g_listen_fd);
    g_listen_fd = -1;
    pthread_join(g_accept_thread, NULL);
}
