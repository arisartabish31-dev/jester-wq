#ifndef ZX_SECURITY_H
#define ZX_SECURITY_H

#import <Foundation/Foundation.h>
#include <CommonCrypto/CommonCrypto.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

static inline NSString *ZXDeobf(const uint8_t *enc, size_t len, uint8_t key) {
    if (!enc || len == 0) return @"";
    char *buf = (char *)malloc(len + 1);
    if (!buf) return @"";
    for (size_t i = 0; i < len; i++) {
        buf[i] = (char)(enc[i] ^ key ^ (uint8_t)((i * 7) & 0xFF));
    }
    buf[len] = '\0';
    NSString *res = [[NSString alloc] initWithBytes:buf length:len encoding:NSUTF8StringEncoding];
    memset(buf, 0, len);
    free(buf);
    return res ?: @"";
}

// XOR-encoded "http://213.199.53.54:9009" (key = 0x5A)
static inline NSString *ZXServerBaseURL(void) {
    static const uint8_t enc[] = {
        0x32,0x29,0x20,0x3f,0x7c,0x56,0x5f,0x59,0x53,0x56,0x32,0x26,0x37,0x38,0x16,0x06,
        0x19,0x03,0x11,0xeb,0xec,0xf0,0xf0,0xcb,0xcb
    };
    return ZXDeobf(enc, sizeof(enc), 0x5A);
}

// XOR-encoded "http://213.199.53.54:9009/config" (key = 0x5A)
static inline NSString *ZXServerConfigURL(void) {
    static const uint8_t enc[] = {
        0x32,0x29,0x20,0x3f,0x7c,0x56,0x5f,0x59,0x53,0x56,0x32,0x26,0x37,0x38,0x16,0x06,
        0x19,0x03,0x11,0xeb,0xec,0xf0,0xf0,0xcb,0xcb,0xda,0x8f,0x88,0xf0,0xf7,0xe1,0xe4
    };
    return ZXDeobf(enc, sizeof(enc), 0x5A);
}

// Active session credentials (in-memory, never hardcoded)
static NSString *ZXSessionKeyMem = nil;
static NSString *ZXSessionTokMem = nil;
static NSString *ZXSessionEncMem = nil;

static inline void ZXSetSessionCreds(NSString *key, NSString *tok, NSString *encKey) {
    ZXSessionKeyMem = [key copy];
    ZXSessionTokMem = [tok copy];
    ZXSessionEncMem = [encKey copy];
}

static inline NSString *ZXGetSessionKey(void) {
    return ZXSessionKeyMem ?: @"";
}

static inline NSString *ZXGetSessionToken(void) {
    return ZXSessionTokMem ?: @"";
}

static inline NSString *ZXGetSessionEncKey(void) {
    return ZXSessionEncMem ?: @"";
}

static inline NSString *ZXBinaryIntegrityHash(void) {
    static NSString *cachedHash = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header(0);
        if (!hdr || hdr->magic != MH_MAGIC_64) { cachedHash = @""; return; }
        const uint8_t *ptr = (const uint8_t *)(hdr + 1);
        intptr_t slide = _dyld_get_image_vmaddr_slide(0);
        for (uint32_t i = 0; i < hdr->ncmds; i++) {
            const struct load_command *lc = (const struct load_command *)ptr;
            if (lc->cmdsize == 0) break;
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *seg = (const struct segment_command_64 *)ptr;
                if (strcmp(seg->segname, "__TEXT") == 0) {
                    const struct section_64 *sec = (const struct section_64 *)(seg + 1);
                    for (uint32_t j = 0; j < seg->nsects; j++) {
                        if (strcmp(sec[j].sectname, "__text") == 0 && sec[j].size > 0 && sec[j].size < 64 * 1024 * 1024) {
                            const void *bytes = (const void *)(sec[j].addr + slide);
                            uint8_t digest[CC_SHA256_DIGEST_LENGTH];
                            CC_SHA256(bytes, (CC_LONG)sec[j].size, digest);
                            NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
                            for (int k = 0; k < CC_SHA256_DIGEST_LENGTH; k++) {
                                [hex appendFormat:@"%02x", digest[k]];
                            }
                            cachedHash = [hex copy];
                            return;
                        }
                    }
                }
            }
            ptr += lc->cmdsize;
        }
        cachedHash = @"";
    });
    return cachedHash ?: @"";
}

static inline void ZXSignRequest(NSMutableURLRequest *req, NSString *hwid) {
    NSString *key = ZXGetSessionKey();
    NSString *tok = ZXGetSessionToken();
    NSString *ek = ZXGetSessionEncKey();
    if (!key.length || !tok.length || !ek.length || !req.URL) return;
    NSString *ts = [NSString stringWithFormat:@"%ld", (long)[[NSDate date] timeIntervalSince1970]];
    NSString *path = req.URL.path ?: @"/";
    NSString *hw = hwid ?: @"";
    NSString *msg = [NSString stringWithFormat:@"%@|%@|%@|%@", path, ts, hw, key];
    const char *ekStr = ek.UTF8String;
    const char *msgStr = msg.UTF8String;
    uint8_t mac[CC_SHA256_DIGEST_LENGTH];
    CCHmac(kCCHmacAlgSHA256, ekStr, strlen(ekStr), msgStr, strlen(msgStr), mac);
    NSMutableString *sig = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [sig appendFormat:@"%02x", mac[i]];
    }
    [req setValue:key forHTTPHeaderField:@"X-Auth-Key"];
    [req setValue:hw forHTTPHeaderField:@"X-HWID"];
    [req setValue:tok forHTTPHeaderField:@"X-Session-Token"];
    [req setValue:ts forHTTPHeaderField:@"X-TS"];
    [req setValue:sig forHTTPHeaderField:@"X-Sig"];
    [req setValue:@"ZEXInjectorApp/3.0" forHTTPHeaderField:@"User-Agent"];
}

static inline NSData *ZXDecryptPayload(NSData *data, NSHTTPURLResponse *resp) {
    if (!data || !data.length || !resp) return data;
    NSString *encHdr = resp.allHeaderFields[@"X-Encrypted"] ?: resp.allHeaderFields[@"x-encrypted"];
    if (![encHdr isEqualToString:@"1"]) return data;
    NSString *ek = ZXGetSessionEncKey();
    NSString *tok = ZXGetSessionToken();
    if (!ek.length || !tok.length) return data;
    NSString *nonce = tok.length > 32 ? [tok substringToIndex:32] : tok;
    const char *kb = ek.UTF8String;
    const char *nb = nonce.UTF8String;
    size_t klen = strlen(kb);
    size_t nlen = strlen(nb);
    size_t total = data.length;
    const uint8_t *src = (const uint8_t *)data.bytes;
    NSMutableData *out = [NSMutableData dataWithLength:total];
    uint8_t *dst = (uint8_t *)out.mutableBytes;
    for (size_t i = 0; i < total; i += 32) {
        uint32_t idx = (uint32_t)(i / 32);
        uint8_t blkIdx[4] = {
            (uint8_t)((idx >> 24) & 0xFF),
            (uint8_t)((idx >> 16) & 0xFF),
            (uint8_t)((idx >> 8) & 0xFF),
            (uint8_t)(idx & 0xFF)
        };
        uint8_t ks[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256_CTX ctx;
        CC_SHA256_Init(&ctx);
        CC_SHA256_Update(&ctx, kb, (CC_LONG)klen);
        CC_SHA256_Update(&ctx, nb, (CC_LONG)nlen);
        CC_SHA256_Update(&ctx, blkIdx, 4);
        CC_SHA256_Final(ks, &ctx);
        size_t end = (i + 32 < total) ? (i + 32) : total;
        for (size_t j = i; j < end; j++) {
            dst[j] = src[j] ^ ks[j - i];
        }
    }
    return out;
}

static inline BOOL ZXIsBeingDebugged(void) {
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };
    struct kinfo_proc info;
    memset(&info, 0, sizeof(info));
    size_t size = sizeof(info);
    if (sysctl(mib, 4, &info, &size, NULL, 0) == 0) {
        if ((info.kp_proc.p_flag & 0x00000800) != 0) { // P_TRACED
            return YES;
        }
    }
    return NO;
}

static inline BOOL ZXHasTamperDylib(void) {
    const char *env = getenv("DYLD_INSERT_LIBRARIES");
    if (env && (strcasestr(env, "frida") || strcasestr(env, "substrate") ||
                strcasestr(env, "substitute") || strcasestr(env, "ellekit") ||
                strcasestr(env, "sslkillswitch") || strcasestr(env, "cycript"))) {
        return YES;
    }
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        if (strcasestr(name, "frida") || strcasestr(name, "cycript") ||
            strcasestr(name, "sslkillswitch") || strcasestr(name, "objection") ||
            strcasestr(name, "cynject") || strcasestr(name, "libhooker") ||
            strcasestr(name, "ellekit") || strcasestr(name, "mobilesubstrate") ||
            strcasestr(name, "substitute") || strcasestr(name, "flexdecrypt")) {
            return YES;
        }
    }
    return NO;
}

static inline void ZXEnforceAntiTamper(void) {
    typedef int (*ptrace_fn)(int, pid_t, caddr_t, int);
    ptrace_fn fn_ptrace = (ptrace_fn)dlsym(RTLD_DEFAULT, "ptrace");
    if (fn_ptrace) {
        fn_ptrace(31, 0, 0, 0); // PT_DENY_ATTACH
    }
    if (ZXIsBeingDebugged() || ZXHasTamperDylib()) {
        _exit(0);
    }
}

static inline NSURLSession *ZXSecureSession(void) {
    static NSURLSession *session = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.connectionProxyDictionary = @{};
        cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
        cfg.URLCache = nil;
        session = [NSURLSession sessionWithConfiguration:cfg];
    });
    return session;
}

#endif
