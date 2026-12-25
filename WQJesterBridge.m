#import "WQJesterBridge.h"
#import <objc/message.h>
#import <unistd.h>

typedef struct __SecTask *SecTaskRef;
extern SecTaskRef SecTaskCreateFromSelf(CFAllocatorRef allocator);
extern CFTypeRef SecTaskCopyValueForEntitlement(SecTaskRef task, CFStringRef entitlement, CFErrorRef *error);

static NSString *gWQFailure = nil;

NSString * _Nullable FFWorseQueryExpectedBundleID(void) {
    SecTaskRef task = SecTaskCreateFromSelf(NULL);
    if (!task) return nil;
    CFTypeRef val = SecTaskCopyValueForEntitlement(task, CFSTR("application-identifier"), NULL);
    NSString *appID = (val && CFGetTypeID(val) == CFStringGetTypeID()) ? CFBridgingRelease(val) : nil;
    if (val && !appID) CFRelease(val);
    CFRelease(task);
    if (!appID.length) return nil;
    NSRange dot = [appID rangeOfString:@"."];
    if (dot.location == NSNotFound) return nil;
    NSString *bid = [appID substringFromIndex:dot.location + 1];
    if (!bid.length || [bid isEqualToString:@"*"]) return nil;
    NSString *installed = NSBundle.mainBundle.bundleIdentifier ?: @"";
    if (installed.length && ![bid isEqualToString:installed]) return bid;
    return nil;
}

static NSString *wq_bridge_short_id_problem(NSString *idProb) {
    NSString *expected = FFWorseQueryExpectedBundleID();
    if (expected.length > 0) {
        return [NSString stringWithFormat:@"Bundle ID mismatch: use %@", expected];
    }
    if ([idProb containsString:@"no record"]) {
        return @"Restart iPhone (iOS not registered)";
    }
    if ([idProb containsString:@"no application-identifier"]) {
        return @"Missing application-identifier (re-sign)";
    }
    if ([idProb containsString:@"neither an application-identifier"]) {
        return @"Bad signature — re-sign with another tool";
    }
    return idProb;
}

BOOL FFWorseQuerySupported(void) {
    return YES; // WQAccess supports all iOS 15.0+ via worse_query or hotd0g
}

static void wq_bridge_register_providers(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        wq_set_container_list_provider(wq_ls_container_paths);
        wq_set_container_label_resolver(wq_bundle_id_for_container);
        wq_set_group_label_resolver(wq_group_id_for_container);
    });
}

BOOL FFWorseQueryPrepare(void) {
    wq_bridge_register_providers();
    gWQFailure = nil;
    if (wq_worse_query_available()) return YES;
    if (wq_hotdog_available()) return YES;
    NSString *idProb = wq_hotdog_identity_problem();
    if (idProb.length > 0) {
        gWQFailure = wq_bridge_short_id_problem(idProb);
    } else {
        NSString *hs = wq_hotdog_status();
        if ([hs containsString:@"carrier"]) {
            gWQFailure = @"blobswap: no carrier (iCloud/Files folder needed)";
        } else {
            gWQFailure = hs.length ? hs : @"Sandbox access unavailable";
        }
    }
    return NO;
}

int64_t FFWorseQueryGrantPath(NSString *path, BOOL allowMissing) {
    (void)allowMissing;
    if (!path.length) return -1;
    if (wq_grant(path)) return 1;
    NSString *idProb = wq_hotdog_identity_problem();
    if (idProb.length > 0) {
        gWQFailure = wq_bridge_short_id_problem(idProb);
    } else {
        NSString *hs = wq_hotdog_status();
        if ([hs containsString:@"carrier"]) {
            gWQFailure = @"blobswap: no carrier (iCloud/Files folder needed)";
        } else {
            gWQFailure = hs.length ? hs : @"Grant failed";
        }
    }
    return -1;
}

BOOL FFWorseQueryHasSandboxAccess(void) {
    return wq_worse_query_available() || wq_hotdog_available();
}

NSString *FFWorseQueryStatusText(void) {
    if (wq_worse_query_available()) return @"WQ ACTIVE";
    if (wq_hotdog_available()) return @"HOTD0G ACTIVE";
    return wq_hotdog_status();
}

NSString *FFWorseQueryFailureReason(void) {
    if (gWQFailure.length > 0) return gWQFailure;
    NSString *idProb = wq_hotdog_identity_problem();
    if (idProb.length > 0) return wq_bridge_short_id_problem(idProb);
    NSString *hs = wq_hotdog_status();
    if ([hs containsString:@"carrier"]) {
        return @"blobswap: no carrier (iCloud/Files folder needed)";
    }
    return hs;
}

NSString *FFWorseQueryDataContainerCandidate(NSString *bundleId) {
    if (!bundleId.length) return nil;
    wq_bridge_register_providers();

    // On iOS < 26, LSApplicationProxy.dataContainerURL is real, instant (0.1ms), and uses 0 MB RAM
    if (NSProcessInfo.processInfo.operatingSystemVersion.majorVersion < 26) {
        Class proxyCls = NSClassFromString(@"LSApplicationProxy");
        SEL proxySel = NSSelectorFromString(@"applicationProxyForIdentifier:");
        if ([proxyCls respondsToSelector:proxySel]) {
            id proxy = ((id (*)(id, SEL, NSString *))objc_msgSend)(proxyCls, proxySel, bundleId);
            SEL urlSel = NSSelectorFromString(@"dataContainerURL");
            if ([proxy respondsToSelector:urlSel]) {
                NSURL *u = ((id (*)(id, SEL))objc_msgSend)(proxy, urlSel);
                if ([u isKindOfClass:NSURL.class] && u.path.length && wq_grant(u.path)) {
                    return u.path;
                }
            }
        }
    }

    NSMutableArray<NSString *> *candidates = [NSMutableArray array];

    // 1. WQLaunchServices container lookup FIRST (cached for 60s so repeat calls are 0ms)
    static NSArray<NSString *> *gCachedPaths = nil;
    static CFAbsoluteTime gCachedPathsAt = 0;
    static NSObject *gScanLock = nil;
    static dispatch_once_t lockOnce;
    dispatch_once(&lockOnce, ^{ gScanLock = [NSObject new]; });

    NSArray<NSString *> *paths = nil;
    CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
    if (gCachedPaths.count && (now - gCachedPathsAt) < 60.0) {
        paths = gCachedPaths;
    } else {
        paths = wq_ls_container_paths(nil);
        if (!paths.count && ![NSThread isMainThread]) {
            @synchronized (gScanLock) {
                paths = wq_ls_container_paths(nil);
                if (!paths.count) {
                    paths = wq_enumerate(@"/private/var/mobile/Containers/Data/Application", 0, nil, nil);
                    if (!paths.count) {
                        paths = wq_ls_container_paths(nil);
                    }
                }
            }
        }
        if (paths.count) {
            gCachedPaths = paths;
            gCachedPathsAt = now;
        }
    }
    NSString *targetLow = [bundleId lowercaseString];
    for (NSString *p in paths) {
        if (![p containsString:@"/Containers/Data/Application/"]) continue;
        NSString *bid = [[wq_bundle_id_for_container(p) ?: wq_container_label(p) lowercaseString] copy];
        if ([bid isEqualToString:targetLow] && ![candidates containsObject:p]) {
            [candidates addObject:p];
        }
    }

    // 2. Also add LSApplicationProxy dataContainerURL as a candidate (never blindly trust it first)
    Class proxyCls = NSClassFromString(@"LSApplicationProxy");
    SEL proxySel = NSSelectorFromString(@"applicationProxyForIdentifier:");
    if ([proxyCls respondsToSelector:proxySel]) {
        id proxy = ((id (*)(id, SEL, NSString *))objc_msgSend)(proxyCls, proxySel, bundleId);
        SEL urlSel = NSSelectorFromString(@"dataContainerURL");
        if ([proxy respondsToSelector:urlSel]) {
            NSURL *u = ((id (*)(id, SEL))objc_msgSend)(proxy, urlSel);
            if ([u isKindOfClass:NSURL.class] && u.path.length && ![candidates containsObject:u.path]) {
                [candidates addObject:u.path];
            }
        }
    }

    // 3. Pick the active container that actually has Documents/contentcache (using wq_list)
    NSString *fallback = nil;
    for (NSString *p in candidates) {
        if (!wq_grant(p)) continue;
        if (!fallback) fallback = p;
        NSString *cc = [p stringByAppendingPathComponent:@"Documents/contentcache"];
        if (wq_grant(cc)) {
            NSArray *items = wq_list(cc, nil);
            if (items && items.count > 0) {
                return p;
            }
        }
    }
    for (NSString *p in candidates) {
        NSString *pref = [p stringByAppendingPathComponent:[NSString stringWithFormat:@"Library/Preferences/%@.plist", bundleId]];
        if (wq_grant(pref) && wq_read(pref, 64, nil) != nil) {
            return p;
        }
    }
    return fallback ?: candidates.firstObject;
}

void FFWorseQueryResetFailure(void) {
    gWQFailure = nil;
}

BOOL FFKernelExploitSupported(void) { return YES; }
void FFKernelExploitPrepareAsync(void) {
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        if (FFWorseQueryPrepare()) {
            FFWorseQueryDataContainerCandidate(@"com.dts.freefireth");
            FFWorseQueryDataContainerCandidate(@"com.dts.freefiremax");
        }
    });
}
BOOL FFKernelExploitHasSandboxAccess(void) { return FFWorseQueryHasSandboxAccess(); }
NSString *FFKernelExploitStatusText(void) { return FFWorseQueryStatusText(); }

BOOL bs_grant_ok(const char *target) {
    NSString *p = target ? [NSString stringWithUTF8String:target] : @"/private/var/mobile/Containers/Data/Application";
    return wq_grant(p) ? YES : NO;
}

void bs_grant(const char *target) {
    bs_grant_ok(target);
}

const char *bs_last_error(void) {
    NSString *r = FFWorseQueryFailureReason();
    return r.UTF8String ?: "";
}

bool bs_has_carrier(void) {
    return wq_hotdog_has_carrier() ? true : false;
}

bool bs_save_carrier_url(NSURL *url, NSString **errOut) {
    if (!url) {
        if (errOut) *errOut = @"No folder selected";
        return false;
    }
    BOOL ok = wq_hotdog_set_carrier_url(url);
    if (!ok && errOut) {
        *errOut = wq_hotdog_status();
    }
    return ok ? true : false;
}
