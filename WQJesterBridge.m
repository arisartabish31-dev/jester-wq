#import "WQJesterBridge.h"
#import <objc/message.h>
#import <unistd.h>

static NSString *gWQFailure = nil;

BOOL FFWorseQuerySupported(void) {
    return YES; // WQAccess supports all iOS 15.0+ via worse_query or hotd0g
}

BOOL FFWorseQueryPrepare(void) {
    gWQFailure = nil;
    if (wq_worse_query_available()) return YES;
    if (wq_hotdog_available()) return YES;
    NSString *idProb = wq_hotdog_identity_problem();
    if (idProb.length > 0) {
        gWQFailure = idProb;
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
        gWQFailure = idProb;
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
    if (idProb.length > 0) return idProb;
    NSString *hs = wq_hotdog_status();
    if ([hs containsString:@"carrier"]) {
        return @"blobswap: no carrier (iCloud/Files folder needed)";
    }
    return hs;
}

NSString *FFWorseQueryDataContainerCandidate(NSString *bundleId) {
    if (!bundleId.length) return nil;
    // Try LaunchServices proxy first
    Class proxyCls = NSClassFromString(@"LSApplicationProxy");
    SEL proxySel = NSSelectorFromString(@"applicationProxyForIdentifier:");
    if ([proxyCls respondsToSelector:proxySel]) {
        id proxy = ((id (*)(id, SEL, NSString *))objc_msgSend)(proxyCls, proxySel, bundleId);
        SEL urlSel = NSSelectorFromString(@"dataContainerURL");
        if ([proxy respondsToSelector:urlSel]) {
            NSURL *u = ((id (*)(id, SEL))objc_msgSend)(proxy, urlSel);
            if ([u isKindOfClass:NSURL.class] && u.path.length) return u.path;
        }
    }
    // Try WQLaunchServices container lookup
    if (!wq_display_names_loaded()) {
        wq_load_display_names();
    }
    NSArray<NSString *> *paths = wq_ls_container_paths(nil);
    for (NSString *p in paths) {
        if ([p containsString:@"/Containers/Data/Application/"] &&
            [[wq_bundle_id_for_container(p) lowercaseString] isEqualToString:[bundleId lowercaseString]]) {
            return p;
        }
    }
    return nil;
}

void FFWorseQueryResetFailure(void) {
    gWQFailure = nil;
}

BOOL FFKernelExploitSupported(void) { return YES; }
void FFKernelExploitPrepareAsync(void) {}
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
