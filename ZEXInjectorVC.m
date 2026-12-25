#import "ZEXInjectorVC.h"
#import "WQJesterBridge.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import "ZEXFileService.h"
#import "ZXSecurity.h"
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <CFNetwork/CFNetwork.h>
#import <UserNotifications/UserNotifications.h>
#import <ifaddrs.h>
#import <net/if.h>
#import <AVFoundation/AVFoundation.h>
#import <AudioToolbox/AudioToolbox.h>
#import <QuartzCore/QuartzCore.h>
#import <ImageIO/ImageIO.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <sys/mount.h>
#import <sys/stat.h>
#import <zlib.h>

#define kServerBase ZXServerBaseURL()
#define kCfgURL     ZXServerConfigURL()
static NSString *const kSavedKey      = @"zex_auth_key_v1";
static NSString *const kSaveKeyToggle = @"zex_save_key_toggle";
static NSString *const kKeyCreatedAt  = @"zex_key_created_at";
static NSString *const kKeyExpiresAt  = @"zex_key_expires_at";
static NSString *const kKeyTier       = @"zex_key_tier";

// Symbol-salted anti-crack shield ($%@#*&!^~)
static NSString *const ZXSymSalt = @"$%@#*&!^~";
static BOOL ZXAntiCrackCheck(void) {
    if (ZXIsBeingDebugged()) return NO;
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        NSString *s = [NSString stringWithUTF8String:name].lowercaseString;
        if ([s containsString:@"frida"] || [s containsString:@"cynject"] ||
            [s containsString:@"substrate"] || [s containsString:@"substitute"] ||
            [s containsString:@"libhooker"] || [s containsString:@"cycript"]) {
            return NO;
        }
    }
    return YES;
}

#include <arpa/inet.h>
#include <sys/utsname.h>

static NSString *ZXDeviceModelName(void) {
    struct utsname u;
    uname(&u);
    NSString *code = [NSString stringWithCString:u.machine encoding:NSUTF8StringEncoding] ?: @"iPhone";
    NSDictionary *map = @{
        @"iPhone12,1":@"iPhone 11", @"iPhone12,3":@"iPhone 11 Pro", @"iPhone12,5":@"iPhone 11 Pro Max",
        @"iPhone12,8":@"iPhone SE 2",
        @"iPhone13,1":@"iPhone 12 mini", @"iPhone13,2":@"iPhone 12", @"iPhone13,3":@"iPhone 12 Pro", @"iPhone13,4":@"iPhone 12 Pro Max",
        @"iPhone14,2":@"iPhone 13 Pro", @"iPhone14,3":@"iPhone 13 Pro Max", @"iPhone14,4":@"iPhone 13 mini", @"iPhone14,5":@"iPhone 13", @"iPhone14,6":@"iPhone SE 3",
        @"iPhone14,7":@"iPhone 14", @"iPhone14,8":@"iPhone 14 Plus", @"iPhone15,2":@"iPhone 14 Pro", @"iPhone15,3":@"iPhone 14 Pro Max",
        @"iPhone15,4":@"iPhone 15", @"iPhone15,5":@"iPhone 15 Plus", @"iPhone16,1":@"iPhone 15 Pro", @"iPhone16,2":@"iPhone 15 Pro Max",
        @"iPhone17,1":@"iPhone 16 Pro", @"iPhone17,2":@"iPhone 16 Pro Max", @"iPhone17,3":@"iPhone 16", @"iPhone17,4":@"iPhone 16 Plus", @"iPhone17,5":@"iPhone 16e",
        @"iPhone18,1":@"iPhone 17 Pro", @"iPhone18,2":@"iPhone 17 Pro Max", @"iPhone18,3":@"iPhone 17", @"iPhone18,4":@"iPhone 17 Air"
    };
    return map[code] ?: code;
}

static BOOL ZXIsVPNOrProxyActive(void) {
    NSMutableSet<NSString *> *scopedVpnIfs = [NSMutableSet set];
    CFDictionaryRef proxyRef = CFNetworkCopySystemProxySettings();
    if (proxyRef) {
        NSDictionary *proxy = (__bridge_transfer NSDictionary *)proxyRef;
        if (([proxy[@"HTTPEnable"] boolValue] && [proxy[@"HTTPProxy"] length] > 0) ||
            ([proxy[@"HTTPSEnable"] boolValue] && [proxy[@"HTTPSProxy"] length] > 0) ||
            ([proxy[@"SOCKSEnable"] boolValue] && [proxy[@"SOCKSProxy"] length] > 0)) {
            return YES;
        }
        NSDictionary *scoped = proxy[@"__SCOPED__"];
        if ([scoped isKindOfClass:NSDictionary.class]) {
            for (NSString *ifName in scoped.allKeys) {
                NSString *low = ifName.lowercaseString;
                NSDictionary *ifCfg = scoped[ifName];
                if ([ifCfg isKindOfClass:NSDictionary.class] &&
                    (([ifCfg[@"HTTPEnable"] boolValue] && [ifCfg[@"HTTPProxy"] length] > 0) ||
                     ([ifCfg[@"HTTPSEnable"] boolValue] && [ifCfg[@"HTTPSProxy"] length] > 0) ||
                     ([ifCfg[@"SOCKSEnable"] boolValue] && [ifCfg[@"SOCKSProxy"] length] > 0))) {
                    return YES;
                }
                if ([low hasPrefix:@"tap"] || [low hasPrefix:@"tun"] || [low hasPrefix:@"ppp"] ||
                    [low hasPrefix:@"ipsec"] || [low hasPrefix:@"utun"]) {
                    [scopedVpnIfs addObject:low];
                }
            }
        }
    }
    if (scopedVpnIfs.count == 0) return NO;
    struct ifaddrs *interfaces = NULL;
    BOOL vpnFound = NO;
    if (getifaddrs(&interfaces) == 0) {
        for (struct ifaddrs *cur = interfaces; cur != NULL; cur = cur->ifa_next) {
            if (!(cur->ifa_flags & IFF_UP) || !(cur->ifa_flags & IFF_RUNNING) || !(cur->ifa_flags & IFF_POINTOPOINT) || !cur->ifa_name) continue;
            NSString *ifName = [NSString stringWithUTF8String:cur->ifa_name].lowercaseString;
            if (![scopedVpnIfs containsObject:ifName]) continue;
            if ([ifName hasPrefix:@"ppp"] || [ifName hasPrefix:@"tun"] || [ifName hasPrefix:@"tap"]) {
                vpnFound = YES; break;
            }
            if (cur->ifa_addr && cur->ifa_addr->sa_family == AF_INET) {
                struct sockaddr_in *sin = (struct sockaddr_in *)cur->ifa_addr;
                uint32_t ip = ntohl(sin->sin_addr.s_addr);
                uint8_t b1 = (ip >> 24) & 0xFF, b2 = (ip >> 16) & 0xFF;
                if (b1 != 127 && !(b1 == 169 && b2 == 254)) {
                    vpnFound = YES; break;
                }
            }
        }
        freeifaddrs(interfaces);
    }
    return vpnFound;
}

// Keychain-backed persistent HWID (survives uninstall & reinstall!)
static NSString* ZXGetHWID(void) {
    static NSString *cachedHwid = nil;
    if (cachedHwid.length) return cachedHwid;
    NSString *svc = @"com.jester.external.perm.id";
    NSString *acc = @"jester_device_hwid_v1";
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: svc,
        (__bridge id)kSecAttrAccount: acc,
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne
    };
    CFTypeRef result = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &result) == errSecSuccess && result) {
        NSData *d = (__bridge_transfer NSData *)result;
        NSString *kcId = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
        if (kcId.length >= 16) {
            cachedHwid = kcId;
            return cachedHwid;
        }
    }
    NSString *udKey = @"com.bankai.injector.hwid";
    NSString *hwid = [[NSUserDefaults standardUserDefaults] stringForKey:udKey];
    if (!hwid.length) {
        NSString *vendor = [UIDevice currentDevice].identifierForVendor.UUIDString;
        if (!vendor.length) vendor = [[NSUUID UUID] UUIDString];
        hwid = [vendor stringByReplacingOccurrencesOfString:@"-" withString:@""].lowercaseString;
    }
    NSData *valData = [hwid dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *addQ = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: svc,
        (__bridge id)kSecAttrAccount: acc,
        (__bridge id)kSecValueData: valData,
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    };
    SecItemDelete((__bridge CFDictionaryRef)@{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: svc,
        (__bridge id)kSecAttrAccount: acc
    });
    SecItemAdd((__bridge CFDictionaryRef)addQ, NULL);
    [[NSUserDefaults standardUserDefaults] setObject:hwid forKey:udKey];
    [[NSUserDefaults standardUserDefaults] synchronize];
    cachedHwid = hwid;
    return cachedHwid;
}

#define ZXBg      [UIColor colorWithRed:.02 green:.02 blue:.03 alpha:1]
#define ZXRed     [UIColor colorWithRed:0.78 green:0.06 blue:0.16 alpha:1]
#define ZXRedDim  [UIColor colorWithRed:0.55 green:0.03 blue:0.10 alpha:0.18]
#define ZXGlass   [UIColor colorWithWhite:1 alpha:.05]
#define ZXBorder  [UIColor colorWithWhite:1 alpha:.08]
#define ZXGray    [UIColor colorWithWhite:.5 alpha:1]
#define ZXGreen   [UIColor colorWithRed:.18 green:.84 blue:.40 alpha:1]

static NSMutableDictionary<NSString*,AVAudioPlayer*>*_gAudio;
static void ZXStopSlotSounds(void) {
    if (!NSThread.isMainThread) {
        dispatch_async(dispatch_get_main_queue(), ^{ ZXStopSlotSounds(); });
        return;
    }
    if (!_gAudio) return;
    @try {
        for (NSString *k in [_gAudio.allKeys copy]) {
            if (![k isEqualToString:@"welcome_jester"]) {
                AVAudioPlayer *prev = _gAudio[k];
                if (prev.isPlaying) [prev stop];
                [_gAudio removeObjectForKey:k];
            }
        }
    } @catch (NSException *ex) {}
}
static void ZXPlayFileAtPath(NSString *path, NSString *key) {
    if (!path.length) return;
    if ([[NSUserDefaults standardUserDefaults] boolForKey:@"jester_sound_muted"]) return;
    if (!NSThread.isMainThread) {
        NSString *pCopy = [path copy], *kCopy = [key copy];
        dispatch_async(dispatch_get_main_queue(), ^{ ZXPlayFileAtPath(pCopy, kCopy); });
        return;
    }
    @try {
        if (!_gAudio) _gAudio = [NSMutableDictionary dictionary];
        ZXStopSlotSounds();
        NSError *e = nil;
        AVAudioPlayer *pl = [[AVAudioPlayer alloc] initWithContentsOfURL:[NSURL fileURLWithPath:path] error:&e];
        if (pl && !e) {
            pl.volume = 1.0;
            [_gAudio setObject:pl forKey:(key ?: path.lastPathComponent)];
            [pl play];
        }
    } @catch (NSException *ex) {}
}
static void ZXPlay(NSString*n){
    if (!n.length) return;
    if ([[NSUserDefaults standardUserDefaults] boolForKey:@"jester_sound_muted"]) return;
    if (!NSThread.isMainThread) {
        NSString *nCopy = [n copy];
        dispatch_async(dispatch_get_main_queue(), ^{ ZXPlay(nCopy); });
        return;
    }
    @try {
        if(!_gAudio)_gAudio=[NSMutableDictionary dictionary];
        if (![n isEqualToString:@"welcome_jester"]) ZXStopSlotSounds();
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *p = nil;
        for (NSString *ext in @[@"mp3", @"wav"]) {
            NSString *cust = [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"jester_sound_%@.%@", n, ext]];
            if ([[NSFileManager defaultManager] fileExistsAtPath:cust]) { p = cust; break; }
        }
        if (!p) {
            for (NSString *ext in @[@"wav", @"mp3"]) {
                NSString *bnd = [[NSBundle mainBundle] pathForResource:n ofType:ext];
                if (bnd.length) { p = bnd; break; }
            }
        }
        if(p){
            NSError*e=nil;AVAudioPlayer*pl=[[AVAudioPlayer alloc]initWithContentsOfURL:[NSURL fileURLWithPath:p] error:&e];
            if(pl&&!e){pl.volume=1;[_gAudio setObject:pl forKey:n];[pl play];return;}
        }
    } @catch (NSException *ex) {}
    if([n isEqualToString:@"remove"])AudioServicesPlaySystemSound(1104);
    else if([n isEqualToString:@"activate"])AudioServicesPlaySystemSound(1100);
    else AudioServicesPlaySystemSound(1057);
}
static void ZXPlaySlotSound(NSString *soundUrl, NSInteger opt, NSInteger slotId, BOOL isBypass) {
    if ([[NSUserDefaults standardUserDefaults] boolForKey:@"jester_sound_muted"]) return;
    NSString *fallbackName = isBypass ? @"remove" : @"activate";
    if (soundUrl.length > 0) {
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *ext = [soundUrl.lowercaseString containsString:@".mp3"] ? @"mp3" : @"wav";
        NSString *dest = [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"jester_slot_snd_%ld_%ld.%@", (long)opt, (long)slotId, ext]];
        NSString *udKey = [NSString stringWithFormat:@"jester_slot_snd_url_%ld_%ld", (long)opt, (long)slotId];
        NSString *prev = [[NSUserDefaults standardUserDefaults] stringForKey:udKey] ?: @"";
        if ([prev isEqualToString:soundUrl] && [[NSFileManager defaultManager] fileExistsAtPath:dest]) {
            ZXPlayFileAtPath(dest, udKey);
            return;
        }
        NSURL *u = [NSURL URLWithString:soundUrl];
        if (u) {
            NSMutableURLRequest *sReq = [NSMutableURLRequest requestWithURL:u];
            [sReq setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
            [[ZXSecureSession() dataTaskWithRequest:sReq completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
                NSInteger sc = [r isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)r).statusCode : 200;
                if (sc == 200 && d.length > 64 && !e && [d writeToFile:dest atomically:YES]) {
                    [[NSUserDefaults standardUserDefaults] setObject:soundUrl forKey:udKey];
                    dispatch_async(dispatch_get_main_queue(), ^{ ZXPlayFileAtPath(dest, udKey); });
                } else {
                    dispatch_async(dispatch_get_main_queue(), ^{ ZXPlay(fallbackName); });
                }
            }] resume];
            return;
        }
    }
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    for (NSString *ext in @[@"mp3", @"wav"]) {
        NSString *optCust = [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"jester_sound_opt%ld.%@", (long)opt, ext]];
        if ([[NSFileManager defaultManager] fileExistsAtPath:optCust]) {
            ZXPlayFileAtPath(optCust, [NSString stringWithFormat:@"opt%ld", (long)opt]);
            return;
        }
    }
    ZXPlay(fallbackName);
}
static UIView* ZXGlassView(CGFloat r){
    UIView*v=[UIView new];v.backgroundColor=ZXGlass;v.layer.cornerRadius=r;
    v.layer.masksToBounds=YES;v.layer.borderWidth=.7;v.layer.borderColor=ZXBorder.CGColor;return v;
}
static void ZXRedGlow(UIView*v,CGFloat r){
    v.layer.shadowColor=ZXRed.CGColor;v.layer.shadowOpacity=.3;
    v.layer.shadowRadius=r;v.layer.shadowOffset=CGSizeZero;
}
static void ZXAddTouchAnimation(UIButton *btn) {
    if (!btn) return;
    objc_setAssociatedObject(btn, "ZXTouchAnim", @"1", OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static BOOL ZXBlobSwapReady = NO;

static BOOL ZXEnsureDirGranted(NSString *dir) {
    if (!dir.length || [dir isEqualToString:@"/"]) return NO;
    NSFileManager *fm = NSFileManager.defaultManager;
    if (ZXBlobSwapReady) {
        return [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil] || [fm fileExistsAtPath:dir];
    }
    if ([fm fileExistsAtPath:dir]) {
        if (FFWorseQuerySupported()) FFWorseQueryGrantPath(dir, NO);
        return YES;
    }
    NSString *parent = [dir stringByDeletingLastPathComponent];
    if (parent.length > 1 && ![parent isEqualToString:@"/private/var/mobile/Containers/Data/Application"]) {
        ZXEnsureDirGranted(parent);
    }
    if (FFWorseQuerySupported()) {
        FFWorseQueryGrantPath(dir, YES);
    }
    BOOL ok = [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    if (FFWorseQuerySupported()) {
        if (![fm fileExistsAtPath:dir]) {
            ok = wq_create_dir(dir, nil);
        }
        FFWorseQueryGrantPath(dir, NO);
    }
    return ok || [fm fileExistsAtPath:dir];
}

static NSString *ZXContainerTagForPath(NSString *path) {
    NSRange r = [path rangeOfString:@"/Containers/Data/Application/"];
    if (r.location != NSNotFound) {
        NSString *rest = [path substringFromIndex:NSMaxRange(r)];
        NSString *uuid = rest.pathComponents.firstObject;
        if (uuid.length >= 4) return [uuid substringToIndex:4];
    }
    return @"????";
}

static BOOL ZXEnsureBlobSwapAccess(void) {
    @synchronized ([NSFileManager class]) {
        if (ZXBlobSwapReady) return YES;
        const char *apps = "/private/var/mobile/Containers/Data/Application";
        if (access(apps, R_OK) == 0 || bs_grant_ok(apps)) {
            ZXBlobSwapReady = YES;
            return YES;
        }
        return NO;
    }
}

@interface ZXCarrierPickerHelper : NSObject <UIDocumentPickerDelegate>
@property (nonatomic, weak) UIViewController *hostVC;
@property (nonatomic, assign) BOOL active;
@end

@implementation ZXCarrierPickerHelper
+ (instancetype)shared {
    static ZXCarrierPickerHelper *h;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ h = [ZXCarrierPickerHelper new]; });
    return h;
}
- (void)presentFrom:(UIViewController *)vc {
    if (!vc || self.active) return;
    self.active = YES;
    self.hostVC = vc;
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"iCloud Drive Permission"
                                                              message:@"iCloud Drive ke liye neeche se koi bhi option chuno (ek baar)."
                                                       preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"Pick Any iCloud File (1-Tap)" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
        UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[UTTypeItem] asCopy:NO];
        picker.delegate = self;
        picker.allowsMultipleSelection = NO;
        [vc presentViewController:picker animated:YES completion:nil];
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"Save Carrier File to iCloud" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
        NSString *tmpPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"jester_carrier.txt"];
        [@"jester" writeToFile:tmpPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        NSURL *tmpURL = [NSURL fileURLWithPath:tmpPath];
        UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc] initForExportingURLs:@[tmpURL] asCopy:YES];
        picker.delegate = self;
        [vc presentViewController:picker animated:YES completion:nil];
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:^(UIAlertAction *a) {
        self.active = NO;
    }]];
    [vc presentViewController:ac animated:YES completion:nil];
}
- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
    self.active = NO;
}
- (void)handlePickedURL:(NSURL *)url fromHost:(UIViewController *)host {
    NSString *err = nil;
    BOOL saved = url ? bs_save_carrier_url(url, &err) : NO;
    if (!url && !err.length) err = @"No URL returned by picker";
    if (saved) {
        ZXBlobSwapReady = NO;
    }
    void (^presentWhenReady)(int) = nil;
    __block void (^weakPresent)(int);
    weakPresent = ^(int attempt) {
        if (!host) return;
        if (host.presentedViewController && attempt < 10) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.15 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                weakPresent(attempt + 1);
            });
            return;
        }
        void (^doShow)(void) = ^{
            if (saved) {
                UIAlertController *ok = [UIAlertController alertControllerWithTitle:@"Carrier Saved"
                                                                          message:@"Ab slot dubara ON karo."
                                                                   preferredStyle:UIAlertControllerStyleAlert];
                [ok addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
                [host presentViewController:ok animated:YES completion:nil];
            } else {
                NSString *msg = [NSString stringWithFormat:@"iCloud Drive ke andar ka folder select karo (On My iPhone nahi).\n%@", err ?: @""];
                UIAlertController *fail = [UIAlertController alertControllerWithTitle:@"Carrier Failed"
                                                                            message:msg
                                                                     preferredStyle:UIAlertControllerStyleAlert];
                [fail addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
                [host presentViewController:fail animated:YES completion:nil];
            }
        };
        if (host.presentedViewController) {
            [host dismissViewControllerAnimated:NO completion:doShow];
        } else {
            doShow();
        }
    };
    presentWhenReady = weakPresent;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.35 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        presentWhenReady(0);
    });
}
- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    self.active = NO;
    UIViewController *host = self.hostVC ?: controller.presentingViewController;
    [self handlePickedURL:urls.firstObject fromHost:host];
}
- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentAtURL:(NSURL *)url {
    self.active = NO;
    UIViewController *host = self.hostVC ?: controller.presentingViewController;
    [self handlePickedURL:url fromHost:host];
}
@end

static void ZXMaybePromptCarrierPicker(UIViewController *vc, NSString *errMsg) {
    if (!vc) return;
    NSString *expectedBid = FFWorseQueryExpectedBundleID();
    if (expectedBid.length > 0 || [errMsg containsString:@"Bundle ID mismatch"]) {
        NSString *bidToCopy = expectedBid.length > 0 ? expectedBid : @"";
        dispatch_async(dispatch_get_main_queue(), ^{
            NSString *msg = bidToCopy.length > 0
                ? [NSString stringWithFormat:@"Your certificate signed this app as:\n\n%@\n\nIn ESign / GBox:\n1. Turn OFF App Clone\n2. Set Bundle Identifier to: %@\n3. Turn OFF 'Remove mobileprovision after signing'\n4. Re-sign & install.", bidToCopy, bidToCopy]
                : @"Bundle ID does not match your certificate's provisioning profile. Turn OFF App Clone and match the profile's Bundle Identifier in ESign.";
            UIAlertController *al = [UIAlertController alertControllerWithTitle:@"Bundle ID Mismatch"
                                                                       message:msg
                                                                preferredStyle:UIAlertControllerStyleAlert];
            if (bidToCopy.length > 0) {
                [al addAction:[UIAlertAction actionWithTitle:[NSString stringWithFormat:@"Copy \"%@\"", bidToCopy]
                                                       style:UIAlertActionStyleDefault
                                                     handler:^(__unused UIAlertAction *a) {
                    [UIPasteboard generalPasteboard].string = bidToCopy;
                }]];
            }
            [al addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleCancel handler:nil]];
            [vc presentViewController:al animated:YES completion:nil];
        });
        return;
    }
    if (![errMsg containsString:@"no carrier"]) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        [[ZXCarrierPickerHelper shared] presentFrom:vc];
    });
}

static BOOL ZXWriteDataToTarget(NSString *dest, NSData *data, NSString **diagOut, NSString **errOut) {
    if (!dest.length || !data) return NO;
    NSString *dir = [dest stringByDeletingLastPathComponent];
    NSFileManager *fm = NSFileManager.defaultManager;
    [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    ZXEnsureDirGranted(dir);
    struct stat stBefore;
    int existed = (lstat(dest.fileSystemRepresentation, &stBefore) == 0) ? 1 : 0;
    NSString *tag = ZXContainerTagForPath(dest);

    if (ZXEnsureBlobSwapAccess()) {
        NSError *bsErr = nil;
        if ([data writeToFile:dest options:0 error:&bsErr]) {
            if (diagOut) *diagOut = [NSString stringWithFormat:@"bs_w ex=%d %luB %@", existed, (unsigned long)data.length, tag];
            return YES;
        }
        [fm removeItemAtPath:dest error:nil];
        bsErr = nil;
        if ([data writeToFile:dest options:0 error:&bsErr]) {
            if (diagOut) *diagOut = [NSString stringWithFormat:@"bs_r ex=%d %luB %@", existed, (unsigned long)data.length, tag];
            return YES;
        }
        FILE *fp = fopen(dest.fileSystemRepresentation, "wb");
        if (fp) {
            size_t w = fwrite(data.bytes, 1, data.length, fp);
            fclose(fp);
            if (w == data.length) {
                if (diagOut) *diagOut = [NSString stringWithFormat:@"bs_c ex=%d %luB %@", existed, (unsigned long)data.length, tag];
                return YES;
            }
        }
    }

    if (FFWorseQuerySupported()) {
        NSString *wqErr = nil;
        if (wq_write(dest, data, &wqErr)) {
            if (diagOut) *diagOut = [NSString stringWithFormat:@"wq_w ex=%d %luB %@", existed, (unsigned long)data.length, tag];
            return YES;
        }
        NSString *createErr = nil;
        if (wq_create_file(dest, data, &createErr)) {
            if (diagOut) *diagOut = [NSString stringWithFormat:@"wq_c ex=%d %luB %@", existed, (unsigned long)data.length, tag];
            return YES;
        }
        NSError *writeErr = nil;
        if ([data writeToFile:dest options:0 error:&writeErr]) {
            if (diagOut) *diagOut = [NSString stringWithFormat:@"wt ex=%d %luB %@", existed, (unsigned long)data.length, tag];
            return YES;
        }
        if (errOut) {
            *errOut = createErr.length ? createErr : (wqErr.length ? wqErr : (writeErr.localizedDescription ?: @"Write failed"));
        }
        return NO;
    }

    NSError *writeErr = nil;
    BOOL ok = [data writeToFile:dest options:NSDataWritingAtomic error:&writeErr];
    if (!ok) {
        [NSFileManager.defaultManager removeItemAtPath:dest error:nil];
        writeErr = nil;
        ok = [data writeToFile:dest options:0 error:&writeErr];
    }
    if (ok && diagOut) *diagOut = [NSString stringWithFormat:@"std ex=%d %luB %@", existed, (unsigned long)data.length, tag];
    if (!ok && errOut) {
        *errOut = writeErr.localizedDescription ?: @"Write failed";
    }
    return ok;
}

static NSString *ZXBackupDirForSlot(NSString *mode, NSInteger opt, NSInteger slotId) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *root = [docs stringByAppendingPathComponent:@"ZEX_ORG_BACKUPS"];
    NSString *key = [NSString stringWithFormat:@"%@_opt%ld_slot%ld", mode.length ? mode : @"FFTH", (long)opt, (long)slotId];
    return [root stringByAppendingPathComponent:key];
}

static void ZXBackupOriginalFileIfNeeded(NSString *destPath, NSString *mode, NSInteger opt, NSInteger slotId) {
    if (!destPath.length) return;
    NSString *bakDir = ZXBackupDirForSlot(mode, opt, slotId);
    NSFileManager *fm = NSFileManager.defaultManager;
    [fm createDirectoryAtPath:bakDir withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *manifestPath = [bakDir stringByAppendingPathComponent:@"manifest.plist"];
    NSMutableDictionary *manifest = [NSMutableDictionary dictionaryWithContentsOfFile:manifestPath] ?: [NSMutableDictionary dictionary];
    if (manifest[destPath]) return; // Keep true original backup, never overwrite with modded file

    if (FFWorseQuerySupported()) {
        FFWorseQueryGrantPath([destPath stringByDeletingLastPathComponent], NO);
    }
    NSData *origData = nil;
    if (FFWorseQuerySupported()) {
        origData = wq_read(destPath, 128 * 1024 * 1024, nil);
    }
    if (!origData && [fm fileExistsAtPath:destPath]) {
        origData = [NSData dataWithContentsOfFile:destPath];
    }
    if (origData) {
        NSString *bakName = [NSString stringWithFormat:@"bak_%lu.bin", (unsigned long)manifest.count];
        NSString *bakPath = [bakDir stringByAppendingPathComponent:bakName];
        if ([origData writeToFile:bakPath atomically:YES]) {
            manifest[destPath] = @{@"existed": @YES, @"file": bakName};
        }
    } else {
        manifest[destPath] = @{@"existed": @NO};
    }
    [manifest writeToFile:manifestPath atomically:YES];
}

static BOOL ZXRestoreOriginalFilesForSlot(NSString *mode, NSInteger opt, NSInteger slotId, NSInteger *restoredCountOut) {
    NSString *bakDir = ZXBackupDirForSlot(mode, opt, slotId);
    NSString *manifestPath = [bakDir stringByAppendingPathComponent:@"manifest.plist"];
    NSDictionary *manifest = [NSDictionary dictionaryWithContentsOfFile:manifestPath];
    if (!manifest.count) return NO;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSInteger count = 0;
    for (NSString *destPath in manifest) {
        NSDictionary *entry = manifest[destPath];
        if (![entry isKindOfClass:NSDictionary.class]) continue;
        if ([entry[@"existed"] boolValue]) {
            NSString *bakName = entry[@"file"];
            NSString *bakPath = [bakDir stringByAppendingPathComponent:bakName ?: @""];
            NSData *origData = [NSData dataWithContentsOfFile:bakPath];
            if (origData && ZXWriteDataToTarget(destPath, origData, nil, nil)) {
                count++;
            }
        } else {
            BOOL delOk = NO;
            if (FFWorseQuerySupported()) {
                delOk = wq_delete(destPath, nil);
            }
            if (!delOk) {
                delOk = [fm removeItemAtPath:destPath error:nil];
            }
            if (delOk || ![fm fileExistsAtPath:destPath]) count++;
        }
    }
    if (count > 0) {
        [fm removeItemAtPath:bakDir error:nil];
    }
    if (restoredCountOut) *restoredCountOut = count;
    return count > 0;
}

static BOOL ZXExtractZipFileWithBackup(NSString *zipPath, NSString *destDir, NSString *mode, NSInteger opt, NSInteger slotId) {
    NSData *data = [NSData dataWithContentsOfFile:zipPath];
    if (!data || data.length < 22) return NO;
    ZXEnsureDirGranted(destDir);
    
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    NSUInteger len = data.length;
    
    // Find End of Central Directory (EOCD) signature 0x06054b50
    NSUInteger eocdPos = 0;
    for (NSInteger i = (NSInteger)len - 22; i >= 0; i--) {
        if (bytes[i] == 0x50 && bytes[i+1] == 0x4b && bytes[i+2] == 0x05 && bytes[i+3] == 0x06) {
            eocdPos = (NSUInteger)i;
            break;
        }
    }
    if (eocdPos == 0) return NO;
    
    uint16_t entriesCount = bytes[eocdPos + 10] | (bytes[eocdPos + 11] << 8);
    uint32_t cdOffset = bytes[eocdPos + 16] | (bytes[eocdPos + 17] << 8) | (bytes[eocdPos + 18] << 16) | (bytes[eocdPos + 19] << 24);
    
    NSUInteger curr = cdOffset;
    BOOL extractedAny = NO;
    for (uint16_t idx = 0; idx < entriesCount; idx++) {
        if (curr + 46 > len) break;
        if (bytes[curr] != 0x50 || bytes[curr+1] != 0x4b || bytes[curr+2] != 0x01 || bytes[curr+3] != 0x02) break;
        
        uint16_t compMethod = bytes[curr + 10] | (bytes[curr + 11] << 8);
        uint32_t compSize = bytes[curr + 20] | (bytes[curr + 21] << 8) | (bytes[curr + 22] << 16) | (bytes[curr + 23] << 24);
        uint32_t uncompSize = bytes[curr + 24] | (bytes[curr + 25] << 8) | (bytes[curr + 26] << 16) | (bytes[curr + 27] << 24);
        uint16_t nameLen = bytes[curr + 28] | (bytes[curr + 29] << 8);
        uint16_t extraLen = bytes[curr + 30] | (bytes[curr + 31] << 8);
        uint16_t commentLen = bytes[curr + 32] | (bytes[curr + 33] << 8);
        uint32_t localHeaderOffset = bytes[curr + 42] | (bytes[curr + 43] << 8) | (bytes[curr + 44] << 16) | (bytes[curr + 45] << 24);
        
        if (curr + 46 + nameLen > len) break;
        NSString *fileName = [[NSString alloc] initWithBytes:&bytes[curr + 46] length:nameLen encoding:NSUTF8StringEncoding];
        if (!fileName) fileName = [[NSString alloc] initWithBytes:&bytes[curr + 46] length:nameLen encoding:NSASCIIStringEncoding];
        
        curr += 46 + nameLen + extraLen + commentLen;
        
        if (!fileName.length || [fileName hasSuffix:@"/"] || [fileName containsString:@"__MACOSX"]) continue;
        
        // Locate local file header
        NSUInteger locHeader = localHeaderOffset;
        if (locHeader + 30 > len) continue;
        if (bytes[locHeader] != 0x50 || bytes[locHeader+1] != 0x4b || bytes[locHeader+2] != 0x03 || bytes[locHeader+3] != 0x04) continue;
        
        uint16_t locNameLen = bytes[locHeader + 26] | (bytes[locHeader + 27] << 8);
        uint16_t locExtraLen = bytes[locHeader + 28] | (bytes[locHeader + 29] << 8);
        NSUInteger fileDataPos = locHeader + 30 + locNameLen + locExtraLen;
        
        if (fileDataPos + compSize > len) continue;
        
        NSData *extractedData = nil;
        if (compMethod == 0) {
            extractedData = [NSData dataWithBytes:&bytes[fileDataPos] length:compSize];
        } else if (compMethod == 8) {
            NSMutableData *decomp = [NSMutableData dataWithLength:uncompSize];
            z_stream strm;
            memset(&strm, 0, sizeof(strm));
            strm.next_in = (Bytef *)&bytes[fileDataPos];
            strm.avail_in = (uInt)compSize;
            strm.next_out = (Bytef *)decomp.mutableBytes;
            strm.avail_out = (uInt)uncompSize;
            
            if (inflateInit2(&strm, -MAX_WBITS) == Z_OK) {
                int ret = inflate(&strm, Z_FINISH);
                inflateEnd(&strm);
                if (ret == Z_STREAM_END || ret == Z_OK) {
                    extractedData = decomp;
                }
            }
        }
        
        if (extractedData && extractedData.length > 0) {
            NSString *cleanName = fileName.lastPathComponent;
            NSString *outFilePath = [destDir stringByAppendingPathComponent:cleanName];
            if (slotId > 0) ZXBackupOriginalFileIfNeeded(outFilePath, mode, opt, slotId);
            BOOL wOk = ZXWriteDataToTarget(outFilePath, extractedData, nil, nil);
            if (wOk && FFWorseQuerySupported()) {
                NSData *rb = wq_read(outFilePath, extractedData.length + 4096, nil);
                if (!rb || ![rb isEqualToData:extractedData]) {
                    wq_delete(outFilePath, nil);
                    wOk = wq_create_file(outFilePath, extractedData, nil);
                }
            }
            if (wOk) {
                extractedAny = YES;
            }
        }
    }
    return extractedAny;
}

static BOOL ZXExtractZipFile(NSString *zipPath, NSString *destDir) {
    return ZXExtractZipFileWithBackup(zipPath, destDir, nil, 0, 0);
}

@interface ZXSlot : NSObject
@property NSInteger slotId;
@property NSString *name,*desc,*fileUrl,*fileName,*imageUrl,*soundUrl,*tier;
@property NSString *ffthPath,*ffmaxPath,*subPath,*directPath;
@property BOOL locked;
@end
@implementation ZXSlot @end

@interface ZXConfig : NSObject
@property NSString *version,*telegram,*appName;
@property NSString *opt1Name,*opt2Name,*opt3Name,*opt4Name,*opt5Name;
@property NSString *opt1Note,*opt2Note,*bgVideoUrl;
@property NSDictionary<NSString*,NSString*> *soundUrls;
@property NSString *rm1Name,*rm2Name,*rm1ffth,*rm1ffmax,*rm2ffth,*rm2ffmax;
@property NSArray<ZXSlot*>*opt1,*opt2,*opt3,*opt4,*opt5;
@property BOOL maintenance, deviceBanned, channelGateEnabled;
@property NSString *notice;
@property NSArray<NSDictionary*> *notifications;
@property NSString *maintMsg;
@property NSString *officialChannel;
@property BOOL opt1Locked, opt2Locked, opt3Locked, opt4Locked, opt5Locked;
+(void)fetch:(void(^)(ZXConfig*,NSError*))cb;
@end
@implementation ZXConfig
+(ZXSlot*)slotFrom:(NSDictionary*)d{
    ZXSlot*s=[ZXSlot new];
    s.slotId=[d[@"id"]integerValue];
    s.name=d[@"name"]?:@"Slot";s.desc=d[@"description"]?:@"";
    
    NSString *rawFileUrl = d[@"fileUrl"]?:@"";
    if (rawFileUrl.length > 0) {
        rawFileUrl = [rawFileUrl stringByReplacingOccurrencesOfString:@"http://144.172.105.169:9008" withString:kServerBase];
        rawFileUrl = [rawFileUrl stringByReplacingOccurrencesOfString:@"http://144.172.105.169:9009" withString:kServerBase];
        rawFileUrl = [rawFileUrl stringByReplacingOccurrencesOfString:@"http://144.172.105.169" withString:kServerBase];
    }
    s.fileUrl = rawFileUrl;
    s.fileName=d[@"fileName"]?:@"file";
    
    NSString *rawImgUrl = d[@"imageUrl"]?:@"";
    if (rawImgUrl.length > 0) {
        rawImgUrl = [rawImgUrl stringByReplacingOccurrencesOfString:@"http://144.172.105.169:9008" withString:kServerBase];
        rawImgUrl = [rawImgUrl stringByReplacingOccurrencesOfString:@"http://144.172.105.169:9009" withString:kServerBase];
        rawImgUrl = [rawImgUrl stringByReplacingOccurrencesOfString:@"http://144.172.105.169" withString:kServerBase];
    }
    s.imageUrl = rawImgUrl;
    s.soundUrl = [d[@"soundUrl"] isKindOfClass:NSString.class] ? d[@"soundUrl"] : @"";
    
    s.ffthPath=d[@"ffthPath"]?:@"";s.ffmaxPath=d[@"ffmaxPath"]?:@"";
    s.subPath=d[@"subPath"]?:@"";s.directPath=d[@"directPath"]?:@"";
    s.tier=[d[@"tier"] isKindOfClass:NSString.class] ? [d[@"tier"] lowercaseString] : ([d[@"access"] isKindOfClass:NSString.class] ? [d[@"access"] lowercaseString] : @"user");
    s.locked=[d[@"locked"]boolValue];
    return s;
}
+(void)fetch:(void(^)(ZXConfig*,NSError*))cb{
    NSString *tsUrl = [NSString stringWithFormat:@"%@?device=%@&t=%ld", kCfgURL, ZXGetHWID(), (long)[[NSDate date] timeIntervalSince1970]];
    NSMutableURLRequest*req=[NSMutableURLRequest requestWithURL:[NSURL URLWithString:tsUrl]];
    [req setCachePolicy:NSURLRequestReloadIgnoringLocalAndRemoteCacheData];
    [req setValue:@"no-cache, no-store, must-revalidate" forHTTPHeaderField:@"Cache-Control"];
    [req setValue:@"no-cache" forHTTPHeaderField:@"Pragma"];
    ZXSignRequest(req, ZXGetHWID());
    [[ZXSecureSession()dataTaskWithRequest:req completionHandler:^(NSData*d,NSURLResponse*r,NSError*e){
        if(!d||e){dispatch_async(dispatch_get_main_queue(),^{cb(nil,e);});return;}
        NSDictionary*j=[NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
        if(!j){dispatch_async(dispatch_get_main_queue(),^{cb(nil,nil);});return;}
        ZXConfig*c=[ZXConfig new];
        c.version=j[@"version"]?:@"1.0";c.telegram=j[@"telegram"]?:@"";
        NSString *rawApp = [j[@"appName"] isKindOfClass:NSString.class] ? j[@"appName"] : @"";
        c.appName = (rawApp.length > 0 && ![rawApp.uppercaseString containsString:@"ZEX EXTERNAL"]) ? rawApp : @"JESTER EXTERNAL";
        c.opt1Name=j[@"option1Name"]?:@"OPTION 1";
        c.opt2Name=j[@"option2Name"]?:@"LOCATION";
        c.opt3Name=j[@"option3Name"]?:@"OPTION 3";
        c.opt4Name=j[@"option4Name"]?:@"OPTION 4";
        c.opt5Name=j[@"option5Name"]?:@"EXTRA";
                c.maintenance=[j[@"maintenance"]boolValue];
        c.deviceBanned=[j[@"deviceBanned"]boolValue];
        c.notice=[j[@"notice"] isKindOfClass:NSString.class] ? j[@"notice"] : @"";
        c.notifications=[j[@"notifications"] isKindOfClass:NSArray.class] ? j[@"notifications"] : @[];
        c.maintMsg=j[@"maintenanceMessage"]?:j[@"message"]?:@"ipa is on maintenance wait for fix";
        c.officialChannel = @"https://whatsapp.com/channel/0029VbEuKwcBKfi9exf7ow3T";
        c.channelGateEnabled = [j[@"channelGateEnabled"] boolValue];
        c.opt1Locked=[j[@"option1Locked"]boolValue];
        c.opt2Locked=[j[@"option2Locked"]boolValue];
        c.opt3Locked=[j[@"option3Locked"]boolValue];
        c.opt4Locked=[j[@"option4Locked"]boolValue];
        c.opt5Locked=[j[@"option5Locked"]boolValue];
        c.opt1Note=[j[@"option1Note"] isKindOfClass:NSString.class] ? j[@"option1Note"] : @"";
        c.opt2Note=[j[@"option2Note"] isKindOfClass:NSString.class] ? j[@"option2Note"] : @"";
        c.bgVideoUrl=[j[@"bgVideoUrl"] isKindOfClass:NSString.class] ? j[@"bgVideoUrl"] : @"";
        c.soundUrls=[j[@"sounds"] isKindOfClass:NSDictionary.class] ? j[@"sounds"] : @{};
        NSDictionary*r1=j[@"remove1"]?:@{};NSDictionary*r2=j[@"remove2"]?:@{};
        c.rm1Name=r1[@"name"]?:j[@"remove1Name"]?:@"RESTORE 1";
        c.rm2Name=r2[@"name"]?:j[@"remove2Name"]?:@"RESTORE 2";
        c.rm1ffth=r1[@"ffthPath"]?:@"";c.rm1ffmax=r1[@"ffmaxPath"]?:@"";
        c.rm2ffth=r2[@"ffthPath"]?:@"";c.rm2ffmax=r2[@"ffmaxPath"]?:@"";
        NSMutableArray*o1=[NSMutableArray array],*o2=[NSMutableArray array],*o3=[NSMutableArray array],*o4=[NSMutableArray array],*o5=[NSMutableArray array];
        for(NSDictionary*dd in j[@"option1Slots"]?:@[])[o1 addObject:[self slotFrom:dd]];
        for(NSDictionary*dd in j[@"option2Slots"]?:@[])[o2 addObject:[self slotFrom:dd]];
        for(NSDictionary*dd in j[@"option3Slots"]?:@[])[o3 addObject:[self slotFrom:dd]];
        for(NSDictionary*dd in j[@"option4Slots"]?:@[])[o4 addObject:[self slotFrom:dd]];
        for(NSDictionary*dd in j[@"option5Slots"]?:@[])[o5 addObject:[self slotFrom:dd]];
        c.opt1=o1;c.opt2=o2;c.opt3=o3;c.opt4=o4;c.opt5=o5;
        dispatch_async(dispatch_get_main_queue(),^{cb(c,nil);});
    }]resume];
}
@end

static void ZXSyncRemoteMedia(ZXConfig *c) {
    if (!c) return;
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (c.bgVideoUrl.length > 0) {
        NSString *lastBg = [[NSUserDefaults standardUserDefaults] stringForKey:@"jester_bg_url"] ?: @"";
        NSString *dest = [docs stringByAppendingPathComponent:@"jester_custom_bg.mp4"];
        if (![lastBg isEqualToString:c.bgVideoUrl] || ![[NSFileManager defaultManager] fileExistsAtPath:dest]) {
            NSURL *u = [NSURL URLWithString:c.bgVideoUrl];
            if (u) {
                [[[NSURLSession sharedSession] dataTaskWithURL:u completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
                    if (d.length > 1024 && !e && [d writeToFile:dest atomically:YES]) {
                        [[NSUserDefaults standardUserDefaults] setObject:c.bgVideoUrl forKey:@"jester_bg_url"];
                        dispatch_async(dispatch_get_main_queue(), ^{
                            [[NSNotificationCenter defaultCenter] postNotificationName:@"ZXCustomBGVideoUpdated" object:nil];
                        });
                    }
                }] resume];
            }
        }
    }
    for (NSString *k in c.soundUrls) {
        NSString *uStr = c.soundUrls[k];
        if (![uStr isKindOfClass:NSString.class] || !uStr.length) continue;
        NSString *udKey = [@"jester_snd_" stringByAppendingString:k];
        NSString *prev = [[NSUserDefaults standardUserDefaults] stringForKey:udKey] ?: @"";
        NSString *ext = [uStr.lowercaseString containsString:@".mp3"] ? @"mp3" : @"wav";
        NSString *dest = [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"jester_sound_%@.%@", k, ext]];
        if ([prev isEqualToString:uStr] && [[NSFileManager defaultManager] fileExistsAtPath:dest]) continue;
        NSURL *u = [NSURL URLWithString:uStr];
        if (!u) continue;
        [[[NSURLSession sharedSession] dataTaskWithURL:u completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
            if (d.length > 64 && !e) {
                NSString *otherExt = [ext isEqualToString:@"mp3"] ? @"wav" : @"mp3";
                NSString *otherPath = [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"jester_sound_%@.%@", k, otherExt]];
                [[NSFileManager defaultManager] removeItemAtPath:otherPath error:nil];
                if ([d writeToFile:dest atomically:YES]) {
                    [[NSUserDefaults standardUserDefaults] setObject:uStr forKey:udKey];
                }
            }
        }] resume];
    }
    NSArray *allGroups = @[@[@1, c.opt1 ?: @[]], @[@3, c.opt3 ?: @[]], @[@4, c.opt4 ?: @[]], @[@5, c.opt5 ?: @[]]];
    for (NSArray *grp in allGroups) {
        NSInteger optN = [grp[0] integerValue];
        for (ZXSlot *sl in (NSArray *)grp[1]) {
            if (!sl.soundUrl.length) continue;
            NSString *ext = [sl.soundUrl.lowercaseString containsString:@".mp3"] ? @"mp3" : @"wav";
            NSString *dest = [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"jester_slot_snd_%ld_%ld.%@", (long)optN, (long)sl.slotId, ext]];
            NSString *udKey = [NSString stringWithFormat:@"jester_slot_snd_url_%ld_%ld", (long)optN, (long)sl.slotId];
            NSString *prev = [[NSUserDefaults standardUserDefaults] stringForKey:udKey] ?: @"";
            if ([prev isEqualToString:sl.soundUrl] && [[NSFileManager defaultManager] fileExistsAtPath:dest]) continue;
            NSURL *su = [NSURL URLWithString:sl.soundUrl];
            if (!su) continue;
            NSMutableURLRequest *sr = [NSMutableURLRequest requestWithURL:su];
            [sr setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
            [[ZXSecureSession() dataTaskWithRequest:sr completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
                NSInteger sc = [r isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)r).statusCode : 200;
                if (sc == 200 && d.length > 64 && !e && [d writeToFile:dest atomically:YES]) {
                    [[NSUserDefaults standardUserDefaults] setObject:sl.soundUrl forKey:udKey];
                }
            }] resume];
        }
    }
}

// ── ZXSlotCell ────────────────────────────────────────────────────
@interface ZXSlotCell : UITableViewCell
-(void)configure:(ZXSlot*)s idx:(NSInteger)idx;
-(void)setStatus:(NSString*)st color:(UIColor*)c;
@property (copy) void(^onToggle)(BOOL);
@property UISwitch*sw;
@property UILabel*statusLbl;
@end
@implementation ZXSlotCell {
    UILabel *_num, *_name, *_desc;
    UIView *_card, *_accentStrip, *_numBadge;
}
-(instancetype)initWithStyle:(UITableViewCellStyle)s reuseIdentifier:(NSString*)r {
    self = [super initWithStyle:s reuseIdentifier:r];
    self.backgroundColor = UIColor.clearColor;
    self.selectionStyle = UITableViewCellSelectionStyleNone;
    
    _card = [UIView new];
    _card.translatesAutoresizingMaskIntoConstraints = NO;
    _card.layer.cornerRadius = 16;
    _card.layer.masksToBounds = NO;
    [self.contentView addSubview:_card];
    
    _accentStrip = [UIView new];
    _accentStrip.translatesAutoresizingMaskIntoConstraints = NO;
    _accentStrip.layer.cornerRadius = 2;
    _accentStrip.clipsToBounds = YES;
    [_card addSubview:_accentStrip];
    
    _numBadge = [UIView new];
    _numBadge.translatesAutoresizingMaskIntoConstraints = NO;
    _numBadge.layer.cornerRadius = 8;
    _numBadge.layer.borderWidth = 0.8;
    [_card addSubview:_numBadge];
    
    _num = [UILabel new];
    _num.translatesAutoresizingMaskIntoConstraints = NO;
    _num.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBold];
    [_numBadge addSubview:_num];
    
    _name = [UILabel new];
    _name.translatesAutoresizingMaskIntoConstraints = NO;
    _name.font = [UIFont systemFontOfSize:15 weight:UIFontWeightBold];
    _name.textColor = UIColor.whiteColor;
    [_card addSubview:_name];
    
    _desc = [UILabel new];
    _desc.translatesAutoresizingMaskIntoConstraints = NO;
    _desc.font = [UIFont systemFontOfSize:11 weight:UIFontWeightRegular];
    _desc.textColor = [UIColor colorWithWhite:0.65 alpha:1.0];
    [_card addSubview:_desc];
    
    self.statusLbl = [UILabel new];
    self.statusLbl.translatesAutoresizingMaskIntoConstraints = NO;
    self.statusLbl.font = [UIFont systemFontOfSize:11 weight:UIFontWeightMedium];
    self.statusLbl.textColor = ZXGray;
    self.statusLbl.numberOfLines = 2;
    [_card addSubview:self.statusLbl];
    
    self.sw = [UISwitch new];
    self.sw.translatesAutoresizingMaskIntoConstraints = NO;
    self.sw.transform = CGAffineTransformMakeScale(0.78, 0.78);
    [self.sw addTarget:self action:@selector(swCh:) forControlEvents:UIControlEventValueChanged];
    [_card addSubview:self.sw];
    
    [NSLayoutConstraint activateConstraints:@[
        [_card.topAnchor constraintEqualToAnchor:self.contentView.topAnchor constant:6],
        [_card.bottomAnchor constraintEqualToAnchor:self.contentView.bottomAnchor constant:-6],
        [_card.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor constant:2],
        [_card.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor constant:-2],
        
        [_accentStrip.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:8],
        [_accentStrip.centerYAnchor constraintEqualToAnchor:_card.centerYAnchor],
        [_accentStrip.widthAnchor constraintEqualToConstant:3.5],
        [_accentStrip.heightAnchor constraintEqualToAnchor:_card.heightAnchor multiplier:0.60],
        
        [_numBadge.leadingAnchor constraintEqualToAnchor:_accentStrip.trailingAnchor constant:11],
        [_numBadge.centerYAnchor constraintEqualToAnchor:_card.centerYAnchor],
        [_numBadge.widthAnchor constraintEqualToConstant:34],
        [_numBadge.heightAnchor constraintEqualToConstant:34],
        [_num.centerXAnchor constraintEqualToAnchor:_numBadge.centerXAnchor],
        [_num.centerYAnchor constraintEqualToAnchor:_numBadge.centerYAnchor],
        
        [_name.leadingAnchor constraintEqualToAnchor:_numBadge.trailingAnchor constant:12],
        [_name.topAnchor constraintEqualToAnchor:_card.topAnchor constant:13],
        [_name.trailingAnchor constraintEqualToAnchor:self.sw.leadingAnchor constant:-10],
        
        [_desc.leadingAnchor constraintEqualToAnchor:_name.leadingAnchor],
        [_desc.topAnchor constraintEqualToAnchor:_name.bottomAnchor constant:2],
        [_desc.trailingAnchor constraintEqualToAnchor:self.sw.leadingAnchor constant:-10],
        
        [self.statusLbl.leadingAnchor constraintEqualToAnchor:_name.leadingAnchor],
        [self.statusLbl.topAnchor constraintEqualToAnchor:_desc.bottomAnchor constant:3],
        [self.statusLbl.trailingAnchor constraintEqualToAnchor:self.sw.leadingAnchor constant:-10],
        [self.statusLbl.bottomAnchor constraintEqualToAnchor:_card.bottomAnchor constant:-11],
        
        [self.sw.centerYAnchor constraintEqualToAnchor:_card.centerYAnchor],
        [self.sw.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-12],
    ]];
    return self;
}
-(void)configure:(ZXSlot*)s idx:(NSInteger)idx {
    _num.text = [NSString stringWithFormat:@"%02ld", (long)(idx + 1)];
    _num.font = [UIFont monospacedSystemFontOfSize:12.5 weight:UIFontWeightBlack];
    _num.textColor = s.locked ? [UIColor colorWithWhite:0.45 alpha:1.0] : [UIColor colorWithRed:1.0 green:0.32 blue:0.46 alpha:1.0];
    _numBadge.hidden = NO;
    _numBadge.layer.cornerRadius = 10;
    _numBadge.layer.borderWidth = 1.0;
    _numBadge.backgroundColor = s.locked ? [UIColor colorWithWhite:1.0 alpha:0.04] : [UIColor colorWithRed:0.95 green:0.10 blue:0.26 alpha:0.16];
    _numBadge.layer.borderColor = s.locked ? [UIColor colorWithWhite:1.0 alpha:0.10].CGColor : [UIColor colorWithRed:1.0 green:0.20 blue:0.38 alpha:0.60].CGColor;

    _name.text = s.name;
    _name.font = [UIFont systemFontOfSize:15 weight:UIFontWeightBlack];
    _desc.text = s.desc;
    _desc.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightSemibold];
    _desc.textColor = [UIColor colorWithWhite:0.62 alpha:1.0];
    self.sw.on = NO;
    self.sw.enabled = !s.locked;
    self.sw.alpha = s.locked ? 0.30 : 1.0;
    self.statusLbl.text = s.locked ? @"● RESTRICTED" : @"● READY";
    self.statusLbl.font = [UIFont monospacedSystemFontOfSize:9.5 weight:UIFontWeightBold];
    self.statusLbl.textColor = s.locked ? [UIColor colorWithRed:0.95 green:0.25 blue:0.35 alpha:0.95] : [UIColor colorWithWhite:0.55 alpha:1.0];
    
    _accentStrip.hidden = NO;
    _accentStrip.backgroundColor = s.locked ? [UIColor colorWithWhite:0.30 alpha:0.45] : ZXRed;
    _accentStrip.layer.shadowColor = (s.locked ? UIColor.clearColor : ZXRed).CGColor;
    _accentStrip.layer.shadowRadius = 7;
    _accentStrip.layer.shadowOpacity = s.locked ? 0.0 : 0.90;
    _accentStrip.layer.shadowOffset = CGSizeZero;

    _card.backgroundColor = s.locked ? [UIColor colorWithRed:0.05 green:0.012 blue:0.022 alpha:0.78] : [UIColor colorWithRed:0.065 green:0.015 blue:0.035 alpha:0.86];
    _card.layer.borderColor = s.locked ? [UIColor colorWithWhite:1.0 alpha:0.08].CGColor : [UIColor colorWithRed:1.0 green:0.18 blue:0.35 alpha:0.42].CGColor;
    _card.layer.borderWidth = 1.0;
    _card.layer.cornerRadius = 18;
    _card.layer.shadowColor = [UIColor colorWithRed:0.98 green:0.12 blue:0.30 alpha:0.55].CGColor;
    _card.layer.shadowRadius = 12;
    _card.layer.shadowOpacity = s.locked ? 0.0 : 0.25;
    _card.layer.shadowOffset = CGSizeMake(0, 4);
    
    _name.textColor = s.locked ? [UIColor colorWithWhite:0.52 alpha:1.0] : UIColor.whiteColor;
    self.sw.onTintColor = ZXGreen;
}
-(void)setStatus:(NSString*)st color:(UIColor*)c{
    self.statusLbl.text=st;self.statusLbl.textColor=c?:ZXGray;
    if (self.sw.isOn) {
        _accentStrip.backgroundColor = ZXGreen;
        _accentStrip.layer.shadowColor = ZXGreen.CGColor;
        _numBadge.backgroundColor = [ZXGreen colorWithAlphaComponent:0.18];
        _numBadge.layer.borderColor = [ZXGreen colorWithAlphaComponent:0.70].CGColor;
        _num.textColor = ZXGreen;
        _card.layer.borderColor = [ZXGreen colorWithAlphaComponent:0.65].CGColor;
        _card.layer.shadowColor = ZXGreen.CGColor;
    } else {
        _accentStrip.backgroundColor = ZXRed;
        _accentStrip.layer.shadowColor = ZXRed.CGColor;
        _numBadge.backgroundColor = [UIColor colorWithRed:0.95 green:0.10 blue:0.26 alpha:0.16];
        _numBadge.layer.borderColor = [UIColor colorWithRed:1.0 green:0.20 blue:0.38 alpha:0.60].CGColor;
        _num.textColor = [UIColor colorWithRed:1.0 green:0.32 blue:0.46 alpha:1.0];
        _card.layer.borderColor = [UIColor colorWithRed:1.0 green:0.18 blue:0.35 alpha:0.42].CGColor;
        _card.layer.shadowColor = [UIColor colorWithRed:0.98 green:0.12 blue:0.30 alpha:0.55].CGColor;
    }
}
-(void)swCh:(UISwitch*)s{if(self.onToggle)self.onToggle(s.isOn);}
@end

static UIImage* ZXFixOrientation(UIImage* src) {
    if (!src) return nil;
    if (src.imageOrientation == UIImageOrientationUp) return src;
    UIGraphicsBeginImageContextWithOptions(src.size, NO, src.scale);
    [src drawInRect:CGRectMake(0, 0, src.size.width, src.size.height)];
    UIImage *normalized = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    return normalized ?: src;
}

// ── ZXPhotoCell ───────────────────────────────────────────────────
@interface ZXPhotoCell : UITableViewCell
-(void)configure:(ZXSlot*)s idx:(NSInteger)idx;
-(void)setStatus:(NSString*)st color:(UIColor*)c;
@property (copy) void(^onToggle)(BOOL);
@property UISwitch*sw;
@property UILabel*statusLbl;
@end
@implementation ZXPhotoCell{UILabel*_name,*_desc,*_num;UIImageView*_photo;UIView*_card;}
-(instancetype)initWithStyle:(UITableViewCellStyle)s reuseIdentifier:(NSString*)r{
    self=[super initWithStyle:s reuseIdentifier:r];
    self.backgroundColor=UIColor.clearColor;self.selectionStyle=0;
    _card=ZXGlassView(14);_card.translatesAutoresizingMaskIntoConstraints=NO;
    ZXRedGlow(_card,8);[self.contentView addSubview:_card];
    _num=[UILabel new];_num.translatesAutoresizingMaskIntoConstraints=NO;
    _num.font=[UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightBold];
    _num.textColor=[UIColor colorWithWhite:1 alpha:.15];[_card addSubview:_num];
    _name=[UILabel new];_name.translatesAutoresizingMaskIntoConstraints=NO;
    _name.font=[UIFont systemFontOfSize:15 weight:UIFontWeightSemibold];_name.textColor=UIColor.whiteColor;[_card addSubview:_name];
    _desc=[UILabel new];_desc.translatesAutoresizingMaskIntoConstraints=NO;
    _desc.font=[UIFont systemFontOfSize:12];_desc.textColor=ZXGray;[_card addSubview:_desc];
    self.statusLbl=[UILabel new];self.statusLbl.translatesAutoresizingMaskIntoConstraints=NO;
    self.statusLbl.font=[UIFont systemFontOfSize:11];self.statusLbl.textColor=ZXGray;[_card addSubview:self.statusLbl];
    self.sw=[UISwitch new];self.sw.translatesAutoresizingMaskIntoConstraints=NO;
    self.sw.onTintColor=ZXRed;self.sw.transform=CGAffineTransformMakeScale(.75,.75);
    [self.sw addTarget:self action:@selector(swCh:) forControlEvents:UIControlEventValueChanged];[_card addSubview:self.sw];
    _photo=[UIImageView new];_photo.translatesAutoresizingMaskIntoConstraints=NO;
    _photo.contentMode=UIViewContentModeScaleAspectFit;_photo.clipsToBounds=YES;
    _photo.layer.cornerRadius=10;_photo.backgroundColor=[UIColor colorWithWhite:.05 alpha:1];[_card addSubview:_photo];
    [NSLayoutConstraint activateConstraints:@[
        [_card.topAnchor constraintEqualToAnchor:self.contentView.topAnchor constant:4],
        [_card.bottomAnchor constraintEqualToAnchor:self.contentView.bottomAnchor constant:-4],
        [_card.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor],
        [_card.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor],
        [_num.topAnchor constraintEqualToAnchor:_card.topAnchor constant:8],
        [_num.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-12],
        [_name.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:14],
        [_name.topAnchor constraintEqualToAnchor:_card.topAnchor constant:12],
        [_name.trailingAnchor constraintEqualToAnchor:self.sw.leadingAnchor constant:-8],
        [_desc.leadingAnchor constraintEqualToAnchor:_name.leadingAnchor],
        [_desc.topAnchor constraintEqualToAnchor:_name.bottomAnchor constant:2],
        [self.statusLbl.leadingAnchor constraintEqualToAnchor:_name.leadingAnchor],
        [self.statusLbl.topAnchor constraintEqualToAnchor:_desc.bottomAnchor constant:2],
        [self.sw.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-12],
        [self.sw.topAnchor constraintEqualToAnchor:_card.topAnchor constant:12],
        [_photo.topAnchor constraintEqualToAnchor:self.statusLbl.bottomAnchor constant:8],
        [_photo.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:12],
        [_photo.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-12],
        [_photo.heightAnchor constraintEqualToConstant:170],
        [_photo.bottomAnchor constraintEqualToAnchor:_card.bottomAnchor constant:-12],
    ]];
    return self;
}
-(void)configure:(ZXSlot*)s idx:(NSInteger)idx{
    _num.text=[NSString stringWithFormat:@"%02ld",(long)(idx+1)];
    _num.hidden=NO;
    _name.text = [NSString stringWithFormat:@"%02ld. %@", (long)(idx+1), s.name];
    _desc.text=s.desc;
    self.sw.on=NO;
    self.sw.enabled = !s.locked;
    self.sw.alpha = s.locked ? 0.35 : 1.0;
    self.statusLbl.text = s.locked ? @"Locked" : @"";
    self.statusLbl.textColor = s.locked ? [UIColor colorWithRed:0.95 green:0.25 blue:0.35 alpha:1.0] : ZXGray;
    _photo.image=nil;
    NSString *imgUrlStr = s.imageUrl ?: @"";
    if ([imgUrlStr containsString:@"144.172.105.169"]) {
        imgUrlStr = [imgUrlStr stringByReplacingOccurrencesOfString:@"http://144.172.105.169:9008" withString:kServerBase];
        imgUrlStr = [imgUrlStr stringByReplacingOccurrencesOfString:@"http://144.172.105.169:9009" withString:kServerBase];
    }
    if (imgUrlStr.length > 0 && ![imgUrlStr hasPrefix:@"http://"] && ![imgUrlStr hasPrefix:@"https://"]) {
        if (![imgUrlStr hasPrefix:@"/"]) {
            imgUrlStr = [NSString stringWithFormat:@"%@/%@", kServerBase, imgUrlStr];
        } else {
            imgUrlStr = [NSString stringWithFormat:@"%@%@", kServerBase, imgUrlStr];
        }
    }
    if (!imgUrlStr.length && s.slotId > 0) {
        imgUrlStr = [NSString stringWithFormat:@"%@/slot-cover/3/%ld", kServerBase, (long)s.slotId];
    }
    if (imgUrlStr.length) {
        NSMutableURLRequest *imgReq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:imgUrlStr]];
        [imgReq setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
        imgReq.timeoutInterval = 15.0;
        [imgReq setValue:[[NSUserDefaults standardUserDefaults] stringForKey:kSavedKey] ?: @"" forHTTPHeaderField:@"X-Auth-Key"];
        [imgReq setValue:ZXGetHWID() forHTTPHeaderField:@"X-HWID"];
        [imgReq setValue:@"ZEXInjectorApp/3.0" forHTTPHeaderField:@"User-Agent"];
        [[ZXSecureSession() dataTaskWithRequest:imgReq completionHandler:^(NSData*d, NSURLResponse*r, NSError*e){
            if(d && d.length > 100){
                UIImage*raw=[UIImage imageWithData:d];
                UIImage*img=ZXFixOrientation(raw);
                if(img)dispatch_async(dispatch_get_main_queue(),^{self->_photo.image=img;});
            }
        }] resume];
    }
}
-(void)setStatus:(NSString*)st color:(UIColor*)c{self.statusLbl.text=st;self.statusLbl.textColor=c?:ZXGray;}
-(void)swCh:(UISwitch*)s{if(self.onToggle)self.onToggle(s.isOn);}
@end

// ── Animated GIF Decoder (ImageIO Native with Caching) ───────────────
static NSCache *ZXGetGIFCache(void) {
    static NSCache *cache = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        cache = [[NSCache alloc] init];
        cache.countLimit = 10;
    });
    return cache;
}

static UIImage *ZXLoadAnimatedGIF(NSString *name) {
    if (!name.length) return nil;
    UIImage *cached = [ZXGetGIFCache() objectForKey:name];
    if (cached) return cached;

    NSData *data = nil;
    NSString *bundlePath = [[NSBundle mainBundle] pathForResource:name ofType:nil];
    if(!bundlePath) bundlePath = [[NSBundle mainBundle] pathForResource:name ofType:@"gif"];
    if(!bundlePath) {
        NSString *clean = [name stringByReplacingOccurrencesOfString:@" " withString:@"_"];
        bundlePath = [[NSBundle mainBundle] pathForResource:clean ofType:nil];
        if(!bundlePath) bundlePath = [[NSBundle mainBundle] pathForResource:clean ofType:@"gif"];
    }
    if(!bundlePath && [name containsString:@"main"]) {
        bundlePath = [[NSBundle mainBundle] pathForResource:@"main_bg" ofType:@"gif"];
        if(!bundlePath) bundlePath = [[NSBundle mainBundle] pathForResource:@"main bg" ofType:@"gif"];
    }
    if(!bundlePath && [name containsString:@"Creative"]) {
        bundlePath = [[NSBundle mainBundle] pathForResource:@"logo" ofType:@"gif"];
        if(!bundlePath) bundlePath = [[NSBundle mainBundle] pathForResource:@"GIF by Chandelier Creative" ofType:@"gif"];
    }
    
    if(bundlePath) {
        data = [NSData dataWithContentsOfFile:bundlePath];
    }
    if(!data) {
        NSString *doc = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *docPath = [doc stringByAppendingPathComponent:name];
        if([[NSFileManager defaultManager] fileExistsAtPath:docPath]) {
            data = [NSData dataWithContentsOfFile:docPath];
        }
    }
    if(!data) return nil;
    
    CGImageSourceRef source = CGImageSourceCreateWithData((__bridge CFDataRef)data, NULL);
    if (!source) return nil;
    
    size_t count = CGImageSourceGetCount(source);
    if (count <= 1) {
        CFRelease(source);
        UIImage *img = [UIImage imageWithData:data];
        if (img) [ZXGetGIFCache() setObject:img forKey:name];
        return img;
    }
    
    NSMutableArray *images = [NSMutableArray arrayWithCapacity:count];
    NSTimeInterval duration = 0.0;
    
    for (size_t i = 0; i < count; i++) {
        CGImageRef image = CGImageSourceCreateImageAtIndex(source, i, NULL);
        if (!image) continue;
        
        [images addObject:[UIImage imageWithCGImage:image scale:[UIScreen mainScreen].scale orientation:UIImageOrientationUp]];
        CGImageRelease(image);
        
        CFDictionaryRef properties = CGImageSourceCopyPropertiesAtIndex(source, i, NULL);
        if (properties) {
            CFDictionaryRef gifProperties = CFDictionaryGetValue(properties, kCGImagePropertyGIFDictionary);
            if (gifProperties) {
                NSNumber *delayTime = CFDictionaryGetValue(gifProperties, kCGImagePropertyGIFUnclampedDelayTime);
                if (!delayTime || [delayTime floatValue] <= 0) {
                    delayTime = CFDictionaryGetValue(gifProperties, kCGImagePropertyGIFDelayTime);
                }
                if ([delayTime floatValue] > 0) {
                    duration += [delayTime doubleValue];
                } else {
                    duration += 0.1;
                }
            } else {
                duration += 0.1;
            }
            CFRelease(properties);
        }
    }
    CFRelease(source);
    
    if (duration <= 0.0) duration = (1.0 / 10.0) * count;
    UIImage *anim = [UIImage animatedImageWithImages:images duration:duration];
    if (anim) [ZXGetGIFCache() setObject:anim forKey:name];
    return anim;
}

// ── Main Background with Loop Muted MP4 Video / GIF ─────────────────
static void ZXStopBackgroundPlayersInView(UIView *view) {
    if (!view) return;
    AVQueuePlayer *p = objc_getAssociatedObject(view, "ZXPlayerKey");
    if (p) { [p pause]; [p removeAllItems]; }
    id fg = objc_getAssociatedObject(view, "ZXFgObsKey");
    if (fg) [[NSNotificationCenter defaultCenter] removeObserver:fg];
    id bg = objc_getAssociatedObject(view, "ZXBgUpdObsKey");
    if (bg) [[NSNotificationCenter defaultCenter] removeObserver:bg];
    objc_setAssociatedObject(view, "ZXPlayerLooperKey", nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(view, "ZXPlayerKey", nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(view, "ZXFgObsKey", nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(view, "ZXBgUpdObsKey", nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static BOOL ZXIsLowMemoryDevice(void) {
    return (NSProcessInfo.processInfo.physicalMemory <= 3ULL * 1024 * 1024 * 1024) ||
           (NSProcessInfo.processInfo.operatingSystemVersion.majorVersion < 16);
}

static void ZXAddModernBackground(UIView *view) {
    view.backgroundColor = [UIColor colorWithRed:0.04 green:0.01 blue:0.02 alpha:1.0];
    CGRect screenBounds = [UIScreen mainScreen].bounds;

    if (ZXIsLowMemoryDevice()) {
        CAGradientLayer *grad = [CAGradientLayer layer];
        grad.frame = screenBounds;
        grad.colors = @[
            (id)[UIColor colorWithRed:0.12 green:0.01 blue:0.03 alpha:1.0].CGColor,
            (id)[UIColor colorWithRed:0.04 green:0.01 blue:0.02 alpha:1.0].CGColor,
            (id)[UIColor colorWithRed:0.08 green:0.01 blue:0.02 alpha:1.0].CGColor
        ];
        [view.layer insertSublayer:grad atIndex:0];
        return;
    }
    
    // Translucent dark overlay for crisp foreground legibility
    UIView *dimOverlay = [[UIView alloc] initWithFrame:screenBounds];
    dimOverlay.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    dimOverlay.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.35];
    [view insertSubview:dimOverlay atIndex:0];

    __weak UIView *weakTargetView = view;
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *customVid = [docs stringByAppendingPathComponent:@"jester_custom_bg.mp4"];
        NSString *videoPath = [[NSFileManager defaultManager] fileExistsAtPath:customVid] ? customVid : [[NSBundle mainBundle] pathForResource:@"bg" ofType:@"mp4"];
        if (videoPath) {
            NSURL *videoURL = [NSURL fileURLWithPath:videoPath];
            dispatch_async(dispatch_get_main_queue(), ^{
                UIView *tv = weakTargetView;
                if (!tv) return;
                AVPlayerItem *playerItem = [AVPlayerItem playerItemWithURL:videoURL];
                AVQueuePlayer *player = [AVQueuePlayer queuePlayerWithItems:@[playerItem]];
                player.volume = 0.0; // Mute audio
                AVPlayerLooper *looper = [AVPlayerLooper playerLooperWithPlayer:player templateItem:playerItem];
                
                objc_setAssociatedObject(tv, "ZXPlayerLooperKey", looper, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                objc_setAssociatedObject(tv, "ZXPlayerKey", player, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                
                AVPlayerLayer *playerLayer = [AVPlayerLayer playerLayerWithPlayer:player];
                playerLayer.frame = screenBounds;
                playerLayer.videoGravity = AVLayerVideoGravityResizeAspectFill;
                [tv.layer insertSublayer:playerLayer atIndex:0];
                [player play];
                
                objc_setAssociatedObject(tv, "ZXPlayerLayerKey", playerLayer, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                __weak AVQueuePlayer *weakPlayer = player;
                id obs = [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification * _Nonnull note) {
                    [weakPlayer play];
                }];
                objc_setAssociatedObject(tv, "ZXFgObsKey", obs, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                id bgPauseObs = [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidEnterBackgroundNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification * _Nonnull note) {
                    [weakPlayer pause];
                }];
                objc_setAssociatedObject(tv, "ZXBgPauseObsKey", bgPauseObs, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                id bgObs = [[NSNotificationCenter defaultCenter] addObserverForName:@"ZXCustomBGVideoUpdated" object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification * _Nonnull note) {
                    UIView *sv = weakTargetView; if (!sv) return;
                    NSString *dDir = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
                    NSString *cVid = [dDir stringByAppendingPathComponent:@"jester_custom_bg.mp4"];
                    if (![[NSFileManager defaultManager] fileExistsAtPath:cVid]) return;
                    AVPlayerLayer *pl = objc_getAssociatedObject(sv, "ZXPlayerLayerKey");
                    AVQueuePlayer *oldP = objc_getAssociatedObject(sv, "ZXPlayerKey");
                    if (oldP) { [oldP pause]; [oldP removeAllItems]; }
                    AVPlayerItem *ni = [AVPlayerItem playerItemWithURL:[NSURL fileURLWithPath:cVid]];
                    AVQueuePlayer *np = [AVQueuePlayer queuePlayerWithItems:@[ni]];
                    np.volume = 0.0;
                    AVPlayerLooper *nl = [AVPlayerLooper playerLooperWithPlayer:np templateItem:ni];
                    objc_setAssociatedObject(sv, "ZXPlayerLooperKey", nl, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                    objc_setAssociatedObject(sv, "ZXPlayerKey", np, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                    if (pl) { pl.player = np; }
                    [np play];
                }];
                objc_setAssociatedObject(tv, "ZXBgUpdObsKey", bgObs, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            });
        } else {
            UIImage *gifImg = ZXLoadAnimatedGIF(@"main bg.gif");
            if (gifImg) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    UIImageView *bgGifView = [[UIImageView alloc] initWithFrame:screenBounds];
                    bgGifView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
                    bgGifView.contentMode = UIViewContentModeScaleAspectFill;
                    bgGifView.clipsToBounds = YES;
                    bgGifView.image = gifImg;
                    [view insertSubview:bgGifView atIndex:0];
                });
            }
        }
    });
}

// ── Falling Particle Effect (CAEmitterLayer) ───────────────────────
static void ZXAddFallingParticles(UIView *view) {
    if (ZXIsLowMemoryDevice()) return;
    CAEmitterLayer *emitter = [CAEmitterLayer layer];
    emitter.emitterPosition = CGPointMake(UIScreen.mainScreen.bounds.size.width / 2.0, -10);
    emitter.emitterShape  = kCAEmitterLayerLine;
    emitter.emitterSize   = CGSizeMake(UIScreen.mainScreen.bounds.size.width, 1);
    emitter.renderMode    = kCAEmitterLayerAdditive;

    // Draw a soft glow circle
    CGFloat sz = 14;
    UIGraphicsBeginImageContextWithOptions(CGSizeMake(sz, sz), NO, 0);
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    CGContextSetFillColorWithColor(ctx, [UIColor whiteColor].CGColor);
    CGContextFillEllipseInRect(ctx, CGRectMake(1, 1, sz-2, sz-2));
    UIImage *dotImg = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();

    // Red glowing dot cell
    CAEmitterCell *redDot = [CAEmitterCell emitterCell];
    redDot.birthRate       = 3.5;
    redDot.lifetime        = 9.0;
    redDot.lifetimeRange   = 3.0;
    redDot.velocity        = 85;
    redDot.velocityRange   = 50;
    redDot.emissionLongitude = M_PI;
    redDot.emissionRange   = 0.18;
    redDot.scale           = 0.25;
    redDot.scaleRange      = 0.18;
    redDot.scaleSpeed      = -0.012;
    redDot.alphaSpeed      = -0.06;
    redDot.alphaRange      = 0.4;
    redDot.color           = [UIColor colorWithRed:0.95 green:0.10 blue:0.28 alpha:0.75].CGColor;
    redDot.contents        = (id)dotImg.CGImage;
    redDot.magnificationFilter = kCAFilterLinear;

    // Dim pink spark cell
    CAEmitterCell *sparkDot = [CAEmitterCell emitterCell];
    sparkDot.birthRate       = 1.8;
    sparkDot.lifetime        = 12.0;
    sparkDot.lifetimeRange   = 4.0;
    sparkDot.velocity        = 55;
    sparkDot.velocityRange   = 35;
    sparkDot.emissionLongitude = M_PI;
    sparkDot.emissionRange   = 0.4;
    sparkDot.scale           = 0.10;
    sparkDot.scaleRange      = 0.06;
    sparkDot.scaleSpeed      = -0.006;
    sparkDot.alphaSpeed      = -0.04;
    sparkDot.alphaRange      = 0.3;
    sparkDot.color           = [UIColor colorWithRed:1.0 green:0.6 blue:0.7 alpha:0.45].CGColor;
    sparkDot.contents        = (id)dotImg.CGImage;

    emitter.emitterCells = @[redDot, sparkDot];
    [view.layer addSublayer:emitter];
}

// ── String Obfuscation Macros ─────────────────────────────────────────
#define ZX_OBFUSCATE_STR(s) [NSString stringWithUTF8String:(const char[]){ \
    (char)s, 0 }]

static void ZXApplyGlowPulse(UIView *view) {
    CABasicAnimation *pulse = [CABasicAnimation animationWithKeyPath:@"shadowOpacity"];
    pulse.duration = 1.2;
    pulse.fromValue = @(0.35);
    pulse.toValue = @(0.85);
    pulse.timingFunction = [CAMediaTimingFunction functionWithName:kCAMediaTimingFunctionEaseInEaseOut];
    pulse.autoreverses = YES;
    pulse.repeatCount = HUGE_VALF;
    [view.layer addAnimation:pulse forKey:@"zx_glow_pulse"];
}

static void ZXApplyModernButton(UIButton *btn) {
    btn.layer.cornerRadius = 16;
    btn.clipsToBounds = NO;
    btn.layer.masksToBounds = NO;
    btn.layer.shadowColor = [UIColor colorWithRed:0.65 green:0.03 blue:0.12 alpha:1.0].CGColor;
    btn.layer.shadowOffset = CGSizeZero;
    btn.layer.shadowRadius = 14;
    btn.layer.shadowOpacity = 0.60;
    
    UIView *gradContainer = [UIView new];
    gradContainer.frame = btn.bounds;
    gradContainer.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    gradContainer.layer.cornerRadius = 16;
    gradContainer.clipsToBounds = YES;
    gradContainer.userInteractionEnabled = NO;
    [btn insertSubview:gradContainer atIndex:0];
    
    CAGradientLayer *btnGrad = [CAGradientLayer layer];
    btnGrad.frame = CGRectMake(0, 0, 600, 60);
    btnGrad.colors = @[
        (id)[UIColor colorWithRed:0.68 green:0.03 blue:0.12 alpha:1.0].CGColor,
        (id)[UIColor colorWithRed:0.40 green:0.01 blue:0.06 alpha:1.0].CGColor,
        (id)[UIColor colorWithRed:0.80 green:0.08 blue:0.18 alpha:1.0].CGColor
    ];
    btnGrad.startPoint = CGPointMake(0, 0);
    btnGrad.endPoint = CGPointMake(1, 1);
    btnGrad.cornerRadius = 16;
    [gradContainer.layer addSublayer:btnGrad];
    
    CABasicAnimation *gradAnim = [CABasicAnimation animationWithKeyPath:@"colors"];
    gradAnim.fromValue = btnGrad.colors;
    gradAnim.toValue = @[
        (id)[UIColor colorWithRed:0.40 green:0.01 blue:0.06 alpha:1.0].CGColor,
        (id)[UIColor colorWithRed:0.80 green:0.08 blue:0.18 alpha:1.0].CGColor,
        (id)[UIColor colorWithRed:0.68 green:0.03 blue:0.12 alpha:1.0].CGColor
    ];
    gradAnim.duration = 2.5;
    gradAnim.autoreverses = YES;
    gradAnim.repeatCount = HUGE_VALF;
    [btnGrad addAnimation:gradAnim forKey:@"zx_grad_shift"];
    
    ZXApplyGlowPulse(btn);
}

// ── ZXAuthVC (Sleek Modern Login Screen) ───────────────────────────
@interface ZXAuthVC : UIViewController
@property (copy) void(^onAuth)(void);
@end
@implementation ZXAuthVC{
    UITextField*_f;
    UILabel*_msg;
    UIButton*_btn;
    UIActivityIndicatorView*_sp;
    UIView*_card;
}
-(UIStatusBarStyle)preferredStatusBarStyle{return UIStatusBarStyleLightContent;}
-(void)viewDidLoad{
    [super viewDidLoad];
    if (FFKernelExploitSupported()) {
        FFKernelExploitPrepareAsync();
    }
    self.view.backgroundColor = [UIColor blackColor];
    ZXAddModernBackground(self.view);
    dispatch_async(dispatch_get_main_queue(), ^{
        ZXAddFallingParticles(self.view);
    });

    // JESTER EXTERNAL Unified Dark-Red Header Emblem
    UIView *heroRing = [UIView new]; heroRing.translatesAutoresizingMaskIntoConstraints = NO;
    heroRing.backgroundColor = [UIColor colorWithRed:0.10 green:0.015 blue:0.025 alpha:0.92];
    heroRing.layer.cornerRadius = 36;
    heroRing.layer.borderWidth = 1.6;
    heroRing.layer.borderColor = [ZXRed colorWithAlphaComponent:0.85].CGColor;
    heroRing.layer.shadowColor = ZXRed.CGColor;
    heroRing.layer.shadowRadius = 18;
    heroRing.layer.shadowOpacity = 0.65;
    heroRing.layer.shadowOffset = CGSizeZero;
    [self.view addSubview:heroRing];

    UIImageView *heroImg = [UIImageView new]; heroImg.translatesAutoresizingMaskIntoConstraints = NO;
    heroImg.contentMode = UIViewContentModeScaleAspectFill;
    heroImg.layer.cornerRadius = 28; heroImg.layer.masksToBounds = YES;
    heroImg.image = [UIImage imageNamed:@"app_logo"] ?: [UIImage systemImageNamed:@"crown.fill"];
    heroImg.tintColor = ZXRed;
    [heroRing addSubview:heroImg];

    // Full Crimson Glass Banner for JESTER EXTERNAL
    UIView*badge=ZXGlassView(18);badge.translatesAutoresizingMaskIntoConstraints=NO;
    badge.backgroundColor=[UIColor colorWithRed:0.14 green:0.015 blue:0.03 alpha:0.92];
    badge.layer.cornerRadius=18;badge.layer.borderColor=[ZXRed colorWithAlphaComponent:0.80].CGColor;
    badge.layer.borderWidth=1.2;
    badge.layer.shadowColor = ZXRed.CGColor; badge.layer.shadowRadius = 14; badge.layer.shadowOpacity = 0.40; badge.layer.shadowOffset = CGSizeZero;
    [self.view addSubview:badge];
    
    UILabel*badgeLbl=[UILabel new];badgeLbl.translatesAutoresizingMaskIntoConstraints=NO;
    NSMutableAttributedString*badgeAtt=[[NSMutableAttributedString alloc]initWithString:@"JESTER EXTERNAL"];
    [badgeAtt addAttribute:NSForegroundColorAttributeName value:[UIColor colorWithRed:0.98 green:0.92 blue:0.93 alpha:1.0] range:NSMakeRange(0, badgeAtt.length)];
    [badgeAtt addAttribute:NSFontAttributeName value:[UIFont systemFontOfSize:18 weight:UIFontWeightBlack] range:NSMakeRange(0, badgeAtt.length)];
    [badgeAtt addAttribute:NSKernAttributeName value:@2.8 range:NSMakeRange(0, badgeAtt.length)];
    badgeLbl.attributedText=badgeAtt;
    badgeLbl.textAlignment=NSTextAlignmentCenter;
    badgeLbl.layer.shadowColor = ZXRed.CGColor;
    badgeLbl.layer.shadowRadius = 8;
    badgeLbl.layer.shadowOpacity = 0.85;
    badgeLbl.layer.shadowOffset = CGSizeZero;
    [badge addSubview:badgeLbl];
    
    UILabel*devInfo=[UILabel new];devInfo.translatesAutoresizingMaskIntoConstraints=NO;
    devInfo.text=@"CRIMSON ACCESS GATE  •  HWID PROTECTED";
    devInfo.font=[UIFont monospacedSystemFontOfSize:9.5 weight:UIFontWeightBold];
    devInfo.textColor=[UIColor colorWithRed:0.92 green:0.35 blue:0.42 alpha:0.95];
    devInfo.textAlignment=NSTextAlignmentCenter;
    [self.view addSubview:devInfo];
    
    // Dark Red Glass Login Card
    _card = [UIView new];_card.translatesAutoresizingMaskIntoConstraints=NO;
    _card.backgroundColor = [UIColor colorWithRed:0.07 green:0.012 blue:0.022 alpha:0.95];
    _card.layer.cornerRadius = 22;
    _card.layer.borderColor = [ZXRed colorWithAlphaComponent:0.48].CGColor;
    _card.layer.borderWidth = 1.2;
    _card.layer.shadowColor = ZXRed.CGColor;
    _card.layer.shadowOffset = CGSizeMake(0, 10);
    _card.layer.shadowRadius = 22;
    _card.layer.shadowOpacity = 0.35;
    [self.view addSubview:_card];

    UIView *cardTopLine = [UIView new]; cardTopLine.translatesAutoresizingMaskIntoConstraints = NO;
    cardTopLine.backgroundColor = ZXRed;
    cardTopLine.layer.cornerRadius = 1.5;
    [_card addSubview:cardTopLine];

    [NSLayoutConstraint activateConstraints:@[
        [heroRing.bottomAnchor constraintEqualToAnchor:badge.topAnchor constant:-12],
        [heroRing.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [heroRing.widthAnchor constraintEqualToConstant:72],
        [heroRing.heightAnchor constraintEqualToConstant:72],
        [heroImg.centerXAnchor constraintEqualToAnchor:heroRing.centerXAnchor],
        [heroImg.centerYAnchor constraintEqualToAnchor:heroRing.centerYAnchor],
        [heroImg.widthAnchor constraintEqualToConstant:56],
        [heroImg.heightAnchor constraintEqualToConstant:56],
        [cardTopLine.topAnchor constraintEqualToAnchor:_card.topAnchor constant:1],
        [cardTopLine.centerXAnchor constraintEqualToAnchor:_card.centerXAnchor],
        [cardTopLine.widthAnchor constraintEqualToConstant:90],
        [cardTopLine.heightAnchor constraintEqualToConstant:2.5],
    ]];
    
    UILabel*lbl=[UILabel new];lbl.translatesAutoresizingMaskIntoConstraints=NO;
    lbl.text=@"ENTER LICENSE KEY";lbl.font=[UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];
    lbl.textColor=[UIColor colorWithRed:1.0 green:0.35 blue:0.5 alpha:1.0];[_card addSubview:lbl];
    
    NSString *hwid = ZXGetHWID();
    UILabel*hwidLbl=[UILabel new];hwidLbl.translatesAutoresizingMaskIntoConstraints=NO;
    hwidLbl.text=[NSString stringWithFormat:@"HWID: %@...", [hwid substringToIndex:MIN(10, hwid.length)].uppercaseString];
    hwidLbl.font=[UIFont monospacedSystemFontOfSize:9 weight:UIFontWeightBold];
    hwidLbl.textColor=[UIColor colorWithWhite:1 alpha:0.4];[_card addSubview:hwidLbl];
    
    UIView*inBox=[UIView new];inBox.translatesAutoresizingMaskIntoConstraints=NO;
    inBox.backgroundColor=[UIColor colorWithWhite:0 alpha:0.6];
    inBox.layer.cornerRadius=12;inBox.layer.borderWidth=1.0;
    inBox.layer.borderColor=[UIColor colorWithWhite:1 alpha:0.12].CGColor;
    [_card addSubview:inBox];
    
    _f=[UITextField new];_f.translatesAutoresizingMaskIntoConstraints=NO;
    _f.textColor=UIColor.whiteColor;_f.textAlignment=NSTextAlignmentLeft;
    _f.font=[UIFont monospacedSystemFontOfSize:13.5 weight:UIFontWeightBold];
    _f.autocorrectionType=UITextAutocorrectionTypeNo;
    _f.autocapitalizationType=UITextAutocapitalizationTypeAllCharacters;
    _f.keyboardAppearance=UIKeyboardAppearanceDark;
    _f.attributedPlaceholder=[[NSAttributedString alloc]initWithString:@"XX-XXXX-XXXX"
        attributes:@{NSForegroundColorAttributeName:[UIColor colorWithWhite:.38 alpha:1],
                     NSFontAttributeName:[UIFont monospacedSystemFontOfSize:12.5 weight:UIFontWeightMedium]}];
    
    NSString *savedKey = [[NSUserDefaults standardUserDefaults] stringForKey:kSavedKey];
    if(savedKey.length) {
        _f.text = savedKey;
    }
    [inBox addSubview:_f];
    
    UIButton*pasteBtn=[UIButton buttonWithType:UIButtonTypeSystem];pasteBtn.translatesAutoresizingMaskIntoConstraints=NO;
    [pasteBtn setTitle:@"PASTE" forState:0];
    [pasteBtn setTitleColor:[UIColor colorWithRed:1.0 green:0.4 blue:0.55 alpha:1.0] forState:0];
    pasteBtn.titleLabel.font=[UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];
    pasteBtn.backgroundColor=[UIColor colorWithRed:1.0 green:0.15 blue:0.3 alpha:0.15];
    pasteBtn.layer.cornerRadius=8;
    [pasteBtn addTarget:self action:@selector(pasteKey) forControlEvents:UIControlEventTouchUpInside];
    [inBox addSubview:pasteBtn];
    
    UIView*remRow=[UIView new];remRow.translatesAutoresizingMaskIntoConstraints=NO;
    [_card addSubview:remRow];
    
    UILabel*remLbl=[UILabel new];remLbl.translatesAutoresizingMaskIntoConstraints=NO;
    remLbl.text=@"REMEMBER KEY ON DEVICE";
    remLbl.font=[UIFont monospacedSystemFontOfSize:9.5 weight:UIFontWeightBold];
    remLbl.textColor=[UIColor colorWithWhite:1 alpha:0.75];
    [remRow addSubview:remLbl];
    
    UISwitch*remSw=[UISwitch new];remSw.translatesAutoresizingMaskIntoConstraints=NO;
    remSw.onTintColor=ZXRed;
    remSw.transform=CGAffineTransformMakeScale(0.78, 0.78);
    BOOL shouldRem = [[NSUserDefaults standardUserDefaults] objectForKey:kSaveKeyToggle] ? [[NSUserDefaults standardUserDefaults] boolForKey:kSaveKeyToggle] : YES;
    [remSw setOn:shouldRem animated:NO];
    remSw.tag = 888;
    [remRow addSubview:remSw];
    
    _btn=[UIButton buttonWithType:UIButtonTypeSystem];_btn.translatesAutoresizingMaskIntoConstraints=NO;
    NSMutableAttributedString *btnTitle = [[NSMutableAttributedString alloc] initWithString:@"AUTHENTICATE & ENTER"];
    [btnTitle addAttribute:NSForegroundColorAttributeName value:UIColor.whiteColor range:NSMakeRange(0, btnTitle.length)];
    [btnTitle addAttribute:NSFontAttributeName value:[UIFont systemFontOfSize:14.5 weight:UIFontWeightHeavy] range:NSMakeRange(0, btnTitle.length)];
    [btnTitle addAttribute:NSKernAttributeName value:@1.2 range:NSMakeRange(0, btnTitle.length)];
    [_btn setAttributedTitle:btnTitle forState:UIControlStateNormal];
    _btn.backgroundColor=ZXRed;_btn.layer.cornerRadius=16;
    [_btn addTarget:self action:@selector(btnTouchDown) forControlEvents:UIControlEventTouchDown];
    [_btn addTarget:self action:@selector(btnTouchUp) forControlEvents:UIControlEventTouchUpInside|UIControlEventTouchUpOutside|UIControlEventTouchCancel];
    [_btn addTarget:self action:@selector(activate) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:_btn];
    ZXApplyModernButton(_btn);
    
    _msg=[UILabel new];_msg.translatesAutoresizingMaskIntoConstraints=NO;
    _msg.textAlignment=NSTextAlignmentCenter;_msg.font=[UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBold];
    _msg.numberOfLines=2;[self.view addSubview:_msg];
    
    _sp=[[UIActivityIndicatorView alloc]initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    _sp.translatesAutoresizingMaskIntoConstraints=NO;_sp.color=ZXRed;_sp.hidesWhenStopped=YES;[self.view addSubview:_sp];
    
    UILabel*foot=[UILabel new];foot.translatesAutoresizingMaskIntoConstraints=NO;
    foot.text=@"STATUS: ENCRYPTED  •  TLS-AES256  •  1-DEVICE SECURE";
    foot.font=[UIFont monospacedSystemFontOfSize:8.5 weight:UIFontWeightBold];
    foot.textColor=[UIColor colorWithWhite:1 alpha:0.45];foot.textAlignment=NSTextAlignmentCenter;
    
    UIView*footBadge=ZXGlassView(14);footBadge.translatesAutoresizingMaskIntoConstraints=NO;
    footBadge.backgroundColor=[UIColor colorWithRed:0.12 green:0.02 blue:0.04 alpha:0.75];
    footBadge.layer.cornerRadius=14;footBadge.layer.borderColor=[UIColor colorWithRed:1.0 green:0.25 blue:0.4 alpha:0.35].CGColor;
    footBadge.layer.borderWidth=0.8;
    [footBadge addSubview:foot];
    [self.view addSubview:footBadge];
    
    [NSLayoutConstraint activateConstraints:@[
        [_card.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:22],
        [_card.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-22],
        [_card.bottomAnchor constraintEqualToAnchor:_btn.topAnchor constant:-16],
        
        [devInfo.bottomAnchor constraintEqualToAnchor:_card.topAnchor constant:-14],
        [devInfo.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        
        [badge.bottomAnchor constraintEqualToAnchor:devInfo.topAnchor constant:-10],
        [badge.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        
        [badgeLbl.topAnchor constraintEqualToAnchor:badge.topAnchor constant:7],
        [badgeLbl.bottomAnchor constraintEqualToAnchor:badge.bottomAnchor constant:-7],
        [badgeLbl.leadingAnchor constraintEqualToAnchor:badge.leadingAnchor constant:22],
        [badgeLbl.trailingAnchor constraintEqualToAnchor:badge.trailingAnchor constant:-22],
        
        [lbl.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:16],
        [lbl.topAnchor constraintEqualToAnchor:_card.topAnchor constant:15],
        [hwidLbl.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-16],
        [hwidLbl.centerYAnchor constraintEqualToAnchor:lbl.centerYAnchor],
        
        [inBox.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:12],
        [inBox.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-12],
        [inBox.topAnchor constraintEqualToAnchor:lbl.bottomAnchor constant:12],
        [inBox.heightAnchor constraintEqualToConstant:46],
        
        [_f.leadingAnchor constraintEqualToAnchor:inBox.leadingAnchor constant:14],
        [_f.trailingAnchor constraintEqualToAnchor:pasteBtn.leadingAnchor constant:-6],
        [_f.topAnchor constraintEqualToAnchor:inBox.topAnchor],
        [_f.bottomAnchor constraintEqualToAnchor:inBox.bottomAnchor],
        
        [pasteBtn.trailingAnchor constraintEqualToAnchor:inBox.trailingAnchor constant:-6],
        [pasteBtn.centerYAnchor constraintEqualToAnchor:inBox.centerYAnchor],
        [pasteBtn.widthAnchor constraintEqualToConstant:54],
        [pasteBtn.heightAnchor constraintEqualToConstant:32],
        
        [remRow.topAnchor constraintEqualToAnchor:inBox.bottomAnchor constant:10],
        [remRow.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:14],
        [remRow.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-14],
        [remRow.bottomAnchor constraintEqualToAnchor:_card.bottomAnchor constant:-12],
        [remRow.heightAnchor constraintEqualToConstant:32],
        
        [remLbl.leadingAnchor constraintEqualToAnchor:remRow.leadingAnchor],
        [remLbl.centerYAnchor constraintEqualToAnchor:remRow.centerYAnchor],
        [remSw.trailingAnchor constraintEqualToAnchor:remRow.trailingAnchor],
        [remSw.centerYAnchor constraintEqualToAnchor:remRow.centerYAnchor],
        
        [_btn.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor],
        [_btn.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor],
        [_btn.bottomAnchor constraintEqualToAnchor:footBadge.topAnchor constant:-18],
        [_btn.heightAnchor constraintEqualToConstant:50],
        
        [_msg.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [_msg.topAnchor constraintEqualToAnchor:_btn.bottomAnchor constant:4],
        [_msg.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor],
        [_msg.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor],
        
        [_sp.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [_sp.centerYAnchor constraintEqualToAnchor:_btn.centerYAnchor],
        
        [footBadge.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [footBadge.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor constant:-14],
        
        [foot.topAnchor constraintEqualToAnchor:footBadge.topAnchor constant:7],
        [foot.bottomAnchor constraintEqualToAnchor:footBadge.bottomAnchor constant:-7],
        [foot.leadingAnchor constraintEqualToAnchor:footBadge.leadingAnchor constant:16],
        [foot.trailingAnchor constraintEqualToAnchor:footBadge.trailingAnchor constant:-16],
    ]];
}
-(void)btnTouchDown{
    [UIView animateWithDuration:0.15 animations:^{
        self->_btn.transform = CGAffineTransformMakeScale(0.96, 0.96);
    }];
}
-(void)btnTouchUp{
    [UIView animateWithDuration:0.25 delay:0 usingSpringWithDamping:0.6 initialSpringVelocity:0.5 options:0 animations:^{
        self->_btn.transform = CGAffineTransformIdentity;
    } completion:nil];
}
-(void)shakeCard{
    AudioServicesPlaySystemSound(1521);
    CAKeyframeAnimation *shake = [CAKeyframeAnimation animationWithKeyPath:@"position.x"];
    shake.values = @[@(0), @(-12), @(12), @(-8), @(8), @(-4), @(4), @(0)];
    shake.keyTimes = @[@0, @0.15, @0.3, @0.45, @0.6, @0.75, @0.9, @1];
    shake.duration = 0.45;
    shake.additive = YES;
    [_card.layer addAnimation:shake forKey:@"card_shake"];
}
-(void)pasteKey{
    NSString*pb=[UIPasteboard generalPasteboard].string;
    if(pb.length){
        _f.text=[pb stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].uppercaseString;
    }
}
-(void)activate{
    NSString*key=[_f.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet].uppercaseString;
    if(!key.length){
        [self shakeCard];
        _msg.text=@"> Error: Enter license key";_msg.textColor=[UIColor systemYellowColor];return;
    }
    
    UISwitch*remSw = (UISwitch*)[self.view viewWithTag:888];
    BOOL isRemember = remSw ? remSw.isOn : YES;

    
    NSString*hwid = ZXGetHWID();
    [_sp startAnimating];_btn.enabled=NO;_msg.text=@"> Verifying license on auth node...";_msg.textColor=ZXGray;
    NSString *mdlEnc = [ZXDeviceModelName() stringByAddingPercentEncodingWithAllowedCharacters:NSCharacterSet.URLQueryAllowedCharacterSet] ?: @"iPhone";
    NSString *iosEnc = [[UIDevice currentDevice].systemVersion stringByAddingPercentEncodingWithAllowedCharacters:NSCharacterSet.URLQueryAllowedCharacterSet] ?: @"";
    NSString*url=[NSString stringWithFormat:@"%@/verify?key=%@&device=%@&model=%@&ios=%@",kServerBase,
        [key stringByAddingPercentEncodingWithAllowedCharacters:NSCharacterSet.URLQueryAllowedCharacterSet], hwid, mdlEnc, iosEnc];
    NSMutableURLRequest *vReq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
    [vReq setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
    [vReq setValue:ZXBinaryIntegrityHash() forHTTPHeaderField:@"X-Bin-Hash"];
    [vReq setValue:@"ZEXInjectorApp/3.0" forHTTPHeaderField:@"User-Agent"];
    [[ZXSecureSession()dataTaskWithRequest:vReq completionHandler:^(NSData*d,NSURLResponse*r,NSError*e){
        dispatch_async(dispatch_get_main_queue(),^{
            [self->_sp stopAnimating];self->_btn.enabled=YES;
            if(!d||e){
                [self shakeCard];
                self->_msg.text=@"> Server connection failed";self->_msg.textColor=UIColor.systemRedColor;return;
            }
            NSDictionary*j=[NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
            if([j[@"valid"]boolValue]){
                NSString *sTok = [j[@"session_token"] isKindOfClass:NSString.class] ? j[@"session_token"] : @"";
                NSString *eKey = [j[@"enc_key"] isKindOfClass:NSString.class] ? j[@"enc_key"] : @"";
                ZXSetSessionCreds(key, sTok, eKey);
                if(isRemember) {
                    [[NSUserDefaults standardUserDefaults]setObject:key forKey:kSavedKey];
                    [[NSUserDefaults standardUserDefaults]setBool:YES forKey:kSaveKeyToggle];
                } else {
                    [[NSUserDefaults standardUserDefaults]removeObjectForKey:kSavedKey];
                    [[NSUserDefaults standardUserDefaults]setBool:NO forKey:kSaveKeyToggle];
                }
                [[NSUserDefaults standardUserDefaults]setObject:j[@"created_at"]?:@"N/A" forKey:kKeyCreatedAt];
                [[NSUserDefaults standardUserDefaults]setObject:j[@"expires_at"]?:@"PERMANENT" forKey:kKeyExpiresAt];
                NSString *rawTier = [j[@"key_type"] isKindOfClass:NSString.class] ? [j[@"key_type"] lowercaseString]
                                  : ([j[@"tier"] isKindOfClass:NSString.class] ? [j[@"tier"] lowercaseString] : nil);
                if (!rawTier.length) {
                    if ([key containsString:@"ADMIN"]) rawTier = @"admin";
                    else if ([key containsString:@"FREE"]) rawTier = @"free";
                    else rawTier = @"premium";
                }
                [[NSUserDefaults standardUserDefaults] setObject:rawTier forKey:kKeyTier];
                [[NSUserDefaults standardUserDefaults]synchronize];
                
                self->_msg.text=@"> Access Granted: Verified!";self->_msg.textColor=ZXGreen;ZXPlay(@"welcome_jester");
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW,600*NSEC_PER_MSEC),dispatch_get_main_queue(),^{if(self.onAuth)self.onAuth();});
            } else {
                [self shakeCard];
                if ([j[@"device_banned"] boolValue]) {
                    self->_msg.text = @"> DEVICE PERMANENTLY BANNED";
                    self->_msg.textColor = UIColor.systemRedColor;
                    return;
                }
                NSString *reason = j[@"reason"] ?: @"Invalid or expired key";
                self->_msg.text=[NSString stringWithFormat:@"> Access Denied: %@", reason];self->_msg.textColor=UIColor.systemRedColor;
            }
        });
    }]resume];
}
@end

// ── ZXMainVC ──────────────────────────────────────────────────────
@interface ZXMainVC : UIViewController<UITableViewDataSource,UITableViewDelegate>
@property (nonatomic, strong) NSString *selectedGameMode;
@property (nonatomic, copy) NSString *lastTargetError;
@end
@implementation ZXMainVC{
    ZXConfig*_cfg;NSInteger _tab;
    UILabel*_connLbl,*_verLbl,*_headerConn;
    UITableView*_tv;
    NSArray<UIButton*>*_tabBtns;
    UIView *_modeOverlay;
    UIView *_typeContainer;
    UIView *_accountContainer;
    UILabel *_modeBadgeLbl;
    UIView *_systemView, *_tabBar, *_tabIndicator;
    UIButton *_cleanCacheBtn, *_methodBtn;
    NSLayoutConstraint *_tvTopPlain;
    UILabel *_cacheStatusLbl, *_timerLbl, *_timerStatusLbl;

    UIActivityIndicatorView *_cacheSpin;
    NSTimer *_clockTimer;
    CALayer *_secHand, *_minHand, *_hrHand;
}
-(void)dealloc{[_clockTimer invalidate];_clockTimer=nil;}
-(UIStatusBarStyle)preferredStatusBarStyle{return UIStatusBarStyleLightContent;}
-(NSArray<ZXSlot*>*)currentSlots{
    if(!_cfg || _tab==4)return @[];
    NSArray<ZXSlot*>*raw = nil;
    if (_tab == 0) raw = _cfg.opt1;
    else if (_tab == 1) raw = _cfg.opt4;
    else if (_tab == 2) raw = _cfg.opt3;
    else if (_tab == 3) raw = _cfg.opt5;
    NSMutableArray<ZXSlot*>*filtered = [NSMutableArray array];
    BOOL isMax = [self.selectedGameMode isEqualToString:@"FFMAX"];
    NSString *keyTier = [[[NSUserDefaults standardUserDefaults] stringForKey:kKeyTier] ?: @"premium" lowercaseString];
    for(ZXSlot* s in raw){
        NSString *sTier = (s.tier.length > 0) ? s.tier.lowercaseString : @"user";
        if ([keyTier isEqualToString:@"free"]) {
            if (![sTier isEqualToString:@"free"]) continue;
        } else if (![keyTier isEqualToString:@"admin"]) {
            if ([sTier isEqualToString:@"admin"]) continue;
        }
        NSString *sName = s.name ? s.name.uppercaseString : @"";
        NSString *sDesc = s.desc ? s.desc.uppercaseString : @"";
        
        // Strict game mode exclusion by slot name and description
        if (isMax) {
            if ([sName containsString:@"FFTH"] || [sName containsString:@"NORMAL"] ||
                [sDesc containsString:@"FFTH"] || [sDesc containsString:@"NORMAL"]) continue;
            if (s.ffthPath.length > 0 && s.ffmaxPath.length == 0) continue;
        } else {
            if ([sName containsString:@"FFMAX"] || [sName containsString:@" MAX"] || [sName hasSuffix:@"MAX"] ||
                [sDesc containsString:@"FFMAX"] || [sDesc containsString:@" MAX"] || [sDesc hasSuffix:@"MAX"]) continue;
            if (s.ffmaxPath.length > 0 && s.ffthPath.length == 0) continue;
        }
        
        [filtered addObject:s];
    }
    return filtered;
}
static NSString *ZXContainerPathViaCMClass(uint64_t cmClass, NSString *bundleId) {
    if (!bundleId.length) return nil;
    void *mgr = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_LAZY);
    if (!mgr) return nil;
    void *(*q_create)(void) = dlsym(mgr, "container_query_create");
    void (*q_set_class)(void *, uint64_t) = dlsym(mgr, "container_query_set_class");
    void (*q_set_ids)(void *, void *) = dlsym(mgr, "container_query_set_identifiers");
    void *(*q_single)(void *) = dlsym(mgr, "container_query_get_single_result");
    const char *(*c_get_path)(void *) = dlsym(mgr, "container_object_get_path") ?: dlsym(mgr, "container_get_path");
    void (*q_free)(void *) = dlsym(mgr, "container_query_free");
    void *(*xpc_str)(const char *) = dlsym(RTLD_DEFAULT, "xpc_string_create");
    void *(*xpc_arr)(const void *const *, size_t) = dlsym(RTLD_DEFAULT, "xpc_array_create");
    void (*xpc_rel)(void *) = dlsym(RTLD_DEFAULT, "xpc_release");
    if (!q_create || !q_set_class || !q_set_ids || !q_single || !c_get_path || !q_free || !xpc_str || !xpc_rel) return nil;

    NSString *outPath = nil;
    for (int mode = 0; mode < 2 && !outPath; mode++) {
        void *q = q_create();
        if (!q) break;
        q_set_class(q, cmClass);
        void *s = xpc_str(bundleId.UTF8String);
        void *arg = (mode == 0 && xpc_arr && s) ? xpc_arr((const void *const *)&s, 1) : s;
        if (arg) {
            q_set_ids(q, arg);
            void *res = q_single(q);
            if (res) {
                const char *p = c_get_path(res);
                if (p && p[0]) {
                    outPath = [NSString stringWithUTF8String:p];
                    if ([outPath hasPrefix:@"/var/"]) outPath = [@"/private" stringByAppendingString:outPath];
                }
            }
            if (arg != s) xpc_rel(arg);
        }
        if (s) xpc_rel(s);
        q_free(q);
    }
    return outPath;
}

static NSString *ZXFindContainerViaCMIterate(NSString *gameId, BOOL wantMax) {
    void *mgr = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_LAZY);
    if (!mgr) return nil;
    void *(*q_create)(void) = dlsym(mgr, "container_query_create");
    void (*q_set_class)(void *, uint64_t) = dlsym(mgr, "container_query_set_class");
    bool (*q_iter)(void *, bool (^)(void *)) = dlsym(mgr, "container_query_iterate_results_sync");
    const char *(*c_get_id)(void *) = dlsym(mgr, "container_object_get_identifier") ?: dlsym(mgr, "container_result_get_identifier") ?: dlsym(mgr, "container_get_identifier");
    const char *(*c_get_path)(void *) = dlsym(mgr, "container_object_get_path") ?: dlsym(mgr, "container_get_path");
    void (*q_free)(void *) = dlsym(mgr, "container_query_free");
    if (!q_create || !q_set_class || !q_iter || !c_get_id || !c_get_path || !q_free) return nil;

    void *q = q_create();
    if (!q) return nil;
    q_set_class(q, 2);
    __block NSString *exact = nil;
    __block NSString *fuzzy = nil;
    q_iter(q, ^bool(void *res) {
        if (!res) return true;
        const char *cid = c_get_id(res);
        const char *cp = c_get_path(res);
        if (!cid || !cp) return true;
        NSString *ident = [NSString stringWithUTF8String:cid];
        NSString *path = [NSString stringWithUTF8String:cp];
        if ([path hasPrefix:@"/var/"]) path = [@"/private" stringByAppendingString:path];
        if ([ident isEqualToString:gameId]) {
            exact = path;
            return false;
        }
        NSString *low = ident.lowercaseString;
        if (!fuzzy && [low containsString:@"freefire"] && ((wantMax && [low containsString:@"max"]) || (!wantMax && ![low containsString:@"max"]))) {
            fuzzy = path;
        }
        return true;
    });
    q_free(q);
    return exact ?: fuzzy;
}

static BOOL ZXVerifyContainerMatchesGame(NSString *cDir, NSString *gameId, BOOL requirePositive) {
    if (!cDir.length || !gameId.length) return NO;
    if (FFWorseQueryGrantPath(cDir, NO) < 0) return NO;
    NSString *cc = [cDir stringByAppendingPathComponent:@"Documents/contentcache"];
    FFWorseQueryGrantPath(cc, NO);
    struct stat ccSt;
    if (lstat(cc.fileSystemRepresentation, &ccSt) != 0) return NO;
    NSString *lsBid = wq_bundle_id_for_container(cDir);
    if (lsBid.length > 0) {
        return [lsBid isEqualToString:gameId];
    }
    NSString *metaPath = [cDir stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
    NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:metaPath];
    NSString *ident = [meta[@"MCMMetadataIdentifier"] isKindOfClass:NSString.class] ? meta[@"MCMMetadataIdentifier"] : nil;
    if (ident.length > 0) {
        return [ident isEqualToString:gameId];
    }
    NSString *prefPath = [cDir stringByAppendingPathComponent:[NSString stringWithFormat:@"Library/Preferences/%@.plist", gameId]];
    if ([NSFileManager.defaultManager fileExistsAtPath:prefPath]) {
        return YES;
    }
    return !requirePositive;
}

static NSString *ZXFindContainerFromCSStore(NSString *gameId) {
    NSMutableArray<NSString *> *cacheDirs = [NSMutableArray array];
    NSString *lsdRoot = ZXContainerPathViaCMClass(10, @"systemgroup.com.apple.lsd");
    if (lsdRoot.length > 0) {
        [cacheDirs addObject:[lsdRoot stringByAppendingPathComponent:@"Library/Caches"]];
    }
    [cacheDirs addObject:@"/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.lsd/Library/Caches"];
    [cacheDirs addObject:@"/private/var/mobile/Library/Caches"];

    // Also scan /private/var/containers/Shared/SystemGroup/<UUID>/Library/Caches if grantable
    NSString *sysGrpRoot = @"/private/var/containers/Shared/SystemGroup";
    if (FFWorseQueryGrantPath(sysGrpRoot, NO) >= 0) {
        NSArray<NSString *> *sgUUIDs = [NSFileManager.defaultManager contentsOfDirectoryAtPath:sysGrpRoot error:nil];
        for (NSString *u in sgUUIDs ?: @[]) {
            if (u.length >= 16) {
                [cacheDirs addObject:[[sysGrpRoot stringByAppendingPathComponent:u] stringByAppendingPathComponent:@"Library/Caches"]];
            }
        }
    }

    NSFileManager *fm = NSFileManager.defaultManager;
    NSData *needle = [gameId dataUsingEncoding:NSUTF8StringEncoding];
    NSData *appPrefix = [@"Containers/Data/Application/" dataUsingEncoding:NSUTF8StringEncoding];
    if (!needle.length || !appPrefix.length) return nil;

    for (NSString *dir in cacheDirs) {
        FFWorseQueryGrantPath(dir, NO);
        NSArray<NSString *> *files = [fm contentsOfDirectoryAtPath:dir error:nil];
        for (NSString *f in files ?: @[]) {
            if (![f hasPrefix:@"com.apple.LaunchServices-"] || ![f hasSuffix:@".csstore"]) continue;
            NSString *full = [dir stringByAppendingPathComponent:f];
            FFWorseQueryGrantPath(full, NO);
            NSData *data = [NSData dataWithContentsOfFile:full options:NSDataReadingMappedIfSafe error:nil];
            if (!data.length || data.length > 64 * 1024 * 1024) continue;
            NSUInteger pos = 0;
            while (pos < data.length) {
                NSRange hit = [data rangeOfData:needle options:0 range:NSMakeRange(pos, data.length - pos)];
                if (hit.location == NSNotFound) break;
                NSUInteger winStart = (hit.location > 4096) ? (hit.location - 4096) : 0;
                NSUInteger winEnd = MIN(data.length, hit.location + 8192);
                NSRange winRange = NSMakeRange(winStart, winEnd - winStart);
                NSRange pHit = [data rangeOfData:appPrefix options:0 range:winRange];
                if (pHit.location != NSNotFound && NSMaxRange(pHit) + 36 <= data.length) {
                    NSString *uuidStr = [[NSString alloc] initWithBytes:(const uint8_t *)data.bytes + NSMaxRange(pHit) length:36 encoding:NSASCIIStringEncoding];
                    if (uuidStr.length == 36 && [[NSUUID alloc] initWithUUIDString:uuidStr]) {
                        NSString *cand = [@"/private/var/mobile/Containers/Data/Application" stringByAppendingPathComponent:uuidStr];
                        if (ZXVerifyContainerMatchesGame(cand, gameId, YES)) {
                            return cand;
                        }
                    }
                }
                pos = NSMaxRange(hit);
            }
        }
    }
    return nil;
}

static NSMutableDictionary<NSString *, NSString *> *ZXFoundContainers = nil;
static BOOL ZXScanInProgress = NO;
static BOOL ZXScanDone = NO;
static NSString *ZXDebugScanInfo = @"not_started";

static void ZXParseCSStoreFileForGames(NSString *fullPath) {
    NSData *data = [NSData dataWithContentsOfFile:fullPath options:NSDataReadingMappedIfSafe error:nil];
    if (!data.length || data.length > 64 * 1024 * 1024) return;
    NSData *appPrefix = [@"Containers/Data/Application/" dataUsingEncoding:NSUTF8StringEncoding];
    for (NSString *gid in @[@"com.dts.freefireth", @"com.dts.freefiremax"]) {
        if (ZXFoundContainers[gid]) continue;
        NSData *needle = [gid dataUsingEncoding:NSUTF8StringEncoding];
        NSUInteger pos = 0;
        while (pos < data.length) {
            NSRange hit = [data rangeOfData:needle options:0 range:NSMakeRange(pos, data.length - pos)];
            if (hit.location == NSNotFound) break;
            NSUInteger winStart = (hit.location > 4096) ? (hit.location - 4096) : 0;
            NSUInteger winEnd = MIN(data.length, hit.location + 8192);
            NSRange winRange = NSMakeRange(winStart, winEnd - winStart);
            NSRange pHit = [data rangeOfData:appPrefix options:0 range:winRange];
            if (pHit.location != NSNotFound && NSMaxRange(pHit) + 36 <= data.length) {
                NSString *uuidStr = [[NSString alloc] initWithBytes:(const uint8_t *)data.bytes + NSMaxRange(pHit) length:36 encoding:NSASCIIStringEncoding];
                if (uuidStr.length == 36 && [[NSUUID alloc] initWithUUIDString:uuidStr]) {
                    NSString *cand = [@"/private/var/mobile/Containers/Data/Application" stringByAppendingPathComponent:uuidStr];
                    if (ZXVerifyContainerMatchesGame(cand, gid, YES)) {
                        @synchronized (ZXFoundContainers) {
                            ZXFoundContainers[gid] = cand;
                        }
                        break;
                    }
                }
            }
            pos = NSMaxRange(hit);
        }
    }
}

void ZXPrewarmContainersAsync(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        ZXFoundContainers = [NSMutableDictionary dictionary];
    });
    if (ZXScanInProgress || ZXScanDone) return;
    ZXScanInProgress = YES;
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        @autoreleasepool {
            if (FFWorseQuerySupported() && FFWorseQueryPrepare()) {
                NSString *th = FFWorseQueryDataContainerCandidate(@"com.dts.freefireth");
                if (th.length > 0) {
                    @synchronized (ZXFoundContainers) { ZXFoundContainers[@"com.dts.freefireth"] = th; }
                    [[NSUserDefaults standardUserDefaults] setObject:th forKey:@"ZXSavedContainerV2_com.dts.freefireth"];
                }
                NSString *mx = FFWorseQueryDataContainerCandidate(@"com.dts.freefiremax");
                if (mx.length > 0) {
                    @synchronized (ZXFoundContainers) { ZXFoundContainers[@"com.dts.freefiremax"] = mx; }
                    [[NSUserDefaults standardUserDefaults] setObject:mx forKey:@"ZXSavedContainerV2_com.dts.freefiremax"];
                }
                if (th.length > 0 || mx.length > 0) {
                    ZXDebugScanInfo = @"wq_ls_ok";
                    ZXScanInProgress = NO;
                    ZXScanDone = YES;
                    return;
                }
            }
            int (*fn_fsgetpath)(char *, size_t, fsid_t *, uint64_t) = dlsym(RTLD_DEFAULT, "fsgetpath");
            if (fn_fsgetpath && FFWorseQuerySupported() && FFWorseQueryPrepare()) {
                struct statfs sfs;
                if (statfs("/private/var/mobile", &sfs) == 0) {
                    fsid_t fsid = sfs.f_fsid;
                    struct stat stHome = {0}, stRoot = {0};
                    stat(NSHomeDirectory().fileSystemRepresentation, &stHome);
                    stat("/private/var/mobile/Containers/Data/Application", &stRoot);

                    NSMutableSet<NSString *> *seenUUIDs = [NSMutableSet set];
                    __block volatile int fsHits = 0, csHits = 0, appHits = 0;

                    void (^scanRange)(uint64_t, uint64_t) = ^(uint64_t startIno, uint64_t endIno) {
                        if (endIno < startIno) return;
                        uint64_t total = endIno - startIno + 1;
                        uint64_t workers = 4;
                        uint64_t chunk = (total + workers - 1) / workers;
                        dispatch_apply(workers, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^(size_t w) {
                            uint64_t s = startIno + (uint64_t)w * chunk;
                            uint64_t e = MIN(endIno, s + chunk - 1);
                            char buf[1024];
                            for (uint64_t ino = s; ino <= e; ino++) {
                                @synchronized (ZXFoundContainers) {
                                    if (ZXFoundContainers[@"com.dts.freefireth"] && ZXFoundContainers[@"com.dts.freefiremax"]) return;
                                }
                                int r = fn_fsgetpath(buf, sizeof(buf), &fsid, ino);
                                if (r <= 0) continue;
                                __sync_fetch_and_add(&fsHits, 1);
                                if (strstr(buf, "com.apple.LaunchServices-") && strstr(buf, ".csstore")) {
                                    __sync_fetch_and_add(&csHits, 1);
                                    NSString *csPath = [NSString stringWithUTF8String:buf];
                                    if (csPath.length > 0 && FFWorseQueryGrantPath(csPath, NO) >= 0) {
                                        ZXParseCSStoreFileForGames(csPath);
                                    }
                                    continue;
                                }
                                const char *appMarker = strstr(buf, "/Containers/Data/Application/");
                                if (appMarker) {
                                    const char *uStart = appMarker + strlen("/Containers/Data/Application/");
                                    if (strlen(uStart) >= 36 && (strcasestr(buf, "freefire") != NULL)) {
                                        NSString *uuid = [[NSString alloc] initWithBytes:uStart length:36 encoding:NSASCIIStringEncoding];
                                        BOOL isNew = NO;
                                        @synchronized (seenUUIDs) {
                                            if (uuid.length == 36 && ![seenUUIDs containsObject:uuid] && [[NSUUID alloc] initWithUUIDString:uuid]) {
                                                [seenUUIDs addObject:uuid];
                                                isNew = YES;
                                            }
                                        }
                                        if (isNew) {
                                            __sync_fetch_and_add(&appHits, 1);
                                            NSString *cDir = [@"/private/var/mobile/Containers/Data/Application" stringByAppendingPathComponent:uuid];
                                            if (FFWorseQueryGrantPath(cDir, NO) >= 0) {
                                                NSString *metaPath = [cDir stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
                                                NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:metaPath];
                                                NSString *ident = [meta[@"MCMMetadataIdentifier"] isKindOfClass:NSString.class] ? meta[@"MCMMetadataIdentifier"] : nil;
                                                NSString *key = ident.length > 0 ? ident : (strcasestr(buf, "freefiremax") ? @"com.dts.freefiremax" : @"com.dts.freefireth");
                                                @synchronized (ZXFoundContainers) {
                                                    ZXFoundContainers[key] = cDir;
                                                }
                                                [[NSUserDefaults standardUserDefaults] setObject:cDir forKey:[@"ZXSavedContainerV2_" stringByAppendingString:key]];
                                            }
                                        }
                                    }
                                }
                                if ((ino & 0x3FFFF) == 0) {
                                    ZXDebugScanInfo = [NSString stringWithFormat:@"ino=%llu h=%d cs=%d app=%d", (unsigned long long)stHome.st_ino, fsHits, csHits, appHits];
                                }
                            }
                        });
                    };

                    ZXDebugScanInfo = [NSString stringWithFormat:@"scanning ino=%llu", (unsigned long long)stHome.st_ino];
                    if (stHome.st_ino > 0) {
                        uint64_t lo = (stHome.st_ino > 2000000) ? (stHome.st_ino - 2000000) : 1;
                        scanRange(lo, stHome.st_ino + 200000);
                    }
                    scanRange(1, 5000000);
                    if (stRoot.st_ino > 0) {
                        uint64_t rlo = (stRoot.st_ino > 2000000) ? (stRoot.st_ino - 2000000) : 1;
                        scanRange(rlo, stRoot.st_ino + 2000000);
                    }
                    // Step backwards up to 50M inodes from stHome in 4M chunks
                    if (stHome.st_ino > 2000000) {
                        uint64_t curHigh = stHome.st_ino - 2000000;
                        uint64_t minLow = (stHome.st_ino > 50000000) ? (stHome.st_ino - 50000000) : 1;
                        while (curHigh > minLow) {
                            @synchronized (ZXFoundContainers) {
                                if (ZXFoundContainers[@"com.dts.freefireth"] && ZXFoundContainers[@"com.dts.freefiremax"]) break;
                            }
                            uint64_t curLow = (curHigh > 4000000) ? (curHigh - 4000000) : minLow;
                            if (curLow < minLow) curLow = minLow;
                            scanRange(curLow, curHigh);
                            if (curLow <= minLow) break;
                            curHigh = curLow - 1;
                        }
                    }
                    ZXDebugScanInfo = [NSString stringWithFormat:@"ino=%llu h=%d cs=%d app=%d", (unsigned long long)stHome.st_ino, fsHits, csHits, appHits];
                } else {
                    ZXDebugScanInfo = @"statfs_fail";
                }
            } else {
                ZXDebugScanInfo = fn_fsgetpath ? @"wq_not_ready" : @"no_fsgetpath";
            }
            ZXScanInProgress = NO;
            ZXScanDone = YES;
        }
    });
}

static NSString *ZXFindContainerForMode(NSString *gameId, NSString *mode, NSString **debugOut) {
    BOOL wantMax = [mode isEqualToString:@"FFMAX"];
    // 1. Live LaunchServices / LSApplicationProxy lookup first so stale cached UUIDs never win
    NSString *liveCand = FFWorseQueryDataContainerCandidate(gameId);
    if (liveCand.length > 0 && FFWorseQueryGrantPath(liveCand, NO) >= 0) {
        @synchronized (ZXFoundContainers) { ZXFoundContainers[gameId] = liveCand; }
        [[NSUserDefaults standardUserDefaults] setObject:liveCand forKey:[@"ZXSavedContainerV2_" stringByAppendingString:gameId]];
        return liveCand;
    }

    // 2. Instant in-memory / saved cache
    @synchronized (ZXFoundContainers) {
        NSString *fast = ZXFoundContainers[gameId];
        if (fast.length > 0 && access(fast.UTF8String, R_OK) == 0) return fast;
    }
    NSString *saved = [[NSUserDefaults standardUserDefaults] stringForKey:[@"ZXSavedContainerV2_" stringByAppendingString:gameId]];
    if (saved.length > 0) {
        if (ZXVerifyContainerMatchesGame(saved, gameId, NO)) return saved;
        [[NSUserDefaults standardUserDefaults] removeObjectForKey:[@"ZXSavedContainerV2_" stringByAppendingString:gameId]];
    }

    // 2. Instant MCM / LSApplicationProxy direct lookup (no directory scan)
    NSString *direct = ZXContainerPathViaCMClass(2, gameId);
    if (!direct.length) {
        Class proxyCls = NSClassFromString(@"LSApplicationProxy");
        SEL proxySel = NSSelectorFromString(@"applicationProxyForIdentifier:");
        if ([proxyCls respondsToSelector:proxySel]) {
            id proxy = ((id (*)(id, SEL, NSString *))objc_msgSend)(proxyCls, proxySel, gameId);
            SEL urlSel = NSSelectorFromString(@"dataContainerURL");
            if ([proxy respondsToSelector:urlSel]) {
                NSURL *u = ((id (*)(id, SEL))objc_msgSend)(proxy, urlSel);
                if ([u isKindOfClass:NSURL.class] && u.path.length) direct = u.path;
            }
        }
    }
    if (direct.length > 0) {
        @synchronized (ZXFoundContainers) { ZXFoundContainers[gameId] = direct; }
        [[NSUserDefaults standardUserDefaults] setObject:direct forKey:[@"ZXSavedContainerV2_" stringByAppendingString:gameId]];
        return direct;
    }

    // 3. Direct Apps root scan if already readable (kexploit / TrollStore / bad_query / cached blobswap)
    NSString *appsRootDirect = @"/private/var/mobile/Containers/Data/Application";
    if (access(appsRootDirect.UTF8String, R_OK) == 0) {
        NSFileManager *fm = NSFileManager.defaultManager;
        NSArray<NSString *> *uuids = [fm contentsOfDirectoryAtPath:appsRootDirect error:nil];
        NSString *fuzzy = nil;
        NSString *avatarProbe = nil;
        int avatarCount = 0;
        for (NSString *u in uuids) {
            if (u.length < 16) continue;
            NSString *cPath = [appsRootDirect stringByAppendingPathComponent:u];
            NSString *metaPath = [cPath stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
            NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:metaPath];
            NSString *ident = [meta[@"MCMMetadataIdentifier"] isKindOfClass:NSString.class] ? meta[@"MCMMetadataIdentifier"] : nil;
            if ([ident isEqualToString:gameId]) {
                @synchronized (ZXFoundContainers) { ZXFoundContainers[gameId] = cPath; }
                [[NSUserDefaults standardUserDefaults] setObject:cPath forKey:[@"ZXSavedContainerV2_" stringByAppendingString:gameId]];
                return cPath;
            }
            NSString *prefPath = [cPath stringByAppendingPathComponent:[NSString stringWithFormat:@"Library/Preferences/%@.plist", gameId]];
            if ([fm fileExistsAtPath:prefPath]) {
                @synchronized (ZXFoundContainers) { ZXFoundContainers[gameId] = cPath; }
                [[NSUserDefaults standardUserDefaults] setObject:cPath forKey:[@"ZXSavedContainerV2_" stringByAppendingString:gameId]];
                return cPath;
            }
            NSString *avPath = [cPath stringByAppendingPathComponent:@"Documents/contentcache/Compulsory/ios/gameassetbundles/avatar"];
            if ([fm fileExistsAtPath:avPath]) {
                avatarCount++;
                if (!avatarProbe) avatarProbe = cPath;
            }
            if (ident.length > 0) {
                NSString *low = ident.lowercaseString;
                if ([low containsString:@"freefire"] && ((wantMax && [low containsString:@"max"]) || (!wantMax && ![low containsString:@"max"]))) {
                    fuzzy = cPath;
                }
            }
        }
        if (fuzzy.length > 0) return fuzzy;
        if (avatarCount == 1 && avatarProbe.length > 0) return avatarProbe;
    }
    @synchronized (ZXFoundContainers) {
        NSString *cached = ZXFoundContainers[gameId];
        if (cached.length > 0) {
            if (ZXVerifyContainerMatchesGame(cached, gameId, NO)) return cached;
            [ZXFoundContainers removeObjectForKey:gameId];
        }
        for (NSString *k in [ZXFoundContainers allKeys]) {
            NSString *low = k.lowercaseString;
            if ([low containsString:@"freefire"] && ((wantMax && [low containsString:@"max"]) || (!wantMax && ![low containsString:@"max"]))) {
                NSString *cand = ZXFoundContainers[k];
                if (cand.length > 0 && FFWorseQueryGrantPath(cand, NO) >= 0) return cand;
            }
        }
    }
    NSString *c = FFWorseQueryDataContainerCandidate(gameId);
    if (c.length > 0) {
        int64_t gh = FFWorseQueryGrantPath(c, NO);
        if (gh >= 0) return c;
        if (debugOut && !(*debugOut).length) {
            NSString *r = FFWorseQueryFailureReason();
            *debugOut = r.length ? r : [NSString stringWithFormat:@"Grant failed (%lld)", (long long)gh];
        }
    }
    c = ZXContainerPathViaCMClass(2, gameId);
    if (c.length > 0) return c;
    c = ZXFindContainerViaCMIterate(gameId, wantMax);
    if (c.length > 0) return c;
    Class wsClass = NSClassFromString(@"LSApplicationWorkspace");
    SEL defSel = NSSelectorFromString(@"defaultWorkspace");
    SEL allSel = NSSelectorFromString(@"allApplications");
    if ([wsClass respondsToSelector:defSel]) {
        id ws = ((id (*)(id, SEL))objc_msgSend)(wsClass, defSel);
        if ([ws respondsToSelector:allSel]) {
            NSArray *apps = ((id (*)(id, SEL))objc_msgSend)(ws, allSel);
            for (id proxy in apps) {
                SEL idSel = NSSelectorFromString(@"applicationIdentifier");
                if (![proxy respondsToSelector:idSel]) continue;
                NSString *appId = ((id (*)(id, SEL))objc_msgSend)(proxy, idSel);
                if (![appId isKindOfClass:NSString.class]) continue;
                NSString *low = appId.lowercaseString;
                if ([low containsString:@"freefire"]) {
                    if (wantMax && ![low containsString:@"max"]) continue;
                    if (!wantMax && [low containsString:@"max"]) continue;
                    NSString *cand = FFWorseQueryDataContainerCandidate(appId);
                    if (cand.length > 0) return cand;
                }
            }
        }
    }
    // Fast directory scan via worse_query / bad_query (5ms instead of 20s inode scan)
    NSString *appsRoot = @"/private/var/mobile/Containers/Data/Application";
    int64_t rootGrant = FFWorseQueryGrantPath(appsRoot, NO);
    if (rootGrant >= 0) {
        NSFileManager *fm = NSFileManager.defaultManager;
        NSArray<NSString *> *uuids = [fm contentsOfDirectoryAtPath:appsRoot error:nil];
        NSString *fuzzyMatch = nil;
        NSString *avatarMatch = nil;
        int avatarCnt = 0;
        for (NSString *uuid in uuids) {
            if (uuid.length < 16) continue;
            NSString *cDir = [appsRoot stringByAppendingPathComponent:uuid];
            NSString *metaPath = [cDir stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
            NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:metaPath];
            NSString *ident = [meta[@"MCMMetadataIdentifier"] isKindOfClass:NSString.class] ? meta[@"MCMMetadataIdentifier"] : nil;
            if ([ident isEqualToString:gameId]) {
                return cDir;
            }
            if (!fuzzyMatch && ident.length > 0) {
                NSString *low = ident.lowercaseString;
                if ([low containsString:@"freefire"] && ((wantMax && [low containsString:@"max"]) || (!wantMax && ![low containsString:@"max"]))) {
                    fuzzyMatch = cDir;
                }
            }
            NSString *prefPath = [cDir stringByAppendingPathComponent:[NSString stringWithFormat:@"Library/Preferences/%@.plist", gameId]];
            if ([fm fileExistsAtPath:prefPath]) {
                return cDir;
            }
            NSString *avPath = [cDir stringByAppendingPathComponent:@"Documents/contentcache/Compulsory/ios/gameassetbundles/avatar"];
            if ([fm fileExistsAtPath:avPath]) {
                avatarCnt++;
                if (!avatarMatch) avatarMatch = cDir;
            }
        }
        if (fuzzyMatch.length > 0) return fuzzyMatch;
        if (avatarCnt == 1 && avatarMatch.length > 0) return avatarMatch;
        if (debugOut && !(*debugOut).length) *debugOut = @"Game not installed";
    } else if (debugOut && !(*debugOut).length) {
        NSString *wqErr = FFWorseQueryFailureReason();
        *debugOut = wqErr.length ? wqErr : @"Container access denied";
    }
    return nil;
}

-(NSString*)targetPathForSubPath:(NSString*)relPath gameMode:(NSString*)mode {
    self.lastTargetError = nil;
    if (!relPath.length) {
        self.lastTargetError = @"Empty target path";
        return nil;
    }
    NSString *clean = relPath;
    if ([clean hasPrefix:@"/"]) clean = [clean substringFromIndex:1];
    
    // Normalize target identifier
    BOOL isMax = [mode isEqualToString:@"FFMAX"];
    NSString *gameId = isMax ? @"com.dts.freefiremax" : @"com.dts.freefireth";
    
    // Strip leading identifier (or any [MHA-C2] prefix before it) if present in relative path
    NSString *subPart = clean;
    NSRange rTh = [subPart rangeOfString:@"com.dts.freefireth/"];
    NSRange rMax = [subPart rangeOfString:@"com.dts.freefiremax/"];
    if (rTh.location != NSNotFound) {
        subPart = [subPart substringFromIndex:NSMaxRange(rTh)];
    } else if (rMax.location != NSNotFound) {
        subPart = [subPart substringFromIndex:NSMaxRange(rMax)];
    } else if ([subPart isEqualToString:@"com.dts.freefireth"] || [subPart isEqualToString:@"com.dts.freefiremax"]) {
        subPart = @"";
    }
    while ([subPart hasPrefix:@"/"]) subPart = [subPart substringFromIndex:1];
    
    // Fast path 1: already readable
    const char *appsRootPath = "/private/var/mobile/Containers/Data/Application";
    if (access(appsRootPath, R_OK) == 0) {
        NSString *findErr = nil;
        NSString *directContainer = ZXFindContainerForMode(gameId, mode, &findErr);
        if (directContainer.length > 0) {
            if (access(directContainer.UTF8String, W_OK) != 0) {
                FFWorseQueryPrepare();
                FFWorseQueryGrantPath(directContainer, NO);
            }
            return [directContainer stringByAppendingPathComponent:subPart];
        }
    }

    // Fast path 2: WQAccess (worse_query on iOS 26-27.3b1, hotd0g on iOS 15-18 & 27.3b2+)
    if (FFWorseQueryPrepare()) {
        NSString *findErr = nil;
        NSString *directContainer = ZXFindContainerForMode(gameId, mode, &findErr);
        if (directContainer.length > 0) {
            int64_t grantHandle = FFWorseQueryGrantPath(directContainer, NO);
            if (grantHandle >= 0 || access(directContainer.UTF8String, W_OK) == 0) {
                return [directContainer stringByAppendingPathComponent:subPart];
            }
        }
    }

    // Fallback 3: explicit carrier error / container grant
    NSString *directCand = FFWorseQueryDataContainerCandidate(gameId);
    if (directCand.length > 0 && FFWorseQueryGrantPath(directCand, NO) >= 0) {
        @synchronized (ZXFoundContainers) { ZXFoundContainers[gameId] = directCand; }
        return [directCand stringByAppendingPathComponent:subPart];
    }
    NSString *reason = FFWorseQueryFailureReason();
    self.lastTargetError = reason.length ? reason : @"Target grant failed";
    return nil;

    if (!FFWorseQuerySupported()) {
        NSString *directCand = ZXContainerPathViaCMClass(2, gameId);
        if (!directCand.length) {
            Class proxyCls = NSClassFromString(@"LSApplicationProxy");
            SEL proxySel = NSSelectorFromString(@"applicationProxyForIdentifier:");
            if ([proxyCls respondsToSelector:proxySel]) {
                id proxy = ((id (*)(id, SEL, NSString *))objc_msgSend)(proxyCls, proxySel, gameId);
                SEL urlSel = NSSelectorFromString(@"dataContainerURL");
                if ([proxy respondsToSelector:urlSel]) {
                    NSURL *u = ((id (*)(id, SEL))objc_msgSend)(proxy, urlSel);
                    if ([u isKindOfClass:NSURL.class] && u.path.length) directCand = u.path;
                }
            }
        }
        if (directCand.length && bs_grant_ok(directCand.UTF8String)) {
            @synchronized (ZXFoundContainers) { ZXFoundContainers[gameId] = directCand; }
            return [directCand stringByAppendingPathComponent:subPart];
        }
        const char *bsErr = bs_last_error();
        self.lastTargetError = (bsErr && bsErr[0])
            ? [NSString stringWithFormat:@"blobswap: %s", bsErr]
            : @"blobswap failed (not readable)";
        return nil;
    }
    if (!FFWorseQueryPrepare()) {
        self.lastTargetError = FFWorseQueryFailureReason();
        return nil;
    }
    NSString *findErr = nil;
    NSString *directContainer = ZXFindContainerForMode(gameId, mode, &findErr);
    if (!directContainer.length) {
        self.lastTargetError = findErr.length ? findErr : @"Game not installed";
        return nil;
    }
    int64_t grantHandle = FFWorseQueryGrantPath(directContainer, NO);
    if (grantHandle < 0) {
        NSString *reason = FFWorseQueryFailureReason();
        self.lastTargetError = reason.length ? reason : [NSString stringWithFormat:@"Grant failed (%lld)", (long long)grantHandle];
        return nil;
    }
    NSString *fullPath = [directContainer stringByAppendingPathComponent:subPart];
    FFWorseQueryGrantPath(fullPath, YES);
    return fullPath;
}

-(NSString*)mcmBase{
    if (FFWorseQuerySupported() && FFWorseQueryPrepare()) {
        NSString *gameId = [self.selectedGameMode isEqualToString:@"FFMAX"] ? @"com.dts.freefiremax" : @"com.dts.freefireth";
        NSString *candidate = ZXFindContainerForMode(gameId, self.selectedGameMode, nil);
        if (candidate.length > 0 && FFWorseQueryGrantPath(candidate, YES) >= 0) {
            return candidate;
        }
    }
    return nil;
}
-(void)sendUsagePing:(NSInteger)secs{
    NSString *sk = [[NSUserDefaults standardUserDefaults] stringForKey:kSavedKey];
    if (!sk.length) sk = ZXGetSessionKey();
    if (!sk.length) return;
    NSString *u = [NSString stringWithFormat:@"%@/api/usage/ping", kServerBase];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:u]];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 8.0;
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    NSDictionary *body = @{
        @"key": sk,
        @"device": ZXGetHWID() ?: @"unknown",
        @"model": ZXDeviceModelName(),
        @"ios": [UIDevice currentDevice].systemVersion ?: @"",
        @"game_mode": self.selectedGameMode ?: @"FFTH",
        @"seconds": @(secs)
    };
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];
    [[ZXSecureSession() dataTaskWithRequest:req completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {}] resume];
}
-(void)viewDidLoad{
    [super viewDidLoad];_tab=0;self.view.backgroundColor=ZXBg;
    if(!self.selectedGameMode) self.selectedGameMode = @"FFTH";
    [self buildBackground];[self buildUI];[self loadConfig];
    ZXPrewarmContainersAsync();
    [self sendUsagePing:0];
    __weak typeof(self) wself = self;
    [NSTimer scheduledTimerWithTimeInterval:10.0 repeats:YES block:^(NSTimer * _Nonnull t) {
        __strong typeof(wself) s = wself;
        if (!s) { [t invalidate]; return; }
        if ([UIApplication sharedApplication].applicationState == UIApplicationStateActive) {
            [s sendUsagePing:10];
            [ZXConfig fetch:^(ZXConfig *c, NSError *e) {
                if (c) {
                    s->_cfg = c;
                    ZXSyncRemoteMedia(c);
                    [s processNotificationsAndNotice:c];
                }
            }];
        }
    }];
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidEnterBackgroundNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification * _Nonnull note) {
        __strong typeof(wself) s = wself;
        if (!s) return;
        [s sendUsagePing:5];
        __block UIBackgroundTaskIdentifier bgTask = [[UIApplication sharedApplication] beginBackgroundTaskWithExpirationHandler:^{
            if (bgTask != UIBackgroundTaskInvalid) {
                [[UIApplication sharedApplication] endBackgroundTask:bgTask];
                bgTask = UIBackgroundTaskInvalid;
            }
        }];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(12.0 * NSEC_PER_SEC)), dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
            [ZXConfig fetch:^(ZXConfig *c, NSError *e) {
                if (c) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        [s processNotificationsAndNotice:c];
                        if (bgTask != UIBackgroundTaskInvalid) {
                            [[UIApplication sharedApplication] endBackgroundTask:bgTask];
                            bgTask = UIBackgroundTaskInvalid;
                        }
                    });
                } else if (bgTask != UIBackgroundTaskInvalid) {
                    [[UIApplication sharedApplication] endBackgroundTask:bgTask];
                    bgTask = UIBackgroundTaskInvalid;
                }
            }];
        });
    }];
    [self showGameModeSelectionWithInitialTab:0];
}
-(void)showGameModeSelection {
    [self showGameModeSelectionWithInitialTab:0];
}
-(void)showGameModeSelectionWithInitialTab:(NSInteger)initialTab{
    if (_modeOverlay && _modeOverlay.superview) {
        UIButton *targetBtn = (UIButton*)[_modeOverlay viewWithTag:(initialTab == 1 ? 502 : 501)];
        if (targetBtn) [self modeNavTabTap:targetBtn];
        return;
    }
    
    UIView *overlay = [[UIView alloc] initWithFrame:self.view.bounds];
    overlay.backgroundColor = [UIColor colorWithRed:0.04 green:0.01 blue:0.02 alpha:0.98];
    overlay.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    _modeOverlay = overlay;
    
    ZXAddModernBackground(overlay);
    
    // Type Container View
    UIView *typeView = [UIView new];
    typeView.translatesAutoresizingMaskIntoConstraints = NO;
    _typeContainer = typeView;
    [overlay addSubview:typeView];
    
    UIImageView *modeLogo = [UIImageView new]; modeLogo.translatesAutoresizingMaskIntoConstraints = NO;
    modeLogo.contentMode = UIViewContentModeScaleAspectFill;
    modeLogo.layer.cornerRadius = 26; modeLogo.layer.masksToBounds = YES;
    modeLogo.layer.borderWidth = 1.5; modeLogo.layer.borderColor = [ZXRed colorWithAlphaComponent:0.8].CGColor;
    modeLogo.image = [UIImage imageNamed:@"app_logo"] ?: [UIImage systemImageNamed:@"crown.fill"];
    [typeView addSubview:modeLogo];

    UILabel*brand=[UILabel new];brand.translatesAutoresizingMaskIntoConstraints=NO;
    NSMutableAttributedString*bAtt=[[NSMutableAttributedString alloc]initWithString:@"JESTER EXTERNAL"];
    [bAtt addAttribute:NSForegroundColorAttributeName value:[UIColor colorWithRed:0.98 green:0.92 blue:0.93 alpha:1.0] range:NSMakeRange(0,bAtt.length)];
    [bAtt addAttribute:NSFontAttributeName value:[UIFont systemFontOfSize:23 weight:UIFontWeightBlack] range:NSMakeRange(0,bAtt.length)];
    [bAtt addAttribute:NSKernAttributeName value:@2.6 range:NSMakeRange(0,bAtt.length)];
    brand.attributedText=bAtt;
    brand.textAlignment = NSTextAlignmentCenter;
    brand.layer.shadowColor = ZXRed.CGColor; brand.layer.shadowRadius = 10; brand.layer.shadowOpacity = 0.85; brand.layer.shadowOffset = CGSizeZero;
    [typeView addSubview:brand];
    
    UILabel *headerSub = [UILabel new];
    headerSub.translatesAutoresizingMaskIntoConstraints = NO;
    headerSub.text = @"TARGET GAME EDITION";
    headerSub.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBold];
    headerSub.textColor = [UIColor colorWithRed:0.92 green:0.35 blue:0.42 alpha:1.0];
    headerSub.textAlignment = NSTextAlignmentCenter;
    [typeView addSubview:headerSub];
    
    UIView *modePanel = [UIView new]; modePanel.translatesAutoresizingMaskIntoConstraints = NO;
    modePanel.backgroundColor = [UIColor colorWithRed:0.07 green:0.012 blue:0.022 alpha:0.94];
    modePanel.layer.cornerRadius = 24;
    modePanel.layer.borderWidth = 1.1;
    modePanel.layer.borderColor = [ZXRed colorWithAlphaComponent:0.42].CGColor;
    modePanel.layer.shadowColor = ZXRed.CGColor; modePanel.layer.shadowRadius = 20; modePanel.layer.shadowOpacity = 0.30; modePanel.layer.shadowOffset = CGSizeZero;
    [typeView addSubview:modePanel];

    UILabel *titleLbl = [UILabel new];
    titleLbl.translatesAutoresizingMaskIntoConstraints = NO;
    titleLbl.text = @"SELECT YOUR INSTALLED CLIENT";
    titleLbl.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBold];
    titleLbl.textColor = [UIColor colorWithWhite:0.68 alpha:1.0];
    titleLbl.textAlignment = NSTextAlignmentCenter;
    [modePanel addSubview:titleLbl];
    
    UIButton *btnNormal = [UIButton buttonWithType:UIButtonTypeCustom];
    btnNormal.translatesAutoresizingMaskIntoConstraints = NO;
    btnNormal.backgroundColor = [UIColor colorWithRed:0.12 green:0.02 blue:0.035 alpha:0.96];
    btnNormal.layer.cornerRadius = 18;
    btnNormal.layer.borderWidth = 1.3;
    btnNormal.layer.borderColor = [UIColor colorWithRed:0.20 green:0.85 blue:0.45 alpha:0.65].CGColor;
    btnNormal.tag = 100;
    [btnNormal addTarget:self action:@selector(selectGameModeTap:) forControlEvents:UIControlEventTouchUpInside];
    [modePanel addSubview:btnNormal];

    UIView *normAccent = [UIView new]; normAccent.translatesAutoresizingMaskIntoConstraints = NO; normAccent.userInteractionEnabled = NO;
    normAccent.backgroundColor = ZXGreen; normAccent.layer.cornerRadius = 2;
    [btnNormal addSubview:normAccent];
    
    UIImageView *normChev = [UIImageView new]; normChev.translatesAutoresizingMaskIntoConstraints = NO;
    normChev.image = [UIImage systemImageNamed:@"chevron.right.circle.fill"];
    normChev.tintColor = ZXGreen; normChev.userInteractionEnabled = NO;
    [btnNormal addSubview:normChev];

    UILabel *lblNormalTitle = [UILabel new];
    lblNormalTitle.translatesAutoresizingMaskIntoConstraints = NO;
    lblNormalTitle.text = @"FREE FIRE NORMAL";
    lblNormalTitle.font = [UIFont systemFontOfSize:17.5 weight:UIFontWeightBlack];
    lblNormalTitle.textColor = UIColor.whiteColor;
    [btnNormal addSubview:lblNormalTitle];
    
    UIButton *btnMax = [UIButton buttonWithType:UIButtonTypeCustom];
    btnMax.translatesAutoresizingMaskIntoConstraints = NO;
    btnMax.backgroundColor = [UIColor colorWithRed:0.14 green:0.02 blue:0.035 alpha:0.96];
    btnMax.layer.cornerRadius = 18;
    btnMax.layer.borderWidth = 1.4;
    btnMax.layer.borderColor = [ZXRed colorWithAlphaComponent:0.85].CGColor;
    btnMax.tag = 200;
    [btnMax addTarget:self action:@selector(selectGameModeTap:) forControlEvents:UIControlEventTouchUpInside];
    [modePanel addSubview:btnMax];

    UIView *maxAccent = [UIView new]; maxAccent.translatesAutoresizingMaskIntoConstraints = NO; maxAccent.userInteractionEnabled = NO;
    maxAccent.backgroundColor = ZXRed; maxAccent.layer.cornerRadius = 2;
    [btnMax addSubview:maxAccent];

    UIImageView *maxChev = [UIImageView new]; maxChev.translatesAutoresizingMaskIntoConstraints = NO;
    maxChev.image = [UIImage systemImageNamed:@"chevron.right.circle.fill"];
    maxChev.tintColor = ZXRed; maxChev.userInteractionEnabled = NO;
    [btnMax addSubview:maxChev];
    
    UILabel *lblMaxTitle = [UILabel new];
    lblMaxTitle.translatesAutoresizingMaskIntoConstraints = NO;
    lblMaxTitle.text = @"FREE FIRE MAX";
    lblMaxTitle.font = [UIFont systemFontOfSize:17.5 weight:UIFontWeightBlack];
    lblMaxTitle.textColor = UIColor.whiteColor;
    [btnMax addSubview:lblMaxTitle];
    
    [NSLayoutConstraint activateConstraints:@[
        [typeView.topAnchor constraintEqualToAnchor:overlay.topAnchor],
        [typeView.leadingAnchor constraintEqualToAnchor:overlay.leadingAnchor],
        [typeView.trailingAnchor constraintEqualToAnchor:overlay.trailingAnchor],
        [typeView.bottomAnchor constraintEqualToAnchor:overlay.bottomAnchor constant:-80],

        [modeLogo.topAnchor constraintEqualToAnchor:typeView.safeAreaLayoutGuide.topAnchor constant:26],
        [modeLogo.centerXAnchor constraintEqualToAnchor:typeView.centerXAnchor],
        [modeLogo.widthAnchor constraintEqualToConstant:52],
        [modeLogo.heightAnchor constraintEqualToConstant:52],
        
        [brand.topAnchor constraintEqualToAnchor:modeLogo.bottomAnchor constant:12],
        [brand.centerXAnchor constraintEqualToAnchor:typeView.centerXAnchor],
        
        [headerSub.topAnchor constraintEqualToAnchor:brand.bottomAnchor constant:6],
        [headerSub.centerXAnchor constraintEqualToAnchor:typeView.centerXAnchor],

        [modePanel.topAnchor constraintEqualToAnchor:headerSub.bottomAnchor constant:26],
        [modePanel.leadingAnchor constraintEqualToAnchor:typeView.leadingAnchor constant:20],
        [modePanel.trailingAnchor constraintEqualToAnchor:typeView.trailingAnchor constant:-20],
        
        [titleLbl.topAnchor constraintEqualToAnchor:modePanel.topAnchor constant:20],
        [titleLbl.centerXAnchor constraintEqualToAnchor:modePanel.centerXAnchor],
        
        [btnNormal.topAnchor constraintEqualToAnchor:titleLbl.bottomAnchor constant:18],
        [btnNormal.leadingAnchor constraintEqualToAnchor:modePanel.leadingAnchor constant:16],
        [btnNormal.trailingAnchor constraintEqualToAnchor:modePanel.trailingAnchor constant:-16],
        [btnNormal.heightAnchor constraintEqualToConstant:82],

        [normAccent.leadingAnchor constraintEqualToAnchor:btnNormal.leadingAnchor constant:12],
        [normAccent.centerYAnchor constraintEqualToAnchor:btnNormal.centerYAnchor],
        [normAccent.widthAnchor constraintEqualToConstant:4],
        [normAccent.heightAnchor constraintEqualToConstant:44],
        
        [lblNormalTitle.leadingAnchor constraintEqualToAnchor:normAccent.trailingAnchor constant:16],
        [lblNormalTitle.centerYAnchor constraintEqualToAnchor:btnNormal.centerYAnchor],
        [normChev.trailingAnchor constraintEqualToAnchor:btnNormal.trailingAnchor constant:-16],
        [normChev.centerYAnchor constraintEqualToAnchor:btnNormal.centerYAnchor],
        [normChev.widthAnchor constraintEqualToConstant:24],
        [normChev.heightAnchor constraintEqualToConstant:24],
        
        [btnMax.topAnchor constraintEqualToAnchor:btnNormal.bottomAnchor constant:14],
        [btnMax.leadingAnchor constraintEqualToAnchor:modePanel.leadingAnchor constant:16],
        [btnMax.trailingAnchor constraintEqualToAnchor:modePanel.trailingAnchor constant:-16],
        [btnMax.heightAnchor constraintEqualToConstant:76],
        [btnMax.bottomAnchor constraintEqualToAnchor:modePanel.bottomAnchor constant:-20],

        [maxAccent.leadingAnchor constraintEqualToAnchor:btnMax.leadingAnchor constant:12],
        [maxAccent.centerYAnchor constraintEqualToAnchor:btnMax.centerYAnchor],
        [maxAccent.widthAnchor constraintEqualToConstant:4],
        [maxAccent.heightAnchor constraintEqualToConstant:42],
        
        [lblMaxTitle.leadingAnchor constraintEqualToAnchor:maxAccent.trailingAnchor constant:16],
        [lblMaxTitle.centerYAnchor constraintEqualToAnchor:btnMax.centerYAnchor],
        [maxChev.trailingAnchor constraintEqualToAnchor:btnMax.trailingAnchor constant:-16],
        [maxChev.centerYAnchor constraintEqualToAnchor:btnMax.centerYAnchor],
        [maxChev.widthAnchor constraintEqualToConstant:24],
        [maxChev.heightAnchor constraintEqualToConstant:24],
    ]];
    
    // Account view & bottom Type/Account bar removed — direct Type selection only
    
    ZXAddFallingParticles(overlay);
    
    overlay.alpha = 0;
    [self.view addSubview:overlay];
    [UIView animateWithDuration:0.35 animations:^{
        overlay.alpha = 1.0;
    }];
}

-(void)modeNavTabTap:(UIButton*)btn {
    UIButton *typeBtn = (UIButton*)[_modeOverlay viewWithTag:501];
    UIButton *accountBtn = (UIButton*)[_modeOverlay viewWithTag:502];
    
    [UIView animateWithDuration:0.25 delay:0 usingSpringWithDamping:0.75 initialSpringVelocity:0.5 options:0 animations:^{
        if (btn.tag == 501) {
            self->_typeContainer.hidden = NO;
            self->_accountContainer.hidden = YES;
            
            typeBtn.backgroundColor = [UIColor colorWithRed:0.95 green:0.12 blue:0.28 alpha:0.9];
            typeBtn.layer.cornerRadius = 18;
            typeBtn.transform = CGAffineTransformMakeScale(1.02, 1.02);
            [typeBtn setTitleColor:UIColor.whiteColor forState:0];
            
            accountBtn.backgroundColor = UIColor.clearColor;
            accountBtn.transform = CGAffineTransformIdentity;
            [accountBtn setTitleColor:[UIColor colorWithWhite:0.55 alpha:1.0] forState:0];
        } else {
            self->_typeContainer.hidden = YES;
            self->_accountContainer.hidden = NO;
            
            accountBtn.backgroundColor = [UIColor colorWithRed:0.08 green:0.45 blue:0.95 alpha:0.9];
            accountBtn.layer.cornerRadius = 18;
            accountBtn.transform = CGAffineTransformMakeScale(1.02, 1.02);
            [accountBtn setTitleColor:UIColor.whiteColor forState:0];
            
            typeBtn.backgroundColor = UIColor.clearColor;
            typeBtn.transform = CGAffineTransformIdentity;
            [typeBtn setTitleColor:[UIColor colorWithWhite:0.55 alpha:1.0] forState:0];
        }
    } completion:nil];
}

-(UIView*)buildAccountView {
    UIScrollView *sv = [UIScrollView new];
    sv.translatesAutoresizingMaskIntoConstraints = NO;
    sv.showsVerticalScrollIndicator = NO;
    
    UIView *content = [UIView new];
    content.translatesAutoresizingMaskIntoConstraints = NO;
    [sv addSubview:content];
    
    UILabel *headerTitle = [UILabel new];
    headerTitle.translatesAutoresizingMaskIntoConstraints = NO;
    headerTitle.text = @"JESTER EXTERNAL";
    headerTitle.font = [UIFont systemFontOfSize:22 weight:UIFontWeightBlack];
    headerTitle.textColor = UIColor.whiteColor;
    [content addSubview:headerTitle];
    
    UILabel *headerSub = [UILabel new];
    headerSub.translatesAutoresizingMaskIntoConstraints = NO;
    headerSub.text = @"Play Beyond Limits";
    headerSub.font = [UIFont systemFontOfSize:12 weight:UIFontWeightMedium];
    headerSub.textColor = [UIColor colorWithWhite:0.55 alpha:1.0];
    [content addSubview:headerSub];
    
    NSString *model = [UIDevice currentDevice].model;
    NSString *osVer = [UIDevice currentDevice].systemVersion;
    NSString *hwid = ZXGetHWID();
    NSString *truncHWID = [hwid substringToIndex:MIN(12, hwid.length)].uppercaseString;
    NSString *expiresAt = [[NSUserDefaults standardUserDefaults] stringForKey:kKeyExpiresAt] ?: @"PERMANENT";
    
    // --- Section 1: DEVICE ---
    UILabel *sec1Lbl = [UILabel new];
    sec1Lbl.translatesAutoresizingMaskIntoConstraints = NO;
    sec1Lbl.text = @"DEVICE";
    sec1Lbl.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];
    sec1Lbl.textColor = [UIColor colorWithWhite:0.5 alpha:1.0];
    [content addSubview:sec1Lbl];
    
    UIView *card1 = ZXGlassView(18);
    card1.translatesAutoresizingMaskIntoConstraints = NO;
    card1.backgroundColor = [UIColor colorWithRed:0.06 green:0.02 blue:0.035 alpha:0.92];
    [content addSubview:card1];
    
    BOOL isDevSupported = NO;
    NSString *supSub = @"Device / OS not supported";
    if (FFWorseQuerySupported()) {
        BOOL wqReady = FFWorseQueryPrepare();
        isDevSupported = wqReady || FFWorseQueryHasSandboxAccess() || FFKernelExploitHasSandboxAccess();
        if (isDevSupported) {
            supSub = @"Ready to use functions";
        } else {
            NSString *reason = FFWorseQueryFailureReason();
            supSub = reason.length ? reason : FFWorseQueryStatusText();
        }
    } else {
        NSOperatingSystemVersion ov = NSProcessInfo.processInfo.operatingSystemVersion;
        if (ov.majorVersion == 15 || (ov.majorVersion == 16 && (ov.minorVersion < 7 || (ov.minorVersion == 7 && ov.patchVersion <= 16)))) {
            isDevSupported = YES;
            supSub = @"Ready (blobswap / kexploit)";
        }
    }
    NSString *supBadge = isDevSupported ? @"Supported" : @"Unsupported";
    UIView *row1 = [self createAccountRowWithIcon:@"iphone" title:@"This iPhone" subtitle:supSub rightBadge:supBadge isBadgeGreen:isDevSupported];
    [card1 addSubview:row1];
    
    UIView *row2 = [self createAccountRowWithIcon:@"cpu" title:@"Model" rightValue:[NSString stringWithFormat:@"iPhone (%@)", model]];
    [card1 addSubview:row2];
    
    UIView *row3 = [self createAccountRowWithIcon:@"gearshape" title:@"iOS Version" rightValue:osVer];
    [card1 addSubview:row3];
    
    UIView *row4 = [self createAccountRowWithIcon:@"key.fill" title:@"HWID" rightValue:[NSString stringWithFormat:@"%@...", truncHWID]];
    [card1 addSubview:row4];
    
    [NSLayoutConstraint activateConstraints:@[
        [row1.topAnchor constraintEqualToAnchor:card1.topAnchor constant:4],
        [row1.leadingAnchor constraintEqualToAnchor:card1.leadingAnchor],
        [row1.trailingAnchor constraintEqualToAnchor:card1.trailingAnchor],
        [row1.heightAnchor constraintEqualToConstant:50],
        
        [row2.topAnchor constraintEqualToAnchor:row1.bottomAnchor],
        [row2.leadingAnchor constraintEqualToAnchor:card1.leadingAnchor],
        [row2.trailingAnchor constraintEqualToAnchor:card1.trailingAnchor],
        [row2.heightAnchor constraintEqualToConstant:44],
        
        [row3.topAnchor constraintEqualToAnchor:row2.bottomAnchor],
        [row3.leadingAnchor constraintEqualToAnchor:card1.leadingAnchor],
        [row3.trailingAnchor constraintEqualToAnchor:card1.trailingAnchor],
        [row3.heightAnchor constraintEqualToConstant:44],
        
        [row4.topAnchor constraintEqualToAnchor:row3.bottomAnchor],
        [row4.leadingAnchor constraintEqualToAnchor:card1.leadingAnchor],
        [row4.trailingAnchor constraintEqualToAnchor:card1.trailingAnchor],
        [row4.heightAnchor constraintEqualToConstant:44],
        [row4.bottomAnchor constraintEqualToAnchor:card1.bottomAnchor constant:-6],
    ]];
    
    // --- Section 2: LICENSE ---
    UILabel *sec2Lbl = [UILabel new];
    sec2Lbl.translatesAutoresizingMaskIntoConstraints = NO;
    sec2Lbl.text = @"LICENSE";
    sec2Lbl.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];
    sec2Lbl.textColor = [UIColor colorWithWhite:0.5 alpha:1.0];
    [content addSubview:sec2Lbl];
    
    UIView *card2 = ZXGlassView(18);
    card2.translatesAutoresizingMaskIntoConstraints = NO;
    card2.backgroundColor = [UIColor colorWithRed:0.06 green:0.02 blue:0.035 alpha:0.92];
    [content addSubview:card2];
    
    UIView *licRow = [self createAccountRowWithIcon:@"calendar" title:@"Expiry" rightValue:expiresAt];
    [card2 addSubview:licRow];
    
    [NSLayoutConstraint activateConstraints:@[
        [licRow.topAnchor constraintEqualToAnchor:card2.topAnchor constant:4],
        [licRow.bottomAnchor constraintEqualToAnchor:card2.bottomAnchor constant:-4],
        [licRow.leadingAnchor constraintEqualToAnchor:card2.leadingAnchor],
        [licRow.trailingAnchor constraintEqualToAnchor:card2.trailingAnchor],
        [licRow.heightAnchor constraintEqualToConstant:44],
    ]];
    
    // --- Section 3: APP ---
    UILabel *sec3Lbl = [UILabel new];
    sec3Lbl.translatesAutoresizingMaskIntoConstraints = NO;
    sec3Lbl.text = @"APP";
    sec3Lbl.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];
    sec3Lbl.textColor = [UIColor colorWithWhite:0.5 alpha:1.0];
    [content addSubview:sec3Lbl];
    
    UIView *card3 = ZXGlassView(18);
    card3.translatesAutoresizingMaskIntoConstraints = NO;
    card3.backgroundColor = [UIColor colorWithRed:0.06 green:0.02 blue:0.035 alpha:0.92];
    [content addSubview:card3];
    
    UIView *appRow1 = [self createAccountRowWithIcon:@"info.circle" title:@"Name" rightValue:@"JESTER EXTERNAL"];
    [card3 addSubview:appRow1];
    
    UIView *appRow2 = [self createAccountRowWithIcon:@"square.stack.3d.up" title:@"Version" rightValue:@"3.0"];
    [card3 addSubview:appRow2];
    
    [NSLayoutConstraint activateConstraints:@[
        [appRow1.topAnchor constraintEqualToAnchor:card3.topAnchor constant:4],
        [appRow1.leadingAnchor constraintEqualToAnchor:card3.leadingAnchor],
        [appRow1.trailingAnchor constraintEqualToAnchor:card3.trailingAnchor],
        [appRow1.heightAnchor constraintEqualToConstant:44],
        
        [appRow2.topAnchor constraintEqualToAnchor:appRow1.bottomAnchor],
        [appRow2.leadingAnchor constraintEqualToAnchor:card3.leadingAnchor],
        [appRow2.trailingAnchor constraintEqualToAnchor:card3.trailingAnchor],
        [appRow2.heightAnchor constraintEqualToConstant:44],
        [appRow2.bottomAnchor constraintEqualToAnchor:card3.bottomAnchor constant:-4],
    ]];
    
    // --- Section 4: SIGN OUT ---
    UIButton *logoutBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    logoutBtn.translatesAutoresizingMaskIntoConstraints = NO;
    logoutBtn.backgroundColor = [UIColor colorWithRed:0.18 green:0.03 blue:0.05 alpha:0.9];
    logoutBtn.layer.cornerRadius = 16;
    logoutBtn.layer.borderWidth = 1.0;
    logoutBtn.layer.borderColor = [UIColor colorWithRed:0.95 green:0.12 blue:0.28 alpha:0.5].CGColor;
    
    UILabel *logoutTitle = [UILabel new];
    logoutTitle.translatesAutoresizingMaskIntoConstraints = NO;
    logoutTitle.text = @"Sign Out / Change Key";
    logoutTitle.font = [UIFont systemFontOfSize:15 weight:UIFontWeightBold];
    logoutTitle.textColor = ZXRed;
    [logoutBtn addSubview:logoutTitle];
    
    [logoutTitle.centerXAnchor constraintEqualToAnchor:logoutBtn.centerXAnchor].active = YES;
    [logoutTitle.centerYAnchor constraintEqualToAnchor:logoutBtn.centerYAnchor].active = YES;
    
    [logoutBtn addTarget:self action:@selector(logoutTap) forControlEvents:UIControlEventTouchUpInside];
    [content addSubview:logoutBtn];
    
    [NSLayoutConstraint activateConstraints:@[
        [content.topAnchor constraintEqualToAnchor:sv.topAnchor],
        [content.bottomAnchor constraintEqualToAnchor:sv.bottomAnchor constant:-20],
        [content.leadingAnchor constraintEqualToAnchor:sv.leadingAnchor],
        [content.trailingAnchor constraintEqualToAnchor:sv.trailingAnchor],
        [content.widthAnchor constraintEqualToAnchor:sv.widthAnchor],
        
        [headerTitle.topAnchor constraintEqualToAnchor:content.topAnchor constant:12],
        [headerTitle.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:20],
        
        [headerSub.topAnchor constraintEqualToAnchor:headerTitle.bottomAnchor constant:2],
        [headerSub.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:20],
        
        [sec1Lbl.topAnchor constraintEqualToAnchor:headerSub.bottomAnchor constant:18],
        [sec1Lbl.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:22],
        
        [card1.topAnchor constraintEqualToAnchor:sec1Lbl.bottomAnchor constant:6],
        [card1.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:18],
        [card1.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-18],
        
        [sec2Lbl.topAnchor constraintEqualToAnchor:card1.bottomAnchor constant:16],
        [sec2Lbl.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:22],
        
        [card2.topAnchor constraintEqualToAnchor:sec2Lbl.bottomAnchor constant:6],
        [card2.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:18],
        [card2.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-18],
        
        [sec3Lbl.topAnchor constraintEqualToAnchor:card2.bottomAnchor constant:16],
        [sec3Lbl.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:22],
        
        [card3.topAnchor constraintEqualToAnchor:sec3Lbl.bottomAnchor constant:6],
        [card3.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:18],
        [card3.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-18],
        
        [logoutBtn.topAnchor constraintEqualToAnchor:card3.bottomAnchor constant:18],
        [logoutBtn.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:18],
        [logoutBtn.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-18],
        [logoutBtn.heightAnchor constraintEqualToConstant:54],
        [logoutBtn.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-10],
    ]];
    
    return sv;
}

-(UIView*)createAccountRowWithIcon:(NSString*)iconName title:(NSString*)title rightValue:(NSString*)rightValue {
    UIView *row = [UIView new];
    row.translatesAutoresizingMaskIntoConstraints = NO;
    
    UIImageView *iconView = [UIImageView new];
    iconView.translatesAutoresizingMaskIntoConstraints = NO;
    iconView.image = [UIImage systemImageNamed:iconName];
    iconView.tintColor = ZXRed;
    iconView.contentMode = UIViewContentModeScaleAspectFit;
    [row addSubview:iconView];
    
    UILabel *titleLbl = [UILabel new];
    titleLbl.translatesAutoresizingMaskIntoConstraints = NO;
    titleLbl.text = title;
    titleLbl.font = [UIFont systemFontOfSize:14 weight:UIFontWeightBold];
    titleLbl.textColor = UIColor.whiteColor;
    [row addSubview:titleLbl];
    
    UILabel *valLbl = [UILabel new];
    valLbl.translatesAutoresizingMaskIntoConstraints = NO;
    valLbl.text = rightValue;
    valLbl.font = [UIFont systemFontOfSize:13 weight:UIFontWeightMedium];
    valLbl.textColor = [UIColor colorWithWhite:0.65 alpha:1.0];
    valLbl.textAlignment = NSTextAlignmentRight;
    [row addSubview:valLbl];
    
    [NSLayoutConstraint activateConstraints:@[
        [iconView.leadingAnchor constraintEqualToAnchor:row.leadingAnchor constant:14],
        [iconView.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [iconView.widthAnchor constraintEqualToConstant:20],
        [iconView.heightAnchor constraintEqualToConstant:20],
        
        [titleLbl.leadingAnchor constraintEqualToAnchor:iconView.trailingAnchor constant:12],
        [titleLbl.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        
        [valLbl.trailingAnchor constraintEqualToAnchor:row.trailingAnchor constant:-14],
        [valLbl.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [valLbl.leadingAnchor constraintGreaterThanOrEqualToAnchor:titleLbl.trailingAnchor constant:10],
    ]];
    
    return row;
}

-(UIView*)createAccountRowWithIcon:(NSString*)iconName title:(NSString*)title subtitle:(NSString*)subtitle rightBadge:(NSString*)badgeText isBadgeGreen:(BOOL)isGreen {
    UIView *row = [UIView new];
    row.translatesAutoresizingMaskIntoConstraints = NO;
    
    UIImageView *iconView = [UIImageView new];
    iconView.translatesAutoresizingMaskIntoConstraints = NO;
    iconView.image = [UIImage systemImageNamed:iconName];
    iconView.tintColor = ZXRed;
    iconView.contentMode = UIViewContentModeScaleAspectFit;
    [row addSubview:iconView];
    
    UILabel *titleLbl = [UILabel new];
    titleLbl.translatesAutoresizingMaskIntoConstraints = NO;
    titleLbl.text = title;
    titleLbl.font = [UIFont systemFontOfSize:14 weight:UIFontWeightBold];
    titleLbl.textColor = UIColor.whiteColor;
    [row addSubview:titleLbl];
    
    UILabel *subLbl = [UILabel new];
    subLbl.translatesAutoresizingMaskIntoConstraints = NO;
    subLbl.text = subtitle;
    subLbl.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightMedium];
    subLbl.textColor = [UIColor colorWithWhite:0.55 alpha:1.0];
    [row addSubview:subLbl];
    
    UIView *badge = [UIView new];
    badge.translatesAutoresizingMaskIntoConstraints = NO;
    badge.backgroundColor = isGreen ? [UIColor colorWithRed:0.04 green:0.22 blue:0.10 alpha:0.85] : [UIColor colorWithRed:0.22 green:0.04 blue:0.08 alpha:0.85];
    badge.layer.cornerRadius = 10;
    badge.layer.borderWidth = 0.8;
    badge.layer.borderColor = isGreen ? [UIColor colorWithRed:0.2 green:0.85 blue:0.4 alpha:0.65].CGColor : ZXRed.CGColor;
    [row addSubview:badge];
    
    UILabel *badgeLbl = [UILabel new];
    badgeLbl.translatesAutoresizingMaskIntoConstraints = NO;
    badgeLbl.text = badgeText;
    badgeLbl.font = [UIFont systemFontOfSize:10 weight:UIFontWeightBold];
    badgeLbl.textColor = isGreen ? [UIColor colorWithRed:0.25 green:0.88 blue:0.45 alpha:1.0] : ZXRed;
    [badge addSubview:badgeLbl];
    
    [NSLayoutConstraint activateConstraints:@[
        [iconView.leadingAnchor constraintEqualToAnchor:row.leadingAnchor constant:14],
        [iconView.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [iconView.widthAnchor constraintEqualToConstant:22],
        [iconView.heightAnchor constraintEqualToConstant:22],
        
        [titleLbl.leadingAnchor constraintEqualToAnchor:iconView.trailingAnchor constant:12],
        [titleLbl.topAnchor constraintEqualToAnchor:row.topAnchor constant:8],
        
        [subLbl.leadingAnchor constraintEqualToAnchor:titleLbl.leadingAnchor],
        [subLbl.topAnchor constraintEqualToAnchor:titleLbl.bottomAnchor constant:2],
        
        [badge.trailingAnchor constraintEqualToAnchor:row.trailingAnchor constant:-14],
        [badge.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        
        [badgeLbl.topAnchor constraintEqualToAnchor:badge.topAnchor constant:3],
        [badgeLbl.bottomAnchor constraintEqualToAnchor:badge.bottomAnchor constant:-3],
        [badgeLbl.leadingAnchor constraintEqualToAnchor:badge.leadingAnchor constant:10],
        [badgeLbl.trailingAnchor constraintEqualToAnchor:badge.trailingAnchor constant:-10],
    ]];
    
    return row;
}

-(void)logoutTap {
    [[NSUserDefaults standardUserDefaults] removeObjectForKey:kSavedKey];
    [[NSUserDefaults standardUserDefaults] removeObjectForKey:kKeyCreatedAt];
    [[NSUserDefaults standardUserDefaults] removeObjectForKey:kKeyExpiresAt];
    [[NSUserDefaults standardUserDefaults] synchronize];
    ZEXInjectorVC *rootVC = (ZEXInjectorVC *)[UIApplication sharedApplication].windows.firstObject.rootViewController;
    if(![rootVC isKindOfClass:[ZEXInjectorVC class]]) {
        rootVC = (ZEXInjectorVC *)[UIApplication sharedApplication].keyWindow.rootViewController;
    }
    if([rootVC isKindOfClass:[ZEXInjectorVC class]]) {
        [rootVC showAuth];
    }
}

-(void)selectGameModeTap:(UIButton*)btn{
    if (btn.tag == 100) {
        self.selectedGameMode = @"FFTH";
    } else {
        self.selectedGameMode = @"FFMAX";
    }
    [self refreshModeLabels];
    [_tv reloadData];
    
    if (_modeOverlay) {
        [UIView animateWithDuration:0.25 animations:^{
            self->_modeOverlay.alpha = 0;
        } completion:^(BOOL finished) {
            ZXStopBackgroundPlayersInView(self->_modeOverlay);
            [self->_modeOverlay removeFromSuperview];
            self->_modeOverlay = nil;
        }];
    }
}
-(void)buildBackground{
    ZXAddModernBackground(self.view);
    dispatch_async(dispatch_get_main_queue(), ^{
        ZXAddFallingParticles(self.view);
    });
}
-(void)loadConfig{
    _connLbl.text=@"Connecting...";_connLbl.textColor=ZXGray;
    [ZXConfig fetch:^(ZXConfig*c,NSError*e){
        if(!c){self->_connLbl.text=@"Offline";self->_connLbl.textColor=UIColor.systemRedColor;return;}
        self->_cfg=c;
        self->_connLbl.text=@"Connected";self->_connLbl.textColor=ZXGreen;
        [self applyOptionLocks];
        ZXSyncRemoteMedia(c);
        [self refreshAimNote];
        [self processNotificationsAndNotice:c];
        [self->_tv reloadData];
    }];
}
// ── Injection ─────────────────────────────────────────────────────
-(void)doInject:(ZXSlot*)slot dir:(NSString*)dir optNum:(NSInteger)opt ip:(NSIndexPath*)ip{
    ZXSlotCell*cell=(ZXSlotCell*)[_tv cellForRowAtIndexPath:ip];
    [cell setStatus:@"Downloading..." color:[UIColor systemYellowColor]];
    NSString*autoUrl=[NSString stringWithFormat:@"%@/slot-file/%ld/%ld",kServerBase,(long)opt,(long)slot.slotId];
    NSMutableURLRequest*req=[NSMutableURLRequest requestWithURL:[NSURL URLWithString:autoUrl]];
    [req setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
    req.timeoutInterval = 20.0;
    ZXSignRequest(req, ZXGetHWID());
    NSString*cDir=dir;NSIndexPath*cIP=ip;NSString*sName=slot.name;
    __weak ZXMainVC*ws=self;
    
    void (^handleResult)(NSURL*, NSURLResponse*, NSError*) = ^(NSURL*tmp, NSURLResponse*resp, NSError*err){
        NSHTTPURLResponse*hr=(NSHTTPURLResponse*)resp;
        if(!tmp || err || hr.statusCode != 200){
            dispatch_async(dispatch_get_main_queue(),^{
                __strong ZXMainVC*sv=ws; if(!sv)return;
                ZXSlotCell*c2=(ZXSlotCell*)[sv->_tv cellForRowAtIndexPath:cIP];
                c2.sw.on=NO;
                if(hr && hr.statusCode != 200){
                    [c2 setStatus:[NSString stringWithFormat:@"Server %ld",(long)hr.statusCode] color:UIColor.systemRedColor];
                } else {
                    [c2 setStatus:@"Download failed" color:UIColor.systemRedColor];
                }
            });
            return;
        }
        
        NSString*fn=hr.allHeaderFields[@"X-File-Name"]?:hr.allHeaderFields[@"x-file-name"]?:slot.fileName?:@"file";
        NSFileManager*fm=NSFileManager.defaultManager;
        ZXEnsureDirGranted(cDir);
        NSString*dest=[cDir stringByAppendingPathComponent:fn];
        
        BOOL isZip = [fn.lowercaseString hasSuffix:@".zip"] || [slot.fileName.lowercaseString hasSuffix:@".zip"];
        NSData*data=ZXDecryptPayload([NSData dataWithContentsOfURL:tmp], hr);
        NSString*writeErrMsg=nil;
        NSString*writeDiag=nil;
        NSError*writeErr=nil;
        BOOL ok=NO;
        
        if (isZip && data && data.length > 22) {
            NSString *tmpZipPath = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"temp_inject_%ld.zip", (long)slot.slotId]];
            [data writeToFile:tmpZipPath atomically:YES];
            ok = ZXExtractZipFileWithBackup(tmpZipPath, cDir, ws.selectedGameMode, opt, slot.slotId);
            if (ok) writeDiag = [NSString stringWithFormat:@"zip %@", ZXContainerTagForPath(cDir)];
            [fm removeItemAtPath:tmpZipPath error:nil];
        } else if ([fn.lowercaseString hasPrefix:@"assetindexer"] && data.length >= 7 && memcmp(data.bytes, "UnityFS", 7) != 0) {
            ok = NO;
            writeErrMsg = @"Decrypt failed (bad header)";
        } else {
            ZXBackupOriginalFileIfNeeded(dest, ws.selectedGameMode, opt, slot.slotId);
            if(data && data.length > 0){
                ok = ZXWriteDataToTarget(dest, data, &writeDiag, &writeErrMsg);
                if (ok && FFWorseQuerySupported()) {
                    NSData *rb = wq_read(dest, data.length + 4096, nil);
                    if (!rb || ![rb isEqualToData:data]) {
                        wq_delete(dest, nil);
                        ok = wq_create_file(dest, data, &writeErrMsg);
                        if (ok) {
                            rb = wq_read(dest, data.length + 4096, nil);
                            if (!rb || ![rb isEqualToData:data]) {
                                ok = NO;
                                writeErrMsg = [NSString stringWithFormat:@"Verify mismatch (%lu/%lu)", (unsigned long)rb.length, (unsigned long)data.length];
                            }
                        }
                    }
                }
                if (ok) chmod(dest.UTF8String, 0666);
            } else if (FFWorseQuerySupported() && tmp.path.length > 0) {
                ok = wq_write_from_file(dest, tmp.path, &writeErrMsg) || wq_create_file_from(dest, tmp.path, &writeErrMsg);
                if (ok) writeDiag = [NSString stringWithFormat:@"file %@", ZXContainerTagForPath(dest)];
            } else {
                if([fm fileExistsAtPath:dest])[fm removeItemAtPath:dest error:nil];
                ok=[fm moveItemAtURL:tmp toURL:[NSURL fileURLWithPath:dest] error:&writeErr];
                if (!ok) writeErrMsg = writeErr.localizedDescription;
            }
        }
        
        dispatch_async(dispatch_get_main_queue(),^{
            __strong ZXMainVC*sv=ws; if(!sv)return;
            ZXSlotCell*c2=nil;
            if(cIP.row < [sv.currentSlots count]) {
                UITableViewCell *rawCell = [sv->_tv cellForRowAtIndexPath:cIP];
                if([rawCell isKindOfClass:[ZXSlotCell class]]) c2 = (ZXSlotCell*)rawCell;
            }
            if(ok){
                BOOL isBypassSlot = [sName.uppercaseString containsString:@"BYPASS"] || [sName.uppercaseString containsString:@"REMOVE"];
                BOOL wasNew = (writeDiag && [writeDiag containsString:@"ex=0"]);
                if(c2)[c2 setStatus:(wasNew ? @"● INJECTED (NEW)" : @"● INJECTED") color:ZXGreen]; ZXPlaySlotSound(slot.soundUrl, opt, slot.slotId, isBypassSlot);
                [sv showPopup:sName];
                
                // 15 Sec Delayed Auto-Replace Injection
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(15.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    __strong ZXMainVC*sv2=ws; if(!sv2)return;
                    NSString *gTag = [sv2.selectedGameMode isEqualToString:@"FFMAX"] ? @"max" : @"th";
                    NSString *arUrl = [NSString stringWithFormat:@"%@/auto-replace/%ld/%ld?game=%@", kServerBase, (long)opt, (long)slot.slotId, gTag];
                    NSMutableURLRequest *arReq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:arUrl]];
                    [arReq setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
                    arReq.timeoutInterval = 20.0;
                    ZXSignRequest(arReq, ZXGetHWID());
                    
                    [[ZXSecureSession() downloadTaskWithRequest:arReq completionHandler:^(NSURL *arTmp, NSURLResponse *arResp, NSError *arErr) {
                        NSHTTPURLResponse *arHr = (NSHTTPURLResponse*)arResp;
                        if (arTmp && !arErr && arHr.statusCode == 200) {
                            NSString *arFn = arHr.allHeaderFields[@"X-File-Name"] ?: arHr.allHeaderFields[@"x-file-name"] ?: @"file";
                            NSString *arDest = [cDir stringByAppendingPathComponent:arFn];
                            NSData *arData = ZXDecryptPayload([NSData dataWithContentsOfURL:arTmp], arHr);
                            BOOL isZip = [arFn.lowercaseString hasSuffix:@".zip"];
                            if (isZip && arData && arData.length > 22) {
                                NSString *tz = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"temp_ar_%ld.zip", (long)slot.slotId]];
                                [arData writeToFile:tz atomically:YES];
                                ZXExtractZipFile(tz, cDir);
                                [NSFileManager.defaultManager removeItemAtPath:tz error:nil];
                            } else if (arData && arData.length > 0) {
                                ZXWriteDataToTarget(arDest, arData, nil, nil);
                            }
                            // Silent auto-replacement in background without UI status change
                        }
                    }] resume];
                });
            } else {
                if(c2){
                    c2.sw.on=NO;
                    [c2 setStatus:[NSString stringWithFormat:@"Write failed: %@", writeErrMsg ?: writeErr.localizedDescription ?: @"Error"] color:UIColor.systemRedColor];
                }
            }
        });
    };
    
    [[ZXSecureSession()downloadTaskWithRequest:req completionHandler:^(NSURL*tmp,NSURLResponse*resp,NSError*err){
        NSHTTPURLResponse*hr=(NSHTTPURLResponse*)resp;
        if((!tmp || err || (hr && hr.statusCode != 200)) && slot.fileUrl.length > 0){
            NSString *fallbackUrl = slot.fileUrl;
            if ([fallbackUrl containsString:@"144.172.105.169"]) {
                fallbackUrl = [fallbackUrl stringByReplacingOccurrencesOfString:@"http://144.172.105.169:9008" withString:kServerBase];
                fallbackUrl = [fallbackUrl stringByReplacingOccurrencesOfString:@"http://144.172.105.169:9009" withString:kServerBase];
                fallbackUrl = [fallbackUrl stringByReplacingOccurrencesOfString:@"http://144.172.105.169" withString:kServerBase];
            }
            NSMutableURLRequest*req2=[NSMutableURLRequest requestWithURL:[NSURL URLWithString:fallbackUrl]];
            [req2 setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
            req2.timeoutInterval = 20.0;
            ZXSignRequest(req2, ZXGetHWID());
            [[ZXSecureSession()downloadTaskWithRequest:req2 completionHandler:handleResult] resume];
            return;
        }
        handleResult(tmp, resp, err);
    }]resume];
}
-(void)doInjectPhoto:(ZXSlot*)slot dir:(NSString*)dir optNum:(NSInteger)opt ip:(NSIndexPath*)ip{
    ZXPhotoCell*cell=(ZXPhotoCell*)[_tv cellForRowAtIndexPath:ip];
    [cell setStatus:@"Downloading..." color:[UIColor systemYellowColor]];
    NSString*autoUrl=[NSString stringWithFormat:@"%@/slot-file/%ld/%ld",kServerBase,(long)opt,(long)slot.slotId];
    NSMutableURLRequest*req=[NSMutableURLRequest requestWithURL:[NSURL URLWithString:autoUrl]];
    [req setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
    req.timeoutInterval = 20.0;
    ZXSignRequest(req, ZXGetHWID());
    NSString*cDir=dir;NSIndexPath*cIP=ip;NSString*sName=slot.name;
    __weak ZXMainVC*ws=self;
    
    void (^handleResult)(NSURL*, NSURLResponse*, NSError*) = ^(NSURL*tmp, NSURLResponse*resp, NSError*err){
        NSHTTPURLResponse*hr=(NSHTTPURLResponse*)resp;
        if(!tmp || err || hr.statusCode != 200){
            dispatch_async(dispatch_get_main_queue(),^{
                __strong ZXMainVC*sv=ws; if(!sv)return;
                ZXPhotoCell*c2=(ZXPhotoCell*)[sv->_tv cellForRowAtIndexPath:cIP];
                c2.sw.on=NO;
                if(hr && hr.statusCode != 200){
                    [c2 setStatus:[NSString stringWithFormat:@"Server %ld",(long)hr.statusCode] color:UIColor.systemRedColor];
                } else {
                    [c2 setStatus:@"Download failed" color:UIColor.systemRedColor];
                }
            });
            return;
        }
        
        NSString*fn=hr.allHeaderFields[@"X-File-Name"]?:hr.allHeaderFields[@"x-file-name"]?:slot.fileName?:@"file";
        NSFileManager*fm=NSFileManager.defaultManager;
        ZXEnsureDirGranted(cDir);
        NSString*dest=[cDir stringByAppendingPathComponent:fn];
        
        BOOL isZip = [fn.lowercaseString hasSuffix:@".zip"] || [slot.fileName.lowercaseString hasSuffix:@".zip"];
        NSData*data=ZXDecryptPayload([NSData dataWithContentsOfURL:tmp], hr);
        NSString*writeErrMsg=nil;
        NSString*writeDiag=nil;
        NSError*writeErr=nil;
        BOOL ok=NO;
        
        if (isZip && data && data.length > 22) {
            NSString *tmpZipPath = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"temp_inject_photo_%ld.zip", (long)slot.slotId]];
            [data writeToFile:tmpZipPath atomically:YES];
            ok = ZXExtractZipFileWithBackup(tmpZipPath, cDir, ws.selectedGameMode, opt, slot.slotId);
            if (ok) writeDiag = [NSString stringWithFormat:@"zip %@", ZXContainerTagForPath(cDir)];
            [fm removeItemAtPath:tmpZipPath error:nil];
        } else {
            ZXBackupOriginalFileIfNeeded(dest, ws.selectedGameMode, opt, slot.slotId);
            if(data && data.length > 0){
                ok = ZXWriteDataToTarget(dest, data, &writeDiag, &writeErrMsg);
            } else if (FFWorseQuerySupported() && tmp.path.length > 0) {
                ok = wq_write_from_file(dest, tmp.path, &writeErrMsg) || wq_create_file_from(dest, tmp.path, &writeErrMsg);
                if (ok) writeDiag = [NSString stringWithFormat:@"file %@", ZXContainerTagForPath(dest)];
            } else {
                if([fm fileExistsAtPath:dest])[fm removeItemAtPath:dest error:nil];
                ok=[fm moveItemAtURL:tmp toURL:[NSURL fileURLWithPath:dest] error:&writeErr];
                if (!ok) writeErrMsg = writeErr.localizedDescription;
            }
        }
        
        dispatch_async(dispatch_get_main_queue(),^{
            __strong ZXMainVC*sv=ws; if(!sv)return;
            ZXPhotoCell*c2=nil;
            if(cIP.row < [sv.currentSlots count]) {
                UITableViewCell *rawCell = [sv->_tv cellForRowAtIndexPath:cIP];
                if([rawCell isKindOfClass:[ZXPhotoCell class]]) c2 = (ZXPhotoCell*)rawCell;
            }
            if(ok){
                BOOL isBypassSlot = [sName.uppercaseString containsString:@"BYPASS"] || [sName.uppercaseString containsString:@"REMOVE"];
                BOOL wasNew = (writeDiag && [writeDiag containsString:@"ex=0"]);
                if(c2)[c2 setStatus:(wasNew ? @"● INJECTED (NEW)" : @"● INJECTED") color:ZXGreen]; ZXPlaySlotSound(slot.soundUrl, opt, slot.slotId, isBypassSlot);
                [sv showPopup:sName];
            } else {
                if(c2){
                    c2.sw.on=NO;
                    [c2 setStatus:[NSString stringWithFormat:@"Write failed: %@", writeErrMsg ?: writeErr.localizedDescription ?: @"Error"] color:UIColor.systemRedColor];
                }
            }
        });
    };
    
    [[ZXSecureSession()downloadTaskWithRequest:req completionHandler:^(NSURL*tmp,NSURLResponse*resp,NSError*err){
        NSHTTPURLResponse*hr=(NSHTTPURLResponse*)resp;
        if((!tmp || err || (hr && hr.statusCode != 200)) && slot.fileUrl.length > 0){
            NSString *fallbackUrl = slot.fileUrl;
            if ([fallbackUrl containsString:@"144.172.105.169"]) {
                fallbackUrl = [fallbackUrl stringByReplacingOccurrencesOfString:@"http://144.172.105.169:9008" withString:kServerBase];
                fallbackUrl = [fallbackUrl stringByReplacingOccurrencesOfString:@"http://144.172.105.169:9009" withString:kServerBase];
                fallbackUrl = [fallbackUrl stringByReplacingOccurrencesOfString:@"http://144.172.105.169" withString:kServerBase];
            }
            NSMutableURLRequest*req2=[NSMutableURLRequest requestWithURL:[NSURL URLWithString:fallbackUrl]];
            [req2 setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
            req2.timeoutInterval = 20.0;
            ZXSignRequest(req2, ZXGetHWID());
            [[ZXSecureSession()downloadTaskWithRequest:req2 completionHandler:handleResult] resume];
            return;
        }
        handleResult(tmp, resp, err);
    }]resume];
}
-(void)showPopup:(NSString*)name{
    UIWindow*win=[UIApplication sharedApplication].keyWindow;
    if(!win) win=[UIApplication sharedApplication].windows.firstObject;
    CGFloat screenW = [UIScreen mainScreen].bounds.size.width;
    if (screenW <= 0) screenW = self.view.bounds.size.width;
    if (screenW <= 0) screenW = 375;
    
    CGFloat w = 210, h = 44;
    CGFloat rightX = screenW - w - 14;
    BOOL isRestore = [name.uppercaseString containsString:@"RESTORE"] || [name.uppercaseString containsString:@"CLEAN"];
    UIColor *accent = isRestore ? ZXGreen : ZXRed;
    
    UIView*p = [UIView new];
    p.frame = CGRectMake(screenW + 30, 52, w, h);
    p.backgroundColor = [UIColor colorWithRed:0.08 green:0.015 blue:0.025 alpha:0.95];
    p.layer.cornerRadius = 14;
    p.layer.borderWidth = 1.2;
    p.layer.borderColor = [accent colorWithAlphaComponent:0.75].CGColor;
    p.layer.shadowColor = accent.CGColor;
    p.layer.shadowRadius = 12;
    p.layer.shadowOpacity = 0.45;
    p.layer.shadowOffset = CGSizeZero;
    
    UIView *bar = [[UIView alloc] initWithFrame:CGRectMake(8, 9, 3.5, h - 18)];
    bar.backgroundColor = accent;
    bar.layer.cornerRadius = 1.75;
    [p addSubview:bar];

    UIImageView *ico = [[UIImageView alloc] initWithFrame:CGRectMake(18, 11, 22, 22)];
    ico.image = [UIImage systemImageNamed:isRestore ? @"checkmark.shield.fill" : @"bolt.circle.fill"];
    ico.tintColor = isRestore ? ZXGreen : [UIColor colorWithRed:0.96 green:0.35 blue:0.42 alpha:1.0];
    ico.contentMode = UIViewContentModeScaleAspectFit;
    [p addSubview:ico];
    
    UILabel*n = [[UILabel alloc] initWithFrame:CGRectMake(46, 6, w - 56, 16)];
    n.text = name.uppercaseString;
    n.font = [UIFont systemFontOfSize:11 weight:UIFontWeightBlack];
    n.textColor = UIColor.whiteColor;
    [p addSubview:n];
    
    UILabel*a = [[UILabel alloc] initWithFrame:CGRectMake(46, 23, w - 56, 14)];
    a.text = isRestore ? @"COMPLETED" : @"ACTIVATED";
    a.font = [UIFont monospacedSystemFontOfSize:8.5 weight:UIFontWeightBold];
    a.textColor = isRestore ? ZXGreen : [UIColor colorWithRed:0.30 green:0.90 blue:0.50 alpha:1.0];
    [p addSubview:a];
    
    [win addSubview:p];
    
    [UIView animateWithDuration:.30 delay:0 usingSpringWithDamping:.72 initialSpringVelocity:.6 options:0 animations:^{
        p.frame = CGRectMake(rightX, 52, w, h);
    } completion:^(BOOL f){
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1800 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
            [UIView animateWithDuration:.24 animations:^{
                p.frame = CGRectMake(screenW + 30, 52, w, h);
                p.alpha = 0;
            } completion:^(BOOL ff){
                [p removeFromSuperview];
            }];
        });
    }];
}
// ── TableView ─────────────────────────────────────────────────────
-(NSInteger)tableView:(UITableView*)tv numberOfRowsInSection:(NSInteger)s{return(NSInteger)self.currentSlots.count;}
-(UITableViewCell*)tableView:(UITableView*)tv cellForRowAtIndexPath:(NSIndexPath*)ip{
    ZXSlot*slot=self.currentSlots[ip.row];
    if(_tab==2){
        ZXPhotoCell*cell=[tv dequeueReusableCellWithIdentifier:@"ZPC"];
        if(!cell)cell=[[ZXPhotoCell alloc]initWithStyle:0 reuseIdentifier:@"ZPC"];
        [cell configure:slot idx:ip.row];
        __weak ZXMainVC*ws=self;ZXSlot*s2=slot;NSIndexPath*cIP=ip;
        cell.onToggle=^(BOOL on){
            __strong ZXMainVC*svc=ws;if(!svc)return;
            if(!on){
                ZXPlay(@"remove");
                ZXPhotoCell*c2=(ZXPhotoCell*)[svc->_tv cellForRowAtIndexPath:cIP];
                if(c2)[c2 setStatus:@"Restoring original..." color:UIColor.systemYellowColor];
                NSString *mode = svc.selectedGameMode;
                dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
                    NSInteger cnt = 0;
                    BOOL restored = ZXRestoreOriginalFilesForSlot(mode, 3, s2.slotId, &cnt);
                    dispatch_async(dispatch_get_main_queue(), ^{
                        ZXPhotoCell*c3=(ZXPhotoCell*)[svc->_tv cellForRowAtIndexPath:cIP];
                        if(c3)[c3 setStatus:restored ? @"Original Restored" : @"Deactivated" color:restored ? ZXGreen : ZXGray];
                        if(restored)[svc showPopup:@"ORIGINAL RESTORED"];
                    });
                });
                return;
            }

            NSString*base=[svc mcmBase];NSInteger opt=3;
            void(^inject)(NSString*)=^(NSString*p){
                [[NSFileManager defaultManager]createDirectoryAtPath:p withIntermediateDirectories:YES attributes:nil error:nil];
                [svc doInjectPhoto:s2 dir:p optNum:opt ip:cIP];
            };
            NSString *relPath = @"";
            if ([svc.selectedGameMode isEqualToString:@"FFMAX"]) {
                if (s2.ffmaxPath.length > 0) {
                    relPath = s2.ffmaxPath;
                } else if (s2.ffthPath.length > 0) {
                    relPath = [s2.ffthPath stringByReplacingOccurrencesOfString:@"com.dts.freefireth" withString:@"com.dts.freefiremax"];
                } else {
                    relPath = s2.subPath;
                }
            } else {
                if (s2.ffthPath.length > 0) {
                    relPath = s2.ffthPath;
                } else if (s2.ffmaxPath.length > 0) {
                    relPath = [s2.ffmaxPath stringByReplacingOccurrencesOfString:@"com.dts.freefiremax" withString:@"com.dts.freefireth"];
                } else {
                    relPath = s2.subPath;
                }
            }
            if (relPath.length > 0) {
                NSString *targetDir = [svc targetPathForSubPath:relPath gameMode:svc.selectedGameMode];
                if (targetDir.length > 0) {
                    inject(targetDir);
                } else if (ZXScanInProgress) {
                    ZXPhotoCell*c2=(ZXPhotoCell*)[svc->_tv cellForRowAtIndexPath:cIP];
                    [c2 setStatus:@"Scanning game..." color:UIColor.systemYellowColor];
                    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
                        for (int i = 0; i < 20 && ZXScanInProgress; i++) {
                            [NSThread sleepForTimeInterval:0.5];
                            if ([svc targetPathForSubPath:relPath gameMode:svc.selectedGameMode].length > 0) break;
                        }
                        NSString *td = [svc targetPathForSubPath:relPath gameMode:svc.selectedGameMode];
                        dispatch_async(dispatch_get_main_queue(), ^{
                            if (td.length > 0) {
                                inject(td);
                            } else {
                                ZXPhotoCell*c3=(ZXPhotoCell*)[svc->_tv cellForRowAtIndexPath:cIP];c3.sw.on=NO;
                                NSString *errMsg = svc.lastTargetError.length ? svc.lastTargetError : @"Target grant failed";
                                [c3 setStatus:errMsg color:UIColor.systemRedColor];
                                ZXMaybePromptCarrierPicker(svc, errMsg);
                            }
                        });
                    });
                } else {
                    ZXPhotoCell*c2=(ZXPhotoCell*)[svc->_tv cellForRowAtIndexPath:cIP];c2.sw.on=NO;
                    NSString *errMsg = svc.lastTargetError.length ? svc.lastTargetError : @"Target grant failed";
                    [c2 setStatus:errMsg color:UIColor.systemRedColor];
                    ZXMaybePromptCarrierPicker(svc, errMsg);
                }
            } else {
                ZXPhotoCell*c2=(ZXPhotoCell*)[svc->_tv cellForRowAtIndexPath:cIP];c2.sw.on=NO;
                [c2 setStatus:@"Set FFTH/FFMAX path in bot" color:UIColor.systemOrangeColor];
            }
        };
        return cell;
    }
    ZXSlotCell*cell=[tv dequeueReusableCellWithIdentifier:@"ZC"];
    if(!cell)cell=[[ZXSlotCell alloc]initWithStyle:0 reuseIdentifier:@"ZC"];
    [cell configure:slot idx:ip.row];
    __weak ZXMainVC*ws=self;ZXSlot*s2=slot;NSIndexPath*cIP=ip;
    cell.onToggle=^(BOOL on){
        __strong ZXMainVC*svc=ws;if(!svc)return;
        NSInteger opt = (svc->_tab == 0) ? 1 : (svc->_tab == 1 ? 4 : (svc->_tab == 2 ? 3 : 5));
        if(!on){
            ZXPlay(@"remove");
            ZXSlotCell*c2=(ZXSlotCell*)[svc->_tv cellForRowAtIndexPath:cIP];
            if(c2)[c2 setStatus:@"Restoring original..." color:UIColor.systemYellowColor];
            NSString *mode = svc.selectedGameMode;
            dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
                NSInteger cnt = 0;
                BOOL restored = ZXRestoreOriginalFilesForSlot(mode, opt, s2.slotId, &cnt);
                dispatch_async(dispatch_get_main_queue(), ^{
                    ZXSlotCell*c3=(ZXSlotCell*)[svc->_tv cellForRowAtIndexPath:cIP];
                    if(c3)[c3 setStatus:restored ? @"Original Restored" : @"Deactivated" color:restored ? ZXGreen : ZXGray];
                    if(restored)[svc showPopup:@"ORIGINAL RESTORED"];
                });
            });
            return;
        }
        NSString *sUpper = s2.name.uppercaseString;
        
        // Special Action 1: C++ Clear / Move files action
        if ([sUpper containsString:@"C++"] || [sUpper containsString:@"REMOVE C++"] || [sUpper containsString:@"DISABLE C++"]) {
            ZXPlay(@"remove");
            NSString *base = [svc mcmBase];
            NSFileManager *fm = [NSFileManager defaultManager];
            
            NSArray *targets = @[@"com.dts.freefireth/Documents", @"com.dts.freefiremax/Documents"];
            NSArray *targetFiles = @[@"Assembly-CSharp-patch.bytes", @"localConfig.json"];
            
            NSString *backupDir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject stringByAppendingPathComponent:@"ZEX_BACKUP_CPP"];
            [fm createDirectoryAtPath:backupDir withIntermediateDirectories:YES attributes:nil error:nil];
            
            NSInteger movedCount = 0;
            for (NSString *tRel in targets) {
                NSString *targetMode = [tRel containsString:@"max"] ? @"FFMAX" : @"FFTH";
                NSString *folderPath = [svc targetPathForSubPath:tRel gameMode:targetMode];
                for (NSString *fName in targetFiles) {
                    NSString *filePath = [folderPath stringByAppendingPathComponent:fName];
                    if ([fm fileExistsAtPath:filePath]) {
                        NSString *destPath = [backupDir stringByAppendingPathComponent:[NSString stringWithFormat:@"%@_%@", ([tRel containsString:@"max"]?@"MAX":@"TH"), fName]];
                        if ([fm fileExistsAtPath:destPath]) [fm removeItemAtPath:destPath error:nil];
                        NSError *mErr = nil;
                        BOOL ok = [fm moveItemAtPath:filePath toPath:destPath error:&mErr];
                        if (!ok) {
                            [fm removeItemAtPath:filePath error:nil];
                        }
                        movedCount++;
                    }
                }
            }
            ZXSlotCell*c2=(ZXSlotCell*)[svc->_tv cellForRowAtIndexPath:cIP];
            if (c2) [c2 setStatus:[NSString stringWithFormat:@"Cleaned %ld files", (long)movedCount] color:ZXGreen];
            [svc showPopup:@"C++ REMOVED"];
            return;
        }

        // Special Action 2: Install DNS MobileConfig Profile
        if ([sUpper containsString:@"DNS"] || [sUpper containsString:@"INSTALL DNS"]) {

            ZXSlotCell*c2=(ZXSlotCell*)[svc->_tv cellForRowAtIndexPath:cIP];
            if (c2) [c2 setStatus:@"Installing DNS..." color:UIColor.systemYellowColor];
            
            NSString *dnsStr = s2.fileUrl.length > 0 ? s2.fileUrl : [NSString stringWithFormat:@"%@/slot-file/%ld/%ld", kServerBase, (long)(svc->_tab+1), (long)s2.slotId];
            NSURL *dnsURL = [NSURL URLWithString:dnsStr];
            if (dnsURL && [[UIApplication sharedApplication] canOpenURL:dnsURL]) {
                [[UIApplication sharedApplication] openURL:dnsURL options:@{} completionHandler:^(BOOL success) {
                    if (c2) [c2 setStatus:success?@"DNS Opened":@"Open Failed" color:success?ZXGreen:UIColor.systemRedColor];
                }];
            } else if (dnsURL) {
                [[UIApplication sharedApplication] openURL:dnsURL options:@{} completionHandler:nil];
                if (c2) [c2 setStatus:@"Opening Safari..." color:ZXGreen];
            } else {
                if (c2) [c2 setStatus:@"Set DNS file in bot" color:UIColor.systemOrangeColor];
            }
            return;
        }

        // Sound plays once upon successful injection via ZXPlaySlotSound
        NSString*base=[svc mcmBase];
        void(^inject)(NSString*)=^(NSString*p){
            if (![[NSFileManager defaultManager] fileExistsAtPath:p]) {
                [[NSFileManager defaultManager]createDirectoryAtPath:p withIntermediateDirectories:YES attributes:nil error:nil];
                wq_create_dir(p, nil);
            }
            [svc doInject:s2 dir:p optNum:opt ip:cIP];
        };
        NSString *relPath = @"";
        if ([svc.selectedGameMode isEqualToString:@"FFMAX"]) {
            if (s2.ffmaxPath.length > 0) {
                relPath = s2.ffmaxPath;
            } else if (s2.ffthPath.length > 0) {
                relPath = [s2.ffthPath stringByReplacingOccurrencesOfString:@"com.dts.freefireth" withString:@"com.dts.freefiremax"];
            } else {
                relPath = s2.subPath;
            }
        } else {
            if (s2.ffthPath.length > 0) {
                relPath = s2.ffthPath;
            } else if (s2.ffmaxPath.length > 0) {
                relPath = [s2.ffmaxPath stringByReplacingOccurrencesOfString:@"com.dts.freefiremax" withString:@"com.dts.freefireth"];
            } else {
                relPath = s2.subPath;
            }
        }
        if (relPath.length > 0) {
            NSString *gIdCheck = [svc.selectedGameMode isEqualToString:@"FFMAX"] ? @"com.dts.freefiremax" : @"com.dts.freefireth";
            NSString *fastCached = nil;
            @synchronized (ZXFoundContainers) { fastCached = ZXFoundContainers[gIdCheck]; }
            if (fastCached.length > 0) {
                NSString *targetDir = [svc targetPathForSubPath:relPath gameMode:svc.selectedGameMode];
                if (targetDir.length > 0) { inject(targetDir); return; }
            }
            ZXSlotCell*c2=(ZXSlotCell*)[svc->_tv cellForRowAtIndexPath:cIP];
            [c2 setStatus:@"Scanning game..." color:UIColor.systemYellowColor];
            dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
                NSString *td = [svc targetPathForSubPath:relPath gameMode:svc.selectedGameMode];
                if (!td.length && ZXScanInProgress) {
                    for (int i = 0; i < 20 && ZXScanInProgress; i++) {
                        [NSThread sleepForTimeInterval:0.5];
                        td = [svc targetPathForSubPath:relPath gameMode:svc.selectedGameMode];
                        if (td.length > 0) break;
                    }
                }
                dispatch_async(dispatch_get_main_queue(), ^{
                    if (td.length > 0) {
                        inject(td);
                    } else {
                        ZXSlotCell*c3=(ZXSlotCell*)[svc->_tv cellForRowAtIndexPath:cIP];c3.sw.on=NO;
                        NSString *errMsg = svc.lastTargetError.length ? svc.lastTargetError : @"Target grant failed";
                        [c3 setStatus:errMsg color:UIColor.systemRedColor];
                        ZXMaybePromptCarrierPicker(svc, errMsg);
                    }
                });
            });
        } else {
            ZXSlotCell*c2=(ZXSlotCell*)[svc->_tv cellForRowAtIndexPath:cIP];c2.sw.on=NO;
            [c2 setStatus:@"Set FFTH or FFMAX path in bot" color:UIColor.systemOrangeColor];
        }
    };
    return cell;
}
-(CGFloat)tableView:(UITableView*)tv heightForRowAtIndexPath:(NSIndexPath*)ip{return _tab==2?240:82;}
-(CGFloat)tableView:(UITableView*)tv heightForFooterInSection:(NSInteger)s{return 6;}
-(UIView*)tableView:(UITableView*)tv viewForFooterInSection:(NSInteger)s{UIView*v=[UIView new];v.backgroundColor=UIColor.clearColor;return v;}
// ── Remove/Restore ────────────────────────────────────────────────
-(void)rmTap:(UIButton*)b{
    ZXPlay(@"remove");
    NSInteger opt=b.tag;
    NSString*rmName=opt==1?(_cfg.rm1Name?:@"Restore 1"):(_cfg.rm2Name?:@"Restore 2");
    UIAlertController*ac=[UIAlertController alertControllerWithTitle:rmName
        message:@"Restore original file?" preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"Restore" style:UIAlertActionStyleDestructive handler:^(UIAlertAction*a){
        NSString*url=[NSString stringWithFormat:@"%@/restore/%ld",kServerBase,(long)opt];
        NSMutableURLRequest*req=[NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
        [req setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
        req.timeoutInterval = 20.0;
        ZXSignRequest(req, ZXGetHWID());
        [[ZXSecureSession()downloadTaskWithRequest:req completionHandler:^(NSURL*tmp,NSURLResponse*resp,NSError*err){
            if(!tmp||err){return;}
            NSHTTPURLResponse*hr=(NSHTTPURLResponse*)resp;if(hr.statusCode!=200)return;
            NSString*fn=hr.allHeaderFields[@"X-File-Name"]?:@"file";
            NSString*base=[self mcmBase];
            NSString*ffth=opt==1?self->_cfg.rm1ffth:self->_cfg.rm2ffth;
            NSString*ffmax=opt==1?self->_cfg.rm1ffmax:self->_cfg.rm2ffmax;
            NSFileManager*fm=NSFileManager.defaultManager;
            NSData*data=ZXDecryptPayload([NSData dataWithContentsOfURL:tmp], hr);
            if(!data)return;
            for(NSString*pp in @[ffth,ffmax]){
                if(!pp.length)continue;
                NSString *targetMode = [pp containsString:@"max"] ? @"FFMAX" : @"FFTH";
                NSString *dir = [self targetPathForSubPath:pp gameMode:targetMode];
                ZXWriteDataToTarget([dir stringByAppendingPathComponent:fn], data, nil, nil);
            }
            dispatch_async(dispatch_get_main_queue(),^{
                UIAlertController*ok=[UIAlertController alertControllerWithTitle:@"Restored"
                    message:@"Original file restored" preferredStyle:UIAlertControllerStyleAlert];
                [ok addAction:[UIAlertAction actionWithTitle:@"OK" style:0 handler:nil]];
                UIViewController*top=[UIApplication sharedApplication].keyWindow.rootViewController;
                while(top.presentedViewController)top=top.presentedViewController;
                [top presentViewController:ok animated:YES completion:nil];
            });
        }]resume];
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:ac animated:YES completion:nil];
}
-(void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    [self updateTabIndicatorAnimated:NO];
}
-(void)updateTabIndicatorAnimated:(BOOL)anim {
    if (!_tabIndicator || !_tabBar || _tab < 0 || _tab >= (NSInteger)_tabBtns.count) return;
    UIButton *targetBtn = _tabBtns[_tab];
    if (targetBtn.hidden) return;
    [_tabBar layoutIfNeeded];
    CGRect f = [_tabBar convertRect:targetBtn.bounds fromView:targetBtn];
    if (f.size.width <= 0) return;
    if (anim) {
        [UIView animateWithDuration:0.30 delay:0 usingSpringWithDamping:0.78 initialSpringVelocity:0.5 options:UIViewAnimationOptionCurveEaseOut animations:^{
            self->_tabIndicator.frame = f;
        } completion:nil];
    } else {
        _tabIndicator.frame = f;
    }
}
-(void)switchTab:(NSInteger)idx{
    _tab=idx;
    BOOL isSys = (idx == 4);
    BOOL isAim = (idx == 0);
    _tv.hidden = isSys;
    _systemView.hidden = !isSys;
    _methodBtn.hidden = !isAim;
    _tvTopPlain.active = YES;
    if (!isSys) [_tv reloadData];
    UIView *secTitle = [self.view viewWithTag:7771];
    if ([secTitle isKindOfClass:UILabel.class]) {
        ((UILabel*)secTitle).text = isSys ? @"SYSTEM & CACHE" : (isAim ? @"AIMBOT SLOTS" : @"INJECTION SLOTS");
    }
    [self updateTabIndicatorAnimated:YES];
    for(NSInteger i=0;i<(NSInteger)_tabBtns.count;i++){
        UIButton*b=(UIButton*)_tabBtns[i];BOOL sel=(i==idx);
        if(sel){
            [b setTitleColor:UIColor.whiteColor forState:0];
            b.titleLabel.font=[UIFont systemFontOfSize:10.0 weight:UIFontWeightBlack];
        } else {
            [b setTitleColor:[UIColor colorWithWhite:0.50 alpha:1.0] forState:0];
            b.titleLabel.font=[UIFont systemFontOfSize:9.0 weight:UIFontWeightSemibold];
        }
    }
}
-(void)refreshAimNote {
    [_methodBtn setTitle:@"METHOD ▸" forState:0];
}
-(void)openMethodModal {
    NSString *title = @"AIMBOT — APPLY METHOD";
    NSString *body = _cfg.opt1Note.length ? _cfg.opt1Note : @"1. Turn ON desired Aimbot slot.\n2. Wait for INJECTED confirmation.\n3. Launch Free Fire and test in Training.\n4. Turn OFF slot anytime to restore original file.";

    UIView *bg = [[UIView alloc] initWithFrame:self.view.bounds];
    bg.backgroundColor = [UIColor colorWithWhite:0 alpha:0.75];
    bg.alpha = 0; bg.tag = 9876;

    UIView *card = [UIView new]; card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [UIColor colorWithRed:0.08 green:0.015 blue:0.025 alpha:0.98];
    card.layer.cornerRadius = 22; card.layer.borderWidth = 1.4; card.layer.borderColor = ZXRed.CGColor;
    card.layer.shadowColor = ZXRed.CGColor; card.layer.shadowRadius = 22; card.layer.shadowOpacity = 0.50; card.layer.shadowOffset = CGSizeZero;
    [bg addSubview:card];

    UILabel *tLbl = [UILabel new]; tLbl.translatesAutoresizingMaskIntoConstraints = NO;
    tLbl.text = title; tLbl.font = [UIFont systemFontOfSize:16 weight:UIFontWeightBlack];
    tLbl.textColor = UIColor.whiteColor; tLbl.textAlignment = NSTextAlignmentCenter;
    [card addSubview:tLbl];

    UITextView *tv = [UITextView new]; tv.translatesAutoresizingMaskIntoConstraints = NO;
    tv.backgroundColor = [UIColor colorWithRed:0.04 green:0.008 blue:0.015 alpha:0.9];
    tv.layer.cornerRadius = 14; tv.layer.borderWidth = 0.8; tv.layer.borderColor = [ZXRed colorWithAlphaComponent:0.4].CGColor;
    tv.textColor = [UIColor colorWithWhite:0.92 alpha:1.0];
    tv.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightMedium];
    tv.text = body; tv.editable = NO; tv.textContainerInset = UIEdgeInsetsMake(12, 12, 12, 12);
    [card addSubview:tv];

    UIButton *closeBtn = [UIButton buttonWithType:UIButtonTypeSystem]; closeBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [closeBtn setTitle:@"CLOSE" forState:0];
    [closeBtn setTitleColor:UIColor.whiteColor forState:0];
    closeBtn.titleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightBlack];
    closeBtn.backgroundColor = ZXRed; closeBtn.layer.cornerRadius = 14;
    [closeBtn addTarget:self action:@selector(closeMethodModal) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:closeBtn];

    [self.view addSubview:bg];
    [NSLayoutConstraint activateConstraints:@[
        [card.centerXAnchor constraintEqualToAnchor:bg.centerXAnchor],
        [card.centerYAnchor constraintEqualToAnchor:bg.centerYAnchor],
        [card.widthAnchor constraintEqualToConstant:320],
        [tLbl.topAnchor constraintEqualToAnchor:card.topAnchor constant:20],
        [tLbl.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [tLbl.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [tv.topAnchor constraintEqualToAnchor:tLbl.bottomAnchor constant:14],
        [tv.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [tv.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [tv.heightAnchor constraintEqualToConstant:210],
        [closeBtn.topAnchor constraintEqualToAnchor:tv.bottomAnchor constant:16],
        [closeBtn.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [closeBtn.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [closeBtn.heightAnchor constraintEqualToConstant:44],
        [closeBtn.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-18],
    ]];
    [UIView animateWithDuration:0.25 animations:^{ bg.alpha = 1.0; }];
}
-(void)closeMethodModal {
    UIView *bg = [self.view viewWithTag:9876];
    if (bg) {
        [UIView animateWithDuration:0.2 animations:^{ bg.alpha = 0; } completion:^(BOOL f){ [bg removeFromSuperview]; }];
    }
}
-(void)applyOptionLocks {
    if (!_cfg) return;
    BOOL aimHidden = _cfg.opt1Locked;
    NSArray<NSNumber*> *lockedFlags = @[@(aimHidden), @(_cfg.opt4Locked), @(_cfg.opt3Locked), @(_cfg.opt5Locked), @(NO)];
    for (NSInteger i = 0; i < (NSInteger)_tabBtns.count && i < (NSInteger)lockedFlags.count; i++) {
        BOOL hid = lockedFlags[i].boolValue;
        _tabBtns[i].hidden = hid;
        _tabBtns[i].enabled = !hid;
    }
    if (_tab < (NSInteger)lockedFlags.count && lockedFlags[_tab].boolValue) {
        for (NSInteger i = 0; i < (NSInteger)lockedFlags.count; i++) {
            if (!lockedFlags[i].boolValue) { [self switchTab:i]; break; }
        }
    }
    [self.view layoutIfNeeded];
    [self updateTabIndicatorAnimated:NO];
}
-(void)syncRemoteMediaFromConfig:(ZXConfig*)c {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (c.bgVideoUrl.length > 0) {
        NSString *lastBg = [[NSUserDefaults standardUserDefaults] stringForKey:@"jester_bg_url"] ?: @"";
        if (![lastBg isEqualToString:c.bgVideoUrl]) {
            NSURL *u = [NSURL URLWithString:c.bgVideoUrl];
            if (u) {
                [[ZXSecureSession() dataTaskWithURL:u completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
                    if (d.length > 1024 && !e) {
                        NSString *dest = [docs stringByAppendingPathComponent:@"jester_custom_bg.mp4"];
                        if ([d writeToFile:dest atomically:YES]) {
                            [[NSUserDefaults standardUserDefaults] setObject:c.bgVideoUrl forKey:@"jester_bg_url"];
                        }
                    }
                }] resume];
            }
        }
    }
    for (NSString *k in c.soundUrls) {
        NSString *uStr = c.soundUrls[k];
        if (![uStr isKindOfClass:NSString.class] || !uStr.length) continue;
        NSString *udKey = [@"jester_snd_" stringByAppendingString:k];
        NSString *prev = [[NSUserDefaults standardUserDefaults] stringForKey:udKey] ?: @"";
        if ([prev isEqualToString:uStr]) continue;
        NSURL *u = [NSURL URLWithString:uStr];
        if (!u) continue;
        [[ZXSecureSession() dataTaskWithURL:u completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
            if (d.length > 64 && !e) {
                NSString *dest = [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"jester_sound_%@.wav", k]];
                if ([d writeToFile:dest atomically:YES]) {
                    [[NSUserDefaults standardUserDefaults] setObject:uStr forKey:udKey];
                }
            }
        }] resume];
    }
    NSArray *allGroups = @[@[@1, c.opt1 ?: @[]], @[@3, c.opt3 ?: @[]], @[@4, c.opt4 ?: @[]], @[@5, c.opt5 ?: @[]]];
    for (NSArray *grp in allGroups) {
        NSInteger optN = [grp[0] integerValue];
        for (ZXSlot *sl in (NSArray *)grp[1]) {
            if (!sl.soundUrl.length) continue;
            NSString *ext = [sl.soundUrl.lowercaseString containsString:@".mp3"] ? @"mp3" : @"wav";
            NSString *dest = [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"jester_slot_snd_%ld_%ld.%@", (long)optN, (long)sl.slotId, ext]];
            NSString *udKey = [NSString stringWithFormat:@"jester_slot_snd_url_%ld_%ld", (long)optN, (long)sl.slotId];
            NSString *prev = [[NSUserDefaults standardUserDefaults] stringForKey:udKey] ?: @"";
            if ([prev isEqualToString:sl.soundUrl] && [[NSFileManager defaultManager] fileExistsAtPath:dest]) continue;
            NSURL *su = [NSURL URLWithString:sl.soundUrl];
            if (!su) continue;
            NSMutableURLRequest *sr = [NSMutableURLRequest requestWithURL:su];
            [sr setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
            [[ZXSecureSession() dataTaskWithRequest:sr completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
                NSInteger sc = [r isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)r).statusCode : 200;
                if (sc == 200 && d.length > 64 && !e && [d writeToFile:dest atomically:YES]) {
                    [[NSUserDefaults standardUserDefaults] setObject:sl.soundUrl forKey:udKey];
                }
            }] resume];
        }
    }
}
-(void)tabTap:(UIButton*)b{[self switchTab:b.tag];}
-(void)openTG{
    NSString*u = @"https://whatsapp.com/channel/0029VbEuKwcBKfi9exf7ow3T";
    [[UIApplication sharedApplication]openURL:[NSURL URLWithString:u] options:@{} completionHandler:nil];
}
-(void)showSettingsInfo{
    [self showGameModeSelectionWithInitialTab:1];
}
-(void)buildUI{
    // Top Header Bar: Only JESTER EXTERNAL + CHANNEL button
    UIView *brand = [UIView new]; brand.translatesAutoresizingMaskIntoConstraints = NO;
    brand.backgroundColor = [UIColor colorWithRed:0.085 green:0.014 blue:0.024 alpha:0.96];
    brand.layer.cornerRadius = 18;
    brand.layer.borderWidth = 1.2;
    brand.layer.borderColor = [ZXRed colorWithAlphaComponent:0.55].CGColor;
    brand.layer.shadowColor = ZXRed.CGColor; brand.layer.shadowRadius = 14; brand.layer.shadowOpacity = 0.30; brand.layer.shadowOffset = CGSizeZero;
    [self.view addSubview:brand];

    UIImageView *hIcon = [UIImageView new]; hIcon.translatesAutoresizingMaskIntoConstraints = NO;
    hIcon.userInteractionEnabled = NO;
    hIcon.contentMode = UIViewContentModeScaleAspectFill;
    hIcon.layer.cornerRadius = 12; hIcon.layer.masksToBounds = YES;
    hIcon.layer.borderWidth = 1.0; hIcon.layer.borderColor = [ZXRed colorWithAlphaComponent:0.75].CGColor;
    hIcon.image = [UIImage imageNamed:@"app_logo"] ?: [UIImage systemImageNamed:@"crown.fill"];
    [brand addSubview:hIcon];

    UILabel *hTitle = [UILabel new]; hTitle.translatesAutoresizingMaskIntoConstraints = NO;
    hTitle.userInteractionEnabled = NO;
    NSMutableAttributedString*bAtt=[[NSMutableAttributedString alloc]initWithString:@"JESTER EXTERNAL"];
    [bAtt addAttribute:NSForegroundColorAttributeName value:[UIColor colorWithRed:0.99 green:0.94 blue:0.95 alpha:1.0] range:NSMakeRange(0,bAtt.length)];
    [bAtt addAttribute:NSFontAttributeName value:[UIFont systemFontOfSize:17.5 weight:UIFontWeightBlack] range:NSMakeRange(0,bAtt.length)];
    [bAtt addAttribute:NSKernAttributeName value:@1.6 range:NSMakeRange(0,bAtt.length)];
    hTitle.attributedText=bAtt;
    hTitle.adjustsFontSizeToFitWidth = YES; hTitle.minimumScaleFactor = 0.72;
    [hTitle setContentCompressionResistancePriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];
    hTitle.layer.shadowColor = ZXRed.CGColor; hTitle.layer.shadowRadius = 9; hTitle.layer.shadowOpacity = 0.85; hTitle.layer.shadowOffset = CGSizeZero;
    [brand addSubview:hTitle];

    [NSLayoutConstraint activateConstraints:@[
        [hIcon.leadingAnchor constraintEqualToAnchor:brand.leadingAnchor constant:12],
        [hIcon.centerYAnchor constraintEqualToAnchor:brand.centerYAnchor],
        [hIcon.widthAnchor constraintEqualToConstant:40],
        [hIcon.heightAnchor constraintEqualToConstant:40],
        [hTitle.leadingAnchor constraintEqualToAnchor:hIcon.trailingAnchor constant:12],
        [hTitle.centerYAnchor constraintEqualToAnchor:brand.centerYAnchor],
        [hTitle.trailingAnchor constraintLessThanOrEqualToAnchor:brand.trailingAnchor constant:-12],
    ]];

    // Aesthetic non-clickable TYPE :- FF NORMAL pill below JESTER EXTERNAL
    UIView *typePill = [UIView new]; typePill.translatesAutoresizingMaskIntoConstraints = NO;
    typePill.userInteractionEnabled = NO;
    typePill.backgroundColor = [UIColor colorWithRed:0.08 green:0.015 blue:0.025 alpha:0.92];
    typePill.layer.cornerRadius = 12;
    typePill.layer.borderWidth = 1.0;
    typePill.layer.borderColor = [ZXRed colorWithAlphaComponent:0.45].CGColor;
    [self.view addSubview:typePill];

    _modeBadgeLbl = [UILabel new];
    _modeBadgeLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _modeBadgeLbl.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBlack];
    _modeBadgeLbl.textAlignment = NSTextAlignmentCenter;
    [typePill addSubview:_modeBadgeLbl];

    // Section Header
    UIView*accentBar=[UIView new];accentBar.translatesAutoresizingMaskIntoConstraints=NO;
    accentBar.backgroundColor=ZXRed;accentBar.layer.cornerRadius=1.5;
    [self.view addSubview:accentBar];
    
    UILabel*poLeft=[UILabel new];poLeft.translatesAutoresizingMaskIntoConstraints=NO;
    poLeft.tag = 7771;
    poLeft.text = @"AIMBOT SLOTS";
    poLeft.textColor = UIColor.whiteColor;
    poLeft.font = [UIFont systemFontOfSize:12 weight:UIFontWeightBlack];
    [self.view addSubview:poLeft];

    // Sleek compact METHOD pill aligned right on AIMBOT SLOTS header row
    _methodBtn = [UIButton buttonWithType:UIButtonTypeSystem]; _methodBtn.translatesAutoresizingMaskIntoConstraints = NO;
    _methodBtn.backgroundColor = [UIColor colorWithRed:0.24 green:0.025 blue:0.055 alpha:0.95];
    _methodBtn.layer.cornerRadius = 11;
    _methodBtn.layer.borderWidth = 0.9;
    _methodBtn.layer.borderColor = [ZXRed colorWithAlphaComponent:0.75].CGColor;
    _methodBtn.contentEdgeInsets = UIEdgeInsetsMake(4, 11, 4, 11);
    [_methodBtn setTitle:@"METHOD ▸" forState:0];
    [_methodBtn setTitleColor:[UIColor colorWithRed:0.99 green:0.88 blue:0.90 alpha:1.0] forState:0];
    _methodBtn.titleLabel.font = [UIFont systemFontOfSize:10 weight:UIFontWeightBlack];
    [_methodBtn addTarget:self action:@selector(openMethodModal) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:_methodBtn];
    
    // TableView / Slots Grid
    _tv=[[UITableView alloc]initWithFrame:CGRectZero style:UITableViewStylePlain];
    _tv.translatesAutoresizingMaskIntoConstraints=NO;_tv.backgroundColor=UIColor.clearColor;
    _tv.separatorStyle=0;_tv.dataSource=self;_tv.delegate=self;[self.view addSubview:_tv];

    // 5th Tab Dashboard (_systemView)
    _systemView = [self buildSystemDashboardView];
    _systemView.hidden = YES;
    [self.view addSubview:_systemView];
    
    // Floating Pill Bottom Option Dock (UIStackView collapses locked tabs with zero gaps!)
    UIView*tabBar=[[UIView alloc]init];tabBar.translatesAutoresizingMaskIntoConstraints=NO;
    tabBar.backgroundColor=[UIColor colorWithRed:0.06 green:0.012 blue:0.024 alpha:0.95];
    tabBar.layer.cornerRadius=26;
    tabBar.layer.borderWidth=1.1;
    tabBar.layer.borderColor=[ZXRed colorWithAlphaComponent:0.50].CGColor;
    tabBar.layer.shadowColor=ZXRed.CGColor;
    tabBar.layer.shadowRadius=14;
    tabBar.layer.shadowOpacity=0.28;
    tabBar.layer.shadowOffset=CGSizeMake(0, 4);
    [self.view addSubview:tabBar];
    _tabBar = tabBar;
    
    UIView*tabIndicator=[[UIView alloc]initWithFrame:CGRectMake(6, 6, 60, 42)];
    tabIndicator.backgroundColor=[ZXRed colorWithAlphaComponent:0.32];
    tabIndicator.tag=999;
    tabIndicator.layer.cornerRadius=19;
    tabIndicator.layer.borderWidth=1.0;
    tabIndicator.layer.borderColor=[ZXRed colorWithAlphaComponent:0.90].CGColor;
    tabIndicator.layer.shadowColor=ZXRed.CGColor;
    tabIndicator.layer.shadowRadius=8;
    tabIndicator.layer.shadowOpacity=0.65;
    tabIndicator.layer.shadowOffset=CGSizeZero;
    [tabBar addSubview:tabIndicator];
    _tabIndicator = tabIndicator;
    
    NSMutableArray<UIButton*>*btns=[NSMutableArray array];
    NSArray*tt=@[@"AIMBOT",@"LOCATION",@"MOD SKIN",@"EXTRA",@"SYSTEM"];
    for(NSInteger i=0;i<5;i++){
        UIButton*tb=[UIButton buttonWithType:UIButtonTypeSystem];tb.translatesAutoresizingMaskIntoConstraints=NO;
        [tb setTitle:tt[i] forState:0];
        tb.titleLabel.font=[UIFont systemFontOfSize:(i==0?10.0:9.0) weight:(i==0?UIFontWeightBlack:UIFontWeightSemibold)];
        tb.titleLabel.adjustsFontSizeToFitWidth=YES;
        tb.titleLabel.minimumScaleFactor=0.70;
        tb.tintColor=(i==0?UIColor.whiteColor:[UIColor colorWithWhite:0.50 alpha:1.0]);
        [tb setTitleColor:(i==0?UIColor.whiteColor:[UIColor colorWithWhite:0.50 alpha:1.0]) forState:0];
        tb.tag=i;[tb addTarget:self action:@selector(tabTap:) forControlEvents:UIControlEventTouchUpInside];
        [btns addObject:tb];
    }
    _tabBtns=btns;

    UIStackView *tabStack = [[UIStackView alloc] initWithArrangedSubviews:btns];
    tabStack.translatesAutoresizingMaskIntoConstraints = NO;
    tabStack.axis = UILayoutConstraintAxisHorizontal;
    tabStack.distribution = UIStackViewDistributionFillEqually;
    tabStack.spacing = 2;
    [tabBar addSubview:tabStack];

    _tvTopPlain = [_tv.topAnchor constraintEqualToAnchor:accentBar.bottomAnchor constant:10];
    
    // Constraints
    [NSLayoutConstraint activateConstraints:@[
        [brand.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:14],
        [brand.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-14],
        [brand.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor constant:6],
        [brand.heightAnchor constraintEqualToConstant:66],

        [typePill.topAnchor constraintEqualToAnchor:brand.bottomAnchor constant:8],
        [typePill.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [typePill.heightAnchor constraintEqualToConstant:26],
        [_modeBadgeLbl.leadingAnchor constraintEqualToAnchor:typePill.leadingAnchor constant:14],
        [_modeBadgeLbl.trailingAnchor constraintEqualToAnchor:typePill.trailingAnchor constant:-14],
        [_modeBadgeLbl.centerYAnchor constraintEqualToAnchor:typePill.centerYAnchor],
        
        [accentBar.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:18],
        [accentBar.topAnchor constraintEqualToAnchor:typePill.bottomAnchor constant:10],
        [accentBar.widthAnchor constraintEqualToConstant:3],
        [accentBar.heightAnchor constraintEqualToConstant:14],
        
        [poLeft.leadingAnchor constraintEqualToAnchor:accentBar.trailingAnchor constant:8],
        [poLeft.centerYAnchor constraintEqualToAnchor:accentBar.centerYAnchor],

        [_methodBtn.centerYAnchor constraintEqualToAnchor:accentBar.centerYAnchor],
        [_methodBtn.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-16],
        [_methodBtn.heightAnchor constraintEqualToConstant:24],
        
        _tvTopPlain,
        [_tv.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:14],
        [_tv.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-14],
        [_tv.bottomAnchor constraintEqualToAnchor:tabBar.topAnchor constant:-10],

        [_systemView.topAnchor constraintEqualToAnchor:accentBar.bottomAnchor constant:10],
        [_systemView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:14],
        [_systemView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-14],
        [_systemView.bottomAnchor constraintEqualToAnchor:tabBar.topAnchor constant:-10],
        
        [tabBar.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:12],
        [tabBar.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-12],
        [tabBar.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor constant:-6],
        [tabBar.heightAnchor constraintEqualToConstant:54],
        
        [tabStack.topAnchor constraintEqualToAnchor:tabBar.topAnchor constant:6],
        [tabStack.bottomAnchor constraintEqualToAnchor:tabBar.bottomAnchor constant:-6],
        [tabStack.leadingAnchor constraintEqualToAnchor:tabBar.leadingAnchor constant:6],
        [tabStack.trailingAnchor constraintEqualToAnchor:tabBar.trailingAnchor constant:-6],
    ]];
    [self refreshModeLabels];
}

-(void)refreshModeLabels {
    BOOL isMax = [self.selectedGameMode isEqualToString:@"FFMAX"];
    _modeBadgeLbl.text = isMax ? @"TYPE FF MAX" : @"TYPE FF NORMAL";
    _modeBadgeLbl.textColor = isMax ? [UIColor colorWithRed:1.0 green:0.75 blue:0.2 alpha:1.0] : [UIColor colorWithRed:0.25 green:0.88 blue:0.45 alpha:1.0];
    if (_cleanCacheBtn) {
        [_cleanCacheBtn setTitle:(isMax ? @"CLEAR FF MAX CACHE" : @"CLEAR FF NORMAL CACHE") forState:0];
        _cleanCacheBtn.layer.borderColor = (isMax ? [ZXRed colorWithAlphaComponent:0.75] : [ZXGreen colorWithAlphaComponent:0.65]).CGColor;
        _cacheSpin.color = isMax ? ZXRed : ZXGreen;
        _cacheStatusLbl.text = @"Ready to clean cache";
        _cacheStatusLbl.textColor = [UIColor colorWithWhite:0.55 alpha:1.0];
    }
}

-(UIView*)buildSystemDashboardView {
    UIScrollView *sv = [UIScrollView new];
    sv.translatesAutoresizingMaskIntoConstraints = NO;
    sv.showsVerticalScrollIndicator = NO;

    UIView *content = [UIView new];
    content.translatesAutoresizingMaskIntoConstraints = NO;
    [sv addSubview:content];

    // 1. Aesthetic Animated Clock Status Card (no countdown)
    UIView *clockCard = [UIView new]; clockCard.translatesAutoresizingMaskIntoConstraints = NO;
    clockCard.backgroundColor = [UIColor colorWithRed:0.08 green:0.015 blue:0.025 alpha:0.95];
    clockCard.layer.cornerRadius = 20; clockCard.clipsToBounds = YES;
    clockCard.layer.borderWidth = 1.2; clockCard.layer.borderColor = [ZXRed colorWithAlphaComponent:0.55].CGColor;
    [content addSubview:clockCard];

    UIView *clockBox = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 96, 96)];
    clockBox.translatesAutoresizingMaskIntoConstraints = NO;
    clockBox.alpha = 0.45; clockBox.userInteractionEnabled = NO;
    [clockCard addSubview:clockBox];

    CAShapeLayer *dial = [CAShapeLayer layer];
    dial.path = [UIBezierPath bezierPathWithOvalInRect:CGRectMake(4, 4, 88, 88)].CGPath;
    dial.fillColor = UIColor.clearColor.CGColor; dial.strokeColor = ZXRed.CGColor; dial.lineWidth = 2.0;
    [clockBox.layer addSublayer:dial];

    _hrHand = [CALayer layer]; _hrHand.backgroundColor = UIColor.whiteColor.CGColor;
    _hrHand.bounds = CGRectMake(0, 0, 3, 22); _hrHand.anchorPoint = CGPointMake(0.5, 0.9);
    _hrHand.position = CGPointMake(48, 48); _hrHand.cornerRadius = 1.5;
    [clockBox.layer addSublayer:_hrHand];

    _minHand = [CALayer layer]; _minHand.backgroundColor = [UIColor colorWithRed:0.95 green:0.5 blue:0.55 alpha:1].CGColor;
    _minHand.bounds = CGRectMake(0, 0, 2, 30); _minHand.anchorPoint = CGPointMake(0.5, 0.9);
    _minHand.position = CGPointMake(48, 48); _minHand.cornerRadius = 1.0;
    [clockBox.layer addSublayer:_minHand];

    _secHand = [CALayer layer]; _secHand.backgroundColor = ZXRed.CGColor;
    _secHand.bounds = CGRectMake(0, 0, 1.5, 36); _secHand.anchorPoint = CGPointMake(0.5, 0.85);
    _secHand.position = CGPointMake(48, 48);
    [clockBox.layer addSublayer:_secHand];

    UILabel *tHead = [UILabel new]; tHead.translatesAutoresizingMaskIntoConstraints = NO;
    tHead.text = @"LIVE LICENSE TIMER";
    tHead.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightBold];
    tHead.textColor = [UIColor colorWithRed:0.92 green:0.35 blue:0.42 alpha:1.0];
    [clockCard addSubview:tHead];

    _timerLbl = [UILabel new]; _timerLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _timerLbl.text = @"--:--:--";
    _timerLbl.font = [UIFont monospacedSystemFontOfSize:22 weight:UIFontWeightBlack];
    _timerLbl.textColor = UIColor.whiteColor;
    [clockCard addSubview:_timerLbl];

    _timerStatusLbl = [UILabel new]; _timerStatusLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _timerStatusLbl.text = @"● ACTIVE";
    _timerStatusLbl.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightBold];
    _timerStatusLbl.textColor = ZXGreen;
    [clockCard addSubview:_timerStatusLbl];

    // 2. Game Cache Cleaner (Single button for selected game) + Select Type
    UIView *cacheCard = [UIView new]; cacheCard.translatesAutoresizingMaskIntoConstraints = NO;
    cacheCard.backgroundColor = [UIColor colorWithRed:0.08 green:0.015 blue:0.025 alpha:0.95];
    cacheCard.layer.cornerRadius = 20;
    cacheCard.layer.borderWidth = 1.1; cacheCard.layer.borderColor = [ZXRed colorWithAlphaComponent:0.45].CGColor;
    [content addSubview:cacheCard];

    UILabel *cHead = [UILabel new]; cHead.translatesAutoresizingMaskIntoConstraints = NO;
    cHead.text = @"GAME CACHE CLEANER";
    cHead.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightBold];
    cHead.textColor = [UIColor colorWithRed:0.92 green:0.35 blue:0.42 alpha:1.0];
    [cacheCard addSubview:cHead];

    _cleanCacheBtn = [UIButton buttonWithType:UIButtonTypeSystem]; _cleanCacheBtn.translatesAutoresizingMaskIntoConstraints = NO;
    _cleanCacheBtn.backgroundColor = [UIColor colorWithRed:0.18 green:0.025 blue:0.045 alpha:0.95];
    _cleanCacheBtn.layer.cornerRadius = 14; _cleanCacheBtn.layer.borderWidth = 1.1;
    [_cleanCacheBtn setTitleColor:UIColor.whiteColor forState:0];
    _cleanCacheBtn.titleLabel.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightBlack];
    [_cleanCacheBtn addTarget:self action:@selector(cleanGameCacheTap:) forControlEvents:UIControlEventTouchUpInside];
    [cacheCard addSubview:_cleanCacheBtn];

    _cacheSpin = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    _cacheSpin.translatesAutoresizingMaskIntoConstraints = NO; _cacheSpin.hidesWhenStopped = YES;
    [_cleanCacheBtn addSubview:_cacheSpin];

    _cacheStatusLbl = [UILabel new]; _cacheStatusLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _cacheStatusLbl.text = @"Ready to clean cache";
    _cacheStatusLbl.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightMedium];
    _cacheStatusLbl.textColor = [UIColor colorWithWhite:0.55 alpha:1.0];
    [cacheCard addSubview:_cacheStatusLbl];

    UIButton *selectTypeBtn = [UIButton buttonWithType:UIButtonTypeSystem]; selectTypeBtn.translatesAutoresizingMaskIntoConstraints = NO;
    selectTypeBtn.backgroundColor = [UIColor colorWithRed:0.14 green:0.02 blue:0.035 alpha:0.95];
    selectTypeBtn.layer.cornerRadius = 14; selectTypeBtn.layer.borderWidth = 1.0; selectTypeBtn.layer.borderColor = [ZXRed colorWithAlphaComponent:0.65].CGColor;
    [selectTypeBtn setTitle:@"SELECT TYPE (FF NORMAL / FF MAX)" forState:0];
    [selectTypeBtn setTitleColor:UIColor.whiteColor forState:0];
    selectTypeBtn.titleLabel.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightBlack];
    [selectTypeBtn addTarget:self action:@selector(showGameModeSelection) forControlEvents:UIControlEventTouchUpInside];
    [cacheCard addSubview:selectTypeBtn];

    UIButton *notifBtn = [UIButton buttonWithType:UIButtonTypeSystem]; notifBtn.translatesAutoresizingMaskIntoConstraints = NO;
    notifBtn.backgroundColor = [UIColor colorWithRed:0.14 green:0.02 blue:0.035 alpha:0.95];
    notifBtn.layer.cornerRadius = 14; notifBtn.layer.borderWidth = 1.0; notifBtn.layer.borderColor = [ZXRed colorWithAlphaComponent:0.65].CGColor;
    [notifBtn setTitle:@"NOTIFICATIONS & NOTICE" forState:0];
    [notifBtn setTitleColor:UIColor.whiteColor forState:0];
    notifBtn.titleLabel.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightBlack];
    [notifBtn addTarget:self action:@selector(openNotificationsModal) forControlEvents:UIControlEventTouchUpInside];
    [cacheCard addSubview:notifBtn];

    UIButton *sysChannelBtn = [UIButton buttonWithType:UIButtonTypeSystem]; sysChannelBtn.translatesAutoresizingMaskIntoConstraints = NO;
    sysChannelBtn.backgroundColor = [UIColor colorWithRed:0.14 green:0.02 blue:0.035 alpha:0.95];
    sysChannelBtn.layer.cornerRadius = 14; sysChannelBtn.layer.borderWidth = 1.0; sysChannelBtn.layer.borderColor = [ZXRed colorWithAlphaComponent:0.65].CGColor;
    [sysChannelBtn setTitle:@"OFFICIAL CHANNEL" forState:0];
    [sysChannelBtn setTitleColor:UIColor.whiteColor forState:0];
    sysChannelBtn.titleLabel.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightBlack];
    [sysChannelBtn addTarget:self action:@selector(openTG) forControlEvents:UIControlEventTouchUpInside];
    [cacheCard addSubview:sysChannelBtn];

    UIView *muteRow = [UIView new]; muteRow.translatesAutoresizingMaskIntoConstraints = NO;
    muteRow.backgroundColor = [UIColor colorWithRed:0.12 green:0.018 blue:0.03 alpha:0.90];
    muteRow.layer.cornerRadius = 12; muteRow.layer.borderWidth = 0.8; muteRow.layer.borderColor = [ZXRed colorWithAlphaComponent:0.35].CGColor;
    [cacheCard addSubview:muteRow];

    UILabel *muteLbl = [UILabel new]; muteLbl.translatesAutoresizingMaskIntoConstraints = NO;
    muteLbl.text = @"MUTE ALL SOUNDS";
    muteLbl.font = [UIFont systemFontOfSize:12 weight:UIFontWeightBold];
    muteLbl.textColor = UIColor.whiteColor;
    [muteRow addSubview:muteLbl];

    UISwitch *muteSw = [UISwitch new]; muteSw.translatesAutoresizingMaskIntoConstraints = NO;
    muteSw.onTintColor = ZXRed;
    muteSw.transform = CGAffineTransformMakeScale(0.80, 0.80);
    muteSw.on = [[NSUserDefaults standardUserDefaults] boolForKey:@"jester_sound_muted"];
    [muteSw addTarget:self action:@selector(muteSwitchChanged:) forControlEvents:UIControlEventValueChanged];
    [muteRow addSubview:muteSw];

    // 3. Device, Key & Version Info Card
    UIView *infoCard = [UIView new]; infoCard.translatesAutoresizingMaskIntoConstraints = NO;
    infoCard.backgroundColor = [UIColor colorWithRed:0.08 green:0.015 blue:0.025 alpha:0.95];
    infoCard.layer.cornerRadius = 20;
    infoCard.layer.borderWidth = 1.1; infoCard.layer.borderColor = [ZXRed colorWithAlphaComponent:0.45].CGColor;
    [content addSubview:infoCard];

    NSString *savedKey = [[NSUserDefaults standardUserDefaults] stringForKey:kSavedKey] ?: @"ACTIVE";
    NSString *hwid = ZXGetHWID();
    NSString *hwidShort = [NSString stringWithFormat:@"%@...", [hwid substringToIndex:MIN(12, hwid.length)].uppercaseString];
    NSString *devStr = [NSString stringWithFormat:@"%@ • iOS %@", [UIDevice currentDevice].model, [UIDevice currentDevice].systemVersion];

    NSString *tierDisp = ([[[NSUserDefaults standardUserDefaults] stringForKey:kKeyTier] ?: @"premium" uppercaseString]);
    UIView *r1 = [self createAccountRowWithIcon:@"app.badge" title:@"App Version" rightValue:@"JESTER EXTERNAL v3.0"];
    UIView *r2 = [self createAccountRowWithIcon:@"iphone" title:@"Device & OS" rightValue:devStr];
    UIView *r3 = [self createAccountRowWithIcon:@"cpu" title:@"HWID" rightValue:hwidShort];
    UIView *r4 = [self createAccountRowWithIcon:@"key.fill" title:@"License Key" rightValue:savedKey];
    UIView *r5 = [self createAccountRowWithIcon:@"crown.fill" title:@"License Type" rightValue:tierDisp];
    for (UIView *rv in @[r1, r2, r3, r4, r5]) [infoCard addSubview:rv];

    [NSLayoutConstraint activateConstraints:@[
        [content.topAnchor constraintEqualToAnchor:sv.topAnchor],
        [content.bottomAnchor constraintEqualToAnchor:sv.bottomAnchor],
        [content.leadingAnchor constraintEqualToAnchor:sv.leadingAnchor],
        [content.trailingAnchor constraintEqualToAnchor:sv.trailingAnchor],
        [content.widthAnchor constraintEqualToAnchor:sv.widthAnchor],

        [clockCard.topAnchor constraintEqualToAnchor:content.topAnchor constant:4],
        [clockCard.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [clockCard.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [clockCard.heightAnchor constraintEqualToConstant:104],

        [clockBox.trailingAnchor constraintEqualToAnchor:clockCard.trailingAnchor constant:-12],
        [clockBox.centerYAnchor constraintEqualToAnchor:clockCard.centerYAnchor],
        [clockBox.widthAnchor constraintEqualToConstant:96],
        [clockBox.heightAnchor constraintEqualToConstant:96],

        [tHead.leadingAnchor constraintEqualToAnchor:clockCard.leadingAnchor constant:16],
        [tHead.topAnchor constraintEqualToAnchor:clockCard.topAnchor constant:14],
        [_timerLbl.leadingAnchor constraintEqualToAnchor:tHead.leadingAnchor],
        [_timerLbl.topAnchor constraintEqualToAnchor:tHead.bottomAnchor constant:6],
        [_timerStatusLbl.leadingAnchor constraintEqualToAnchor:tHead.leadingAnchor],
        [_timerStatusLbl.topAnchor constraintEqualToAnchor:_timerLbl.bottomAnchor constant:6],

        [cacheCard.topAnchor constraintEqualToAnchor:clockCard.bottomAnchor constant:12],
        [cacheCard.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [cacheCard.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],

        [cHead.topAnchor constraintEqualToAnchor:cacheCard.topAnchor constant:16],
        [cHead.leadingAnchor constraintEqualToAnchor:cacheCard.leadingAnchor constant:16],

        [_cleanCacheBtn.topAnchor constraintEqualToAnchor:cHead.bottomAnchor constant:12],
        [_cleanCacheBtn.leadingAnchor constraintEqualToAnchor:cacheCard.leadingAnchor constant:14],
        [_cleanCacheBtn.trailingAnchor constraintEqualToAnchor:cacheCard.trailingAnchor constant:-14],
        [_cleanCacheBtn.heightAnchor constraintEqualToConstant:44],
        [_cacheSpin.trailingAnchor constraintEqualToAnchor:_cleanCacheBtn.trailingAnchor constant:-14],
        [_cacheSpin.centerYAnchor constraintEqualToAnchor:_cleanCacheBtn.centerYAnchor],

        [_cacheStatusLbl.topAnchor constraintEqualToAnchor:_cleanCacheBtn.bottomAnchor constant:6],
        [_cacheStatusLbl.leadingAnchor constraintEqualToAnchor:_cleanCacheBtn.leadingAnchor constant:4],

        [selectTypeBtn.topAnchor constraintEqualToAnchor:_cacheStatusLbl.bottomAnchor constant:12],
        [selectTypeBtn.leadingAnchor constraintEqualToAnchor:cacheCard.leadingAnchor constant:14],
        [selectTypeBtn.trailingAnchor constraintEqualToAnchor:cacheCard.trailingAnchor constant:-14],
        [selectTypeBtn.heightAnchor constraintEqualToConstant:44],

        [notifBtn.topAnchor constraintEqualToAnchor:selectTypeBtn.bottomAnchor constant:10],
        [notifBtn.leadingAnchor constraintEqualToAnchor:cacheCard.leadingAnchor constant:14],
        [notifBtn.trailingAnchor constraintEqualToAnchor:cacheCard.trailingAnchor constant:-14],
        [notifBtn.heightAnchor constraintEqualToConstant:44],

        [sysChannelBtn.topAnchor constraintEqualToAnchor:notifBtn.bottomAnchor constant:10],
        [sysChannelBtn.leadingAnchor constraintEqualToAnchor:cacheCard.leadingAnchor constant:14],
        [sysChannelBtn.trailingAnchor constraintEqualToAnchor:cacheCard.trailingAnchor constant:-14],
        [sysChannelBtn.heightAnchor constraintEqualToConstant:44],

        [muteRow.topAnchor constraintEqualToAnchor:sysChannelBtn.bottomAnchor constant:10],
        [muteRow.leadingAnchor constraintEqualToAnchor:cacheCard.leadingAnchor constant:14],
        [muteRow.trailingAnchor constraintEqualToAnchor:cacheCard.trailingAnchor constant:-14],
        [muteRow.heightAnchor constraintEqualToConstant:44],
        [muteRow.bottomAnchor constraintEqualToAnchor:cacheCard.bottomAnchor constant:-16],
        [muteLbl.leadingAnchor constraintEqualToAnchor:muteRow.leadingAnchor constant:14],
        [muteLbl.centerYAnchor constraintEqualToAnchor:muteRow.centerYAnchor],
        [muteSw.trailingAnchor constraintEqualToAnchor:muteRow.trailingAnchor constant:-12],
        [muteSw.centerYAnchor constraintEqualToAnchor:muteRow.centerYAnchor],

        [infoCard.topAnchor constraintEqualToAnchor:cacheCard.bottomAnchor constant:12],
        [infoCard.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [infoCard.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [infoCard.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-12],

        [r1.topAnchor constraintEqualToAnchor:infoCard.topAnchor constant:6],
        [r1.leadingAnchor constraintEqualToAnchor:infoCard.leadingAnchor], [r1.trailingAnchor constraintEqualToAnchor:infoCard.trailingAnchor], [r1.heightAnchor constraintEqualToConstant:42],
        [r2.topAnchor constraintEqualToAnchor:r1.bottomAnchor], [r2.leadingAnchor constraintEqualToAnchor:infoCard.leadingAnchor], [r2.trailingAnchor constraintEqualToAnchor:infoCard.trailingAnchor], [r2.heightAnchor constraintEqualToConstant:42],
        [r3.topAnchor constraintEqualToAnchor:r2.bottomAnchor], [r3.leadingAnchor constraintEqualToAnchor:infoCard.leadingAnchor], [r3.trailingAnchor constraintEqualToAnchor:infoCard.trailingAnchor], [r3.heightAnchor constraintEqualToConstant:42],
        [r4.topAnchor constraintEqualToAnchor:r3.bottomAnchor], [r4.leadingAnchor constraintEqualToAnchor:infoCard.leadingAnchor], [r4.trailingAnchor constraintEqualToAnchor:infoCard.trailingAnchor], [r4.heightAnchor constraintEqualToConstant:42],
        [r5.topAnchor constraintEqualToAnchor:r4.bottomAnchor], [r5.leadingAnchor constraintEqualToAnchor:infoCard.leadingAnchor], [r5.trailingAnchor constraintEqualToAnchor:infoCard.trailingAnchor], [r5.heightAnchor constraintEqualToConstant:42],
        [r5.bottomAnchor constraintEqualToAnchor:infoCard.bottomAnchor constant:-6],
    ]];

    [self updateLiveClock];
    _clockTimer = [NSTimer scheduledTimerWithTimeInterval:1.0 target:self selector:@selector(updateLiveClock) userInfo:nil repeats:YES];
    return sv;
}

-(void)updateLiveClock {
    NSDate *now = [NSDate date];
    NSCalendar *cal = [NSCalendar currentCalendar];
    NSDateComponents *dc = [cal components:(NSCalendarUnitHour|NSCalendarUnitMinute|NSCalendarUnitSecond) fromDate:now];
    CGFloat secA = (dc.second / 60.0) * 2.0 * M_PI;
    CGFloat minA = ((dc.minute + dc.second / 60.0) / 60.0) * 2.0 * M_PI;
    CGFloat hrA  = (((dc.hour % 12) + dc.minute / 60.0) / 12.0) * 2.0 * M_PI;
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    _secHand.transform = CATransform3DMakeRotation(secA, 0, 0, 1);
    _minHand.transform = CATransform3DMakeRotation(minA, 0, 0, 1);
    _hrHand.transform  = CATransform3DMakeRotation(hrA, 0, 0, 1);
    [CATransaction commit];

    NSString *expRaw = [[NSUserDefaults standardUserDefaults] stringForKey:kKeyExpiresAt] ?: @"";
    if (!expRaw.length || [expRaw.uppercaseString containsString:@"PERM"] || [expRaw.uppercaseString containsString:@"LIFE"]) {
        _timerLbl.text = @"LIFETIME";
        _timerStatusLbl.text = @"● UNLIMITED ACCESS";
        _timerStatusLbl.textColor = ZXGreen;
        return;
    }
    NSDate *expDate = nil;
    if ([expRaw doubleValue] > 1000000000) {
        expDate = [NSDate dateWithTimeIntervalSince1970:[expRaw doubleValue]];
    } else {
        NSArray *fmts = @[@"yyyy-MM-dd'T'HH:mm:ss", @"yyyy-MM-dd HH:mm:ss", @"yyyy-MM-dd"];
        NSDateFormatter *df = [NSDateFormatter new];
        df.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
        for (NSString *f in fmts) {
            df.dateFormat = f;
            expDate = [df dateFromString:[expRaw substringToIndex:MIN(expRaw.length, f.length)]];
            if (expDate) break;
        }
    }
    if (!expDate) {
        _timerLbl.text = expRaw;
        _timerStatusLbl.text = @"● ACTIVE";
        _timerStatusLbl.textColor = ZXGreen;
        return;
    }
    NSTimeInterval rem = [expDate timeIntervalSinceDate:now];
    if (rem <= 0) {
        _timerLbl.text = @"00:00:00";
        _timerStatusLbl.text = @"● EXPIRED";
        _timerStatusLbl.textColor = ZXRed;
    } else {
        NSInteger d = (NSInteger)(rem / 86400);
        NSInteger h = ((NSInteger)rem % 86400) / 3600;
        NSInteger m = ((NSInteger)rem % 3600) / 60;
        NSInteger s = (NSInteger)rem % 60;
        _timerLbl.text = (d > 0) ? [NSString stringWithFormat:@"%ldd %02ld:%02ld:%02ld", (long)d, (long)h, (long)m, (long)s]
                                 : [NSString stringWithFormat:@"%02ld:%02ld:%02ld", (long)h, (long)m, (long)s];
        _timerStatusLbl.text = @"● LIVE COUNTDOWN";
        _timerStatusLbl.textColor = ZXGreen;
    }
}

static void ZXShowTopBannerNotification(NSString *title, NSString *body) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindow *win = nil;
        for (UIWindowScene *sc in [UIApplication sharedApplication].connectedScenes) {
            if (sc.activationState == UISceneActivationStateForegroundActive && [sc isKindOfClass:UIWindowScene.class]) {
                for (UIWindow *w in sc.windows) { if (w.isKeyWindow) { win = w; break; } }
                if (!win) win = sc.windows.firstObject;
            }
        }
        if (!win) win = [UIApplication sharedApplication].keyWindow;
        if (!win) return;
        CGFloat topInset = win.safeAreaInsets.top > 10 ? win.safeAreaInsets.top + 4 : 18;
        CGFloat w = win.bounds.size.width - 24;
        UIView *banner = [[UIView alloc] initWithFrame:CGRectMake(12, -110, w, 74)];
        banner.backgroundColor = [UIColor colorWithRed:0.08 green:0.02 blue:0.03 alpha:0.96];
        banner.layer.cornerRadius = 18;
        banner.layer.borderWidth = 1.0;
        banner.layer.borderColor = [UIColor colorWithRed:0.92 green:0.12 blue:0.22 alpha:0.75].CGColor;
        banner.layer.shadowColor = UIColor.blackColor.CGColor;
        banner.layer.shadowOpacity = 0.55;
        banner.layer.shadowRadius = 14;
        banner.layer.shadowOffset = CGSizeMake(0, 6);

        UIImageView *ico = [[UIImageView alloc] initWithFrame:CGRectMake(12, 15, 44, 44)];
        ico.image = [UIImage imageNamed:@"app_logo"] ?: [UIImage imageNamed:@"AppIcon60x60"];
        ico.contentMode = UIViewContentModeScaleAspectFill;
        ico.layer.cornerRadius = 11;
        ico.layer.masksToBounds = YES;
        [banner addSubview:ico];

        UILabel *tL = [[UILabel alloc] initWithFrame:CGRectMake(66, 13, w - 122, 20)];
        tL.text = title.length ? title : @"JESTER EXTERNAL";
        tL.font = [UIFont systemFontOfSize:14 weight:UIFontWeightBold];
        tL.textColor = UIColor.whiteColor;
        [banner addSubview:tL];

        UILabel *nowL = [[UILabel alloc] initWithFrame:CGRectMake(w - 52, 14, 40, 16)];
        nowL.text = @"now";
        nowL.font = [UIFont systemFontOfSize:11 weight:UIFontWeightMedium];
        nowL.textColor = [UIColor colorWithWhite:0.65 alpha:1.0];
        nowL.textAlignment = NSTextAlignmentRight;
        [banner addSubview:nowL];

        UILabel *bL = [[UILabel alloc] initWithFrame:CGRectMake(66, 33, w - 78, 30)];
        bL.text = body;
        bL.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightRegular];
        bL.textColor = [UIColor colorWithWhite:0.88 alpha:1.0];
        bL.numberOfLines = 2;
        [banner addSubview:bL];

        [win addSubview:banner];
        [UIView animateWithDuration:0.42 delay:0 usingSpringWithDamping:0.78 initialSpringVelocity:0.6 options:0 animations:^{
            banner.frame = CGRectMake(12, topInset, w, 74);
        } completion:^(BOOL f) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                [UIView animateWithDuration:0.28 animations:^{
                    banner.frame = CGRectMake(12, -110, w, 74);
                    banner.alpha = 0;
                } completion:^(BOOL d){ [banner removeFromSuperview]; }];
            });
        }];
    });
}

static BOOL ZXShownChannelGate = NO;
-(void)processNotificationsAndNotice:(ZXConfig*)c {
    if (c.channelGateEnabled && !ZXShownChannelGate && ![self.view viewWithTag:9899]) {
        ZXShownChannelGate = YES;
        dispatch_async(dispatch_get_main_queue(), ^{ [self showJoinChannelGateModal]; });
    }
    if (c.deviceBanned) {
        UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"DEVICE BANNED"
            message:@"This device has been permanently banned by Admin." preferredStyle:UIAlertControllerStyleAlert];
        [self presentViewController:ac animated:YES completion:nil];
        return;
    }
    NSString *ackNotice = [[NSUserDefaults standardUserDefaults] stringForKey:@"jester_ack_notice"] ?: @"";
    if (c.notice.length > 0 && ![ackNotice isEqualToString:c.notice] && !objc_getAssociatedObject(self, "JesterNoticeShown")) {
        objc_setAssociatedObject(self, "JesterNoticeShown", c.notice, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        [self showNoticeModalWithTitle:@"NOTICE" body:c.notice];
    }
    if (c.notifications.count > 0) {
        UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
        void (^scheduleBlock)(BOOL) = ^(BOOL canSystemBanner) {
            NSMutableArray *seen = [[[NSUserDefaults standardUserDefaults] arrayForKey:@"jester_seen_notifs"] mutableCopy] ?: [NSMutableArray array];
            BOOL hasCaf = [[NSBundle mainBundle] pathForResource:@"jester_notif" ofType:@"caf"].length > 0;
            NSMutableArray *toSave = [seen mutableCopy];
            for (NSDictionary *n in c.notifications) {
                NSString *nid = [NSString stringWithFormat:@"%@", n[@"id"] ?: @""];
                if (!nid.length || [seen containsObject:nid]) continue;
                [toSave addObject:nid];
                NSString *tStr = [n[@"title"] isKindOfClass:NSString.class] ? n[@"title"] : @"JESTER EXTERNAL";
                NSString *bStr = [n[@"body"] isKindOfClass:NSString.class] ? n[@"body"] : @"";
                if (canSystemBanner) {
                    UNMutableNotificationContent *content = [UNMutableNotificationContent new];
                    content.title = tStr;
                    content.body = bStr;
                    content.sound = hasCaf ? [UNNotificationSound soundNamed:@"jester_notif.caf"] : [UNNotificationSound defaultSound];
                    UNTimeIntervalNotificationTrigger *trig = [UNTimeIntervalNotificationTrigger triggerWithTimeInterval:0.5 repeats:NO];
                    UNNotificationRequest *req = [UNNotificationRequest requestWithIdentifier:[@"jester_" stringByAppendingString:nid] content:content trigger:trig];
                    [center addNotificationRequest:req withCompletionHandler:^(NSError * _Nullable err) {
                        if (!err) {
                            dispatch_async(dispatch_get_main_queue(), ^{
                                if ([UIApplication sharedApplication].applicationState == UIApplicationStateActive) {
                                    ZXPlay(@"jester_notif");
                                }
                            });
                        }
                    }];
                } else {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        ZXPlay(@"jester_notif");
                    });
                }
            }
            if (toSave.count > 50) [toSave removeObjectsInRange:NSMakeRange(0, toSave.count - 50)];
            [[NSUserDefaults standardUserDefaults] setObject:toSave forKey:@"jester_seen_notifs"];
            [[NSUserDefaults standardUserDefaults] synchronize];
        };
        [center getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings * _Nonnull settings) {
            if (settings.authorizationStatus == UNAuthorizationStatusNotDetermined) {
                [center requestAuthorizationWithOptions:(UNAuthorizationOptionAlert|UNAuthorizationOptionSound|UNAuthorizationOptionBadge) completionHandler:^(BOOL granted, NSError * _Nullable error) {
                    scheduleBlock(granted);
                }];
            } else {
                BOOL ok = (settings.authorizationStatus == UNAuthorizationStatusAuthorized || settings.authorizationStatus == UNAuthorizationStatusProvisional);
                scheduleBlock(ok);
            }
        }];
    }
}
-(void)showJoinChannelGateModal {
    UIView *bg = [[UIView alloc] initWithFrame:self.view.bounds];
    bg.backgroundColor = [UIColor colorWithWhite:0 alpha:0.82]; bg.alpha = 0; bg.tag = 9899;
    UIView *card = [UIView new]; card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [UIColor colorWithRed:0.08 green:0.015 blue:0.025 alpha:0.98];
    card.layer.cornerRadius = 22; card.layer.borderWidth = 1.4; card.layer.borderColor = ZXRed.CGColor;
    card.layer.shadowColor = ZXRed.CGColor; card.layer.shadowRadius = 22; card.layer.shadowOpacity = 0.55; card.layer.shadowOffset = CGSizeZero;
    [bg addSubview:card];

    UILabel *tLbl = [UILabel new]; tLbl.translatesAutoresizingMaskIntoConstraints = NO;
    tLbl.text = @"JOIN OFFICIAL CHANNEL"; tLbl.font = [UIFont systemFontOfSize:17 weight:UIFontWeightBlack];
    tLbl.textColor = UIColor.whiteColor; tLbl.textAlignment = NSTextAlignmentCenter;
    [card addSubview:tLbl];

    UILabel *mLbl = [UILabel new]; mLbl.translatesAutoresizingMaskIntoConstraints = NO;
    mLbl.text = @"Join our official WhatsApp Channel for updates, configs & support.";
    mLbl.font = [UIFont systemFontOfSize:13 weight:UIFontWeightMedium];
    mLbl.textColor = [UIColor colorWithWhite:0.86 alpha:1.0]; mLbl.textAlignment = NSTextAlignmentCenter; mLbl.numberOfLines = 0;
    [card addSubview:mLbl];

    UIButton *joinBtn = [UIButton buttonWithType:UIButtonTypeSystem]; joinBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [joinBtn setTitle:@"JOIN CHANNEL" forState:0];
    [joinBtn setTitleColor:UIColor.whiteColor forState:0];
    joinBtn.titleLabel.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightBlack];
    joinBtn.backgroundColor = ZXRed; joinBtn.layer.cornerRadius = 14;
    [joinBtn addTarget:self action:@selector(openHardcodedChannelAction) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:joinBtn];

    [self.view addSubview:bg];
    [NSLayoutConstraint activateConstraints:@[
        [card.centerXAnchor constraintEqualToAnchor:bg.centerXAnchor],
        [card.centerYAnchor constraintEqualToAnchor:bg.centerYAnchor],
        [card.widthAnchor constraintEqualToConstant:315],
        [tLbl.topAnchor constraintEqualToAnchor:card.topAnchor constant:22],
        [tLbl.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [tLbl.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [mLbl.topAnchor constraintEqualToAnchor:tLbl.bottomAnchor constant:12],
        [mLbl.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:18],
        [mLbl.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-18],
        [joinBtn.topAnchor constraintEqualToAnchor:mLbl.bottomAnchor constant:18],
        [joinBtn.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [joinBtn.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [joinBtn.heightAnchor constraintEqualToConstant:46],
        [joinBtn.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-20],
    ]];
    [UIView animateWithDuration:0.25 animations:^{ bg.alpha = 1.0; }];
}
-(void)openHardcodedChannelAction {
    NSURL *u = [NSURL URLWithString:@"https://whatsapp.com/channel/0029VbEuKwcBKfi9exf7ow3T"];
    if (u) {
        [[UIApplication sharedApplication] openURL:u options:@{} completionHandler:^(BOOL ok) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [self closeJoinChannelGateModal];
            });
        }];
    }
}
-(void)closeJoinChannelGateModal {
    UIView *bg = [self.view viewWithTag:9899];
    if (bg) [UIView animateWithDuration:0.2 animations:^{ bg.alpha = 0; } completion:^(BOOL f){ [bg removeFromSuperview]; }];
}
-(void)showNoticeModalWithTitle:(NSString*)title body:(NSString*)body {
    UIView *bg = [[UIView alloc] initWithFrame:self.view.bounds];
    bg.backgroundColor = [UIColor colorWithWhite:0 alpha:0.78]; bg.alpha = 0; bg.tag = 9888;
    UIView *card = [UIView new]; card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [UIColor colorWithRed:0.08 green:0.015 blue:0.025 alpha:0.98];
    card.layer.cornerRadius = 22; card.layer.borderWidth = 1.4; card.layer.borderColor = ZXRed.CGColor;
    [bg addSubview:card];
    UILabel *tLbl = [UILabel new]; tLbl.translatesAutoresizingMaskIntoConstraints = NO;
    tLbl.text = title; tLbl.font = [UIFont systemFontOfSize:17 weight:UIFontWeightBlack];
    tLbl.textColor = UIColor.whiteColor; tLbl.textAlignment = NSTextAlignmentCenter; [card addSubview:tLbl];
    UITextView *tv = [UITextView new]; tv.translatesAutoresizingMaskIntoConstraints = NO;
    tv.backgroundColor = [UIColor colorWithRed:0.04 green:0.008 blue:0.015 alpha:0.9];
    tv.layer.cornerRadius = 14; tv.textColor = [UIColor colorWithWhite:0.94 alpha:1.0];
    tv.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightMedium];
    tv.text = body; tv.editable = NO; tv.textContainerInset = UIEdgeInsetsMake(12, 12, 12, 12); [card addSubview:tv];
    UIButton *okBtn = [UIButton buttonWithType:UIButtonTypeSystem]; okBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [okBtn setTitle:@"GOT IT" forState:0]; [okBtn setTitleColor:UIColor.whiteColor forState:0];
    okBtn.titleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightBlack];
    okBtn.backgroundColor = ZXRed; okBtn.layer.cornerRadius = 14;
    [okBtn addTarget:self action:@selector(closeNoticeModal) forControlEvents:UIControlEventTouchUpInside]; [card addSubview:okBtn];
    [self.view addSubview:bg];
    [NSLayoutConstraint activateConstraints:@[
        [card.centerXAnchor constraintEqualToAnchor:bg.centerXAnchor], [card.centerYAnchor constraintEqualToAnchor:bg.centerYAnchor], [card.widthAnchor constraintEqualToConstant:315],
        [tLbl.topAnchor constraintEqualToAnchor:card.topAnchor constant:20], [tLbl.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16], [tLbl.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [tv.topAnchor constraintEqualToAnchor:tLbl.bottomAnchor constant:14], [tv.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16], [tv.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16], [tv.heightAnchor constraintEqualToConstant:190],
        [okBtn.topAnchor constraintEqualToAnchor:tv.bottomAnchor constant:16], [okBtn.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16], [okBtn.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16], [okBtn.heightAnchor constraintEqualToConstant:44], [okBtn.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-18],
    ]];
    [UIView animateWithDuration:0.25 animations:^{ bg.alpha = 1.0; }];
}
-(void)closeNoticeModal {
    id shown = objc_getAssociatedObject(self, "JesterNoticeShown");
    if ([shown isKindOfClass:NSString.class] && [shown length] > 0) {
        [[NSUserDefaults standardUserDefaults] setObject:shown forKey:@"jester_ack_notice"];
        [[NSUserDefaults standardUserDefaults] synchronize];
    }
    UIView *bg = [self.view viewWithTag:9888];
    if (bg) [UIView animateWithDuration:0.2 animations:^{ bg.alpha = 0; } completion:^(BOOL f){ [bg removeFromSuperview]; }];
}
-(void)clearAllNotificationsTap {
    NSMutableArray *cleared = [[[NSUserDefaults standardUserDefaults] arrayForKey:@"jester_cleared_notifs"] mutableCopy] ?: [NSMutableArray array];
    for (NSDictionary *n in _cfg.notifications) {
        NSString *nid = [NSString stringWithFormat:@"%@", n[@"id"] ?: @""];
        if (nid.length && ![cleared containsObject:nid]) [cleared addObject:nid];
    }
    [[NSUserDefaults standardUserDefaults] setObject:cleared forKey:@"jester_cleared_notifs"];
    [[NSUserDefaults standardUserDefaults] synchronize];
    [[UNUserNotificationCenter currentNotificationCenter] removeAllDeliveredNotifications];
    [[UNUserNotificationCenter currentNotificationCenter] removeAllPendingNotificationRequests];
    [self closeNoticeModal];
}
-(void)openNotificationsModal {
    NSArray *cleared = [[NSUserDefaults standardUserDefaults] arrayForKey:@"jester_cleared_notifs"] ?: @[];
    NSMutableString *txt = [NSMutableString string];
    if (_cfg.notice.length > 0) [txt appendFormat:@"STARTUP NOTICE:\n%@\n\n", _cfg.notice];
    NSInteger shownCnt = 0;
    for (NSDictionary *n in _cfg.notifications) {
        NSString *nid = [NSString stringWithFormat:@"%@", n[@"id"] ?: @""];
        if (nid.length && [cleared containsObject:nid]) continue;
        [txt appendFormat:@"• %@ (%@)\n%@\n\n", n[@"title"] ?: @"JESTER", n[@"time"] ?: @"", n[@"body"] ?: @""];
        shownCnt++;
    }
    if (shownCnt == 0) {
        [txt appendString:@"No notifications yet."];
    }
    [self showNoticeModalWithTitle:@"NOTIFICATIONS" body:txt];
    UIView *bg = [self.view viewWithTag:9888];
    UIView *card = bg.subviews.firstObject;
    if (card && shownCnt > 0) {
        UIButton *clr = [UIButton buttonWithType:UIButtonTypeSystem];
        clr.translatesAutoresizingMaskIntoConstraints = NO;
        [clr setTitle:@"CLEAR" forState:0];
        [clr setTitleColor:[UIColor colorWithRed:1 green:0.45 blue:0.5 alpha:1] forState:0];
        clr.titleLabel.font = [UIFont systemFontOfSize:11 weight:UIFontWeightBlack];
        [clr addTarget:self action:@selector(clearAllNotificationsTap) forControlEvents:UIControlEventTouchUpInside];
        [card addSubview:clr];
        [NSLayoutConstraint activateConstraints:@[
            [clr.topAnchor constraintEqualToAnchor:card.topAnchor constant:16],
            [clr.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-14],
        ]];
    }
}
-(void)muteSwitchChanged:(UISwitch*)sw {
    [[NSUserDefaults standardUserDefaults] setBool:sw.isOn forKey:@"jester_sound_muted"];
    [[NSUserDefaults standardUserDefaults] synchronize];
}
-(void)cleanGameCacheTap:(UIButton*)btn {
    BOOL isMax = [self.selectedGameMode isEqualToString:@"FFMAX"];
    NSString *mode = isMax ? @"FFMAX" : @"FFTH";
    NSString *rel = isMax ? @"com.dts.freefiremax/Documents/contentcache" : @"com.dts.freefireth/Documents/contentcache";
    btn.enabled = NO;
    [_cacheSpin startAnimating];
    _cacheStatusLbl.text = @"Cleaning cache...";
    _cacheStatusLbl.textColor = UIColor.systemYellowColor;

    __weak typeof(self) ws = self;
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        __strong typeof(ws) sv = ws; if (!sv) return;
        NSString *cachePath = [sv targetPathForSubPath:rel gameMode:mode];
        if (!cachePath.length && ZXScanInProgress) {
            for (int i = 0; i < 20 && ZXScanInProgress; i++) {
                [NSThread sleepForTimeInterval:0.5];
                cachePath = [sv targetPathForSubPath:rel gameMode:mode];
                if (cachePath.length > 0) break;
            }
        }
        BOOL ok = NO;
        if (cachePath.length > 0) {
            if (FFWorseQuerySupported()) {
                FFWorseQueryGrantPath([cachePath stringByDeletingLastPathComponent], NO);
                FFWorseQueryGrantPath(cachePath, NO);
                ok = wq_delete(cachePath, nil);
            }
            if (!ok) {
                ok = [NSFileManager.defaultManager removeItemAtPath:cachePath error:nil];
            }
            if (![NSFileManager.defaultManager fileExistsAtPath:cachePath]) ok = YES;
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            btn.enabled = YES;
            [sv->_cacheSpin stopAnimating];
            if (ok) {
                sv->_cacheStatusLbl.text = @"Cache Cleaned!";
                sv->_cacheStatusLbl.textColor = ZXGreen;
                [sv showPopup:@"CACHE CLEANED"];
            } else {
                sv->_cacheStatusLbl.text = sv.lastTargetError.length ? sv.lastTargetError : @"Game not installed";
                sv->_cacheStatusLbl.textColor = ZXRed;
            }
        });
    });
}
@end

// ── ZXMaintenanceVC ────────────────────────────────────────────────
@interface ZXMaintenanceVC : UIViewController
@property (nonatomic, copy) NSString *message;
@property (nonatomic, copy) NSString *channelUrl;
@property (nonatomic, copy) void(^onRetrySuccess)(void);
@end

@implementation ZXMaintenanceVC {
    UIActivityIndicatorView *_sp;
    UILabel *_statusMsg;
}
-(UIStatusBarStyle)preferredStatusBarStyle { return UIStatusBarStyleLightContent; }
-(void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor blackColor];
    ZXAddModernBackground(self.view);
    dispatch_async(dispatch_get_main_queue(), ^{
        ZXAddFallingParticles(self.view);
    });
    
    // Top Wrench Emoji 🔧
    UILabel *iconLbl = [UILabel new];
    iconLbl.translatesAutoresizingMaskIntoConstraints = NO;
    iconLbl.text = @"🔧";
    iconLbl.font = [UIFont systemFontOfSize:46];
    iconLbl.textAlignment = NSTextAlignmentCenter;
    [self.view addSubview:iconLbl];
    
    // Title MAINTENANCE MODE
    UILabel *titleLbl = [UILabel new];
    titleLbl.translatesAutoresizingMaskIntoConstraints = NO;
    titleLbl.text = @"MAINTENANCE MODE";
    titleLbl.font = [UIFont systemFontOfSize:18 weight:UIFontWeightBlack];
    titleLbl.textColor = [UIColor colorWithRed:0.95 green:0.10 blue:0.25 alpha:1.0];
    titleLbl.textAlignment = NSTextAlignmentCenter;
    titleLbl.layer.shadowColor = ZXRed.CGColor;
    titleLbl.layer.shadowRadius = 8;
    titleLbl.layer.shadowOpacity = 0.8;
    titleLbl.layer.shadowOffset = CGSizeZero;
    [self.view addSubview:titleLbl];
    
    // Glass Card Message Box (Photo 2 design)
    UIView *card = ZXGlassView(16);
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [UIColor colorWithRed:0.08 green:0.02 blue:0.03 alpha:0.85];
    card.layer.borderColor = [UIColor colorWithRed:0.95 green:0.1 blue:0.25 alpha:0.45].CGColor;
    card.layer.borderWidth = 1.0;
    [self.view addSubview:card];
    
    _statusMsg = [UILabel new];
    _statusMsg.translatesAutoresizingMaskIntoConstraints = NO;
    _statusMsg.text = self.message.length ? self.message : @"ipa is on maintenance wait for fix";
    _statusMsg.font = [UIFont systemFontOfSize:14 weight:UIFontWeightMedium];
    _statusMsg.textColor = [UIColor colorWithWhite:0.9 alpha:1.0];
    _statusMsg.textAlignment = NSTextAlignmentCenter;
    _statusMsg.numberOfLines = 4;
    [card addSubview:_statusMsg];
    
    // Button 1: 🔄 Retry (Red Glass Button)
    UIButton *retryBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    retryBtn.translatesAutoresizingMaskIntoConstraints = NO;
    retryBtn.backgroundColor = [UIColor colorWithRed:0.35 green:0.04 blue:0.1 alpha:0.85];
    retryBtn.layer.cornerRadius = 18;
    retryBtn.layer.borderColor = [UIColor colorWithRed:0.95 green:0.15 blue:0.3 alpha:0.7].CGColor;
    retryBtn.layer.borderWidth = 1.2;
    [retryBtn setTitle:@"Retry" forState:UIControlStateNormal];
    [retryBtn setTitleColor:[UIColor colorWithRed:1.0 green:0.4 blue:0.55 alpha:1.0] forState:UIControlStateNormal];
    retryBtn.titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightBold];
    [retryBtn addTarget:self action:@selector(retryTap) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:retryBtn];
    
    // Button 2: Official Channel (Green Glass Button)
    UIButton *chanBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    chanBtn.translatesAutoresizingMaskIntoConstraints = NO;
    chanBtn.backgroundColor = [UIColor colorWithRed:0.03 green:0.18 blue:0.06 alpha:0.85];
    chanBtn.layer.cornerRadius = 18;
    chanBtn.layer.borderColor = [UIColor colorWithRed:0.2 green:0.85 blue:0.4 alpha:0.7].CGColor;
    chanBtn.layer.borderWidth = 1.2;
    [chanBtn setTitle:@"Official Channel" forState:UIControlStateNormal];
    [chanBtn setTitleColor:[UIColor colorWithRed:0.3 green:0.95 blue:0.5 alpha:1.0] forState:UIControlStateNormal];
    chanBtn.titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightBold];
    [chanBtn addTarget:self action:@selector(channelTap) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:chanBtn];
    
    _sp = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    _sp.translatesAutoresizingMaskIntoConstraints = NO;
    _sp.color = ZXRed;
    _sp.hidesWhenStopped = YES;
    [self.view addSubview:_sp];
    
    // Footer label ZEX EXTERNAL
    UILabel *foot = [UILabel new];
    foot.translatesAutoresizingMaskIntoConstraints = NO;
    foot.text = @"JESTER EXTERNAL";
    foot.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightBold];
    foot.textColor = [UIColor colorWithWhite:1.0 alpha:0.25];
    foot.textAlignment = NSTextAlignmentCenter;
    [self.view addSubview:foot];
    
    [NSLayoutConstraint activateConstraints:@[
        [iconLbl.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor constant:-140],
        [iconLbl.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        
        [titleLbl.topAnchor constraintEqualToAnchor:iconLbl.bottomAnchor constant:12],
        [titleLbl.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        
        [card.topAnchor constraintEqualToAnchor:titleLbl.bottomAnchor constant:22],
        [card.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:24],
        [card.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-24],
        
        [_statusMsg.topAnchor constraintEqualToAnchor:card.topAnchor constant:18],
        [_statusMsg.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-18],
        [_statusMsg.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [_statusMsg.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        
        [retryBtn.topAnchor constraintEqualToAnchor:card.bottomAnchor constant:24],
        [retryBtn.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:24],
        [retryBtn.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-24],
        [retryBtn.heightAnchor constraintEqualToConstant:54],
        
        [chanBtn.topAnchor constraintEqualToAnchor:retryBtn.bottomAnchor constant:14],
        [chanBtn.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:24],
        [chanBtn.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-24],
        [chanBtn.heightAnchor constraintEqualToConstant:54],
        
        [_sp.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [_sp.topAnchor constraintEqualToAnchor:chanBtn.bottomAnchor constant:12],
        
        [foot.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor constant:-16],
        [foot.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
    ]];
}

-(void)retryTap {
    [_sp startAnimating];
    [ZXConfig fetch:^(ZXConfig *c, NSError *e) {
        [self->_sp stopAnimating];
        if (c && !c.maintenance) {
            if (self.onRetrySuccess) self.onRetrySuccess();
        } else {
            if (c.maintMsg.length) self->_statusMsg.text = c.maintMsg;
            CAKeyframeAnimation *shake = [CAKeyframeAnimation animationWithKeyPath:@"position.x"];
            shake.values = @[@(0), @(-10), @(10), @(-6), @(6), @(0)];
            shake.duration = 0.4;
            shake.additive = YES;
            [self.view.layer addAnimation:shake forKey:@"maint_shake"];
        }
    }];
}

-(void)channelTap {
    NSString *urlStr = @"https://whatsapp.com/channel/0029VbEuKwcBKfi9exf7ow3T";
    NSURL *url = [NSURL URLWithString:urlStr];
    if (url) {
        [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:nil];
    }
}
@end

// ── ZXFilesGateVC (Files Access + ESign/GBox/Filza/3105/WQFiles Scan Gate) ─
static NSDictionary *ZXReadIpaInfoPlist(NSURL *ipaURL) {
    NSFileHandle *fh = [NSFileHandle fileHandleForReadingFromURL:ipaURL error:nil];
    if (!fh) return nil;
    @try {
        unsigned long long fileSize = [fh seekToEndOfFile];
        if (fileSize < 22) return nil;
        NSUInteger tailLen = (NSUInteger)MIN(fileSize, (unsigned long long)65557);
        [fh seekToFileOffset:(fileSize - tailLen)];
        NSData *tail = [fh readDataOfLength:tailLen];
        if (tail.length < 22) return nil;
        const uint8_t *tb = (const uint8_t *)tail.bytes;
        NSInteger eocdIdx = -1;
        for (NSInteger i = (NSInteger)tail.length - 22; i >= 0; i--) {
            if (tb[i] == 0x50 && tb[i+1] == 0x4b && tb[i+2] == 0x05 && tb[i+3] == 0x06) {
                eocdIdx = i;
                break;
            }
        }
        if (eocdIdx < 0) return nil;
        uint32_t cdSize = tb[eocdIdx + 12] | (tb[eocdIdx + 13] << 8) | (tb[eocdIdx + 14] << 16) | (tb[eocdIdx + 15] << 24);
        uint32_t cdOffset = tb[eocdIdx + 16] | (tb[eocdIdx + 17] << 8) | (tb[eocdIdx + 18] << 16) | (tb[eocdIdx + 19] << 24);
        if ((unsigned long long)cdOffset + cdSize > fileSize || cdSize > 16 * 1024 * 1024) return nil;

        [fh seekToFileOffset:cdOffset];
        NSData *cd = [fh readDataOfLength:cdSize];
        if (cd.length < 46) return nil;
        const uint8_t *cb = (const uint8_t *)cd.bytes;
        NSUInteger pos = 0;
        while (pos + 46 <= cd.length) {
            if (cb[pos] != 0x50 || cb[pos+1] != 0x4b || cb[pos+2] != 0x01 || cb[pos+3] != 0x02) break;
            uint16_t compMethod = cb[pos + 10] | (cb[pos + 11] << 8);
            uint32_t compSize = cb[pos + 20] | (cb[pos + 21] << 8) | (cb[pos + 22] << 16) | (cb[pos + 23] << 24);
            uint32_t uncompSize = cb[pos + 24] | (cb[pos + 25] << 8) | (cb[pos + 26] << 16) | (cb[pos + 27] << 24);
            uint16_t nameLen = cb[pos + 28] | (cb[pos + 29] << 8);
            uint16_t extraLen = cb[pos + 30] | (cb[pos + 31] << 8);
            uint16_t commentLen = cb[pos + 32] | (cb[pos + 33] << 8);
            uint32_t locOff = cb[pos + 42] | (cb[pos + 43] << 8) | (cb[pos + 44] << 16) | (cb[pos + 45] << 24);
            if (pos + 46 + nameLen > cd.length) break;
            NSString *entryName = [[NSString alloc] initWithBytes:&cb[pos + 46] length:nameLen encoding:NSUTF8StringEncoding];
            pos += 46 + nameLen + extraLen + commentLen;
            if (!entryName.length) continue;

            NSArray<NSString *> *parts = entryName.pathComponents;
            if (parts.count == 3 &&
                [parts[0].lowercaseString isEqualToString:@"payload"] &&
                [parts[1].lowercaseString hasSuffix:@".app"] &&
                [parts[2].lowercaseString isEqualToString:@"info.plist"] &&
                compSize > 0 && compSize < 2 * 1024 * 1024 && uncompSize < 4 * 1024 * 1024) {
                if ((unsigned long long)locOff + 30 > fileSize) continue;
                [fh seekToFileOffset:locOff];
                NSData *lh = [fh readDataOfLength:30];
                if (lh.length < 30) continue;
                const uint8_t *lb = (const uint8_t *)lh.bytes;
                if (lb[0] != 0x50 || lb[1] != 0x4b || lb[2] != 0x03 || lb[3] != 0x04) continue;
                uint16_t lNameLen = lb[26] | (lb[27] << 8);
                uint16_t lExtraLen = lb[28] | (lb[29] << 8);
                unsigned long long dataOff = (unsigned long long)locOff + 30 + lNameLen + lExtraLen;
                if (dataOff + compSize > fileSize) continue;
                [fh seekToFileOffset:dataOff];
                NSData *compData = [fh readDataOfLength:compSize];
                if (compData.length != compSize) continue;
                NSData *plistData = nil;
                if (compMethod == 0) {
                    plistData = compData;
                } else if (compMethod == 8) {
                    NSMutableData *decomp = [NSMutableData dataWithLength:uncompSize];
                    z_stream strm;
                    memset(&strm, 0, sizeof(strm));
                    strm.next_in = (Bytef *)compData.bytes;
                    strm.avail_in = (uInt)compData.length;
                    strm.next_out = (Bytef *)decomp.mutableBytes;
                    strm.avail_out = (uInt)uncompSize;
                    if (inflateInit2(&strm, -MAX_WBITS) == Z_OK) {
                        int ret = inflate(&strm, Z_FINISH);
                        inflateEnd(&strm);
                        if (ret == Z_STREAM_END || ret == Z_OK) plistData = decomp;
                    }
                }
                if (plistData.length > 0) {
                    id obj = [NSPropertyListSerialization propertyListWithData:plistData options:NSPropertyListImmutable format:NULL error:nil];
                    if ([obj isKindOfClass:NSDictionary.class]) return (NSDictionary *)obj;
                }
            }
        }
    } @catch (NSException *e) {
    } @finally {
        [fh closeFile];
    }
    return nil;
}

@interface ZXFilesGateVC : UIViewController <UIDocumentPickerDelegate>
@property (nonatomic, copy) void (^onVerified)(void);
@end

@implementation ZXFilesGateVC {
    UIView *_card;
    UILabel *_titleLbl;
    UILabel *_subLbl;
    UITextView *_listView;
    UIButton *_mainBtn;
    UIButton *_changeBtn;
    BOOL _hasScannedOnce;
    BOOL _askedAllowPopup;
}

-(UIStatusBarStyle)preferredStatusBarStyle { return UIStatusBarStyleLightContent; }

-(void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithRed:0.04 green:0.01 blue:0.02 alpha:1.0];
    ZXAddModernBackground(self.view);
    ZXAddFallingParticles(self.view);
    [self buildGateUI];
    if ([self resolvedBookmarkedFolder]) {
        _askedAllowPopup = YES;
        [self trySavedBookmarkScan];
    }
}

-(void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    if (!_askedAllowPopup) {
        _askedAllowPopup = YES;
        [self showAllowFilesAlert];
    }
}

-(void)showAllowFilesAlert {
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"\"JESTER EXTERNAL\" Would Like to Access Your Files"
                                                                message:@"Select \"On My iPhone\" (or ESign folder) to scan Filza, 3105, WQ Files & other Externals."
                                                         preferredStyle:UIAlertControllerStyleAlert];
    __weak typeof(self) ws = self;
    [ac addAction:[UIAlertAction actionWithTitle:@"Don't Allow" style:UIAlertActionStyleCancel handler:^(UIAlertAction *a) {
        __strong typeof(ws) ss = ws; if (!ss) return;
        ss->_titleLbl.text = @"FILE ACCESS DENIED";
        ss->_titleLbl.textColor = ZXRed;
        ss->_subLbl.text = @"Tap Allow File Access below and select \"On My iPhone\".";
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"Allow" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
        __strong typeof(ws) ss = ws; if (!ss) return;
        [ss openFolderPicker];
    }]];
    [self presentViewController:ac animated:YES completion:nil];
}

-(void)buildGateUI {
    _card = ZXGlassView(20);
    _card.translatesAutoresizingMaskIntoConstraints = NO;
    _card.backgroundColor = [UIColor colorWithRed:0.10 green:0.02 blue:0.04 alpha:0.90];
    _card.layer.borderColor = [ZXRed colorWithAlphaComponent:0.55].CGColor;
    _card.layer.borderWidth = 1.0;
    [self.view addSubview:_card];

    UILabel *brand = [UILabel new];
    brand.translatesAutoresizingMaskIntoConstraints = NO;
    brand.text = @"JESTER SECURITY GATE";
    brand.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBold];
    brand.textColor = [ZXRed colorWithAlphaComponent:0.95];
    brand.textAlignment = NSTextAlignmentCenter;
    [_card addSubview:brand];

    _titleLbl = [UILabel new];
    _titleLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _titleLbl.text = @"FILE ACCESS REQUIRED";
    _titleLbl.font = [UIFont systemFontOfSize:19 weight:UIFontWeightHeavy];
    _titleLbl.textColor = UIColor.whiteColor;
    _titleLbl.textAlignment = NSTextAlignmentCenter;
    _titleLbl.numberOfLines = 0;
    [_card addSubview:_titleLbl];

    _subLbl = [UILabel new];
    _subLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _subLbl.text = @"Tap Allow File Access to automatically scan ESign, GBox, Filza, 3105 & WQFiles.";
    _subLbl.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightMedium];
    _subLbl.textColor = [UIColor colorWithWhite:0.82 alpha:1.0];
    _subLbl.textAlignment = NSTextAlignmentCenter;
    _subLbl.numberOfLines = 0;
    [_card addSubview:_subLbl];

    _listView = [UITextView new];
    _listView.translatesAutoresizingMaskIntoConstraints = NO;
    _listView.backgroundColor = [UIColor colorWithWhite:0 alpha:0.45];
    _listView.layer.cornerRadius = 10;
    _listView.layer.borderWidth = 0.7;
    _listView.layer.borderColor = [UIColor colorWithWhite:1 alpha:0.12].CGColor;
    _listView.font = [UIFont monospacedSystemFontOfSize:11.5 weight:UIFontWeightRegular];
    _listView.textColor = [UIColor colorWithRed:1.0 green:0.45 blue:0.45 alpha:1.0];
    _listView.editable = NO;
    _listView.selectable = NO;
    _listView.hidden = YES;
    [_card addSubview:_listView];

    _mainBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    _mainBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [_mainBtn setTitle:@"ALLOW FILE ACCESS" forState:UIControlStateNormal];
    [_mainBtn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    _mainBtn.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightBold];
    _mainBtn.backgroundColor = ZXRed;
    _mainBtn.layer.cornerRadius = 12;
    [_mainBtn addTarget:self action:@selector(mainBtnTap) forControlEvents:UIControlEventTouchUpInside];
    [_card addSubview:_mainBtn];

    _changeBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    _changeBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [_changeBtn setTitle:@"CHANGE FOLDER" forState:UIControlStateNormal];
    [_changeBtn setTitleColor:[UIColor colorWithWhite:0.8 alpha:1.0] forState:UIControlStateNormal];
    _changeBtn.titleLabel.font = [UIFont systemFontOfSize:12 weight:UIFontWeightSemibold];
    _changeBtn.hidden = YES;
    [_changeBtn addTarget:self action:@selector(openFolderPicker) forControlEvents:UIControlEventTouchUpInside];
    [_card addSubview:_changeBtn];

    [NSLayoutConstraint activateConstraints:@[
        [_card.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor],
        [_card.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:22],
        [_card.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-22],

        [brand.topAnchor constraintEqualToAnchor:_card.topAnchor constant:20],
        [brand.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:16],
        [brand.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-16],

        [_titleLbl.topAnchor constraintEqualToAnchor:brand.bottomAnchor constant:8],
        [_titleLbl.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:16],
        [_titleLbl.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-16],

        [_subLbl.topAnchor constraintEqualToAnchor:_titleLbl.bottomAnchor constant:8],
        [_subLbl.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:16],
        [_subLbl.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-16],

        [_listView.topAnchor constraintEqualToAnchor:_subLbl.bottomAnchor constant:12],
        [_listView.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:16],
        [_listView.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-16],
        [_listView.heightAnchor constraintEqualToConstant:130],

        [_mainBtn.topAnchor constraintEqualToAnchor:_listView.bottomAnchor constant:14],
        [_mainBtn.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:16],
        [_mainBtn.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-16],
        [_mainBtn.heightAnchor constraintEqualToConstant:46],

        [_changeBtn.topAnchor constraintEqualToAnchor:_mainBtn.bottomAnchor constant:8],
        [_changeBtn.centerXAnchor constraintEqualToAnchor:_card.centerXAnchor],
        [_changeBtn.bottomAnchor constraintEqualToAnchor:_card.bottomAnchor constant:-16]
    ]];
}

-(NSURL *)resolvedBookmarkedFolder {
    NSData *bm = [[NSUserDefaults standardUserDefaults] objectForKey:@"ZXFilesRootBookmark"];
    if (!bm.length) return nil;
    BOOL stale = NO;
    NSURL *url = [NSURL URLByResolvingBookmarkData:bm options:0 relativeToURL:nil bookmarkDataIsStale:&stale error:nil];
    if (stale && url) {
        NSData *fresh = [url bookmarkDataWithOptions:0 includingResourceValuesForKeys:nil relativeToURL:nil error:nil];
        if (fresh) [[NSUserDefaults standardUserDefaults] setObject:fresh forKey:@"ZXFilesRootBookmark"];
    }
    return url;
}

-(void)trySavedBookmarkScan {
    NSURL *url = [self resolvedBookmarkedFolder];
    if (url) {
        [self scanFolderURL:url];
    }
}

-(void)mainBtnTap {
    NSURL *url = [self resolvedBookmarkedFolder];
    if (url) {
        [self scanFolderURL:url];
    } else {
        [self openFolderPicker];
    }
}

-(void)scanDirectoryTree:(NSURL *)rootURL labelPrefix:(NSString *)prefix intoHits:(NSMutableArray<NSString *> *)hits {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray<NSString *> *badTokens = @[@"filza", @"3105", @"wqfiles", @"wq_files", @"wq files", @"wq file", @"external"];
    NSDirectoryEnumerator<NSURL *> *en = [fm enumeratorAtURL:rootURL
                                  includingPropertiesForKeys:@[NSURLIsDirectoryKey]
                                                     options:NSDirectoryEnumerationSkipsPackageDescendants
                                                errorHandler:^BOOL(NSURL *u, NSError *err) { return YES; }];
    NSUInteger scanned = 0;
    for (NSURL *itemURL in en) {
        if (++scanned > 6000 || hits.count >= 50) break;
        NSString *rel = itemURL.path;
        if (rootURL.path.length > 0 && [rel hasPrefix:rootURL.path]) {
            rel = [rel substringFromIndex:rootURL.path.length];
            if ([rel hasPrefix:@"/"]) rel = [rel substringFromIndex:1];
        }
        if (!rel.length) continue;
        NSString *displayRel = prefix.length ? [NSString stringWithFormat:@"%@/%@", prefix, rel] : rel;
        NSString *nameLow = itemURL.lastPathComponent.lowercaseString;
        if (([nameLow containsString:@"zex external"] || [nameLow containsString:@"jester external"]) || [nameLow containsString:@"zex_external"] || [nameLow containsString:@"zexinjector"]) {
            continue;
        }
        NSNumber *isDirNum = nil;
        [itemURL getResourceValue:&isDirNum forKey:NSURLIsDirectoryKey error:nil];
        BOOL isDir = isDirNum.boolValue;

        BOOL matchedByName = NO;
        for (NSString *tok in badTokens) {
            if ([nameLow containsString:tok]) {
                NSString *line = [NSString stringWithFormat:@"• [%@] %@", tok.uppercaseString, displayRel];
                if (![hits containsObject:line]) [hits addObject:line];
                if (isDir) [en skipDescendants];
                matchedByName = YES;
                break;
            }
        }
        if (matchedByName) continue;

        if (!isDir && [nameLow hasSuffix:@".ipa"]) {
            NSDictionary *info = ZXReadIpaInfoPlist(itemURL);
            NSString *bid = [info[@"CFBundleIdentifier"] isKindOfClass:NSString.class] ? info[@"CFBundleIdentifier"] : @"";
            NSString *bName = [info[@"CFBundleDisplayName"] isKindOfClass:NSString.class] ? info[@"CFBundleDisplayName"] :
                              ([info[@"CFBundleName"] isKindOfClass:NSString.class] ? info[@"CFBundleName"] : @"");
            NSString *bidLow = bid.lowercaseString;
            NSString *bNameLow = bName.lowercaseString;
            if (([bNameLow containsString:@"zex external"] || [bNameLow containsString:@"jester external"]) || [bNameLow containsString:@"zexinjector"]) {
                continue;
            }
            BOOL badPkg = NO;
            if ([bidLow isEqualToString:@"cz.kolbi.wqfiles"] ||
                [bidLow isEqualToString:@"com.apple.mobile.mobilehousearrest"] ||
                [bidLow hasPrefix:@"com.apple."]) {
                badPkg = YES;
            }
            if (!badPkg) {
                for (NSString *tok in badTokens) {
                    if ([bidLow containsString:tok] || [bNameLow containsString:tok]) { badPkg = YES; break; }
                }
            }
            if (badPkg) {
                NSString *line = [NSString stringWithFormat:@"• [PKG: %@] %@", bid.length ? bid : bName, displayRel];
                if (![hits containsObject:line]) [hits addObject:line];
            }
        }
    }
}

-(void)runAutoScan {
    _hasScannedOnce = YES;
    _titleLbl.text = @"SCANNING DEVICE...";
    _titleLbl.textColor = UIColor.whiteColor;
    _subLbl.text = @"Auto-scanning Filza, 3105, WQFiles, ESign & GBox...";
    _mainBtn.enabled = NO;

    // 1. Check WQ File Manager URL scheme on main thread
    NSMutableArray<NSString *> *schemeHits = [NSMutableArray array];
    NSURL *wqUrl = [NSURL URLWithString:@"wqfiles://"];
    if (wqUrl && [[UIApplication sharedApplication] canOpenURL:wqUrl]) {
        [schemeHits addObject:@"• [APP] cz.kolbi.wqfiles (WQ Files)"];
    }

    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        NSMutableArray<NSString *> *hits = [NSMutableArray arrayWithArray:schemeHits];
        NSString *selfBid = (NSBundle.mainBundle.bundleIdentifier ?: @"").lowercaseString;
        NSMutableArray<NSString *> *containers = [NSMutableArray array];

        NSArray<NSString *> *lsList = wq_ls_container_paths(nil);
        if (lsList.count < 2) {
            wq_load_display_names();
            lsList = wq_ls_container_paths(nil);
        }
        if (lsList.count > 0) [containers addObjectsFromArray:lsList];

        // Fallback: enumerate /private/var/mobile/Containers/Data/Application directly if LS list is empty
        if (containers.count < 2) {
            NSString *appsRoot = @"/private/var/mobile/Containers/Data/Application";
            if (FFWorseQueryGrantPath(appsRoot, NO) >= 0) {
                NSArray<NSString *> *uuids = [NSFileManager.defaultManager contentsOfDirectoryAtPath:appsRoot error:nil];
                for (NSString *u in uuids ?: @[]) {
                    if (u.length >= 16) {
                        [containers addObject:[appsRoot stringByAppendingPathComponent:u]];
                    }
                }
            }
        }

        BOOL scannedAnyContainer = NO;
        for (NSString *cPath in containers) {
            NSString *bid = wq_bundle_id_for_container(cPath) ?: @"";
            if (!bid.length && FFWorseQueryGrantPath(cPath, NO) >= 0) {
                NSString *metaPath = [cPath stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
                NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:metaPath];
                if ([meta[@"MCMMetadataIdentifier"] isKindOfClass:NSString.class]) {
                    bid = meta[@"MCMMetadataIdentifier"];
                }
            }
            NSString *bidLow = bid.lowercaseString;
            if (!bidLow.length || [bidLow isEqualToString:selfBid]) continue;
            scannedAnyContainer = YES;
            if ([bidLow containsString:@"zex"] && [bidLow containsString:@"external"]) continue;

            if ([bidLow isEqualToString:@"cz.kolbi.wqfiles"] || [bidLow containsString:@"wqfiles"]) {
                NSString *line = [NSString stringWithFormat:@"• [APP] %@", bid];
                if (![hits containsObject:line]) [hits addObject:line];
                continue;
            }
            if ([bidLow containsString:@"esign"] || [bidLow containsString:@"gbox"] ||
                [bidLow containsString:@"scarlet"] || [bidLow containsString:@"feather"] ||
                [bidLow containsString:@"ksign"] || [bidLow containsString:@"documentsapp"] ||
                [bidLow containsString:@"fileprovider"]) {
                FFWorseQueryGrantPath(cPath, NO);
                NSString *docs = [cPath stringByAppendingPathComponent:@"Documents"];
                if (FFWorseQueryGrantPath(docs, NO) >= 0) {
                    NSString *tag = [bidLow containsString:@"esign"] ? @"ESign" :
                                    ([bidLow containsString:@"gbox"] ? @"GBox" : bid);
                    [self scanDirectoryTree:[NSURL fileURLWithPath:docs] labelPrefix:tag intoHits:hits];
                }
                NSString *fp = [cPath stringByAppendingPathComponent:@"File Provider Storage"];
                if (FFWorseQueryGrantPath(fp, NO) >= 0) {
                    [self scanDirectoryTree:[NSURL fileURLWithPath:fp] labelPrefix:@"OnMyiPhone" intoHits:hits];
                }
            }
        }

        // Also scan AppGroup File Provider Storage ("On My iPhone" in Files app)
        NSString *agRoot = @"/private/var/mobile/Containers/Shared/AppGroup";
        if (FFWorseQueryGrantPath(agRoot, NO) >= 0) {
            NSArray<NSString *> *agUUIDs = [NSFileManager.defaultManager contentsOfDirectoryAtPath:agRoot error:nil];
            for (NSString *u in agUUIDs ?: @[]) {
                if (u.length < 16) continue;
                NSString *fp = [[agRoot stringByAppendingPathComponent:u] stringByAppendingPathComponent:@"File Provider Storage"];
                if (FFWorseQueryGrantPath(fp, NO) >= 0) {
                    scannedAnyContainer = YES;
                    [self scanDirectoryTree:[NSURL fileURLWithPath:fp] labelPrefix:@"Files" intoHits:hits];
                }
            }
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            self->_mainBtn.enabled = YES;
            if (hits.count > 0) {
                self->_titleLbl.text = @"DELETE TO CONTINUE";
                self->_titleLbl.textColor = ZXRed;
                self->_subLbl.text = @"Restricted apps / IPAs detected. Delete them and tap Scan Again.";
                self->_listView.hidden = NO;
                self->_listView.text = [hits componentsJoinedByString:@"\n"];
                [self->_mainBtn setTitle:@"SCAN AGAIN" forState:UIControlStateNormal];
                self->_changeBtn.hidden = YES;
            } else if (!scannedAnyContainer) {
                // worse_query couldn't inspect containers on this device — fall back to Files folder picker instead of silently passing!
                self->_titleLbl.text = @"FILES ACCESS REQUIRED";
                self->_titleLbl.textColor = ZXRed;
                self->_subLbl.text = @"Auto-scan needs Files access on this iOS. Select \"On My iPhone\" to scan.";
                self->_listView.hidden = YES;
                [self->_mainBtn setTitle:@"SELECT ON MY IPHONE" forState:UIControlStateNormal];
                [self openFolderPicker];
            } else {
                self->_titleLbl.text = @"ENVIRONMENT CLEAN";
                self->_titleLbl.textColor = ZXGreen;
                self->_subLbl.text = @"No restricted apps or IPAs found.";
                self->_listView.hidden = YES;
                self->_changeBtn.hidden = YES;
                [self->_mainBtn setTitle:@"CONTINUING..." forState:UIControlStateNormal];
                self->_mainBtn.backgroundColor = ZXGreen;
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.45 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    if (self.onVerified) self.onVerified();
                });
            }
        });
    });
}

-(void)openFolderPicker {
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[UTTypeFolder]];
    picker.delegate = self;
    picker.allowsMultipleSelection = NO;
    [self presentViewController:picker animated:YES completion:nil];
}

-(void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    NSURL *url = urls.firstObject;
    if (!url) return;
    NSData *bm = [url bookmarkDataWithOptions:0 includingResourceValuesForKeys:nil relativeToURL:nil error:nil];
    if (bm) {
        [[NSUserDefaults standardUserDefaults] setObject:bm forKey:@"ZXFilesRootBookmark"];
    }
    [self scanFolderURL:url];
}

-(void)scanFolderURL:(NSURL *)rootURL {
    _hasScannedOnce = YES;
    _titleLbl.text = @"SCANNING FILES...";
    _titleLbl.textColor = UIColor.whiteColor;
    _subLbl.text = @"Scanning On My iPhone, ESign, GBox, DocumentsApp & cz.kolbi.wqfiles...";
    _mainBtn.enabled = NO;

    NSMutableArray<NSString *> *schemeHits = [NSMutableArray array];
    NSURL *wqUrl = [NSURL URLWithString:@"wqfiles://"];
    if (wqUrl && [[UIApplication sharedApplication] canOpenURL:wqUrl]) {
        [schemeHits addObject:@"• [APP] cz.kolbi.wqfiles (WQ Files)"];
    }

    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        NSMutableArray<NSString *> *hits = [NSMutableArray arrayWithArray:schemeHits];

        // 1. Scan the user-selected Files folder ("On My iPhone" / ESign / GBox)
        BOOL scoped = [rootURL startAccessingSecurityScopedResource];
        [self scanDirectoryTree:rootURL labelPrefix:nil intoHits:hits];
        if (scoped) [rootURL stopAccessingSecurityScopedResource];

        // 2. Also scan installed cz.kolbi.wqfiles + ESign/GBox/DocumentsApp via worse_query if supported
        if (FFWorseQuerySupported() && FFWorseQueryPrepare()) {
            NSString *selfBid = (NSBundle.mainBundle.bundleIdentifier ?: @"").lowercaseString;
            NSArray<NSString *> *containers = wq_ls_container_paths(nil);
            if (containers.count < 2) {
                wq_load_display_names();
                containers = wq_ls_container_paths(nil);
            }
            for (NSString *cPath in containers ?: @[]) {
                NSString *bid = wq_bundle_id_for_container(cPath) ?: @"";
                NSString *bidLow = bid.lowercaseString;
                if (!bidLow.length || [bidLow isEqualToString:selfBid]) continue;
                if ([bidLow isEqualToString:@"cz.kolbi.wqfiles"] || [bidLow containsString:@"wqfiles"]) {
                    NSString *line = [NSString stringWithFormat:@"• [APP] %@", bid];
                    if (![hits containsObject:line]) [hits addObject:line];
                    continue;
                }
                if ([bidLow containsString:@"esign"] || [bidLow containsString:@"gbox"] ||
                    [bidLow containsString:@"documentsapp"] || [bidLow containsString:@"fileprovider"]) {
                    FFWorseQueryGrantPath(cPath, NO);
                    NSString *docs = [cPath stringByAppendingPathComponent:@"Documents"];
                    if (FFWorseQueryGrantPath(docs, NO) >= 0) {
                        [self scanDirectoryTree:[NSURL fileURLWithPath:docs] labelPrefix:bid intoHits:hits];
                    }
                }
            }
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            self->_mainBtn.enabled = YES;
            if (hits.count > 0) {
                self->_titleLbl.text = @"DELETE TO CONTINUE";
                self->_titleLbl.textColor = ZXRed;
                self->_subLbl.text = @"Restricted IPAs / apps detected. Delete them and tap Scan Again.";
                self->_listView.hidden = NO;
                self->_listView.text = [hits componentsJoinedByString:@"\n"];
                [self->_mainBtn setTitle:@"SCAN AGAIN" forState:UIControlStateNormal];
                self->_changeBtn.hidden = NO;
            } else {
                self->_titleLbl.text = @"ENVIRONMENT CLEAN";
                self->_titleLbl.textColor = ZXGreen;
                self->_subLbl.text = @"No restricted IPAs or cz.kolbi.wqfiles found.";
                self->_listView.hidden = YES;
                self->_changeBtn.hidden = YES;
                [self->_mainBtn setTitle:@"CONTINUING..." forState:UIControlStateNormal];
                self->_mainBtn.backgroundColor = ZXGreen;
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.45 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    if (self.onVerified) self.onVerified();
                });
            }
        });
    });
}
@end

// ── ZEXInjectorVC ─────────────────────────────────────────────────
@implementation ZEXInjectorVC
-(UIStatusBarStyle)preferredStatusBarStyle{return UIStatusBarStyleLightContent;}
-(UIViewController*)childViewControllerForStatusBarStyle{return self.childViewControllers.lastObject;}
-(void)viewDidLoad{
    [super viewDidLoad];
    self.view.frame=UIScreen.mainScreen.bounds;
    self.view.backgroundColor=[UIColor colorWithRed:0.04 green:0.01 blue:0.02 alpha:1.0];
    [[UNUserNotificationCenter currentNotificationCenter] requestAuthorizationWithOptions:(UNAuthorizationOptionAlert|UNAuthorizationOptionSound|UNAuthorizationOptionBadge) completionHandler:^(BOOL g, NSError *e){}];
    [self showLoadingScreen];
}
-(void)showLoadingScreen{
    UIView*loader=[[UIView alloc]initWithFrame:self.view.bounds];
    loader.backgroundColor=[UIColor colorWithRed:0.04 green:0.01 blue:0.02 alpha:1.0];
    loader.autoresizingMask=UIViewAutoresizingFlexibleWidth|UIViewAutoresizingFlexibleHeight;
    ZXAddModernBackground(loader);

    // Full Dark-Red Glass HUD Loading Card
    UIView *loadCard = [UIView new]; loadCard.translatesAutoresizingMaskIntoConstraints = NO;
    loadCard.backgroundColor = [UIColor colorWithRed:0.065 green:0.012 blue:0.02 alpha:0.92];
    loadCard.layer.cornerRadius = 26;
    loadCard.layer.borderWidth = 1.2;
    loadCard.layer.borderColor = [ZXRed colorWithAlphaComponent:0.55].CGColor;
    loadCard.layer.shadowColor = ZXRed.CGColor;
    loadCard.layer.shadowRadius = 26;
    loadCard.layer.shadowOpacity = 0.40;
    loadCard.layer.shadowOffset = CGSizeZero;
    [loader addSubview:loadCard];

    UIView *loadRing = [UIView new]; loadRing.translatesAutoresizingMaskIntoConstraints = NO;
    loadRing.backgroundColor = [UIColor colorWithRed:0.12 green:0.015 blue:0.025 alpha:0.95];
    loadRing.layer.cornerRadius = 46;
    loadRing.layer.borderWidth = 1.8;
    loadRing.layer.borderColor = ZXRed.CGColor;
    loadRing.layer.shadowColor = ZXRed.CGColor;
    loadRing.layer.shadowRadius = 20;
    loadRing.layer.shadowOpacity = 0.70;
    loadRing.layer.shadowOffset = CGSizeZero;
    [loadCard addSubview:loadRing];

    UIImageView *loadLogo = [UIImageView new]; loadLogo.translatesAutoresizingMaskIntoConstraints = NO;
    loadLogo.contentMode = UIViewContentModeScaleAspectFill;
    loadLogo.layer.cornerRadius = 35; loadLogo.layer.masksToBounds = YES;
    loadLogo.image = [UIImage imageNamed:@"app_logo"] ?: [UIImage systemImageNamed:@"crown.fill"];
    loadLogo.tintColor = ZXRed;
    [loadRing addSubview:loadLogo];

    UILabel *loadBrand = [UILabel new]; loadBrand.translatesAutoresizingMaskIntoConstraints = NO;
    NSMutableAttributedString *lbAtt = [[NSMutableAttributedString alloc] initWithString:@"JESTER EXTERNAL"];
    [lbAtt addAttribute:NSForegroundColorAttributeName value:[UIColor colorWithRed:0.98 green:0.93 blue:0.94 alpha:1.0] range:NSMakeRange(0, lbAtt.length)];
    [lbAtt addAttribute:NSFontAttributeName value:[UIFont systemFontOfSize:22 weight:UIFontWeightBlack] range:NSMakeRange(0, lbAtt.length)];
    [lbAtt addAttribute:NSKernAttributeName value:@2.6 range:NSMakeRange(0, lbAtt.length)];
    loadBrand.attributedText = lbAtt;
    loadBrand.textAlignment = NSTextAlignmentCenter;
    loadBrand.layer.shadowColor = ZXRed.CGColor; loadBrand.layer.shadowRadius = 10; loadBrand.layer.shadowOpacity = 0.85; loadBrand.layer.shadowOffset = CGSizeZero;
    [loadCard addSubview:loadBrand];



    UILabel *sub = [UILabel new]; sub.translatesAutoresizingMaskIntoConstraints = NO;
    sub.text = @"Initializing Crimson Engine...";
    sub.font = [UIFont systemFontOfSize:12 weight:UIFontWeightSemibold];
    sub.textColor = [UIColor colorWithWhite:0.78 alpha:1.0];
    sub.textAlignment = NSTextAlignmentCenter;
    [loadCard addSubview:sub];

    UILabel *pctLbl = [UILabel new]; pctLbl.translatesAutoresizingMaskIntoConstraints = NO;
    pctLbl.text = @"15%";
    pctLbl.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBlack];
    pctLbl.textColor = [UIColor colorWithRed:0.95 green:0.40 blue:0.48 alpha:1.0];
    [loadCard addSubview:pctLbl];

    UIView *pTrack = [UIView new]; pTrack.translatesAutoresizingMaskIntoConstraints = NO;
    pTrack.backgroundColor = [UIColor colorWithRed:0.16 green:0.02 blue:0.04 alpha:0.95];
    pTrack.layer.cornerRadius = 4.5; pTrack.clipsToBounds = YES;
    pTrack.layer.borderWidth = 0.8; pTrack.layer.borderColor = [ZXRed colorWithAlphaComponent:0.40].CGColor;
    [loadCard addSubview:pTrack];

    UIView *pBar = [UIView new]; pBar.translatesAutoresizingMaskIntoConstraints = NO;
    pBar.backgroundColor = ZXRed; pBar.layer.cornerRadius = 4.5;
    pBar.layer.shadowColor = ZXRed.CGColor; pBar.layer.shadowOffset = CGSizeZero; pBar.layer.shadowRadius = 8; pBar.layer.shadowOpacity = 0.9;
    [pTrack addSubview:pBar];

    CAGradientLayer *barGrad = [CAGradientLayer layer];
    barGrad.frame = CGRectMake(0, 0, 260, 9);
    barGrad.colors = @[(id)[UIColor colorWithRed:0.55 green:0.02 blue:0.09 alpha:1].CGColor, (id)[UIColor colorWithRed:0.92 green:0.14 blue:0.24 alpha:1].CGColor];
    barGrad.startPoint = CGPointMake(0, 0.5); barGrad.endPoint = CGPointMake(1, 0.5);
    [pBar.layer insertSublayer:barGrad atIndex:0];

    NSString *osVer = [UIDevice currentDevice].systemVersion;
    UILabel *devLoad = [UILabel new]; devLoad.translatesAutoresizingMaskIntoConstraints = NO;
    devLoad.text = [NSString stringWithFormat:@"iOS %@  •  SECURE SANDBOX", osVer];
    devLoad.font = [UIFont monospacedSystemFontOfSize:9 weight:UIFontWeightBold];
    devLoad.textColor = [UIColor colorWithWhite:0.48 alpha:1.0];
    devLoad.textAlignment = NSTextAlignmentCenter;
    [loadCard addSubview:devLoad];

    NSLayoutConstraint *pWidth = [pBar.widthAnchor constraintEqualToConstant:36];

    [NSLayoutConstraint activateConstraints:@[
        [loadCard.centerXAnchor constraintEqualToAnchor:loader.centerXAnchor],
        [loadCard.centerYAnchor constraintEqualToAnchor:loader.centerYAnchor],
        [loadCard.widthAnchor constraintEqualToConstant:300],

        [loadRing.topAnchor constraintEqualToAnchor:loadCard.topAnchor constant:28],
        [loadRing.centerXAnchor constraintEqualToAnchor:loadCard.centerXAnchor],
        [loadRing.widthAnchor constraintEqualToConstant:92],
        [loadRing.heightAnchor constraintEqualToConstant:92],
        [loadLogo.centerXAnchor constraintEqualToAnchor:loadRing.centerXAnchor],
        [loadLogo.centerYAnchor constraintEqualToAnchor:loadRing.centerYAnchor],
        [loadLogo.widthAnchor constraintEqualToConstant:70],
        [loadLogo.heightAnchor constraintEqualToConstant:70],

        [loadBrand.topAnchor constraintEqualToAnchor:loadRing.bottomAnchor constant:16],
        [loadBrand.centerXAnchor constraintEqualToAnchor:loadCard.centerXAnchor],

        [sub.topAnchor constraintEqualToAnchor:loadBrand.bottomAnchor constant:22],
        [sub.leadingAnchor constraintEqualToAnchor:loadCard.leadingAnchor constant:20],
        [pctLbl.centerYAnchor constraintEqualToAnchor:sub.centerYAnchor],
        [pctLbl.trailingAnchor constraintEqualToAnchor:loadCard.trailingAnchor constant:-20],

        [pTrack.topAnchor constraintEqualToAnchor:sub.bottomAnchor constant:10],
        [pTrack.leadingAnchor constraintEqualToAnchor:loadCard.leadingAnchor constant:20],
        [pTrack.trailingAnchor constraintEqualToAnchor:loadCard.trailingAnchor constant:-20],
        [pTrack.heightAnchor constraintEqualToConstant:9],

        [pBar.leadingAnchor constraintEqualToAnchor:pTrack.leadingAnchor],
        [pBar.topAnchor constraintEqualToAnchor:pTrack.topAnchor],
        [pBar.bottomAnchor constraintEqualToAnchor:pTrack.bottomAnchor],
        pWidth,

        [devLoad.topAnchor constraintEqualToAnchor:pTrack.bottomAnchor constant:14],
        [devLoad.centerXAnchor constraintEqualToAnchor:loadCard.centerXAnchor],
        [devLoad.bottomAnchor constraintEqualToAnchor:loadCard.bottomAnchor constant:-22],
    ]];

    CABasicAnimation *pulse = [CABasicAnimation animationWithKeyPath:@"transform.scale"];
    pulse.fromValue = @0.94; pulse.toValue = @1.06; pulse.duration = 0.95;
    pulse.autoreverses = YES; pulse.repeatCount = HUGE_VALF;
    [loadRing.layer addAnimation:pulse forKey:@"jesterPulse"];

    CABasicAnimation *spin = [CABasicAnimation animationWithKeyPath:@"transform.rotation.z"];
    spin.fromValue = @(-0.08); spin.toValue = @(0.08); spin.duration = 1.4;
    spin.autoreverses = YES; spin.repeatCount = HUGE_VALF;
    spin.timingFunction = [CAMediaTimingFunction functionWithName:kCAMediaTimingFunctionEaseInEaseOut];
    [loadLogo.layer addAnimation:spin forKey:@"jesterLogoAnim"];

    [self.view addSubview:loader];
    ZXAddFallingParticles(loader);

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 250 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
        pWidth.constant = 130;
        pctLbl.text = @"50%";
        [UIView animateWithDuration:0.35 animations:^{ [loader layoutIfNeeded]; }];
        sub.text = @"Securing Container Bridge...";
    });
    
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 600 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
        pWidth.constant = 210;
        pctLbl.text = @"82%";
        [UIView animateWithDuration:0.35 animations:^{ [loader layoutIfNeeded]; }];
        sub.text = @"Syncing Jester Auth Node...";
    });
    
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 950 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
        pWidth.constant = 260;
        pctLbl.text = @"100%";
        pctLbl.textColor = ZXGreen;
        [UIView animateWithDuration:0.25 animations:^{ [loader layoutIfNeeded]; }];
        sub.text = @"System Armed & Ready";
        sub.textColor = ZXGreen;
    });
    
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1250 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
        if (!ZXAntiCrackCheck()) {
            [self showBlockingGateWithTitle:@"SECURITY ALERT" message:@"Debugger or hooking framework detected.\nRemove tweaks/debugger and reopen JESTER EXTERNAL." canRetry:NO];
            [UIView animateWithDuration:0.35 animations:^{ loader.alpha = 0; } completion:^(BOOL f){ [loader removeFromSuperview]; }];
            return;
        }
        if (ZXIsVPNOrProxyActive()) {
            [self showBlockingGateWithTitle:@"VPN / PROXY DETECTED" message:@"Please turn off your VPN or Proxy and tap Retry." canRetry:YES];
            [UIView animateWithDuration:0.35 animations:^{ loader.alpha = 0; } completion:^(BOOL f){ [loader removeFromSuperview]; }];
            return;
        }
        dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
            if (ZXEnsureBlobSwapAccess()) {
                ZXFindContainerForMode(@"com.dts.freefireth", @"FFTH", nil);
                ZXFindContainerForMode(@"com.dts.freefiremax", @"FFMAX", nil);
            }
        });
        [ZXConfig fetch:^(ZXConfig *c, NSError *e) {
            if (c) ZXSyncRemoteMedia(c);
            if (c && c.deviceBanned) {
                [self showBlockingGateWithTitle:@"DEVICE BANNED" message:@"This device has been permanently banned by Admin." canRetry:NO];
                [loader removeFromSuperview];
                return;
            }
            if (c && c.maintenance) {
                [self showMaintenanceWithMessage:c.maintMsg channel:c.officialChannel];
                [loader removeFromSuperview];
            } else {
                [self showAuthAnimated];
                [UIView animateWithDuration:0.42 delay:0 options:UIViewAnimationOptionCurveEaseInOut animations:^{
                    loader.alpha = 0;
                    loader.transform = CGAffineTransformMakeScale(1.06, 1.06);
                } completion:^(BOOL f){
                    ZXStopBackgroundPlayersInView(loader);
                    [loader removeFromSuperview];
                }];
            }
        }];
    });
}

-(void)showBlockingGateWithTitle:(NSString*)title message:(NSString*)message canRetry:(BOOL)canRetry {
    UIView *uv = [[UIView alloc] initWithFrame:self.view.bounds];
    uv.backgroundColor = [UIColor colorWithRed:0.04 green:0.01 blue:0.02 alpha:1.0];
    uv.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    ZXAddModernBackground(uv);
    ZXAddFallingParticles(uv);

    UIView *card = [UIView new]; card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [UIColor colorWithRed:0.08 green:0.015 blue:0.025 alpha:0.95];
    card.layer.cornerRadius = 24; card.layer.borderWidth = 1.4; card.layer.borderColor = ZXRed.CGColor;
    card.layer.shadowColor = ZXRed.CGColor; card.layer.shadowRadius = 22; card.layer.shadowOpacity = 0.45; card.layer.shadowOffset = CGSizeZero;
    [uv addSubview:card];

    UIImageView *ico = [UIImageView new]; ico.translatesAutoresizingMaskIntoConstraints = NO;
    ico.image = [UIImage systemImageNamed:@"shield.slash.fill"]; ico.tintColor = ZXRed;
    [card addSubview:ico];

    UILabel *t = [UILabel new]; t.translatesAutoresizingMaskIntoConstraints = NO;
    t.text = title; t.font = [UIFont systemFontOfSize:19 weight:UIFontWeightBlack];
    t.textColor = UIColor.whiteColor; t.textAlignment = NSTextAlignmentCenter;
    [card addSubview:t];

    UILabel *m = [UILabel new]; m.translatesAutoresizingMaskIntoConstraints = NO;
    m.text = message; m.font = [UIFont systemFontOfSize:13 weight:UIFontWeightMedium];
    m.textColor = [UIColor colorWithWhite:0.78 alpha:1.0]; m.textAlignment = NSTextAlignmentCenter; m.numberOfLines = 0;
    [card addSubview:m];

    [self.view addSubview:uv];
    NSMutableArray *cs = [@[
        [card.centerXAnchor constraintEqualToAnchor:uv.centerXAnchor],
        [card.centerYAnchor constraintEqualToAnchor:uv.centerYAnchor],
        [card.widthAnchor constraintEqualToConstant:300],
        [ico.topAnchor constraintEqualToAnchor:card.topAnchor constant:26],
        [ico.centerXAnchor constraintEqualToAnchor:card.centerXAnchor],
        [ico.widthAnchor constraintEqualToConstant:52], [ico.heightAnchor constraintEqualToConstant:52],
        [t.topAnchor constraintEqualToAnchor:ico.bottomAnchor constant:14],
        [t.centerXAnchor constraintEqualToAnchor:card.centerXAnchor],
        [m.topAnchor constraintEqualToAnchor:t.bottomAnchor constant:10],
        [m.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:20],
        [m.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-20],
    ] mutableCopy];

    if (canRetry) {
        UIButton *rb = [UIButton buttonWithType:UIButtonTypeSystem]; rb.translatesAutoresizingMaskIntoConstraints = NO;
        [rb setTitle:@"RETRY" forState:0]; [rb setTitleColor:UIColor.whiteColor forState:0];
        rb.titleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightBlack];
        rb.backgroundColor = ZXRed; rb.layer.cornerRadius = 14;
        [rb addTarget:self action:@selector(retryFromGate:) forControlEvents:UIControlEventTouchUpInside];
        [card addSubview:rb];
        [cs addObjectsFromArray:@[
            [rb.topAnchor constraintEqualToAnchor:m.bottomAnchor constant:18],
            [rb.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:20],
            [rb.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-20],
            [rb.heightAnchor constraintEqualToConstant:44],
            [rb.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-22],
        ]];
    } else {
        [cs addObject:[m.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-26]];
    }
    [NSLayoutConstraint activateConstraints:cs];
}
-(void)retryFromGate:(UIButton*)b {
    UIView *uv = b.superview.superview;
    [uv removeFromSuperview];
    [self showLoadingScreen];
}
-(void)showUnsupportedDeviceScreen {
    UIView *uv = [[UIView alloc] initWithFrame:self.view.bounds];
    uv.backgroundColor = [UIColor colorWithRed:0.04 green:0.01 blue:0.02 alpha:1.0];
    uv.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    ZXAddModernBackground(uv);
    ZXAddFallingParticles(uv);

    UIView *card = [UIView new]; card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [UIColor colorWithRed:0.08 green:0.015 blue:0.025 alpha:0.95];
    card.layer.cornerRadius = 24; card.layer.borderWidth = 1.4; card.layer.borderColor = ZXRed.CGColor;
    card.layer.shadowColor = ZXRed.CGColor; card.layer.shadowRadius = 22; card.layer.shadowOpacity = 0.45; card.layer.shadowOffset = CGSizeZero;
    [uv addSubview:card];

    UIImageView *ico = [UIImageView new]; ico.translatesAutoresizingMaskIntoConstraints = NO;
    ico.image = [UIImage systemImageNamed:@"xmark.octagon.fill"]; ico.tintColor = ZXRed;
    [card addSubview:ico];

    UILabel *t = [UILabel new]; t.translatesAutoresizingMaskIntoConstraints = NO;
    t.text = @"DEVICE NOT SUPPORTED"; t.font = [UIFont systemFontOfSize:19 weight:UIFontWeightBlack];
    t.textColor = UIColor.whiteColor; t.textAlignment = NSTextAlignmentCenter;
    [card addSubview:t];

    UILabel *m = [UILabel new]; m.translatesAutoresizingMaskIntoConstraints = NO;
    m.text = [NSString stringWithFormat:@"iOS %@ is not supported by JESTER EXTERNAL.\nUpgrade or use a supported iOS version.", [UIDevice currentDevice].systemVersion];
    m.font = [UIFont systemFontOfSize:13 weight:UIFontWeightMedium];
    m.textColor = [UIColor colorWithWhite:0.75 alpha:1.0]; m.textAlignment = NSTextAlignmentCenter; m.numberOfLines = 0;
    [card addSubview:m];

    [self.view addSubview:uv];
    [NSLayoutConstraint activateConstraints:@[
        [card.centerXAnchor constraintEqualToAnchor:uv.centerXAnchor],
        [card.centerYAnchor constraintEqualToAnchor:uv.centerYAnchor],
        [card.widthAnchor constraintEqualToConstant:300],
        [ico.topAnchor constraintEqualToAnchor:card.topAnchor constant:26],
        [ico.centerXAnchor constraintEqualToAnchor:card.centerXAnchor],
        [ico.widthAnchor constraintEqualToConstant:52], [ico.heightAnchor constraintEqualToConstant:52],
        [t.topAnchor constraintEqualToAnchor:ico.bottomAnchor constant:14],
        [t.centerXAnchor constraintEqualToAnchor:card.centerXAnchor],
        [m.topAnchor constraintEqualToAnchor:t.bottomAnchor constant:10],
        [m.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:20],
        [m.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-20],
        [m.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-26],
    ]];
}

-(void)showAuthAnimated {
    [self showAuth];
    UIViewController *auth = self.childViewControllers.lastObject;
    if (auth) {
        auth.view.alpha = 0;
        auth.view.transform = CGAffineTransformMakeScale(0.95, 0.95);
        [UIView animateWithDuration:0.42 delay:0.05 usingSpringWithDamping:0.85 initialSpringVelocity:0.5 options:0 animations:^{
            auth.view.alpha = 1.0;
            auth.view.transform = CGAffineTransformIdentity;
        } completion:nil];
    }
}

-(void)showMaintenanceWithMessage:(NSString*)msg channel:(NSString*)chan {
    for(UIViewController*c in self.childViewControllers){[c willMoveToParentViewController:nil];[c.view removeFromSuperview];[c removeFromParentViewController];}
    ZXMaintenanceVC *m = [ZXMaintenanceVC new];
    m.message = msg;
    m.channelUrl = chan;
    __weak typeof(self) ws = self;
    m.onRetrySuccess = ^{
        [ws showLoadingScreen];
    };
    [self addChildViewController:m];
    m.view.frame = self.view.bounds;
    m.view.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [self.view insertSubview:m.view atIndex:0];
    [m didMoveToParentViewController:self];
    [self setNeedsStatusBarAppearanceUpdate];
}
-(void)showFilesGate{
    for(UIViewController*c in self.childViewControllers){[c willMoveToParentViewController:nil];[c.view removeFromSuperview];[c removeFromParentViewController];}
    ZXFilesGateVC*g=[ZXFilesGateVC new];
    __weak typeof(self) ws=self;
    g.onVerified=^{[ws showAuth];};
    [self addChildViewController:g];g.view.frame=self.view.bounds;
    g.view.autoresizingMask=UIViewAutoresizingFlexibleWidth|UIViewAutoresizingFlexibleHeight;
    [self.view insertSubview:g.view atIndex:0];[g didMoveToParentViewController:self];
    [self setNeedsStatusBarAppearanceUpdate];
}
-(void)showAuth{
    for(UIViewController*c in self.childViewControllers){[c willMoveToParentViewController:nil];[c.view removeFromSuperview];[c removeFromParentViewController];}
    ZXAuthVC*a=[ZXAuthVC new];
    __weak typeof(self) ws=self;
    a.onAuth=^{[ws showMain];};
    [self addChildViewController:a];a.view.frame=self.view.bounds;
    a.view.autoresizingMask=UIViewAutoresizingFlexibleWidth|UIViewAutoresizingFlexibleHeight;
    [self.view insertSubview:a.view atIndex:0];[a didMoveToParentViewController:self];
    [self setNeedsStatusBarAppearanceUpdate];
}
-(void)showMain{
    for(UIViewController*c in self.childViewControllers){[c willMoveToParentViewController:nil];[c.view removeFromSuperview];[c removeFromParentViewController];}
    ZXMainVC*m=[ZXMainVC new];
    [self addChildViewController:m];m.view.frame=self.view.bounds;
    m.view.autoresizingMask=UIViewAutoresizingFlexibleWidth|UIViewAutoresizingFlexibleHeight;
    [self.view insertSubview:m.view atIndex:0];[m didMoveToParentViewController:self];
    [self setNeedsStatusBarAppearanceUpdate];
}
@end
