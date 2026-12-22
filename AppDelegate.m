#import "AppDelegate.h"
#import "WQJesterBridge.h"
#import "ZEXFileService.h"
#import "ZEXInjectorVC.h"
#import "ZXSecurity.h"
#import <BackgroundTasks/BackgroundTasks.h>

#define kServerBase ZXServerBaseURL()

static NSString *const kJesterBgTaskId = @"com.jester.external.refresh";

@implementation AppDelegate

- (void)scheduleJesterBgRefresh {
    if (@available(iOS 13.0, *)) {
        BGAppRefreshTaskRequest *req = [[BGAppRefreshTaskRequest alloc] initWithIdentifier:kJesterBgTaskId];
        req.earliestBeginDate = [NSDate dateWithTimeIntervalSinceNow:5 * 60];
        NSError *err = nil;
        [[BGTaskScheduler sharedScheduler] submitTaskRequest:req error:&err];
    }
}

- (void)fetchNotificationsInBackgroundWithCompletion:(void (^)(BOOL hasNew))completion {
    NSString *urlStr = [NSString stringWithFormat:@"%@/notifications", kServerBase];
    NSURL *url = [NSURL URLWithString:urlStr];
    if (!url) { if (completion) completion(NO); return; }
    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = 8;
    NSURLSession *sess = [NSURLSession sessionWithConfiguration:cfg];
    [[sess dataTaskWithURL:url completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        if (!data || err) { if (completion) completion(NO); return; }
        id json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (![json isKindOfClass:NSDictionary.class]) { if (completion) completion(NO); return; }
        NSArray *items = json[@"notifications"];
        if (![items isKindOfClass:NSArray.class] || items.count == 0) { if (completion) completion(NO); return; }
        NSString *lastId = [[NSUserDefaults standardUserDefaults] stringForKey:@"ZXLastNotifId"] ?: @"";
        NSDictionary *latest = items.firstObject;
        NSString *nid = [NSString stringWithFormat:@"%@", latest[@"id"] ?: @""];
        if (nid.length > 0 && ![nid isEqualToString:lastId]) {
            [[NSUserDefaults standardUserDefaults] setObject:nid forKey:@"ZXLastNotifId"];
            if (completion) completion(YES);
            return;
        }
        if (completion) completion(NO);
    }] resume];
}

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    [UNUserNotificationCenter.currentNotificationCenter requestAuthorizationWithOptions:(UNAuthorizationOptionAlert | UNAuthorizationOptionSound | UNAuthorizationOptionBadge) completionHandler:^(BOOL granted, NSError * _Nullable error) {}];
    [application setMinimumBackgroundFetchInterval:UIApplicationBackgroundFetchIntervalMinimum];
    if (@available(iOS 13.0, *)) {
        [[BGTaskScheduler sharedScheduler] registerForTaskWithIdentifier:kJesterBgTaskId usingQueue:nil launchHandler:^(BGTask * _Nonnull task) {
            [self scheduleJesterBgRefresh];
            __block BOOL finished = NO;
            task.expirationHandler = ^{ finished = YES; };
            [self fetchNotificationsInBackgroundWithCompletion:^(BOOL hasNew) {
                if (!finished) {
                    finished = YES;
                    [task setTaskCompletedWithSuccess:YES];
                }
            }];
        }];
        [self scheduleJesterBgRefresh];
    }

    UIColor *bg = [UIColor colorWithRed:.04 green:.01 blue:.02 alpha:1];
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.backgroundColor = bg;
    ZEXInjectorVC *vc = [[ZEXInjectorVC alloc] init];
    self.window.rootViewController = vc;
    [self.window makeKeyAndVisible];
    self.window.backgroundColor = bg;
    return YES;
}

- (void)userNotificationCenter:(UNUserNotificationCenter *)center willPresentNotification:(UNNotification *)notification withCompletionHandler:(void (^)(UNNotificationPresentationOptions))completionHandler {
    if (@available(iOS 14.0, *)) {
        completionHandler(UNNotificationPresentationOptionBanner | UNNotificationPresentationOptionSound);
    } else {
        completionHandler(UNNotificationPresentationOptionAlert | UNNotificationPresentationOptionSound);
    }
}

- (void)application:(UIApplication *)application performFetchWithCompletionHandler:(void (^)(UIBackgroundFetchResult))completionHandler {
    [self fetchNotificationsInBackgroundWithCompletion:^(BOOL hasNew) {
        completionHandler(hasNew ? UIBackgroundFetchResultNewData : UIBackgroundFetchResultNoData);
    }];
}

@end
