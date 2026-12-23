#import <Foundation/Foundation.h>
#import "WQAccess.h"
#import "WQHotdog.h"
#import "WQLaunchServices.h"

#ifdef __cplusplus
extern "C" {
#endif

// Compatibility bridge backed 100% by WQFiles (WQAccess + WQHotdog + WQLaunchServices)
BOOL FFWorseQuerySupported(void);
BOOL FFWorseQueryPrepare(void);
int64_t FFWorseQueryGrantPath(NSString *path, BOOL allowMissing);
BOOL FFWorseQueryHasSandboxAccess(void);
NSString *FFWorseQueryStatusText(void);
NSString *FFWorseQueryFailureReason(void);
NSString *FFWorseQueryDataContainerCandidate(NSString *bundleId);
NSString * _Nullable FFWorseQueryExpectedBundleID(void);
void FFWorseQueryResetFailure(void);

BOOL FFKernelExploitSupported(void);
void FFKernelExploitPrepareAsync(void);
BOOL FFKernelExploitHasSandboxAccess(void);
NSString *FFKernelExploitStatusText(void);

BOOL bs_grant_ok(const char *target);
void bs_grant(const char *target);
const char *bs_last_error(void);
bool bs_has_carrier(void);
bool bs_save_carrier_url(NSURL *url, NSString **errOut);

#ifdef __cplusplus
}
#endif
