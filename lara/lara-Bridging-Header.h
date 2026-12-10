//
//  lara-Bridging-Header.h
//  lara
//

@import UIKit;
#import <Foundation/Foundation.h>

#import "darksword.h"
#import "offsets.h"
#import "utils.h"
#import "vnode.h"
#import "apfs.h"
#import "vfs.h"
#import "sbx.h"
#import "IconServices.h"
#import "rc.h"
#import "RemoteCall.h"
#import "decrypt.h"
#import "persistence.h"
#import "ota.h"
#import "screentime.h"

/* Route 1 code-sign test (see PLAN.md) */
int route1_codesign_test(void);
const char *route1_last_result(void);

#import <zlib.h>

long findcachedataoff(const char *mgkey);
void LaraClearIconCache(void);

@interface UIDevice(Private)
+ (BOOL)_hasHomeButton;
@end

void test(NSString *path);

NS_ASSUME_NONNULL_BEGIN

@interface VarCleanBridge : NSObject

+ (NSDictionary *)loadRulesNamed:(NSString *)resourceName
                        inBundle:(NSBundle *)bundle
                           error:(NSError * _Nullable * _Nullable)error;

+ (BOOL)probePathExists:(NSString *)path
            isDirectory:(BOOL *)isDirectory
              isSymlink:(BOOL *)isSymlink;

@end

NS_ASSUME_NONNULL_END

/* UAT Dekker-lock test (see PLAN.md section 20) */
int uat_stress_test(int seconds);
const char *uat_last_result(void);

/* UAT Dekker-lock test, v2 (see PLAN.md section 26) */
int uat_stress_test(int seconds);
int uat_dump(void);
const char *uat_last_result(void);

/* UAT Dekker-lock test, v4 (see PLAN.md section 30) */
int uat_stress_test(int seconds);
int uat_dump(void);
const char *uat_last_result(void);

/* UAT Dekker-lock test, v6: marker detector, see PLAN.md section 33 */
int uat_stress_test(int seconds);
int uat_dump(void);
const char *uat_last_result(void);
/* UAT Dekker-lock test, v7: marker detector, one summary line for the screen */
int uat_stress_test(int seconds);
int uat_dump(void);
const char *uat_last_result(void);
const char *uat_last_summary(void);

/* UAT stress test, v12: live text for the screen and the run state */
int uat_stress_test(int seconds);
int uat_dump(void);
const char *uat_last_result(void);
const char *uat_last_summary(void);
const char *uat_progress(void);
int uat_is_running(void);

/* GPU/UAT probe v13: AGX + Metal + UAT context task-death race */
int gpu_uat_probe(int seconds);
int gpu_uat_worker_main(int fd);
int gpu_uat_worker_run(void);
int gpu_maybe_run_helper(void);
const char *gpu_uat_progress(void);
const char *gpu_uat_last_summary(void);
int gpu_uat_is_running(void);