// Deterministic resolver tests the parallel scanner's durable contiguous frontier.
#define WQ_ACCESS_TESTING 1
#define fsgetpath WQFixtureGetPath
#import "../WQAccess.m"
#undef fsgetpath
#include <stdlib.h>
#include <signal.h>
SecTaskRef SecTaskCreateFromSelf(CFAllocatorRef allocator) { (void)allocator; return NULL; }
CFTypeRef SecTaskCopyValueForEntitlement(SecTaskRef task, CFStringRef entitlement, CFErrorRef *error)
{ (void)task; (void)entitlement; (void)error; return NULL; }
static NSString *mode;
static _Atomic unsigned long calls;
static dispatch_semaphore_t blockedWorkerGate;
static dispatch_once_t blockedWorkerGateOnce;

static void waitForPeerCheckpoint(void)
{
    dispatch_once(&blockedWorkerGateOnce, ^{ blockedWorkerGate = dispatch_semaphore_create(0); });
    if (dispatch_semaphore_wait(blockedWorkerGate, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC)) != 0) {
        fprintf(stderr, "FAIL: peer worker did not commit a checkpoint within 30 seconds\n");
        fflush(stderr);
        _exit(26);
    }
}

static BOOL waitForChild(NSTask *task, NSString *childMode)
{
    dispatch_semaphore_t exited = dispatch_semaphore_create(0);
    task.terminationHandler = ^(NSTask *__unused terminatedTask) { dispatch_semaphore_signal(exited); };
    if (dispatch_semaphore_wait(exited, dispatch_time(DISPATCH_TIME_NOW, 45 * NSEC_PER_SEC)) == 0) return YES;

    fprintf(stderr, "TIMEOUT: child mode=%s exceeded 45 seconds; sending TERM\n", childMode.UTF8String);
    fflush(stderr);
    if (task.isRunning) [task terminate];
    if (dispatch_semaphore_wait(exited, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC)) != 0) {
        pid_t processID = task.processIdentifier;
        if (task.isRunning && processID > 0) kill(processID, SIGKILL);
        [task waitUntilExit];
    }
    return NO;
}
ssize_t WQFixtureGetPath(char *buffer, size_t size, fsid_t *fsid, uint64_t inode)
{
    (void)fsid;
    atomic_fetch_add(&calls, 1);
    if (([mode isEqual:@"prefix-crash"] && inode == 32769) || ([mode isEqual:@"gap-crash"] && inode == 1)) {
        // The parent worker exits after a peer commits the other chunk.
        waitForPeerCheckpoint();
    }
    if ([mode isEqual:@"prefix-resume"] && inode > 1 && inode < 32769) {
        fprintf(stderr, "FAIL: committed prefix was scanned again\n"); _exit(2);
    }
    NSString *path = inode == 1 ? @"/checkpoint-root/first" : inode == 40000 ? @"/checkpoint-root/second" : nil;
    if (!path) { errno = ENOENT; return -1; }
    strlcpy(buffer, path.UTF8String, size);
    return (ssize_t)strlen(buffer);
}
static void check(BOOL ok, NSString *name)
{
    if (!ok) { fprintf(stderr, "FAIL: %s\n", name.UTF8String); exit(1); }
    printf("PASS: %s\n", name.UTF8String);
    fflush(stdout);
}
static void run(NSString *argument, int expected)
{
    NSTask *task = [NSTask new];
    task.executableURL = [NSURL fileURLWithPath:NSProcessInfo.processInfo.arguments[0]];
    task.arguments = @[argument];
    fprintf(stderr, "PHASE: launch child mode=%s expected-status=%d\n", argument.UTF8String, expected);
    fflush(stderr);
    check([task launchAndReturnError:nil], @"launch inode scan process");
    check(waitForChild(task, argument), [NSString stringWithFormat:@"child mode %@ exits within limit", argument]);
    fprintf(stderr, "PHASE: child mode=%s exited status=%d\n", argument.UTF8String, task.terminationStatus);
    fflush(stderr);
    check(task.terminationStatus == expected, argument);
}
int main(int argc, const char *argv[])
{
    @autoreleasepool {
        NSString *key = @"inodes:/checkpoint-root";
        if (argc > 1) {
            mode = @(argv[1]);
            fprintf(stderr, "PHASE: begin inode scan mode=%s\n", mode.UTF8String);
            fflush(stderr);
            fsid_t fsid = {{1, 2}};
            NSArray *found = wq_scan_children(fsid, 1, 65536, @[@"/checkpoint-root"], nil, QOS_CLASS_UTILITY, NO,
                ^(int64_t __unused done, int64_t __unused total, const NSUInteger *__unused counts) {
                    if ([mode hasSuffix:@"crash"]) {
                        fprintf(stderr, "PHASE: checkpoint progress reached in mode=%s; exiting for crash fixture\n", mode.UTF8String);
                        fflush(stderr);
                        _exit(25);
                    }
                }, nil);
            check([found.firstObject count] == 2, @"resume merges hits without omission or double counting");
            if ([mode isEqual:@"prefix-resume"]) check(atomic_load(&calls) < 33000, @"committed prefix is not re-executed");
            if ([mode isEqual:@"gap-resume"]) check(atomic_load(&calls) < 33000, @"only the missing chunk is replayed; completed later range is reused");
            return 0;
        }
        for (NSString *kind in @[@"prefix", @"gap"]) {
            fprintf(stderr, "PHASE: prepare %s-crash checkpoint\n", kind.UTF8String);
            fflush(stderr);
            WQScanJournalRemove(key);
            run([kind stringByAppendingString:@"-crash"], 25);
            NSDictionary *saved = WQScanJournalLoad(key);
            check([saved[@"next"] longLongValue] == ([kind isEqual:@"prefix"] ? 32769 : 1), @"checkpoint advances only over contiguous completed ranges");
            run([kind stringByAppendingString:@"-resume"], 0);
        }
        // A corrupt payload must fall back to scanning, never skip a range.
        fprintf(stderr, "PHASE: corrupt-checkpoint fallback\n");
        fflush(stderr);
        WQScanJournalSave(key, @{@"next": @"invalid", @"found": @"invalid"});
        run(@"corrupt-resume", 0);
        WQScanJournalRemove(key);
        puts("All inode checkpoint tests passed.");
    }
    return 0;
}
