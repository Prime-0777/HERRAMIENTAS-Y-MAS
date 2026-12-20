// Deterministic resolver tests the parallel scanner's durable contiguous frontier.
#define WQ_ACCESS_TESTING 1
#define fsgetpath WQFixtureGetPath
#import "../WQAccess.m"
#undef fsgetpath
#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
#include <signal.h>
#include <string.h>
#include <sys/types.h>
SecTaskRef SecTaskCreateFromSelf(CFAllocatorRef allocator) { (void)allocator; return NULL; }
CFTypeRef SecTaskCopyValueForEntitlement(SecTaskRef task, CFStringRef entitlement, CFErrorRef *error)
{ (void)task; (void)entitlement; (void)error; return NULL; }
static NSString *mode;
static _Atomic unsigned long calls;
static _Atomic BOOL peerCheckpointReached;
static _Atomic unsigned startChunkMask;
static dispatch_semaphore_t blockedWorkerGate;
static dispatch_semaphore_t startChunkGate;
static dispatch_once_t blockedWorkerGateOnce;

static void prepareWorkerGates(void)
{
    dispatch_once(&blockedWorkerGateOnce, ^{
        blockedWorkerGate = dispatch_semaphore_create(0);
        startChunkGate = dispatch_semaphore_create(0);
    });
}

static void waitForBothChunks(uint64_t inode)
{
    if (inode != 1 && inode != 32769) return;
    prepareWorkerGates();
    unsigned bit = inode == 1 ? 1u : 2u;
    unsigned previous = atomic_fetch_or_explicit(&startChunkMask, bit, memory_order_acq_rel);
    if (previous & bit) return;
    if ((previous | bit) == 3u) {
        dispatch_semaphore_signal(startChunkGate);
        dispatch_semaphore_signal(startChunkGate);
    }
    if (dispatch_semaphore_wait(startChunkGate, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC)) != 0) {
        fprintf(stderr, "FAIL: both scan chunks did not start within 30 seconds\n");
        fflush(stderr);
        _exit(26);
    }
}

static void waitForPeerCheckpoint(void)
{
    prepareWorkerGates();
    if (dispatch_semaphore_wait(blockedWorkerGate, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC)) != 0) {
        fprintf(stderr, "FAIL: peer worker did not commit a checkpoint within 30 seconds\n");
        fflush(stderr);
        _exit(26);
    }
    if (atomic_load_explicit(&peerCheckpointReached, memory_order_acquire)) _exit(25);
}

static BOOL waitForChild(NSTask *task, NSString *childMode)
{
    dispatch_semaphore_t exited = dispatch_semaphore_create(0);
    task.terminationHandler = ^(NSTask *__unused terminatedTask) { dispatch_semaphore_signal(exited); };
    if (dispatch_semaphore_wait(exited, dispatch_time(DISPATCH_TIME_NOW, 45 * NSEC_PER_SEC)) == 0) return YES;

    fprintf(stderr, "TIMEOUT: child mode=%s exceeded 45 seconds; sending TERM\n", childMode.UTF8String);
    fflush(stderr);
    if (task.isRunning) [task terminate];
    if (dispatch_semaphore_wait(exited, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC)) == 0) {
        fprintf(stderr, "TIMEOUT: child mode=%s exited after TERM with status=%d\n",
                childMode.UTF8String, task.terminationStatus);
        fflush(stderr);
        return NO;
    }

    pid_t processID = task.processIdentifier;
    if (task.isRunning && processID > 0 && kill(processID, SIGKILL) != 0 && errno != ESRCH) {
        fprintf(stderr, "ERROR: could not send SIGKILL to child mode=%s: %s\n",
                childMode.UTF8String, strerror(errno));
        fflush(stderr);
    }
    if (dispatch_semaphore_wait(exited, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) != 0) {
        fprintf(stderr, "ERROR: child mode=%s did not report termination after SIGKILL\n", childMode.UTF8String);
        fflush(stderr);
        return NO;
    }
    fprintf(stderr, "TIMEOUT: child mode=%s exited after SIGKILL with status=%d\n",
            childMode.UTF8String, task.terminationStatus);
    fflush(stderr);
    return NO;
}
ssize_t WQFixtureGetPath(char *buffer, size_t size, fsid_t *fsid, uint64_t inode)
{
    (void)fsid;
    atomic_fetch_add(&calls, 1);
    if ([mode hasSuffix:@"crash"]) waitForBothChunks(inode);
    if (([mode isEqual:@"prefix-crash"] && inode == 32769) || ([mode isEqual:@"gap-crash"] && inode == 1)) {
        // The peer's checkpoint callback releases this worker and exits the process.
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
            if ([mode hasSuffix:@"crash"]) prepareWorkerGates();
            fsid_t fsid = {{1, 2}};
            NSArray *found = wq_scan_children(fsid, 1, 65536, @[@"/checkpoint-root"], nil, QOS_CLASS_UTILITY, NO,
                ^(int64_t __unused done, int64_t __unused total, const NSUInteger *__unused counts) {
                    if ([mode hasSuffix:@"crash"]) {
                        fprintf(stderr, "PHASE: checkpoint progress reached in mode=%s; exiting for crash fixture\n", mode.UTF8String);
                        fflush(stderr);
                        atomic_store_explicit(&peerCheckpointReached, YES, memory_order_release);
                        dispatch_semaphore_signal(blockedWorkerGate);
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
            if ([kind isEqual:@"gap"]) {
                BOOL savedLaterRange = NO;
                for (id range in [saved[@"ranges"] isKindOfClass:NSArray.class] ? saved[@"ranges"] : @[]) {
                    if (![range isKindOfClass:NSArray.class] || [range count] != 2 ||
                        ![range[0] isKindOfClass:NSNumber.class] || ![range[1] isKindOfClass:NSNumber.class]) continue;
                    if ([range[0] longLongValue] == 32769 && [range[1] longLongValue] == 65536) {
                        savedLaterRange = YES;
                        break;
                    }
                }
                check(savedLaterRange, @"gap checkpoint preserves the completed second range");
            }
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
