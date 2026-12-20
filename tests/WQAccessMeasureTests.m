// Measures a temp tree through the real implementation, including unreadable
// subtrees and cancellation. Fixtures are disposable and under $TMPDIR.
#define WQ_ACCESS_TESTING 1
#import "../WQAccess.m"
#include <stdlib.h>
#include <sys/stat.h>

SecTaskRef SecTaskCreateFromSelf(CFAllocatorRef allocator) { (void)allocator; return NULL; }
CFTypeRef SecTaskCopyValueForEntitlement(SecTaskRef task, CFStringRef entitlement, CFErrorRef *error)
{ (void)task; (void)entitlement; (void)error; return NULL; }

static void check(BOOL ok, NSString *name)
{
    if (!ok) { fprintf(stderr, "FAIL: %s (errno %d)\n", name.UTF8String, errno); exit(1); }
    printf("PASS: %s\n", name.UTF8String);
}
static NSData *bytes(NSString *text) { return [text dataUsingEncoding:NSUTF8StringEncoding]; }
static void put(NSString *path, NSString *text) { check([bytes(text) writeToFile:path atomically:YES], @"write temp file"); }
// What the measurement counts since #110: the space on disk, not the length.
static unsigned long long disk(NSString *path)
{
    struct stat st;
    check(lstat(path.fileSystemRepresentation, &st) == 0, @"stat a fixture");
    return wq_allocated_size(&st);
}
static void mkdirs(NSString *path) { check([NSFileManager.defaultManager createDirectoryAtPath:path withIntermediateDirectories:YES attributes:nil error:nil], @"create temp tree"); }

int main(void)
{
    @autoreleasepool {
        NSFileManager *fm = NSFileManager.defaultManager;
        NSString *base = [WQCanonicalVarPath(NSTemporaryDirectory().stringByResolvingSymlinksInPath) stringByAppendingPathComponent:
                          [@"WQAccessMeasureTests-" stringByAppendingString:NSUUID.UUID.UUIDString]];
        mkdirs(base);
        @try {
            mkdirs([base stringByAppendingPathComponent:@"nested"]);
            put([base stringByAppendingPathComponent:@"one"], @"12345");
            put([base stringByAppendingPathComponent:@"nested/two"], @"1234567");
            put([base stringByAppendingPathComponent:@"nested/empty"], @"");
            check(symlink([base stringByAppendingPathComponent:@"one"].fileSystemRepresentation,
                          [base stringByAppendingPathComponent:@"link"].fileSystemRepresentation) == 0, @"create symlink fixture");
            const unsigned long long small = disk([base stringByAppendingPathComponent:@"one"]) +
                disk([base stringByAppendingPathComponent:@"nested/two"]) + disk([base stringByAppendingPathComponent:@"nested/empty"]);
            unsigned long long size = 0;
            check(wq_measure_tree(base, nil, &size) == WQMeasureResultKnown && size == small,
                  @"known tree sums regular files' space on disk without following links");
            check(wq_measure_tree([base stringByAppendingPathComponent:@"absent"], nil, &size) == WQMeasureResultMissing,
                  @"missing tree is distinct from an empty one");
            WQScanCancellation *cancellation = [WQScanCancellation new];
            [cancellation cancel];
            check(wq_measure_tree(base, cancellation, &size) == WQMeasureResultCancelled,
                  @"cancelled measurement is explicit");

            NSString *secret = [base stringByAppendingPathComponent:@"secret"];
            mkdirs(secret);
            put([secret stringByAppendingPathComponent:@"hidden"], @"1234567890");
            check(chmod(secret.fileSystemRepresentation, 0000) == 0, @"make subtree unreadable");
            @try {
                size = 0;
                check(wq_measure_tree(base, nil, &size) == WQMeasureResultLimited,
                      @"unreadable subtree marks the whole measurement limited");
                check(size == small, @"limited measurement still reports the readable bytes");
            } @finally {
                chmod(secret.fileSystemRepresentation, 0700);
            }
            // Both directory readers (the bulk call, and readdir for a volume
            // without it) give the same answers, also for a folder too large
            // for one bulk call and for names that need more than ASCII.
            NSString *many = [base stringByAppendingPathComponent:@"many"];
            mkdirs([many stringByAppendingPathComponent:@"sub/deeper"]);
            unsigned long long expected = 0;
            for (int i = 0; i < 4000; i++) {
                NSString *name = [NSString stringWithFormat:@"file-with-a-fairly-long-name-to-fill-the-buffer-%04d-äöü-文件.dat", i];
                NSString *text = [@"" stringByPaddingToLength:(NSUInteger)(i % 7) withString:@"x" startingAtIndex:0];
                NSString *file = [many stringByAppendingPathComponent:name];
                check([bytes(text) writeToFile:file atomically:NO], @"write one of many files");
                expected += disk(file);
            }
            put([many stringByAppendingPathComponent:@"sub/deeper/last"], @"123");
            expected += disk([many stringByAppendingPathComponent:@"sub/deeper/last"]);
            const unsigned long long hidden = disk([secret stringByAppendingPathComponent:@"hidden"]);
            check(symlink("sub", [many stringByAppendingPathComponent:@"link-to-folder"].fileSystemRepresentation) == 0, @"create folder link");
            check(mkfifo([many stringByAppendingPathComponent:@"pipe"].fileSystemRepresentation, 0600) == 0, @"create pipe");
            // Readers 2 and 3: the bulk call fails, for the whole folder after
            // its first batch or for single entries (0.9.40 showed "size
            // unavailable" for Alipay); the stat fallback gives the same totals.
            for (int reader = 0; reader < 4; reader++) {
                wq_test_measure_without_bulk = reader == 1;
                wq_test_measure_bulk_failure = reader >= 2 ? reader - 1 : 0;
                NSString *which = @[@"bulk reader", @"readdir reader", @"bulk call failing halfway", @"bulk entries failing"][reader];
                size = 0;
                check(wq_measure_tree(many, nil, &size) == WQMeasureResultKnown && size == expected,
                      [which stringByAppendingString:@": 4000 files, a subfolder, a folder link and a pipe"]);
                size = 0;
                check(wq_measure_tree(base, nil, &size) == WQMeasureResultKnown && size == expected + small + hidden,
                      [which stringByAppendingString:@": the whole tree"]);
                unsigned long long resumable = 0;
                check(wq_measure_tree_resumable(many, @"measure-test", NSUUID.UUID.UUIDString, nil, &resumable,
                                                ^(void (^work)(void)) { work(); }) == WQMeasureResultKnown && resumable == expected,
                      [which stringByAppendingString:@": the resumable measurement agrees"]);
                check(chmod(secret.fileSystemRepresentation, 0000) == 0, @"make subtree unreadable again");
                size = 0;
                WQMeasureResult limitedResult = wq_measure_tree(base, nil, &size);
                chmod(secret.fileSystemRepresentation, 0700);
                check(limitedResult == WQMeasureResultLimited && size == expected + small,
                      [which stringByAppendingString:@": an unreadable subfolder limits the result and the rest is counted"]);
            }
            wq_test_measure_without_bulk = NO;
            wq_test_measure_bulk_failure = 0;
            // A sparse file (a disk image, #110): 1 GB long, 1 MB written. Both
            // readers count the space it takes, not its length.
            NSString *sparseDir = [base stringByAppendingPathComponent:@"sparse"];
            mkdirs(sparseDir);
            NSString *image = [sparseDir stringByAppendingPathComponent:@"root.ext4"];
            int imageFd = open(image.fileSystemRepresentation, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            check(imageFd >= 0, @"create sparse fixture");
            const off_t length = 1LL << 30;
            check(ftruncate(imageFd, length) == 0, @"make the fixture 1 GB long");
            NSMutableData *written = [NSMutableData dataWithLength:1 << 20];
            memset(written.mutableBytes, 'x', written.length);
            check(pwrite(imageFd, written.bytes, written.length, 0) == (ssize_t)written.length && fsync(imageFd) == 0, @"write 1 MB into it");
            close(imageFd);
            struct stat imageStat;
            check(lstat(image.fileSystemRepresentation, &imageStat) == 0 && imageStat.st_size == length, @"the fixture is 1 GB long");
            const unsigned long long onDisk = wq_allocated_size(&imageStat);
            check(onDisk >= written.length && onDisk < (unsigned long long)length / 2, @"the fixture is sparse on this volume");
            for (int reader = 0; reader < 2; reader++) {
                wq_test_measure_without_bulk = reader == 1;
                size = 0;
                check(wq_measure_tree(sparseDir, nil, &size) == WQMeasureResultKnown && size == onDisk,
                      reader ? @"readdir reader: a sparse file counts its space on disk" : @"bulk reader: a sparse file counts its space on disk");
            }
            wq_test_measure_without_bulk = NO;
            check(unlink(image.fileSystemRepresentation) == 0, @"remove sparse fixture");
            // A folder link is never measured as a folder, also as the root.
            check(wq_measure_tree([many stringByAppendingPathComponent:@"link-to-folder"], nil, &size) == WQMeasureResultLimited,
                  @"a link as the root is not followed");
            check(wq_measure_tree([base stringByAppendingPathComponent:@"one"], nil, &size) == WQMeasureResultLimited,
                  @"a file as the root is not a tree");
        } @finally {
            [fm removeItemAtPath:base error:nil];
        }
        // The in-memory log is bounded: the oldest lines go, whole lines only.
        for (int i = 0; i < 2000; i++) wq_log(@"bounded log line %04d", i);
        NSString *logText = wq_log_text();
        check(logText.length < kWQLogMaxLength * 2 && [logText hasPrefix:@"("] && [logText containsString:@"earlier lines left out)\nbounded log line "] &&
              [logText hasSuffix:@"bounded log line 1999\n"] && ![logText containsString:@"bounded log line 0000"],
              @"log keeps the newest lines and says how many were left out");
        puts("All WQAccess measure regression tests passed.");
    }
    return 0;
}
