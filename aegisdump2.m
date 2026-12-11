// aegisdump2.m — 网易云 iOS Aegis 静态密钥抓取 + 内置悬浮面板
//
// 相比 v1（只写文件、无界面）增加：
//   1. 悬浮窗内实时滚动显示 hook 到的每一条 AES key
//   2. 「导出」按钮：生成 dump 文件并直接拉起系统分享（存到文件/发微信/AirDrop）
//   3. 「清空」按钮：清内存缓冲 + 截断磁盘日志
//   4. 「复制」按钮：整份日志进剪贴板
//   5. 「候选」按钮：只看 keylen=16/32 且 inlen=48 的行（R 段特征），单独汇总
//   6. 可拖动、可折叠成小圆点，不挡 App 操作
//
// hook 方式与 v1 相同：改主镜像 __DATA 里 CCCrypt / CCCryptorCreate 的 GOT 槽。
// 不用 Logos / CydiaSubstrate —— TrollStore 非越狱，没有 Substrate。
//
// 编译：macOS + Xcode（需要 iOS SDK 里的 UIKit 头），见 Makefile。
// 不能像 v1 那样在 Linux 上用 -nostdlib 编：这个版本必须链 UIKit/Foundation。

#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>

#include <mach-o/loader.h>
#include <mach-o/dyld.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <unistd.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>

// ============================================================ 全局状态

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

static NSMutableArray<NSString *> *g_lines = nil;      // 全量环形缓冲
static NSMutableArray<NSString *> *g_cands = nil;      // 命中 R 段特征的候选行
static int g_fd = -1;                                  // 磁盘日志 fd（O_APPEND）
static char g_logPath[600];

static int g_slotsHooked = 0;                          // GOT 槽命中数
static int g_hookState = 0;                            // 0 初始化 1 就绪 2 失败
static int g_keyCount = 0;                             // 去重后的 key 条数
static int g_candCount = 0;

#define LOG_CAP   4000
#define CAND_CAP  400
#define LOG_TRIM  1000

// ============================================================ 日志

static const char HEX[] = "0123456789abcdef";

static void hexify(char *out, size_t cap, const void *p, size_t n) {
    const unsigned char *b = (const unsigned char *)p;
    size_t i, o = 0;
    for (i = 0; i < n && o + 2 < cap; i++) {
        out[o++] = HEX[b[i] >> 4];
        out[o++] = HEX[b[i] & 15];
    }
    out[o] = 0;
}

// hook 里也会走这条路径，不加锁的地方一律先拼 char buf
static void logLine(const char *msg) {
    struct timeval tv;
    struct tm tmv;
    char buf[1200];
    gettimeofday(&tv, NULL);
    localtime_r(&tv.tv_sec, &tmv);
    int n = snprintf(buf, sizeof(buf), "%02d:%02d:%02d.%03d %s",
                     tmv.tm_hour, tmv.tm_min, tmv.tm_sec,
                     (int)(tv.tv_usec / 1000), msg);
    if (n <= 0) return;
    if (n > (int)sizeof(buf) - 2) n = (int)sizeof(buf) - 2;

    if (g_fd >= 0) {
        write(g_fd, buf, (size_t)n);
        write(g_fd, "\n", 1);
    }

    if (!g_lines) return;               // objc 还没就绪（worker 里才创建）
    NSString *s = [[NSString alloc] initWithBytes:buf length:(NSUInteger)n encoding:NSUTF8StringEncoding];
    if (!s) return;
    pthread_mutex_lock(&g_lock);
    [g_lines addObject:s];
    if ((int)g_lines.count > LOG_CAP) [g_lines removeObjectsInRange:NSMakeRange(0, LOG_TRIM)];
    pthread_mutex_unlock(&g_lock);
}

static void logf_(const char *fmt, ...) {
    char buf[900];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    logLine(buf);
}

// ============================================================ key 去重

#define SEEN_MAX 512
static uint64_t g_seen[SEEN_MAX];
static int g_seenN = 0;

static uint64_t fnv(const void *p, size_t n) {
    const unsigned char *b = (const unsigned char *)p;
    uint64_t h = 1469598103934665603ULL;
    size_t i;
    for (i = 0; i < n; i++) { h ^= b[i]; h *= 1099511628211ULL; }
    return h;
}

static int seenBefore(uint64_t h) {
    int i, dup = 0;
    pthread_mutex_lock(&g_lock);
    for (i = 0; i < g_seenN; i++) if (g_seen[i] == h) { dup = 1; break; }
    if (!dup && g_seenN < SEEN_MAX) g_seen[g_seenN++] = h;
    pthread_mutex_unlock(&g_lock);
    return dup;
}

// ============================================================ 记一条 key

static void recordKey(const char *where, uint32_t alg, uint32_t options,
                      const void *key, size_t keyLen, const void *iv,
                      size_t inLen, size_t outLen) {
    if (!key || (keyLen != 16 && keyLen != 24 && keyLen != 32)) return;

    uint64_t h = fnv(key, keyLen);
    if (iv) h ^= fnv(iv, 16) * 31;
    if (seenBefore(h)) return;

    char khex[80], ivhex[40], line[600];
    hexify(khex, sizeof(khex), key, keyLen);
    if (iv) hexify(ivhex, sizeof(ivhex), iv, 16);
    else { strcpy(ivhex, "none"); }

    // R 段是 48 字节：version|sid 补到 3 个 AES 块。这两类优先级最高。
    int cand = (inLen == 48 && (keyLen == 16 || keyLen == 32));

    snprintf(line, sizeof(line), "%s[AES] %s alg=%u opt=0x%x keylen=%zu key=%s iv=%s in=%zu out=%zu",
             cand ? "★" : "", where, alg, options, keyLen, khex, ivhex, inLen, outLen);
    logLine(line);

    pthread_mutex_lock(&g_lock);
    g_keyCount++;
    if (cand) {
        g_candCount++;
        if (g_cands && (int)g_cands.count < CAND_CAP) {
            NSString *s = [[NSString alloc] initWithBytes:line length:strlen(line) encoding:NSUTF8StringEncoding];
            if (s) [g_cands addObject:s];
        }
    }
    pthread_mutex_unlock(&g_lock);
}

// ============================================================ CCCrypt 包装

typedef int (*CCCrypt_f)(uint32_t op, uint32_t alg, uint32_t options,
                         const void *key, size_t keyLen, const void *iv,
                         const void *in, size_t inLen,
                         void *out, size_t outAvail, size_t *moved);

typedef int (*CCCryptorCreate_f)(uint32_t op, uint32_t alg, uint32_t options,
                                 const void *key, size_t keyLen, const void *iv,
                                 void **cryptorRef);

static CCCrypt_f g_realCCCrypt = NULL;
static CCCryptorCreate_f g_realCreate = NULL;
static volatile int g_inHook = 0;

static int my_cccrypt(uint32_t op, uint32_t alg, uint32_t options,
                      const void *key, size_t keyLen, const void *iv,
                      const void *in, size_t inLen,
                      void *out, size_t outAvail, size_t *moved) {
    if (!g_inHook) {
        g_inHook = 1;
        recordKey("CCCrypt", alg, options, key, keyLen, iv, inLen, outAvail);
        g_inHook = 0;
    }
    return g_realCCCrypt(op, alg, options, key, keyLen, iv, in, inLen, out, outAvail, moved);
}

static int my_cccreate(uint32_t op, uint32_t alg, uint32_t options,
                       const void *key, size_t keyLen, const void *iv,
                       void **cryptorRef) {
    if (!g_inHook) {
        g_inHook = 1;
        recordKey("Create", alg, options, key, keyLen, iv, 0, 0);
        g_inHook = 0;
    }
    return g_realCreate(op, alg, options, key, keyLen, iv, cryptorRef);
}

// ============================================================ GOT 改写

static int patchSection(const struct section_64 *sec, intptr_t slide,
                        void *target, void *replacement, const char *name) {
    if (!sec->addr || !sec->size) return 0;
    uintptr_t *slots = (uintptr_t *)(uintptr_t)(sec->addr + slide);
    size_t n = sec->size / sizeof(uintptr_t), i;
    int hit = 0;
    for (i = 0; i < n; i++) {
        if (slots[i] == (uintptr_t)target) {
            uintptr_t page = (uintptr_t)&slots[i] & ~(uintptr_t)0xfff;
            mprotect((void *)page, 0x4000, PROT_READ | PROT_WRITE);
            slots[i] = (uintptr_t)replacement;
            hit++;
            logf_("  %s slot #%zu @%p -> %p", name, i, (void *)&slots[i], replacement);
        }
    }
    return hit;
}

static int walkImage(const void *hdr, intptr_t slide,
                     void *target, void *replacement, const char *name) {
    const struct mach_header_64 *mh = (const struct mach_header_64 *)hdr;
    if (!mh || mh->magic != MH_MAGIC_64) return 0;
    const uint8_t *p = (const uint8_t *)hdr + sizeof(struct mach_header_64);
    uint32_t i;
    int total = 0;
    for (i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)p;
            const struct section_64 *sec = (const struct section_64 *)(p + sizeof(struct segment_command_64));
            uint32_t j;
            for (j = 0; j < seg->nsects; j++) {
                uint32_t t = sec[j].flags & 0xff;
                if (t == S_LAZY_SYMBOL_POINTERS || t == S_NON_LAZY_SYMBOL_POINTERS)
                    total += patchSection(&sec[j], slide, target, replacement, name);
            }
        }
        p += lc->cmdsize;
    }
    return total;
}

// 未 bind 时槽里还是 __stub_helper，先调一次让 dyld 填真地址
static void forceBind(void) {
    uint8_t k[16], in[16], out[32];
    size_t moved = 0;
    int i;
    for (i = 0; i < 16; i++) { k[i] = (uint8_t)i; in[i] = (uint8_t)(i * 7); }
    if (g_realCCCrypt) g_realCCCrypt(0, 0, 0, k, 16, NULL, in, 16, out, 32, &moved);
    if (g_realCreate) { void *ref = NULL; g_realCreate(0, 0, 0, k, 16, NULL, &ref); }
}

static int installHooks(void) {
    g_realCCCrypt = (CCCrypt_f)dlsym(RTLD_DEFAULT, "CCCrypt");
    g_realCreate = (CCCryptorCreate_f)dlsym(RTLD_DEFAULT, "CCCryptorCreate");

    const void *h0 = _dyld_get_image_header(0);
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    logf_("worker | CCCrypt=%p Create=%p image0=%p slide=%ld",
          (void *)g_realCCCrypt, (void *)g_realCreate, h0, (long)slide);
    if (!g_realCCCrypt) { logLine("CCCrypt 符号未找到，hook 放弃"); return 0; }

    int hits = 0;
    if (g_realCCCrypt) hits += walkImage(h0, slide, (void *)g_realCCCrypt, (void *)my_cccrypt, "CCCrypt");
    if (g_realCreate)  hits += walkImage(h0, slide, (void *)g_realCreate, (void *)my_cccreate, "Create");

    if (hits == 0) {
        logLine("第一轮 0 命中 -> 强制触发 lazy bind 再试");
        forceBind();
        g_realCCCrypt = (CCCrypt_f)dlsym(RTLD_DEFAULT, "CCCrypt");
        g_realCreate = (CCCryptorCreate_f)dlsym(RTLD_DEFAULT, "CCCryptorCreate");
        if (g_realCCCrypt) hits += walkImage(h0, slide, (void *)g_realCCCrypt, (void *)my_cccrypt, "CCCrypt");
        if (g_realCreate)  hits += walkImage(h0, slide, (void *)g_realCreate, (void *)my_cccreate, "Create");
    }

    g_slotsHooked = hits;
    return hits;
}

// ============================================================ 悬浮面板

static UIWindow *g_win = nil;
static UIView *g_panel = nil;

@interface ADHostView : UIView
@end

@implementation ADHostView
// 全屏透明宿主：点在面板之外就直接穿透回下面的 App 窗口
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *v = [super hitTest:point withEvent:event];
    return (v == self) ? nil : v;
}
@end

@interface ADHostVC : UIViewController
@end

@implementation ADHostVC
- (void)loadView {
    ADHostView *v = [[ADHostView alloc] initWithFrame:[UIScreen mainScreen].bounds];
    v.backgroundColor = [UIColor clearColor];
    self.view = v;
}
@end

@interface ADPanel : UIView
@property (nonatomic, strong) UILabel *title;
@property (nonatomic, strong) UITextView *tv;
@property (nonatomic, strong) UIButton *btnLive, *btnExport, *btnClear, *btnCopy, *btnCand, *btnMin;
@property (nonatomic, strong) NSTimer *timer;
@property (nonatomic, assign) BOOL live;
@property (nonatomic, assign) BOOL onlyCand;
@property (nonatomic, assign) CGPoint dragStart;
@property (nonatomic, assign) NSUInteger lastCount;
- (void)showFromBadge:(UIButton *)b;
@end

static UIFont *monoFont(CGFloat size, UIFontWeight w) {
    if (@available(iOS 13.0, *)) return [UIFont monospacedSystemFontOfSize:size weight:w];
    UIFont *f = [UIFont fontWithName:@"Menlo" size:size];
    return f ?: [UIFont systemFontOfSize:size];
}

@implementation ADPanel

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (!self) return nil;
    self.backgroundColor = [UIColor colorWithWhite:0.06 alpha:0.94];
    self.layer.cornerRadius = 12;
    self.layer.borderWidth = 1;
    self.layer.borderColor = [UIColor colorWithWhite:0.35 alpha:1].CGColor;
    self.clipsToBounds = YES;

    _title = [[UILabel alloc] initWithFrame:CGRectZero];
    _title.font = monoFont(10, UIFontWeightBold);
    _title.textColor = [UIColor colorWithRed:0.4 green:1 blue:0.55 alpha:1];
    _title.text = @"AegisDump v2";
    [self addSubview:_title];

    _btnMin = [self mkButton:@"—" action:@selector(onMin)];
    _btnLive = [self mkButton:@"实时●" action:@selector(onLive)];
    _btnCand = [self mkButton:@"候选" action:@selector(onCand)];
    _btnExport = [self mkButton:@"导出" action:@selector(onExport)];
    _btnCopy = [self mkButton:@"复制" action:@selector(onCopy)];
    _btnClear = [self mkButton:@"清空" action:@selector(onClear)];

    _tv = [[UITextView alloc] initWithFrame:CGRectZero];
    _tv.backgroundColor = [UIColor colorWithWhite:0 alpha:0.55];
    _tv.textColor = [UIColor colorWithRed:0.85 green:0.95 blue:0.85 alpha:1];
    _tv.font = monoFont(9, UIFontWeightRegular);
    _tv.editable = NO;
    _tv.selectable = YES;
    _tv.textContainerInset = UIEdgeInsetsMake(4, 4, 4, 4);
    _tv.layer.cornerRadius = 6;
    [self addSubview:_tv];

    _live = YES;
    _onlyCand = NO;

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onPan:)];
    [self addGestureRecognizer:pan];

    _timer = [NSTimer scheduledTimerWithTimeInterval:0.5 target:self selector:@selector(tick) userInfo:nil repeats:YES];
    [self tick];
    return self;
}

- (UIButton *)mkButton:(NSString *)t action:(SEL)a {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    b.titleLabel.font = monoFont(10, UIFontWeightSemibold);
    [b setTitle:t forState:UIControlStateNormal];
    [b setTitleColor:[UIColor colorWithRed:0.45 green:0.9 blue:1 alpha:1] forState:UIControlStateNormal];
    b.backgroundColor = [UIColor colorWithWhite:1 alpha:0.09];
    b.layer.cornerRadius = 5;
    [b addTarget:self action:a forControlEvents:UIControlEventTouchUpInside];
    [self addSubview:b];
    return b;
}

- (void)layoutSubviews {
    [super layoutSubviews];
    CGFloat w = self.bounds.size.width, h = self.bounds.size.height;
    _title.frame = CGRectMake(10, 6, w - 60, 16);
    _btnMin.frame = CGRectMake(w - 34, 3, 30, 22);

    CGFloat bw = (w - 10 * 2 - 6 * 4) / 5.0;
    CGFloat y = 26;
    _btnLive.frame = CGRectMake(10, y, bw, 24);
    _btnCand.frame = CGRectMake(10 + (bw + 6), y, bw, 24);
    _btnExport.frame = CGRectMake(10 + (bw + 6) * 2, y, bw, 24);
    _btnCopy.frame = CGRectMake(10 + (bw + 6) * 3, y, bw, 24);
    _btnClear.frame = CGRectMake(10 + (bw + 6) * 4, y, bw, 24);

    _tv.frame = CGRectMake(8, y + 30, w - 16, h - y - 30 - 8);
}

- (void)onPan:(UIPanGestureRecognizer *)g {
    CGPoint p = [g locationInView:self.superview];
    if (g.state == UIGestureRecognizerStateBegan) {
        _dragStart = CGPointMake(p.x - self.center.x, p.y - self.center.y);
    } else if (g.state == UIGestureRecognizerStateChanged) {
        CGPoint c = CGPointMake(p.x - _dragStart.x, p.y - _dragStart.y);
        CGFloat minY = 40, maxY = self.superview.bounds.size.height - 40;
        c.y = MAX(minY, MIN(maxY, c.y));
        self.center = c;
    }
}

- (void)onMin {
    self.hidden = YES;
    UIView *badge = [self.superview viewWithTag:7701];
    badge.hidden = NO;
}

- (void)onLive {
    _live = !_live;
    [_btnLive setTitle:(_live ? @"实时●" : @"实时○") forState:UIControlStateNormal];
    [_btnLive setTitleColor:(_live ? [UIColor colorWithRed:0.4 green:1 blue:0.5 alpha:1]
                                 : [UIColor grayColor]) forState:UIControlStateNormal];
    [self tick];
}

- (void)onCand {
    _onlyCand = !_onlyCand;
    [_btnCand setTitleColor:(_onlyCand ? [UIColor colorWithRed:1 green:0.85 blue:0.3 alpha:1]
                                       : [UIColor colorWithRed:0.45 green:0.9 blue:1 alpha:1])
                   forState:UIControlStateNormal];
    [self render];
}

- (void)onCopy {
    NSMutableString *all = [NSMutableString string];
    pthread_mutex_lock(&g_lock);
    for (NSString *s in g_lines) [all appendFormat:@"%@\n", s];
    pthread_mutex_unlock(&g_lock);
    [UIPasteboard generalPasteboard].string = all;
    _title.text = [NSString stringWithFormat:@"已复制 %lu 行", (unsigned long)g_lines.count];
}

- (void)onClear {
    pthread_mutex_lock(&g_lock);
    [g_lines removeAllObjects];
    [g_cands removeAllObjects];
    g_keyCount = 0; g_candCount = 0; g_seenN = 0;
    pthread_mutex_unlock(&g_lock);
    if (g_fd >= 0) { ftruncate(g_fd, 0); lseek(g_fd, 0, SEEK_SET); }
    logLine("=== 日志已清空 ===");
    [self render];
}

- (void)onExport {
    NSMutableString *out = [NSMutableString string];
    pthread_mutex_lock(&g_lock);
    NSArray *cands = [g_cands copy];
    NSArray *lines = [g_lines copy];
    pthread_mutex_unlock(&g_lock);

    [out appendString:@"# AegisDump v2\n"];
    [out appendFormat:@"time: %@\n", [NSDate date]];
    [out appendFormat:@"hook: %@  slots=%d  keys=%d  candidates=%d\n",
        (g_hookState == 1 ? @"READY" : (g_hookState == 2 ? @"FAILED" : @"INIT")),
        g_slotsHooked, g_keyCount, g_candCount];
    [out appendString:@"\n=== CANDIDATES (keylen 16/32, inlen 48) ===\n"];
    if (cands.count == 0) [out appendString:@"(none)\n"];
    for (NSString *s in cands) [out appendFormat:@"%@\n", s];
    [out appendString:@"\n=== FULL LOG ===\n"];
    for (NSString *s in lines) [out appendFormat:@"%@\n", s];

    NSDateFormatter *df = [NSDateFormatter new];
    df.dateFormat = @"yyyyMMdd-HHmmss";
    NSString *name = [NSString stringWithFormat:@"dump-%@.log", [df stringFromDate:[NSDate date]]];
    NSString *dir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    NSString *path = [dir stringByAppendingPathComponent:name];

    NSError *err = nil;
    BOOL ok = [out writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&err];
    if (!ok) {
        logf_("导出失败: %s", err.localizedDescription.UTF8String ?: "unknown");
        return;
    }
    logf_("已导出 %s (%lu 字节)", path.UTF8String, (unsigned long)out.length);

    UIActivityViewController *av = [[UIActivityViewController alloc]
        initWithActivityItems:@[[NSURL fileURLWithPath:path]] applicationActivities:nil];
    UIViewController *vc = g_win.rootViewController;
    while (vc.presentedViewController) vc = vc.presentedViewController;
    if (av.popoverPresentationController) {
        av.popoverPresentationController.sourceView = _btnExport;
        av.popoverPresentationController.sourceRect = _btnExport.bounds;
    }
    [vc presentViewController:av animated:YES completion:nil];
}

- (void)render {
    NSString *text;
    pthread_mutex_lock(&g_lock);
    NSArray *src = _onlyCand ? [g_cands copy] : [g_lines copy];
    pthread_mutex_unlock(&g_lock);

    NSUInteger n = src.count;
    NSUInteger from = (n > 300) ? n - 300 : 0;   // 界面只渲染尾部 300 行，全量在文件里
    NSMutableString *sb = [NSMutableString string];
    for (NSUInteger i = from; i < n; i++) [sb appendFormat:@"%@\n", src[i]];
    if (sb.length == 0) [sb appendString:(_onlyCand ? @"（还没有 48 字节的候选）" : @"等待 hook 触发…")];
    text = sb;

    if (![text isEqualToString:_tv.text]) {
        _tv.text = text;
        if (_live) {
            NSRange r = NSMakeRange(_tv.text.length, 0);
            [_tv scrollRangeToVisible:r];
        }
    }
    _title.text = [NSString stringWithFormat:@"AegisDump v2 · %@ · %d key / %d 候选",
                   (g_hookState == 1 ? @"READY" : (g_hookState == 2 ? @"FAILED" : @"INIT")),
                   g_keyCount, g_candCount];
    _title.textColor = (g_hookState == 2) ? [UIColor redColor]
                                          : [UIColor colorWithRed:0.4 green:1 blue:0.55 alpha:1];
}

- (void)tick {
    pthread_mutex_lock(&g_lock);
    NSUInteger nc = g_lines.count;
    NSUInteger cc = g_cands.count;
    pthread_mutex_unlock(&g_lock);
    NSUInteger sig = _onlyCand ? cc : nc;
    if (_live || sig != _lastCount) {
        _lastCount = sig;
        [self render];
    }
}

- (void)showFromBadge:(UIButton *)b {
    self.hidden = NO;
    b.hidden = YES;
}

@end

// ============================================================ 建窗口

static void showUI(void) {
    if (g_win) return;

    id scene = nil;
    if (@available(iOS 13.0, *)) {
        for (UIScene *s in [UIApplication sharedApplication].connectedScenes) {
            if ([s isKindOfClass:[UIWindowScene class]] && s.activationState == UISceneActivationStateForegroundActive) {
                scene = (UIWindowScene *)s;
                break;
            }
        }
    } else {
        scene = nil;
    }

    CGRect sb = [UIScreen mainScreen].bounds;
    UIWindow *w = [[UIWindow alloc] initWithFrame:sb];
    if (@available(iOS 13.0, *)) { if (scene) w.windowScene = scene; }
    w.windowLevel = UIWindowLevelAlert + 8;
    w.backgroundColor = [UIColor clearColor];
    w.rootViewController = [ADHostVC new];
    g_win = w;

    UIEdgeInsets ins = UIEdgeInsetsZero;
    if (@available(iOS 11.0, *)) ins = w.safeAreaInsets;
    CGFloat top = ins.top + 6;
    CGFloat pw = sb.size.width - 16;
    CGFloat ph = MIN(320.0, sb.size.height * 0.46);

    ADPanel *p = [[ADPanel alloc] initWithFrame:CGRectMake(8, top, pw, ph)];
    p.tag = 7700;
    g_panel = p;
    [w.rootViewController.view addSubview:p];

    UIButton *badge = [UIButton buttonWithType:UIButtonTypeSystem];
    badge.tag = 7701;
    badge.frame = CGRectMake(sb.size.width - 54, top, 46, 46);
    badge.backgroundColor = [UIColor colorWithWhite:0.06 alpha:0.9];
    badge.layer.cornerRadius = 23;
    badge.layer.borderWidth = 1;
    badge.layer.borderColor = [UIColor colorWithRed:0.4 green:1 blue:0.55 alpha:1].CGColor;
    badge.titleLabel.font = monoFont(11, UIFontWeightBold);
    [badge setTitle:@"AD" forState:UIControlStateNormal];
    [badge setTitleColor:[UIColor colorWithRed:0.4 green:1 blue:0.55 alpha:1] forState:UIControlStateNormal];
    [badge addTarget:g_panel action:@selector(showFromBadge:) forControlEvents:UIControlEventTouchUpInside];
    badge.hidden = YES;
    [w.rootViewController.view addSubview:badge];

    w.hidden = NO;
}

// ============================================================ 后台线程

static void *worker(void *arg) {
    (void)arg;
    usleep(1200000);            // 等 App 起来，dyld 把 main image 的 rebase/bind 做完

    @autoreleasepool {
        g_lines = [NSMutableArray array];
        g_cands = [NSMutableArray array];

        int hits = installHooks();
        g_hookState = hits ? 1 : 2;
        if (hits) logLine("HOOK READY：去点开一个视频广告，面板会实时出 key");
        else      logLine("HOOK FAILED：主镜像里没找到 CCCrypt 的 GOT 槽，把日志发我");

        dispatch_async(dispatch_get_main_queue(), ^{
            @try { showUI(); }
            @catch (NSException *e) { logf_("showUI 异常: %s", e.reason.UTF8String ?: ""); }
        });

        // dyld 后续可能把槽改回去，定时复核
        int r;
        for (r = 0; r < 2400; r++) {
            usleep(3000000);
            const void *h0 = _dyld_get_image_header(0);
            intptr_t slide = _dyld_get_image_vmaddr_slide(0);
            if (g_realCCCrypt) walkImage(h0, slide, (void *)g_realCCCrypt, (void *)my_cccrypt, "CCCrypt");
            if (g_realCreate) walkImage(h0, slide, (void *)g_realCreate, (void *)my_cccreate, "Create");
        }
    }
    return NULL;
}

__attribute__((constructor))
static void boot(void) {
    // constructor 里只碰 libc：getenv / open / snprintf / pthread_create。
    // 不碰 objc、不碰 dispatch、不碰 UIKit —— 这是 v1 就验证过的安全路径。
    const char *home = getenv("HOME");
    if (!home) home = "/var/mobile";
    snprintf(g_logPath, sizeof(g_logPath), "%s/Documents/aegisdump2.log", home);
    g_fd = open(g_logPath, O_WRONLY | O_CREAT | O_APPEND, 0644);
    logf_("boot v2 path=%s fd=%d", g_logPath, g_fd);

    pthread_t tid = NULL;
    int rc = pthread_create(&tid, NULL, worker, NULL);
    logf_("pthread_create rc=%d", rc);
}
