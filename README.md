# aegisdump.dylib v2 —— 网易云 iOS Aegis 静态密钥抓取（带悬浮面板）

v1 只写文件没界面。v2 在 App 里挂一个悬浮面板：实时滚动、导出、清空、复制、只看候选。
hook 目标不变：`CCCrypt` + `CCCryptorCreate` 的 key。

产物：`aegisdump.dylib`，install_name `@executable_path/Frameworks/aegisdump.dylib`。

---

## 装

1. TrollFools → 网易云音乐 → **把旧的 `aegisdump.dylib` 删掉**（v1 还挂着的话，
   v2 扫 GOT 时槽里已经是 v1 的地址，找不到真 `CCCrypt`，会直接 FAILED）
2. 添加 `aegisdump.dylib` → 应用
3. 打开网易云，**等 2 秒**，屏幕上方出现深色面板，标题显示 `READY`

**文件名不要改**，改了就 dyld 找不到，App 闪退。

---

## 面板怎么用

标题行：`AegisDump v2 · READY · 12 key / 0 候选`
- `READY` = hook 装好了；`FAILED` = 没找到 GOT 槽（截图日志发我，改 inline hook）
- `key` = 去重后的 AES key 条数；`候选` = 命中 48 字节 R 段特征的条数

按钮：

| 按钮 | 作用 |
|---|---|
| `实时●` | 开/关自动滚到底部（关掉之后可以往上翻历史） |
| `候选` | 只看 `keylen=16/32` 且 `in=48` 的行 —— 这几条就是 Aegis 静态密钥，行首带 `★` |
| `导出` | 写 `Documents/dump-<时间>.log` 并拉起系统分享（存到「文件」/ 发微信 / AirDrop） |
| `复制` | 整份日志进剪贴板，粘到微信发我 |
| `清空` | 清内存缓冲 + 截断磁盘日志 |
| `—` | 折叠成右上角 `AD` 小圆点，点开恢复 |

面板可拖动（任意位置按住拖），拖到别处不挡操作。

---

## 抓一次要做什么

1. 打开网易云 → 等面板出现 `READY`
2. 云贝中心 → 看视频赚云贝 → **完整看完一个广告，等金币到账**
3. 面板里点 `候选`：
   - 有 `★` 行 → 点 `导出` 或 `复制`，把内容给我
   - 没有 `★` 行但 `key` 在涨 → 点 `导出`，给我整份（说明 R 段不是 48 字节，我按实际长度改判据）
   - `key` 一直是 0 → hook 装上了但没触发，把面板标题截图给我

日志文件（Filza 可直接看）：
`/var/mobile/Containers/Data/Application/<网易云UUID>/Documents/aegisdump2.log`
（`dump-*.log` 是导出时另存的副本）

---

## 日志长什么样

```
02:31:07.412 boot v2 path=/var/mobile/.../Documents/aegisdump2.log fd=12
02:31:07.413 pthread_create rc=0
02:31:08.690 worker | CCCrypt=0x1a2b3c4d0 Create=0x... image0=0x102a00000 slide=...
02:31:08.701   CCCrypt slot #37 @0x10ab... -> 0x10...
02:31:08.702 HOOK READY：去点开一个视频广告，面板会实时出 key
02:31:19.882 ★[AES] CCCrypt alg=0 opt=0x1 keylen=16 key=00112233... iv=none in=48 out=64
```

`★` 行就是目标。`in=48 out=64` 完全对上 xeapi 的 R 段（48 字节密文，PKCS7 补到 64）。

---

## 编译

需要 macOS + Xcode：

```bash
make            # 出 aegisdump.dylib
make clean
```

或者推上去让 CI 编（`.github/workflows/build.yml`，`macos-latest`），产物在 Actions 的
artifact `aegisdump-dylib` 里。

---

## 崩了怎么办

| 现象 | 原因 | 处理 |
|---|---|---|
| 启动即闪退 | 文件名被改 / 传坏 / 旧 dylib 还在 | 按上面「装」的 1、2 步重来，核对文件大小 |
| 面板不出现 | 窗口 scene 还没就绪 | 等 2 秒，或切一次前后台；仍不出来看 `aegisdump2.log` 有无 `showUI 异常` |
| 面板出现但标题 INIT | `installHooks` 卡住 | 截图日志 |
| `FAILED` | 主镜像无 CCCrypt GOT 槽 | 把日志发我，换 inline hook |
| 点导出没反应 | 分享面板被 App 的窗口盖住 | 先折叠面板再点，或用 `复制` |

---

## 源码

- `aegisdump2.m` —— 全部逻辑（hook + 面板），约 600 行
- `Makefile` —— macOS/xcrun 构建
- `build.yml` —— GitHub Actions（macos-latest）
