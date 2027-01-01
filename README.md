# iPod touch 7 (`iPod9,1` / `N112AP`) · iOS 10.3.3 (`14G60`) 移植项目

将 **iOS 10.3.3 (`14G60`)** 移植并运行于 **iPod touch 7（`N112AP` / Apple A10 `T8010`）**，通过 **12.3.1 iBSS + iBEC SEPless** 引导链启动，已完成实机桌面进入及绝大部分核心硬件驱动适配。

---

## 硬件驱动状态总表

| 硬件 / 子系统 | 状态 | 实现说明 |
| :--- | :---: | :--- |
| **SoC 与内核引导链 (`T8010` / A10)** | ✅ | 12.3.1 iBSS/iBEC + 适配后 N112AP DeviceTree (`pmgr`/`dart-*`/`apcie`) + 10.3.3 SEPless KernelCache |
| **屏幕显示与息屏唤醒 (`ApplePinotLCD` / MIPI-DSI)** | ✅ | 4 英寸 Retina 正常显示；修复息屏唤醒后黑屏、画面错位与偏色，电源键开关背光正常 |
| **多点触控 (`multi-touch`)** | ✅ | 电容触摸与手势操作完全正常 |
| **APFS 存储与系统读写** | ✅ | 原生 10.3.3 APFS Data 卷 (`/dev/disk0s1s3`) 正常挂载、建文件与持久化 |
| **USB 通信 / 充电 / 爱思助手** | ✅ | 修复 TriStar2/Charger 设备树功能句柄与 AKS SEPless 状态；`lockdownd` 配对、TLS、`syslog_relay` 正常 |
| **Wi-Fi (`BCM43452` / `baccus-2`)** | ✅ | 内核补齐 `0xfeedc0de` 随机种子块 + 注入 12.3.1 `C-43452__s-A3` 固件，扫描与联网正常 |
| **蓝牙 (`BCM43452` / UART1)** | ✅ | 移植适配 10.3.3 的 12.3.1 `BlueTool`（符号重定向）+ 修补 `BTServer` 的 `N112AP` `product-id` 表 |
| **扬声器 / 音频 (`CS35L19` + `CS42L81`)** | ✅ | 从同构建 14G60 N102 内核原地移植 `AppleCS35L19Amp` 与 `AppleCS42L81Audio`（含完整 KASLR/ADRP 重定位） |
| **后置摄像头 (`0x0229`) 与闪光灯 / 手电筒** | ✅ | 注入 `AppleH9CamIn` N112AP (`0x2b`) `PlatformInfo` + 12.3.1 `adc-dionysus.bin` + N112 `MediaToolbox` 配置 |
| **前置摄像头 (`0x0190`)** | ✅ | DeviceTree `/arm-io/isp` `sensor-type=0xb0`（对齐 10.3.3 `H9ISP.mediacapture` 槽位 1）+ 内核强制 `0x2b` 双平台映射 |
| **系统体验清理（无 Touch ID 弹窗 / 桌面精简）** | ✅ | 禁用 `biometrickitd` 消除 Touch ID 弹窗；移除电话/指南针/Watch/钱包等 iPhone 专属 App（保留 iMessage）并清理 `LaunchServices` 缓存 |
| **Touch ID / 蜂窝基带 / NFC / 磁力计** | ➖ | iPod touch 7 硬件本身不包含此类外设 |

---

## 一站式脚本使用指南 (`ipod7-ios10.sh`)

根目录提供整合脚本 [`ipod7-ios10.sh`](ipod7-ios10.sh)，涵盖**前置准备 → 环境检查 → 固件制作 → 刷入 → 本地 Ramdisk 引导与驱动注入 → 引导启动**全流程：

### 0. 首次克隆前置准备（必读）
由于官方固件、生成的 Apple 引导镜像与用户态驱动二进制涉及版权且体积较大，仓库默认忽略 `ipsw/`、`.work/` 与 `resources/ramdisk/dist/`（构建 Ramdisk 所需的 `0x8010.shsh2`、`bootlogo.im4p`、`ssh.tar.gz` 已内置在 `resources/ramdisk/`，驱动则由脚本自动从官方 IPSW 提取修补）。全新 `git clone` 后请先完成以下两步：

1. **放入官方源 IPSW 到 `ipsw/` 目录**：
   - `ipsw/iPhone_7_10.3.3_14G60_Restore.ipsw`
   - `ipsw/iPodtouch_10.3.3_14G60_Restore.ipsw`
   - `ipsw/iPodtouch_12.3.1_16F8202_Restore.ipsw`
   - `ipsw/iPodtouch_7_15.8.8_19H422_Restore.ipsw`（可选，仅用于离线对比校验）
2. **一键构建本地 12.3.1 SSH Ramdisk（含已解密的 `iBSS.img4` / `iBEC.img4`）**：
   将 iPod touch 7 手动进入 **DFU 模式**，运行：
   ```bash
   ./ipod7-ios10.sh build-ramdisk
   ```
   脚本会自动用内置工具与 `resources/ramdisk/` 素材，从 `ipsw/iPodtouch_12.3.1_16F8202_Restore.ipsw` 构建完整的本地 Ramdisk 镜像到 `resources/ramdisk/dist/`。
   > 如已有 `iBSS.img4` / `iBEC.img4`，也可运行 `./ipod7-ios10.sh build-ramdisk --skip-iboot` 离线重建其余镜像；若仅需解密 `iBSS`/`iBEC` 可运行 `./ipod7-ios10.sh decrypt-iboot`。

### 1. 环境与资产检查
```bash
./ipod7-ios10.sh check
```

### 2. 制作固件（引导包 + 可选定制 IPSW）
```bash
# 仅重新生成并校验 SEPless 引导包 (.work/ibec-14G60/)
./ipod7-ios10.sh build

# 同时打包可刷入的定制 IPSW (dist/iPod9,1_10.3.3_14G60_turdus.ipsw)
./ipod7-ios10.sh build --ipsw
```

### 3. 刷入定制 IPSW
手动将 iPod touch 7 进入 **DFU 模式** 后执行（若本地未安装 `turdus_merula`，脚本会自动从 `https://sep.lol` 下载并解压到 `turdus_merula/`）：
```bash
./ipod7-ios10.sh flash
```

### 4. 引导本地 SSH Ramdisk 并注入全部用户态驱动
手动将设备进入 **DFU 模式**，使用本项目构建好的 `resources/ramdisk/dist/` 直接引导本地 Ramdisk（无需外部 `SSHRD_Script_arm64`）：
```bash
./ipod7-ios10.sh ramdisk
```
等待约 10～15 秒进入 Ramdisk 后，执行驱动注入（若尚未生成用户态驱动，脚本会自动调用 `resources/py/build_drivers.py` 从 `ipsw/` 提取并修补全部驱动；也可提前离线执行 `./ipod7-ios10.sh build-drivers` 预生成）。脚本自动通过 `usbmuxd` 直连 SSH，无需手动开 `iproxy`，且**不会触碰 `MobileGestalt.plist`**：
```bash
./ipod7-ios10.sh inject
```
该步骤会自动完成：
- 注入 Wi-Fi 固件（`C-43452__s-A3` + `baccus-2-PlatformConfig.plist`）
- 注入 N112 `MediaToolbox` 相机配置文件与 12.3.1 `adc-dionysus.bin.gz` ISP 固件
- 注入适配 10.3.3 的 `BlueTool` 与修补版 `BTServer`
- 禁用 `biometrickitd`（去除“无法激活 Touch ID”弹窗），移走 iPhone 专属 App（保留 `MobileSMS.app` / iMessage）并清理 `LaunchServices` / `IconsCache` 缓存（如需跳过清理可附加 `--no-clean`）

### 5. 伪激活设备
确保设备处于SSH Ramdisk下 执行
```bash
./ipod7-ios10.sh hacktivate
```
该步骤会自动完成：
- 提取当前本机com.apple.MobileGestalt.plist
- 加入伪激活键值
- 传回至/mnt1/com.apple.MobileGestalt.plist
- 复制到/mnt2里的com.apple.MobileGestalt.plist原目录

### 6. 引导进入 iOS 10.3.3 桌面
手动将设备进入 **DFU 模式** 后执行：
```bash
./ipod7-ios10.sh boot
```

---

## 项目核心模块说明

- **内核与设备树移植**：
  - [`resources/py/kernel_port/kext_port.py`](resources/py/kernel_port/kext_port.py)：10.3.3 内核 SEPless 补丁、APFS 兼容补丁、PinotLCD/MIPI-DSI 唤醒补丁、Wi-Fi `0xfeedc0de` 补丁、N102 音频双 kext 完整移植、`AppleH9CamIn` N112AP 平台表与 ISP 固件白名单补丁。
  - [`resources/py/build_devicetree.py`](resources/py/build_devicetree.py)：12.3.1 N112AP 设备树转换（`pmgr`、`dart-*`、`apcie`、TriStar2/USB、`isp sensor-type`）。
  - [`resources/py/build_ibec_boot.py`](resources/py/build_ibec_boot.py)：打包并严格校验 12.3.1 iBSS + iBEC + DeviceTree + SEPless 10.3.3 KernelCache `img4` 引导包。
  - [`resources/py/build_turdus_ipsw.py`](resources/py/build_turdus_ipsw.py)：以 12.3.1 IPSW 为外壳封装可刷入的 10.3.3 定制 IPSW。
  - [`resources/py/build_drivers.py`](resources/py/build_drivers.py)：从 `ipsw/` 中的三份官方 IPSW 自动提取并修补全部 N112AP 用户态驱动（Wi-Fi 固件与 `baccus-2-PlatformConfig.plist`、12.3.1 `adc-dionysus.bin.gz`、10.3.3 兼容重签名 `BlueTool`、`N112AP` 修补版 `BTServer` 及合成的 `N112 MediaToolbox` 相机配置）。
- **独立底层脚本**（均已被 `ipod7-ios10.sh` 整合，仍可单独调用）：
  - [`shs/boot-ibec.sh`](shs/boot-ibec.sh)：使用本地 `bin/macos/{gaster,irecovery}` + 12.3.1 iBSS/iBEC 直接引导脚本。
  - [`shs/build-ramdisk.sh`](shs/build-ramdisk.sh)：使用本地 `bin/macos/*` 与 `resources/ramdisk/` 素材自动构建 12.3.1 SSH Ramdisk 到 `resources/ramdisk/dist/`。
  - [`shs/boot-ramdisk.sh`](shs/boot-ramdisk.sh)：使用本地 `bin/macos/{gaster,irecovery}` + `resources/ramdisk/dist/*.img4` 引导本地 SSH Ramdisk。
  - [`shs/flash-turdus.sh`](shs/flash-turdus.sh)：`turdus_merula` 刷机与引导辅助脚本。
  - [`shs/build-lab.sh`](shs/build-lab.sh)：离线分析包与回归测试入口。

---

## 离线分析与测试（开发者参考）

在 macOS + Python 3.14 + `pylzss` + `lzfse` + Xcode 命令行工具环境下，可运行离线回归检查：

```bash
make verify              # 使用缓存配置重算并校验板级产物，运行单元测试
make check-drivers       # 复核板级属性、插件副本与 ARM64 静态库
make desktop-check       # 离线校验桌面与图形依赖
```

> 本仓库仅供技术研究与本地移植构建；原始官方 IPSW 及衍生镜像产物默认不纳入版本管理。

---

## 致谢与使用到的开源项目

本项目在移植、刷机与引导流程中使用或参考了以下开源项目与工具：

- **[turdus merula](https://sep.lol)**（[GitHub: turdus-m3rula](https://github.com/turdus-m3rula)）— A9–A10X 刷机与引导工具（`turdus_merula`、`turdusra1n`）
- **[SSHRD_Script](https://github.com/verygenericname/SSHRD_Script)** — ARM64 SSH Ramdisk 构建参考与基础工具链
- **[gaster](https://github.com/0x7ff/gaster)** — checkm8 pwnDFU 漏洞利用与 A10 USB 复位工具
- **[libimobiledevice](https://github.com/libimobiledevice/libimobiledevice)** / **[libirecovery](https://github.com/libimobiledevice/libirecovery)** / **[idevicerestore](https://github.com/libimobiledevice/idevicerestore)** — `irecovery`、`ideviceinfo`、`iproxy` 等设备通信工具
- **[img4lib](https://github.com/xerub/img4lib)** / **[img4tool](https://github.com/tihmstar/img4tool)** — Image4（`IM4P` / `IMG4` / `IM4M`）解包与封装工具
- **[KPlooshFinder](https://github.com/plooshi/KPlooshFinder)** / **Kernel64Patcher** — ARM64 内核补丁辅助工具
- **[lzfse](https://github.com/lzfse/lzfse)** / **pylzss** — 固件与内核镜像压缩/解压库

---

## License

本项目采用 **[MIT License](LICENSE)** 开源发布。所有引用的第三方工具均遵循其各自原有的开源协议。
