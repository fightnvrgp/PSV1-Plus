# PSV1-Plus

**Canon PowerShot V1 (Firmware `1.2.0` / `PSV11200`, ARMv7-R Thumb-2) — 3.5 KiB Ultra-Compact `AUTOEXEC.BIN` Enhancement Mod & Packer**

专为 **Canon PowerShot V1（固件 `1.2.0`）** 打造的极简极速 `AUTOEXEC.BIN` 增强补丁包与开源构建工具链。通过反编译审计与 `V1Flash` MMU 热修补引擎，将全套 **46 条零运行期 CPU 开销补丁** 压缩至 **3,584 字节（3.50 KiB / 7 扇区）**，100% 易失性 RAM/MMU 运行，不修改机身 Flash/ROM。

> **[前往 Releases 下载最新编译好的 `AUTOEXEC.BIN`](https://github.com/fightnvrgp/PSV1-Plus/releases)**

---

## Release 产物校验 (`v1.0.0`)

| 项目 | 数值 |
|---|---|
| 适用机型 / 固件 | Canon PowerShot V1 — Firmware `1.2.0` (`PSV11200`) |
| 文件名 | `AUTOEXEC.BIN` |
| 文件大小 | **3,584 字节（3.50 KiB / 7 扇区）**（相比原版 33.1 MB 缩小 9,243 倍） |
| SHA-256 | `75cb160eb9d2e12b51d57d7afd8207b4adc2db36f3f073d3e375ed93cd579d2d` |
| 补丁规模 | **46 条**（覆盖 16 个 4 KB 影子页、6 个 1 MB L1 段） |

---

## 核心功能（46 条零开销精准补丁）

1. **高速闪光灯同步（19 条）**
   - 保留原版全部闪光灯同步速度扩展补丁（`0x1800` → `0x2100`，覆盖 ROM 与 RAM 代码段及 `ExpParamForDispCalcTv`），同步修补 `0xD900460E` 闪光灯 XSync 状态。
2. **录制时电子水平仪 / Live IMU / 网格线（2 条）**
   - 解除录像期间电子水平仪（含实时 IMU 姿态更新）与网格线的隐藏限制；支持视频模式及拍照模式下直接按录像键触发录制时正常显示。
3. **录制时实时直方图 + 冻结修复（3 条）**
   - 解除录像时亮度 / RGB 实时直方图隐藏限制。
   - 修复开始录像瞬间直方图冻结问题：在 `PostPropertyToWinSys`（`0xE06D3BB6`）放行录制期间（`ShootType == 2`）的直方图属性 `0x8005000F`，确保录制全程持续实时刷新。
4. **静态拍照斑马线（22 条）**
   - 在所有静态拍照模式（`P / Tv / Av / M / A+ / SCN / 滤镜` 及静态 `C1–C3`）下原生开启斑马线设置菜单（拍摄菜单第 7 页 `FuncNo=0x134`）与实时取景显示（`ZebraOCC_UpdateDisplay` 放行 `PROP_LIVE_VIEW_MOVIE_SELECT != 0`）。
   - 静态与视频各自使用独立的 NVRAM 槽位互不干扰，完整保留原厂与手动对焦峰值（MF Peaking）的互斥保护，仅作用于实时取景/EVF/HDMI 叠加显示，**对拍摄的 RAW / JPEG 照片画质与数据零影响**。

---

## 工程与性能优化亮点

- **56 B 极致紧凑入口桩**：仅校验主核（`MPIDR & 0xf == 0`）与 `0xE0100000` 前 142 字 ROM 校验和；校验通过直接 `beq` 进入重定位引导，固件不匹配或从核立即安全回退原厂 `0xE0100001`。
- **ROM 原生 32 B 突发拷贝与清零**：开机阶段直接调用固件原生 ARM 模式 `memcpy_aligned`（`0xE072DEB0`，带 `pld` 预取与 32 字节 `ldm/stm` 突发）与 `memclr`（`0xE072DFF1`）完成驻留代码拷贝与 `.bss` 现场清零。
- **协处理器段 XIP ROM 现场还原**：实机已验证 PowerShot V1 在 `AUTOEXEC.BIN` 引导路径下 Bootloader 会跳过 `04-CamifBin.bin` 加载；本方案开机直接从 XIP ROM（`0xE3E40000`）校验 `CMIF` 魔数后还原 3 个协处理器 DRAM 段，并同步清理 L1 D-Cache（`0xE072B0C5`）与 PL310 L2 Cache（`0xE011E6FD`），彻底消除 31.2 MB 文件零填充。
- **4 倍提速 `V1Flash` 影子页拷贝**：将内部 `0x003AD2B0` 逐字节拷贝原位升级为 4 字节字拷贝；同时按实际 `bss_clean_end`（32 B 对齐）精确收紧开机清零与 Cache 刷新范围（减少 55%+ 无效维护操作）。
- **32 MB L1 MMU 覆盖**：自动将 `V1Flash` `TTBR1` L1 覆盖范围从 16 MB（`0xE0xxxxxx`）扩展至 32 MB（`0xE0000000..0xE1FFFFFF`），同时覆盖代码段（`0xE0xxxxxx`）与菜单/参数表数据段（`0xE1xxxxxx`）。
- **纯净 `--no-flash` 模式**：传入 `--no-flash` 时自动将 `V1Flash` 内置 `0xD900460E` 闪光灯 XSync RAM 写入点替换为 `nop`。

---

## 安装与安全卸载

### 安装
1. 从 [Releases](https://github.com/fightnvrgp/PSV1-Plus/releases) 下载 `AUTOEXEC.BIN`（核对 SHA-256 为 `75cb160eb9d2e12b51d57d7afd8207b4adc2db36f3f073d3e375ed93cd579d2d`）。
2. 将 `AUTOEXEC.BIN` 复制到 **SD 卡根目录**（与 `DCIM` 同级）。
3. 使用配套 BootDisk 工具（[PSV1-Unlock-Flash-Sync](https://github.com/fightnvrgp/PSV1-Unlock-Flash-Sync)）开启机身及该 SD 卡的 `BOOTDISK` 启动标志并重启相机即可生效：
   - **静态斑马线**：静态模式下进入「拍摄菜单（红框）第 7 页 → 斑马线设置」。
   - **水平仪 / 网格线 / 实时直方图**：按 `INFO` 键切换取景信息显示，录像期间保持实时刷新。

### 安全卸载（重要）
> [!WARNING]
> **如需移除 `AUTOEXEC.BIN` 或恢复普通卡，请先使用 BootDisk 工具关闭该 SD 卡的 `BOOTDISK` 标志，然后再删除 `AUTOEXEC.BIN`！**
> 否则在 `BOOTDISK` 标志仍开启的情况下删除 `AUTOEXEC.BIN` 会导致开机黑屏卡死（此时只需放回 `AUTOEXEC.BIN` 或更换普通卡即可恢复）。

---

## 从源码构建（macOS / zsh）

本仓库仅包含纯 Python 3 标准库打包器、模板与清单（不分发 Canon 原厂固件二进制）。需自行准备本地提取的 `PSV11200`（1.2.0）`01-Bootable.bin`、`04-CamifBin.bin` 与参考 `V1Flash` 运行时二进制：

```zsh
python3 packer/build_patch_runtime.py \
  --ref-autoexec /path/to/ref_AUTOEXEC.BIN \
  --bootable /path/to/01-Bootable.bin \
  --camif /path/to/04-CamifBin.bin \
  --rec-level-grid \
  --rec-histogram \
  --still-zebra \
  --out build/psv1_plus \
  --force
```

更多说明详见 [`packer/README.md`](packer/README.md) 与 [`manifests/`](manifests/)。

---

## 免责声明 & 致谢

- 特别感谢 **[@WinHGGG](https://github.com/WinHGGG)**：为本项目提供了大量宝贵帮助，并为 Canon PowerShot V1 社区贡献了许多非常实用的开源项目与技术探索。
- 配套 BootDisk 标志工具：[fightnvrgp/PSV1-Unlock-Flash-Sync](https://github.com/fightnvrgp/PSV1-Unlock-Flash-Sync)
- 本项目仅供技术研究与个人实验使用，作者不对任何设备损坏、数据丢失或意外故障承担责任。
- 许可证：[MIT License](LICENSE)
