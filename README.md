# PSV1-Plus

**Canon PowerShot V1（固件 `1.2.0`）增强启动固件 `AUTOEXEC.BIN` —— 仅 `3.5 KiB`，纯内存运行，安全可逆。**

> **[前往 Releases 下载最新 `AUTOEXEC.BIN`](https://github.com/fightnvrgp/PSV1-Plus/releases)** · 适用版本：`1.2.0 (PSV11200)` · 文件大小：`3,584 字节`

---

## 功能一览

- **高速闪光灯同步**：解锁高快门速度下的闪光灯同步限制。
- **录像显示水平仪与网格线**：录像期间保持电子水平仪与构图网格线显示（含拍照模式下直接按录像键）。
- **录像实时直方图（不冻结）**：录像全程保持亮度 / RGB 直方图实时动态刷新。
- **静态拍照斑马线**：在 `P / Tv / Av / M / A+ / SCN / 滤镜` 及 `C1–C3` 静态拍照模式下启用斑马线菜单与取景提示；与视频配置独立保存，保留 MF 峰值互斥，**对 RAW / JPEG 成片零影响**。

---

## 快速使用

1. 从 [Releases](https://github.com/fightnvrgp/PSV1-Plus/releases) 下载 `AUTOEXEC.BIN`，将其放到 **SD 卡根目录**（与 `DCIM` 同级）。
2. 使用配套工具 **[PSV1-Unlock-Flash-Sync](https://github.com/fightnvrgp/PSV1-Unlock-Flash-Sync)** 开启机身和该 SD 卡的 `BOOTDISK` 启动标志后重启相机即可生效：
   - **静态斑马线**：静态模式下进入「拍摄菜单（红框）第 7 页 → 斑马线设置」。
   - **水平仪 / 网格线 / 直方图**：按 `INFO` 键切换取景信息显示。

> [!WARNING]
> **安全卸载提示**：如需删除 `AUTOEXEC.BIN` 或改回普通卡，**请先用 BootDisk 工具关闭该 SD 卡的 `BOOTDISK` 标志，再删除文件**。若在标志仍开启时直接删掉 `AUTOEXEC.BIN`，开机会黑屏卡死（放回文件或更换普通卡即可恢复）。

<details>
<summary>当前发布校验信息（v1.0.0）</summary>

- 文件大小：`3,584` 字节（`3.50 KiB` / 7 扇区）
- `SHA-256`：`75cb160eb9d2e12b51d57d7afd8207b4adc2db36f3f073d3e375ed93cd579d2d`

</details>

---

## 技术特点

以下面向开发者与逆向爱好者说明 `PSV1-Plus` 的底层实现与优化细节：

- **46 条零开销 MMU 热修补**：基于 `V1Flash` 引擎实现 100% 易失性 RAM/MMU 补丁（19 条闪光灯同步 + 2 条录制水平仪/IMU/网格线 + 3 条录制直方图及 `PostPropertyToWinSys` `0x8005000F` 防冻结 + 22 条静态斑马线控制与菜单/参数表项），不写机身 Flash/ROM，运行期零额外 CPU 开销。
- **极致体积压缩（33.1 MB → 3.5 KiB）**：
  - 实机已验证 PowerShot V1 在 `AUTOEXEC.BIN` 引导路径下，原厂 Bootloader 会跳过 `04-CamifBin.bin` 协处理器加载。本方案改为开机时直接从 XIP ROM（`0xE3E40000`）校验 `CMIF` 魔数后现场还原 3 个协处理器 DRAM 段，彻底消除 31.2 MB 零填充。
  - 56 B 紧凑入口桩仅校验主核（`MPIDR & 0xf == 0`）与 `0xE0100000` 前 142 字 ROM 校验和，异常时立即安全回退原厂 `0xE0100001`。
- **原生突发拷贝与 Cache 精确维护**：
  - 开机阶段直接调用 ROM 原厂 ARM 模式 `memcpy_aligned`（`0xE072DEB0`，带 `pld` 预取 + 32 B `ldm/stm` 突发）与 `memclr`（`0xE072DFF1`）完成运行时加载与 `.bss` 清零，并同步清理 L1 D-Cache（`0xE072B0C5`）与 PL310 L2 Cache（`0xE011E6FD`）。
  - 将 `V1Flash` 内部 `0x003AD2B0` 逐字节拷贝升级为 4 字节字拷贝（提速 4 倍），并按实际 `bss_clean_end`（32 B 对齐）收紧开机清零与 Cache 刷新范围。
- **32 MB L1 MMU 扩展与纯净模式**：自动将 `V1Flash` `TTBR1` L1 覆盖范围从 16 MB（`0xE0xxxxxx`）扩展至 32 MB（`0xE0000000..0xE1FFFFFF`），同时覆盖指令代码段与 `0xE1xxxxxx` 菜单/参数表；开启 `--no-flash` 时自动 `nop` 掉内置 `0xD900460E` 闪光灯 XSync RAM 写入。

---

## 从源码构建（macOS / zsh）

本仓库仅包含纯 Python 3 标准库打包器、模板与清单（不含 Canon 原厂固件二进制）。需自行准备本地提取的 `PSV11200`（1.2.0）`01-Bootable.bin`、`04-CamifBin.bin` 与参考 `V1Flash` 运行时：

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

更多构建参数与自动化仿真测试详见 [`packer/README.md`](packer/README.md) 与 [`manifests/`](manifests/)。

---

## 致谢与免责声明

- 特别感谢 **[@WinHGGG](https://github.com/WinHGGG)**：为本项目提供了大量宝贵帮助，并为 Canon PowerShot V1 社区贡献了许多非常实用的开源项目与技术探索。
- 配套 BootDisk 标志工具：[fightnvrgp/PSV1-Unlock-Flash-Sync](https://github.com/fightnvrgp/PSV1-Unlock-Flash-Sync)
- 本项目仅供技术研究与个人实验使用，作者不对任何设备损坏、数据丢失或意外故障承担责任。
- 许可证：[MIT License](LICENSE)
