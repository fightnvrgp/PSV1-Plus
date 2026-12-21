# PSV1 (`PSV11200` / 1.2.0) `AUTOEXEC.BIN` 打包器

面向 **Canon PowerShot V1（固件 1.2.0 / ARMv7-R Thumb-2）** 的 `AUTOEXEC.BIN` 启动桥构建工具，基于对原厂 `01-Bootable.bin`、`04-CamifBin.bin` 与实机参考 `AUTOEXEC.BIN` 的逆向分析设计，**纯 Python 3 标准库实现（无需 `capstone`）**，已验证可与参考 `AUTOEXEC.BIN` 实现 **100% 逐字节（SHA-256）一致**。

---

## PowerShot V1 (`1.2.0`) 平台参数

| 参数 | 数值 / 说明 |
|---|---|
| 主控架构 | ARMv7-R Thumb-2（单文件 `AUTOEXEC.BIN` 引导） |
| `AUTOEXEC.BIN` 加载基址 | `0x00800000` |
| ROM `Bootable` 基址 | `0xE0100000` |
| 默认驻留区 (`resident`) | `0x003AD000..0x003AE988`（可自定义扩大，保持 SysMem 堆起点 `0x002AC788` 不动） |
| 原厂 init hook | `0xE0100287`（`entry_e0100286`） |
| 协处理器段 (`CamifBin`) | `04-CamifBin.bin`（`CMIF`）的 3 个 DRAM 段（开机由 XIP ROM `0xE3E40000` 突发还原或嵌入镜像） |

---

## PSV1 `AUTOEXEC.BIN` 镜像布局

| 文件偏移 | 内存地址 (`VA`) | 大小 / 对齐 | 内容 |
|---|---|---|---|
| `0x0000` | `0x00800000` | `0x38` B | Thumb-2 入口桩：检查主核 `MPIDR & 0xf == 0` 并逐字比对 `0xE0100000` 与 `0x00800800` 的 142 字指纹；不符则安全回退 `0xE0100001` |
| `0x0100` | `0x00800100` | `0x238` B | 重定位后的 `01-Bootable.bin[0x000..0x238]`（外部 `BL` 改写为 veneer，修补 helper / 堆长度 / init hook 三个字面量） |
| `0x0400` | `0x00800400` | `0x50` B | 拷贝与 Cache 维护助手：将 `0x00801000` 拷贝到 `resident`，清 D-Cache (`0xE072B0C5`)、失效 I-Cache (`0xE072B199`)，跳回 `0x00800255` |
| `0x0600` | `0x00800600` | `≤ 0x200` B | Thumb-2 跳板表（`ldr.w pc, [pc, #0]; .word target\|1`） |
| `0x0800` | `0x00800800` | `0x238` B | 原厂 `01-Bootable.bin[0x000..0x238]` 原始指纹副本 |
| `0x1000` | `0x00801000` | `copy_bytes` | 你的驻留 `runtime.bin`（不足 `copy_bytes` 补零，即同时初始化 `.bss`） |
| `0x00829000` | `0x01029000` | `0x1BFA8` B | `04-CamifBin.bin` sec[1]（`core0_arima` 主程序） |
| `0x008E7000` | `0x010E7000` | `0x22658` B | `04-CamifBin.bin` sec[5]（`core2_kusatsu` 主程序） |
| `0x01F80000` | `0x02780000` | `0x17A08` B | `04-CamifBin.bin` sec[3]（`core1_mecha` 主程序，原 uncached `0x82780000`） |
| 末尾 | — | 512 B 对齐 | 默认对齐到 `0x200`（含 CamifBin 时总长 `33,127,424` 字节 = `0x01F97C00`） |

---

## 目录内容

- `boot_bridge_psv1.py`：主打包器 CLI 与模块
- `build_patch_runtime.py`：基于 `V1Flash` 引擎的扩展补丁打包器（支持保留闪光灯同步补丁 + 录制时水平仪/网格线/实时直方图等开关）
- `minimal_build.py`：最小直跳原厂 `AUTOEXEC.BIN` 生成器
- `template/`：`runtime.S`、`runtime.ld`、`hello.c`（PSV1 Thumb-2 最小驻留模板）
- `verify_packer.py`：自动化测试与逐字节比对校验脚本

---

## 在 macOS (Apple Silicon / zsh) 下使用

### 1. 极速精简模式（推荐，`3.5 KiB`）

原版布局为了把 `04-CamifBin.bin` 的 3 个 DRAM 段填到文件对应偏移，会产生约 31.2 MiB 的零填充（总计 33.1 MB）。启用 `--compact` 后：
- **入口桩压缩（56 B）**：用 32-bit XOR-ROR-13 校验和替代 568 B 原厂指纹副本，校验通过后直接 `beq` 跳转至重定位入口；
- **BSS 不占文件体积**：只存储 `runtime.bin` 非零结尾前的内容，开机时通过 ROM 原厂 `memclr`（`0xE072DFF1`）以 32 字节突发清零；
- **ROM 原厂 `memcpy_aligned` + `--camif-mode rom-copy`（`--compact` 默认）**：开机时直接调用 ARM 模式 `memcpy_aligned`（`0xE072DEB0`，带 `pld` 预取与 32 字节 `ldm/stm` 突发）拷贝驻留运行时并从 XIP ROM（`0xE3E40000`）还原 3 个 `CamifBin` DRAM 段，随后同步清理 L1 D-Cache（`0xE072B0C5`）与 PL310 L2 Cache（`0xE011E6FD`）。

最终生成的 `AUTOEXEC.BIN` 仅 **3,584 字节（3.50 KiB，7 个扇区）**，体积缩小 **9,243 倍**，SD 卡读取耗时从数百毫秒降至毫秒级：

```zsh
python3 psv1_packer/boot_bridge_psv1.py \
  --compact \
  --runtime build/runtime.bin \
  --entry 0x003ad001 \
  --bss-end 0x003ae988 \
  --out build/out_compact
```

### 2. 传统兼容模式（与参考 `AUTOEXEC.BIN` 逐字节一致）

默认不加 `--compact` 时采用传统布局（自动读取 `../PSV11200-decrypted/records/01-Bootable.bin` 与 `04-CamifBin.bin`）：

```zsh
python3 psv1_packer/boot_bridge_psv1.py \
  --runtime build/runtime.bin \
  --entry 0x003ad001 \
  --bss-end 0x003ae988 \
  --out build/out
```

常用参数：
- `--compact`：启用紧凑布局（默认 `--camif-mode rom-copy`）。
- `--camif-mode {embed,rom-copy,none}`：控制 `04-CamifBin.bin` 处理方式（嵌入文件 / 从 ROM `0xE3E40000` 突发还原 / 跳过）。
- `--resident 0x003a0000`：当默认 `0x1988` 字节驻留空间不够用时，可下调 `resident`（打包器会自动缩短 SysMem 堆并保持最小堆安全下限 `--min-heap`，默认 `0x80000`）。
- `--no-camif`：等价于 `--camif-mode none`（实机已验证：PowerShot V1 走 `AUTOEXEC.BIN` 引导时原厂 Bootloader 会跳过 `04-CamifBin.bin` 加载，因此 `--camif-mode none` 仅作实验用途，实机正常开机必须使用 `--camif-mode rom-copy`）。
- `--force`：允许覆盖输出目录中已存在且内容不同的文件。

### 3. 扩展功能补丁打包（闪光灯 + 录制时水平仪/网格线/实时直方图 + 静态拍照斑马线）

`build_patch_runtime.py` 可基于原版 `V1Flash` MMU 补丁引擎直接生成包含扩展补丁的极简 `AUTOEXEC.BIN`（含全部 46 条补丁仅 **`3,584` 字节 / `3.50 KiB` / 7 扇区**，零浪费扇区）：

```zsh
python3 psv1_packer/build_patch_runtime.py \
  --rec-level-grid \
  --rec-histogram \
  --still-zebra \
  --out psv1_rec_overlay_flash
```

- 默认保留全部 19 条原版闪光灯同步补丁（加 `--no-flash` 可关闭；开启 `--no-flash` 时会自动将 `V1Flash` 内置 `0xD900460E` 闪光灯 XSync RAM 写入点替换为 `nop`，保证纯无闪光灯补丁模式绝对干净）。
- 引擎级优化：将 `V1Flash` 内部 `0x003AD2B0` 逐字节拷贝循环原位升级为 4 字节字拷贝（影子页表与补丁写入提速 4 倍），并按实际 `bss_clean_end`（32 B 对齐）精确收紧开机清零与 L1/L2 Cache 刷新长度。
- `--rec-level-grid`：解除录制时电子水平仪（含实时 IMU 数据）、网格线（含拍照模式下直接按录像键）的隐藏限制。
- `--rec-histogram`：解除录制时亮度/RGB 实时直方图的隐藏限制，并绕过 `PostPropertyToWinSys`（`0xE06D3BB6`）在录制期间（`ShootType == 2`）丢弃直方图属性 `0x8005000F` 的过滤，确保录制过程中直方图持续实时刷新。
- `--still-zebra`：在所有静态拍照模式（P/Tv/Av/M/A+/SCN/滤镜及静态 C1-C3）下原生启用斑马线显示（`ZebraOCC_UpdateDisplay` 放行 `PROP_LIVE_VIEW_MOVIE_SELECT != 0`，主菜单 `FuncNo=0x134` 放行静态模式位 `0x010f`，`ParamSubset` 放行 `0x188/0x189/0x10000b9/0x10000ba` 并保留静态与视频各自独立 NVRAM 槽位及 MF 峰值互斥），并自动将 `V1Flash` L1 覆盖范围从 16 MB（`0xE0xxxxxx`）扩展到 32 MB（`0xE0000000..0xE1FFFFFF`）。
- `--patch ADDR:OLDHEX:NEWHEX`：可附加自定义 4 字节 ROM/RAM 补丁。

### 4. 用 `minimal_build.py` 生成最小链式启动镜像

```zsh
python3 psv1_packer/minimal_build.py --out build/minimal
# 或不嵌入 CamifBin（512 B）：
python3 psv1_packer/minimal_build.py --no-camif --out build/minimal-plain
```

### 5. 编译 `template/` 示例（需要 ARM 裸机工具链）

如尚未安装工具链，可通过 Homebrew 安装：

```zsh
brew install --cask gcc-arm-embedded
```

编译并打包：

```zsh
mkdir -p build
arm-none-eabi-gcc -mcpu=cortex-r5 -mthumb -Os -ffreestanding -fno-builtin \
  -Wall -Wextra -Werror -c psv1_packer/template/runtime.S -o build/runtime.S.o
arm-none-eabi-gcc -mcpu=cortex-r5 -mthumb -Os -ffreestanding -fno-builtin \
  -Wall -Wextra -Werror -c psv1_packer/template/hello.c -o build/hello.c.o
arm-none-eabi-gcc -mcpu=cortex-r5 -mthumb -nostdlib -static \
  -T psv1_packer/template/runtime.ld -o build/runtime.elf build/runtime.S.o build/hello.c.o
arm-none-eabi-objcopy -O binary build/runtime.elf build/runtime.bin
arm-none-eabi-nm -n build/runtime.elf | grep -E 'psv1_init|__bss_end'

python3 psv1_packer/boot_bridge_psv1.py \
  --runtime build/runtime.bin \
  --entry "0x$(arm-none-eabi-nm -n build/runtime.elf | awk '/ psv1_init$/{print $1}')" \
  --bss-end "0x$(arm-none-eabi-nm -n build/runtime.elf | awk '/ __bss_end$/{print $1}')" \
  --out build/out
```

---

## 运行验证

```zsh
python3 psv1_packer/verify_packer.py
```
