# Linux arm64 支持：改动说明

本文记录为 WMPFDebugger 增加 Linux arm64 目标所做的全部改动、设计取舍、ABI 推导过程与验证结果。

---

## 1. 背景

改动前仓库支持三个目标：Windows x86_64、Linux x86_64、macOS arm64。资源（hook 脚本、
auto-detect 脚本、偏移配置）只按 `process.platform` 选取，见改动前的 `src/resources.ts`：

```ts
path.join(fridaRoot, "hook", `${process.platform}.ts`)
path.join(fridaRoot, "config", process.platform)
```

也就是说 `linux` 等同于 Linux x86_64，arm64 的偏移没有地方放。

真正与架构相关的只有两件事：

1. **偏移配置**。`addresses.<version>.json` 里是某一个 `WeChatAppEx` 构建的文件内偏移，
   arm64 构建必须有独立的命名空间；否则一旦版本号与 x86_64 撞号，就会把 x86_64 的偏移
   喂给 arm64 进程。
2. **CDP filter 的 patch 方式**。`SendToClientFilter` 按值返回 `std::string`，在 AAPCS64 下
   隐藏返回指针（sret）走 **x8**，而 `NativeCallback` 看不到 x8，x86_64 上用的
   `Interceptor.replace` 做法在 arm64 不成立。

其余部分——进程发现、`frida/hook/common/` 里的启动配置 patch、libc++ `std::string`
读写助手——本来就与架构无关，直接复用，没有改动。

---

## 2. 设计取舍

### 2.1 目录布局：只新增 `linux-arm64`，不重命名既有目录

两种方案：

| 方案 | 做法 | 代价 |
| --- | --- | --- |
| 全量重命名 | `win32-x64/`、`linux-x64/`、`darwin-arm64/` + 新增 `linux-arm64/` | 完全一致，但重命名 `frida/config/win32/` 会与**所有**在途的版本适配 PR 冲突 |
| **只新增（采用）** | 保留 `win32/`、`linux/`、`darwin/`，新增 `linux-arm64/` | 命名不完全对称，用一张显式映射表说明 |

本仓库的版本适配几乎全部来自社区 PR（README 里几十位贡献者），重命名 `frida/config/win32/`
的代价太大，因此采用「只新增」。为避免命名不对称带来的歧义，用一张**显式映射表**而不是
「先找 `<platform>-<arch>`，找不到再退回 `<platform>`」的隐式回退——隐式回退一旦 arm64 的
hook 文件缺失，就会静默地把 x86_64 的脚本注入 arm64 进程。

### 2.2 CDP filter 辅助函数：用 `CastToJson`，不用 `CBORToJSON`

两种 helper 在仓库里都已出现：

* `CastToJsonHookOffset`——Windows / Linux x86_64 配置在用，是个按值返回 `std::string` 的包装。
* `CBORToJSONOffset`——macOS 在用，是 crdtp 原始入口 `ConvertCBORToJSON`，**向已有的字符串追加**，
  所以 `darwin.ts` 的 thunk 必须先把输出字符串清零构造成空串。

arm64 Linux 构建暴露的是 `CastToJson`（与 Linux x86_64 同源），因此 `linux-arm64.ts` 实现
`CastToJson` 路径，并对 `CBORToJSONOffset` 显式报错，而不是静默退到 legacy 兜底。
`frida/hook/darwin.ts` **没有改动**：它那条 thunk 是另一个 helper 的已验证路径，本目标用不上。

---

## 3. 逐文件改动

### 3.1 `src/resources.ts`——按「平台 + 架构」选资源

新增目标映射与解析函数：

```ts
// resources belong to a platform *and* an arch: the hook script depends on the
// ABI, and the configs are offsets into one build of WeChatAppEx. The platforms
// that only ever supported one arch kept their original names.
const TARGETS: Record<string, string> = {
    "win32-x64": "win32",
    "linux-x64": "linux",
    "linux-arm64": "linux-arm64",
    "darwin-arm64": "darwin",
};

const current_target = (): string => {
    const target = `${process.platform}-${process.arch}`;
    const name = TARGETS[target];
    if (name === undefined) {
        throw new Error(`Unsupported platform: ${target}`);
    }
    return name;
};
```

`collect_resources()` 里三处 `process.platform` 全部换成 `current_target()`（hook 脚本、
auto-detect 脚本、config 目录）。

附带两处健壮性修正：

```ts
const configRoot = path.join(fridaRoot, "config", target);
// a target without any adapted build yet has no config directory at all
const files = await promises.readdir(configRoot).catch(() => []);
for (const file of files.filter((name) => name.endsWith(".json"))) {
```

* **目录缺失不再崩溃**。git 无法跟踪空目录，所以在第一个 `addresses.*.json` 落地之前
  `frida/config/linux-arm64/` 根本不存在；现在这种情况下报的是正常的
  `[frida] version config not found: NNNNN`，而不是 `ENOENT` 栈。
* **只读 `.json`**。config 目录里混进 `.DS_Store` 之类的文件不会再让 `JSON.parse` 炸掉。

行为变化顺带收益：以前 darwin-x64 用户会一路走到注入「仅支持 arm64」的 hook 脚本才失败，
现在在加载资源阶段就得到 `Unsupported platform: darwin-x64`。

`scripts/build.ts` **无需改动**：它调用 `collect_resources(projectRoot)`，天然打包所在机器
对应目标的资源。

### 3.2 `frida/hook/linux-arm64.ts`（新增）——arm64 的 hook 脚本

结构与 `frida/hook/linux.ts` 一致：模块名 `WeChatAppEx`、复用 `patchOnLoadStart`、
无 `CastToJsonHookOffset` 时复用 `patchLegacyCDPFilter` 兜底。区别只在 CDP filter。

#### ABI 推导

三个平台上同一对函数的调用约定：

| 目标 | filter 入参 | helper 调用形式 |
| --- | --- | --- |
| Windows x86_64 (MSVC) | `rcx=this, rdx=sret, r8=span*` | `CastToJson(jsonOut, cborInput)` |
| Linux x86_64 (SysV) | `rdi=sret, rsi=this, rdx/rcx=span` | `CastToJson(jsonOut, cborInput, cborLen)` |
| **Linux arm64 (AAPCS64)** | **`x8=sret`**, `x0=this, x1=cbor, x2=len` | `CastToJson` 同样用 `x8=sret`，`x0/x1=span` |

关键点：`CastToJson` 自己也是按值返回 `std::string`，所以它想要的输出指针**同样在 x8**，
而进入 filter 时 x8 已经是那个指针了——不需要搬运。AAPCS64 还规定 sret 函数返回时
`x0` 等于结果地址，而 `CastToJson` 正好会这么返回。于是「丢掉 `this`、把 span 挪到 x0/x1、
尾调用」就是完整且符合 ABI 的实现：

```asm
; in:  x8 = sret std::string, x0 = this, x1 = cbor, x2 = len
[bti]           ; 仅当原入口是 landing pad，见下
mov x0, x1      ; cbor
mov x1, x2      ; len
b   CastToJson  ; 尾调用，x8 原样透传，它的 x0 返回值正是 filter 该返回的
```

对比 `darwin.ts`：那边 helper 是追加语义，必须先把 24 字节输出清零（构造 libc++ 短字符串）
再 `bl`，因此是 `bl` + `ret` 而非尾调用。

#### 分支保护（BTI / PAC）

filter 是通过间接调用（`blr`）到达的。若发行版用 `-mbranch-protection` 构建，函数入口的
第一条指令是 landing pad；直接覆盖它会让间接调用在 BTI 强制的页上触发异常。所以先探测、
需要时补一条 BTI：

```ts
// instructions an indirect call may land on where the binary is built with
// branch protection: any of BTI / BTI c / BTI j / BTI jc (HINT #32, #34, #36,
// #38), or a PACIASP / PACIBSP prologue, which doubles as a BTI c
const isLandingPad = (instruction: number) =>
    ((instruction & 0xffffff1f) >>> 0) === 0xd503241f ||
    instruction === 0xd503233f ||
    instruction === 0xd503237f;
```

编码依据（HINT 的 CRm:op2 位于 bit 11:8 与 bit 7:5）：

| 指令 | 编码 | 说明 |
| --- | --- | --- |
| `bti` | `0xd503241f` | HINT #32 |
| `bti c` | `0xd503245f` | HINT #34 |
| `bti j` | `0xd503249f` | HINT #36 |
| `bti jc` | `0xd50324df` | HINT #38，gum 的 `putBti()` 发的就是这条 |
| `paciasp` | `0xd503233f` | 签名返回地址，同时充当 `bti c` |
| `pacibsp` | `0xd503237f` | 同上，B key |

掩码 `& 0xffffff1f` 抹掉 op2，四种 BTI 变体都归一到 `0xd503241f`。`paciasp` / `pacibsp`
单独列出：它们不是 BTI，但在启用分支保护时同样是合法落点，覆盖掉会出同样的问题。
补发的 `bti jc` 比原来的 `bti c` 更宽松（同时接受跳转与调用），不会收紧约束；thunk 是尾调用，
不需要签名返回地址，所以用 BTI 替换 PAC 前言是安全的。

macOS 不用 BTI（用的是 PAC + arm64e），这也是 `darwin.ts` 没有这段的原因。

#### 写入方式

```ts
Memory.patchCode(address, 64, (code) => {
    const writer = new Arm64Writer(code, { pc: address });
    if (landingPad) {
        writer.putBti();
    }
    writer.putMovRegReg("x0", "x1");
    writer.putMovRegReg("x1", "x2");
    writer.putBranchAddress(castToJson);
    writer.flush();
});
```

用 `putBranchAddress()` 而不是 `darwin.ts` 那样的「先手算 ±128 MiB 距离再 `putBlImm()`」：
前者近距离发 `b`、超距离自动退化成 `ldr x16, <literal>` + `br x16`，于是不需要在
`Memory.patchCode` 回调里抛异常（在回调里抛会留下半写状态的代码页）。x16/x17 是
IP0/IP1 临时寄存器，尾调用里覆盖它们是安全的。

#### 其他

* `Process.arch !== "arm64"` 的前置断言，与 `darwin.ts` 一致。
* `CBORToJSONOffset` 显式报错：
  `CBORToJSONOffset is not supported on linux-arm64`。

### 3.3 `src/platform/linux.ts`——架构不匹配时给出明确错误

在 arm64 硬件上用 box64 之类跑 x86_64 版微信是常见用法，但那种进程 frida 没法有效 hook。
原本 `searchWmpfVersionInFile()` 已经把整个 `WeChatAppEx` 读进了 Buffer，顺手校验 ELF 头即可，
不需要改 `IPlatform` / `WmpfProcessInfo` 接口：

```ts
// ELF64 e_machine, little endian
const ELF_MACHINES: Record<number, string> = {
    0x3e: "x64", // EM_X86_64
    0xb7: "arm64", // EM_AARCH64
};

function assertWmpfArch(buffer: Buffer): void {
    if (buffer.length < 20 || buffer.toString("latin1", 0, 4) !== "\x7fELF") {
        return;
    }
    const machine = ELF_MACHINES[buffer.readUInt16LE(18)];
    if (machine !== undefined && machine !== process.arch) {
        throw new Error(
            `[frida] found a ${machine} WeChatAppEx, ` +
                `but this build of WMPFDebugger targets ${process.arch}`,
        );
    }
}
```

不是 ELF、或 `e_machine` 是表外的值时直接放行，不影响现有流程。

### 3.4 `.github/workflows/build.yml`

```yaml
- { os: ubuntu-latest, target: linux-x64 }
+ { os: ubuntu-24.04-arm, target: linux-arm64 }
```

`frida@17` 发布了 `frida-v17.x-napi-v8-linux-arm64` 预编译包（已在 frida 的 release 资产里确认），
所以 `yarn install` / `yarn build` / `./dist/wmpfdebugger --help`（这一步会 dlopen 内嵌的 addon）
在该 runner 上都成立。archive 步骤按 `RUNNER_OS` 分支，Linux arm64 走 tar.gz，产物名
`wmpfdebugger-linux-arm64.tar.gz`，release 作业无需改动。

### 3.5 文档

* `README.md` / `README.zh.md`：新增 **Linux (arm64)** 支持小节（列出已适配版本 26281），
  预编译版本段落加上 Linux (arm64)。
* `ADAPTATION.md`：hook 脚本表补 `frida/hook/linux-arm64.ts`，措辞由「平台」改为「目标」，
  并说明配置目录同样按目标划分、映射表在 `src/resources.ts` 的 `TARGETS`。

---

## 4. 验证记录

以下都是实际跑过的结果（在 darwin-arm64 上）：

| 验证项 | 结果 |
| --- | --- |
| `tsc -p .` + `tsc -p frida` | 通过；`--listFiles` 确认新 hook 在 `frida` 工程的检查范围内 |
| 四个目标各自 `collect_resources()` | `linux-arm64` hook 编译出 6250 B、0 个 config 且不崩；`linux-x64` 4 个；`win32-x64` 73 个 + auto-detect；`darwin-arm64` 3 个 |
| 非法目标 | `darwin-x64`、`linux-ia32` 均抛 `Unsupported platform: ...` |
| `yarn build` + `--help` | 产物 205.8 MiB，可运行（内嵌 addon 可加载） |
| thunk 实机反汇编 | 近距离：`mov x0, x1` / `mov x1, x2` / `b <helper>`；带 landing pad：前面多一条 `bti jc`；超距离：`mov` / `mov` / `ldr x16, <lit>` / `br x16`，连字面量共 24 字节，远小于 64 字节 patch 窗口 |
| landing pad 判别 | 四种 BTI 编码 + `paciasp` + `pacibsp` 全部命中；`nop` / `stp x29, x30` / `mov x0, x1` 均不误判 |

**未验证**：真机端到端。需要一台装了微信的 arm64 Linux 机器，以及一份真实的
`addresses.*.json`。thunk 的正确性目前建立在 AAPCS64 规则推导 + 反汇编核对上。

---

## 5. 已适配的版本

`frida/config/linux-arm64/` 下现有：

* `addresses.26281.json` —— **新 hook 方式**（带 `CastToJsonHookOffset`），默认加载这一份。
* `addresses.26281.old.json` —— 老的 hook 方式（无 `CastToJsonHookOffset`，CDP filter 地址
  不同），效果一致，仅作备份。

两份文件同版本号，`src/resources.ts` 只加载 `addresses.<数字>.json` 形式，`.old.json` 不会被
`configs[Version]` 收录，避免覆盖。要回退到老方式，把 `addresses.26281.json` 临时移走即可。

```json
{
    "Version": 26281,
    "LoadStartHookOffset": "0x6BCA7A4",
    "CDPFilterHookOffset": "0xD8BA278",
    "CastToJsonHookOffset": "0xD8B1518",
    "SceneOffsets": [56, 1528, 8, 1464, 16, 456]
}
```

（`SceneOffsets` / `MiniAppConfigStructOffsets` / `AppletStructOffsets` 三选一，取决于构建年代，
schema 见 `frida/hook/common/config.ts`。）

---

## 6. 已知限制与风险

* **`--auto-detect` 不支持本目标**。`frida/autodetect/` 下只有 `win32.js`，且其中显式要求
  `Process.arch === "x64"`。Linux arm64 只能走配置文件。
* **thunk 未经真机验证**。若实际构建里 `CastToJson` 的签名与 Linux x86_64 不同（例如 span 改为
  按引用传递），需要相应调整寄存器搬运；届时 `frida/hook/linux-arm64.ts` 的注释里已写明推导
  前提，便于对照修改。
* **`CBORToJSONOffset` 在本目标未实现**。如果将来某个 arm64 构建只暴露 crdtp 入口，可以把
  `darwin.ts` 里那条 thunk 提取到 `frida/hook/common/`，两个 arm64 目标共用。
* **x86 模拟器场景不受支持**，只是会明确报错（见 3.3），而不是支持 box64。
