# 批量 TCPing 工具 v1.2.3

一个 Windows 小工具：粘贴一批 IP / 域名，批量测试 TCP 端口连通性和延迟；对成功的主机再做**批量下载测速**，最后按速度挑出最快的 IP，并能**一键把挑好的 IP 加到你自己的 CF DNS 记录**里。免安装，双击即用。

> 下载最新版：https://github.com/cpddli/BatchTcping/releases/latest （下载 `BatchTcping.exe`）
> 仓库地址：https://github.com/cpddli/BatchTcping

![界面：先 TCPing，再对成功 IP 批量测速](screenshot.png)

> 截图里为了演示用了 5 MB / 10 秒（默认是 10 MB / 20 秒 / 并发 1）。

---

## 1. 快速开始

1. 双击 `批量TCPing.exe`（首次运行如遇 SmartScreen，点“更多信息 → 仍要运行”）。
2. 从 Excel 复制 IP 列（或整行），在工具左侧点“粘贴”或按 `Ctrl+V`（常规粘贴：先 `Ctrl+A` 全选再粘贴就是整块替换）。
3. 端口默认 `443`，按需调整次数、超时、并发。
4. 点“开始测试”（或按 `Ctrl+Enter`）。
5. 在结果列表里**拖选 / Shift 连选 / Ctrl 加选**想保留的行。
6. 点“② 批量测速”里的 **“对成功 IP 批量测速”**；有选中行时只测选中的成功主机，否则测全部成功主机。
7. 测速完成后点表头“测速(Mbps)”排序，再按 `Ctrl+C` 复制选中行，或用右键菜单“复制最快 IP / 复制全部成功 IP / 复制表格”。
8. 想让挑好的 IP 直接生效：点 **“添加 DNS…”**，勾选“添加前先删除同名记录”，一键写成 A 记录（见第 3 节）。

常用快捷操作：

- **主机列表（左侧输入框）**：`Ctrl+A` 全选、`Ctrl+C` 复制、`Ctrl+V` 粘贴——就是普通文本框的粘贴：有选区就替换选区，没选区就插入到光标处；右键菜单还有“全选 / 复制 / 粘贴 / 清空”。
- **结果列表**：`Ctrl+A` 全选、`Ctrl+C` 复制选中行；双击某行复制该地址；右键菜单可复制全部成功 IP / 最快 IP / 表格，或对选中 IP 测速。
- 点击表头排序，再点一次切换升/降序。
- 按钮区：`导入文件…`、`粘贴`、`清空`、`导出 CSV`、`添加 DNS…`。导出为 UTF-8 CSV，Excel 打开不乱码，含测速列。

---

## 2. 批量测速

**不需要先 TCPing**：左侧列表粘好 IP 后，直接点 **“开始测速”** 就会对列表里的所有主机下载测速（表格里 TCP 列显示 `-`、状态显示 `未测试`，测速列正常填值）。

![直接测速（未做 TCPing）](screenshot-direct.png)

测速目标的选择顺序：

1. 结果列表里有**选中行** → 只测选中的行；
2. 否则 → 测列表里的全部主机（TCPing 失败的会跳过，未测过的直接测）；
3. 列表为空 → 自动把左侧列表导成表格再测。

**测速参数**

| 参数 | 默认 | 说明 |
|---|---|---|
| 测速地址 | `https://speed.cloudflare.com/__down?bytes=10000000` | CF 官方 10 MB 测速文件；可换成你自己的大文件 URL |
| 大小 MB | 10 | 每个 IP 最多下载多少 MB（1–100），与 URL 自身大小取较小值 |
| 超时 s | 20 | 单个 IP 的测速总超时（5–120 秒） |
| 并发 | 1 | 同时测几个 IP（1–8）。默认 1 是**顺序测速**，排名最公平；并发 >1 时多个下载会争抢同一条出口带宽，只适合快速粗筛 |

**测速原理**

对每个 IP：连接 `IP:测速地址的端口`（默认 443），用 TLS + SNI/Host = 测速地址的域名，发送 HTTP GET，下载数据并统计：

```
速度(Mbps) = 稳态区间收到的正文字节数 × 8 ÷ 稳态区间用时(秒) ÷ 1,000,000
```

- **不计入连接、TLS 握手和首字节等待（TTFB）**：TTFB 单独记录在悬停提示里，不再拉低吞吐量。
- **跳过慢启动**：从正文第一个字节开始，先预热 300ms 不计入；之后至少要有 200ms 且 64KB 的稳态样本才采用。极快（整个下载在预热期内完成）或极慢的兜底情况才退回按整次请求平均。
- **停滞不再算成低速度**：连续 3 秒收不到任何数据就判定“下载停滞”，自动重试，单个 IP 最多尝试 3 次；连接中断、提前断开也会自动重试。重试成功的状态显示 `正常·重试N`。
- **慢样本自动复测**：单条到 CF 边缘的 TCP 连接可能瞬时限速到 1–2 Mbps，换一条新连接又能跑到 40–70 Mbps（实测同一 IP 在不同轮次会在 1 Mbps 和 60 Mbps 之间跳变，curl 直连同样复现，不是工具缓存或换 IP 的 bug）。首轮“限时未下完”的样本会立即换新连接重试（最多共 3 次）；整批跑完并冷却 3 秒后，仍限时的样本会再复测一轮（最多 2 次），最终取各次中最快的结果，状态显示 `正常·重试N次` 或 `重试N次·限时Xs·已下XMB`。
- **超时但仍在稳定传输**会按稳态速度给出结果，并标注 `限时Xs·已下XMB`，不会伪装成完整下载；真正卡死、重试后仍无数据的显示失败原因。
- 测速结果显示在列表的 **测速(Mbps)** 和 **测速结果** 两列；悬停可看计量字节/秒数、首字节延迟、重试次数和限时说明。点表头可排序，失败/未测的永远排在后面。
- 测速时也可以随时按“停止 (Esc)”，当前 IP 会中断，已完成的成绩保留。

> **为什么并发高时速度会忽高忽低？** 测速结果同时受本机宽带、Wi-Fi/路由器、CPU、代理 TUN、对端 CF 边缘限速影响。并发 >1 时多个 10MB 下载共享同一条出口，每个连接拿到的份额不同，而且先跑完的连接会让出带宽，后面的 IP 看起来更快——所以并发成绩不能直接横向比较，更不代表某个 IP 的真实上限。**挑选最快的 IP 请把测速并发设为 1**；工具在并发 >1 时会在状态栏提示“仅粗测”。

**换成你自己的测速文件**

把“测速地址”改成你域名上一个**真实的大文件**即可，例如：

```
https://你的域名/10mb.bin
```

程序会自动用这个 URL 的域名作为 SNI 和 Host（不需要额外填节点信息）。

> 注意：VLESS + WebSocket 节点的根路径 `/` 是 WS 入口，不是大文件；拿它直接测速通常只会得到 405/400 或很小的响应。要测自己节点链路，请在自己的站点上放一个 5–10 MB 的静态文件，再用它的完整 URL。

**关于 HTTP 403 / error code 1034**

`speed.cloudflare.com` 属于 CF 官方，但并不是所有 CF 边缘 IP 都允许访问它。某些 IP 会返回：

```
HTTP 403  error code: 1034
```

这表示该边缘 IP 被限制访问这个官方测速服务，**不代表你的节点不能用**。遇到 403：换一个 IP 再测，或改用你自己域名上的大文件 URL（最贴近你的节点实际链路）。

---

## 3. 快速添加 DNS 记录（对接自建 Worker）

点主界面 **“添加 DNS…”** 打开对话框，测完挑好的 IP 可以直接写成 A 记录，不用再打开网页后台。

![快速添加 DNS 记录](screenshot-dns.png)

填写步骤：

1. **API Token**：粘贴你的 Cloudflare API Token（需要 `Zone.DNS:Edit` 权限）。勾选“显示”可查看明文。
2. **服务器**：填你自己用 Workers 搭的 DNS 管理器地址（例如 `https://dns.example.com`）；填一次会记住在本地 `DnsConfig.ini`。
3. **域名**：点“读取域名”，程序调用 `/api/zones` 拉列表；下次打开会自动读取（Token 已记住）。
4. **记录名称**：只填前缀，例如 `cdn` → 生成 `cdn.你的域名`；填 `@` 表示根域名。
5. **类型 / TTL / 代理**：A 或 AAAA；TTL 自动=1；勾选“开启 CDN 代理”就是小黄花（proxied）。
6. **要添加的 IP**：右侧三个按钮可一键填入——
   - `左侧列表`：左侧输入框里的全部 IP；
   - `TCPing 成功`：结果里 TCPing 成功的主机（按延迟从低到高）；
   - `测速最快`：结果里测速成功的主机（按速度从高到低）。
7. 需要替换旧记录时勾选 **“添加前先删除同名记录”**：先按名称+类型删除已有记录，再逐条新增。
8. 点 **“开始添加”**，下方日志会逐条显示 `✓ 域名 → IP` 或具体错误（如 `Invalid request headers（6003）`）。

说明：

- 走的是你 Worker 的接口：`/api/zones`、`/api/dns?zoneId=`、`/api/dns/create`、`/api/dns/delete`，请求头与你网页版一致（`Authorization: Bearer <token>`）。
- 每条 IP 单独创建，失败只影响那一条，日志里能看到是哪个 IP 出错。
- Token 用 Windows DPAPI 加密后存在 `DnsConfig.ini`（只对当前 Windows 用户可解），服务器地址、记录名、TTL 等也记在这里，下次自动带出。

---

## 4. 本地代理 / Clash TUN 的重要说明

如果开着 Clash Verge / Mihomo 的 **TUN（虚拟网卡）模式**或全局代理：

- TCPing 会被本机代理“秒接受”，连 `192.0.2.1` 这种保留地址都显示正常，延迟只有 0.5 ms；
- 测速也会走代理链路，测到的是**代理出口的速度**，不是本机到该 IP 的直连速度。

工具启动时用 `192.0.2.1:443` 自检；发现异常会在结果区上方显示橙色警告。

要测真实直连：

1. **关闭 TUN**（Clash Verge：设置 → 虚拟网卡 / TUN 模式 → 关闭），再测；或
2. 只测延迟时，可勾选 **“TLS 握手”** 模式（TLS 握手能穿透 TUN 的假连接，见第 5 节）。但**下载测速仍会走 TUN/代理**，要测 IP 的真实下载速度必须关闭 TUN。

---

## 5. 输入格式

每行一个，可混合：

```
1.1.1.1
1.1.1.1:8443
1.1.1.1 8443
example.com
https://example.com/path
```

- **可直接粘贴 Excel**：整列或整行都行。程序取每行第一个 IP / 域名，并把紧跟的数字当作端口（如 `206.237.2.10	443	TRUE	HKG` → `206.237.2.10:443`）。
- **支持 IPv6**：可直接粘贴 `2606:4700:4700::1111`、`[2606:4700:4700::1111]:8443` 这样的 IPv6 地址（测速和 TCPing 都支持，连接时会自动用对应地址族）。
- **域名会自动展开**：粘贴 `cdn.example.com` 这种域名时，会先解析出它的 IP，每个 IP 单独一行测试（截图里 1 个域名 → 11 行 IP）。右上角的 **“域名解析”** 三选项决定展开哪些地址：

  | 选项 | 说明 |
  |---|---|
  | **全部** | A + AAAA，v4 在前、v6 在后（默认） |
  | **仅 v4** | 只测 A 记录 |
  | **仅 v6** | 只测 AAAA 记录；域名没有 AAAA 时会提示“没有 AAAA 记录” |

  ![域名自动展开成全部 IP](screenshot-domain.png)

  ![域名解析全部/v4/v6 选项](screenshot-v6.png)

  - 解析优先走 DoH（`doh.pub` → `dns.alidns.com` → `dns.google` → `cloudflare-dns.com`），避免本地 DNS 被代理/TUN 改写成假 IP。
  - **记录很多时也能拿到全部 IP**：公共递归 DoH 面对同一域名的几十上百条 A/AAAA 记录时可能只返回前一部分（甚至返回 SERVFAIL）。工具会同时找出该域名的权威 DNS 服务器，**并行直连它们的多个地址并用 TCP 查询完整记录集**（不受 UDP 截断影响），再与递归 DoH 的结果合并去重；支持同区域及跨区域的 CNAME 链。只有权威查询全部失败时才退回递归 DoH / 系统 DNS（系统 DNS 同样按所选地址族过滤）。
  - 勾选“TLS 握手”时，这些 IP 会自动用**原域名**作 SNI（不用再手动填 SNI 框），能验证该 CDN 域名在各 IP 上是否正常响应。
  - 悬停行可在提示里看到“由域名 xxx 解析得到”；解析结果（用了哪个 DoH 或权威 DNS、解析出哪些 IP）显示在左下角状态栏的提示里。
  - 手输的纯 IP 不参与解析展开，原样测试（即使选“仅 v6”，粘进来的 v4 地址也照测）。
- 表头（`IP地址`、`端口`、`TLS`、`数据中心` 等）、空行、`#` / `//` 开头的行会被忽略。
- 重复的“地址:端口”自动去重。
- 可把 `.txt` / `.csv` 拖进左侧输入框，或点“导入文件…”。

---

## 6. TLS 握手模式

默认的 TCPing 只统计 TCP 建连时间。勾选 **“TLS 握手”** 后，会额外完成一次真实 TLS 握手（SNI 默认 `cloudflare.com`）：

- 能穿透 Clash TUN 的本地假连接，测到真实的握手往返；
- 也可以验证目标 443 端口是否真的能完成 TLS（有些 IP TCP 通但 TLS 不通）；
- 它跳过证书校验，只用于连通性 / 延迟测试，**不代表安全验证**；
- 测的是“TCP 建连 + TLS 握手”的总时间，数值会比纯 tcping 高一个 RTT 左右。

![TLS 握手模式](screenshot-tls.png)

测自己的网站时：输入域名可把 SNI 留空（自动用域名）；输入 IP 时请填写该 IP 对应网站认可的域名。

---

## 7. 结果列

| 列 | 含义 |
|---|---|
| # | 原始输入顺序 |
| 地址 / 端口 | 目标 |
| 成功/次数 | TCPing 成功次数 / 总次数 |
| 丢包 | TCPing 失败比例 |
| 最小 / 平均 / 最大 / 上次 | TCPing 延迟统计（毫秒） |
| 状态 | `正常`、`丢包 x%` 或错误（超时 / 拒绝连接 / TLS 超时 等） |
| 测速(Mbps) | 下载测速结果，未测或失败为 `-` |
| 测速结果 | `正常`、`连接中断`、`HTTP 403 …` 等 |

- 整行红色：TCPing 全部失败；橙色：部分失败。
- 鼠标悬停行可看到完整错误和测速字节/耗时。

---

## 8. 命令行版（可选）

`tcping-cli.exe` 适合脚本、批处理或定时任务：

```bat
:: 只做 TCPing
tcping-cli.exe 1.1.1.1 8.8.8.8 223.5.5.5 --count 4

:: TCPing + 对成功 IP 批量测速（CF 官方 10 MB）
tcping-cli.exe --file ips.txt --speed-url "https://speed.cloudflare.com/__down?bytes=10000000"

:: 自定义文件、测 5 MB、并发 2
tcping-cli.exe --file ips.txt --speed-url "https://your.domain/10mb.bin" --speed-size 5 --speed-concurrency 2

:: 导出 CSV（含测速列）
tcping-cli.exe --file ips.txt --speed-url "https://speed.cloudflare.com/__down?bytes=10000000" --csv result.csv

:: 全部参数
tcping-cli.exe --help
```

主要选项：

```
--port 443         默认端口
--count 4          每个主机 TCPing 次数
--timeout 1000     单次 TCPing 超时毫秒
--interval 100     探测间隔毫秒
--concurrency 32   TCPing 并发主机数
--tls              使用 TLS 握手测延迟
--sni 域名         TLS 模式的 SNI
--resolve all      域名解析：all=全部 / v4=仅 A / v6=仅 AAAA（默认 all）
--speed-url URL    启用批量下载测速（只测 TCPing 成功的主机）
--speed-size 10    每个 IP 下载上限 MB
--speed-timeout 20 单个 IP 测速超时秒
--speed-concurrency 1  测速并发（默认 1）
--csv 结果.csv     导出 CSV（包含测速列）
```

退出码：`0` 全部 TCPing 成功，`1` 有 TCPing 失败主机，`2` 参数 / 输入错误（测速失败不会改变退出码）。

---

## 9. 检查更新 & 发布到 GitHub

**客户端更新**

主界面右下角有 **“检查更新”** 按钮，点一下会：

1. 请求 `version.json`（地址默认 `https://github.com/cpddli/BatchTcping/releases/latest/download/version.json`，用 GitHub 主站 + `latest` 别名自动指向最新版本；可在 `BatchTcping.ini` 里用 `updateurl=...` 覆盖，不用重新编译）；
2. 对比 `version` 字段和本机版本；
3. 有新版本时提示下载，下载完成后自动关掉自己、替换 exe、重启，并把下载的 exe `Unblock`（解除从网上下载的“锁定”标记）。

`version.json` 格式：

```json
{
  "version": "1.2.3",
  "url": "https://github.com/cpddli/BatchTcping/releases/download/v1.2.3/BatchTcping.exe",
  "notes": "更新说明"
}
```

- `url` 指向**新 exe 的直接下载地址**（GitHub Release 的资产 URL，URL 里的文件名不限，程序会按内容替换成本地文件名）。
- 版本号用纯数字点分格式比较（`1.10.0 > 1.9.9`）。
- 为什么不用 `raw.githubusercontent.com`：它在部分网络会被重置/阻断，GitHub 主站的 Release 下载更稳。

**发布新版本（在开发机上的流程）**

1. 改 `BatchTcping.cs` / `DnsWire.cs` / `DnsTools.cs` / `Updater.cs`；
2. 把 `Updater.cs` 顶部的 `AppInfo.Version` 和根目录 `version.json` 的 `version`、`url` 同步改大；
3. 重新编译两个 exe；
4. `git add -A && git commit && git push`（把源码、version.json 推上去）；
5. 在 GitHub 建 Release（tag `v1.2.3`），把编译好的 `批量TCPing.exe` 上传为资产 **`BatchTcping.exe`**，同时把 `version.json` 也上传为资产 **`version.json`**；
6. 客户端点“检查更新”即可拉取新版本。

> “下次改动自动推送”：源码都在仓库里，每次改完跑第 3、4 步就能把改动推到 GitHub；客户端无需重新下载整个仓库，点“检查更新”就拿到新 exe。

---

## 10. 文件说明

| 文件 | 作用 |
|---|---|
| `批量TCPing.exe` | 图形界面主程序 |
| `tcping-cli.exe` | 命令行版本 |
| `BatchTcping.cs` | 完整源码（C# / WinForms，主程序） |
| `DnsWire.cs` | DNS 报文解析与权威 DNS（TCP）查询源码 |
| `DnsTools.cs` | “快速添加 DNS 记录”源码（Worker API 客户端 + 对话框） |
| `Updater.cs` | 自动更新（版本对比、下载、替换）源码 |
| `version.json` | 更新配置（客户端据此判断是否有新版） |
| `.gitignore` | 忽略本地配置 / 编译缓存 |
| `app.ico` / `app.manifest` | 图标与 DPI 清单 |
| `BatchTcping.ini` | 自动保存测速/探测参数（可删除，删除后恢复默认） |
| `DnsConfig.ini` | 保存 DNS 服务器地址、记录名、TTL 与加密后的 Token |
| `crash.log` | 仅程序出错时生成；反馈问题时可提供 |
| `启动.vbs` / `启动.bat` | 备用启动器（见第 11 节） |
| `一键修复弹窗.bat` | 一键给程序签名 + 信任证书，彻底消除本机弹窗（见第 11 节） |
| `代码签名证书.cer` / `签名.ps1` | 给 exe 签名用（见第 11 节） |
| `screenshot*.png` | 界面截图 |

---

## 11. Windows 提示“已保护你的电脑 / 无法识别的应用”怎么彻底解决

**原因**：exe 没有有效代码签名，这台电脑的 SmartScreen“检查应用和文件”开着，所以每次双击都会被拦。别的电脑不弹，是因为那台关掉了检查、或已经放行过。

**彻底解决（推荐，一次操作后直接双击 exe 也不再弹）**

双击 **`一键修复弹窗.bat`**。它会做两件事：

1. 把 `代码签名证书.cer` 装进“受信任的根证书颁发机构”（Windows 会弹**一次**安全警告，点“是”；这是 Windows 的强制安全设计，任何工具都无法替你跳过这一步）；
2. 给 `批量TCPing.exe` 和 `tcping-cli.exe` 重新签名。

签名状态变成 **Valid** 后，直接双击 exe 就不会再弹窗了。以后每次重新编译 exe 后再跑一次这个 bat 即可（几秒钟）。

**为什么没有“零操作”的办法**

- SmartScreen 对“没有受信签名的 exe”必然拦截，除非关掉检查或给它一个受信任的签名；
- 受信任的签名需要证书装进根证书库，Windows 强制要求人工点一次“是”（防止恶意程序偷偷安装证书）；
- 要**所有电脑**都不弹，唯一的干净办法是买一张正规代码签名证书（OV/EV，几百元/年）签名，自签证书只对本机有效。

**其他方式**

- **A. 用 启动.vbs / 启动.bat 启动**：不经过 SmartScreen，任何电脑都有效，但属于“换个入口”，不是“修复 exe”。
- **B. 关闭 SmartScreen“检查应用和文件”**：系统级、需管理员，本机所有未签名程序都不再提示（安全性略降）。

---

## 12. 系统要求与限制

- Windows 10 / 11，自带 .NET Framework 4.8 即可运行；无需管理员权限。
- 本工具做的是 **TCP 连接 / TLS 握手 / HTTP 下载**，不是 ICMP ping。
- 测速结果是本机当前网络的一次采样；并发测速会互相抢带宽，排名建议用并发 1。
- 未做代码签名，部分安全软件可能误报；源码在同目录，可自行审查或重新编译。

重新编译（Windows 自带 csc）：

```bat
"%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /codepage:65001 ^
  /target:winexe /out:批量TCPing.exe /win32icon:app.ico /win32manifest:app.manifest ^
  /optimize+ /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll ^
  /r:System.Web.Extensions.dll /r:System.Security.dll ^
  BatchTcping.cs DnsWire.cs DnsTools.cs Updater.cs

"%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /codepage:65001 /define:CLI ^
  /target:exe /out:tcping-cli.exe /win32icon:app.ico /optimize+ ^
  /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll ^
  /r:System.Web.Extensions.dll /r:System.Security.dll ^
  BatchTcping.cs DnsWire.cs DnsTools.cs Updater.cs
```
