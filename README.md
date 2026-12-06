# BE6500 统一 Web 管理面板（`:7777`）

> **Copyright (c) 2026 Elvin Li (@elvin-li). All Rights Reserved.**  
> **版权声明：本项目源码与构建产物仅限个人下载并在个人路由器上原样运行，严禁修改源码、二次魔改、去除版权声明或用于任何商业用途。详见 [LICENSE](LICENSE)。**

为 **小米 BE6500 / BE6500Pro（已解锁 SSH 的 OpenWrt/MiWiFi 固件）** 打造的超轻量级 `:7777` 统一管理面板：
- **一键 SSH 安装**：一条命令部署完成，自动适配原生 `:7777` 直连或 `nginx :7777` 反代。
- **ShellCrash 全网页化**：ShellCrash 退居纯后台引擎，**安装/卸载、单&多订阅管理、节点切换与测速、重定向与 DNS 模式、黑白名单 MAC 过滤、YAML 规则在线编辑、内核/数据库更新、定时任务**全部在 `:7777` 网页完成，无需再进入 SSH 终端菜单。
- **小米中枢网关 Tier-2 `runc` 拆包省资源模块**：将内置 `miot_central` 容器从臃肿的 `dockerd + containerd` 拆包出来，改用轻量 `runc` + `tmpfs overlayfs` 运行，节省约 50~70 MB 内存并实现运行时零闪存写入磨损，同时支持 OTA 自动兼容与一键无损回滚。

---

## 🖼️ 界面预览（已脱敏）

| 仪表盘总览 | ShellCrash 全网页控制台 |
|---|---|
| ![仪表盘](docs/screenshots/01-dashboard.png) | ![ShellCrash概览](docs/screenshots/02-shellcrash.png) |
| **ShellCrash 分流与防火墙** | **小米中枢网关 runc 拆包** |
| ![ShellCrash防火墙](docs/screenshots/03-shellcrash-fw.png) | ![小米中枢拆包](docs/screenshots/04-mihub-runc.png) |

---

## 🔓 前置步骤：BE6500 开启 SSH / 获取 root 权限

如果您的 BE6500 / BE6500Pro 尚未解锁 SSH，可任选以下方式开启后再执行一键安装（安装脚本会自动附带 **SSH 永久固化**）：

### 方式 A：使用 `xmir-patcher`（推荐，兼容最新固件）
1. 电脑下载开源工具 `xmir-patcher` 并运行；
2. 输入路由器 IP（默认 `192.168.31.1`）与后台管理密码；
3. 按菜单一键解锁 SSH 并获取 `root` 登录权限。

### 方式 B：浏览器获取 `stok` + 命令注入（经典方式）
1. 浏览器登录 `http://192.168.31.1`，复制地址栏中 `;stok=` 与 `/web` 之间的字符串记为 `<STOK>`；
2. 电脑终端依次执行以下 4 条命令开启临时 SSH：
   ```sh
   curl -X POST "http://192.168.31.1/cgi-bin/luci/;stok=<STOK>/api/misystem/arn_switch" -d "open=1&model=1&level=%0Anvram%20set%20ssh_en%3D1%0A"
   curl -X POST "http://192.168.31.1/cgi-bin/luci/;stok=<STOK>/api/misystem/arn_switch" -d "open=1&model=1&level=%0Anvram%20commit%0A"
   curl -X POST "http://192.168.31.1/cgi-bin/luci/;stok=<STOK>/api/misystem/arn_switch" -d "open=1&model=1&level=%0Ased%20-i%20's%2Fchannel%3D.*%2Fchannel%3D%22debug%22%2Fg'%20%2Fetc%2Finit.d%2Fdropbear%0A"
   curl -X POST "http://192.168.31.1/cgi-bin/luci/;stok=<STOK>/api/misystem/arn_switch" -d "open=1&model=1&level=%0A%2Fetc%2Finit.d%2Fdropbear%20start%0A"
   ```
3. 打开 [https://miwifi.dev/ssh](https://miwifi.dev/ssh) 输入路由器底部 **SN 码** 算出 `root` 密码，使用 `ssh root@192.168.31.1` 登录。

> **自动 SSH 永久固化**：执行下方 `install.sh` 时会自动部署 `/data/auto_ssh/ssh_persist.sh`（写入 `ssh_en=1` / `telnet_en=1` / `uart_en=1` / `boot_wait=on`、放行 dropbear 并注册防火墙自启，**绝不修改您的 root 密码**；如需跳过可传 `PERSIST_SSH=0`）。

---

## 🚀 SSH 一键安装

SSH 登录到小米 BE6500 路由器后，执行以下命令即可完成安装：

```sh
curl -fsSL https://raw.githubusercontent.com/elvin-li/be6500-panel/main/install.sh | sh
```

### 国内网络镜像加速

```sh
GH_PROXY="https://gh-proxy.com/" curl -fsSL https://gh-proxy.com/https://raw.githubusercontent.com/elvin-li/be6500-panel/main/install.sh | sh
```

### 同时自动安装 ShellCrash（可选）

如果路由器尚未安装 ShellCrash，既可以在安装面板时直接带上环境变量自动安装，也可以安装完面板后在网页端【ShellCrash】页一键点击安装：

```sh
WITH_SHELLCRASH=1 curl -fsSL https://raw.githubusercontent.com/elvin-li/be6500-panel/main/install.sh | sh
```

安装完成后，浏览器访问 `http://<路由器LAN_IP>:7777`（例如 `http://192.168.31.1:7777`），使用路由器 **root / 后台密码** 登录即可。

### 卸载

```sh
curl -fsSL https://raw.githubusercontent.com/elvin-li/be6500-panel/main/uninstall.sh | sh
```

---

## 📦 模块整合清单（11 大模块）

原来的 20 个分散菜单已按使用场景重组为清晰紧凑的 11 个模块（子功能以顶部标签页切换）：

| 分类 | 模块 | 包含功能 |
|---|---|---|
| **总览** | 📊 仪表盘 | 双 WAN 状态/IP/uptime · 系统资源 · 服务与中枢状态 · 实时流量曲线 |
| **总览** | 📈 流量与设备 | 流量审计 · 设备清单（已知设备告警标记）· 单 IP 连接分析与反查 |
| **核心引擎** | 🚀 ShellCrash | 全网页化控制台：一键安装/卸载 · 节点切换与测速 · 多/单订阅 + `provider-sync` · 模式/DNS/端口/MAC 过滤 · `rules.yaml`/`user.yaml`/`proxies.yaml` 在线编辑 · 更新与定时 |
| **核心引擎** | 🏠 小米中枢拆包 | Tier-2 `runc` 拆包省资源：实时对比内存占用 · 主/备中枢探测 · 一键启用拆包 · 同步 Docker RootFS · 一键回滚原厂 Docker |
| **网络** | 🔀 双 WAN 分流 | mwan3 按 MAC 绑线 · 按域名绑线（dnsmasq + ipset）· 端口分流规则 · ShellCrash 旁路 |
| **网络** | 🌐 接口与无线 | VLAN / WAN 配置 · 物理网口 VLAN · 网络接口详情 · WiFi 射频与客户端 |
| **网络** | 🔐 WireGuard | 服务端状态 · Peer 列表与握手 · 一键生成 Peer 密钥与离线二维码 |
| **网络** | 🌍 DDNS | `dual-ddns.sh` 状态 · 跟随主线路域名管理 · 日志查看 |
| **运维** | 🩺 诊断与监控 | ping/DNS/路由/测速诊断 · 进程实时监控 · 系统/mwan3/PPPoE/WG/告警日志 |
| **运维** | ⚡ 优化与固化 | mwan3/告警参数调整 · 开机固化自动化 · 一键体检优化 · 节能模式 |
| **运维** | ⚙️ 系统信息 | 系统只读详情 · 一键打包下载配置备份 |

---

## 🌐 多语言界面

面板支持简体中文、English 和 Polski。语言可在登录页或侧边栏底部切换，选择保存在浏览器本地；首次访问按浏览器语言自动选择（不支持的语言回退到中文）。翻译运行时由 `frontend/i18n.js` 提供，动态渲染的模块内容也会在 DOM 更新后应用词条。中文仍是源语言；目前未覆盖的文本会保留中文。

## 🛡️ DMZ 主机

网络菜单新增 DMZ 主机管理：可查看状态、设置 LAN 目标 IPv4、启用或停用 DMZ。规则使用独立的 `firewall.be6500_dmz` UCI section，不覆盖其他端口转发规则；目标地址必须属于当前 LAN 子网。启用 DMZ 会将未被其他规则处理的入站连接全部转发到目标设备，存在明显安全风险。优先使用单端口转发，并为目标设备设置 DHCP 保留地址及本机防火墙。

## 🔐 安全与持久化设计

- **零明文密码**：登录直接通过 `openssl passwd` 比对 `/etc/shadow` 的 root hash，绝不修改或存储系统密码；Cookie/Bearer Token 为 40 位随机 hex，4 小时自动过期。
- **输入白名单与原子落盘**：所有外部参数均经过白名单校验；配置文件写入采用同目录 `tmp` + 哨兵校验 + `mv` 原子替换，防止闪存写满或断电导致配置损坏。
- **小米固件重启持久化**：核心文件全部安装于 `/data` 持久分区，并通过 `firewall.wan2admin` include、`/data/auto_start.sh` 与分钟级 cron 看门狗保障系统重启或固件刷新后自动恢复。

---

## 🛠️ 开发者构建发布包（Mac / Linux）

```sh
./build-release.sh
# 生成 dist/be6500-panel-arm64.tar.gz 与 dist/SHA256SUMS
```

---

## 📜 版权与许可声明

Copyright © 2026 **Elvin Li (@elvin-li)**. All Rights Reserved.

- ✅ **允许**：个人用户免费下载并在本人路由器上**原样**安装使用。
- ❌ **禁止**：修改任何源代码或前端页面、基于本项目创建衍生/魔改分支、移除或替换版权声明、或将本项目用于任何商业用途及收费服务。

详细条款请参阅 [LICENSE](LICENSE)。
