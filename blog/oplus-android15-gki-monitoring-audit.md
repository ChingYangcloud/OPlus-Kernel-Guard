---
title: "欧加 ColorOS Android 15 GKI 6.6 (MT6991) 23+3 监控与 DPI 驱动逆向审计"
subtitle: "基于 6.6.118-android15-8-o-g15bab650beb0-4k 固件的 .symtab / .rodata 交叉静态取证"
slug: "oplus-android15-gki-monitoring-audit"
category: "逆向审计"
tags: ["GKI 6.6", "MT6991", "ColorOS 15", "DPI 审计", "Kprobe"]
summary: "对 vendor_modules.tar.gz 中 23 核心 + 3 关联监控驱动进行符号与重定位交叉取证，划分 T0–T3 四级风险，揭示 comm_netlink 25 类 Protobuf 总线、32 款 App SNI DPI、DNS 出站劫持及 21 路 Kprobe 查杀链。"
updated_at: "2026-11-20 13:51:45"
---

> **声明**：由于作者比较懒所以文案由美国大豆包整理。
>
> **GitHub 研究与源码仓库**：[https://github.com/ChingYangcloud/OPlus-Kernel-Guard](https://github.com/ChingYangcloud/OPlus-Kernel-Guard)（包含完整 `.symtab`/`.rodata` 逆向研究报告、`OPlus Kernel Guard v3.1.0` 空壳补丁源码 `sorce/` 与模块打包产物）。

---

## 研究背景与取证范围

在分析一加 Ace 5 至尊版（MT6991 / 天玑平台）与 ColorOS 15 固件 `6.6.118-android15-8-o-g15bab650beb0-4k` 时，我们对其 `vendor_modules.tar.gz` 中的内核模块（`.ko`）进行了系统性的离线 ELF 静态取证。

本次审计通过对目标模块执行 `.symtab` 符号表、`.rodata` 只读字符串常量池与 `.rela.rodata` 重定位表交叉引用还原，精准定位了 **23 个核心监控 / 拦截类内核模块** 与 **3 个关联支撑模块**（合称 **23+3 监控矩阵**），并按隐私与系统控制危害程度划分为 **T0（极高危，6 个）** 至 **T3（低危，6 个）** 共四个风险等级。

---

## 一、T0–T3 四级风险分层总览

| 风险等级 | 模块数量 | 核心能力特征 | 代表性关键模块 / 发现 |
| :--- | :---: | :--- | :--- |
| **T0 · 极高危** | 6 | 跨层流量 DPI 嗅探、DNS 出站劫持与丢包、kprobe 凭据与执行拦截、扫码与支付事件感知、基带防火墙、内核完整性校验 | `oplus_network_data_module.ko`、`oplus_network_dns_hook.ko`、`oplus_secure_guard_new.ko`、`oplus_network_qr_scan.ko`、`oplus_network_linkpower_module.ko`、`inte.ko` |
| **T1 · 高危** | 6 | 明文域名缓存上报、套接字 UID/PID 联动管控与异常链路处置 | `oplus_network_dns_cache.ko` 及同族网络策略/调度监控模块 |
| **T2 · 中危** | 5 | 运行时性能/功耗/网络质量统计、应用行为画像采样与框架接口暴露 | 性能与网络数据统计采集驱动（含 `mtk_mbraink.ko` 调度/采样接口等） |
| **T3 · 低危** | 6 | 硬件防误触、日志采集、基础状态监听与外围辅助感知 | 状态监测与外围诊断辅助驱动（含按键落盘保护等） |

---

## 二、核心 T0 / T1 驱动逆向技术取证

### 1. `oplus_network_data_module.ko`：25 类 Protobuf Netlink 总线与 32 款 App DPI

通过对 `comm_netlink` Generic Netlink 家族注册路径及 `.rodata` 消息结构追踪，确认该模块在内核态实现了高度结构化的通信枢纽：

- **`comm_netlink` 消息总线**：共定义并分发 **25 类 Protobuf 消息**，用于向用户态守护进程实时回传连接状态、应用特征与游戏链路事件。
- **TLS / QUIC SNI 深度包检测（DPI）**：内建面向 **32 款主流应用** 的流量识别特征，在内核网络钩子中直接提取 TLS ClientHello 与 QUIC 握手中的 SNI 字段。
- **关键导出回调**：通过 `notify_dpi_result` 与 `notify_game_main_server_ip` 向上层同步应用分类识别结果与游戏主服务器 IP 地址。

```text
[Netfilter / SKB Hook]
   └─▶ 解析 TLS / QUIC 握手 SNI (32 款 App 特征匹配)
         ├─▶ notify_dpi_result()           ──▶ comm_netlink (25 类 Protobuf 消息)
         └─▶ notify_game_main_server_ip()  ──▶ 同步主服务器地址至用户态调控服务
```

### 2. `oplus_network_dns_hook.ko` 与 `oplus_network_dns_cache.ko`：DNS 出站劫持与明文域名上报

- **出站 DNS 劫持伪造链（`oplus_network_dns_hook.ko`）**：注册核心钩子 `oplus_dns_hook_output_hook` 拦截出站 UDP/53 DNS 查询报文；在命中规则时直接在内核态构造伪造应答包注入协议栈，并调用 `kfree_skb_reason` 丢弃原始请求 `sk_buff`，使终端实际解析结果被静默替换。
- **明文域名缓存上报（`oplus_network_dns_cache.ko`）**：将解析过程中的明文 `domain` 字段留存并上报至统计通道，存在直接暴露用户访问域名历史的风险。

### 3. `oplus_secure_guard_new.ko`：21 路 Kprobe / Kretprobe 提权与执行拦截

静态解析该模块的探针注册表显示，其共在内核关键路径挂载了 **21 个探针**：

- **13 个 `kretprobe`** + **8 个 `kprobe`**，形成覆盖进程启动、SELinux 策略与凭据变更的实时监控网。
- 重点盯防 **`do_execveat_common`**（可执行文件启动链）与 **`sel_write_load`**（SELinux 策略热加载路径）。
- 持续比对进程 `cred` 结构体提权突变；一旦判定出现非授权 Root 提权或异常上下文切换，直接向目标进程投递 **`SIGKILL`** 强制终止，并触发审计事件 **`oplus_root_killed`**。

### 4. `oplus_network_qr_scan.ko`：扫码与支付行为感知

该模块直接挂接网络流量特征识别，在内核侧嗅探并标记特定应用的**扫码支付事件位**，将原本属于用户交互与支付隐私层的状态直接下沉到内核感知总线。

### 5. `oplus_network_linkpower_module.ko`：套接字阻断与基带级防火墙

通过交叉引用其内部符号，发现该驱动同时具备内核态套接字扼杀与 Modem 基带侧联控能力：

- **`sk_pid_hook_dsc_block_dns`**：基于套接字所属 PID 实施 DNS 查询阻断。
- **`asyn_destroy_sk`**：异步销毁指定 `struct sock`，强制中断既有 TCP/UDP 连接。
- **`send_mipc_set_packet_fw_to_md`**：通过 MIPC 通道直接向基带（Modem）下发数据包防火墙过滤规则，绕过常规 Android VpnService / Netd 管控平面。

### 6. `inte.ko` (v0.16)：内核模块加载白名单与系统调用表巡检

- 在模块加载路径挂载 **`load_module` `kretprobe`**，对正在加载的 `.ko` 执行 **SHA-256 白名单校验**。
- 启动周期性定时器，**每小时巡检一次 `sys_call_table` 哈希**，检测是否存在系统调用表挂钩篡改。

---

## 三、研究结论

从上述取证可见，单纯使用 `rmmod` 卸载相关驱动并不可行——一方面 `inte.ko` 与上层守护进程会校验模块与 Netlink 家族存活性，另一方面部分模块暴露的 `/proc/sys/net/*` 节点与 `ioctl` 接口缺失会引发系统框架异常甚至触发看门狗重启。这直接催生了我们在下一篇研究中所阐述的 **OPlus Kernel Guard v3.1.0 原位空壳绿灯架构**。
