# AN7581 / MT7916 台架验证

## CT PTK0 原地换钥

`exp/npu-sqm` 已在 mt76 包中包含 144、145，在 hostapd 包中包含 886。此目录的同名副本用于复现早期 `ptkfix` 试验，请勿重复应用。mt76 和 hostapd 通过 nl80211 vendor 命令 `0x000ce7/0x50544b01` 协作，使用现有的控制端口接收路径。

只有已安装 PTK0 的 WPA2-PSK/CCMP-128 站点在发送 M3 时启用。请求依次携带 6 字节站点地址、16 字节待用 TK 和 32 字节 SHA256。摘要覆盖由新 KCK 和当次 M3 Replay Counter 生成的完整 99 字节 EAPOL-Key M4。仅发送站点地址即撤销窗口。驱动在成功投递、撤销、密钥变更、撤销授权、站点删除或一秒期限到达时清零。新 TK 只用于候选 M4 接收，WTBL 和 WCID 代际仍由标准安装路径更新。

MT7916 返回的失败帧为 26 字节 QoS 头和 107 字节载荷，硬件已剥离 CCMP MIC。对符合描述符和地址约束的单播 TID 6 帧，在副本上用现用 TK 撤销 CTR，再按需使用待用 TK。两条路径都要求 LLC/SNAP、EAPOL 头及完整摘要匹配。原 skb 保持 monitor-only，独立控制端口消息经 hostapd 进行标准 Replay Counter 和 EAPOL-Key MIC 校验。Extended Key ID 需要双 PTK 槽和独立 TX 切换支持，本组合保留原能力声明。

在 `../../tests/sqm` 运行 `python3 -B -m unittest test_ptk0_m4 test_ct_ptk_checks`。测试使用系统 C 编译器和 OpenSSL，可用 `OPENSSL_PREFIX` 指定安装目录。满载验收以稳定关联期间的连续换钥为准，逐次核对单个 M3、握手完成、WCID 代际严格增加 2，单独记录测试前后恢复配置所需的 BSS 重载。

`144-mt7915-98k-tdma-retry-epoch.patch` 让驱动按 WCID 发布授权和成对密钥代次，保留 98K BA 重排窗口。早期 TRY1 实验有测试端口和预算限制。当前固件默认在两条 TDMA 环上启用去重，验证入口见[双频接收去重](../../tests/sqm/README.md#ct-双频接收去重)。

`143-mt7915-98k-host-retry.patch` 是独立的 98K 主机接收实验，可在 mt76 的 141 之后单独应用。每个站点使用 256 项记录，保存 PN、无线序号和 TID。只有 Retry 且记录相同时才丢弃。A-MSDU 到达末片后才登记。运行 `python3 -B ../../tests/wed-txs/test_rx_retry.py` 验证单帧、聚合帧、站点隔离、序号回绕与槽位复用。实机用 `../../tests/sqm/test_wifi_rx_duplicate.py`，同时观察 `mt76/npu_rx` 的设备累计 `rx_retry_drops`，该计数包含背景流量。

CT 实验 r14 两轮直连 35,033 个探针全部收齐且无重复，硬件绑定 UDP 仍有 9 个重复。硬件分流可能使主机只收到部分子帧。实验补丁保留在此目录，生产包继续使用默认驱动。下文的 r8 和 142 仅用于 TXS 观测。

适用版本为 PonWrt `r0-sqm-13d5069-ef60e99` 四个 Wi-Fi 机型，内核依赖须精确匹配 `6.18.60~316aceb7f5c22282179069df10e43723-r1`，原驱动为 `kmod-mt7915e 6.18.60.2026.11.26~21c0868e-r7`。先在 CT 隔离台架验证。ECN 测试可以直接用原驱动。实验 r8 仅增加只读 TXS 观测，未改变 DSCP、ECN、队列分配或固件参数。

交付 ZIP 中探针和分析器与本文同目录。仓库中探针在上一级。主机需要 Python 3，双网口探针使用 macOS 的 IP_BOUND_IF。始终用有线管理口，确认具备串口恢复能力。不要用 Wi-Fi 会话切换无线驱动。

## 一、原固件基线与逐包 ECN

1. 记录板型、版本、`apk list --installed kernel kmod-mt7915e`、`airoha-npu-audit status`、`airoha-npu-audit sqm-status --json`、`/sys/kernel/debug/ppe/sqm_qos`。确认 WED 卸载开启，三核心心跳递增，配置代际同步，Meter 无待处理项。全程使用自有测试端点。
2. 同一台 Mac 的 WAN 侧接口接上游网络，LAN 侧依次接有线与 Wi-Fi。替换下例接口和地址，`--nat` 填待测机 WAN IPv4。每轮换端口，保持 SQM 配置不动。

```sh
python3 ../../tests/sqm/sqm_path_probe.py --wan en4 --server 198.51.100.30 --nat 198.51.100.1 \
  --lan en6 --client 192.0.2.20 --port 46301 --count 300 --interval 0.01 \
  --initial-client-tos 32 --client-tos 32 --initial-tos 32 --tos 32 --ecn-cycle
```

3. 预热 100 包后，双向 CS1 固定。上行 ECN 按 0、1、2、3 循环，下行错开两位。测量期间至少三次按本轮端口检查 `/sys/kernel/debug/ppe/entries` 的双向 BND、元组和索引。保存测试流对应的 IB1、IB2、data，检查 Wi-Fi 下行 GDM3 的 QID 为 0。发生重绑、额外上行包、缺失 TOS 或丢包时单列该轮并复测。
4. 检查 `uplink_pairs` 和 `downlink_pairs`。键为十进制发送 TOS→接收 TOS。对每个值单独取 `tos & 3` 检查 ECN，取 `tos >> 2` 检查 DSCP。每方向每个发送值应有 75 个样本。若 32、33、34、35 都变为 32，则 CS1 保留、ECN 清零。若均变为 0，则两者都清零。重点记录 CE（3）能否保留。对照非绑定首包及零负载环境，避免将拥塞置 CE 当作原值透传。每种路径至少三轮。

## 二、实验驱动切换

解压 ZIP，在主机执行 `shasum -a 256 -c sha256sums.txt`。将 r7、r8 两个 APK 保存到有线管理主机。路由器重启会清空 /tmp。检查版本、签名、内核依赖和安装预览。预览只应升级 kmod-mt7915e。若不匹配，停止操作。无需强制安装、重复刷机或卸载运行中的模块。

将 r8 传入路由器 /tmp，在维护窗口执行以下命令。先检查前两条结果，再安装。安装成功后正常重启。

```sh
apk verify /tmp/kmod-mt7915e-*21c0868e-r8.apk
apk --no-network --simulate add /tmp/kmod-mt7915e-*21c0868e-r8.apk
apk --no-network add /tmp/kmod-mt7915e-*21c0868e-r8.apk
```

重启后确认版本和无线关联，查找 `/sys/kernel/debug/ieee80211/phy*/mt76/wed_txs_tid`。读取对应 PHY 的文件，按自有 STA 地址筛选。若无线异常、WED 退出、驱动报错或 SQM 状态异常，停止测试并执行第四节。

## 三、WMM 观测与判定

- r8 只统计 WED 活跃时，已有 TXS 中 PID=2、格式=2、有效 STA 的报告。每个站点有 8 行。reports 为报告数，mpdu、retries、failed 是 TXS 原字段累计。聚合、重试和普通数据流会影响计数。不得把报告数直接当 UDP 包数。先确认有可重复的负载响应，若全零，记录为观测源未覆盖。
- 测试 STA 保持关联，停止后台应用。先采空闲起点、再采测量起点、最后采测量终点。三份均为同一 PHY 的 `wed_txs_tid` 输出，保留首行和测试站点的 8 行。记录单调时钟间隔。另存该站点 `netdev:<AP接口>/stations/<STA地址>/aqm` 的前两列及表头，供 TID 到 AC 映射使用。两段都应留出相同的报告延迟余量。
- 不带 `--ecn-cycle`，固定上行 TOS 32，分别测试下行 0→0、32→32、184→184 和 0→184，左值为 `--initial-tos`，右值为 `--tos`。每组至少三轮，新端口、双向 BND。比较稳定负载时，尽量在预热完成后才取测量起点。可以加长到 1000 包，避免错过测量窗口。单独记录首包和预热段。
- 主机离线分析示例，秒数用实际值替换。

```sh
python3 ../../tests/wed-txs/analyze_txs.py --station 02:00:00:00:00:01 --idle-seconds 10 \
  --test-seconds 10 --aqm aqm.txt idle.txt before.txt after.txt > result.json
```

分析器按时长扣除空闲增量。遇到 WCID 或站点起始时间变化、TID 缺行、计数回退时拒绝该轮。报告与 MPDU 的净增量都存在唯一正值第一名且一致时，才给出候选 TID。缺少 aqm 时 AC 留空。检查原始净增量、背景波动及重试，微小差异不作选队结论。每组三轮方向一致且不同标记可重复选择不同 AC，才记录差异化选队。站点还有其他流量、计数稀疏或各轮矛盾时，转独立空口观测。禁止从 NBQ、QID、时延或收到的 IP 标记推断空口等级。

## 四、回退与回传

将原 r7 重新传入 /tmp。用第二节命令替换为 r7，确认预览仅降级 kmod-mt7915e，安装成功后正常重启。检查 r7、无线关联、WED、审计、SQM、WRED、队列丢包和核心状态。保留前后对照，不导出其他客户端数据。

每轮回传机型、版本、路径、轮次、发送 TOS、接收分布、BND 是否稳定、丢包、p95、三份 TXS、aqm 映射、两段时长和分析 JSON。用一致的代号替换设备地址。不上传配置备份、规则、历史库。其余三个机型还需分别核对恢复入口、审计写入、SQM 自启、WRED 开关与停用复原、双向吞吐。

## 构建范围

补丁单独放在实验目录。复现时在独立构建输出中将 142 补丁接在 mt76 原有 141 补丁后，以 `PKG_RELEASE=8` 编译，仅取 kmod-mt7915e。依赖沿用原套件。四份 6.18.60 系统副本均已完成 APK 签名与 r7→r8→r7 离线文件验证，安装脚本和驱动加载留给台架。回退后的模块与原文件逐字节一致。
