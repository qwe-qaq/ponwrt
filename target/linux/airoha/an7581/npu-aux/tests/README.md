# AN7581 NPU 回归测试

## 离线验证

在本目录运行以下命令。SQM 和 WED 测试使用 Python 3、系统 C 编译器及 OpenSSL 开发文件。可用 `OPENSSL_PREFIX` 指定 OpenSSL 安装目录。

```sh
(cd sqm && python3 -B -m unittest test_sqm_datagrams_timing test_analyze_probe_timing \
    test_ap_be_radio test_ct_ack_checks test_sqm_wifi_rate_checks test_ifc_checks \
    test_tdma_probe_checks test_ct_ptk_checks test_tdma_retry_accounting test_ptk0_m4 test_rebind)
(cd wed-txs && python3 -B -m unittest test_analyze_txs test_rx_retry)
```

固件验证需要 RV32 工具链和 Python 的 `unicorn`，PCE/DPI 仿真还需要 `pyelftools`。

- [AMP](../README.md#build-and-verify) 核对内核补丁内嵌的启动代码，仿真各核心启动和停止。
- [审计固件](../audit/README.md#build-and-verification) 运行 C 自测和 Core 4–6 仿真。
- [PCE/DPI](../experiments/pce-dpi/README.md#build-validation-and-modes) 验证实验载荷的报文解析和状态恢复。

## 实机验证

[SQM 台架说明](sqm/README.md) 记录 HG5585F-CT 的具体接口、测试拓扑和配置恢复步骤。[双频调窗回归](sqm/README.md#ct-双频调窗回归) 包含四机型构建记录与 CT 实测数据。部分脚本会切换无线配置或临时加载模块，请在隔离台架上按场景运行。
