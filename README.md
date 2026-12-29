# AP01 0055 → 0031 降级研究

针对酷态科 AP01（`njcuk.enstor.ap01`）原厂 `1.0.2_0055` 的实验性降级工具。2026-12-29 在 **一台** 出厂 0055、BL618-BL4 的自有设备上成功观察到 0031 启动。不是官方工具，不保证其他硬件批次/固件版本可用。

## 风险和适用范围

- 默认硬锁关闭真实硬件写入（`ALLOW_HARDWARE_WRITE = False`）；默认运行只做本机镜像校验和离线计划。
- 固件回滚不是官方支持的操作，可能失去保修、配网或导致无法启动，需开盖维修。主机侧不能回读 Flash，也不能保证双槽完整或可恢复。
- 仅用于自己的设备、隔离且可信的本地网络；不要向公网暴露临时服务。请自行确保设备授权、准备恢复方案。不要并行进行官方 OTA，不要重复发送结果不明的写命令。
- 本仓库不包含厂商固件、修改后的固件二进制、云端凭据、设备标识、运行日志或证书。请从合法来源自行取得对应原厂镜像。

## 结构

- `ap01_0055_downgrade_candidate.py`：离线计划、身份/镜像校验、受监督的单次事务状态机。
- `test_candidate_offline.py`：29 项离线及本机环回测试（不接触真机/外部云）。
- `VERIFICATION.md`：脱敏的单台真机验证结论和限制。
- `UPSTREAM-MIT-NOTICE.txt`：保留参考 workbench 的 MIT 许可声明。

## 离线复验

要求 Python 3.10+、OpenSSL。真实云端交互依赖下方 firmware-tools 的 `XiaomiCloudClient`；不将该仓库代码或登录资料复制进本仓库。原厂镜像的长度和哈希均由脚本校验，禁止用其他固件替代。

1. 将合法取得的原厂 0031 镜像放在 `bins/ap01-1.0.2_0031.bin`。可核对下方参考项目的原厂镜像说明。
2. 本地构建供测试的传输文件（不要直接刷入该文件），随后运行离线测试：

```bash
python3 -B -c 'import ap01_0055_downgrade_candidate as m; m.TRANSPORT_0031.parent.mkdir(exist_ok=True); m.TRANSPORT_0031.write_bytes(m.make_preinverted())'
python3 -B ap01_0055_downgrade_candidate.py
python3 -B -m unittest -v test_candidate_offline
```

真实执行入口在源码中保留为受监督单次执行的实验路径，不建议盲目打开硬锁；不得把一次成功当成通用安全证明。云端凭据只保存在自己本地的上游配置中，不能提交 GitHub。

## 鸣谢与参考

- [interli3/cuktech-ap01-workbench](https://github.com/interli3/cuktech-ap01-workbench)（MIT，参考提交 `7f549f3527d1c5d25587334b60a5248d91e717c6`）：0041→0031 的社区降级流程，是本次 0055 研究的主要基础。
- [andy-JustSayWhen/cuktech-ap01-firmware-tools](https://github.com/andy-JustSayWhen/cuktech-ap01-firmware-tools)（参考提交 `73dc84df2e823f8fe214a6efaa46e786ded75180`）：云端设备识别、官方固件研究及客户端依赖；不重新分发其源码。
- [wqytommy666/cuktech-screen-controller](https://github.com/wqytommy666/cuktech-screen-controller)（MIT，参考提交 `87db85df0075e1e07de03e9f7a9576c6e663d291`）：最初的屏幕控制研究参考。
- [slepher/cuktech-ap01-firmware](https://github.com/slepher/cuktech-ap01-firmware)（MIT，参考提交 `5a4a714b456a53690fde5aa8691ec9a163644b7b`）：后续从 0031 安装定制平台、独立 App 的参考；并非本次降级脚本的直接依赖。

本项目是社区实验记录，与 CUKTECH、小米及上述项目作者无官方关联。感谢各位开发者分享研究成果。
