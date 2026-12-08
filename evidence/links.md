# evidence/ · 证据清单

> 所有结论都要能在这里找到原始产物。**不要提交大文件**（pcap/录屏/ISO 已在 `.gitignore` 排除），
> 仓库里只放清单和小的文本证据，大文件放网盘/队友机器，链接写在这里。

## 命名规范

```
R{n}_{类型}_{内容}
```

| 段 | 取值 |
|---|---|
| `n` | 轮次：1=未打补丁，2=打补丁后，3=回滚验证 |
| 类型 | `probe`（探测）/ `exploit`（利用）/ `pcap`（抓包）/ `shot`（截图）/ `log`（日志） |
| 内容 | 简短描述，如 `seg`（网段扫描）、`hidtran`（Trans 过程） |

例：`R1_probe_seg.csv`、`R2_exploit_zzz.log`、`R1_pcap_ms17010.pcap`

## 清单

> 状态：⬜ 待采集 / ✅ 已采集 / ❌ 失败（保留失败记录，报告里有价值）

### R1 · 未打补丁基线

| 编号 | 产物 | 说明 | 状态 | 路径/链接 |
|---|---|---|---|---|
| R1-probe-1 | 探测结果 CSV | `ms17010_probe.py 192.168.56.0/24 -o R1_probe_seg.csv` | ⬜ | — |
| R1-exploit-1 | exploit 输出 | `zzz_exploit.py 192.168.56.30` 完整 stdout/stderr | ⬜ | — |
| R1-pcap-1 | 抓包 | 445 全流量，含 4 个阶段 | ⬜ | — |
| R1-shot-1 | shell 截图 | 拿到 C 的 shell，带时间戳 | ⬜ | — |
| R1-log-1 | 命令日志 | `script` transcript | ⬜ | — |

### R2 · 打补丁后（KB4012212）

| 编号 | 产物 | 说明 | 状态 | 路径/链接 |
|---|---|---|---|---|
| R2-qfe-1 | 补丁验证 | `wmic qfe get HotFixID \| findstr KB4012212` 有输出 | ⬜ | — |
| R2-probe-1 | 探测结果 | 预期 `PATCHED` | ⬜ | — |
| R2-exploit-1 | exploit 输出 | 预期在阶段③/④失败 | ⬜ | — |
| R2-pcap-1 | 抓包 | 与 R1 逐帧对比 | ⬜ | — |
| R2-diff-1 | 差异分析 | `diff R1_smb.txt R2_smb.txt` | ⬜ | — |

### R3 · 回滚验证

| 编号 | 产物 | 说明 | 状态 | 路径/链接 |
|---|---|---|---|---|
| R3-probe-1 | 探测结果 | 预期与 R1 一致，证明差异来自补丁 | ⬜ | — |

### A 侧自建证据（已完成部分）

| 编号 | 产物 | 说明 | 状态 | 路径/链接 |
|---|---|---|---|---|
| A-env-1 | 探测脚本自检 | `--self-test` 四步全过 | ✅ | 见 `../docs/05-无害探测.md` §5.1 |
| A-env-2 | 报文合法性验证 | `impacket-smbserver` 日志 `subsection not found` = 报文解析正确 | ✅ | `../docs/05-无害探测.md` §5.2 |
| A-env-3 | Kali 环境快照 | `net-ready` UUID `e9d60036-a4c0-4a99-a8e0-b5597f11fa25` | ✅ | `../../workplace/lab/A-Kali配置.md` §8.5 |
| A-env-4 | VirtualBox 驱动修复记录 | 精简安装缺 `netlwf`/`netadp6` 的完整排查过程 | ✅ | `../../workplace/lab/A-Kali配置.md` §8.2 |

## 大文件存放

| 内容 | 大小级别 | 存放位置 |
|---|---|---|
| pcap | 10–200 MB | 本地保留，不入库；报告只贴截图和 `tshark` 文本输出 |
| 演示录屏 | 100–500 MB | 网盘，链接填下表 |
| ISO | GB | 不入库，`.gitignore` 已排除 |

| 内容 | 链接 | 备注 |
|---|---|---|
| 演示录屏 v1 | 待补 | — |
| pcap 合集 | 待补 | — |
