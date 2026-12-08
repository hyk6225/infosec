# scan/ · MS17-010 无害探测脚本

自造 SMB 报文实现的补丁探测工具，用于挑战项⑤。原理与实测记录见 [`../docs/05-无害探测.md`](../docs/05-无害探测.md)。

## 文件

| 文件 | 说明 |
|---|---|
| `ms17010_probe.py` | 主程序，纯 impacket SMB1 协议栈 + 自拼 `SMB_COM_TRANSACTION`，不依赖任何现成 MS17-010 检测模块 |

## 依赖

```bash
# Kali 自带 impacket 即可（实测 0.14.0.dev0，smb.py 仍存在）
python3 -c "from impacket import smb; print('ok')"

# 若环境缺 impacket（注意 0.9.x 之后 smb.py 被移除的量产版本，不要乱升）
pip3 install --break-system-packages "impacket==0.9.24"
```

## 快速开始

```bash
# 自检（不需要任何靶机）
python3 ms17010_probe.py --self-test

# 单目标
python3 ms17010_probe.py 192.168.56.30

# 全网段 + 限速 + CSV
python3 ms17010_probe.py 192.168.56.0/24 -r 200 -o result.csv

# 经隧道打内网 C
python3 ms17010_probe.py 127.0.0.1 -p 4450
```

## 判定值

| 判定 | 含义 |
|---|---|
| `VULNERABLE` | 返回 `0xC0000205`，未打补丁 |
| `PATCHED` | 已打补丁，或非 SMB1 |
| `NO_SMB` | 445 不可达 |
| `AUTH_FAIL` | 需要凭据，无法判定 |
| `ERROR` | 其他异常，**不冒充漏洞** |

## 参数

| 参数 | 含义 | 默认 |
|---|---|---|
| `target` | CIDR / 逗号列表 | — |
| `-i` | 目标文件（一行一个） | — |
| `-o` | CSV 输出路径 | 无 |
| `-p` | SMB 端口 | 445 |
| `-t` | 单目标超时（秒） | 5.0 |
| `-w` | 并发线程 | 16 |
| `-r` | 全局限速（目标/秒） | 0（不限） |
| `-q` | 只输出结论行 | 关 |
| `--self-test` | 离线自检 | — |

## 当前验证状态

- [x] 离线自检四步全过
- [x] 报文合法性：`impacket-smbserver` 能解析到子命令分发层（日志 `subsection not found`），且服务端不崩溃
- [ ] 真值验证：需 Win7 未打补丁靶机（返回 `0xC0000205`）与已打补丁靶机（返回通用错误）各一台——待 B/C 就绪
- [ ] 全网段扫描的误报率统计（256 个目标跑一遍，人工抽检 10 个）
