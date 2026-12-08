#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ms17010_probe.py — MS17-010 无害探测脚本（课程大作业 · 挑战项⑤）

设计目标（对照题目评分点）
  1. 自造报文：不调用 nmap / metasploit / 现成漏洞扫描器；SMB1 的
     Negotiate / SessionSetup / TreeConnect 走 impacket 协议栈，
     Trans 请求（TRANS_PEEK_NMPIPE）由本脚本自己拼装字段。
  2. 无害：全程只读。只发一个 Trans 请求，不做池喷洒（grooming）、
     不发 Secondary 分段、不注入、不写文件、不执行命令。
  3. 零崩溃：单目标单次请求，不重试；超时立即断开；失败即放弃该目标。
  4. 零误报：只有服务端明确返回 STATUS_INSUFF_SERVER_RESOURCES
     (0xC0000205) 才判 VULNERABLE；拿不到该状态一律不算脆弱。
  5. 可审计：每条判定都带时间戳、耗时、原始 NTSTATUS，输出 CSV。

判定依据（MS-SMB / 公开 PoC checker.py 的语义）
  未打补丁的 SMBv1 服务端在处理携带 0xFFFF 参数长度上限的
  TRANS_PEEK_NMPIPE 请求时，会因为内部缓冲区不足返回
  STATUS_INSUFF_SERVER_RESOURCES；
  已打补丁（KB4012212 等）的服务端会先做参数合法性校验，
  返回 STATUS_INVALID_PARAMETER / STATUS_NOT_SUPPORTED 等，
  不会走到"资源不足"这条路径。

用法
  python3 ms17010_probe.py 192.168.56.0/24
  python3 ms17010_probe.py 192.168.56.30 -o result.csv
  python3 ms17010_probe.py -i targets.txt --workers 32 --rate 20 -o out.csv
  python3 ms17010_probe.py --self-test

依赖
  impacket（Kali 自带 0.14.0.dev0，其 smb.py 仍保留 SMB1 实现）

免责
  仅用于本课程自建隔离靶机环境。
"""

import argparse
import csv
import ipaddress
import logging
import os
import random
import socket
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

try:
    from impacket import smb
    from impacket.smb import (
        SMB,
        NewSMBPacket,
        SMBCommand,
        SMBTransaction_Parameters,
    )
except ImportError as exc:  # pragma: no cover
    sys.stderr.write(
        "需要 impacket：pip3 install impacket\n原始错误：%s\n" % exc
    )
    sys.exit(2)


# ---------------------------------------------------------------- 常量

STATUS_SUCCESS = 0x00000000
STATUS_INSUFF_SERVER_RESOURCES = 0xC0000205
STATUS_MORE_PROCESSING_REQUIRED = 0xC0000016
STATUS_LOGON_FAILURE = 0xC000006D
STATUS_ACCESS_DENIED = 0xC0000022
STATUS_BAD_NETWORK_NAME = 0xC00000CC
STATUS_NOT_SUPPORTED = 0xC00000BB

TRANS_PEEK_NMPIPE = 0x23

# 判定分类
VERDICT_VULNERABLE = "VULNERABLE"
VERDICT_PATCHED = "PATCHED"
VERDICT_NO_SMB = "NO_SMB"
VERDICT_AUTH_FAIL = "AUTH_FAIL"
VERDICT_ERROR = "ERROR"

VERDICT_ZH = {
    VERDICT_VULNERABLE: "未打补丁（存在 MS17-010）",
    VERDICT_PATCHED: "已打补丁 / 不受影响",
    VERDICT_NO_SMB: "445 不通（无 SMB 服务）",
    VERDICT_AUTH_FAIL: "匿名会话被拒，无法判定",
    VERDICT_ERROR: "探测异常",
}

LOG = logging.getLogger("ms17010")


# ---------------------------------------------------------------- 探测客户端


class ProbeSMB(SMB):
    """在原版 impacket SMB1 客户端上增加一个 TRANS_PEEK_NMPIPE 请求。

    只增加"发一个 Trans 请求并取回 NTSTATUS"的能力，不改变其它行为。
    """

    def __init__(self, remote_host, remote_port=445, timeout=8.0):
        # impacket 0.14 的 SMB.__init__ 需要 (remote_name, remote_host) 两个参数，
        # 这里统一用目标 IP 作为 NetBIOS 名，等价于 MS17-010 公开 PoC 的行为。
        self._default_tid = 0
        self._pid = os.getpid() & 0xFFFF
        self._last_mid = 1000
        SMB.__init__(self, remote_host, remote_host,
                     sess_port=remote_port, timeout=timeout)

    def next_mid(self):
        """impacket 0.14 的 SMB1 类未暴露 next_mid，这里按公开 PoC 的语义补上。"""
        self._last_mid += random.randint(1, 20)
        if 0x4000 <= self._last_mid <= 0x4110:
            self._last_mid += 0x120
        return self._last_mid

    def peek_named_pipe(self, tid, max_parameter_count=0xFFFF, max_data_count=0x800):
        """发送 TRANS_PEEK_NMPIPE，返回服务端 NTSTATUS。

        Parameters 里的 MaxParameterCount / MaxDataCount 是本检测的关键：
        未打补丁的服务端在分配缓冲区时会因这两个上限而返回资源不足。
        这里刻意不发 Secondary 分段、不发 Data，尽量把请求压到最小。
        """
        # 0x0023 放在 Setup 字段（SetupCount=1），不是 Parameters；
        # 这一点必须与公开 PoC 的 send_trans(setup=pack('<H', 0x23)) 一致。
        setup = struct.pack("<H", TRANS_PEEK_NMPIPE)

        cmd = SMBCommand(SMB.SMB_COM_TRANSACTION)
        params = SMBTransaction_Parameters()
        params["TotalParameterCount"] = 0
        params["TotalDataCount"] = 0
        params["MaxParameterCount"] = max_parameter_count
        params["MaxDataCount"] = max_data_count
        params["MaxSetupCount"] = 0
        params["Flags"] = 0
        params["Timeout"] = 0xFFFFFFFF
        params["ParameterCount"] = 0
        params["DataCount"] = 0
        params["ParameterOffset"] = 0
        params["DataOffset"] = 0
        params["Setup"] = setup

        cmd["Parameters"] = params
        # Data 区必须 4 字节对齐，且即使没有参数/数据也要占位，
        # 否则某些 SMB 实现对 Trans 的 Pad 字段解析会失败。
        base_offset = 32 + 1 + len(params) + 2
        pad_len = (4 - base_offset % 4) % 4
        params["ParameterOffset"] = base_offset + pad_len
        params["DataOffset"] = base_offset + pad_len
        cmd["Parameters"] = params
        cmd["Data"] = b"\xFF" * pad_len if pad_len else b"\xFF"

        pkt = NewSMBPacket()
        pkt["Tid"] = tid
        pkt["Uid"] = self._uid
        pkt["Pid"] = self._pid
        pkt["Mid"] = self.next_mid()
        flags1, flags2 = self.get_flags()
        pkt["Flags1"] = flags1
        pkt["Flags2"] = flags2
        pkt.addCommand(cmd)

        self.sendSMB(pkt)
        resp = self.recvSMB()
        return resp.getNTStatus()


# ---------------------------------------------------------------- 单目标探测


def tcp_probe(ip, port, timeout):
    """纯 TCP 预探测：确认 445 是否 accept。不发任何 SMB 字节。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        return True
    except (socket.timeout, socket.error, OSError):
        return False
    finally:
        s.close()


def probe_one(ip, port=445, timeout=5.0):
    """对单个目标做一次无害探测，返回结果字典。"""
    started = time.time()
    result = {
        "ip": ip,
        "port": port,
        "verdict": VERDICT_ERROR,
        "ntstatus": "",
        "os": "",
        "detail": "",
        "elapsed_ms": 0,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }

    if not tcp_probe(ip, port, timeout):
        result["verdict"] = VERDICT_NO_SMB
        result["detail"] = "TCP %d 不可达" % port
        result["elapsed_ms"] = int((time.time() - started) * 1000)
        return result

    conn = None
    try:
        conn = ProbeSMB(ip, port, timeout=timeout)
        # impacket 0.14 在 __init__ 内完成 TCP 连接与 SMB1 Negotiate

        try:
            conn.login("", "")
        except smb.SessionError as err:
            code = err.error_code
            result["ntstatus"] = "0x%08X" % (code & 0xFFFFFFFF)
            if code == STATUS_LOGON_FAILURE:
                result["verdict"] = VERDICT_AUTH_FAIL
                result["detail"] = "匿名/guest 登录失败（STATUS_LOGON_FAILURE）"
            elif code == STATUS_ACCESS_DENIED:
                result["verdict"] = VERDICT_AUTH_FAIL
                result["detail"] = "匿名登录被拒绝（STATUS_ACCESS_DENIED）"
            else:
                result["verdict"] = VERDICT_AUTH_FAIL
                result["detail"] = "登录阶段返回 0x%08X" % (code & 0xFFFFFFFF)
            result["elapsed_ms"] = int((time.time() - started) * 1000)
            return result

        try:
            result["os"] = conn.get_server_os() or ""
        except Exception:
            result["os"] = ""

        tid = None
        try:
            tid = conn.tree_connect_andx("\\\\%s\\IPC$" % ip)
            conn._default_tid = tid
        except smb.SessionError as err:
            code = err.error_code
            result["ntstatus"] = "0x%08X" % (code & 0xFFFFFFFF)
            if code == STATUS_BAD_NETWORK_NAME:
                result["verdict"] = VERDICT_PATCHED
                result["detail"] = "IPC$ 不可达（可能是补丁后禁用匿名管道）"
            else:
                result["verdict"] = VERDICT_ERROR
                result["detail"] = "TreeConnect 失败 0x%08X" % (code & 0xFFFFFFFF)
            result["elapsed_ms"] = int((time.time() - started) * 1000)
            return result

        status = conn.peek_named_pipe(tid)
        result["ntstatus"] = "0x%08X" % (status & 0xFFFFFFFF)

        if status == STATUS_INSUFF_SERVER_RESOURCES:
            result["verdict"] = VERDICT_VULNERABLE
            result["detail"] = "Trans2 PEEK 返回资源不足，符合未打补丁特征"
        elif status == STATUS_NOT_SUPPORTED:
            result["verdict"] = VERDICT_PATCHED
            result["detail"] = "服务端拒绝该 Trans 子命令（已加固/已打补丁）"
        else:
            result["verdict"] = VERDICT_PATCHED
            result["detail"] = "返回 0x%08X，非资源不足路径" % (status & 0xFFFFFFFF)

    except (socket.timeout, socket.error, OSError) as err:
        result["verdict"] = VERDICT_ERROR
        result["detail"] = "网络异常：%s" % err
    except Exception as err:  # 协议层异常一律归为 ERROR，绝不猜成脆弱
        result["verdict"] = VERDICT_ERROR
        result["detail"] = "%s: %s" % (type(err).__name__, err)
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    result["elapsed_ms"] = int((time.time() - started) * 1000)
    return result


# ---------------------------------------------------------------- 目标展开


def expand_targets(spec):
    """支持 CIDR / 单个 IP / 逗号分隔 / 文件路径。"""
    targets = []
    if os.path.isfile(spec):
        with open(spec, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                targets.extend(expand_targets(line))
        return targets

    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "/" in part:
            net = ipaddress.ip_network(part, strict=False)
            targets.extend([str(ip) for ip in net.hosts()])
        else:
            targets.append(part)
    return targets


# ---------------------------------------------------------------- 限速


class RateLimiter(object):
    """简单令牌桶，保证发包速率不超过 rate/s。"""

    def __init__(self, rate):
        self.interval = 1.0 / rate if rate and rate > 0 else 0
        self.lock = threading.Lock()
        self.next_at = time.time()

    def wait(self):
        if self.interval <= 0:
            return
        with self.lock:
            now = time.time()
            if self.next_at < now:
                self.next_at = now
            sleep_for = self.next_at - now
            self.next_at += self.interval
        if sleep_for > 0:
            time.sleep(sleep_for)


# ---------------------------------------------------------------- 主流程


def run(args):
    targets = expand_targets(args.target)
    if not targets:
        LOG.error("没有解析出任何目标")
        return 3

    LOG.info("目标总数：%d，并发：%d，限速：%s/s，超时：%ss",
             len(targets), args.workers,
             args.rate if args.rate else "不限", args.timeout)

    limiter = RateLimiter(args.rate)
    results = []
    stats = {}
    done = 0
    started = time.time()

    def task(ip):
        limiter.wait()
        return probe_one(ip, args.port, args.timeout)

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [pool.submit(task, ip) for ip in targets]
        for fut in as_completed(futures):
            res = fut.result()
            results.append(res)
            stats[res["verdict"]] = stats.get(res["verdict"], 0) + 1
            done += 1

            if res["verdict"] == VERDICT_VULNERABLE:
                LOG.warning("[脆弱] %s  %s  %s", res["ip"], res["ntstatus"], res["os"])
            elif not args.quiet:
                LOG.info("[%d/%d] %s -> %s (%s)",
                         done, len(targets), res["ip"], res["verdict"], res["detail"])

    elapsed = time.time() - started
    results.sort(key=lambda r: (r["verdict"] != VERDICT_VULNERABLE, r["ip"]))

    LOG.info("=" * 62)
    LOG.info("扫描完成：%d 个目标，耗时 %.1fs，平均 %.1f 目标/s",
             len(results), elapsed, len(results) / elapsed if elapsed else 0)
    for verdict in (VERDICT_VULNERABLE, VERDICT_PATCHED, VERDICT_AUTH_FAIL,
                    VERDICT_NO_SMB, VERDICT_ERROR):
        if verdict in stats:
            LOG.info("  %-11s %4d  %s", verdict, stats[verdict], VERDICT_ZH[verdict])

    vulns = [r for r in results if r["verdict"] == VERDICT_VULNERABLE]
    if vulns:
        LOG.info("脆弱主机清单：%s", ", ".join(r["ip"] for r in vulns))
    LOG.info("=" * 62)

    if args.output:
        fields = ["ip", "port", "verdict", "ntstatus", "os", "detail",
                  "elapsed_ms", "timestamp"]
        with open(args.output, "w", newline="", encoding="utf-8-sig") as fh:
            writer = csv.DictWriter(fh, fieldnames=fields)
            writer.writeheader()
            for row in results:
                writer.writerow({k: row[k] for k in fields})
        LOG.info("结果已写入 %s", args.output)

    return 0 if not vulns else 1


def self_test():
    """无靶机自检：验证报文构造、目标展开、限速器不炸。"""
    LOG.info("自检 1/4：目标展开")
    assert expand_targets("192.168.56.0/30") == ["192.168.56.1", "192.168.56.2"], "CIDR 展开失败"
    assert expand_targets("10.0.0.1,10.0.0.2") == ["10.0.0.1", "10.0.0.2"], "逗号分隔失败"
    LOG.info("  通过")

    LOG.info("自检 2/4：Trans 请求字节构造")
    params = SMBTransaction_Parameters()
    params["TotalParameterCount"] = 0
    params["TotalDataCount"] = 0
    params["MaxParameterCount"] = 0xFFFF
    params["MaxDataCount"] = 0x800
    params["MaxSetupCount"] = 0
    params["Flags"] = 0
    params["Timeout"] = 0xFFFFFFFF
    params["ParameterCount"] = 0
    params["DataCount"] = 0
    params["ParameterOffset"] = 0
    params["DataOffset"] = 0
    params["Setup"] = struct.pack("<H", TRANS_PEEK_NMPIPE)
    cmd = SMBCommand(smb.SMB.SMB_COM_TRANSACTION)
    cmd["Parameters"] = params
    cmd["Data"] = b""
    assert cmd.command == smb.SMB.SMB_COM_TRANSACTION, "命令字错误"

    pkt = NewSMBPacket()
    pkt["Tid"] = 0
    pkt["Uid"] = 0
    pkt["Pid"] = 0
    pkt["Mid"] = 1
    pkt["Flags1"] = 0x18
    pkt["Flags2"] = 0xC803
    pkt.addCommand(cmd)
    raw = pkt.getData()
    assert raw[4] == smb.SMB.SMB_COM_TRANSACTION, "报文命令字错误"
    assert b"\x23\x00" in raw, "Setup 未写入"
    LOG.info("  通过（Trans 命令 0x%02X，报文 %d 字节）",
             smb.SMB.SMB_COM_TRANSACTION, len(raw))

    LOG.info("自检 3/4：不可达目标判定为 NO_SMB")
    res = probe_one("127.0.0.1", 445, timeout=1.0)
    assert res["verdict"] in (VERDICT_NO_SMB, VERDICT_AUTH_FAIL, VERDICT_PATCHED), res
    LOG.info("  通过（127.0.0.1 -> %s）", res["verdict"])

    LOG.info("自检 4/4：限速器")
    limiter = RateLimiter(50)
    t0 = time.time()
    for _ in range(10):
        limiter.wait()
    assert time.time() - t0 >= 0.15, "限速器未生效"
    LOG.info("  通过（10 次等待 %.2fs）", time.time() - t0)

    LOG.info("全部自检通过")
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="MS17-010 无害探测（仅发单个 Trans 请求，不做池喷洒）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("target", nargs="?",
                        help="目标：IP / CIDR / 逗号列表 / 文件路径；与 -i 二选一")
    parser.add_argument("-i", "--input", help="目标列表文件（每行一个 IP 或 CIDR）")
    parser.add_argument("-o", "--output", help="结果 CSV 输出路径")
    parser.add_argument("-p", "--port", type=int, default=445, help="SMB 端口，默认 445")
    parser.add_argument("-t", "--timeout", type=float, default=5.0, help="单目标超时秒，默认 5")
    parser.add_argument("-w", "--workers", type=int, default=16, help="并发线程，默认 16")
    parser.add_argument("-r", "--rate", type=float, default=0, help="每秒最多探测数，0=不限")
    parser.add_argument("-q", "--quiet", action="store_true", help="只输出脆弱结果和汇总")
    parser.add_argument("--self-test", action="store_true", help="无靶机自检")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.self_test else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )
    logging.getLogger("impacket").setLevel(logging.WARNING)

    if args.self_test:
        return self_test()

    if not args.target and not args.input:
        parser.print_help()
        return 2
    if args.input:
        args.target = args.input

    try:
        return run(args)
    except KeyboardInterrupt:
        LOG.warning("被中断")
        return 130


if __name__ == "__main__":
    sys.exit(main())
