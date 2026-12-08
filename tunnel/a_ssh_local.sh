#!/usr/bin/env bash
# =====================================================================
#  A 侧隧道 · ssh -L 本地端口转发
#  作用：在 A 上开 127.0.0.1:4450，流量经 B 转发到 C:445
#  前提：B 上跑着 sshd（端口 22 或自定义），且允许 AllowTcpForwarding
#  用法：./a_ssh_local.sh [本地端口] [目标IP] [目标端口] [B地址] [B用户名]
#  示例：./a_ssh_local.sh 4450 192.168.56.30 445 10.199.26.20 lab
# =====================================================================
set -euo pipefail

LOCAL_PORT="${1:-4450}"
DEST_IP="${2:-192.168.56.30}"
DEST_PORT="${3:-445}"
JUMP_HOST="${4:-10.199.26.20}"
JUMP_USER="${5:-lab}"

echo "[*] 隧道：127.0.0.1:${LOCAL_PORT} -> ${JUMP_USER}@${JUMP_HOST} -> ${DEST_IP}:${DEST_PORT}"

# 端口占用检查
if ss -tln | grep -q ":${LOCAL_PORT} "; then
    echo "[!] 本地 ${LOCAL_PORT} 已被占用，先清理："
    ss -tlnp | grep ":${LOCAL_PORT} " || true
    exit 1
fi

# -N 不执行远程命令  -f 后台  -o ExitOnForwardFailure 转发失败立即退出（关键，否则静默失败）
ssh -f -N \
    -o ExitOnForwardFailure=yes \
    -o ServerAliveInterval=30 \
    -o StrictHostKeyChecking=no \
    -L "${LOCAL_PORT}:${DEST_IP}:${DEST_PORT}" \
    "${JUMP_USER}@${JUMP_HOST}"

sleep 1

if ss -tln | grep -q ":${LOCAL_PORT} "; then
    echo "[+] 隧道已建立："
    ss -tlnp | grep ":${LOCAL_PORT} " || true
    echo
    echo "[*] 连通性测试："
    nc -vz 127.0.0.1 "${LOCAL_PORT}" || true
    echo
    echo "[*] 探测 C 的补丁状态："
    echo "    python3 ../scan/ms17010_probe.py 127.0.0.1 -p ${LOCAL_PORT}"
    echo
    echo "[i] 关闭隧道：pkill -f 'ssh -f -N -L ${LOCAL_PORT}'"
else
    echo "[!] 隧道未建立，检查 B 的 sshd 是否可达、用户密码是否正确"
    exit 1
fi
