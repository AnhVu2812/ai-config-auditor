#!/usr/bin/env bash
# Cập nhật helper thu thập lên các máy đích (collect.sh 1.5.0, collect.ps1 w1.1.0), giữ bản cũ để quay lại.
# Chạy trên auditor-01:  bash ~/secaudit/lab/scripts/deploy_helper.sh [máy ...]
# Mỗi máy hỏi mật khẩu tài khoản quản trị (vu) khi ssh và khi sudo. Quay lại bản cũ: thêm --rollback.
set -u
cd "$(dirname "$0")/../.." || exit 1
ADMIN=${ADMIN:-vu}
LINUX=(web-01:10.10.10.21 golden-01:10.10.10.22 db-01:10.10.10.31 jump-01:10.10.10.41 wazuh-01:10.10.10.50)
WIN=(ws-01:10.10.10.51)
RB=0; [ "${1:-}" = "--rollback" ] && { RB=1; shift; }
want() { [ $# -eq 0 ] && return 0; for w in "${SEL[@]}"; do [ "$w" = "$1" ] && return 0; done; return 1; }
SEL=("$@")
for e in "${LINUX[@]}"; do
  n=${e%%:*}; ip=${e##*:}; [ ${#SEL[@]} -gt 0 ] && ! want "$n" && continue
  echo "== $n ($ip)"
  if [ $RB = 1 ]; then
    ssh -t "$ADMIN@$ip" 'sudo cp -p /usr/local/lib/secaudit/collect.1.4.0 /usr/local/lib/secaudit/collect && sudo bash -n /usr/local/lib/secaudit/collect && echo "  đã quay lại 1.4.0"'
    continue
  fi
  scp -q src/secaudit/helper/collect.sh "$ADMIN@$ip:/tmp/secaudit-collect.sh" || { echo "  LỖI scp"; continue; }
  ssh -t "$ADMIN@$ip" 'set -e; D=/usr/local/lib/secaudit/collect; bash -n /tmp/secaudit-collect.sh;
    [ -f $D.1.4.0 ] || sudo cp -p $D $D.1.4.0;
    sudo install -o root -g root -m 0755 /tmp/secaudit-collect.sh $D; rm -f /tmp/secaudit-collect.sh;
    sudo -n -u secaudit sudo -n $D 2>/dev/null | grep -m1 helper_version || sudo $D | grep -m1 helper_version'
done
for e in "${WIN[@]}"; do
  n=${e%%:*}; ip=${e##*:}; [ ${#SEL[@]} -gt 0 ] && ! want "$n" && continue
  echo "== $n ($ip)"
  if [ $RB = 1 ]; then
    ssh "$ADMIN@$ip" 'powershell -NoProfile -Command "Copy-Item C:\ProgramData\secaudit\collect.w1.0.0.ps1 C:\ProgramData\secaudit\collect.ps1 -Force; \"  đã quay lại w1.0.0\""'
    continue
  fi
  ssh "$ADMIN@$ip" 'powershell -NoProfile -Command "if (-not (Test-Path C:\ProgramData\secaudit\collect.w1.0.0.ps1)) { Copy-Item C:\ProgramData\secaudit\collect.ps1 C:\ProgramData\secaudit\collect.w1.0.0.ps1 }"' &&
  scp -q src/secaudit/helper/collect.ps1 "$ADMIN@$ip:C:/ProgramData/secaudit/collect.ps1" && echo "  đã chép collect.ps1 w1.1.0" || echo "  LỖI"
done
