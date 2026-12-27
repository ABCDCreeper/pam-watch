#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RELEASE_DIR="${SCRIPT_DIR}/../target/release"

if [[ $EUID -ne 0 ]]; then
  echo "请使用 root 权限运行: sudo $0" >&2
  exit 1
fi

for f in pam-watchd pam-watch-ctl libpam_watch.so; do
  if [[ ! -f "${RELEASE_DIR}/${f}" ]]; then
    echo "缺少构建产物 ${RELEASE_DIR}/${f}，请先运行: cargo build --release --workspace" >&2
    exit 1
  fi
done

install -Dm755 "${RELEASE_DIR}/pam-watchd" /usr/local/bin/pam-watchd
install -Dm755 "${RELEASE_DIR}/pam-watch-ctl" /usr/local/bin/pam-watch-ctl
install -Dm755 "${RELEASE_DIR}/libpam_watch.so" /usr/lib/security/pam_watch.so
install -Dm644 "${SCRIPT_DIR}/pam-watchd.service" /etc/systemd/system/pam-watchd.service
install -dm755 /etc/pam-watch

systemctl daemon-reload
systemctl enable --now pam-watchd.service
systemctl restart pam-watchd.service

cat <<'EOF'

已安装二进制、PAM 模块并启动 pam-watchd.service。
本脚本不会自动修改 /etc/pam.d/*，请在确认配对测试通过后手动编辑：

【重要安全提示】
编辑 PAM 前请先打开一个独立的 root 终端保持登录，验证无误后再关闭！

1) 配对 Pixel Watch 3：
   sudo pam-watch-ctl pair

2) 端到端测试（验证双指捏合、点按、转腕、锁屏拒绝）：
   pam-watch-ctl test

3) /etc/pam.d/sudo （在 auth include system-auth 之前添加）：
   auth       sufficient   pam_watch.so

4) /etc/pam.d/polkit-1 （先 cp /usr/lib/pam.d/polkit-1 /etc/pam.d/polkit-1，再在 auth include system-auth 之前添加）：
   auth       sufficient   pam_watch.so

5) /etc/pam.d/gdm-password （先 cp /usr/lib/pam.d/gdm-password /etc/pam.d/gdm-password，再在 auth include system-local-login 之前添加）：
   auth       sufficient   pam_watch.so

EOF
