#!/usr/bin/env bash
set -euo pipefail

REPO_URL="${PAM_WATCH_REPO_URL:-https://github.com/ABCDCreeper/pam-watch.git}"
REPO_BRANCH="${PAM_WATCH_BRANCH:-main}"
PAM_LINE="auth       sufficient   pam_watch.so"

SCOPES_ARG=""
UNINSTALL=0
SKIP_BUILD=0
WORKDIR_TEMP=""

cleanup() {
  if [[ -n "${WORKDIR_TEMP}" && -d "${WORKDIR_TEMP}" ]]; then
    rm -rf "${WORKDIR_TEMP}"
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
用法: install.sh [选项]

选项:
  --scopes <list>   非交互指定要接入的 PAM 作用域，逗号分隔
                    例如: --scopes sudo,polkit-1,gdm-password
                    传入 none 则仅安装程序，不修改 /etc/pam.d/*
  --skip-build      跳过 cargo 编译（本地已编译好 target/release 时使用）
  --uninstall       从 /etc/pam.d/* 移除 pam_watch.so 并卸载服务与二进制
  -h, --help        显示帮助
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --scopes)
      SCOPES_ARG="${2:-}"
      shift 2
      ;;
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "未知参数: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

run_root() {
  if [[ $EUID -eq 0 ]]; then
    "$@"
  else
    sudo "$@"
  fi
}

pam_source_file() {
  local scope="$1"
  if [[ -f "/etc/pam.d/${scope}" ]]; then
    echo "/etc/pam.d/${scope}"
  elif [[ -f "/usr/lib/pam.d/${scope}" ]]; then
    echo "/usr/lib/pam.d/${scope}"
  else
    echo ""
  fi
}

uninstall_all() {
  echo "正在卸载 pam-watch..."
  for f in /etc/pam.d/*; do
    [[ -f "$f" ]] || continue
    if grep -q "pam_watch\.so" "$f" 2>/dev/null; then
      local bak="${f}.pam-watch.uninstall.$(date +%Y%m%d%H%M%S)"
      run_root cp -a "$f" "$bak"
      run_root sed -i '/pam_watch\.so/d' "$f"
      echo "  已从 ${f} 移除 pam_watch.so（备份: ${bak}）"
    fi
  done

  if systemctl list-unit-files pam-watchd.service >/dev/null 2>&1; then
    run_root systemctl disable --now pam-watchd.service || true
  fi
  run_root rm -f /etc/systemd/system/pam-watchd.service
  run_root rm -f /usr/local/bin/pam-watchd /usr/local/bin/pam-watch-ctl /usr/lib/security/pam_watch.so
  run_root systemctl daemon-reload || true
  echo "卸载完成。（/etc/pam-watch/ 配对配置已保留，如需删除请手动运行: sudo rm -rf /etc/pam-watch）"
}

if [[ "${UNINSTALL}" -eq 1 ]]; then
  uninstall_all
  exit 0
fi

# Resolve repository checkout (local script dir or fresh clone when piped via curl | bash).
REPO_DIR=""
SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

if [[ -n "${SCRIPT_DIR}" && -f "${SCRIPT_DIR}/linux/Cargo.toml" ]]; then
  REPO_DIR="${SCRIPT_DIR}"
else
  for cmd in git cargo; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      echo "缺少依赖命令: ${cmd}（Arch 可运行: sudo pacman -S git rust base-devel bluez dbus pam）" >&2
      exit 1
    fi
  done
  WORKDIR_TEMP="$(mktemp -d -t pam-watch-install.XXXXXX)"
  echo "正在克隆 ${REPO_URL} (${REPO_BRANCH})..."
  git clone --depth 1 --branch "${REPO_BRANCH}" "${REPO_URL}" "${WORKDIR_TEMP}/repo"
  REPO_DIR="${WORKDIR_TEMP}/repo"
fi

LINUX_DIR="${REPO_DIR}/linux"
RELEASE_DIR="${LINUX_DIR}/target/release"

if [[ "${SKIP_BUILD}" -eq 0 ]]; then
  if ! command -v cargo >/dev/null 2>&1; then
    echo "缺少 cargo，请先安装 Rust: sudo pacman -S rust base-devel pkgconf dbus pam bluez" >&2
    exit 1
  fi
  echo "正在编译 Arch Linux 端（release）..."
  cargo build --manifest-path "${LINUX_DIR}/Cargo.toml" --release --workspace
fi

for f in pam-watchd pam-watch-ctl libpam_watch.so; do
  if [[ ! -f "${RELEASE_DIR}/${f}" ]]; then
    echo "缺少构建产物: ${RELEASE_DIR}/${f}" >&2
    exit 1
  fi
done

echo "正在安装二进制、PAM 模块与 systemd 服务..."
run_root install -Dm755 "${RELEASE_DIR}/pam-watchd" /usr/local/bin/pam-watchd
run_root install -Dm755 "${RELEASE_DIR}/pam-watch-ctl" /usr/local/bin/pam-watch-ctl
run_root install -Dm755 "${RELEASE_DIR}/libpam_watch.so" /usr/lib/security/pam_watch.so
run_root install -Dm644 "${LINUX_DIR}/deploy/pam-watchd.service" /etc/systemd/system/pam-watchd.service
run_root install -dm755 /etc/pam-watch

run_root systemctl daemon-reload
run_root systemctl enable --now pam-watchd.service
run_root systemctl restart pam-watchd.service

# Build available PAM scopes list.
declare -a AVAILABLE_SCOPES=()
declare -a SCOPE_LABELS=()

add_scope() {
  local scope="$1"
  local label="$2"
  local src
  src="$(pam_source_file "$scope")"
  if [[ -n "$src" ]]; then
    AVAILABLE_SCOPES+=("$scope")
    SCOPE_LABELS+=("$label")
  fi
}

add_scope "sudo" "终端 sudo 提权"
add_scope "polkit-1" "Polkit 图形授权弹窗"
add_scope "gdm-password" "GNOME 锁屏 / GDM 登录"
add_scope "sddm" "SDDM 登录"
add_scope "hyprlock" "Hyprlock 锁屏"
add_scope "swaylock" "Swaylock 锁屏"
add_scope "kde" "KDE Plasma 锁屏"
add_scope "login" "TTY 登录"

declare -a SELECTED_SCOPES=()

if [[ -n "${SCOPES_ARG}" ]]; then
  if [[ "${SCOPES_ARG}" != "none" ]]; then
    IFS=',' read -ra RAW_ITEMS <<< "${SCOPES_ARG}"
    for item in "${RAW_ITEMS[@]}"; do
      item="$(echo "$item" | xargs)"
      [[ -z "$item" ]] && continue
      if [[ -n "$(pam_source_file "$item")" ]]; then
        SELECTED_SCOPES+=("$item")
      else
        echo "警告: 跳过未找到的 PAM 作用域: ${item}" >&2
      fi
    done
  fi
elif [[ -r /dev/tty && ${#AVAILABLE_SCOPES[@]} -gt 0 ]]; then
  echo
  echo "========================================================"
  echo "请选择要接入 pam-watch 的 PAM 作用域（均使用 sufficient，"
  echo "手表离线/未解锁/拒绝/超时自动无缝回退到密码输入）："
  echo "========================================================"
  for i in "${!AVAILABLE_SCOPES[@]}"; do
    idx=$((i + 1))
    sc="${AVAILABLE_SCOPES[$i]}"
    lbl="${SCOPE_LABELS[$i]}"
    mark=""
    if [[ -f "/etc/pam.d/${sc}" ]] && grep -q "pam_watch\.so" "/etc/pam.d/${sc}" 2>/dev/null; then
      mark=" [已接入]"
    fi
    printf "  %d) %-14s - %s%s\n" "$idx" "$sc" "$lbl" "$mark"
  done
  echo
  echo "输入序号（空格分隔，如: 1 2 3），输入 all 全选，或直接回车/none 跳过："
  read -r -p "> " selection < /dev/tty

  selection="$(echo "${selection}" | xargs)"
  if [[ "${selection}" == "all" ]]; then
    SELECTED_SCOPES=("${AVAILABLE_SCOPES[@]}")
  elif [[ -n "${selection}" && "${selection}" != "none" ]]; then
    for tok in ${selection}; do
      if [[ "$tok" =~ ^[0-9]+$ ]] && (( tok >= 1 && tok <= ${#AVAILABLE_SCOPES[@]} )); then
        SELECTED_SCOPES+=("${AVAILABLE_SCOPES[$((tok - 1))]}")
      else
        echo "警告: 忽略无效选项: ${tok}" >&2
      fi
    done
  fi
fi

apply_pam_scope() {
  local scope="$1"
  local target="/etc/pam.d/${scope}"
  local src
  src="$(pam_source_file "$scope")"
  if [[ -z "$src" ]]; then
    echo "跳过 ${scope}（未找到 PAM 配置）"
    return
  fi

  if [[ ! -f "$target" ]]; then
    run_root cp -a "$src" "$target"
    echo "已从 ${src} 复制到 ${target}"
  fi

  if grep -q "pam_watch\.so" "$target" 2>/dev/null; then
    echo "跳过 ${target}（已包含 pam_watch.so）"
    return
  fi

  local ts
  ts="$(date +%Y%m%d%H%M%S)"
  local bak="${target}.pam-watch.bak.${ts}"
  run_root cp -a "$target" "$bak"

  local tmp
  tmp="$(mktemp)"
  awk -v line="${PAM_LINE}" '
    BEGIN { inserted = 0 }
    !inserted && $1 ~ /^-?auth$/ {
      print line
      inserted = 1
    }
    { print }
    END {
      if (!inserted) print line
    }
  ' "$target" > "$tmp"

  run_root install -m 644 "$tmp" "$target"
  rm -f "$tmp"
  echo "已接入 ${target}（备份: ${bak}）"
}

if [[ ${#SELECTED_SCOPES[@]} -gt 0 ]]; then
  echo
  echo "【安全提醒】修改 PAM 后请先另开终端用 sudo -i 或新 SSH 测试无误，再关闭当前终端。"
  for scope in "${SELECTED_SCOPES[@]}"; do
    apply_pam_scope "$scope"
  done
else
  echo
  echo "未修改任何 /etc/pam.d/* 文件。之后可随时重新运行本脚本选择作用域。"
fi

TARGET_USER="${SUDO_USER:-${USER:-}}"
if [[ -n "${TARGET_USER}" && "${TARGET_USER}" != "root" && ! -f "/etc/pam-watch/${TARGET_USER}.toml" ]]; then
  if [[ -r /dev/tty && -z "${SCOPES_ARG}" ]]; then
    echo
    read -r -p "检测到用户 ${TARGET_USER} 尚未配对手表，现在运行 pam-watch-ctl pair 吗? [y/N]: " do_pair < /dev/tty
    if [[ "${do_pair}" =~ ^[Yy]([Ee][Ss])?$ ]]; then
      run_root /usr/local/bin/pam-watch-ctl pair --user "${TARGET_USER}"
    fi
  fi
fi

echo
echo "安装完成！常用命令："
echo "  手表 APK 下载: https://github.com/ABCDCreeper/pam-watch/releases/latest"
echo "  配对手表:      sudo pam-watch-ctl pair"
echo "  测试认证:      pam-watch-ctl test"
echo "  查看状态:      pam-watch-ctl status"
echo "  卸载回滚:      curl -fsSL https://raw.githubusercontent.com/ABCDCreeper/pam-watch/main/install.sh | bash -s -- --uninstall"
