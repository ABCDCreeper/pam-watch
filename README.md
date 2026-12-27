# pam-watch

使用 **Pixel Watch 3（Wear OS 7.1 / API 37.2）** 作为 **Arch Linux** 的硬件级 **BLE PAM 验证器**（`sudo` / `polkit-1` / GNOME 锁屏 `gdm-password`），完全脱离手机。

## 核心特性
- **BLE 直连**：手表作为 **BLE GATT Server** 低功耗广播，Arch Linux (`pam-watchd`) 作为 **BLE Central** 在需要验证时主动连接。
- **硬件私钥签名**：手表使用 `AndroidKeyStore` 生成 ECDSA P-256（`SHA256withECDSA`）密钥对，私钥不出安全硬件，且强制 `setUnlockedDeviceRequired(true)`。
- **手表未解锁禁止批准**：收到请求时若 `KeyguardManager.isDeviceLocked == true`，立即返回 `locked` 并拒绝亮屏/弹窗；确认页不设置 `setShowWhenLocked(true)`。
- **Wear Compose Material 3（`1.7.2`）全屏确认页**：
  - AMOLED 纯黑圆屏设计，带 **15 秒**圆形倒计时进度环。
  - **点一下批准** 或 **双指捏合（Double Pinch）**（`OneHandedGestureAction.Primary`）批准并签名。
  - **点一下拒绝** 或 **外转手腕（Wrist Turn）**（`OneHandedGestureAction.Dismiss`）拒绝。
- **快速失败与安全回退**：BLE 连接超时 **3 秒**，确认超时 **15 秒**；PAM 均配置为 `sufficient`，手表不在身边、未解锁、拒绝或超时都会立刻回退到密码验证。

## 一键安装（Arch Linux）

交互式安装并自由选择要接入的 PAM 作用域（`sudo`、`polkit-1`、`gdm-password` 等，均使用 `sufficient` 并自动备份原文件）：

```bash
curl -fsSL https://raw.githubusercontent.com/ABCDCreeper/pam-watch/main/install.sh | bash
```

非交互指定作用域 / 卸载回滚：

```bash
# 指定作用域
curl -fsSL https://raw.githubusercontent.com/ABCDCreeper/pam-watch/main/install.sh | bash -s -- --scopes sudo,polkit-1,gdm-password

# 一键卸载并移除 /etc/pam.d/* 中的 pam_watch.so
curl -fsSL https://raw.githubusercontent.com/ABCDCreeper/pam-watch/main/install.sh | bash -s -- --uninstall
```

手表端 Release APK 可直接从 [GitHub Releases](https://github.com/ABCDCreeper/pam-watch/releases/latest) 下载并通过 `adb install -r` 安装。

## 目录结构
- `docs/superpowers/specs/2026-12-26-pam-watch-design.md`：设计规范与 BLE 线协议。
- `linux/`：Arch Linux 端 Rust 工作区
  - `crates/pam-watch-proto`：协议 UUID、Challenge/Response 结构、6 位指纹与 ECDSA 验签。
  - `crates/pam-watchd`：systemd 守护进程（BlueZ BLE Central + `/run/pam-watch/daemon.sock`）。
  - `crates/pam-watch-ctl`：配对（`pair`）、测试（`test`）、状态查看（`status`）。
  - `crates/pam-watch-pam`：原生 PAM 模块 `libpam_watch.so`。
  - `deploy/`：`pam-watchd.service` 与安全安装脚本 `install.sh`。
- `watch-app/`：Wear OS 7.1 应用（Kotlin + Jetpack Compose Material 3 `1.7.2`）。

---

## 安装与配置步骤

### 1. 安装手表端 APK
在 Pixel Watch 3 上开启「开发者选项 → 无线调试」，通过 ADB 连接并安装：
```bash
adb connect <手表IP>:<调试端口>
adb install -r watch-app/app/build/outputs/apk/release/app-release.apk
# 授予“显示在其他应用上层”权限，让亮屏/息屏时都能直接弹出全屏确认页（无需先点通知）
adb shell appops set dev.pamwatch SYSTEM_ALERT_WINDOW allow
adb shell appops set dev.pamwatch USE_FULL_SCREEN_INTENT allow
adb shell appops set dev.pamwatch TURN_SCREEN_ON allow
```
打开手表上的 **PAM Watch**：
1. 点击 **「启动 BLE 服务」**，授予蓝牙与通知权限。
2. 记住屏幕上显示的 **6 位配对指纹**。
3. 可先点击 **「测试确认弹窗」**，验证 15 秒倒计时、Material 3 界面、**双指捏合**和**外转手腕**手势。

> 提示：请确保手表「设置 → 手势」中已开启 **双指捏合（Double Pinch）** 与 **转腕（Wrist Turn）**。

### 2. 编译并安装 Arch Linux 端
```bash
cd linux
cargo test --workspace
cargo build --release --workspace
sudo ./deploy/install.sh
```
`install.sh` 会安装以下文件并启用 `pam-watchd.service`（**不会**自动修改 `/etc/pam.d/*`）：
- `/usr/local/bin/pam-watchd`
- `/usr/local/bin/pam-watch-ctl`
- `/usr/lib/security/pam_watch.so`
- `/etc/systemd/system/pam-watchd.service`

### 3. BLE 配对与端到端测试
```bash
sudo pam-watch-ctl pair
```
核对终端显示的 6 位指纹与手表屏幕完全一致后输入 `y` 完成绑定（配置保存在 `/etc/pam-watch/<用户名>.toml`）。

接着发起一次真实认证测试：
```bash
pam-watch-ctl test
```
建议分别测试以下 4 种情况：
1. 手表解锁状态下 **点按「批准解锁」** → `Approved`
2. 手表解锁状态下 **双指捏合** → `Approved`
3. 手表解锁状态下 **外转手腕 / 点按「拒绝」** → `Denied`
4. **锁屏/摘表**状态下测试 → `Locked`（且手表不弹窗）

### 4. 手动接入 PAM（`sudo` / `polkit-1` / GNOME 锁屏）

> **重要安全警告**：修改任何 `/etc/pam.d/*` 文件前，请先另开一个终端并保持 `sudo -i` 登录状态，在测试确认一切正常后再关闭该备用 root 终端。

#### (a) `sudo`
编辑 `/etc/pam.d/sudo`，在 `auth include system-auth` **之前**添加：
```text
auth       sufficient   pam_watch.so
```

#### (b) `polkit-1`
```bash
sudo cp /usr/lib/pam.d/polkit-1 /etc/pam.d/polkit-1
```
编辑 `/etc/pam.d/polkit-1`，在 `auth include system-auth` **之前**添加：
```text
auth       sufficient   pam_watch.so
```

#### (c) GNOME 锁屏 / 登录（`gdm-password`）
```bash
sudo cp /usr/lib/pam.d/gdm-password /etc/pam.d/gdm-password
```
编辑 `/etc/pam.d/gdm-password`，在 `auth include system-local-login` **之前**添加：
```text
auth       sufficient   pam_watch.so
```
> 注意：GNOME 首次开机登录时，`pam_gnome_keyring.so` 需要用户密码自动解锁钥匙环；如果首次开机用手表免密登录，进入桌面后钥匙环会提示输入一次密码（锁屏解锁不受影响）。

> **开机首次登录自动解锁 GNOME 钥匙串（可选，TPM2 硬件密封）**：
> 如果本机有 TPM 2.0（`/dev/tpmrm0`），可运行一次：
> ```bash
> sudo pam-watch-ctl seal-keyring
> ```
> 该命令使用 `systemd-creds --with-key=tpm2` 把登录/钥匙串密码加密封存到 `/etc/pam-watch/<用户名>.keyring.cred`（权限 `0600`，磁盘无明文）。仅当 **root 调用的登录服务**（如 `gdm-password`）且**手表硬件签名验证通过**后，`pam-watchd` 才会解封并交给 `pam_watch.so` 写入 `PAM_AUTHTOK`，返回 `PAM_IGNORE` 让 `pam_unix try_first_pass` 与 `pam_gnome_keyring` / `pam_oo7` 无感解锁钥匙串；`sudo` / `polkit-1` 不会触发解封。
>
> 如需停用并删除密文：
> ```bash
> sudo pam-watch-ctl remove-keyring
> ```

### 5. 回滚方式
如果随时想停用手表认证：
- 移除 `/etc/pam.d/{sudo,polkit-1,gdm-password}` 中添加的 `pam_watch.so` 行，或
- 运行 `sudo systemctl stop pam-watchd.service`（由于使用 `sufficient`，守护进程停止后会直接无缝回退到密码输入）。
