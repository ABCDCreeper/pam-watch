package dev.pamwatch.ble

import android.annotation.SuppressLint
import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelUuid
import android.os.PowerManager
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.Person
import dev.pamwatch.crypto.WatchKeyManager
import dev.pamwatch.crypto.WatchLockedException
import dev.pamwatch.protocol.AuthChallenge
import dev.pamwatch.protocol.AuthProtocol
import dev.pamwatch.protocol.AuthResponse
import dev.pamwatch.ui.AuthPromptActivity
import dev.pamwatch.ui.MainActivity
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.ByteArrayOutputStream
import java.util.concurrent.ConcurrentHashMap

@SuppressLint("MissingPermission")
class PamGattService : Service() {

    private var bluetoothManager: BluetoothManager? = null
    private var gattServer: BluetoothGattServer? = null
    private var advertiser: BluetoothLeAdvertiser? = null
    private var responseChar: BluetoothGattCharacteristic? = null

    private val mainHandler = Handler(Looper.getMainLooper())
    private val subscribedDevices = ConcurrentHashMap<String, BluetoothDevice>()
    private val writeBuffers = ConcurrentHashMap<String, ByteArrayOutputStream>()
    private val deviceMtus = ConcurrentHashMap<String, Int>()

    @Volatile
    private var activeChallenge: AuthChallenge? = null
    @Volatile
    private var activeDevice: BluetoothDevice? = null
    @Volatile
    private var isAdvertising = false
    private var timeoutRunnable: Runnable? = null

    override fun onCreate() {
        super.onCreate()
        instance = this
        ensureNotificationChannels()
        val notification = buildForegroundNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

        // Pre-create hardware keypair off the main thread so startup stays responsive.
        Thread({
            runCatching { WatchKeyManager.ensureKeyPair() }
                .onFailure { Log.w(TAG, "Keypair init deferred: ${it.message}") }
        }, "pam-watch-key-init").start()

        startGattServer()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_APPROVE -> {
                val id = intent.getStringExtra(EXTRA_CHALLENGE_ID)
                if (id != null) handleUserApprove(id)
            }
            ACTION_DENY -> {
                val id = intent.getStringExtra(EXTRA_CHALLENGE_ID)
                if (id != null) handleUserDeny(id)
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        cancelTimeout()
        dismissPromptNotification()
        stopAdvertisingSafe()
        runCatching { gattServer?.close() }
        advertiser = null
        gattServer = null
        subscribedDevices.clear()
        writeBuffers.clear()
        deviceMtus.clear()
        _isRunning.value = false
        _lastStatus.value = "已停止"
        instance = null
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun startGattServer() {
        val manager = getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        bluetoothManager = manager
        val adapter: BluetoothAdapter? = manager?.adapter
        if (adapter == null || !adapter.isEnabled) {
            _lastStatus.value = "蓝牙未开启"
            stopSelf()
            return
        }

        val server = manager.openGattServer(this, gattCallback)
        if (server == null) {
            _lastStatus.value = "无法启动 GATT 服务"
            stopSelf()
            return
        }
        gattServer = server
        advertiser = adapter.bluetoothLeAdvertiser

        val service = BluetoothGattService(
            AuthProtocol.SERVICE_UUID,
            BluetoothGattService.SERVICE_TYPE_PRIMARY,
        )

        val pubkeyChar = BluetoothGattCharacteristic(
            AuthProtocol.CHAR_PUBKEY_UUID,
            BluetoothGattCharacteristic.PROPERTY_READ,
            BluetoothGattCharacteristic.PERMISSION_READ,
        )

        val challengeChar = BluetoothGattCharacteristic(
            AuthProtocol.CHAR_CHALLENGE_UUID,
            BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE,
        )

        val respChar = BluetoothGattCharacteristic(
            AuthProtocol.CHAR_RESPONSE_UUID,
            BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_READ,
        ).apply {
            addDescriptor(
                BluetoothGattDescriptor(
                    AuthProtocol.CCCD_UUID,
                    BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE,
                ),
            )
        }
        responseChar = respChar

        service.addCharacteristic(pubkeyChar)
        service.addCharacteristic(challengeChar)
        service.addCharacteristic(respChar)

        val added = server.addService(service)
        if (!added) {
            _lastStatus.value = "GATT 服务注册失败"
            Log.e(TAG, "addService returned false")
            return
        }
        _isRunning.value = true
        _lastStatus.value = "正在启动广播..."
    }

    private fun startAdvertising() {
        val adv = advertiser ?: bluetoothManager?.adapter?.bluetoothLeAdvertiser
        if (adv == null) {
            _lastStatus.value = "设备不支持 BLE 广播"
            return
        }
        advertiser = adv
        if (isAdvertising) {
            stopAdvertisingSafe()
        }

        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_BALANCED)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_HIGH)
            .setConnectable(true)
            .setTimeout(0)
            .build()

        // Primary packet carries only SERVICE_UUID so it stays well within 31 bytes.
        val data = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .addServiceUuid(ParcelUuid(AuthProtocol.SERVICE_UUID))
            .build()

        // Scan response carries the 6-digit ASCII fingerprint under manufacturer ID 0xFFFF
        // so Linux can identify this watch even after BLE RPA MAC rotation.
        val fpBytes = runCatching {
            WatchKeyManager.getFingerprint().toByteArray(Charsets.US_ASCII)
        }.getOrNull()
        val scanResponse = if (fpBytes != null && fpBytes.size == 6) {
            AdvertiseData.Builder()
                .setIncludeDeviceName(false)
                .addManufacturerData(MANUFACTURER_ID_PAM_WATCH, fpBytes)
                .build()
        } else {
            null
        }

        runCatching {
            if (scanResponse != null) {
                adv.startAdvertising(settings, data, scanResponse, advertiseCallback)
            } else {
                adv.startAdvertising(settings, data, advertiseCallback)
            }
        }.onFailure { err ->
            Log.e(TAG, "startAdvertising exception: ${err.message}")
            _lastStatus.value = "广播异常"
        }
    }

    private fun stopAdvertisingSafe() {
        if (isAdvertising) {
            runCatching { advertiser?.stopAdvertising(advertiseCallback) }
            isAdvertising = false
        }
    }

    private val advertiseCallback = object : AdvertiseCallback() {
        override fun onStartSuccess(settingsInEffect: AdvertiseSettings?) {
            isAdvertising = true
            _isRunning.value = true
            _lastStatus.value = "等待电脑连接"
            Log.i(TAG, "BLE advertising active (BALANCED/HIGH)")
        }

        override fun onStartFailure(errorCode: Int) {
            isAdvertising = false
            _lastStatus.value = "广播失败 ($errorCode)"
            Log.e(TAG, "BLE advertise failed: $errorCode")
        }
    }

    private val gattCallback = object : BluetoothGattServerCallback() {
        override fun onServiceAdded(status: Int, service: BluetoothGattService?) {
            if (status == BluetoothGatt.GATT_SUCCESS && service?.uuid == AuthProtocol.SERVICE_UUID) {
                Log.i(TAG, "GATT service added; starting BLE advertising")
                mainHandler.post { startAdvertising() }
            } else {
                Log.e(TAG, "onServiceAdded failed: status=$status")
                _lastStatus.value = "GATT 注册失败 ($status)"
            }
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            deviceMtus[device.address] = mtu.coerceAtLeast(DEFAULT_MTU)
            Log.i(TAG, "MTU changed for ${device.address}: $mtu")
        }

        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            Log.i(TAG, "Connection state ${device.address}: status=$status newState=$newState")
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                deviceMtus.putIfAbsent(device.address, DEFAULT_MTU)
                _lastStatus.value = "电脑已连接"
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                subscribedDevices.remove(device.address)
                writeBuffers.remove(device.address)
                deviceMtus.remove(device.address)
                if (activeDevice?.address == device.address) {
                    activeChallenge = null
                    activeDevice = null
                    cancelTimeout()
                    dismissPromptNotification()
                }
                // Restart advertising immediately so the next request connects fast even after disconnect/RPA rotation.
                mainHandler.postDelayed({
                    if (gattServer != null) startAdvertising()
                }, 200L)
            }
        }

        override fun onCharacteristicReadRequest(
            device: BluetoothDevice,
            requestId: Int,
            offset: Int,
            characteristic: BluetoothGattCharacteristic,
        ) {
            if (characteristic.uuid != AuthProtocol.CHAR_PUBKEY_UUID) {
                gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_FAILURE, offset, null)
                return
            }
            val spki = runCatching { WatchKeyManager.getPublicKeySpkiDer() }.getOrElse {
                Log.e(TAG, "Failed to read pubkey: ${it.message}")
                gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_FAILURE, offset, null)
                return
            }
            val slice = if (offset >= spki.size) ByteArray(0) else spki.copyOfRange(offset, spki.size)
            gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, slice)
        }

        override fun onDescriptorWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            descriptor: BluetoothGattDescriptor,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            if (descriptor.uuid == AuthProtocol.CCCD_UUID) {
                val enabled = value?.contentEquals(BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE) == true
                if (enabled) {
                    subscribedDevices[device.address] = device
                } else {
                    subscribedDevices.remove(device.address)
                }
            }
            if (responseNeeded) {
                gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value)
            }
        }

        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            if (characteristic.uuid != AuthProtocol.CHAR_CHALLENGE_UUID || value == null) {
                if (responseNeeded) {
                    gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_FAILURE, offset, null)
                }
                return
            }

            if (preparedWrite) {
                val buf = writeBuffers.getOrPut(device.address) { ByteArrayOutputStream() }
                if (offset == 0) {
                    buf.reset()
                }
                if (buf.size() + value.size <= 4096) {
                    buf.write(value)
                }
                if (responseNeeded) {
                    gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value)
                }
                return
            }

            if (responseNeeded) {
                gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value)
            }
            onChallengeReceived(device, value)
        }

        override fun onExecuteWrite(device: BluetoothDevice, requestId: Int, execute: Boolean) {
            val buffered = writeBuffers.remove(device.address)?.toByteArray()
            gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
            if (execute && buffered != null) {
                onChallengeReceived(device, buffered)
            }
        }
    }

    private fun onChallengeReceived(device: BluetoothDevice, bytes: ByteArray) {
        val challenge = AuthProtocol.parseChallenge(bytes)
        if (challenge == null) {
            Log.w(TAG, "Malformed challenge received (${bytes.size} bytes)")
            return
        }

        val keyguard = getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        if (keyguard.isDeviceLocked) {
            // Strictly forbid approval when watch is locked: do NOT wake or show UI.
            Log.i(TAG, "Watch is locked; immediately rejecting challenge ${challenge.id}")
            sendResponse(device, AuthResponse(id = challenge.id, status = "locked"))
            _lastStatus.value = "已拒绝（手表未解锁）"
            return
        }

        cancelTimeout()
        activeChallenge = challenge
        activeDevice = device

        val runnable = Runnable {
            val current = activeChallenge
            val currentDev = activeDevice
            if (current != null && current.id == challenge.id && currentDev != null) {
                activeChallenge = null
                activeDevice = null
                dismissPromptNotification()
                sendResponse(currentDev, AuthResponse(id = challenge.id, status = "timeout"))
                _lastStatus.value = "上次请求超时"
            }
        }
        timeoutRunnable = runnable
        mainHandler.postDelayed(runnable, challenge.timeoutSecs * 1000L)

        // Wake briefly and post a CallStyle incoming-call notification so Wear OS maps Double Pinch
        // directly to Approve (answerIntent) and Wrist Turn to Deny (declineIntent) with zero ADB.
        wakeScreenBriefly()
        val promptIntent = AuthPromptActivity.createIntent(this, challenge).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        showPromptNotification(challenge, promptIntent)
    }

    private fun handleUserApprove(challengeId: String) {
        val challenge = activeChallenge ?: return
        val device = activeDevice ?: return
        if (challenge.id != challengeId) return
        cancelTimeout()
        dismissPromptNotification()
        activeChallenge = null
        activeDevice = null

        val keyguard = getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        if (keyguard.isDeviceLocked) {
            sendResponse(device, AuthResponse(id = challenge.id, status = "locked"))
            _lastStatus.value = "已拒绝（手表未解锁）"
            return
        }

        runCatching {
            val sigB64 = WatchKeyManager.signChallenge(challenge, keyguard)
            sendResponse(device, AuthResponse(id = challenge.id, status = "approved", sig = sigB64))
            _lastStatus.value = "已批准 ${challenge.service}"
        }.onFailure { err ->
            val status = if (err is WatchLockedException) "locked" else "error"
            Log.w(TAG, "Failed to sign challenge: ${err.message}")
            sendResponse(device, AuthResponse(id = challenge.id, status = status))
            _lastStatus.value = if (status == "locked") "已拒绝（手表未解锁）" else "签名失败"
        }
    }

    private fun handleUserDeny(challengeId: String) {
        val challenge = activeChallenge ?: return
        val device = activeDevice ?: return
        if (challenge.id != challengeId) return
        cancelTimeout()
        dismissPromptNotification()
        activeChallenge = null
        activeDevice = null
        sendResponse(device, AuthResponse(id = challenge.id, status = "denied"))
        _lastStatus.value = "已拒绝 ${challenge.service}"
    }

    private fun sendResponse(device: BluetoothDevice, response: AuthResponse) {
        val ch = responseChar ?: return
        val server = gattServer ?: return
        val framed = AuthProtocol.encodeResponse(response) + "\n".toByteArray(Charsets.UTF_8)
        val target = subscribedDevices[device.address] ?: device
        val mtu = deviceMtus[target.address] ?: DEFAULT_MTU
        val maxChunk = (mtu - 3).coerceAtLeast(20)

        var offset = 0
        var delayMs = 0L
        while (offset < framed.size) {
            val end = (offset + maxChunk).coerceAtMost(framed.size)
            val chunk = framed.copyOfRange(offset, end)
            val send = {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    server.notifyCharacteristicChanged(target, ch, false, chunk)
                } else {
                    @Suppress("DEPRECATION")
                    ch.value = chunk
                    @Suppress("DEPRECATION")
                    server.notifyCharacteristicChanged(target, ch, false)
                }
            }
            if (delayMs == 0L) {
                send()
            } else {
                mainHandler.postDelayed({ runCatching { send() } }, delayMs)
            }
            offset = end
            delayMs += 30L
        }
    }

    private fun cancelTimeout() {
        timeoutRunnable?.let { mainHandler.removeCallbacks(it) }
        timeoutRunnable = null
    }

    private fun wakeScreenBriefly() {
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
        @Suppress("DEPRECATION")
        val wakeLock = pm.newWakeLock(
            PowerManager.SCREEN_BRIGHT_WAKE_LOCK or PowerManager.ACQUIRE_CAUSES_WAKEUP,
            "pamwatch:auth_prompt",
        )
        wakeLock.acquire(5000L)
    }

    private fun ensureNotificationChannels() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.createNotificationChannel(
            NotificationChannel(
                CHANNEL_SERVICE,
                "PAM BLE 服务",
                NotificationManager.IMPORTANCE_LOW,
            ),
        )
        nm.createNotificationChannel(
            NotificationChannel(
                CHANNEL_PROMPT,
                "PAM 认证请求",
                NotificationManager.IMPORTANCE_HIGH,
            ).apply {
                enableVibration(true)
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
            },
        )
    }

    private fun buildForegroundNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        return Notification.Builder(this, CHANNEL_SERVICE)
            .setContentTitle("PAM Watch")
            .setContentText("BLE 认证服务运行中")
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .build()
    }

    private fun showPromptNotification(challenge: AuthChallenge, promptIntent: Intent) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val reqCode = challenge.id.hashCode()

        val fullScreenPending = PendingIntent.getActivity(
            this,
            reqCode,
            promptIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val approveIntent = Intent(this, PamGattService::class.java).apply {
            action = ACTION_APPROVE
            putExtra(EXTRA_CHALLENGE_ID, challenge.id)
        }
        val approvePending = PendingIntent.getService(
            this,
            reqCode + 1,
            approveIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val denyIntent = Intent(this, PamGattService::class.java).apply {
            action = ACTION_DENY
            putExtra(EXTRA_CHALLENGE_ID, challenge.id)
        }
        val denyPending = PendingIntent.getService(
            this,
            reqCode + 2,
            denyIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val serviceLabel = displayServiceLabel(challenge.service)
        val caller = Person.Builder()
            .setName("$serviceLabel · ${challenge.host}")
            .setImportant(true)
            .build()

        val callNotif = runCatching {
            val callStyle = NotificationCompat.CallStyle.forIncomingCall(
                caller,
                denyPending,
                approvePending,
            )
            NotificationCompat.Builder(this, CHANNEL_PROMPT)
                .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
                .setContentTitle(serviceLabel)
                .setContentText("${challenge.user}@${challenge.host}")
                .setStyle(callStyle)
                .setCategory(NotificationCompat.CATEGORY_CALL)
                .setPriority(NotificationCompat.PRIORITY_MAX)
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .setContentIntent(fullScreenPending)
                .setFullScreenIntent(fullScreenPending, true)
                .setDeleteIntent(denyPending)
                .setTimeoutAfter(challenge.timeoutSecs * 1000L)
                .setAutoCancel(true)
                .build()
        }

        val posted = callNotif.mapCatching { notif ->
            nm.notify(PROMPT_NOTIFICATION_ID, notif)
        }
        if (posted.isFailure) {
            Log.w(TAG, "CallStyle rejected, falling back to plain actions: ${posted.exceptionOrNull()?.message}")
            val approveAction = NotificationCompat.Action.Builder(
                android.R.drawable.checkbox_on_background,
                CHOICE_APPROVE,
                approvePending,
            ).setShowsUserInterface(false).build()
            val denyAction = NotificationCompat.Action.Builder(
                android.R.drawable.ic_menu_close_clear_cancel,
                CHOICE_DENY,
                denyPending,
            ).setShowsUserInterface(false).build()
            val fallback = NotificationCompat.Builder(this, CHANNEL_PROMPT)
                .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
                .setContentTitle(serviceLabel)
                .setContentText("${challenge.user}@${challenge.host}")
                .setCategory(NotificationCompat.CATEGORY_CALL)
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .setContentIntent(fullScreenPending)
                .setFullScreenIntent(fullScreenPending, true)
                .setDeleteIntent(denyPending)
                .addAction(approveAction)
                .addAction(denyAction)
                .setTimeoutAfter(challenge.timeoutSecs * 1000L)
                .setAutoCancel(true)
                .build()
            nm.notify(PROMPT_NOTIFICATION_ID, fallback)
        }
    }

    private fun displayServiceLabel(service: String): String = when (service) {
        "gdm-password" -> "锁屏解锁"
        "polkit-1" -> "系统授权"
        else -> service
    }

    private fun dismissPromptNotification() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.cancel(PROMPT_NOTIFICATION_ID)
    }

    companion object {
        private const val TAG = "PamGattService"
        private const val CHANNEL_SERVICE = "pam_watch_service"
        private const val CHANNEL_PROMPT = "pam_watch_prompt"
        private const val NOTIFICATION_ID = 1001
        private const val PROMPT_NOTIFICATION_ID = 1002
        private const val DEFAULT_MTU = 23
        const val MANUFACTURER_ID_PAM_WATCH = 0xFFFF

        const val ACTION_STOP = "dev.pamwatch.ACTION_STOP"
        const val ACTION_APPROVE = "dev.pamwatch.ACTION_APPROVE"
        const val ACTION_DENY = "dev.pamwatch.ACTION_DENY"
        const val EXTRA_CHALLENGE_ID = "extra_challenge_id"
        private const val CHOICE_APPROVE = "批准"
        private const val CHOICE_DENY = "拒绝"

        @Volatile
        private var instance: PamGattService? = null

        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

        private val _lastStatus = MutableStateFlow("未启动")
        val lastStatus: StateFlow<String> = _lastStatus.asStateFlow()

        fun start(context: Context) {
            context.startForegroundService(Intent(context, PamGattService::class.java))
        }

        fun stop(context: Context) {
            context.startService(Intent(context, PamGattService::class.java).apply { action = ACTION_STOP })
        }

        fun approve(context: Context, challengeId: String) {
            instance?.handleUserApprove(challengeId) ?: run {
                context.startService(
                    Intent(context, PamGattService::class.java).apply {
                        action = ACTION_APPROVE
                        putExtra(EXTRA_CHALLENGE_ID, challengeId)
                    },
                )
            }
        }

        fun deny(context: Context, challengeId: String) {
            instance?.handleUserDeny(challengeId) ?: run {
                context.startService(
                    Intent(context, PamGattService::class.java).apply {
                        action = ACTION_DENY
                        putExtra(EXTRA_CHALLENGE_ID, challengeId)
                    },
                )
            }
        }
    }
}
