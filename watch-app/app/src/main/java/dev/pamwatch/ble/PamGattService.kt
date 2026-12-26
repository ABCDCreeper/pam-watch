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

    @Volatile
    private var activeChallenge: AuthChallenge? = null
    @Volatile
    private var activeDevice: BluetoothDevice? = null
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

        // Pre-create hardware keypair on startup when unlocked so PUBKEY reads are instant.
        runCatching { WatchKeyManager.ensureKeyPair() }
            .onFailure { Log.w(TAG, "Keypair init deferred: ${it.message}") }

        startGattAndAdvertising()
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
        runCatching { advertiser?.stopAdvertising(advertiseCallback) }
        runCatching { gattServer?.close() }
        advertiser = null
        gattServer = null
        subscribedDevices.clear()
        writeBuffers.clear()
        _isRunning.value = false
        _lastStatus.value = "已停止"
        instance = null
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun startGattAndAdvertising() {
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

        server.addService(service)

        advertiser = adapter.bluetoothLeAdvertiser
        if (advertiser == null) {
            _lastStatus.value = "设备不支持 BLE 广播"
            return
        }

        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_POWER)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
            .setConnectable(true)
            .build()

        val data = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .addServiceUuid(ParcelUuid(AuthProtocol.SERVICE_UUID))
            .build()

        advertiser?.startAdvertising(settings, data, advertiseCallback)
        _isRunning.value = true
        _lastStatus.value = "BLE 广播中"
    }

    private val advertiseCallback = object : AdvertiseCallback() {
        override fun onStartSuccess(settingsInEffect: AdvertiseSettings?) {
            _isRunning.value = true
            _lastStatus.value = "BLE 广播中"
        }

        override fun onStartFailure(errorCode: Int) {
            _lastStatus.value = "广播失败 ($errorCode)"
            Log.e(TAG, "BLE advertise failed: $errorCode")
        }
    }

    private val gattCallback = object : BluetoothGattServerCallback() {
        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                subscribedDevices.remove(device.address)
                writeBuffers.remove(device.address)
                if (activeDevice?.address == device.address) {
                    activeChallenge = null
                    activeDevice = null
                    cancelTimeout()
                }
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
            Log.w(TAG, "Malformed challenge received")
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
                sendResponse(currentDev, AuthResponse(id = challenge.id, status = "timeout"))
                _lastStatus.value = "上次请求超时"
            }
        }
        timeoutRunnable = runnable
        mainHandler.postDelayed(runnable, challenge.timeoutSecs * 1000L)

        wakeScreenBriefly()
        val promptIntent = AuthPromptActivity.createIntent(this, challenge).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        }
        runCatching { startActivity(promptIntent) }
            .onFailure {
                Log.w(TAG, "Direct startActivity blocked; falling back to full-screen notification: ${it.message}")
                showPromptNotification(challenge, promptIntent)
            }
    }

    private fun handleUserApprove(challengeId: String) {
        val challenge = activeChallenge ?: return
        val device = activeDevice ?: return
        if (challenge.id != challengeId) return
        cancelTimeout()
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
        activeChallenge = null
        activeDevice = null
        sendResponse(device, AuthResponse(id = challenge.id, status = "denied"))
        _lastStatus.value = "已拒绝 ${challenge.service}"
    }

    private fun sendResponse(device: BluetoothDevice, response: AuthResponse) {
        val ch = responseChar ?: return
        val server = gattServer ?: return
        val payload = AuthProtocol.encodeResponse(response)
        val target = subscribedDevices[device.address] ?: device
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            server.notifyCharacteristicChanged(target, ch, false, payload)
        } else {
            @Suppress("DEPRECATION")
            ch.value = payload
            @Suppress("DEPRECATION")
            server.notifyCharacteristicChanged(target, ch, false)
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
            ),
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
        val fullScreenPending = PendingIntent.getActivity(
            this,
            challenge.id.hashCode(),
            promptIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notif = Notification.Builder(this, CHANNEL_PROMPT)
            .setContentTitle("验证请求: ${challenge.service}")
            .setContentText("${challenge.user}@${challenge.host}")
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setCategory(Notification.CATEGORY_CALL)
            .setFullScreenIntent(fullScreenPending, true)
            .setTimeoutAfter(challenge.timeoutSecs * 1000L)
            .setAutoCancel(true)
            .build()
        nm.notify(PROMPT_NOTIFICATION_ID, notif)
    }

    companion object {
        private const val TAG = "PamGattService"
        private const val CHANNEL_SERVICE = "pam_watch_service"
        private const val CHANNEL_PROMPT = "pam_watch_prompt"
        private const val NOTIFICATION_ID = 1001
        private const val PROMPT_NOTIFICATION_ID = 1002

        const val ACTION_STOP = "dev.pamwatch.ACTION_STOP"
        const val ACTION_APPROVE = "dev.pamwatch.ACTION_APPROVE"
        const val ACTION_DENY = "dev.pamwatch.ACTION_DENY"
        const val EXTRA_CHALLENGE_ID = "extra_challenge_id"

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
