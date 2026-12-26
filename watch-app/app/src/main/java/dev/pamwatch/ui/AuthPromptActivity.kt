package dev.pamwatch.ui

import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.wear.compose.material3.Button
import androidx.wear.compose.material3.ButtonDefaults
import androidx.wear.compose.material3.CircularProgressIndicator
import androidx.wear.compose.material3.FilledTonalButton
import androidx.wear.compose.material3.MaterialTheme
import androidx.wear.compose.material3.ProgressIndicatorDefaults
import androidx.wear.compose.material3.Text
import androidx.wear.compose.material3.onehandedgesture.OneHandedGestureAction
import androidx.wear.compose.material3.onehandedgesture.OneHandedGestureClickIndicator
import androidx.wear.compose.material3.onehandedgesture.OneHandedGestureClickIndicatorState
import androidx.wear.compose.material3.onehandedgesture.oneHandedGesture
import androidx.wear.compose.material3.onehandedgesture.rememberOneHandedGestureConfiguration
import dev.pamwatch.ble.PamGattService
import dev.pamwatch.protocol.AuthChallenge
import dev.pamwatch.protocol.AuthProtocol
import dev.pamwatch.ui.theme.PamWatchTheme
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

class AuthPromptActivity : ComponentActivity() {

    private var decided = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Deliberately DO NOT call setShowWhenLocked(true) — locked watch must never approve!
        setTurnScreenOn(true)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)

        val keyguard = getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val isLocalTest = intent.getBooleanExtra(EXTRA_LOCAL_TEST, false)
        val challengeId = intent.getStringExtra(EXTRA_ID) ?: "test"
        val service = intent.getStringExtra(EXTRA_SERVICE) ?: "sudo"
        val user = intent.getStringExtra(EXTRA_USER) ?: "user"
        val host = intent.getStringExtra(EXTRA_HOST) ?: "archlinux"
        val timeoutSecs = intent.getLongExtra(EXTRA_TIMEOUT_SECS, AuthProtocol.DEFAULT_CONFIRM_TIMEOUT_SECS)

        if (!isLocalTest && keyguard.isDeviceLocked) {
            PamGattService.deny(this, challengeId)
            finish()
            return
        }

        vibrateAlert()

        setContent {
            PamWatchTheme {
                AuthPromptScreen(
                    service = service,
                    user = user,
                    host = host,
                    timeoutSecs = timeoutSecs,
                    isLocalTest = isLocalTest,
                    onApprove = {
                        if (decided) return@AuthPromptScreen
                        if (keyguard.isDeviceLocked) {
                            Toast.makeText(this, "手表未解锁，禁止批准", Toast.LENGTH_SHORT).show()
                            if (!isLocalTest) PamGattService.deny(this, challengeId)
                            decided = true
                            finish()
                            return@AuthPromptScreen
                        }
                        decided = true
                        vibrateConfirm()
                        if (isLocalTest) {
                            Toast.makeText(this, "测试：已批准", Toast.LENGTH_SHORT).show()
                        } else {
                            PamGattService.approve(this, challengeId)
                        }
                        finish()
                    },
                    onDeny = {
                        if (decided) return@AuthPromptScreen
                        decided = true
                        if (isLocalTest) {
                            Toast.makeText(this, "测试：已拒绝", Toast.LENGTH_SHORT).show()
                        } else {
                            PamGattService.deny(this, challengeId)
                        }
                        finish()
                    },
                    onTimeout = {
                        if (decided) return@AuthPromptScreen
                        decided = true
                        if (isLocalTest) {
                            Toast.makeText(this, "测试：已超时", Toast.LENGTH_SHORT).show()
                        }
                        finish()
                    },
                )
            }
        }
    }

    private fun vibrateAlert() {
        val vibrator = currentVibrator() ?: return
        vibrator.vibrate(VibrationEffect.createWaveform(longArrayOf(0, 60, 80, 60), -1))
    }

    private fun vibrateConfirm() {
        val vibrator = currentVibrator() ?: return
        vibrator.vibrate(VibrationEffect.createOneShot(40, VibrationEffect.DEFAULT_AMPLITUDE))
    }

    private fun currentVibrator(): Vibrator? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            getSystemService(VibratorManager::class.java)?.defaultVibrator
        } else {
            @Suppress("DEPRECATION")
            getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
        }

    companion object {
        private const val EXTRA_ID = "id"
        private const val EXTRA_SERVICE = "service"
        private const val EXTRA_USER = "user"
        private const val EXTRA_HOST = "host"
        private const val EXTRA_TIMEOUT_SECS = "timeout_s"
        private const val EXTRA_LOCAL_TEST = "local_test"

        fun createIntent(context: Context, challenge: AuthChallenge): Intent =
            Intent(context, AuthPromptActivity::class.java).apply {
                putExtra(EXTRA_ID, challenge.id)
                putExtra(EXTRA_SERVICE, challenge.service)
                putExtra(EXTRA_USER, challenge.user)
                putExtra(EXTRA_HOST, challenge.host)
                putExtra(EXTRA_TIMEOUT_SECS, challenge.timeoutSecs)
                putExtra(EXTRA_LOCAL_TEST, false)
            }

        fun createLocalTestIntent(context: Context): Intent =
            Intent(context, AuthPromptActivity::class.java).apply {
                putExtra(EXTRA_ID, "local-test")
                putExtra(EXTRA_SERVICE, "sudo")
                putExtra(EXTRA_USER, "creeper")
                putExtra(EXTRA_HOST, "archlinux")
                putExtra(EXTRA_TIMEOUT_SECS, AuthProtocol.DEFAULT_CONFIRM_TIMEOUT_SECS)
                putExtra(EXTRA_LOCAL_TEST, true)
            }
    }
}

@Composable
private fun AuthPromptScreen(
    service: String,
    user: String,
    host: String,
    timeoutSecs: Long,
    isLocalTest: Boolean,
    onApprove: () -> Unit,
    onDeny: () -> Unit,
    onTimeout: () -> Unit,
) {
    val totalMs = timeoutSecs * 1000L
    var remainingMs by remember { mutableLongStateOf(totalMs) }

    LaunchedEffect(Unit) {
        val start = System.currentTimeMillis()
        while (true) {
            val left = totalMs - (System.currentTimeMillis() - start)
            if (left <= 0L) {
                remainingMs = 0L
                onTimeout()
                break
            }
            remainingMs = left
            delay(50L)
        }
    }

    val progress = (remainingMs.toFloat() / totalMs.toFloat()).coerceIn(0f, 1f)
    val secondsLeft = ((remainingMs + 999L) / 1000L).coerceAtLeast(0L)

    // Primary gesture = Double Pinch on Pixel Watch 3 (Wear OS 7.1)
    val approveGestureConfig = rememberOneHandedGestureConfiguration(
        action = OneHandedGestureAction.Primary,
    )
    val approveIndicatorState = remember { OneHandedGestureClickIndicatorState() }
    val approveInteractionSource = remember { MutableInteractionSource() }

    // Dismiss gesture = Wrist Turn on Pixel Watch 3 (Wear OS 7.1)
    val dismissGestureConfig = rememberOneHandedGestureConfiguration(
        action = OneHandedGestureAction.Dismiss,
    )
    val dismissInteractionSource = remember { MutableInteractionSource() }

    var hintShown by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black),
        contentAlignment = Alignment.Center,
    ) {
        CircularProgressIndicator(
            progress = { progress },
            modifier = Modifier
                .fillMaxSize()
                .padding(4.dp),
            strokeWidth = 4.dp,
            colors = ProgressIndicatorDefaults.colors(
                indicatorColor = if (secondsLeft <= 5L) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
                trackColor = Color(0xFF20242A),
            ),
        )

        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 24.dp, vertical = 18.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            Text(
                text = if (isLocalTest) "$service (测试)" else service,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.primary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = "$user@$host",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(modifier = Modifier.height(10.dp))

            Button(
                onClick = onApprove,
                interactionSource = approveInteractionSource,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .oneHandedGesture(
                        gestureConfiguration = approveGestureConfig,
                        interactionSource = approveInteractionSource,
                        onGestureLabel = "批准解锁",
                        onGestureAvailable = {
                            if (!hintShown) {
                                hintShown = true
                                scope.launch { approveIndicatorState.showIndicator() }
                            }
                        },
                        onGesture = onApprove,
                    ),
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.primary,
                    contentColor = MaterialTheme.colorScheme.onPrimary,
                ),
            ) {
                OneHandedGestureClickIndicator(
                    gestureConfiguration = approveGestureConfig,
                    state = approveIndicatorState,
                ) {
                    Text(
                        text = "批准解锁",
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold,
                        textAlign = TextAlign.Center,
                    )
                }
            }

            Spacer(modifier = Modifier.height(6.dp))

            Text(
                text = "剩余 ${secondsLeft}s · 双指捏合批准",
                style = MaterialTheme.typography.labelSmall,
                color = if (secondsLeft <= 5L) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )

            Spacer(modifier = Modifier.height(6.dp))

            FilledTonalButton(
                onClick = onDeny,
                interactionSource = dismissInteractionSource,
                modifier = Modifier
                    .fillMaxWidth(0.75f)
                    .height(36.dp)
                    .oneHandedGesture(
                        gestureConfiguration = dismissGestureConfig,
                        interactionSource = dismissInteractionSource,
                        onGestureLabel = "拒绝",
                        onGesture = onDeny,
                    ),
            ) {
                Text(
                    text = "拒绝",
                    style = MaterialTheme.typography.labelMedium,
                )
            }
        }
    }
}
