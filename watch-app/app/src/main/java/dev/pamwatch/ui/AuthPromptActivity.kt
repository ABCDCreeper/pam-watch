package dev.pamwatch.ui

import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.wear.compose.material3.AppScaffold
import androidx.wear.compose.material3.Button
import androidx.wear.compose.material3.ButtonDefaults
import androidx.wear.compose.material3.EdgeButton
import androidx.wear.compose.material3.EdgeButtonSize
import androidx.wear.compose.material3.Icon
import androidx.wear.compose.material3.MaterialTheme
import androidx.wear.compose.material3.Text
import androidx.wear.compose.material3.onehandedgesture.OneHandedGestureAction
import androidx.wear.compose.material3.onehandedgesture.OneHandedGestureClickIndicator
import androidx.wear.compose.material3.onehandedgesture.OneHandedGestureClickIndicatorState
import androidx.wear.compose.material3.onehandedgesture.OneHandedGesturePriority
import androidx.wear.compose.material3.onehandedgesture.oneHandedGesture
import androidx.wear.compose.material3.onehandedgesture.rememberOneHandedGestureConfiguration
import dev.pamwatch.ble.PamGattService
import dev.pamwatch.protocol.AuthChallenge
import dev.pamwatch.protocol.AuthProtocol
import dev.pamwatch.ui.theme.PamIcons
import dev.pamwatch.ui.theme.PamWatchTheme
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
                AppScaffold {
                    AuthPromptScreen(
                        service = service,
                        user = user,
                        host = host,
                        timeoutSecs = timeoutSecs,
                        isLocalTest = isLocalTest,
                        onApprove = {
                            if (decided) return@AuthPromptScreen
                            if (keyguard.isDeviceLocked) {
                                Toast.makeText(this@AuthPromptActivity, "手表未解锁，禁止批准", Toast.LENGTH_SHORT).show()
                                if (!isLocalTest) PamGattService.deny(this@AuthPromptActivity, challengeId)
                                decided = true
                                finish()
                                return@AuthPromptScreen
                            }
                            decided = true
                            vibrateConfirm()
                            if (isLocalTest) {
                                Toast.makeText(this@AuthPromptActivity, "测试：已批准", Toast.LENGTH_SHORT).show()
                            } else {
                                PamGattService.approve(this@AuthPromptActivity, challengeId)
                            }
                            finish()
                        },
                        onDeny = {
                            if (decided) return@AuthPromptScreen
                            decided = true
                            if (isLocalTest) {
                                Toast.makeText(this@AuthPromptActivity, "测试：已拒绝", Toast.LENGTH_SHORT).show()
                            } else {
                                PamGattService.deny(this@AuthPromptActivity, challengeId)
                            }
                            finish()
                        },
                        onTimeout = {
                            if (decided) return@AuthPromptScreen
                            decided = true
                            if (isLocalTest) {
                                Toast.makeText(this@AuthPromptActivity, "测试：已超时", Toast.LENGTH_SHORT).show()
                            }
                            finish()
                        },
                    )
                }
            }
        }
    }

    private fun vibrateAlert() {
        val vibrator = currentVibrator() ?: return
        vibrator.vibrate(VibrationEffect.createWaveform(longArrayOf(0, 60, 80, 60), -1))
    }

    private fun vibrateConfirm() {
        val vibrator = currentVibrator() ?: return
        vibrator.vibrate(VibrationEffect.createOneShot(45, VibrationEffect.DEFAULT_AMPLITUDE))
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

private fun displayServiceName(service: String): String = when (service) {
    "gdm-password" -> "锁屏解锁"
    "polkit-1" -> "系统授权"
    else -> service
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
    // Read ONLY inside Canvas draw block -> 60fps smooth ring with 0 recompositions.
    val progressState = remember { mutableFloatStateOf(1f) }
    var secondsLeft by remember { mutableLongStateOf(timeoutSecs) }

    LaunchedEffect(Unit) {
        val startMs = SystemClock.elapsedRealtime()
        while (true) {
            withFrameNanos { }
            val elapsedMs = SystemClock.elapsedRealtime() - startMs
            val remainingMs = (totalMs - elapsedMs).coerceAtLeast(0L)
            progressState.floatValue = remainingMs.toFloat() / totalMs.toFloat()
            val wholeSecs = (remainingMs + 999L) / 1000L
            if (wholeSecs != secondsLeft) {
                secondsLeft = wholeSecs
            }
            if (remainingMs <= 0L) {
                onTimeout()
                break
            }
        }
    }

    val ringColor by animateColorAsState(
        targetValue = if (secondsLeft <= 5L) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
        label = "countdown_color",
    )

    // Explicit Clickable priority gives Double Pinch / Wrist Turn top routing on Wear OS 7.1.
    val approveGestureConfig = rememberOneHandedGestureConfiguration(
        action = OneHandedGestureAction.Primary,
        priority = OneHandedGesturePriority.Clickable,
    )
    val approveIndicatorState = remember { OneHandedGestureClickIndicatorState() }
    val approveInteractionSource = remember { MutableInteractionSource() }

    val dismissGestureConfig = rememberOneHandedGestureConfiguration(
        action = OneHandedGestureAction.Dismiss,
        priority = OneHandedGesturePriority.Clickable,
    )
    val dismissInteractionSource = remember { MutableInteractionSource() }
    val scope = rememberCoroutineScope()

    val serviceLabel = displayServiceName(service)
    val trackColor = Color(0xFF20252C)

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black),
    ) {
        // Outer countdown ring (animator-scale independent, smooth 60fps draw-phase only).
        Canvas(
            modifier = Modifier
                .fillMaxSize()
                .padding(5.dp),
        ) {
            val strokePx = 5.dp.toPx()
            val inset = strokePx / 2f
            val arcSize = Size(size.width - strokePx, size.height - strokePx)
            val topLeft = Offset(inset, inset)
            val stroke = Stroke(width = strokePx, cap = StrokeCap.Round)

            drawArc(
                color = trackColor,
                startAngle = 0f,
                sweepAngle = 360f,
                useCenter = false,
                topLeft = topLeft,
                size = arcSize,
                style = stroke,
            )

            val sweep = 360f * progressState.floatValue.coerceIn(0f, 1f)
            if (sweep > 0.5f) {
                drawArc(
                    color = ringColor,
                    startAngle = -90f,
                    sweepAngle = sweep,
                    useCenter = false,
                    topLeft = topLeft,
                    size = arcSize,
                    style = stroke,
                )
            }
        }

        // Top compact service badge + user@host · countdown
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier
                .align(Alignment.TopCenter)
                .padding(top = 28.dp, start = 34.dp, end = 34.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.surfaceContainer)
                    .padding(horizontal = 10.dp, vertical = 4.dp),
            ) {
                Icon(
                    imageVector = PamIcons.ShieldLock,
                    contentDescription = null,
                    tint = ringColor,
                    modifier = Modifier.size(14.dp),
                )
                Spacer(modifier = Modifier.width(5.dp))
                Text(
                    text = if (isLocalTest) "$serviceLabel · 测试" else serviceLabel,
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "$user@$host · ${secondsLeft}s",
                style = MaterialTheme.typography.bodySmall,
                color = if (secondsLeft <= 5L) ringColor else MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                textAlign = TextAlign.Center,
            )
        }

        // Center primary Approve button across the widest equator, wrapped externally by gesture indicator.
        Box(
            modifier = Modifier
                .align(Alignment.Center)
                .fillMaxWidth()
                .padding(top = 24.dp, start = 20.dp, end = 20.dp),
        ) {
            OneHandedGestureClickIndicator(
                gestureConfiguration = approveGestureConfig,
                state = approveIndicatorState,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Button(
                    onClick = onApprove,
                    interactionSource = approveInteractionSource,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(52.dp)
                        .oneHandedGesture(
                            gestureConfiguration = approveGestureConfig,
                            onGestureLabel = "批准",
                            interactionSource = approveInteractionSource,
                            onGestureAvailable = {
                                scope.launch { approveIndicatorState.showIndicator() }
                            },
                            onGesture = { onApprove() },
                        ),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.primary,
                        contentColor = MaterialTheme.colorScheme.onPrimary,
                    ),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.Center,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            imageVector = PamIcons.Check,
                            contentDescription = null,
                            modifier = Modifier.size(20.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = "批准",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            textAlign = TextAlign.Center,
                        )
                    }
                }
            }
        }

        // Bottom curved EdgeButton matching the circular bezel (never overflows).
        EdgeButton(
            onClick = onDeny,
            interactionSource = dismissInteractionSource,
            buttonSize = EdgeButtonSize.ExtraSmall,
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .padding(bottom = 14.dp)
                .oneHandedGesture(
                    gestureConfiguration = dismissGestureConfig,
                    onGestureLabel = "拒绝",
                    interactionSource = dismissInteractionSource,
                    onGesture = { onDeny() },
                ),
            colors = ButtonDefaults.filledTonalButtonColors(
                containerColor = MaterialTheme.colorScheme.errorContainer,
                contentColor = MaterialTheme.colorScheme.onErrorContainer,
            ),
        ) {
            Row(
                horizontalArrangement = Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    imageVector = PamIcons.Close,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp),
                )
                Spacer(modifier = Modifier.width(4.dp))
                Text(
                    text = "拒绝",
                    style = MaterialTheme.typography.labelLarge,
                )
            }
        }
    }
}
