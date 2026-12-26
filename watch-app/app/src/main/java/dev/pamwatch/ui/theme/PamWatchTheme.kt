package dev.pamwatch.ui.theme

import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.wear.compose.material3.ColorScheme
import androidx.wear.compose.material3.MaterialTheme

private val DarkAmoledColors = ColorScheme(
    primary = Color(0xFFA8C7FA),
    onPrimary = Color(0xFF062E6F),
    primaryContainer = Color(0xFF0842A0),
    onPrimaryContainer = Color(0xFFD3E3FD),
    secondary = Color(0xFFC2E7FF),
    onSecondary = Color(0xFF003355),
    error = Color(0xFFF2B8B5),
    onError = Color(0xFF601410),
    background = Color.Black,
    onBackground = Color(0xFFE3E3E3),
    surfaceContainer = Color(0xFF1A1C1E),
    onSurface = Color(0xFFE3E3E3),
    onSurfaceVariant = Color(0xFFA8ABB0),
)

@Composable
fun PamWatchTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = DarkAmoledColors,
        content = content,
    )
}
