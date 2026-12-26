# Keep protocol models and entrypoints intact under R8
-keep class dev.pamwatch.protocol.** { *; }
-keep class dev.pamwatch.ble.PamGattService { *; }
-keep class dev.pamwatch.crypto.WatchKeyManager { *; }
-keep class dev.pamwatch.crypto.WatchLockedException { *; }

# Keep Wear OS one-handed gesture reflection/SDK hooks if accessed dynamically
-keep class androidx.wear.compose.material3.onehandedgesture.** { *; }
-dontwarn com.google.android.wearable.**
