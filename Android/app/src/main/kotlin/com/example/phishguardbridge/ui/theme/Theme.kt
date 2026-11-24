package com.example.phishguardbridge.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val PhishGuardColorScheme = lightColorScheme(
    primary = AccentBlue,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFDBEAFE),
    onPrimaryContainer = Color(0xFF1E40AF),
    secondary = AccentCyan,
    onSecondary = Color.White,
    tertiary = AccentPurple,
    background = BgPrimary,
    onBackground = TextMain,
    surface = BgSecondary,
    onSurface = TextMain,
    surfaceVariant = Color(0xFFF1F5F9),
    onSurfaceVariant = TextMuted,
    outline = BorderColor
)

@Composable
fun PhishGuardBridgeTheme(
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = PhishGuardColorScheme,
        typography = Typography,
        content = content
    )
}
