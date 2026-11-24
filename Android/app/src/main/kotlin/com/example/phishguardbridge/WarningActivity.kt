package com.example.phishguardbridge

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.phishguardbridge.data.BrowserForwarder
import com.example.phishguardbridge.ui.theme.*

class WarningActivity : ComponentActivity() {

    companion object {
        const val EXTRA_URL = "extra_target_url"
        const val EXTRA_SCORE = "extra_fused_score"
        const val EXTRA_REASON = "extra_reason"
        const val EXTRA_SOURCE = "extra_source"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        val targetUrl = intent?.getStringExtra(EXTRA_URL) ?: "Unknown destination"
        val score = intent?.getFloatExtra(EXTRA_SCORE, 0.95f) ?: 0.95f
        val reason = intent?.getStringExtra(EXTRA_REASON) ?: "Identified suspicious domain patterns"
        val source = intent?.getStringExtra(EXTRA_SOURCE) ?: "DETECTION_ENGINE"

        setContent {
            PhishGuardBridgeTheme {
                WarningScreen(
                    url = targetUrl,
                    score = score,
                    reason = reason,
                    source = source,
                    onProceed = {
                        BrowserForwarder.openUrlInRealBrowser(applicationContext, targetUrl)
                        finish()
                    },
                    onDismiss = {
                        finish()
                    }
                )
            }
        }
    }
}

@Composable
fun WarningScreen(
    url: String,
    score: Float,
    reason: String,
    source: String,
    onProceed: () -> Unit,
    onDismiss: () -> Unit
) {
    Surface(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .navigationBarsPadding(),
        color = BgPrimary
    ) {
        BoxWithConstraints(
            modifier = Modifier.fillMaxSize()
        ) {
            val contentWidth = if (maxWidth > 600.dp) 560.dp else maxWidth

            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 16.dp, vertical = 24.dp),
                contentAlignment = Alignment.Center
            ) {
                Column(
                    modifier = Modifier
                        .widthIn(max = contentWidth)
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState()),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Spacer(modifier = Modifier.height(24.dp))

                    // Official PhishScope Cyber Security Shield Emblem
                    Box(
                        modifier = Modifier
                            .size(88.dp)
                            .background(Color(0xFFEFF6FF), shape = RoundedCornerShape(22.dp))
                            .border(1.5.dp, Color(0xFFBFDBFE), RoundedCornerShape(22.dp)),
                        contentAlignment = Alignment.Center
                    ) {
                        Image(
                            painter = painterResource(id = R.drawable.ic_phishscope_logo),
                            contentDescription = "PhishScope Shield",
                            modifier = Modifier
                                .size(72.dp)
                                .clip(RoundedCornerShape(18.dp))
                        )
                    }

                    Spacer(modifier = Modifier.height(16.dp))

                    Text(
                        text = "Phishing Threat Blocked",
                        style = MaterialTheme.typography.headlineSmall.copy(
                            fontWeight = FontWeight.Bold,
                            color = ColorDanger
                        ),
                        textAlign = TextAlign.Center
                    )

                    Spacer(modifier = Modifier.height(6.dp))

                    Text(
                        text = "PhishScope AI intercepted a suspicious link before your browser loaded it.",
                        style = MaterialTheme.typography.bodyMedium.copy(
                            color = TextMuted
                        ),
                        textAlign = TextAlign.Center
                    )

                    Spacer(modifier = Modifier.height(20.dp))

                    // Glass-panel Threat Information Card
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        colors = CardDefaults.cardColors(containerColor = BgSecondary),
                        elevation = CardDefaults.cardElevation(defaultElevation = 2.dp)
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .border(1.dp, BorderColor, RoundedCornerShape(12.dp))
                                .padding(18.dp)
                        ) {
                            Text(
                                text = "DESTINATION URL",
                                style = MaterialTheme.typography.labelSmall.copy(
                                    color = TextDim,
                                    fontWeight = FontWeight.Bold
                                )
                            )
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = url,
                                style = MaterialTheme.typography.bodyMedium.copy(
                                    color = TextMain,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Medium
                                ),
                                maxLines = 4
                            )

                            Spacer(modifier = Modifier.height(14.dp))
                            HorizontalDivider(color = BorderColor.copy(alpha = 0.6f))
                            Spacer(modifier = Modifier.height(14.dp))

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column {
                                    Text(
                                        text = "RISK SCORE",
                                        style = MaterialTheme.typography.labelSmall.copy(
                                            color = TextDim,
                                            fontWeight = FontWeight.Bold
                                        )
                                    )
                                    Text(
                                        text = "${(score * 100).toInt()}% HIGH RISK",
                                        style = MaterialTheme.typography.titleMedium.copy(
                                            color = ColorDanger,
                                            fontWeight = FontWeight.Bold
                                        )
                                    )
                                }
                                Column(horizontalAlignment = Alignment.End) {
                                    Text(
                                        text = "ANALYZER ENGINE",
                                        style = MaterialTheme.typography.labelSmall.copy(
                                            color = TextDim,
                                            fontWeight = FontWeight.Bold
                                        )
                                    )
                                    Text(
                                        text = source,
                                        style = MaterialTheme.typography.bodyMedium.copy(
                                            color = AccentCyan,
                                            fontWeight = FontWeight.SemiBold
                                        )
                                    )
                                }
                            }

                            Spacer(modifier = Modifier.height(14.dp))

                            Text(
                                text = "TRIGGERED INDICATORS",
                                style = MaterialTheme.typography.labelSmall.copy(
                                    color = TextDim,
                                    fontWeight = FontWeight.Bold
                                )
                            )
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = reason,
                                style = MaterialTheme.typography.bodySmall.copy(
                                    color = TextMuted
                                )
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(28.dp))

                    // Action Buttons
                    Button(
                        onClick = onDismiss,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(52.dp),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = AccentBlue),
                        elevation = ButtonDefaults.buttonElevation(defaultElevation = 2.dp)
                    ) {
                        Text(
                            text = "Close & Stay Protected",
                            style = MaterialTheme.typography.titleSmall.copy(
                                fontWeight = FontWeight.Bold,
                                color = Color.White
                            )
                        )
                    }

                    Spacer(modifier = Modifier.height(10.dp))

                    OutlinedButton(
                        onClick = onProceed,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(50.dp),
                        shape = RoundedCornerShape(10.dp),
                        border = androidx.compose.foundation.BorderStroke(1.dp, BorderColor),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = ColorDanger)
                    ) {
                        Text(
                            text = "Ignore Threat & Open Anyway",
                            style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium)
                        )
                    }

                    Spacer(modifier = Modifier.height(24.dp))
                }
            }
        }
    }
}
