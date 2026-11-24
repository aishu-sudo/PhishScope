package com.example.phishguardbridge.ui.main

import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.slideInVertically
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation3.runtime.NavKey
import com.example.phishguardbridge.R
import com.example.phishguardbridge.data.*
import com.example.phishguardbridge.ui.theme.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    onItemClick: (NavKey) -> Unit = {},
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    LaunchedEffect(Unit) {
        StatsManager.init(context)
    }

    val stats by StatsManager.statsFlow.collectAsState()
    val currentSelectedBrowser by StatsManager.targetBrowserFlow.collectAsState()

    // 0: URL Inspector, 1: Network Trace, 2: Telemetry & Settings
    var activeTab by remember { mutableStateOf(0) }

    // Tab 0 State
    var manualUrl by remember { mutableStateOf("") }
    var isAnalyzing by remember { mutableStateOf(false) }
    var manualResult by remember { mutableStateOf<UrlScanResult?>(null) }

    // Tab 1 State
    var traceTarget by remember { mutableStateOf("") }
    var isTracing by remember { mutableStateOf(false) }
    var traceProgressText by remember { mutableStateOf("") }
    var traceReport by remember { mutableStateOf<NetworkForensicReport?>(null) }

    val coroutineScope = rememberCoroutineScope()

    val pm = context.packageManager
    val testIntent = Intent(Intent.ACTION_VIEW, Uri.parse("https://google.com"))
    val availableBrowsers = remember {
        pm.queryIntentActivities(testIntent, PackageManager.MATCH_ALL)
            .filter { it.activityInfo.packageName != context.packageName }
            .map {
                Pair(
                    it.loadLabel(pm).toString(),
                    it.activityInfo.packageName
                )
            }
    }

    Scaffold(
        topBar = {
            Surface(
                color = BgHeader,
                shadowElevation = 1.dp,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .statusBarsPadding()
                ) {
                    // Executive Header Navbar
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            modifier = Modifier.weight(1f),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Image(
                                painter = painterResource(id = R.drawable.ic_phishscope_dark_logo),
                                contentDescription = "PhishScope",
                                modifier = Modifier
                                    .size(42.dp)
                                    .clip(RoundedCornerShape(10.dp))
                            )
                            Spacer(modifier = Modifier.width(10.dp))
                            Column {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Text(
                                        text = "PhishScope",
                                        color = Color(0xFF101B2D),
                                        fontWeight = FontWeight.ExtraBold,
                                        fontSize = 17.sp
                                    )
                                    Surface(
                                        shape = RoundedCornerShape(4.dp),
                                        color = Color(0xFFF1F5F9),
                                        border = androidx.compose.foundation.BorderStroke(1.dp, Color(0xFFDCE2EA))
                                    ) {
                                        Text(
                                            text = "SOC",
                                            fontSize = 9.sp,
                                            fontWeight = FontWeight.Bold,
                                            color = Color(0xFF34465F),
                                            modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp)
                                        )
                                    }
                                }
                                Text(
                                    text = "Threat Detection & Autonomous System Routing",
                                    color = Color(0xFF64748B),
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.Medium
                                )
                            }
                        }

                        // Status Badge
                        Surface(
                            shape = RoundedCornerShape(16.dp),
                            color = ColorSafeBg,
                            border = androidx.compose.foundation.BorderStroke(1.dp, ColorSafe.copy(alpha = 0.25f))
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(7.dp)
                                        .background(ColorSafe, CircleShape)
                                )
                                Spacer(modifier = Modifier.width(5.dp))
                                Text(
                                    text = "Ready",
                                    color = ColorSafe,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                        }
                    }

                    // Clean Tab Navigation
                    TabRow(
                        selectedTabIndex = activeTab,
                        containerColor = BgHeader,
                        contentColor = Color(0xFF101B2D),
                        divider = { HorizontalDivider(color = BorderColor) }
                    ) {
                        Tab(
                            selected = activeTab == 0,
                            onClick = { activeTab = 0 },
                            text = { Text("URL Inspector", fontSize = 12.sp, fontWeight = if (activeTab == 0) FontWeight.Bold else FontWeight.Medium) }
                        )
                        Tab(
                            selected = activeTab == 1,
                            onClick = { activeTab = 1 },
                            text = { Text("Network Trace", fontSize = 12.sp, fontWeight = if (activeTab == 1) FontWeight.Bold else FontWeight.Medium) }
                        )
                        Tab(
                            selected = activeTab == 2,
                            onClick = { activeTab = 2 },
                            text = { Text("Telemetry & Settings", fontSize = 12.sp, fontWeight = if (activeTab == 2) FontWeight.Bold else FontWeight.Medium) }
                        )
                    }
                }
            }
        },
        containerColor = BgPrimary,
        modifier = modifier
    ) { innerPadding ->
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            val contentMaxWidth = if (maxWidth > 640.dp) 600.dp else maxWidth

            Box(
                modifier = Modifier.fillMaxSize(),
                contentAlignment = Alignment.TopCenter
            ) {
                Column(
                    modifier = Modifier
                        .widthIn(max = contentMaxWidth)
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp)
                        .verticalScroll(rememberScrollState())
                ) {
                    Spacer(modifier = Modifier.height(16.dp))

                    when (activeTab) {
                        0 -> {
                            // TAB 0: URL INSPECTOR
                            Card(
                                shape = RoundedCornerShape(10.dp),
                                colors = CardDefaults.cardColors(containerColor = BgSecondary),
                                elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .border(1.dp, BorderColor, RoundedCornerShape(10.dp))
                                        .padding(18.dp)
                                ) {
                                    Text(
                                        text = "URL & Threat Classification",
                                        color = TextMain,
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 15.sp
                                    )
                                    Spacer(modifier = Modifier.height(3.dp))
                                    Text(
                                        text = "Evaluate domain heuristics, spoofing indicators, and lexical risk profiles.",
                                        color = TextDim,
                                        fontSize = 12.sp
                                    )

                                    Spacer(modifier = Modifier.height(16.dp))

                                    OutlinedTextField(
                                        value = manualUrl,
                                        onValueChange = { manualUrl = it },
                                        placeholder = { Text("https://example.com/login", fontSize = 13.sp, color = TextDim) },
                                        modifier = Modifier.fillMaxWidth(),
                                        shape = RoundedCornerShape(6.dp),
                                        singleLine = true,
                                        colors = OutlinedTextFieldDefaults.colors(
                                            focusedTextColor = TextMain,
                                            unfocusedTextColor = TextMain,
                                            focusedContainerColor = BgPrimary,
                                            unfocusedContainerColor = BgPrimary,
                                            focusedBorderColor = Color(0xFF101B2D),
                                            unfocusedBorderColor = BorderColor
                                        )
                                    )

                                    Spacer(modifier = Modifier.height(12.dp))

                                    Button(
                                        onClick = {
                                            if (manualUrl.isNotBlank()) {
                                                isAnalyzing = true
                                                coroutineScope.launch(Dispatchers.IO) {
                                                    val res = PhishGuardScanner.scan(manualUrl)
                                                    StatsManager.recordScan(context, res)
                                                    withContext(Dispatchers.Main) {
                                                        manualResult = res
                                                        isAnalyzing = false
                                                    }
                                                }
                                            }
                                        },
                                        enabled = !isAnalyzing && manualUrl.isNotBlank(),
                                        shape = RoundedCornerShape(6.dp),
                                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF101B2D)),
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .height(44.dp)
                                    ) {
                                        if (isAnalyzing) {
                                            CircularProgressIndicator(modifier = Modifier.size(16.dp), color = Color.White, strokeWidth = 2.dp)
                                            Spacer(modifier = Modifier.width(8.dp))
                                            Text("Analyzing target...", fontSize = 13.sp)
                                        } else {
                                            Text("Inspect Target", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                                        }
                                    }

                                    // Result Block
                                    manualResult?.let { result ->
                                        Spacer(modifier = Modifier.height(16.dp))
                                        val isDanger = result.alertLevel == "RED" || result.isPhishing
                                        val isWarning = result.alertLevel == "YELLOW"
                                        val statusColor = when {
                                            isDanger -> ColorDanger
                                            isWarning -> ColorWarn
                                            else -> ColorSafe
                                        }
                                        val statusBg = when {
                                            isDanger -> ColorDangerBg
                                            isWarning -> ColorWarnBg
                                            else -> ColorSafeBg
                                        }

                                        Surface(
                                            shape = RoundedCornerShape(8.dp),
                                            color = statusBg,
                                            border = androidx.compose.foundation.BorderStroke(1.dp, statusColor.copy(alpha = 0.35f)),
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            Column(modifier = Modifier.padding(14.dp)) {
                                                Row(
                                                    modifier = Modifier.fillMaxWidth(),
                                                    horizontalArrangement = Arrangement.SpaceBetween,
                                                    verticalAlignment = Alignment.CenterVertically
                                                ) {
                                                    Text(
                                                        text = if (isDanger) "PHISHING MALICIOUS" else if (isWarning) "SUSPICIOUS PROFILE" else "CLEAN BENIGN",
                                                        color = statusColor,
                                                        fontWeight = FontWeight.Bold,
                                                        fontSize = 12.sp,
                                                        letterSpacing = 0.5.sp
                                                    )
                                                    Text(
                                                        text = "${(result.fusedScore * 100).toInt()}% RISK",
                                                        color = statusColor,
                                                        fontWeight = FontWeight.Bold,
                                                        fontSize = 13.sp
                                                    )
                                                }

                                                Spacer(modifier = Modifier.height(6.dp))
                                                Text(text = result.reason, color = TextMain, fontSize = 12.sp, lineHeight = 16.sp)
                                                Spacer(modifier = Modifier.height(8.dp))
                                                Text(
                                                    text = "Engine: ${result.source}",
                                                    color = TextDim,
                                                    fontSize = 10.sp,
                                                    fontFamily = FontFamily.Monospace
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        1 -> {
                            // TAB 1: NETWORK TRACE
                            Card(
                                shape = RoundedCornerShape(10.dp),
                                colors = CardDefaults.cardColors(containerColor = BgSecondary),
                                elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .border(1.dp, BorderColor, RoundedCornerShape(10.dp))
                                        .padding(18.dp)
                                ) {
                                    Text(
                                        text = "BGP Autonomous System Routing Traceroute",
                                        color = TextMain,
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 15.sp
                                    )
                                    Spacer(modifier = Modifier.height(3.dp))
                                    Text(
                                        text = "Correlate hop path, autonomous systems, latency, and IDS intrusion logs.",
                                        color = TextDim,
                                        fontSize = 12.sp
                                    )

                                    Spacer(modifier = Modifier.height(16.dp))

                                    OutlinedTextField(
                                        value = traceTarget,
                                        onValueChange = { traceTarget = it },
                                        placeholder = { Text("domain.com or IP address", fontSize = 13.sp, color = TextDim) },
                                        modifier = Modifier.fillMaxWidth(),
                                        shape = RoundedCornerShape(6.dp),
                                        singleLine = true,
                                        colors = OutlinedTextFieldDefaults.colors(
                                            focusedTextColor = TextMain,
                                            unfocusedTextColor = TextMain,
                                            focusedContainerColor = BgPrimary,
                                            unfocusedContainerColor = BgPrimary,
                                            focusedBorderColor = Color(0xFF101B2D),
                                            unfocusedBorderColor = BorderColor
                                        )
                                    )

                                    Spacer(modifier = Modifier.height(12.dp))

                                    Button(
                                        onClick = {
                                            if (traceTarget.isNotBlank()) {
                                                isTracing = true
                                                traceProgressText = "Querying BGP prefixes..."
                                                coroutineScope.launch(Dispatchers.IO) {
                                                    delay(500)
                                                    withContext(Dispatchers.Main) { traceProgressText = "Tracing intermediate hops..." }
                                                    delay(500)
                                                    withContext(Dispatchers.Main) { traceProgressText = "Parsing Zeek & Suricata logs..." }
                                                    delay(400)
                                                    val report = NetworkTraceEngine.analyzeNetworkRoute(traceTarget)
                                                    withContext(Dispatchers.Main) {
                                                        traceReport = report
                                                        isTracing = false
                                                    }
                                                }
                                            }
                                        },
                                        enabled = !isTracing && traceTarget.isNotBlank(),
                                        shape = RoundedCornerShape(6.dp),
                                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF101B2D)),
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .height(44.dp)
                                    ) {
                                        if (isTracing) {
                                            CircularProgressIndicator(modifier = Modifier.size(16.dp), color = Color.White, strokeWidth = 2.dp)
                                            Spacer(modifier = Modifier.width(8.dp))
                                            Text(traceProgressText, fontSize = 13.sp)
                                        } else {
                                            Text("Run Trace Forensics", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                                        }
                                    }

                                    // Report View (Clean Flow Layout)
                                    traceReport?.let { report ->
                                        val isMal = report.threatLevel == "MALICIOUS"
                                        val badgeColor = if (isMal) ColorDanger else ColorSafe
                                        val badgeBg = if (isMal) ColorDangerBg else ColorSafeBg

                                        Spacer(modifier = Modifier.height(16.dp))

                                        // Summary Card
                                        Surface(
                                            shape = RoundedCornerShape(8.dp),
                                            color = badgeBg,
                                            border = androidx.compose.foundation.BorderStroke(1.dp, badgeColor.copy(alpha = 0.35f)),
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            Column(modifier = Modifier.padding(12.dp)) {
                                                Row(
                                                    modifier = Modifier.fillMaxWidth(),
                                                    horizontalArrangement = Arrangement.SpaceBetween,
                                                    verticalAlignment = Alignment.CenterVertically
                                                ) {
                                                    Text(
                                                        text = if (isMal) "HIGH RISK ROUTE (AS DETECTED)" else "NORMAL BGP ROUTE",
                                                        color = badgeColor,
                                                        fontWeight = FontWeight.Bold,
                                                        fontSize = 12.sp,
                                                        letterSpacing = 0.5.sp
                                                    )
                                                    Text(
                                                        text = "${report.riskScore}% RISK",
                                                        color = badgeColor,
                                                        fontWeight = FontWeight.Bold,
                                                        fontSize = 13.sp
                                                    )
                                                }
                                                Spacer(modifier = Modifier.height(4.dp))
                                                Text(
                                                    text = "Origin: ${report.asOrg} (${report.asn}) • ${report.country}",
                                                    color = TextMain,
                                                    fontSize = 11.sp
                                                )
                                                Spacer(modifier = Modifier.height(2.dp))
                                                Text(
                                                    text = "Prefix: ${report.bgpPrefix} • IP: ${report.resolvedIp}",
                                                    color = TextDim,
                                                    fontSize = 10.sp,
                                                    fontFamily = FontFamily.Monospace
                                                )
                                            }
                                        }

                                        Spacer(modifier = Modifier.height(14.dp))
                                        Text(
                                            text = "HOPS ROUTE (${report.hops.size} HOPS)",
                                            color = TextDim,
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.Bold
                                        )
                                        Spacer(modifier = Modifier.height(6.dp))

                                        // Hop Cards
                                        Column(
                                            modifier = Modifier.fillMaxWidth(),
                                            verticalArrangement = Arrangement.spacedBy(6.dp)
                                        ) {
                                            report.hops.forEach { hop ->
                                                val hopColor = when (hop.status) {
                                                    "MALICIOUS" -> ColorDanger
                                                    "SUSPICIOUS" -> ColorWarn
                                                    else -> Color(0xFF101B2D)
                                                }

                                                Surface(
                                                    shape = RoundedCornerShape(6.dp),
                                                    color = BgPrimary,
                                                    border = androidx.compose.foundation.BorderStroke(1.dp, BorderColor),
                                                    modifier = Modifier.fillMaxWidth()
                                                ) {
                                                    Row(
                                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                                        verticalAlignment = Alignment.CenterVertically
                                                    ) {
                                                        Box(
                                                            modifier = Modifier
                                                                .size(20.dp)
                                                                .background(hopColor.copy(alpha = 0.12f), CircleShape),
                                                            contentAlignment = Alignment.Center
                                                        ) {
                                                            Text(
                                                                text = "${hop.hopNumber}",
                                                                color = hopColor,
                                                                fontSize = 9.sp,
                                                                fontWeight = FontWeight.Bold
                                                            )
                                                        }
                                                        Spacer(modifier = Modifier.width(8.dp))
                                                        Column(modifier = Modifier.weight(1f)) {
                                                            Text(
                                                                text = hop.ip,
                                                                color = TextMain,
                                                                fontSize = 12.sp,
                                                                fontWeight = FontWeight.SemiBold,
                                                                fontFamily = FontFamily.Monospace
                                                            )
                                                            Text(
                                                                text = "${hop.org} (${hop.asn})",
                                                                color = TextDim,
                                                                fontSize = 10.sp
                                                            )
                                                        }
                                                        Text(
                                                            text = "${hop.rttMs} ms",
                                                            color = TextMuted,
                                                            fontSize = 11.sp,
                                                            fontWeight = FontWeight.Medium
                                                        )
                                                    }
                                                }
                                            }
                                        }

                                        Spacer(modifier = Modifier.height(14.dp))
                                        Text(
                                            text = "IDS ALERTS",
                                            color = TextDim,
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.Bold
                                        )
                                        Spacer(modifier = Modifier.height(4.dp))
                                        report.alerts.forEach { alert ->
                                            Text(
                                                text = "• $alert",
                                                color = if (isMal) ColorDanger else ColorSafe,
                                                fontSize = 11.sp,
                                                lineHeight = 15.sp,
                                                modifier = Modifier.padding(vertical = 2.dp)
                                            )
                                        }
                                    }
                                }
                            }
                        }

                        2 -> {
                            // TAB 2: TELEMETRY & SETTINGS
                            Text(
                                text = "SOC SHIM TELEMETRY",
                                color = TextDim,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                letterSpacing = 0.5.sp
                            )
                            Spacer(modifier = Modifier.height(8.dp))

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                WebMetricCard("Intercepted", stats.totalChecked.toString(), AccentCyan, Modifier.weight(1f))
                                WebMetricCard("Passed", stats.safeCount.toString(), ColorSafe, Modifier.weight(1f))
                                WebMetricCard("Blocked", stats.maliciousBlocked.toString(), ColorDanger, Modifier.weight(1f))
                            }

                            Spacer(modifier = Modifier.height(16.dp))

                            Card(
                                shape = RoundedCornerShape(10.dp),
                                colors = CardDefaults.cardColors(containerColor = BgSecondary),
                                elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .border(1.dp, BorderColor, RoundedCornerShape(10.dp))
                                        .padding(16.dp)
                                ) {
                                    Text(
                                        text = "Clean Link Browser Forwarding",
                                        color = TextMain,
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 14.sp
                                    )
                                    Text(
                                        text = "Select application for dispatching verified safe links:",
                                        color = TextDim,
                                        fontSize = 11.sp
                                    )

                                    Spacer(modifier = Modifier.height(12.dp))

                                    // Option: Always Ask
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clickable { StatsManager.setTargetBrowser(context, "CHOOSE_EVERY_TIME") }
                                            .padding(vertical = 6.dp)
                                    ) {
                                        RadioButton(
                                            selected = currentSelectedBrowser == "CHOOSE_EVERY_TIME",
                                            onClick = { StatsManager.setTargetBrowser(context, "CHOOSE_EVERY_TIME") },
                                            colors = RadioButtonDefaults.colors(selectedColor = Color(0xFF101B2D))
                                        )
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text(
                                            text = "System Default / Prompt",
                                            color = TextMain,
                                            fontSize = 12.sp,
                                            fontWeight = if (currentSelectedBrowser == "CHOOSE_EVERY_TIME") FontWeight.Bold else FontWeight.Normal
                                        )
                                    }

                                    HorizontalDivider(color = BorderColor.copy(alpha = 0.5f), modifier = Modifier.padding(vertical = 4.dp))

                                    availableBrowsers.forEach { (browserName, pkgName) ->
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .clickable { StatsManager.setTargetBrowser(context, pkgName) }
                                                .padding(vertical = 6.dp)
                                        ) {
                                            RadioButton(
                                                selected = currentSelectedBrowser == pkgName,
                                                onClick = { StatsManager.setTargetBrowser(context, pkgName) },
                                                colors = RadioButtonDefaults.colors(selectedColor = Color(0xFF101B2D))
                                            )
                                            Spacer(modifier = Modifier.width(6.dp))
                                            Text(
                                                text = browserName,
                                                color = TextMain,
                                                fontSize = 12.sp,
                                                fontWeight = if (currentSelectedBrowser == pkgName) FontWeight.Bold else FontWeight.Normal
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(24.dp))
                }
            }
        }
    }
}

@Composable
fun WebMetricCard(
    title: String,
    count: String,
    accentColor: Color,
    modifier: Modifier = Modifier
) {
    Card(
        shape = RoundedCornerShape(8.dp),
        colors = CardDefaults.cardColors(containerColor = BgSecondary),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
        modifier = modifier
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, BorderColor, RoundedCornerShape(8.dp))
                .padding(10.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(
                text = count,
                color = accentColor,
                fontWeight = FontWeight.Bold,
                fontSize = 20.sp
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = title,
                color = TextDim,
                fontSize = 11.sp,
                fontWeight = FontWeight.Medium
            )
        }
    }
}
