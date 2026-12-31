package com.hawks.cve99490

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import top.yukonga.miuix.kmp.basic.ButtonDefaults
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.DropdownItem
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.IconButton
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TextButton
import top.yukonga.miuix.kmp.basic.TextField
import top.yukonga.miuix.kmp.basic.TopAppBar
import top.yukonga.miuix.kmp.basic.rememberTopAppBarState
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.extended.Back
import top.yukonga.miuix.kmp.overlay.OverlayDialog
import top.yukonga.miuix.kmp.preference.ArrowPreference
import top.yukonga.miuix.kmp.preference.OverlaySpinnerPreference
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.theme.darkColorScheme
import top.yukonga.miuix.kmp.theme.lightColorScheme

class MainActivity : ComponentActivity() {
    private lateinit var controller: MainController
    private var logText by mutableStateOf("")
    private var statusText by mutableStateOf("")
    private var busy by mutableStateOf(false)
    private var managers by mutableStateOf<List<MainController.ManagerOption>>(emptyList())
    private var managerIndex by mutableStateOf(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        controller = MainController(this, object : MainController.Listener {
            override fun onLogChanged(log: String) {
                logText = log
            }

            override fun onStatusChanged(status: String) {
                statusText = status
            }

            override fun onBusyChanged(busyNow: Boolean) {
                busy = busyNow
            }

            override fun onToast(message: String) {
                Toast.makeText(this@MainActivity, message, Toast.LENGTH_SHORT).show()
            }

            override fun onManagersChanged(
                options: List<MainController.ManagerOption>,
                selectedIndex: Int,
            ) {
                managers = options
                managerIndex = selectedIndex.coerceIn(0, maxOf(0, options.size - 1))
            }
        })
        setContent {
            MiuixTheme(
                colors = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme(),
            ) {
                Root99490App(
                    controller = controller,
                    logText = logText,
                    statusText = statusText,
                    busy = busy,
                    managers = managers,
                    managerIndex = managerIndex,
                    onManagerSelected = { index ->
                        managerIndex = index
                        controller.selectManager(index)
                    },
                    onCopyLog = { copyLogToClipboard() },
                )
            }
        }
        controller.start()
    }

    override fun onDestroy() {
        controller.destroy()
        super.onDestroy()
    }

    private fun copyLogToClipboard() {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        if (cm != null) {
            cm.setPrimaryClip(ClipData.newPlainText("cve99490-root-log", controller.getLogText()))
            Toast.makeText(this, "Log copied", Toast.LENGTH_SHORT).show()
        }
    }
}

@Composable
private fun Root99490App(
    controller: MainController,
    logText: String,
    statusText: String,
    busy: Boolean,
    managers: List<MainController.ManagerOption>,
    managerIndex: Int,
    onManagerSelected: (Int) -> Unit,
    onCopyLog: () -> Unit,
) {
    var showSettings by remember { mutableStateOf(false) }
    var prefsRevision by remember { mutableStateOf(0) }
    var confirmRoot by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    val savedParams = remember(prefsRevision) { controller.loadRunParams() }

    Scaffold(modifier = Modifier.fillMaxSize()) { _ ->
        Box(modifier = Modifier.fillMaxSize()) {
            if (showSettings) {
                SettingsScreen(
                    controller = controller,
                    onBack = { showSettings = false },
                    onPrimary = { params ->
                        val error = controller.saveRunParams(params)
                        if (error != null) {
                            errorMessage = error
                        } else {
                            prefsRevision += 1
                            showSettings = false
                        }
                    },
                )
            } else {
                MainScreen(
                    controller = controller,
                    logText = logText,
                    statusText = statusText,
                    busy = busy,
                    managers = managers,
                    managerIndex = managerIndex,
                    params = savedParams,
                    onOpenSettings = { showSettings = true },
                    onRoot = { confirmRoot = true },
                    onManagerSelected = onManagerSelected,
                    onCopyLog = onCopyLog,
                )
            }

            OverlayDialog(
                show = confirmRoot,
                title = "Root 99490 (Route 4)",
                onDismissRequest = { confirmRoot = false },
                content = {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Text(
                            text = rootConfirmMessage(),
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(max = 360.dp)
                                .verticalScroll(rememberScrollState())
                                .padding(bottom = 12.dp),
                            style = MiuixTheme.textStyles.body2,
                            color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            ActionButton(
                                text = "Cancel",
                                modifier = Modifier.weight(1f),
                                onClick = { confirmRoot = false },
                            )
                            ActionButton(
                                text = "Run once",
                                modifier = Modifier.weight(1f),
                                primary = true,
                                onClick = {
                                    confirmRoot = false
                                    controller.startRoot()
                                },
                            )
                        }
                    }
                },
            )

            val pendingError = errorMessage
            OverlayDialog(
                show = pendingError != null,
                title = "Invalid run params",
                onDismissRequest = { errorMessage = null },
                content = {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Text(
                            text = pendingError ?: "",
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(bottom = 12.dp),
                            style = MiuixTheme.textStyles.body2,
                            color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                        )
                        ActionButton(
                            text = "OK",
                            modifier = Modifier.fillMaxWidth(),
                            primary = true,
                            onClick = { errorMessage = null },
                        )
                    }
                },
            )
        }
    }
}

@Composable
private fun MainScreen(
    controller: MainController,
    logText: String,
    statusText: String,
    busy: Boolean,
    managers: List<MainController.ManagerOption>,
    managerIndex: Int,
    params: MainController.RunParams,
    onOpenSettings: () -> Unit,
    onRoot: () -> Unit,
    onManagerSelected: (Int) -> Unit,
    onCopyLog: () -> Unit,
) {
    val scrollBehavior = MiuixScrollBehavior(rememberTopAppBarState())
    Scaffold(
        modifier = Modifier.fillMaxSize(),
        topBar = {
            TopAppBar(
                title = "Garnet Root 99490",
                scrollBehavior = scrollBehavior,
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(
                    start = 16.dp,
                    end = 16.dp,
                    top = padding.calculateTopPadding() + 8.dp,
                    bottom = padding.calculateBottomPadding() + 16.dp,
                ),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = "CVE-2026-99490 Route 4 (credload) for garnet 5.10.246 only."
                    + " Independent package com.hawks.cve99490, own profile and module path.",
                style = MiuixTheme.textStyles.body2,
                color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
            )

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 8.dp),
                ) {
                    Text(
                        text = "Shizuku status",
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 16.sp,
                    )
                    SelectionContainer {
                        Text(
                            text = if (statusText.isEmpty()) "Checking..." else statusText,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 8.dp),
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            color = MiuixTheme.colorScheme.onSurface,
                        )
                    }
                }
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                if (managers.isEmpty()) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp),
                    ) {
                        Text(
                            text = "Root manager",
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 16.sp,
                        )
                        Text(
                            text = "No compatible manager detected yet. Install a"
                                + " KernelSU-family manager with android12-5.10 LKO.",
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 4.dp),
                            style = MiuixTheme.textStyles.body2,
                            color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                        )
                    }
                } else {
                    val safeIndex = managerIndex.coerceIn(0, managers.size - 1)
                    val selected = managers[safeIndex]
                    Column(modifier = Modifier.fillMaxWidth()) {
                        OverlaySpinnerPreference(
                            title = "Root manager",
                            items = dropdownItems(managers.map { it.label }),
                            selectedIndex = safeIndex,
                            summary = selected.displayName,
                            showValue = false,
                            onSelectedIndexChange = onManagerSelected,
                        )
                    }
                }
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                ArrowPreference(
                    title = "99490 settings",
                    summary = settingsSummary(params),
                    onClick = onOpenSettings,
                )
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        ActionButton(
                            text = "Check",
                            modifier = Modifier.weight(1f),
                            enabled = !busy,
                            onClick = { controller.startCheck() },
                        )
                        ActionButton(
                            text = "Root 99490 (Route 4)",
                            modifier = Modifier.weight(1f),
                            enabled = !busy,
                            primary = true,
                            onClick = onRoot,
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        ActionButton(
                            text = "Open manager",
                            modifier = Modifier.weight(1f),
                            enabled = !busy,
                            onClick = { controller.openSelectedManager() },
                        )
                        ActionButton(
                            text = "Grant Shizuku",
                            modifier = Modifier.weight(1f),
                            onClick = { controller.requestShizukuPermission() },
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        ActionButton(
                            text = "Copy log",
                            modifier = Modifier.weight(1f),
                            onClick = onCopyLog,
                        )
                        ActionButton(
                            text = "Clear log",
                            modifier = Modifier.weight(1f),
                            onClick = { controller.clearLog() },
                        )
                    }
                }
            }

            LogCard(logText = logText)
        }
    }
}

@Composable
private fun LogCard(logText: String) {
    val scrollState = rememberScrollState()
    LaunchedEffect(logText, scrollState.maxValue) {
        scrollState.scrollTo(scrollState.maxValue)
    }
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Text(
                text = "Log",
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp),
                fontWeight = FontWeight.SemiBold,
                fontSize = 16.sp,
            )
            SelectionContainer {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(280.dp)
                        .verticalScroll(scrollState)
                        .padding(start = 16.dp, end = 16.dp, bottom = 16.dp),
                ) {
                    Text(
                        text = if (logText.isEmpty()) "(log is empty)" else logText,
                        modifier = Modifier.fillMaxWidth(),
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        color = MiuixTheme.colorScheme.onSurface,
                    )
                }
            }
        }
    }
}

@Composable
private fun SettingsScreen(
    controller: MainController,
    onBack: () -> Unit,
    onPrimary: (MainController.RunParams) -> Unit,
) {
    val draft = remember { RunParamsDraft(controller.loadRunParams()) }
    val scrollBehavior = MiuixScrollBehavior(rememberTopAppBarState())
    Scaffold(
        modifier = Modifier.fillMaxSize(),
        topBar = {
            TopAppBar(
                title = "99490 settings",
                scrollBehavior = scrollBehavior,
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(
                            imageVector = MiuixIcons.Back,
                            contentDescription = "Back",
                        )
                    }
                },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(
                    start = 16.dp,
                    end = 16.dp,
                    top = padding.calculateTopPadding() + 8.dp,
                    bottom = padding.calculateBottomPadding() + 16.dp,
                ),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    TextField(
                        value = draft.maxPatch,
                        onValueChange = { draft.maxPatch = it },
                        label = "Max patch races (1..64, default 8)",
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 8.dp),
                        singleLine = true,
                    )
                    TextField(
                        value = draft.modargs,
                        onValueChange = { draft.modargs = it },
                        label = "Module args (default allow_shell=1)",
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 8.dp),
                        singleLine = true,
                    )
                    Text(
                        text = "Profile, symbol table, engine, manager libksud, proofs,"
                            + " logs and paths are 99490-only and never shared with 99491.",
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 12.dp),
                        style = MiuixTheme.textStyles.body2,
                        color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                ActionButton(
                    text = "Cancel",
                    modifier = Modifier.weight(1f),
                    onClick = onBack,
                )
                ActionButton(
                    text = "Save",
                    modifier = Modifier.weight(1f),
                    primary = true,
                    onClick = { onPrimary(buildRunParams(draft)) },
                )
            }
        }
    }
}

@Composable
private fun ActionButton(
    text: String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    primary: Boolean = false,
    onClick: () -> Unit,
) {
    if (primary) {
        TextButton(
            text = text,
            onClick = onClick,
            modifier = modifier,
            enabled = enabled,
            colors = ButtonDefaults.textButtonColorsPrimary(),
        )
    } else {
        TextButton(
            text = text,
            onClick = onClick,
            modifier = modifier,
            enabled = enabled,
        )
    }
}

private class RunParamsDraft(params: MainController.RunParams) {
    var maxPatch by mutableStateOf(params.maxPatch)
    var modargs by mutableStateOf(params.modargs)
}

private fun buildRunParams(draft: RunParamsDraft): MainController.RunParams {
    val p = MainController.RunParams()
    p.maxPatch = draft.maxPatch.trim().ifEmpty { "8" }
    p.modargs = draft.modargs.trim().ifEmpty { "allow_shell=1" }
    return p
}

private fun dropdownItems(labels: List<String>): List<DropdownItem> =
    labels.map { DropdownItem(icon = null, title = it) }

private fun settingsSummary(params: MainController.RunParams): String =
    "Max patch races: ${params.maxPatch} · modargs: ${params.modargs}"

private fun rootConfirmMessage(): String =
    "This runs the independent CVE-2026-99490 Route 4 (credload) flow on garnet" +
        " 5.10.246 only.\n\n" +
        "- Separate package com.hawks.cve99490, profile, engine, symbol table," +
        " module path, manager path and proofs.\n" +
        "- Memory only: root comes from the selected KernelSU manager LKO and" +
        " disappears after reboot.\n" +
        "- A missed reclaim can PANIC/REBOOT the device. There is NO automatic" +
        " retry.\n" +
        "- Requires: exact garnet release, Enforcing, uid 2000 shell domain," +
        " uptime >= 60 s, tracefs + /dev/uhid, and no kernelsu module loaded.\n" +
        "- The manager's libksud.so is used for module extraction and late-load" +
        " / root proof.\n\n" +
        "Tap Run once only after the Check preflight passes."
