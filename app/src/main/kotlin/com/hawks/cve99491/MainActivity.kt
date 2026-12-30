package com.hawks.cve99491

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
import androidx.compose.runtime.mutableStateListOf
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

// Legacy non-KSU/rootserver controls stay in source for future reuse but are
// hidden here and disabled in MainController.
private const val LEGACY_ROOT_TOOLS_ENABLED = false

private val CPU_PRESETS = listOf("0", "0-7", "4-7", "0-1", "2-3")
private val CPU_CUSTOM_INDEX = CPU_PRESETS.size

private val SPRAY_PRESETS = listOf("8192 / 600", "12288 / 900", "16384 / 1200")
private val SPRAY_CUSTOM_INDEX = SPRAY_PRESETS.size

private val DELAY_PRESETS = listOf("0", "5", "10", "20", "30", "50", "100")
private val DELAY_CUSTOM_INDEX = DELAY_PRESETS.size

private val AVC_MODES = listOf("newest", "allcand", "percan", "classic")

private val ROUNDS_PRESETS = listOf("1", "2", "3", "4")
private val ROUNDS_CUSTOM_INDEX = ROUNDS_PRESETS.size

private val TRIES_LABELS = listOf("Auto", "1", "2", "3", "4")
private val TRIES_VALUES = listOf("0", "1", "2", "3", "4")
private val TRIES_CUSTOM_INDEX = TRIES_LABELS.size

private val KSUD_MODES = listOf("finit_module", "late-load")
private val STAGE_LABELS = listOf("Off", "2", "3", "4")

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

            override fun onManagersChanged(options: List<MainController.ManagerOption>, selectedIndex: Int) {
                managers = options
                managerIndex = selectedIndex.coerceIn(0, maxOf(0, options.size - 1))
            }
        })
        setContent {
            MiuixTheme(colors = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                DitingRootApp(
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
                    onToast = { message ->
                        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
                    },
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
            cm.setPrimaryClip(ClipData.newPlainText("diting-root-log", controller.getLogText()))
            Toast.makeText(this, "Log copied", Toast.LENGTH_SHORT).show()
        }
    }
}

@Composable
private fun DitingRootApp(
    controller: MainController,
    logText: String,
    statusText: String,
    busy: Boolean,
    managers: List<MainController.ManagerOption>,
    managerIndex: Int,
    onManagerSelected: (Int) -> Unit,
    onCopyLog: () -> Unit,
    onToast: (String) -> Unit,
) {
    var showSettings by remember { mutableStateOf(false) }
    var runKsuForSettings by remember { mutableStateOf<Boolean?>(null) }
    var prefsRevision by remember { mutableStateOf(0) }
    var confirmKsu by remember { mutableStateOf<Boolean?>(null) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var showCommandDialog by remember { mutableStateOf(false) }
    var commandText by remember { mutableStateOf("/system/bin/id") }
    val savedParams = remember(prefsRevision) { controller.loadRunParams() }

    /*
     * Miuix OverlayDialog registers its state in the LocalDialogStates list
     * provided (and rendered) by the nearest Scaffold.  Without this root
     * Scaffold the dialog state goes into the unreferenced fallback list and
     * never becomes visible.
     */
    var lastConfirmKsu by remember { mutableStateOf(false) }
    if (confirmKsu != null) lastConfirmKsu = confirmKsu == true

    Scaffold(modifier = Modifier.fillMaxSize()) { _ ->
        Box(modifier = Modifier.fillMaxSize()) {
            if (showSettings) {
                SettingsScreen(
                    controller = controller,
                    title = if (runKsuForSettings == null) "Settings" else "Run params",
                    primaryLabel = if (runKsuForSettings == null) "Save" else "Run",
                    onBack = {
                        showSettings = false
                        runKsuForSettings = null
                    },
                    onPrimary = { params ->
                        val error = controller.saveRunParams(params)
                        if (error != null) {
                            errorMessage = error
                        } else {
                            prefsRevision += 1
                            val forKsu = runKsuForSettings
                            showSettings = false
                            runKsuForSettings = null
                            if (forKsu != null) {
                                confirmKsu = forKsu
                            } else {
                                onToast("Settings saved")
                            }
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
                    onOpenSettings = {
                        runKsuForSettings = null
                        showSettings = true
                    },
                    onOpenRunParams = { ksu ->
                        runKsuForSettings = ksu
                        showSettings = true
                    },
                    onManagerSelected = onManagerSelected,
                    onCopyLog = onCopyLog,
                    onOpenCommandDialog = {
                        commandText = "/system/bin/id"
                        showCommandDialog = true
                    },
                )
            }

            OverlayDialog(
                show = confirmKsu != null,
                title = if (lastConfirmKsu) "Root + KernelSU" else "Temporary root",
                onDismissRequest = { confirmKsu = null },
                content = {
                    val ksu = lastConfirmKsu
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Text(
                            text = rootConfirmMessage(ksu),
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(max = 340.dp)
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
                                "Cancel",
                                Modifier.weight(1f),
                                onClick = { confirmKsu = null },
                            )
                            ActionButton(
                                text = "Run once",
                                modifier = Modifier.weight(1f),
                                primary = true,
                                onClick = {
                                    confirmKsu = null
                                    controller.startRoot(ksu)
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

            OverlayDialog(
                show = LEGACY_ROOT_TOOLS_ENABLED && showCommandDialog,
                title = "Run command via rootserver",
                onDismissRequest = { showCommandDialog = false },
                content = {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Text(
                            text = "The command is executed by the in-process rootserver"
                                + " (euid/fsuid 0, shell domain). Single command,"
                                + " no shell pipeline.",
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(bottom = 12.dp),
                            style = MiuixTheme.textStyles.body2,
                            color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                        )
                        TextField(
                            value = commandText,
                            onValueChange = { commandText = it },
                            label = "/system/bin/id",
                            modifier = Modifier.fillMaxWidth(),
                            singleLine = true,
                        )
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 12.dp),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            ActionButton(
                                text = "Cancel",
                                modifier = Modifier.weight(1f),
                                onClick = { showCommandDialog = false },
                            )
                            ActionButton(
                                text = "Run",
                                modifier = Modifier.weight(1f),
                                enabled = !busy,
                                primary = true,
                                onClick = {
                                    val command = commandText
                                    showCommandDialog = false
                                    controller.submitRootCommand(command)
                                },
                            )
                        }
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
    onOpenRunParams: (Boolean) -> Unit,
    onManagerSelected: (Int) -> Unit,
    onCopyLog: () -> Unit,
    onOpenCommandDialog: () -> Unit,
) {
    val scrollBehavior = MiuixScrollBehavior(rememberTopAppBarState())
    Scaffold(
        modifier = Modifier.fillMaxSize(),
        topBar = {
            TopAppBar(
                title = "Diting/Garnet Root",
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
                text = "CVE-2026-99491 - memory-only root via Shizuku ADB shell (uid 2000)."
                    + " diting / garnet only.\n\n点击 Root + KernelSU 按钮后点击 RUN ONCE 即可。",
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
                                + " KernelSU-family manager.",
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
                    title = "Run params & settings",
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
                            text = "Root + KernelSU",
                            modifier = Modifier.weight(1f),
                            enabled = !busy,
                            primary = true,
                            onClick = { onOpenRunParams(true) },
                        )
                        if (LEGACY_ROOT_TOOLS_ENABLED) {
                            ActionButton(
                                text = "Root (non-KSU)",
                                modifier = Modifier.weight(1f),
                                enabled = !busy,
                                primary = true,
                                onClick = { onOpenRunParams(false) },
                            )
                        }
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
                        if (LEGACY_ROOT_TOOLS_ENABLED) {
                            ActionButton(
                                text = "Run root cmd",
                                modifier = Modifier.weight(1f),
                                enabled = !busy,
                                onClick = onOpenCommandDialog,
                            )
                        }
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
                        if (LEGACY_ROOT_TOOLS_ENABLED) {
                            ActionButton(
                                text = "Quit rootserver",
                                modifier = Modifier.weight(1f),
                                enabled = !busy,
                                onClick = { controller.startQuit() },
                            )
                        }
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
    title: String,
    primaryLabel: String,
    onBack: () -> Unit,
    onPrimary: (MainController.RunParams) -> Unit,
) {
    val draft = remember { RunParamsDraft(controller.loadRunParams()) }
    val scrollBehavior = MiuixScrollBehavior(rememberTopAppBarState())
    Scaffold(
        modifier = Modifier.fillMaxSize(),
        topBar = {
            TopAppBar(
                title = title,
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
                    OverlaySpinnerPreference(
                        title = "CPU spec",
                        items = dropdownItems(CPU_PRESETS + "Custom..."),
                        selectedIndex = draft.cpuIndex,
                        summary = "CPUs 0-7. Presets or a custom spec such as 0,2 or 0-7.",
                        showValue = true,
                        onSelectedIndexChange = { draft.cpuIndex = it },
                    )
                    if (draft.cpuIndex == CPU_CUSTOM_INDEX) {
                        TextField(
                            value = draft.cpuCustom,
                            onValueChange = { draft.cpuCustom = it },
                            label = "Custom CPU spec (e.g. 0,2 or 0-7)",
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 8.dp),
                            singleLine = true,
                        )
                    }
                }
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    OverlaySpinnerPreference(
                        title = "Spray / Spread",
                        items = dropdownItems(SPRAY_PRESETS + "Custom..."),
                        selectedIndex = draft.sprayIndex,
                        summary = "Spray count 1..65536, spread 1..60000 ms.",
                        showValue = true,
                        onSelectedIndexChange = { draft.sprayIndex = it },
                    )
                    if (draft.sprayIndex == SPRAY_CUSTOM_INDEX) {
                        TextField(
                            value = draft.sprayCustom,
                            onValueChange = { draft.sprayCustom = it },
                            label = "Custom spray / spread (e.g. 4096 / 300)",
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 8.dp),
                            singleLine = true,
                        )
                    }
                }
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    OverlaySpinnerPreference(
                        title = "Patch delay (ms)",
                        items = dropdownItems(DELAY_PRESETS + "Custom..."),
                        selectedIndex = draft.delayIndex,
                        summary = "Extra wait after spray drain (0..500);"
                            + " direct_uaf_write already waits briefly after the trigger.",
                        showValue = true,
                        onSelectedIndexChange = { draft.delayIndex = it },
                    )
                    if (draft.delayIndex == DELAY_CUSTOM_INDEX) {
                        TextField(
                            value = draft.delayCustom,
                            onValueChange = { draft.delayCustom = it },
                            label = "Custom delay ms (0..500)",
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 8.dp),
                            singleLine = true,
                        )
                    }
                }
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    OverlaySpinnerPreference(
                        title = "AVC mode",
                        items = dropdownItems(AVC_MODES),
                        selectedIndex = draft.avcModeIndex,
                        summary = "Standalone AVC mode.",
                        showValue = true,
                        onSelectedIndexChange = { draft.avcModeIndex = it },
                    )
                    OverlaySpinnerPreference(
                        title = "AVC rounds",
                        items = dropdownItems(ROUNDS_PRESETS + "Custom..."),
                        selectedIndex = draft.avcRoundsIndex,
                        summary = "Normal mode: fresh trigger each round, 1..16;"
                            + " hybrid schedule defines its own rounds.",
                        showValue = true,
                        onSelectedIndexChange = { draft.avcRoundsIndex = it },
                    )
                    if (draft.avcRoundsIndex == ROUNDS_CUSTOM_INDEX) {
                        TextField(
                            value = draft.avcRoundsCustom,
                            onValueChange = { draft.avcRoundsCustom = it },
                            label = "Custom AVC rounds (1..16)",
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 8.dp),
                            singleLine = true,
                        )
                    }
                    OverlaySpinnerPreference(
                        title = "AVC tries per candidate/stage",
                        items = dropdownItems(TRIES_LABELS + "Custom..."),
                        selectedIndex = draft.avcTriesIndex,
                        summary = "Auto: newest 4, percan 2, hybrid 1;"
                            + " 1..16 overrides both modes.",
                        showValue = true,
                        onSelectedIndexChange = { draft.avcTriesIndex = it },
                    )
                    if (draft.avcTriesIndex == TRIES_CUSTOM_INDEX) {
                        TextField(
                            value = draft.avcTriesCustom,
                            onValueChange = { draft.avcTriesCustom = it },
                            label = "Custom AVC tries (1..16)",
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 8.dp),
                            singleLine = true,
                        )
                    }
                }
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    OverlaySpinnerPreference(
                        title = "AVC hybrid schedule",
                        items = dropdownItems(STAGE_LABELS),
                        selectedIndex = draft.stagePos,
                        summary = "Advanced; keep Off for normal newest."
                            + " Rounds 1..16, delay 0..500, max 16 total rounds.",
                        showValue = true,
                        onSelectedIndexChange = { draft.stagePos = it },
                    )
                    val stageCount = if (draft.stagePos == 0) 0 else draft.stagePos + 1
                    for (hi in 0 until stageCount) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(bottom = 8.dp),
                        ) {
                            Text(
                                text = "Stage ${hi + 1}",
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 4.dp),
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 14.sp,
                            )
                            OverlaySpinnerPreference(
                                title = "Mode",
                                items = dropdownItems(AVC_MODES),
                                selectedIndex = draft.stageMode[hi],
                                summary = "AVC mode for stage ${hi + 1}.",
                                showValue = true,
                                onSelectedIndexChange = { draft.stageMode[hi] = it },
                            )
                            TextField(
                                value = draft.stageRounds[hi],
                                onValueChange = { draft.stageRounds[hi] = it },
                                label = "Rounds (1..16)",
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 16.dp, vertical = 4.dp),
                                singleLine = true,
                            )
                            TextField(
                                value = draft.stageDelay[hi],
                                onValueChange = { draft.stageDelay[hi] = it },
                                label = "Delay ms (0..500)",
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 16.dp, vertical = 4.dp),
                                singleLine = true,
                            )
                        }
                    }
                }
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    OverlaySpinnerPreference(
                        title = "ksud mode",
                        items = dropdownItems(KSUD_MODES),
                        selectedIndex = draft.ksudModeIndex,
                        summary = "KernelSU module load mode: finit_module or late-load.",
                        showValue = true,
                        onSelectedIndexChange = { draft.ksudModeIndex = it },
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
                    text = primaryLabel,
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
    var cpuIndex by mutableStateOf(
        CPU_PRESETS.indexOf(params.cpu).let { if (it >= 0) it else CPU_CUSTOM_INDEX },
    )
    var cpuCustom by mutableStateOf(
        if (CPU_PRESETS.contains(params.cpu)) "" else params.cpu,
    )

    private val initialSprayPair = "${params.spray} / ${params.spread}"
    var sprayIndex by mutableStateOf(
        SPRAY_PRESETS.indexOf(initialSprayPair).let { if (it >= 0) it else SPRAY_CUSTOM_INDEX },
    )
    var sprayCustom by mutableStateOf(
        if (SPRAY_PRESETS.contains(initialSprayPair)) "" else initialSprayPair,
    )

    var delayIndex by mutableStateOf(
        DELAY_PRESETS.indexOf(params.patchDelay).let { if (it >= 0) it else DELAY_CUSTOM_INDEX },
    )
    var delayCustom by mutableStateOf(
        if (DELAY_PRESETS.contains(params.patchDelay)) "" else params.patchDelay,
    )

    var avcModeIndex by mutableStateOf(
        AVC_MODES.indexOf(params.avcMode).let { if (it >= 0) it else 0 },
    )

    var avcRoundsIndex by mutableStateOf(
        ROUNDS_PRESETS.indexOf(params.avcRounds).let { if (it >= 0) it else ROUNDS_CUSTOM_INDEX },
    )
    var avcRoundsCustom by mutableStateOf(
        if (ROUNDS_PRESETS.contains(params.avcRounds)) "" else params.avcRounds,
    )

    var avcTriesIndex by mutableStateOf(
        TRIES_VALUES.indexOf(params.avcTries).let { if (it >= 0) it else TRIES_CUSTOM_INDEX },
    )
    var avcTriesCustom by mutableStateOf(
        if (TRIES_VALUES.contains(params.avcTries)) "" else params.avcTries,
    )

    var ksudModeIndex by mutableStateOf(
        KSUD_MODES.indexOf(params.ksudMode).let { if (it >= 0) it else 0 },
    )

    var stagePos by mutableStateOf(0)
    val stageMode = mutableStateListOf(0, 0, 0, 0)
    val stageRounds = mutableStateListOf("2", "2", "2", "2")
    val stageDelay = mutableStateListOf("30", "30", "30", "30")

    init {
        val savedSched = params.avcSched
        var savedStages = 0
        if (savedSched != null && savedSched.trim().isNotEmpty()) {
            val parts = splitDropTrailing(savedSched, ",")
            for (hi in 0 until minOf(parts.size, 4)) {
                val toks = splitDropTrailing(parts[hi], ":")
                val m = if (toks.isNotEmpty()) toks[0].trim() else "newest"
                val r = if (toks.size > 1) toks[1].trim() else "2"
                val d = if (toks.size > 2) toks[2].trim() else "30"
                val mi = AVC_MODES.indexOf(m).let { if (it >= 0) it else 0 }
                stageMode[hi] = mi
                stageRounds[hi] = if (r.isEmpty()) "2" else r
                stageDelay[hi] = if (d.isEmpty()) "30" else d
                savedStages = hi + 1
            }
        }
        if (savedStages in 2..4) stagePos = savedStages - 1
    }
}

private fun buildRunParams(draft: RunParamsDraft): MainController.RunParams {
    val p = MainController.RunParams()
    p.cpu = if (draft.cpuIndex == CPU_CUSTOM_INDEX) {
        draft.cpuCustom.trim().ifEmpty { "0-7" }
    } else {
        CPU_PRESETS[draft.cpuIndex.coerceIn(0, CPU_PRESETS.lastIndex)]
    }

    if (draft.sprayIndex == SPRAY_CUSTOM_INDEX) {
        val parts = splitPreserve(draft.sprayCustom.trim(), "/")
        if (parts.size == 2) {
            p.spray = parts[0].trim()
            p.spread = parts[1].trim()
        } else {
            p.spray = "16384"
            p.spread = "1200"
        }
    } else {
        val parts = splitPreserve(
            SPRAY_PRESETS[draft.sprayIndex.coerceIn(0, SPRAY_PRESETS.lastIndex)],
            "/",
        )
        p.spray = parts[0].trim()
        p.spread = parts[1].trim()
    }

    p.patchDelay = if (draft.delayIndex == DELAY_CUSTOM_INDEX) {
        draft.delayCustom.trim().ifEmpty { "30" }
    } else {
        DELAY_PRESETS[draft.delayIndex.coerceIn(0, DELAY_PRESETS.lastIndex)]
    }
    p.avcMode = AVC_MODES[draft.avcModeIndex.coerceIn(0, AVC_MODES.lastIndex)]

    val stageCount = if (draft.stagePos == 0) 0 else draft.stagePos + 1
    val schedule = StringBuilder()
    if (stageCount > 0) {
        for (hi in 0 until stageCount) {
            val hm = AVC_MODES[draft.stageMode[hi].coerceIn(0, AVC_MODES.lastIndex)]
            val hr = draft.stageRounds[hi].trim().ifEmpty { "2" }
            val hd = draft.stageDelay[hi].trim().ifEmpty { "30" }
            if (schedule.isNotEmpty()) schedule.append(',')
            schedule.append(hm).append(':').append(hr).append(':').append(hd)
        }
    }
    p.avcSched = schedule.toString()

    p.avcRounds = if (draft.avcRoundsIndex == ROUNDS_CUSTOM_INDEX) {
        draft.avcRoundsCustom.trim().ifEmpty { "4" }
    } else {
        ROUNDS_PRESETS[draft.avcRoundsIndex.coerceIn(0, ROUNDS_PRESETS.lastIndex)]
    }
    p.avcTries = if (draft.avcTriesIndex == TRIES_CUSTOM_INDEX) {
        draft.avcTriesCustom.trim().ifEmpty { "0" }
    } else {
        TRIES_VALUES[draft.avcTriesIndex.coerceIn(0, TRIES_VALUES.lastIndex)]
    }
    p.ksudMode = KSUD_MODES[draft.ksudModeIndex.coerceIn(0, KSUD_MODES.lastIndex)]
    return p
}

private fun dropdownItems(labels: List<String>): List<DropdownItem> =
    labels.map { DropdownItem(icon = null, title = it) }

private fun splitPreserve(value: String, separator: String): List<String> {
    val parts = ArrayList<String>()
    var start = 0
    while (true) {
        val index = value.indexOf(separator, start)
        if (index < 0) {
            parts.add(value.substring(start))
            return parts
        }
        parts.add(value.substring(start, index))
        start = index + separator.length
    }
}

private fun splitDropTrailing(value: String, separator: String): List<String> {
    val parts = splitPreserve(value, separator).toMutableList()
    while (parts.size > 1 && parts.last().isEmpty()) parts.removeAt(parts.size - 1)
    return parts
}

private fun settingsSummary(params: MainController.RunParams): String {
    val tries = if (params.avcTries == "0") "Auto" else params.avcTries
    val schedule = if (params.avcSched.isNullOrBlank()) "Off" else params.avcSched
    return "CPU: ${params.cpu} · Spray/Spread: ${params.spray} / ${params.spread}\n" +
        "Patch delay: ${params.patchDelay} ms\n" +
        "AVC: ${params.avcMode} · rounds: ${params.avcRounds} · tries: $tries" +
        " · hybrid: $schedule\n" +
        "ksud: ${params.ksudMode}"
}

private fun rootConfirmMessage(ksu: Boolean): String =
    "This runs a kernel use-after-free exploit (CVE-2026-99491) on diting / garnet.\n\n" +
        "- Memory only: no boot/system/vendor writes, gone after reboot.\n" +
        "- A reclaim miss can PANIC/REBOOT the device.\n" +
        "- There is NO automatic retry. If a run ends cleanly with SELinux still" +
        " Enforcing on the same boot, a manual retry on that boot is allowed." +
        " If SELinux is not Enforcing or the device rebooted/panicked, reboot" +
        " and wait >= 60 s before trying again.\n" +
        "- Requires: diting or garnet, Enforcing, uptime >= 60 s, Shizuku started over ADB.\n\n" +
        (if (ksu) {
            "Variant: full chain + KernelSU late-load (su -c id proof)."
        } else {
            "Variant: in-process euid 0 rootserver + rootcmd."
        }) +
        "\n\nRun once now?"
