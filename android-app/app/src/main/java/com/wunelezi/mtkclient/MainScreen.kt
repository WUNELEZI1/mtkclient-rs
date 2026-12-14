package com.wunelezi.mtkclient

import android.content.ClipData
import android.content.ClipboardManager
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import top.yukonga.miuix.kmp.basic.Button
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.IconButton
import top.yukonga.miuix.kmp.basic.LinearProgressIndicator
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.SmallTitle
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TextButton
import top.yukonga.miuix.kmp.basic.TextField
import top.yukonga.miuix.kmp.basic.TopAppBar
import top.yukonga.miuix.kmp.extra.SuperDialog
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.icons.useful.Cancel
import top.yukonga.miuix.kmp.icon.icons.useful.Confirm
import top.yukonga.miuix.kmp.icon.icons.useful.Copy
import top.yukonga.miuix.kmp.icon.icons.useful.Delete
import top.yukonga.miuix.kmp.icon.icons.useful.Info
import top.yukonga.miuix.kmp.icon.icons.useful.More
import top.yukonga.miuix.kmp.icon.icons.useful.Play
import top.yukonga.miuix.kmp.icon.icons.useful.Reboot
import top.yukonga.miuix.kmp.icon.icons.useful.Save
import top.yukonga.miuix.kmp.icon.icons.useful.Scan
import top.yukonga.miuix.kmp.icon.icons.useful.Update
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.theme.Colors
import top.yukonga.miuix.kmp.theme.lightColorScheme
import top.yukonga.miuix.kmp.utils.PressFeedbackType
import kotlinx.coroutines.launch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private enum class DialogId(val titleRes: Int) {
    READ(R.string.dialog_read_title),
    WRITE(R.string.dialog_write_title),
    ERASE(R.string.dialog_erase_title),
    UNLOCK(R.string.dialog_unlock_title),
    REBOOT(R.string.dialog_reboot_title),
}

/** Bottom-navigation destinations. */
private enum class Tab(val labelRes: Int, val icon: ImageVector) {
    HOME(R.string.tab_home, MiuixIcons.Useful.Scan),
    PERMISSION(R.string.tab_permission, MiuixIcons.Useful.Confirm),
}

@Composable
fun MainScreen(ctl: MtkController) {
    val state = ctl.state
    val context = LocalContext.current

    var dialog by remember { mutableStateOf<DialogId?>(null) }
    val dialogVisible = remember { mutableStateOf(false) }
    var showAbout by remember { mutableStateOf(false) }
    var tab by rememberSaveable { mutableStateOf(Tab.HOME) }
    // Hoisted so switching destinations does not reset the reading position.
    val homeScroll = rememberScrollState()
    val permissionScroll = rememberScrollState()

    var partName by rememberSaveable { mutableStateOf("boot_a") }
    var fileName by rememberSaveable { mutableStateOf("boot.img") }
    var custom by rememberSaveable { mutableStateOf("") }

    LaunchedEffect(dialog) { dialogVisible.value = dialog != null }

    LaunchedEffect(state.toast) {
        state.toast?.let {
            Toast.makeText(context, it, Toast.LENGTH_SHORT).show()
            ctl.consumeToast()
        }
    }

    val filePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            val name = ctl.importFile(uri)
            if (name != null) {
                fileName = name
                ctl.toast(context.getString(R.string.picked_file, name))
            }
        }
    }

    fun start(command: String) {
        dialog = null
        ctl.runCommand(command)
    }

    MiuixTheme(
        colors = mtkLightColors()
    ) {
        Column(Modifier.fillMaxSize()) {
        Box(Modifier.weight(1f)) {
        Scaffold(
            topBar = {
                TopAppBar(
                    title = if (tab == Tab.PERMISSION) {
                        stringResource(R.string.tab_permission)
                    } else {
                        stringResource(R.string.app_name)
                    },
                    actions = {
                        if (tab == Tab.HOME) {
                            IconButton(onClick = { ctl.refresh() }) {
                                Icon(
                                    imageVector = MiuixIcons.Useful.Update,
                                    contentDescription = stringResource(R.string.action_refresh_desc),
                                    modifier = Modifier.size(22.dp)
                                )
                            }
                        }
                        IconButton(onClick = { showAbout = true }) {
                            Icon(
                                imageVector = MiuixIcons.Useful.More,
                                contentDescription = stringResource(R.string.about_title),
                                modifier = Modifier.size(22.dp)
                            )
                        }
                    }
                )
            },
            containerColor = MiuixTheme.colorScheme.background,
            contentWindowInsets = WindowInsets(0, 0, 0, 0)
        ) { inner ->
            if (tab == Tab.PERMISSION) {
                PermissionPage(
                    ctl = ctl,
                    scroll = permissionScroll,
                    modifier = Modifier
                        .padding(inner)
                        .fillMaxSize()
                )
            } else {
                Column(
                    modifier = Modifier
                        .padding(inner)
                        .fillMaxSize()
                        .verticalScroll(homeScroll)
                        .imePadding()
                ) {
                    StatusCard(state)

                    SmallTitle(stringResource(R.string.section_actions))
                    ActionGrid(
                        enabled = !state.running && state.phase != Phase.SCANNING,
                        onAction = { id ->
                            when (id) {
                                ActionId.GPT -> ctl.runCommand("printgpt")
                                ActionId.FRP -> ctl.runCommand("frp")
                                ActionId.DUMP_PRELOADER -> ctl.runCommand("dumppreloader")
                                ActionId.READ -> dialog = DialogId.READ
                                ActionId.WRITE -> dialog = DialogId.WRITE
                                ActionId.ERASE -> dialog = DialogId.ERASE
                                ActionId.UNLOCK -> dialog = DialogId.UNLOCK
                                ActionId.REBOOT -> dialog = DialogId.REBOOT
                            }
                        }
                    )

                    SmallTitle(stringResource(R.string.section_custom))
                    CustomCommandCard(
                        value = custom,
                        onValueChange = { custom = it },
                        running = state.running,
                        onRun = { if (custom.isNotBlank()) ctl.runCommand(custom) },
                        onCancel = { ctl.cancel() }
                    )

                    SmallTitle(stringResource(R.string.section_log))
                    LogCard(ctl)

                    Spacer(Modifier.height(16.dp))
                    Text(
                        text = stringResource(R.string.work_dir, state.workDir),
                        fontSize = 10.sp,
                        color = MiuixTheme.colorScheme.onBackgroundVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.padding(horizontal = 6.dp)
                    )
                    Spacer(Modifier.height(20.dp))
                }
            }
        }
        }
        BottomBar(tab, onSelect = { tab = it })
        }

        SuperDialog(
            show = dialogVisible,
            title = dialog?.let { stringResource(it.titleRes) } ?: "",
            summary = if (dialog == DialogId.UNLOCK) {
                stringResource(R.string.dialog_unlock_summary)
            } else {
                null
            },
            onDismissRequest = { dialog = null }
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                when (dialog) {
                    DialogId.READ, DialogId.WRITE -> {
                        TextField(
                            value = partName,
                            onValueChange = { partName = it },
                            label = stringResource(R.string.field_partition),
                            useLabelAsPlaceholder = true,
                            singleLine = true
                        )
                        Spacer(Modifier.height(10.dp))
                        TextField(
                            value = fileName,
                            onValueChange = { fileName = it },
                            label = stringResource(R.string.field_file),
                            useLabelAsPlaceholder = true,
                            singleLine = true
                        )
                        if (dialog == DialogId.WRITE) {
                            Spacer(Modifier.height(8.dp))
                            TextButton(
                                text = stringResource(R.string.pick_file),
                                onClick = { filePicker.launch(arrayOf("*/*")) },
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                    }

                    DialogId.ERASE -> {
                        TextField(
                            value = partName,
                            onValueChange = { partName = it },
                            label = stringResource(R.string.field_partition),
                            useLabelAsPlaceholder = true,
                            singleLine = true
                        )
                    }

                    DialogId.UNLOCK -> {
                        Text(
                            text = stringResource(R.string.action_unlock_desc),
                            fontSize = 13.sp,
                            color = MiuixTheme.colorScheme.onSurfaceVariantSummary
                        )
                    }

                    DialogId.REBOOT -> {
                        RebootChoices { mode -> start("reboot $mode") }
                    }

                    null -> Unit
                }

                if (dialog != null && dialog != DialogId.REBOOT) {
                    Spacer(Modifier.height(16.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        TextButton(
                            text = stringResource(R.string.cancel),
                            onClick = { dialog = null },
                            modifier = Modifier.weight(1f)
                        )
                        Button(
                            onClick = {
                                when (dialog) {
                                    DialogId.READ -> start("r $partName $fileName")
                                    DialogId.WRITE -> start("w $partName $fileName")
                                    DialogId.ERASE -> start("e $partName")
                                    DialogId.UNLOCK -> start("unlock")
                                    else -> Unit
                                }
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(
                                text = stringResource(R.string.confirm),
                                color = MiuixTheme.colorScheme.onPrimary,
                                fontSize = 15.sp
                            )
                        }
                    }
                }
            }
        }

        if (showAbout) {
            val aboutVisible = remember { mutableStateOf(true) }
            SuperDialog(
                show = aboutVisible,
                title = stringResource(R.string.about_title),
                summary = stringResource(R.string.about_summary, state.rustVersion),
                onDismissRequest = { showAbout = false }
            ) {
                Column(Modifier.fillMaxWidth()) {
                    Text(
                        text = stringResource(R.string.about_body, state.workDir),
                        fontSize = 13.sp,
                        color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                        lineHeight = 19.sp
                    )
                    Spacer(Modifier.height(14.dp))
                    Button(
                        onClick = { showAbout = false },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = stringResource(R.string.close),
                            color = MiuixTheme.colorScheme.onPrimary,
                            fontSize = 15.sp
                        )
                    }
                }
            }
        }
    }
}

// --------------------------------------------------------------- navigation ---

@Composable
private fun BottomBar(current: Tab, onSelect: (Tab) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MiuixTheme.colorScheme.background)
            .navigationBarsPadding()
            .padding(horizontal = 12.dp, vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceEvenly,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Tab.values().forEach { tab ->
            val selected = tab == current
            Column(
                modifier = Modifier
                    .weight(1f)
                    .clip(CircleShape)
                    .clickable { onSelect(tab) }
                    .padding(vertical = 6.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Icon(
                    imageVector = tab.icon,
                    contentDescription = stringResource(tab.labelRes),
                    modifier = Modifier
                        .size(22.dp)
                        .alpha(if (selected) 1f else 0.55f)
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = stringResource(tab.labelRes),
                    fontSize = 11.sp,
                    color = if (selected) Color(0xFF3482FF) else MiuixTheme.colorScheme.onBackgroundVariant,
                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal
                )
            }
        }
    }
}

// -------------------------------------------------------------- permission ---

@Composable
private fun PermissionPage(
    ctl: MtkController,
    scroll: ScrollState,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var version by remember { mutableIntStateOf(0) }
    // Root probe / loopback handshake must never run on the main thread.
    var snapshot by remember { mutableStateOf<ActivationManager.State?>(null) }
    var busy by remember { mutableStateOf(false) }

    LaunchedEffect(version) {
        snapshot = withContext(Dispatchers.IO) { ActivationManager.snapshot(context) }
    }
    val access = snapshot

    Column(
        modifier = modifier
            .verticalScroll(scroll)
            .imePadding()
            .padding(bottom = 24.dp)
    ) {
        SmallTitle(stringResource(R.string.section_access_status))
        Card(modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp), cornerRadius = 22.dp) {
            Column(Modifier.padding(16.dp)) {
                if (access == null) {
                    LinearProgressIndicator(
                        progress = null,
                        modifier = Modifier.fillMaxWidth(),
                        height = 3.dp
                    )
                    Spacer(Modifier.height(12.dp))
                }
                AccessLine(
                    label = stringResource(R.string.access_channel),
                    value = when {
                        access == null -> "…"
                        access.rootAvailable -> stringResource(R.string.access_channel_root)
                        access.shellRunning -> stringResource(R.string.access_channel_shell)
                        else -> stringResource(R.string.access_channel_none)
                    },
                    ok = access?.activated == true
                )
                if (access?.activated == true) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = stringResource(R.string.access_uid, access.uid),
                        fontSize = 11.sp,
                        color = MiuixTheme.colorScheme.onBackgroundVariant
                    )
                }
                Spacer(Modifier.height(12.dp))
                TextButton(
                    text = stringResource(R.string.access_refresh),
                    onClick = { version++ },
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        SmallTitle(stringResource(R.string.access_root))
        Card(modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp), cornerRadius = 22.dp) {
            Column(Modifier.padding(16.dp)) {
                Text(
                    text = stringResource(
                        if (access?.rootAvailable == true) R.string.access_root_yes
                        else R.string.access_root_no
                    ),
                    fontSize = 12.sp,
                    lineHeight = 18.sp,
                    color = MiuixTheme.colorScheme.onSurfaceVariantSummary
                )
                Spacer(Modifier.height(10.dp))
                Button(
                    onClick = {
                        if (busy) return@Button
                        busy = true
                        scope.launch {
                            val ok = withContext(Dispatchers.IO) { ActivationManager.activateRoot() }
                            busy = false
                            ctl.toast(
                                context.getString(
                                    if (ok) R.string.access_root_done
                                    else R.string.access_root_failed
                                )
                            )
                            version++
                        }
                    },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(stringResource(R.string.access_root_activate))
                }
            }
        }

        SmallTitle(stringResource(R.string.access_shell))
        Card(modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp), cornerRadius = 22.dp) {
            Column(Modifier.padding(16.dp)) {
                Text(
                    text = stringResource(R.string.access_shell_hint),
                    fontSize = 12.sp,
                    lineHeight = 18.sp,
                    color = MiuixTheme.colorScheme.onSurfaceVariantSummary
                )
                Spacer(Modifier.height(10.dp))
                Text(
                    text = access?.command ?: "…",
                    fontSize = 10.sp,
                    lineHeight = 15.sp,
                    fontFamily = FontFamily.Monospace,
                    color = MiuixTheme.colorScheme.onSurface
                )
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(
                        text = stringResource(R.string.access_copy_cmd),
                        onClick = {
                            val command = access?.command
                            if (command.isNullOrBlank()) {
                                ctl.toast(context.getString(R.string.access_shell_missing_toast))
                                return@TextButton
                            }
                            val cm = context.getSystemService(ClipboardManager::class.java)
                            cm.setPrimaryClip(ClipData.newPlainText("mtk-activate", command))
                            ctl.toast(context.getString(R.string.access_copied))
                        },
                        modifier = Modifier.weight(1f)
                    )
                    TextButton(
                        text = stringResource(R.string.access_regen),
                        onClick = {
                            scope.launch {
                                withContext(Dispatchers.IO) { ActivationManager.regenerate(context) }
                                ctl.toast(context.getString(R.string.access_regenerated))
                                version++
                            }
                        },
                        modifier = Modifier.weight(1f)
                    )
                }
                Spacer(Modifier.height(4.dp))
                Text(
                    text = stringResource(
                        if (access?.shellRunning == true) R.string.access_shell_running
                        else R.string.access_shell_stopped
                    ),
                    fontSize = 11.sp,
                    color = if (access?.shellRunning == true) {
                        Color(0xFF16A34A)
                    } else {
                        MiuixTheme.colorScheme.onBackgroundVariant
                    }
                )
            }
        }

        SmallTitle(stringResource(R.string.section_permission_tip))
        Card(modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp), cornerRadius = 22.dp) {
            Text(
                text = stringResource(R.string.access_usb_hint),
                fontSize = 12.sp,
                lineHeight = 18.sp,
                color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                modifier = Modifier.padding(16.dp)
            )
        }
    }
}

@Composable
private fun AccessLine(label: String, value: String, ok: Boolean) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(if (ok) Color(0xFF2E9E5B) else Color(0xFFCB4343))
        )
        Spacer(Modifier.width(8.dp))
        Column {
            Text(
                text = label,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = value,
                fontSize = 11.sp,
                color = MiuixTheme.colorScheme.onSurfaceVariantSummary
            )
        }
    }
}

// ------------------------------------------------------------------ cards ---

@Composable
private fun StatusCard(state: UiState) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 12.dp),
        cornerRadius = 22.dp
    ) {
        Column(modifier = Modifier.padding(18.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                PlanetMark(54.dp)
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        text = if (state.deviceReady) {
                            state.deviceLabel
                        } else {
                            stringResource(R.string.device_none)
                        },
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(Modifier.height(3.dp))
                    Text(
                        text = state.statusText.ifEmpty {
                            stringResource(R.string.device_hint)
                        },
                        fontSize = 11.sp,
                        color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(Modifier.width(8.dp))
                PhaseChip(state.phase, state.countdown)
            }

            if (state.phase == Phase.SCANNING || state.running) {
                Spacer(Modifier.height(14.dp))
                LinearProgressIndicator(
                    progress = null,
                    modifier = Modifier.fillMaxWidth(),
                    height = 4.dp
                )
            }
        }
    }
}

@Composable
private fun PhaseChip(phase: Phase, countdown: Int) {
    val (label, color) = when (phase) {
        Phase.IDLE -> stringResource(R.string.phase_idle) to Color(0xFF8C93B0)
        Phase.SCANNING -> stringResource(R.string.phase_scanning) to Color(0xFFE09A00)
        Phase.RUNNING -> stringResource(R.string.phase_running) to Color(0xFF3482FF)
        Phase.FINISHED -> stringResource(R.string.phase_done) to Color(0xFF2E9E5B)
        Phase.NO_DEVICE -> stringResource(R.string.phase_no_device) to Color(0xFFCB4343)
        Phase.FAILED -> stringResource(R.string.phase_failed) to Color(0xFFCB4343)
    }
    val text = if (phase == Phase.SCANNING && countdown > 0) "$label ${countdown}s" else label
    Box(
        modifier = Modifier
            .clip(CircleShape)
            .background(color.copy(alpha = 0.14f))
            .padding(horizontal = 12.dp, vertical = 5.dp)
    ) {
        Text(text = text, fontSize = 11.sp, color = color, fontWeight = FontWeight.Medium)
    }
}

/** Small planet mark used in the header (mirrors the launcher icon). */
@Composable
private fun PlanetMark(size: Dp) {
    Canvas(modifier = Modifier.size(size)) {
        val center = Offset(this.size.width / 2f, this.size.height / 2f)
        val radius = this.size.minDimension * 0.30f

        drawCircle(
            brush = Brush.radialGradient(
                colors = listOf(Color(0x335B9BFF), Color(0x005B9BFF)),
                center = center,
                radius = radius * 2.1f
            ),
            radius = radius * 2.1f,
            center = center
        )
        drawCircle(
            brush = Brush.linearGradient(
                colors = listOf(Color(0xFF9BE0FF), Color(0xFF5B9BFF), Color(0xFF4B34D6)),
                start = Offset(center.x - radius, center.y - radius),
                end = Offset(center.x + radius, center.y + radius)
            ),
            radius = radius,
            center = center
        )
        rotate(degrees = -18f, pivot = center) {
            drawOval(
                color = Color(0xFFFFC861),
                topLeft = Offset(center.x - radius * 1.55f, center.y - radius * 0.5f),
                size = Size(radius * 3.1f, radius),
                style = Stroke(width = radius * 0.16f)
            )
        }
    }
}

// ------------------------------------------------------------------ tiles ---

private enum class ActionId {
    GPT, READ, WRITE, ERASE, UNLOCK, FRP, DUMP_PRELOADER, REBOOT
}

private data class ActionSpec(
    val id: ActionId,
    val titleRes: Int,
    val descRes: Int,
    val icon: ImageVector
)

private val ACTIONS = listOf(
    ActionSpec(ActionId.GPT, R.string.action_printgpt, R.string.action_printgpt_desc, MiuixIcons.Useful.Scan),
    ActionSpec(ActionId.READ, R.string.action_read, R.string.action_read_desc, MiuixIcons.Useful.Save),
    ActionSpec(ActionId.WRITE, R.string.action_write, R.string.action_write_desc, MiuixIcons.Useful.Update),
    ActionSpec(ActionId.ERASE, R.string.action_erase, R.string.action_erase_desc, MiuixIcons.Useful.Delete),
    ActionSpec(ActionId.UNLOCK, R.string.action_unlock, R.string.action_unlock_desc, MiuixIcons.Useful.Confirm),
    ActionSpec(ActionId.FRP, R.string.action_frp, R.string.action_frp_desc, MiuixIcons.Useful.Info),
    ActionSpec(ActionId.DUMP_PRELOADER, R.string.action_dumppreloader, R.string.action_dumppreloader_desc, MiuixIcons.Useful.Copy),
    ActionSpec(ActionId.REBOOT, R.string.action_reboot, R.string.action_reboot_desc, MiuixIcons.Useful.Reboot),
)

@Composable
private fun ActionGrid(enabled: Boolean, onAction: (ActionId) -> Unit) {
    Column(Modifier.padding(horizontal = 12.dp)) {
        ACTIONS.chunked(2).forEachIndexed { index, row ->
            if (index > 0) Spacer(Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                row.forEach { spec ->
                    ActionTile(
                        spec = spec,
                        enabled = enabled,
                        modifier = Modifier.weight(1f),
                        onClick = { onAction(spec.id) }
                    )
                }
                if (row.size == 1) Spacer(Modifier.weight(1f))
            }
        }
    }
}

@Composable
private fun ActionTile(
    spec: ActionSpec,
    enabled: Boolean,
    modifier: Modifier,
    onClick: () -> Unit
) {
    Card(
        modifier = modifier.alpha(if (enabled) 1f else 0.45f),
        cornerRadius = 18.dp,
        pressFeedbackType = PressFeedbackType.Sink,
        onClick = if (enabled) onClick else null
    ) {
        Column(Modifier.padding(horizontal = 14.dp, vertical = 14.dp)) {
            Icon(
                imageVector = spec.icon,
                contentDescription = null,
                modifier = Modifier.size(22.dp),
                tint = MiuixTheme.colorScheme.primary
            )
            Spacer(Modifier.height(9.dp))
            Text(
                text = stringResource(spec.titleRes),
                fontSize = 14.sp,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(3.dp))
            Text(
                text = stringResource(spec.descRes),
                fontSize = 11.sp,
                color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

// --------------------------------------------------------------- custom -----

@Composable
private fun CustomCommandCard(
    value: String,
    onValueChange: (String) -> Unit,
    running: Boolean,
    onRun: () -> Unit,
    onCancel: () -> Unit
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 12.dp),
        cornerRadius = 20.dp
    ) {
        Column(Modifier.padding(14.dp)) {
            TextField(
                value = value,
                onValueChange = onValueChange,
                label = stringResource(R.string.custom_hint),
                useLabelAsPlaceholder = true,
                singleLine = true,
                enabled = !running
            )
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Button(
                    onClick = { if (running) onCancel() else onRun() },
                    modifier = Modifier
                        .weight(1f)
                        .height(44.dp)
                ) {
                    Icon(
                        imageVector = if (running) MiuixIcons.Useful.Cancel else MiuixIcons.Useful.Play,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                        tint = MiuixTheme.colorScheme.onPrimary
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = stringResource(
                            if (running) R.string.action_stop else R.string.action_run
                        ),
                        color = MiuixTheme.colorScheme.onPrimary,
                        fontSize = 15.sp
                    )
                }
            }
        }
    }
}

// ------------------------------------------------------------------ logs ----

@Composable
private fun LogCard(ctl: MtkController) {
    val state = ctl.state
    val listState = rememberLazyListState()

    LaunchedEffect(state.logs.size) {
        if (state.logs.isNotEmpty()) {
            // Follow the tail only when the user is already near the bottom;
            // scrolling up to read an earlier error must not be yanked back.
            val lastVisible = listState.layoutInfo.visibleItemsInfo.lastOrNull()?.index ?: -1
            if (lastVisible >= state.logs.lastIndex - 2) {
                listState.scrollToItem(state.logs.lastIndex)
            }
        }
    }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 12.dp),
        cornerRadius = 20.dp
    ) {
        Column(Modifier.padding(vertical = 12.dp)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 10.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = stringResource(R.string.section_log),
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                    modifier = Modifier.weight(1f)
                )
                TextButton(
                    text = stringResource(R.string.action_copy),
                    onClick = { ctl.copyLogs() }
                )
                TextButton(
                    text = stringResource(R.string.action_save),
                    onClick = { ctl.saveLogs()?.let { ctl.toast(it) } }
                )
                TextButton(
                    text = stringResource(R.string.action_clear),
                    onClick = { ctl.clearLogs() }
                )
            }

            Spacer(Modifier.height(8.dp))

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 10.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(Color(0xFF1C1E26))
                    .padding(vertical = 12.dp)
            ) {
                if (state.logs.isEmpty()) {
                    Text(
                        text = stringResource(R.string.log_empty),
                        fontSize = 11.sp,
                        color = Color(0xFF9CA3AF),
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 14.dp)
                    )
                } else {
                    LazyColumn(
                        state = listState,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(232.dp)
                            .padding(horizontal = 12.dp)
                    ) {
                        items(state.logs) { line ->
                            Text(
                                text = "${tagOf(line.level)} ${line.text}",
                                fontSize = 10.5.sp,
                                lineHeight = 15.sp,
                                fontFamily = FontFamily.Monospace,
                                color = colorOf(line.level)
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun colorOf(level: Int): Color = when (level) {
    MtkController.LOG_ERROR -> Color(0xFFF87171)
    MtkController.LOG_WARN -> Color(0xFFFBBF24)
    MtkController.LOG_INFO -> Color(0xFFE5E7EB)
    else -> Color(0xFF9CA3AF)
}

private fun tagOf(level: Int): String = when (level) {
    MtkController.LOG_ERROR -> "E"
    MtkController.LOG_WARN -> "W"
    MtkController.LOG_INFO -> "I"
    MtkController.LOG_DEBUG -> "D"
    else -> "V"
}

// --------------------------------------------------------------- dialogs ----

@Composable
private fun RebootChoices(onPick: (String) -> Unit) {
    val options = listOf(
        "system" to stringResource(R.string.reboot_system),
        "fastboot" to stringResource(R.string.reboot_fastboot),
        "recovery" to stringResource(R.string.reboot_recovery)
    )
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        options.forEach { (mode, label) ->
            Button(
                onClick = { onPick(mode) },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(44.dp)
            ) {
                Text(
                    text = label,
                    color = MiuixTheme.colorScheme.onPrimary,
                    fontSize = 15.sp
                )
            }
        }
    }
}

/**
 * 深空配色：取自参考实现的视觉（#0B1020 底 / #161D31 卡片 / #2A3550 描边 /
 * #7AA2FF 主色 / #5AFFB4 成功 / #FFD246 警告），配合星球图标统一整体观感。
 */
@Composable
private fun mtkLightColors(): Colors = lightColorScheme(
    primary = Color(0xFF2563EB),
    onPrimary = Color.White,
    secondary = Color(0xFF16A34A),
    onSecondary = Color.White,
    background = Color(0xFFF5F7FA),
    onBackground = Color(0xFF14161E),
    onBackgroundVariant = Color(0xFF6B7280),
    surface = Color.White,
    onSurface = Color(0xFF14161E),
    surfaceVariant = Color(0xFFEEF0F4),
    outline = Color(0xFFDADCE0),
    dividerLine = Color(0xFFE5E7EB),
)
