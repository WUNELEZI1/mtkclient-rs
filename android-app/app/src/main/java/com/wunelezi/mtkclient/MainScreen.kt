package com.wunelezi.mtkclient

import android.content.ClipData
import android.content.ClipboardManager
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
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
import androidx.compose.ui.draw.shadow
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
import java.util.Locale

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
    PARTITIONS(R.string.tab_partitions, MiuixIcons.Useful.Save),
    PERMISSION(R.string.tab_permission, MiuixIcons.Useful.Confirm),
}

@Composable
fun MainScreen(ctl: MtkController) {
    val state = ctl.state
    val context = LocalContext.current

    var dialog by remember { mutableStateOf<DialogId?>(null) }
    val dialogVisible = remember { mutableStateOf(false) }
    val aboutVisible = remember { mutableStateOf(false) }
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
        Column(
            Modifier
                .fillMaxSize()
                .background(
                    Brush.verticalGradient(
                        listOf(
                            Color(0xFFE7F0FF),
                            Color(0xFFF4F7FC),
                            Color(0xFFF6F8FC)
                        )
                    )
                )
        ) {
        Box(Modifier.weight(1f)) {
        Scaffold(
            topBar = {
                MtkTopBar(
                    tab = tab,
                    onRefresh = { ctl.refresh() },
                    onAbout = { aboutVisible.value = true }
                )
            },
            containerColor = Color.Transparent,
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
            } else if (tab == Tab.PARTITIONS) {
                PartitionsPage(
                    state = state,
                    modifier = Modifier
                        .padding(inner)
                        .fillMaxSize(),
                    onReadGpt = { ctl.runCommand("printgpt") },
                    onRead = { name ->
                        partName = name
                        fileName = "$name.img"
                        dialog = DialogId.READ
                    },
                    onWrite = { name ->
                        partName = name
                        fileName = "$name.img"
                        dialog = DialogId.WRITE
                    }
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

                    SectionHeader(stringResource(R.string.section_actions))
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

                    SectionHeader(stringResource(R.string.section_custom))
                    CustomCommandCard(
                        value = custom,
                        onValueChange = { custom = it },
                        running = state.running,
                        onRun = { if (custom.isNotBlank()) ctl.runCommand(custom) },
                        onCancel = { ctl.cancel() }
                    )

                    SectionHeader(stringResource(R.string.section_log))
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

        SuperDialog(
            show = aboutVisible,
            title = stringResource(R.string.about_title),
            summary = stringResource(R.string.about_summary, state.rustVersion),
            onDismissRequest = { aboutVisible.value = false }
        ) {
            Column(Modifier.fillMaxWidth()) {
                Text(
                    text = stringResource(R.string.about_body),
                    fontSize = 13.sp,
                    color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                    lineHeight = 19.sp
                )
                Spacer(Modifier.height(12.dp))
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(Color(0xFFF2F6FC))
                        .padding(horizontal = 12.dp, vertical = 10.dp)
                ) {
                    Text(
                        text = stringResource(R.string.about_work_dir),
                        fontSize = 10.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = Color(0xFF8794A8)
                    )
                    Spacer(Modifier.height(3.dp))
                    Text(
                        text = state.workDir,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = Color(0xFF334155),
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(Modifier.height(16.dp))
                Button(
                    onClick = { aboutVisible.value = false },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(44.dp)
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

// --------------------------------------------------------------- navigation ---

@Composable
private fun MtkTopBar(tab: Tab, onRefresh: () -> Unit, onAbout: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .statusBarsPadding()
            .padding(start = 20.dp, end = 14.dp, top = 12.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                text = when (tab) {
                    Tab.HOME -> stringResource(R.string.app_name)
                    Tab.PARTITIONS -> stringResource(R.string.tab_partitions_title)
                    Tab.PERMISSION -> stringResource(R.string.tab_permission)
                },
                fontSize = 25.sp,
                fontWeight = FontWeight.ExtraBold,
                color = Color(0xFF0B1526),
                letterSpacing = (-0.3).sp
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = when (tab) {
                    Tab.HOME -> stringResource(R.string.brand_subtitle)
                    Tab.PARTITIONS -> stringResource(R.string.tab_partitions_sub)
                    Tab.PERMISSION -> stringResource(R.string.tab_permission_sub)
                },
                fontSize = 12.sp,
                color = Color(0xFF6B7A90)
            )
        }
        if (tab == Tab.HOME) {
            TopBarCircleButton(
                icon = MiuixIcons.Useful.Update,
                description = stringResource(R.string.action_refresh_desc),
                tint = MiuixTheme.colorScheme.primary,
                onClick = onRefresh
            )
            Spacer(Modifier.width(10.dp))
        }
        TopBarCircleButton(
            icon = MiuixIcons.Useful.More,
            description = stringResource(R.string.about_title),
            tint = Color(0xFF334155),
            onClick = onAbout
        )
    }
}

@Composable
private fun TopBarCircleButton(
    icon: ImageVector,
    description: String,
    tint: Color,
    onClick: () -> Unit
) {
    Box(
        modifier = Modifier
            .size(40.dp)
            .clip(CircleShape)
            .background(Color.White.copy(alpha = 0.86f))
            .border(1.dp, Color(0xFFE3EBF7), CircleShape)
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Icon(
            imageVector = icon,
            contentDescription = description,
            modifier = Modifier.size(20.dp),
            tint = tint
        )
    }
}

@Composable
private fun BottomBar(current: Tab, onSelect: (Tab) -> Unit) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .background(Color.Transparent)
            .navigationBarsPadding()
            .padding(horizontal = 16.dp, vertical = 8.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .shadow(12.dp, RoundedCornerShape(26.dp), clip = false)
                .clip(RoundedCornerShape(26.dp))
                .background(Color.White.copy(alpha = 0.96f))
                .border(1.dp, Color(0xFFE6EDF8), RoundedCornerShape(26.dp))
                .padding(6.dp),
            horizontalArrangement = Arrangement.spacedBy(4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Tab.values().forEach { tab ->
                val selected = tab == current
                Row(
                    modifier = Modifier
                        .weight(1f)
                        .height(46.dp)
                        .clip(RoundedCornerShape(20.dp))
                        .background(
                            if (selected) {
                                Brush.horizontalGradient(
                                    listOf(Color(0xFF3B82F6), Color(0xFF4F46E5))
                                )
                            } else {
                                Brush.horizontalGradient(listOf(Color.Transparent, Color.Transparent))
                            }
                        )
                        .clickable { onSelect(tab) },
                    horizontalArrangement = Arrangement.Center,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = tab.icon,
                        contentDescription = stringResource(tab.labelRes),
                        modifier = Modifier.size(19.dp),
                        tint = if (selected) Color.White else Color(0xFF7B8AA0)
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = stringResource(tab.labelRes),
                        fontSize = 12.5.sp,
                        color = if (selected) Color.White else Color(0xFF7B8AA0),
                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium
                    )
                }
            }
        }
    }
}

// -------------------------------------------------------------- partitions ---

@Composable
private fun PartitionsPage(
    state: UiState,
    modifier: Modifier = Modifier,
    onReadGpt: () -> Unit,
    onRead: (String) -> Unit,
    onWrite: (String) -> Unit
) {
    var query by rememberSaveable { mutableStateOf("") }
    val busy = state.running || state.phase == Phase.SCANNING
    val q = query.trim()
    val filtered = if (q.isEmpty()) {
        state.partitions.toList()
    } else {
        state.partitions.filter { it.name.contains(q, ignoreCase = true) }
    }

    Column(modifier = modifier.padding(horizontal = 16.dp)) {
        Card(
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, Color(0xFFE7EEF9), RoundedCornerShape(24.dp)),
            cornerRadius = 24.dp
        ) {
            if (state.partitions.isEmpty()) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(20.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Box(
                        modifier = Modifier
                            .size(64.dp)
                            .clip(RoundedCornerShape(22.dp))
                            .background(Color(0xFFEFF5FF)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = MiuixIcons.Useful.Save,
                            contentDescription = null,
                            modifier = Modifier.size(30.dp),
                            tint = Color(0xFF3B6CFF)
                        )
                    }
                    Spacer(Modifier.height(14.dp))
                    Text(
                        text = stringResource(R.string.partitions_empty_title),
                        fontSize = 17.sp,
                        fontWeight = FontWeight.Bold,
                        color = Color(0xFF0B1526)
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = stringResource(R.string.partitions_empty_hint),
                        fontSize = 12.sp,
                        color = Color(0xFF6B7A90),
                        lineHeight = 18.sp
                    )
                    Spacer(Modifier.height(16.dp))
                    GradientActionButton(
                        text = stringResource(R.string.partitions_read_gpt),
                        enabled = !busy,
                        onClick = onReadGpt,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            } else {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        modifier = Modifier
                            .size(44.dp)
                            .clip(RoundedCornerShape(15.dp))
                            .background(Color(0xFFEFF5FF)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = MiuixIcons.Useful.Save,
                            contentDescription = null,
                            modifier = Modifier.size(22.dp),
                            tint = Color(0xFF3B6CFF)
                        )
                    }
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = stringResource(R.string.partitions_count, state.partitions.size),
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold,
                            color = Color(0xFF0B1526)
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = "GPT · 合计 ${formatPartitionSize(state.partitions.sumOf { it.size })}",
                            fontSize = 11.sp,
                            color = Color(0xFF7B8AA0)
                        )
                    }
                    Box(
                        modifier = Modifier
                            .clip(CircleShape)
                            .background(Color(0xFFE8F7EF))
                            .padding(horizontal = 10.dp, vertical = 5.dp)
                    ) {
                        Text(
                            text = "已解析",
                            fontSize = 10.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = Color(0xFF0E9F6E)
                        )
                    }
                }
            }
        }

        if (state.partitions.isNotEmpty()) {
            Spacer(Modifier.height(12.dp))
            TextField(
                value = query,
                onValueChange = { query = it },
                label = stringResource(R.string.partitions_search_hint),
                useLabelAsPlaceholder = true,
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(10.dp))
            if (filtered.isEmpty()) {
                Text(
                    text = stringResource(R.string.partitions_no_match),
                    fontSize = 13.sp,
                    color = Color(0xFF7B8AA0),
                    modifier = Modifier.padding(horizontal = 4.dp, vertical = 18.dp)
                )
            } else {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f),
                    contentPadding = PaddingValues(bottom = 20.dp),
                    verticalArrangement = Arrangement.spacedBy(9.dp)
                ) {
                    items(filtered, key = { it.index }) { part ->
                        PartitionRow(
                            part = part,
                            enabled = !busy,
                            onRead = { onRead(part.name) },
                            onWrite = { onWrite(part.name) }
                        )
                    }
                }
            }
        } else {
            Spacer(Modifier.height(14.dp))
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, Color(0xFFE7EEF9), RoundedCornerShape(20.dp)),
                cornerRadius = 20.dp
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = MiuixIcons.Useful.Info,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                        tint = Color(0xFF3B6CFF)
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = stringResource(R.string.partitions_tip),
                        fontSize = 11.5.sp,
                        color = Color(0xFF6B7A90),
                        lineHeight = 17.sp
                    )
                }
            }
        }
    }
}

@Composable
private fun PartitionRow(
    part: PartitionInfo,
    enabled: Boolean,
    onRead: () -> Unit,
    onWrite: () -> Unit
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, Color(0xFFE8EFF9), RoundedCornerShape(18.dp)),
        cornerRadius = 18.dp
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 12.dp, end = 10.dp, top = 10.dp, bottom = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(38.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(Color(0xFFF0F5FF)),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "%02d".format(Locale.US, part.index),
                    fontSize = 10.5.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                    color = Color(0xFF3B6CFF)
                )
            }
            Spacer(Modifier.width(11.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    text = part.name,
                    fontSize = 14.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = Color(0xFF0B1526),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.height(3.dp))
                Text(
                    text = stringResource(
                        R.string.partitions_detail,
                        part.start.toString(16).uppercase().padStart(16, '0'),
                        formatPartitionSize(part.size)
                    ),
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    color = Color(0xFF8794A8),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(Modifier.width(6.dp))
            MiniAction(
                label = stringResource(R.string.partitions_read),
                tint = Color(0xFF0E9F6E),
                enabled = enabled,
                onClick = onRead
            )
            Spacer(Modifier.width(6.dp))
            MiniAction(
                label = stringResource(R.string.partitions_write),
                tint = Color(0xFF4F46E5),
                enabled = enabled,
                onClick = onWrite
            )
        }
    }
}

@Composable
private fun MiniAction(
    label: String,
    tint: Color,
    enabled: Boolean,
    onClick: () -> Unit
) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(10.dp))
            .background(tint.copy(alpha = 0.10f))
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 7.dp)
            .alpha(if (enabled) 1f else 0.4f)
    ) {
        Text(
            text = label,
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold,
            color = tint
        )
    }
}

@Composable
private fun GradientActionButton(
    text: String,
    enabled: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Box(
        modifier = modifier
            .height(46.dp)
            .clip(RoundedCornerShape(16.dp))
            .background(
                Brush.horizontalGradient(
                    listOf(Color(0xFF3B82F6), Color(0xFF4F46E5))
                )
            )
            .clickable(enabled = enabled, onClick = onClick)
            .alpha(if (enabled) 1f else 0.45f),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            fontSize = 14.sp,
            fontWeight = FontWeight.SemiBold,
            color = Color.White
        )
    }
}

private fun formatPartitionSize(bytes: Long): String {
    val kb = 1024.0
    val mb = kb * 1024
    val gb = mb * 1024
    return when {
        bytes >= 1024L * 1024L * 1024L -> String.format(Locale.US, "%.2f GB", bytes / gb)
        bytes >= 1024L * 1024L -> String.format(Locale.US, "%.2f MB", bytes / mb)
        bytes >= 1024L -> String.format(Locale.US, "%.2f KB", bytes / kb)
        else -> "$bytes B"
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
        SectionHeader(stringResource(R.string.section_access_status))
        Card(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
                .border(1.dp, Color(0xFFE8EFF9), RoundedCornerShape(24.dp)),
            cornerRadius = 24.dp
        ) {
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

        SectionHeader(stringResource(R.string.access_root))
        Card(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
                .border(1.dp, Color(0xFFE8EFF9), RoundedCornerShape(24.dp)),
            cornerRadius = 24.dp
        ) {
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

        SectionHeader(stringResource(R.string.access_shell))
        Card(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
                .border(1.dp, Color(0xFFE8EFF9), RoundedCornerShape(24.dp)),
            cornerRadius = 24.dp
        ) {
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

        SectionHeader(stringResource(R.string.section_permission_tip))
        Card(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
                .border(1.dp, Color(0xFFE8EFF9), RoundedCornerShape(24.dp)),
            cornerRadius = 24.dp
        ) {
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
    val ready = state.deviceReady
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 16.dp, end = 16.dp, top = 4.dp)
            .shadow(16.dp, RoundedCornerShape(28.dp), clip = false)
            .clip(RoundedCornerShape(28.dp))
            .background(
                Brush.linearGradient(
                    if (ready) {
                        listOf(Color(0xFF2F6BFF), Color(0xFF4F46E5), Color(0xFF6D5DF6))
                    } else {
                        listOf(Color(0xFF5A8DF5), Color(0xFF6D7BF2))
                    }
                )
            )
    ) {
        // Soft decorative circles, kept subtle so text stays readable.
        Box(
            modifier = Modifier
                .size(200.dp)
                .align(Alignment.TopEnd)
                .offset(x = 74.dp, y = -84.dp)
                .clip(CircleShape)
                .background(Color.White.copy(alpha = 0.09f))
        )
        Box(
            modifier = Modifier
                .size(110.dp)
                .align(Alignment.TopEnd)
                .offset(x = 42.dp, y = -42.dp)
                .clip(CircleShape)
                .background(Color.White.copy(alpha = 0.07f))
        )
        Column(Modifier.padding(18.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(48.dp)
                        .clip(RoundedCornerShape(16.dp))
                        .background(Color.White.copy(alpha = 0.18f))
                        .border(1.dp, Color.White.copy(alpha = 0.22f), RoundedCornerShape(16.dp)),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "MTK",
                        color = Color.White,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.ExtraBold,
                        letterSpacing = 1.2.sp
                    )
                }
                Spacer(Modifier.width(13.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        text = stringResource(
                            if (ready) R.string.device_connected else R.string.device_waiting
                        ),
                        fontSize = 10.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = Color.White.copy(alpha = 0.78f),
                        letterSpacing = 1.4.sp
                    )
                    Spacer(Modifier.height(3.dp))
                    Text(
                        text = if (ready) {
                            state.deviceLabel
                        } else {
                            stringResource(R.string.device_none)
                        },
                        fontSize = 18.sp,
                        fontWeight = FontWeight.ExtraBold,
                        color = Color.White,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(Modifier.width(8.dp))
                HeroPhaseChip(state.phase, state.countdown)
            }

            Spacer(Modifier.height(12.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (state.deviceMode.isNotBlank()) {
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .background(Color.White.copy(alpha = 0.22f))
                            .padding(horizontal = 8.dp, vertical = 4.dp)
                    ) {
                        Text(
                            text = state.deviceMode,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Bold,
                            color = Color.White
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                }
                Text(
                    text = state.statusText.ifEmpty {
                        stringResource(R.string.device_hint)
                    },
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp,
                    color = Color.White.copy(alpha = 0.86f),
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
            }

            Spacer(Modifier.height(14.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(Color.White.copy(alpha = 0.13f))
                    .padding(horizontal = 13.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                HeroMetric(
                    label = "当前任务",
                    value = state.currentCommand.ifBlank { "—" },
                    modifier = Modifier.weight(1.25f)
                )
                Box(
                    Modifier
                        .width(1.dp)
                        .height(28.dp)
                        .background(Color.White.copy(alpha = 0.18f))
                )
                Spacer(Modifier.width(13.dp))
                HeroMetric(
                    label = "内核版本",
                    value = state.rustVersion.ifBlank { "—" },
                    modifier = Modifier.weight(0.75f)
                )
            }

            if (state.phase == Phase.SCANNING || state.running) {
                Spacer(Modifier.height(13.dp))
                PulsingBar()
            }
        }
    }
}

@Composable
private fun HeroMetric(label: String, value: String, modifier: Modifier = Modifier) {
    Column(modifier = modifier) {
        Text(
            text = label,
            fontSize = 9.5.sp,
            fontWeight = FontWeight.Medium,
            color = Color.White.copy(alpha = 0.65f),
            letterSpacing = 0.5.sp
        )
        Spacer(Modifier.height(2.dp))
        Text(
            text = value,
            fontSize = 11.5.sp,
            fontWeight = FontWeight.SemiBold,
            color = Color.White,
            fontFamily = FontFamily.Monospace,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun HeroPhaseChip(phase: Phase, countdown: Int) {
    val label = when (phase) {
        Phase.IDLE -> stringResource(R.string.phase_idle)
        Phase.SCANNING -> stringResource(R.string.phase_scanning)
        Phase.RUNNING -> stringResource(R.string.phase_running)
        Phase.FINISHED -> stringResource(R.string.phase_done)
        Phase.NO_DEVICE -> stringResource(R.string.phase_no_device)
        Phase.FAILED -> stringResource(R.string.phase_failed)
    }
    val dot = when (phase) {
        Phase.IDLE -> Color(0xFFCBD5E1)
        Phase.SCANNING -> Color(0xFFFBBF24)
        Phase.RUNNING -> Color(0xFF93C5FD)
        Phase.FINISHED -> Color(0xFF4ADE80)
        Phase.NO_DEVICE, Phase.FAILED -> Color(0xFFFCA5A5)
    }
    val text = if (phase == Phase.SCANNING && countdown > 0) "$label ${countdown}s" else label
    Row(
        modifier = Modifier
            .clip(CircleShape)
            .background(Color.White.copy(alpha = 0.2f))
            .padding(horizontal = 10.dp, vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(Modifier.size(6.dp).clip(CircleShape).background(dot))
        Spacer(Modifier.width(6.dp))
        Text(
            text = text,
            fontSize = 10.5.sp,
            color = Color.White,
            fontWeight = FontWeight.Medium
        )
    }
}

@Composable
private fun PulsingBar() {
    val transition = rememberInfiniteTransition(label = "scan")
    val alpha by transition.animateFloat(
        initialValue = 0.25f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(850), RepeatMode.Reverse),
        label = "scan-alpha"
    )
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(3.dp)
            .clip(CircleShape)
            .background(Color.White.copy(alpha = 0.22f))
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth(0.45f)
                .height(3.dp)
                .alpha(alpha)
                .background(Color.White)
        )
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
    val icon: ImageVector,
    val accent: Color,
    val accentEnd: Color = accent,
    val primary: Boolean = false
)

private val ACTIONS = listOf(
    ActionSpec(ActionId.GPT, R.string.action_printgpt, R.string.action_printgpt_desc, MiuixIcons.Useful.Scan, Color(0xFF3B82F6), Color(0xFF2563EB), primary = true),
    ActionSpec(ActionId.WRITE, R.string.action_write, R.string.action_write_desc, MiuixIcons.Useful.Update, Color(0xFF6366F1), Color(0xFF4338CA), primary = true),
    ActionSpec(ActionId.READ, R.string.action_read, R.string.action_read_desc, MiuixIcons.Useful.Save, Color(0xFF10B981)),
    ActionSpec(ActionId.ERASE, R.string.action_erase, R.string.action_erase_desc, MiuixIcons.Useful.Delete, Color(0xFFEF4444)),
    ActionSpec(ActionId.UNLOCK, R.string.action_unlock, R.string.action_unlock_desc, MiuixIcons.Useful.Confirm, Color(0xFFF59E0B)),
    ActionSpec(ActionId.FRP, R.string.action_frp, R.string.action_frp_desc, MiuixIcons.Useful.Info, Color(0xFF14B8A6)),
    ActionSpec(ActionId.DUMP_PRELOADER, R.string.action_dumppreloader, R.string.action_dumppreloader_desc, MiuixIcons.Useful.Copy, Color(0xFF8B5CF6)),
    ActionSpec(ActionId.REBOOT, R.string.action_reboot, R.string.action_reboot_desc, MiuixIcons.Useful.Reboot, Color(0xFFF97316)),
)

@Composable
private fun ActionGrid(enabled: Boolean, onAction: (ActionId) -> Unit) {
    Column(Modifier.padding(horizontal = 16.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            ACTIONS.filter { it.primary }.forEach { spec ->
                PrimaryActionTile(
                    spec = spec,
                    enabled = enabled,
                    modifier = Modifier.weight(1f),
                    onClick = { onAction(spec.id) }
                )
            }
        }
        Spacer(Modifier.height(10.dp))
        ACTIONS.filterNot { it.primary }.chunked(2).forEachIndexed { index, row ->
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
private fun PrimaryActionTile(
    spec: ActionSpec,
    enabled: Boolean,
    modifier: Modifier,
    onClick: () -> Unit
) {
    Box(
        modifier = modifier
            .shadow(10.dp, RoundedCornerShape(22.dp), clip = false)
            .clip(RoundedCornerShape(22.dp))
            .background(Brush.linearGradient(listOf(spec.accent, spec.accentEnd)))
            .clickable(enabled = enabled, onClick = onClick)
            .alpha(if (enabled) 1f else 0.45f)
    ) {
        Box(
            modifier = Modifier
                .size(96.dp)
                .align(Alignment.TopEnd)
                .offset(x = 34.dp, y = -34.dp)
                .clip(CircleShape)
                .background(Color.White.copy(alpha = 0.10f))
        )
        Column(Modifier.padding(15.dp)) {
            Box(
                modifier = Modifier
                    .size(38.dp)
                    .clip(RoundedCornerShape(13.dp))
                    .background(Color.White.copy(alpha = 0.20f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = spec.icon,
                    contentDescription = null,
                    modifier = Modifier.size(20.dp),
                    tint = Color.White
                )
            }
            Spacer(Modifier.height(12.dp))
            Text(
                text = stringResource(spec.titleRes),
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold,
                color = Color.White,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(3.dp))
            Text(
                text = stringResource(spec.descRes),
                fontSize = 10.5.sp,
                lineHeight = 14.5.sp,
                color = Color.White.copy(alpha = 0.82f),
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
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
        modifier = modifier
            .border(1.dp, Color(0xFFE8EFF9), RoundedCornerShape(20.dp))
            .alpha(if (enabled) 1f else 0.4f),
        cornerRadius = 20.dp,
        pressFeedbackType = PressFeedbackType.Sink,
        onClick = if (enabled) onClick else null
    ) {
        Column(Modifier.padding(13.dp)) {
            Box(
                modifier = Modifier
                    .size(38.dp)
                    .clip(RoundedCornerShape(13.dp))
                    .background(spec.accent.copy(alpha = 0.12f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = spec.icon,
                    contentDescription = null,
                    modifier = Modifier.size(19.dp),
                    tint = spec.accent
                )
            }
            Spacer(Modifier.height(10.dp))
            Text(
                text = stringResource(spec.titleRes),
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold,
                color = Color(0xFF0B1526),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(3.dp))
            Text(
                text = stringResource(spec.descRes),
                fontSize = 11.sp,
                lineHeight = 15.sp,
                color = Color(0xFF7B8AA0),
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun SectionHeader(title: String, trailing: String? = null) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 18.dp, end = 16.dp, top = 22.dp, bottom = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            Modifier
                .width(4.dp)
                .height(16.dp)
                .clip(RoundedCornerShape(2.dp))
                .background(
                    Brush.verticalGradient(listOf(Color(0xFF3B82F6), Color(0xFF6366F1)))
                )
        )
        Spacer(Modifier.width(8.dp))
        Text(
            text = title,
            fontSize = 14.5.sp,
            fontWeight = FontWeight.Bold,
            color = Color(0xFF0B1526),
            modifier = Modifier.weight(1f)
        )
        if (trailing != null) {
            Text(
                text = trailing,
                fontSize = 11.sp,
                color = Color(0xFF8794A8)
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
            .padding(horizontal = 16.dp)
            .border(1.dp, Color(0xFFE8EFF9), RoundedCornerShape(22.dp)),
        cornerRadius = 22.dp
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
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(46.dp)
                    .clip(RoundedCornerShape(16.dp))
                    .background(
                        if (running) {
                            Brush.horizontalGradient(listOf(Color(0xFFFEF2F2), Color(0xFFFEE2E2)))
                        } else {
                            Brush.horizontalGradient(listOf(Color(0xFF3B82F6), Color(0xFF4F46E5)))
                        }
                    )
                    .border(
                        1.dp,
                        if (running) Color(0xFFFECACA) else Color.Transparent,
                        RoundedCornerShape(16.dp)
                    )
                    .clickable { if (running) onCancel() else onRun() },
                contentAlignment = Alignment.Center
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = if (running) MiuixIcons.Useful.Cancel else MiuixIcons.Useful.Play,
                        contentDescription = null,
                        modifier = Modifier.size(17.dp),
                        tint = if (running) Color(0xFFDC2626) else Color.White
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = stringResource(
                            if (running) R.string.action_stop else R.string.action_run
                        ),
                        color = if (running) Color(0xFFDC2626) else Color.White,
                        fontSize = 14.5.sp,
                        fontWeight = FontWeight.SemiBold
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

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp)
            .shadow(12.dp, RoundedCornerShape(24.dp), clip = false)
            .clip(RoundedCornerShape(24.dp))
            .background(Color(0xFF0F172A))
            .padding(13.dp)
    ) {
        Column {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                    listOf(
                        Color(0xFFEF4444),
                        Color(0xFFF59E0B),
                        Color(0xFF22C55E)
                    ).forEach { dot ->
                        Box(
                            Modifier
                                .size(7.dp)
                                .clip(CircleShape)
                                .background(dot)
                        )
                    }
                }
                Spacer(Modifier.width(8.dp))
                Text(
                    text = "CONSOLE",
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 1.sp,
                    color = Color(0xFFE2E8F0),
                    modifier = Modifier.weight(1f)
                )
                LogAction(stringResource(R.string.action_copy)) { ctl.copyLogs() }
                Spacer(Modifier.width(6.dp))
                LogAction(stringResource(R.string.action_save)) {
                    ctl.saveLogs()?.let { ctl.toast(it) }
                }
                Spacer(Modifier.width(6.dp))
                LogAction(stringResource(R.string.action_clear)) { ctl.clearLogs() }
            }

            Spacer(Modifier.height(10.dp))

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(Color(0xFF0B1220))
                    .padding(vertical = 11.dp)
            ) {
                if (state.logs.isEmpty()) {
                    Text(
                        text = stringResource(R.string.log_empty),
                        fontSize = 11.sp,
                        color = Color(0xFF64748B),
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 14.dp)
                    )
                } else {
                    LazyColumn(
                        state = listState,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(218.dp)
                            .padding(horizontal = 12.dp)
                    ) {
                        items(state.logs) { line ->
                            Text(
                                text = "${tagOf(line.level)} ${line.text}",
                                fontSize = 10.5.sp,
                                lineHeight = 15.5.sp,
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
private fun LogAction(label: String, onClick: () -> Unit) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .background(Color.White.copy(alpha = 0.08f))
            .clickable(onClick = onClick)
            .padding(horizontal = 8.dp, vertical = 5.dp)
    ) {
        Text(
            text = label,
            fontSize = 10.sp,
            fontWeight = FontWeight.Medium,
            color = Color(0xFFCBD5E1)
        )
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

private data class RebootOption(
    val mode: String,
    val label: String,
    val icon: ImageVector,
    val accent: Color
)

@Composable
private fun RebootChoices(onPick: (String) -> Unit) {
    val options = listOf(
        RebootOption("system", stringResource(R.string.reboot_system), MiuixIcons.Useful.Reboot, Color(0xFF3B82F6)),
        RebootOption("fastboot", stringResource(R.string.reboot_fastboot), MiuixIcons.Useful.Play, Color(0xFF4F46E5)),
        RebootOption("fastbootd", stringResource(R.string.reboot_fastbootd), MiuixIcons.Useful.Update, Color(0xFF7C3AED)),
        RebootOption("recovery", stringResource(R.string.reboot_recovery), MiuixIcons.Useful.Confirm, Color(0xFF10B981)),
        RebootOption("poweroff", stringResource(R.string.reboot_poweroff), MiuixIcons.Useful.Cancel, Color(0xFFEF4444))
    )
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        options.forEach { option ->
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, Color(0xFFE8EFF9), RoundedCornerShape(16.dp)),
                cornerRadius = 16.dp,
                pressFeedbackType = PressFeedbackType.Sink,
                onClick = { onPick(option.mode) }
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        modifier = Modifier
                            .size(36.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(option.accent.copy(alpha = 0.12f)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = option.icon,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                            tint = option.accent
                        )
                    }
                    Spacer(Modifier.width(12.dp))
                    Text(
                        text = option.label,
                        fontSize = 14.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = Color(0xFF0B1526),
                        modifier = Modifier.weight(1f)
                    )
                    Text(
                        text = "›",
                        fontSize = 20.sp,
                        color = Color(0xFFB6C2D3)
                    )
                }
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
    primary = Color(0xFF2F6BFF),
    onPrimary = Color.White,
    secondary = Color(0xFF10B981),
    onSecondary = Color.White,
    background = Color(0xFFF5F7FC),
    onBackground = Color(0xFF0B1526),
    onBackgroundVariant = Color(0xFF6B7A90),
    surface = Color.White,
    onSurface = Color(0xFF0B1526),
    surfaceVariant = Color(0xFFEEF3FB),
    outline = Color(0xFFE2E8F3),
    dividerLine = Color(0xFFE8EEF7),
)
