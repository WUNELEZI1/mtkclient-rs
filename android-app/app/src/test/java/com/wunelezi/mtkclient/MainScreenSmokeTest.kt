package com.wunelezi.mtkclient

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * JVM smoke test (Robolectric): composes the real MainActivity and drives the
 * bottom navigation. It proves the Miuix theme, strings and both destinations
 * inflate without crashing; it cannot exercise the built-in activation
 * channels (root / ADB helper) or USB.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "w411dp-h891dp-xhdpi")
class MainScreenSmokeTest {

    @get:Rule
    val compose = createAndroidComposeRule<MainActivity>()

    @Test
    fun homePageRendersQuickActions() {
        compose.onAllNodesWithText("MTK 工具箱")[0].assertIsDisplayed()
        compose.onNodeWithText("快捷操作").assertIsDisplayed()
        compose.onNodeWithContentDescription("权限").assertIsDisplayed()
    }

    @Test
    fun refreshActionsAreWiredWithoutCrashing() {
        compose.onNodeWithContentDescription("重新扫描 USB 设备并刷新状态").performClick()
        compose.onNodeWithText("快捷操作").assertIsDisplayed()

        compose.onNodeWithContentDescription("权限").performClick()
        compose.onNodeWithText("刷新状态").assertExists()
    }

    @Test
    fun bottomNavigationSwitchesToPermissionPage() {
        compose.onNodeWithContentDescription("权限").performClick()
        compose.onNodeWithText("激活状态").assertIsDisplayed()
        compose.onNodeWithText("Root 激活").assertExists()
        compose.onNodeWithText("ADB 激活（免 Root）").assertExists()
        compose.onNodeWithText("USB 授权").assertExists()

        compose.onNodeWithContentDescription("主页").performClick()
        compose.onNodeWithText("快捷操作").assertIsDisplayed()
    }

    @Test
    fun partitionsPageShowsEmptyStateAndPrintGptEntry() {
        compose.onNodeWithContentDescription("分区").performClick()
        compose.onNodeWithText("分区管理").assertIsDisplayed()
        compose.onNodeWithText("还没有分区列表").assertIsDisplayed()
        compose.onNodeWithText("读取分区表").assertExists()

        compose.onNodeWithContentDescription("主页").performClick()
        compose.onNodeWithText("快捷操作").assertIsDisplayed()
    }

    @Test
    fun aboutDialogCloseButtonDismissesDialog() {
        compose.onNodeWithContentDescription("关于").performClick()
        compose.onNodeWithText("工作目录").assertIsDisplayed()
        compose.onNodeWithText("关闭").performClick()
        compose.onNodeWithText("关闭").assertDoesNotExist()
    }
}
