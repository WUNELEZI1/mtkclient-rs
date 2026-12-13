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
 * inflate without crashing; it cannot exercise Shizuku, root or USB.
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
        compose.onNodeWithText("Shell 权限激活").assertIsDisplayed()
        compose.onAllNodesWithText("Shizuku")[0].assertIsDisplayed()
        compose.onNodeWithText("Root").assertIsDisplayed()
        compose.onNodeWithText("USB 授权").assertIsDisplayed()

        compose.onNodeWithContentDescription("主页").performClick()
        compose.onNodeWithText("快捷操作").assertIsDisplayed()
    }
}
