import org.gradle.api.tasks.testing.Test
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.wunelezi.mtkclient"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.wunelezi.mtkclient"
        minSdk = 29  // Android 10
        targetSdk = 35
        versionCode = 6
        versionName = "0.4.2"

        ndk {
            // Must match the ABI produced by cargo/NDK.
            abiFilters += listOf("arm64-v8a")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        resources.excludes += setOf("/META-INF/{AL2.0,LGPL2.1}")
    }

    // The Rust `cdylib` is copied here by `cargo ndk` (see android-app/README.md).
    sourceSets["main"].jniLibs.srcDirs("src/main/jniLibs")

    testOptions {
        unitTests {
            isIncludeAndroidResources = true
        }
    }
}

// Robolectric/Compose smoke tests run on the JVM.  NativeBridge loads the
// host build of the same cdylib; set java.library.path before the test JVM
// starts so System.loadLibrary resolves it.
tasks.withType<Test>().configureEach {
    val hostLibDir = rootProject.file("../target/release").absolutePath
    systemProperty("java.library.path", hostLibDir)
    systemProperty("http.proxyHost", "127.0.0.1")
    systemProperty("http.proxyPort", "18080")
    systemProperty("https.proxyHost", "127.0.0.1")
    systemProperty("https.proxyPort", "18080")
    systemProperty("robolectric.logging.enabled", "true")
    // Optional offline cache (e.g. CI behind a rate-limited mirror):
    // ROBOLECTRIC_DEPS=/path/to/dir gradle :app:testDebugUnitTest
    providers.environmentVariable("ROBOLECTRIC_DEPS").orNull?.let { dir ->
        systemProperty("robolectric.offline", "true")
        systemProperty("robolectric.dependency.dir", dir)
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    // Compose 1.8.2 is the exact runtime MiuiX 0.4.9 was built against.
    implementation("androidx.compose.runtime:runtime:1.8.2")
    implementation("androidx.compose.foundation:foundation:1.8.2")
    implementation("androidx.compose.ui:ui:1.8.2")
    implementation("androidx.compose.ui:ui-graphics:1.8.2")
    implementation("top.yukonga.miuix.kmp:miuix-android:0.4.9")

    // Shizuku: shell (uid 2000) channel used to automate the OEM USB permission
    // dialog. `provider` is required by the api artifact at runtime.
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.14.1")
    testImplementation("androidx.test:core:1.6.1")
    testImplementation("androidx.test.ext:junit:1.2.1")
    testImplementation("androidx.compose.ui:ui-test-junit4:1.8.2")
    testImplementation("androidx.compose.ui:ui-test-manifest:1.8.2")
}
