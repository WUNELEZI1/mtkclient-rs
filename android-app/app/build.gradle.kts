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
        versionCode = 4
        versionName = "0.4.0"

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
}
