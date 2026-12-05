import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val awgOfficial = providers.gradleProperty("awgSource").orNull == "official"

android {
    namespace = "org.vpnmux.app"
    compileSdk = 35
    ndkVersion = "27.2.12479018"

    defaultConfig {
        applicationId = "org.vpnmux.app"
        minSdk = 24
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        // Xray для Android публикуется только для arm64-v8a
        ndk { abiFilters += listOf("arm64-v8a") }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            // для установки «в обход магазина»; для публикации подставьте свой keystore
            signingConfig = signingConfigs.getByName("debug")
        }
    }
    compileOptions {
        isCoreLibraryDesugaringEnabled = true
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // hev-socks5-tunnel (TUN → SOCKS5) собирается из подмодуля через ndk-build
    externalNativeBuild { ndkBuild { path = file("src/main/jni/Android.mk") } }

    // Интерфейс — общий с десктопной версией: ../../ui/index.html попадает в assets
    sourceSets["main"].assets.srcDir("../../ui")

    packaging {
        jniLibs {
            // движки (libxray.so, libhysteria.so) запускаются как исполняемые файлы из nativeLibraryDir
            useLegacyPackaging = true
            keepDebugSymbols += listOf("**/libxray.so", "**/libhysteria.so")
        }
    }
}

kotlin {
    compilerOptions { jvmTarget.set(JvmTarget.JVM_17) }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.webkit:webkit:1.12.1")
    implementation("org.tomlj:tomlj:1.1.1")

    val awgAar = file("libs/awg-tunnel.aar")
    if (awgOfficial) {
        implementation("org.vpnmux:awg-tunnel:1")
    } else if (awgAar.exists()) {
        // официальный модуль tunnel (amnezia-vpn/amneziawg-android), собранный в AAR шагом CI «AmneziaWG»
        implementation(files(awgAar))
        implementation("androidx.annotation:annotation:1.9.1")
        implementation("androidx.collection:collection:1.4.5")
    } else {
        // запасной вариант для локальной сборки: готовая, но неподдерживаемая библиотека (3.x может не работать)
        // Готовая библиотека AmneziaWG. Её hevtunnel исключён: у нас собственная сборка hev-socks5-tunnel (иначе конфликт .so).
        implementation("com.zaneschepke:amneziawg-android:2.3.7") {
            exclude(group = "com.zaneschepke", module = "hevtunnel")
        }
    }

    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.5")
}
