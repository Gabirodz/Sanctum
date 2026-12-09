#!/bin/bash

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

# `flutter create` rewrites repository metadata and may upgrade pubspec.lock.
# Preserve both so release builds use the dependency set committed by the app.
FLUTTER_STATE_DIR="$(mktemp -d)"
for state_file in .metadata pubspec.lock; do
    if [ -f "$state_file" ]; then
        cp "$state_file" "$FLUTTER_STATE_DIR/$state_file"
    fi
done

restore_flutter_state() {
    for state_file in .metadata pubspec.lock; do
        if [ -f "$FLUTTER_STATE_DIR/$state_file" ]; then
            cp "$FLUTTER_STATE_DIR/$state_file" "$state_file"
        else
            rm -f "$state_file"
        fi
    done
}

cleanup_flutter_state() {
    restore_flutter_state
    rm -rf "$FLUTTER_STATE_DIR"
}

trap cleanup_flutter_state EXIT

fail() {
    echo "ERROR: $*" >&2
    exit 1
}

require_file() {
    [ -f "$1" ] || fail "Required file not found: $1"
}

sha256_file() {
    if command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    elif command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        fail "Neither shasum nor sha256sum is available to compute SHA-256 checksums"
    fi
}

# Set environment variables for build. The Homebrew paths are used on the macOS
# release machine; elsewhere (Windows/Linux) the existing environment is kept and
# Flutter resolves the JDK and Android SDK from its own configuration.
MACOS_JAVA_HOME="/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home"
MACOS_ANDROID_HOME="/opt/homebrew/share/android-commandlinetools"
if [ -d "$MACOS_JAVA_HOME" ]; then
    export JAVA_HOME="$MACOS_JAVA_HOME"
    export PATH="$JAVA_HOME/bin:$PATH"
fi
if [ -d "$MACOS_ANDROID_HOME" ]; then
    export ANDROID_HOME="$MACOS_ANDROID_HOME"
fi

echo "Environment configured:"
echo "JAVA_HOME: ${JAVA_HOME:-<unset; resolved by Flutter>}"
echo "ANDROID_HOME: ${ANDROID_HOME:-<unset; resolved by Flutter>}"

# ANDROID_DEBUG_SIGNING=true builds an isolated local-dev release-mode APK
# signed with a dedicated local keystore (config/local-dev-keystore.jks +
# config/local-dev-key.properties) AND an isolated applicationIdSuffix ".dev".
# It NEVER falls back to ~/.android/debug.keystore under the production
# applicationId (S30). Such artifacts must never be distributed.
ANDROID_DEBUG_SIGNING="${ANDROID_DEBUG_SIGNING:-false}"
SKIP_AAB="${SKIP_AAB:-false}"

require_file "pubspec.yaml"
require_file "tool/build_android_release.dart"
if [ "$ANDROID_DEBUG_SIGNING" = true ]; then
    LOCAL_DEV_KEYSTORE="config/local-dev-keystore.jks"
    LOCAL_DEV_KEY_PROPERTIES="config/local-dev-key.properties"
    if [ ! -f "$LOCAL_DEV_KEYSTORE" ] || [ ! -f "$LOCAL_DEV_KEY_PROPERTIES" ]; then
        cat >&2 << 'EOF'
ERROR: ANDROID_DEBUG_SIGNING=true requires a dedicated local dev keystore instead of ~/.android/debug.keystore (S30).
Signing a release APK with the machine's shared ~/.android/debug.keystore under the production applicationId would allow anyone holding that debug keystore to sign an update that installs over the app and inherits its private data directory.

To build an isolated local dev APK (signed with your own dev key and installed under applicationIdSuffix ".dev"):
  1. Generate a dedicated local dev keystore:
     keytool -genkeypair -v -keystore config/local-dev-keystore.jks \
       -storetype PKCS12 -keyalg RSA -keysize 2048 -validity 3650 -alias localdev
  2. Create config/local-dev-key.properties with:
     storePassword=<your-store-password>
     keyPassword=<your-key-password>
     keyAlias=localdev
     storeFile=local-dev-keystore.jks
EOF
        exit 1
    fi
    echo "WARNING: ANDROID_DEBUG_SIGNING=true: signing isolated .dev APK with $LOCAL_DEV_KEYSTORE."
    echo "WARNING: The APK uses applicationIdSuffix=.dev and is for local device testing only. Do not upload or distribute it."
else
    require_file "config/upload-keystore.jks"
    require_file "config/key.properties"
fi

VERSION=$(awk '/^version:/ {print $2; exit}' pubspec.yaml | tr -d '\r')
[[ "$VERSION" == *+* ]] || fail "pubspec version must include a build number"
if [ "$ANDROID_DEBUG_SIGNING" = true ]; then
    FINAL_APK="release/Sanctum_v${VERSION}_Android_localdev.apk"
    FINAL_AAB=""
else
    FINAL_APK="release/Sanctum_v${VERSION}_Android.apk"
    if [ "$SKIP_AAB" = true ]; then
        FINAL_AAB=""
    else
        FINAL_AAB="release/Sanctum_v${VERSION}_Android.aab"
        [[ ! -e "$FINAL_AAB" ]] || fail "Release artifact already exists: $FINAL_AAB"
    fi
fi
[[ ! -e "$FINAL_APK" ]] || fail "Release artifact already exists: $FINAL_APK"

echo "Cleaning previous Flutter build output..."
flutter clean

echo "Generating Android platform files..."
flutter create --platforms=android --org com.gabirodz .
restore_flutter_state

echo "Restoring committed Flutter dependencies..."
flutter pub get --offline

echo "Generating App Icons..."
if [ -d "ios/Runner/Assets.xcassets/AppIcon.appiconset" ]; then
    flutter pub run flutter_launcher_icons
else
    # The iOS asset catalog is not tracked in Git, so checkouts without a
    # generated iOS project (e.g. Windows) generate the Android icons only.
    ANDROID_ICON_CONFIG="$FLUTTER_STATE_DIR/flutter_launcher_icons_android.yaml"
    {
        echo "flutter_launcher_icons:"
        grep -E '^  [A-Za-z_]+:[[:space:]]*[^[:space:]#]' flutter_launcher_icons.yaml | grep -vE '^  ios:' || true
        echo "  ios: false"
    } > "$ANDROID_ICON_CONFIG"
    echo "iOS asset catalog not found; generating Android launcher icons only"
    flutter pub run flutter_launcher_icons -f "$ANDROID_ICON_CONFIG"
fi

echo "=== Configuring Release Signing ==="
CONFIG_KEYSTORE="config/upload-keystore.jks"
CONFIG_KEY_PROPERTIES="config/key.properties"
LOCAL_DEV_KEYSTORE="config/local-dev-keystore.jks"
LOCAL_DEV_KEY_PROPERTIES="config/local-dev-key.properties"
KEYSTORE_PATH="android/app/upload-keystore.jks"
LOCAL_DEV_KEYSTORE_PATH="android/app/local-dev-keystore.jks"
KEY_PROPERTIES="android/key.properties"

mkdir -p android/app
if [ "$ANDROID_DEBUG_SIGNING" = true ]; then
    # S30: Use dedicated local dev keystore + isolated applicationIdSuffix ".dev".
    # Never fall back to ~/.android/debug.keystore.
    rm -f "$KEYSTORE_PATH" "$KEY_PROPERTIES"
    cp "$LOCAL_DEV_KEYSTORE" "$LOCAL_DEV_KEYSTORE_PATH"
    cp "$LOCAL_DEV_KEY_PROPERTIES" "$KEY_PROPERTIES"
    echo "Local dev signing: copied dedicated local dev keystore and key.properties to android/"
else
    # Copy production release keystore and key.properties to android directory
    rm -f "$LOCAL_DEV_KEYSTORE_PATH"
    echo "Copying signing files to android directory..."
    cp "$CONFIG_KEYSTORE" "$KEYSTORE_PATH"
    cp "$CONFIG_KEY_PROPERTIES" "$KEY_PROPERTIES"
    echo "Signing files copied to android directory"
fi

# Configure build.gradle.kts for release signing (Kotlin DSL - new Flutter format)
BUILD_GRADLE_KTS="android/app/build.gradle.kts"
BUILD_GRADLE="android/app/build.gradle"

if [ -f "$BUILD_GRADLE_KTS" ]; then
    echo "Configuring signing for build.gradle.kts (Kotlin DSL)..."

    # Check if the current signing template already exists
    if ! grep -q "build_android.sh signing template v5" "$BUILD_GRADLE_KTS"; then
        echo "Adding signing configuration to build.gradle.kts..."

        # Newer Flutter templates (Kotlin 2.2+) set the JVM target with
        # `kotlin { compilerOptions { ... } }`; the legacy `kotlinOptions` DSL is a
        # compile error there. Follow whichever form `flutter create` generated.
        USE_KOTLIN_COMPILER_OPTIONS=false
        if grep -q "compilerOptions" "$BUILD_GRADLE_KTS"; then
            USE_KOTLIN_COMPILER_OPTIONS=true
        fi

        # Create a new build.gradle.kts with proper signing config
        cat > "$BUILD_GRADLE_KTS" << 'GRADLE_KTS_CONTENT'
import java.util.Properties
import java.io.FileInputStream
import org.gradle.api.GradleException

plugins {
    id("com.android.application")
    id("kotlin-android")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

val keystoreProperties = Properties()
val keystorePropertiesFile = rootProject.file("key.properties")
if (keystorePropertiesFile.exists()) {
    keystoreProperties.load(FileInputStream(keystorePropertiesFile))
}
val isLocalDevBuild =
    (project.findProperty("nativeTavernLocalDevBuild") as String?) == "true"

android {
    namespace = "com.gabirodz.sanctum"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = JavaVersion.VERSION_17.toString()
    }

    defaultConfig {
        applicationId = "com.gabirodz.sanctum"
        minSdk = flutter.minSdkVersion
        targetSdk = flutter.targetSdkVersion
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    signingConfigs {
        create("release") {
            keyAlias = keystoreProperties["keyAlias"] as String?
            keyPassword = keystoreProperties["keyPassword"] as String?
            storeFile = keystoreProperties["storeFile"]?.let { file(it) }
            storePassword = keystoreProperties["storePassword"] as String?
        }
    }

    buildTypes {
        release {
            // build_android.sh signing template v5 (S30):
            // Never fall back to ~/.android/debug.keystore for release builds.
            // Local dev builds use a dedicated local keystore AND ".dev"
            // applicationIdSuffix so they cannot install over production.
            if (isLocalDevBuild) {
                applicationIdSuffix = ".dev"
            }
            if (!keystorePropertiesFile.exists()) {
                throw GradleException(
                    "Missing android/key.properties. Release builds must never fall back to ~/.android/debug.keystore (S30)."
                )
            }
            signingConfig = signingConfigs.getByName("release")
        }
    }
}

flutter {
    source = "../.."
}

// Flutter 3.50+ re-generates GeneratedPluginRegistrant.java during
// `flutter build apk/appbundle --release` with dev_dependency plugins such as
// integration_test even though Gradle omits them from releaseImplementation.
// Strip dev-only plugin blocks immediately before release Java compilation.
tasks.matching { it.name == "compileReleaseJavaWithJavac" }.configureEach {
    doFirst {
        val metadataFile = rootProject.file("../.flutter-plugins-dependencies")
        val registrantFile = file("src/main/java/io/flutter/plugins/GeneratedPluginRegistrant.java")
        if (!metadataFile.exists() || !registrantFile.exists()) return@doFirst
        val parsed = groovy.json.JsonSlurper().parse(metadataFile) as? Map<*, *> ?: return@doFirst
        val plugins = parsed["plugins"] as? Map<*, *> ?: return@doFirst
        val android = plugins["android"] as? List<*> ?: return@doFirst
        val devPlugins = android.mapNotNull { entry ->
            val map = entry as? Map<*, *> ?: return@mapNotNull null
            if (map["dev_dependency"] == true) map["name"] as? String else null
        }.toSet()
        if (devPlugins.isEmpty()) return@doFirst
        val lines = registrantFile.readLines()
        val output = mutableListOf<String>()
        var i = 0
        while (i < lines.size) {
            if (lines[i].trim() != "try {") {
                output.add(lines[i])
                i++
                continue
            }
            var end = i
            var depth = 0
            do {
                val line = lines[end]
                depth += line.count { it == '{' } - line.count { it == '}' }
                end++
            } while (end < lines.size && depth > 0)
            val block = lines.subList(i, end)
            val isDev = devPlugins.any { name -> block.any { it.contains("plugin $name,") } }
            if (!isDev) output.addAll(block)
            i = end
        }
        registrantFile.writeText(output.joinToString("\n") + "\n")
    }
}
GRADLE_KTS_CONTENT
        if [ "$USE_KOTLIN_COMPILER_OPTIONS" = true ]; then
            perl -0777 -i -pe 's|\n    kotlinOptions \{\n        jvmTarget = JavaVersion\.VERSION_17\.toString\(\)\n    \}\n||; s|\nflutter \{|\nkotlin {\n    compilerOptions {\n        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17\n    }\n}\n\nflutter {|' "$BUILD_GRADLE_KTS"
            grep -q "kotlinOptions" "$BUILD_GRADLE_KTS" && fail "Could not migrate kotlinOptions in $BUILD_GRADLE_KTS"
            echo "Using kotlin.compilerOptions for the JVM target"
        fi
        echo "Signing configuration added to build.gradle.kts"
    else
        echo "Signing configuration already exists in build.gradle.kts"
    fi
elif [ -f "$BUILD_GRADLE" ]; then
    echo "Configuring signing for build.gradle (Groovy DSL)..."
    # Legacy Groovy DSL support
    if ! grep -q "build_android.sh signing template v4" "$BUILD_GRADLE"; then
        echo "Adding signing configuration to build.gradle..."

        # Add keystore properties loading and local-dev flag at the top (after plugins block)
        if ! grep -q "def keystoreProperties" "$BUILD_GRADLE"; then
            perl -i -pe 's|(plugins \{[^}]*\})|$1\n\ndef keystoreProperties = new Properties()\ndef keystorePropertiesFile = rootProject.file('\''key.properties'\'')\nif (keystorePropertiesFile.exists()) {\n    keystoreProperties.load(new FileInputStream(keystorePropertiesFile))\n}\ndef isLocalDevBuild = project.findProperty('\''nativeTavernLocalDevBuild'\'')?.toString() == '\''true'\''|' "$BUILD_GRADLE"
        fi

        # Add signingConfigs block before buildTypes
        if ! grep -q "signingConfigs \{" "$BUILD_GRADLE"; then
            perl -i -pe 's|(buildTypes \{)|signingConfigs {\n        release {\n            keyAlias keystoreProperties['\''keyAlias'\'']\n            keyPassword keystoreProperties['\''keyPassword'\'']\n            storeFile keystoreProperties['\''storeFile'\''] ? file(keystoreProperties['\''storeFile'\'']) : null\n            storePassword keystoreProperties['\''storePassword'\'']\n        }\n    }\n\n    $1|' "$BUILD_GRADLE"
        fi

        # Update release buildType to isolate local dev builds and never fall back to debug keystore (S30)
        perl -0777 -i -pe 's|release\s*\{[^}]*\}|release {\n            // build_android.sh signing template v4 (S30)\n            if (isLocalDevBuild) {\n                applicationIdSuffix ".dev"\n            }\n            if (!keystorePropertiesFile.exists()) {\n                throw new GradleException("Missing android/key.properties. Release builds must never fall back to ~/.android/debug.keystore (S30).")\n            }\n            signingConfig signingConfigs.release\n        }|s' "$BUILD_GRADLE"

        echo "Signing configuration added to build.gradle"
    else
        echo "Signing configuration already exists in build.gradle"
    fi
else
    echo "Warning: Neither build.gradle.kts nor build.gradle found"
fi

echo "=== Configuring Gradle properties ==="
GRADLE_PROPERTIES="android/gradle.properties"
touch "$GRADLE_PROPERTIES"
LOCAL_DEV_PROP_VALUE="false"
if [ "$ANDROID_DEBUG_SIGNING" = true ]; then
    LOCAL_DEV_PROP_VALUE="true"
fi
if grep -q '^nativeTavernLocalDevBuild=' "$GRADLE_PROPERTIES"; then
    perl -i -pe "s|^nativeTavernLocalDevBuild=.*|nativeTavernLocalDevBuild=$LOCAL_DEV_PROP_VALUE|" "$GRADLE_PROPERTIES"
else
    printf '\n# Managed by build_android.sh (S30): isolates local dev builds under applicationIdSuffix ".dev"\nnativeTavernLocalDevBuild=%s\n' "$LOCAL_DEV_PROP_VALUE" >> "$GRADLE_PROPERTIES"
fi
AGP_MAJOR=$(grep -hoE 'com\.android\.application"?\)?[[:space:]]+version[[:space:]]+"[0-9]+' \
    android/settings.gradle.kts android/settings.gradle 2>/dev/null | grep -oE '[0-9]+$' | head -1 || true)
if [ -n "$AGP_MAJOR" ] && [ "$AGP_MAJOR" -ge 9 ]; then
    # AGP 9 rejects getDefaultProguardFile('proguard-android.txt') by default, and
    # flutter_inappwebview_android (1.1.3, latest on pub.dev) still uses it.
    touch "$GRADLE_PROPERTIES"
    if grep -q '^android\.r8\.proguardAndroidTxt\.disallowed=' "$GRADLE_PROPERTIES"; then
        perl -i -pe 's|^android\.r8\.proguardAndroidTxt\.disallowed=.*|android.r8.proguardAndroidTxt.disallowed=false|' "$GRADLE_PROPERTIES"
    else
        printf '\n# Added by build_android.sh: flutter_inappwebview_android uses proguard-android.txt\nandroid.r8.proguardAndroidTxt.disallowed=false\n' >> "$GRADLE_PROPERTIES"
    fi
    echo "AGP $AGP_MAJOR detected: allowed proguard-android.txt for legacy plugins"
fi

echo "Configuring Android permissions..."
ANDROID_MANIFEST="android/app/src/main/AndroidManifest.xml"

if [ -f "$ANDROID_MANIFEST" ]; then
    # Add common permissions (without MANAGE_EXTERNAL_STORAGE to comply with Google Play policy)
    # Storage permissions are limited to Android 9 (API 28) and below
    # Android 10+ uses Storage Access Framework (SAF) via file_picker which doesn't require these permissions

    # Network permissions (no SDK version limit)
    NETWORK_PERMISSIONS=(
        "android.permission.INTERNET"
        "android.permission.ACCESS_NETWORK_STATE"
    )

    for PERM in "${NETWORK_PERMISSIONS[@]}"; do
        if ! grep -q "$PERM" "$ANDROID_MANIFEST"; then
            perl -i -pe "s|<manifest[^>]*>|$&\n    <uses-permission android:name=\"$PERM\"/>|" "$ANDROID_MANIFEST"
            echo "Added $PERM to AndroidManifest.xml"
        fi
    done

    # Microphone permissions (voice input / STT)
    MIC_PERMISSIONS=(
        "android.permission.RECORD_AUDIO"
        "android.permission.BLUETOOTH_CONNECT"
    )

    for PERM in "${MIC_PERMISSIONS[@]}"; do
        if ! grep -q "$PERM" "$ANDROID_MANIFEST"; then
            perl -i -pe "s|<manifest[^>]*>|$&\n    <uses-permission android:name=\"$PERM\"/>|" "$ANDROID_MANIFEST"
            echo "Added $PERM to AndroidManifest.xml"
        fi
    done

    # TTS engine and speech recognition service discovery (Android 11+)
    if ! grep -q "android.speech.RecognitionService" "$ANDROID_MANIFEST"; then
        perl -i -pe 's|</manifest>|    <queries>\n        <intent>\n            <action android:name="android.intent.action.TTS_SERVICE"/>\n        </intent>\n        <intent>\n            <action android:name="android.speech.RecognitionService"/>\n        </intent>\n    </queries>\n</manifest>|' "$ANDROID_MANIFEST"
        echo "Added TTS/speech recognition queries to AndroidManifest.xml"
    fi

    # Storage permissions (only for Android 9 and below)
    STORAGE_PERMISSIONS=(
        "android.permission.READ_EXTERNAL_STORAGE"
        "android.permission.WRITE_EXTERNAL_STORAGE"
    )

    for PERM in "${STORAGE_PERMISSIONS[@]}"; do
        if ! grep -q "$PERM" "$ANDROID_MANIFEST"; then
            perl -i -pe "s|<manifest[^>]*>|$&\n    <uses-permission android:name=\"$PERM\" android:maxSdkVersion=\"28\"/>|" "$ANDROID_MANIFEST"
            echo "Added $PERM (maxSdkVersion=28) to AndroidManifest.xml"
        fi
    done

    # Write Android security XML configs (cleartext network policy + Android 12+ data extraction rules)
    ANDROID_RES_XML_DIR="android/app/src/main/res/xml"
    NETWORK_SECURITY_CONFIG_XML="$ANDROID_RES_XML_DIR/network_security_config.xml"
    DATA_EXTRACTION_RULES_XML="$ANDROID_RES_XML_DIR/data_extraction_rules.xml"
    mkdir -p "$ANDROID_RES_XML_DIR"

    cat > "$NETWORK_SECURITY_CONFIG_XML" << 'NETWORK_SECURITY_CONFIG_CONTENT'
<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false" />
    <domain-config cleartextTrafficPermitted="true">
        <domain includeSubdomains="false">localhost</domain>
        <domain includeSubdomains="false">127.0.0.1</domain>
        <domain includeSubdomains="false">10.0.2.2</domain>
    </domain-config>
</network-security-config>
NETWORK_SECURITY_CONFIG_CONTENT
    echo "Wrote $NETWORK_SECURITY_CONFIG_XML"

    cat > "$DATA_EXTRACTION_RULES_XML" << 'DATA_EXTRACTION_RULES_CONTENT'
<?xml version="1.0" encoding="utf-8"?>
<data-extraction-rules>
    <cloud-backup>
        <exclude domain="root" path="." />
        <exclude domain="database" path="." />
        <exclude domain="sharedpref" path="." />
        <exclude domain="file" path="." />
        <exclude domain="external" path="." />
    </cloud-backup>
    <device-transfer>
        <exclude domain="root" path="." />
        <exclude domain="database" path="." />
        <exclude domain="sharedpref" path="." />
        <exclude domain="file" path="." />
        <exclude domain="external" path="." />
    </device-transfer>
</data-extraction-rules>
DATA_EXTRACTION_RULES_CONTENT
    echo "Wrote $DATA_EXTRACTION_RULES_XML"

    # Remove app-wide cleartext traffic flag; cleartext is restricted via network_security_config.xml
    if grep -q "android:usesCleartextTraffic" "$ANDROID_MANIFEST"; then
        perl -i -pe 's|\s*android:usesCleartextTraffic="[^"]*"||g' "$ANDROID_MANIFEST"
        echo "Removed android:usesCleartextTraffic from AndroidManifest.xml"
    fi

    # Restrict cleartext HTTP to loopback/emulator hosts via networkSecurityConfig
    if grep -q "android:networkSecurityConfig" "$ANDROID_MANIFEST"; then
        perl -i -pe 's|android:networkSecurityConfig="[^"]*"|android:networkSecurityConfig="\@xml/network_security_config"|g' "$ANDROID_MANIFEST"
        echo "Set android:networkSecurityConfig=\"@xml/network_security_config\" in AndroidManifest.xml"
    else
        perl -i -pe 's|<application\b|<application android:networkSecurityConfig="\@xml/network_security_config"|' "$ANDROID_MANIFEST"
        echo "Added android:networkSecurityConfig=\"@xml/network_security_config\" to AndroidManifest.xml"
    fi

    # Disable Android Auto Backup and Android 12+ cloud/device-to-device extraction so local vault files are never transferred automatically
    if grep -q "android:allowBackup" "$ANDROID_MANIFEST"; then
        perl -i -pe 's|android:allowBackup="[^"]*"|android:allowBackup="false"|g' "$ANDROID_MANIFEST"
        echo "Set android:allowBackup=\"false\" in AndroidManifest.xml"
    else
        perl -i -pe 's|<application\b|<application android:allowBackup="false"|' "$ANDROID_MANIFEST"
        echo "Added android:allowBackup=\"false\" to AndroidManifest.xml"
    fi

    if grep -q "android:fullBackupContent" "$ANDROID_MANIFEST"; then
        perl -i -pe 's|android:fullBackupContent="[^"]*"|android:fullBackupContent="false"|g' "$ANDROID_MANIFEST"
        echo "Set android:fullBackupContent=\"false\" in AndroidManifest.xml"
    else
        perl -i -pe 's|<application\b|<application android:fullBackupContent="false"|' "$ANDROID_MANIFEST"
        echo "Added android:fullBackupContent=\"false\" to AndroidManifest.xml"
    fi

    if grep -q "android:dataExtractionRules" "$ANDROID_MANIFEST"; then
        perl -i -pe 's|android:dataExtractionRules="[^"]*"|android:dataExtractionRules="\@xml/data_extraction_rules"|g' "$ANDROID_MANIFEST"
        echo "Set android:dataExtractionRules=\"@xml/data_extraction_rules\" in AndroidManifest.xml"
    else
        perl -i -pe 's|<application\b|<application android:dataExtractionRules="\@xml/data_extraction_rules"|' "$ANDROID_MANIFEST"
        echo "Added android:dataExtractionRules=\"@xml/data_extraction_rules\" to AndroidManifest.xml"
    fi

    # Set app name to "Sanctum"
    perl -i -pe 's|android:label="[^"]*"|android:label="Sanctum"|' "$ANDROID_MANIFEST"
    echo "Set app name to Sanctum"

    # Add portrait orientation restriction
    if ! grep -q "android:screenOrientation" "$ANDROID_MANIFEST"; then
        perl -i -pe 's|(android:name="\.MainActivity")|$1\n            android:screenOrientation="portrait"|' "$ANDROID_MANIFEST"
        echo "Added portrait orientation restriction"
    fi
else
    echo "Warning: AndroidManifest.xml not found at $ANDROID_MANIFEST"
fi

echo "Configuring Google Sign-In for Android..."
BACKCLOUD_CONFIG="config/backcloud.config"
STRINGS_XML="android/app/src/main/res/values/strings.xml"

if [ -f "$BACKCLOUD_CONFIG" ]; then
    # Android server auth requires the Web OAuth client, not the iOS client.
    WEB_CLIENT_ID=$(grep '^desk_client_id=' "$BACKCLOUD_CONFIG" | cut -d'=' -f2 | tr -d '\r')
    if [ -n "$WEB_CLIENT_ID" ]; then
        # Create or update strings.xml with web client ID
        mkdir -p "$(dirname "$STRINGS_XML")"
        cat > "$STRINGS_XML" << EOF
<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">Sanctum</string>
    <string name="default_web_client_id">$WEB_CLIENT_ID</string>
</resources>
EOF
        echo "Added Google Sign-In client ID to strings.xml"
    else
        echo "Warning: desk_client_id not found in $BACKCLOUD_CONFIG"
    fi
else
    echo "Warning: $BACKCLOUD_CONFIG not found, skipping Google Sign-In configuration"
fi

echo "=== Adding Region Detection & Security Channel Code to MainActivity ==="
# Create the correct package directory and MainActivity.kt with region detection and FLAG_SECURE support
MAIN_ACTIVITY_DIR="android/app/src/main/kotlin/com/gabirodz/sanctum"
MAIN_ACTIVITY_PATH="$MAIN_ACTIVITY_DIR/MainActivity.kt"
# Remove stale/default package paths generated by `flutter create`
rm -rf "android/app/src/main/kotlin/com/gabirodz/native_tavern" "android/app/src/main/kotlin/com/miaomiaoxworld"
mkdir -p "$MAIN_ACTIVITY_DIR"
if true; then
    cat > "$MAIN_ACTIVITY_PATH" << 'MAIN_ACTIVITY_CONTENT'
package com.gabirodz.sanctum

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.SystemClock
import android.speech.SpeechRecognizer
import android.telephony.TelephonyManager
import android.view.WindowManager
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.util.Locale

class MainActivity : FlutterActivity() {
    private val CHANNEL = "com.nativetavern/region"
    private val SECURITY_CHANNEL = "com.nativetavern/security"
    private val REQUEST_CONFIRM_DEVICE_CREDENTIAL = 9107
    private var pendingDeviceCredentialResult: MethodChannel.Result? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL).setMethodCallHandler { call, result ->
            when (call.method) {
                "isChinaRegion" -> {
                    result.success(isChinaRegion())
                }
                else -> {
                    result.notImplemented()
                }
            }
        }

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, SECURITY_CHANNEL).setMethodCallHandler { call, result ->
            when (call.method) {
                "setFlagSecure" -> {
                    val enabled = call.argument<Boolean>("enabled") ?: false
                    runOnUiThread {
                        if (enabled) {
                            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                        } else {
                            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                        }
                        result.success(true)
                    }
                }
                "elapsedRealtimeMs" -> {
                    result.success(SystemClock.elapsedRealtime())
                }
                "isOnDeviceSpeechRecognitionAvailable" -> {
                    // On-device-only STT: the speech_to_text plugin silently falls
                    // back to the default (possibly cloud) recognizer when this is
                    // false, so Dart refuses system STT unless it is true.
                    val available = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                        SpeechRecognizer.isOnDeviceRecognitionAvailable(applicationContext)
                    result.success(available)
                }
                "authenticateDeviceCredentials" -> {
                    val title = call.argument<String>("title") ?: "Confirm Device Credentials"
                    val reason = call.argument<String>("reason")
                        ?: "Authenticate to continue."
                    authenticateDeviceCredentials(title, reason, result)
                }
                else -> {
                    result.notImplemented()
                }
            }
        }
    }

    private fun authenticateDeviceCredentials(
        title: String,
        reason: String,
        result: MethodChannel.Result,
    ) {
        runOnUiThread {
            val keyguardManager =
                getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
            if (keyguardManager == null || !keyguardManager.isDeviceSecure) {
                result.success("noDeviceLock")
                return@runOnUiThread
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                try {
                    val prompt = BiometricPrompt.Builder(this)
                        .setTitle(title)
                        .setSubtitle(reason)
                        .setAllowedAuthenticators(
                            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                                BiometricManager.Authenticators.BIOMETRIC_WEAK or
                                BiometricManager.Authenticators.DEVICE_CREDENTIAL
                        )
                        .build()
                    var settled = false
                    prompt.authenticate(
                        CancellationSignal(),
                        mainExecutor,
                        object : BiometricPrompt.AuthenticationCallback() {
                            override fun onAuthenticationSucceeded(
                                authResult: BiometricPrompt.AuthenticationResult?,
                            ) {
                                if (!settled) {
                                    settled = true
                                    result.success("authenticated")
                                }
                            }

                            override fun onAuthenticationError(
                                errorCode: Int,
                                errString: CharSequence?,
                            ) {
                                if (!settled) {
                                    settled = true
                                    result.success("cancelled")
                                }
                            }
                        },
                    )
                    return@runOnUiThread
                } catch (_: Exception) {
                    // Fall back to KeyguardManager credential intent below.
                }
            }

            if (pendingDeviceCredentialResult != null) {
                result.success("cancelled")
                return@runOnUiThread
            }

            @Suppress("DEPRECATION")
            val intent = keyguardManager.createConfirmDeviceCredentialIntent(title, reason)
            if (intent == null) {
                result.success("noDeviceLock")
                return@runOnUiThread
            }

            pendingDeviceCredentialResult = result
            try {
                @Suppress("DEPRECATION")
                startActivityForResult(intent, REQUEST_CONFIRM_DEVICE_CREDENTIAL)
            } catch (_: Exception) {
                pendingDeviceCredentialResult = null
                result.success("cancelled")
            }
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode == REQUEST_CONFIRM_DEVICE_CREDENTIAL) {
            val pending = pendingDeviceCredentialResult
            pendingDeviceCredentialResult = null
            pending?.success(
                if (resultCode == Activity.RESULT_OK) "authenticated" else "cancelled"
            )
            return
        }
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
    }

    private fun isChinaRegion(): Boolean {
        // Check SIM country code
        try {
            val telephonyManager = getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
            val simCountry = telephonyManager?.simCountryIso?.uppercase(Locale.ROOT)
            if (simCountry == "CN") {
                return true
            }

            // Check network country code
            val networkCountry = telephonyManager?.networkCountryIso?.uppercase(Locale.ROOT)
            if (networkCountry == "CN") {
                return true
            }
        } catch (e: Exception) {
            // Ignore errors
        }

        // Check system locale
        val locale = Locale.getDefault()
        if (locale.country == "CN" && locale.language == "zh") {
            return true
        }

        return false
    }
}
MAIN_ACTIVITY_CONTENT
    echo "Created MainActivity.kt with region detection and security channel code"
fi

echo "Android configuration complete!"

# Create release directory
mkdir -p release

echo "Building Android APK (for direct distribution)..."
dart run tool/build_android_release.dart \
    .flutter-plugins-dependencies \
    android/app/src/main/java/io/flutter/plugins/GeneratedPluginRegistrant.java
flutter build apk --release --no-pub

# Rename/Move APK
echo "Copying APK to release directory..."
cp build/app/outputs/flutter-apk/app-release.apk "$FINAL_APK"
echo "APK saved to $FINAL_APK"

if [ "$ANDROID_DEBUG_SIGNING" = true ]; then
    echo ""
    echo "=============================================="
    echo "Isolated Local-Dev Build Complete! (.dev suffix, local testing only)"
    echo "=============================================="
    echo "APK (local-dev signed, applicationIdSuffix=.dev, do not distribute): $FINAL_APK"
    echo "APK SHA-256: $(sha256_file "$FINAL_APK")"
    echo "AAB skipped: local-dev builds are not for Google Play"
    echo "=============================================="
    exit 0
fi

if [ "$SKIP_AAB" = true ]; then
    echo ""
    echo "=============================================="
    echo "Build Complete! (APK only, SKIP_AAB=true)"
    echo "=============================================="
    echo "APK: $FINAL_APK"
    echo "APK SHA-256: $(sha256_file "$FINAL_APK")"
    echo "=============================================="
    exit 0
fi

echo ""
echo "Building Android App Bundle (AAB) for Google Play..."
dart run tool/build_android_release.dart \
    .flutter-plugins-dependencies \
    android/app/src/main/java/io/flutter/plugins/GeneratedPluginRegistrant.java
flutter build appbundle --release --no-pub

# Rename/Move AAB
echo "Copying AAB to release directory..."
cp build/app/outputs/bundle/release/app-release.aab "$FINAL_AAB"
echo "AAB saved to $FINAL_AAB"

echo ""
echo "=============================================="
echo "Build Complete!"
echo "=============================================="
echo "APK (直接分发): $FINAL_APK"
echo "AAB (Google Play): $FINAL_AAB"
echo "APK SHA-256: $(sha256_file "$FINAL_APK")"
echo "AAB SHA-256: $(sha256_file "$FINAL_AAB")"
echo ""
echo "Note: 上传到 Google Play 请使用 .aab 文件"
echo "=============================================="
