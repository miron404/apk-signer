import java.security.MessageDigest
import java.io.FileInputStream
import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
}

/**
 * Release signing is optional: CI injects a keystore through secrets. When it is absent the
 * release variant is built unsigned and the debug variant remains installable.
 */
val keystorePropertiesFile = rootProject.file("keystore.properties")
val keystoreProperties = Properties().apply {
    if (keystorePropertiesFile.exists()) load(FileInputStream(keystorePropertiesFile))
}
val hasReleaseSigning = keystoreProperties.getProperty("storeFile") != null
val requestedVersionCode = providers.gradleProperty("apkSignerVersionCode").orNull?.let {
    requireNotNull(it.toIntOrNull()?.takeIf { code -> code > 0 }) { "apkSignerVersionCode must be a positive integer" }
} ?: 1008

android {
    namespace = "io.github.miron404.apksigner"
    compileSdk = 35
    buildToolsVersion = "35.0.0"

    defaultConfig {
        applicationId = "io.github.miron404.apksigner"
        minSdk = 33
        targetSdk = 35
        versionCode = requestedVersionCode
        versionName = "1.0.1"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        // No native code, no split APKs: one universal artifact keeps verification simple.
        ndk { abiFilters.clear() }
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = rootProject.file(keystoreProperties.getProperty("storeFile"))
                storePassword = keystoreProperties.getProperty("storePassword")
                keyAlias = keystoreProperties.getProperty("keyAlias")
                keyPassword = keystoreProperties.getProperty("keyPassword")
                enableV1Signing = true
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
        }
        release {
            // Keep only ARM64 native libraries if a dependency introduces any.
            // The current Kotlin/Java app has no native code, so its APK remains ABI-independent.
            ndk { abiFilters.add("arm64-v8a") }
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Falls back to the debug key so CI always emits an installable, R8-optimised APK.
            // Set the release signing secrets to get a build signed with a key you control.
            signingConfig = if (hasReleaseSigning) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
        isCoreLibraryDesugaringEnabled = true
    }

    kotlinOptions {
        jvmTarget = "17"
        freeCompilerArgs += listOf("-opt-in=kotlin.RequiresOptIn")
    }

    buildFeatures {
        compose = true
    }

    packaging {
        resources {
            merges += "/META-INF/LICENSE.md"
            excludes += setOf(
                "/META-INF/{AL2.0,LGPL2.1}",
                "/META-INF/versions/**/OSGI-INF/MANIFEST.MF",
                "/META-INF/DEPENDENCIES",
                "/META-INF/*.kotlin_module",
            )
        }
    }

    testOptions {
        unitTests {
            isIncludeAndroidResources = true
            isReturnDefaultValues = true
        }
    }

    sourceSets {
        getByName("main").java.srcDirs("src/main/kotlin")
        getByName("test").java.srcDirs("src/test/kotlin")
        getByName("androidTest").java.srcDirs("src/androidTest/kotlin")
    }

    lint {
        abortOnError = true
        warningsAsErrors = false
        disable += setOf("GradleDependency", "AndroidGradlePluginVersion", "ObsoleteLintCustomCheck")
    }
}

// The v3.2 implementation ships in SDK Build Tools 37.0.0. Use only the
// official apksig library classes, excluding the CLI and desktop Conscrypt.
val sdkApkSigner = androidComponents.sdkComponents.sdkDirectory.map {
    it.file("build-tools/37.0.0/lib/apksigner.jar")
}
val extractApksig by tasks.registering(Jar::class) {
    archiveFileName.set("apksig-build-tools-37.0.0.jar")
    destinationDirectory.set(layout.buildDirectory.dir("apksig"))
    from(sdkApkSigner.map { zipTree(it.asFile) }) {
        include("com/android/apksig/**")
    }
    inputs.file(sdkApkSigner)
    val signerJar = sdkApkSigner.get().asFile
    val expectedDigest = libs.versions.apksigSha256.get()
    doFirst {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(signerJar.readBytes()).joinToString("") { "%02x".format(it) }
        check(digest == expectedDigest) {
            "Unexpected apksigner.jar for SDK Build Tools 37.0.0"
        }
    }
}

dependencies {
    coreLibraryDesugaring(libs.desugar.jdk.libs)

    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.navigation.compose)
    implementation(libs.androidx.documentfile)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.android)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.extended)
    debugImplementation(libs.androidx.compose.ui.tooling)

    implementation(libs.bouncycastle.prov)
    implementation(libs.bouncycastle.pkix)
    implementation(files(extractApksig))

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.bouncycastle.prov)
    testImplementation(libs.bouncycastle.pkix)

    androidTestImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
}
