plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.uamt.v2"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.uamt.v2"
        minSdk = 28 // Android 9+
        targetSdk = 34
        versionCode = 200
        versionName = "2.0.0"

        // Keep APK compact (<25MB target)
        resourceConfigurations += listOf("en")
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        buildConfig = false
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    // Lean AndroidX core + activity result APIs + coroutines (~1.5MB total)
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    // Core APK Modding libraries (pure Java, ~5.5MB total — fast CodeAssist builds, no Compose bloat)
    implementation("com.android.tools.build:apksig:7.4.2")
    implementation("com.android.tools.smali:smali-dexlib2:3.0.10")
    implementation("com.google.guava:guava:31.1-android")
    implementation("org.tukaani:xz:1.9")
}
