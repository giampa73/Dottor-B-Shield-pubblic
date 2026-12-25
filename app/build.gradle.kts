plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "it.bbshield.antivirus"
    compileSdk = 36

    defaultConfig {
        applicationId = "it.bbshield.antivirus"
        minSdk = 26          // serve per PackageManager.getChangedPackages()
        targetSdk = 36       // richiesto da Google Play dal 31 agosto 2026
        versionCode = 30
        versionName = "1.29"
    }

    // Due versioni: "personale" (Diagnostica riservata allo sviluppatore) e "pubblica" (senza Diagnostica).
    flavorDimensions += "uso"
    productFlavors {
        create("personale") { dimension = "uso" }
        create("pubblica") { dimension = "uso" }
    }

    // La chiave di firma arriva dalle variabili d'ambiente (segreti di GitHub). Senza, si firma con la chiave di debug.
    val keystoreFile = System.getenv("DOTTORB_KEYSTORE")
    signingConfigs {
        if (keystoreFile != null && file(keystoreFile).exists()) {
            create("release") {
                storeFile = file(keystoreFile)
                storeType = "PKCS12"
                storePassword = System.getenv("DOTTORB_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("DOTTORB_KEY_ALIAS") ?: "dottorb"
                keyPassword = System.getenv("DOTTORB_KEYSTORE_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            // R8 toglie il codice inutilizzato e ottimizza il resto: APK più piccolo e avvio più rapido.
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.findByName("release") ?: signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    lint {
        // I controlli di stile non devono bloccare la compilazione; il rapporto resta disponibile.
        abortOnError = false
        checkReleaseBuilds = false
    }
}

dependencies {
    // Nessuna libreria esterna nella versione personale; quella per il Play Store usa solo la libreria ufficiale degli aggiornamenti.
    testImplementation("junit:junit:4.13.2")
    // Solo nella versione per Google Play: aggiornamento dall'interno dell'app tramite il Play Store.
    "pubblicaImplementation"("com.google.android.play:app-update:2.1.0")
}
