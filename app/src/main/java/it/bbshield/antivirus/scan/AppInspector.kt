package it.bbshield.antivirus.scan

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.os.Build
import it.bbshield.antivirus.engine.AppMetadata
import it.bbshield.antivirus.engine.Hashing
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/** Ricava da PackageManager i dati del manifest e dei certificati usati dalle regole "androguard". */
@Suppress("DEPRECATION")
object AppInspector {

    private val FULL_FLAGS = PackageManager.GET_PERMISSIONS or PackageManager.GET_ACTIVITIES or
        PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or signatureFlag()

    private fun signatureFlag(): Int =
        if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES

    fun installedPackages(pm: PackageManager, includeSystem: Boolean, selfPackage: String): List<PackageInfo> =
        pm.getInstalledPackages(0)
            .filter { it.packageName != selfPackage }
            .filter { pi ->
                val ai = pi.applicationInfo ?: return@filter false
                includeSystem || (ai.flags and ApplicationInfo.FLAG_SYSTEM) == 0 ||
                    (ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            }

    /** Metadati di un'app installata. Se l'app ha troppi componenti si riprova con meno dettagli. */
    fun forInstalled(pm: PackageManager, pkg: String): Pair<PackageInfo, AppMetadata>? {
        val pi = try {
            pm.getPackageInfo(pkg, FULL_FLAGS)
        } catch (e: PackageManager.NameNotFoundException) {
            return null
        } catch (e: RuntimeException) {
            // Pacchetto enorme (TransactionTooLargeException): si rinuncia ai componenti.
            try { pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS or signatureFlag()) } catch (e2: Exception) { return null }
        }
        return pi to build(pm, pi, installed = true)
    }

    /** Metadati di un file APK non installato (es. nella cartella Download). */
    fun forArchive(pm: PackageManager, path: String): AppMetadata? {
        val pi = try { pm.getPackageArchiveInfo(path, FULL_FLAGS) } catch (e: Exception) { null } ?: return null
        pi.applicationInfo?.let { it.sourceDir = path; it.publicSourceDir = path }
        return build(pm, pi)
    }

    fun label(pm: PackageManager, pi: PackageInfo): String =
        try { pi.applicationInfo?.loadLabel(pm)?.toString() } catch (e: Exception) { null } ?: pi.packageName

    /** Store ufficiali: Google Play e Galaxy Store. */
    private val TRUSTED_STORES = setOf("com.android.vending", "com.sec.android.app.samsungapps")

    fun installerOf(pm: PackageManager, pkg: String): String? = try {
        if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).installingPackageName
        else pm.getInstallerPackageName(pkg)
    } catch (e: Exception) {
        null
    }

    private fun build(pm: PackageManager, pi: PackageInfo, installed: Boolean = false): AppMetadata {
        val certs = signatures(pi).mapNotNull { sig ->
            try {
                val bytes = sig.toByteArray()
                val x = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate
                Triple(Hashing.sha1Hex(bytes), x.issuerX500Principal.name, x.subjectX500Principal.name)
            } catch (e: Exception) {
                null
            }
        }
        val ai = pi.applicationInfo
        val installer = if (installed) installerOf(pm, pi.packageName) else null
        val system = installed && ai != null && (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        return AppMetadata(
            packageName = pi.packageName,
            appName = label(pm, pi),
            permissions = pi.requestedPermissions?.toList() ?: emptyList(),
            activities = pi.activities?.map { it.name } ?: emptyList(),
            services = pi.services?.map { it.name } ?: emptyList(),
            receivers = pi.receivers?.map { it.name } ?: emptyList(),
            certSha1 = certs.map { it.first },
            certIssuers = certs.map { it.second },
            certSubjects = certs.map { it.third },
            minSdk = if (Build.VERSION.SDK_INT >= 24 && ai != null) ai.minSdkVersion else 0,
            targetSdk = ai?.targetSdkVersion ?: 0,
            installer = installer,
            trustedSource = system || (installer != null && installer in TRUSTED_STORES),
            servicePermissions = pi.services?.mapNotNull { it.permission } ?: emptyList(),
            receiverPermissions = pi.receivers?.mapNotNull { it.permission } ?: emptyList(),
            hasLauncherIcon = !installed || try { pm.getLaunchIntentForPackage(pi.packageName) != null } catch (e: Exception) { true },
        )
    }

    private fun signatures(pi: PackageInfo): List<Signature> {
        if (Build.VERSION.SDK_INT >= 28) {
            val si = pi.signingInfo ?: return pi.signatures?.toList() ?: emptyList()
            return (if (si.hasMultipleSigners()) si.apkContentsSigners else si.signingCertificateHistory)?.toList() ?: emptyList()
        }
        return pi.signatures?.toList() ?: emptyList()
    }
}
