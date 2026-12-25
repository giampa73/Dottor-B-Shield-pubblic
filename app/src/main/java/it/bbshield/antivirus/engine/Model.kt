package it.bbshield.antivirus.engine

/**
 * Modello dati del motore di scansione.
 * Questo pacchetto (engine) non usa API Android: è puro Kotlin/JVM,
 * quindi si può testare sul PC e aggiungere altri motori.
 */

enum class Severity {
    /** Corrispondenza esatta con un campione malware noto (hash). */
    MALWARE,

    /** Una regola euristica/YARA ha trovato elementi sospetti. */
    SUSPICIOUS,
}

data class Detection(
    /** Motore che ha generato il rilevamento: "Hash", "YARA", "Indicatori", "Rischio". */
    val engine: String,
    /** Nome della minaccia (famiglia malware o nome della regola). */
    val name: String,
    val description: String,
    /** Da dove arriva la firma (es. "MalwareBazaar", file .yar). */
    val source: String,
    val severity: Severity,
)

/** Informazioni del manifest/firma di un'app, usate dal modulo "androguard" delle regole YARA. */
data class AppMetadata(
    val packageName: String,
    val appName: String? = null,
    val permissions: List<String> = emptyList(),
    val activities: List<String> = emptyList(),
    val services: List<String> = emptyList(),
    val receivers: List<String> = emptyList(),
    /** SHA-1 dei certificati di firma, esadecimale maiuscolo senza ':'. */
    val certSha1: List<String> = emptyList(),
    val certIssuers: List<String> = emptyList(),
    val certSubjects: List<String> = emptyList(),
    val minSdk: Int = 0,
    val targetSdk: Int = 0,
    /** Chi ha installato l'app (es. com.android.vending = Play Store); null se sconosciuto o file APK. */
    val installer: String? = null,
    /** App preinstallata o installata da uno store ufficiale: l'identità dell'editore è già verificata dallo store. */
    val trustedSource: Boolean = false,
    /** Permessi richiesti per collegarsi ai servizi dell'app (es. BIND_ACCESSIBILITY_SERVICE). */
    val servicePermissions: List<String> = emptyList(),
    val receiverPermissions: List<String> = emptyList(),
    /** L'app ha un'icona nel menu delle app (per i file APK non installati non è noto: true). */
    val hasLauncherIcon: Boolean = true,
)

/** Un blocco di contenuto da analizzare, ad esempio classes.dex estratto da un APK. */
class ContentBlock(val name: String, val bytes: ByteArray)

/** Ciò che viene analizzato: un'app installata o un file. */
class ScanSubject(
    val displayName: String,
    /** Package name per le app, percorso/URI per i file. */
    val location: String,
    val fileSize: Long,
    val sha256: String,
    val md5: String,
    val metadata: AppMetadata?,
    /** Primi byte del file contenitore (es. "PK" per un APK): servono alle regole che controllano il tipo di file. */
    val fileHead: ByteArray? = null,
    /** Produce i blocchi di contenuto uno alla volta (per non tenere tutto in memoria). */
    val blocks: () -> Sequence<ContentBlock>,
)

/**
 * Interfaccia comune dei motori: per aggiungerne uno basta implementarla
 * e registrarlo in ScanManager.scanner().
 */
interface ScanEngine {
    val name: String
    fun scan(subject: ScanSubject): List<Detection>
}
