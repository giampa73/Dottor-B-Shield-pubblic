package it.bbshield.antivirus.data

import android.content.Context
import android.content.SharedPreferences

/** Impostazioni dell'app. */
class Prefs(ctx: Context) {

    private val p: SharedPreferences = ctx.applicationContext.getSharedPreferences("bbshield", Context.MODE_PRIVATE)

    /** Chiave gratuita di abuse.ch (necessaria per scaricare le firme di MalwareBazaar). */
    var authKey: String
        get() = p.getString("authKey", "") ?: ""
        set(v) = p.edit().putString("authKey", v.trim()).apply()

    /** true dopo la guida del primo avvio (mostrata una sola volta). */
    var onboarded: Boolean
        get() = p.getBoolean("onboarded", false)
        set(v) = p.edit().putBoolean("onboarded", v).apply()

    /** Numero di regole attive all'ultima compilazione (-1 = non ancora noto): evita di compilarle all'avvio. */
    var ruleCount: Int
        get() = p.getInt("ruleCount", -1)
        set(v) = p.edit().putInt("ruleCount", v).apply()

    /** Token GitHub di sola lettura per gli aggiornamenti della versione personale (resta sul dispositivo). */
    var updateToken: String
        get() = p.getString("updateToken", "") ?: ""
        set(v) = p.edit().putString("updateToken", v.trim()).apply()

    var realtime: Boolean
        get() = p.getBoolean("realtime", false)
        set(v) = p.edit().putBoolean("realtime", v).apply()

    /** Se un hash non è nel database locale, chiede a MalwareBazaar (invia solo l'hash, mai il file). */
    var onlineLookup: Boolean
        get() = p.getBoolean("onlineLookup", false)
        set(v) = p.edit().putBoolean("onlineLookup", v).apply()

    var includeSystemApps: Boolean
        get() = p.getBoolean("includeSystem", false)
        set(v) = p.edit().putBoolean("includeSystem", v).apply()

    var lastUpdate: Long
        get() = p.getLong("lastUpdate", 0)
        set(v) = p.edit().putLong("lastUpdate", v).apply()

    var lastFamilySync: Long
        get() = p.getLong("lastFamilySync", 0)
        set(v) = p.edit().putLong("lastFamilySync", v).apply()

    var lastUpdateResult: String
        get() = p.getString("lastUpdateResult", "") ?: ""
        set(v) = p.edit().putString("lastUpdateResult", v).apply()

    /** Numero di sequenza di PackageManager.getChangedPackages() già controllato. */
    var packageSequence: Int
        get() = p.getInt("pkgSeq", -1)
        set(v) = p.edit().putInt("pkgSeq", v).apply()

    /** Famiglie malware Android di MalwareBazaar da scaricare (una per riga). */
    var families: List<String>
        get() = lines(p.getString("families", null) ?: DEFAULT_FAMILIES.joinToString("\n"))
        set(v) = p.edit().putString("families", v.joinToString("\n")).apply()

    /** URL di file di regole YARA aggiuntivi (uno per riga). */
    var extraRuleUrls: List<String>
        get() = lines(p.getString("extraRuleUrls", "") ?: "")
        set(v) = p.edit().putString("extraRuleUrls", v.joinToString("\n")).apply()

    /** URL di liste di hash aggiuntive (uno per riga): testo semplice o formato ClamAV .hsb/.hdb. */
    var extraHashUrls: List<String>
        get() = lines(p.getString("extraHashUrls", "") ?: "")
        set(v) = p.edit().putString("extraHashUrls", v.joinToString("\n")).apply()

    var useDefaultRules: Boolean
        get() = p.getBoolean("defaultRules", true)
        set(v) = p.edit().putBoolean("defaultRules", v).apply()

    /** Password dell'area Diagnostica, salvata solo come impronta (sale:hash PBKDF2). */
    /** Impronta del codice di recupero della Diagnostica (il codice in chiaro non viene salvato). */
    var diagRecovery: String
        get() = p.getString("diagRecovery", "") ?: ""
        set(v) = p.edit().putString("diagRecovery", v).apply()

    /** Tentativi sbagliati consecutivi alla Diagnostica e ora fino a cui bisogna aspettare. */
    var diagFails: Int
        get() = p.getInt("diagFails", 0)
        set(v) = p.edit().putInt("diagFails", v).apply()

    var diagWaitUntil: Long
        get() = p.getLong("diagWaitUntil", 0)
        set(v) = p.edit().putLong("diagWaitUntil", v).apply()

    var diagPass: String
        get() = p.getString("diagPass2", "") ?: ""
        set(v) = p.edit().putString("diagPass2", v).apply()

    /** Regole YARA disattivate automaticamente perché segnalavano troppe app (regole difettose). */
    var disabledRules: Set<String>
        get() = lines(p.getString("disabledRules", "") ?: "").toSet()
        set(v) = p.edit().putString("disabledRules", v.joinToString("\n")).apply()

    /** Ultimo download del pacchetto YARA Forge (esce una volta a settimana). */
    var lastForgeSync: Long
        get() = p.getLong("lastForgeSync", 0)
        set(v) = p.edit().putLong("lastForgeSync", v).apply()

    /** Esito dell'ultima importazione dell'archivio completo di MalwareBazaar; vuoto se mai fatta. */
    var bazaarArchive: String
        get() = p.getString("bazaarArchive", "") ?: ""
        set(v) = p.edit().putString("bazaarArchive", v).apply()

    /** Indirizzo esatto dell'archivio completo, copiato dalla pagina di esportazione di MalwareBazaar (facoltativo). */
    var bazaarArchiveUrl: String
        get() = p.getString("bazaarArchiveUrl", "") ?: ""
        set(v) = p.edit().putString("bazaarArchiveUrl", v.trim()).apply()

    /** Ultimo download completo dell'elenco dei domini di phishing. */
    var lastPhishFull: Long
        get() = p.getLong("lastPhishFull", 0)
        set(v) = p.edit().putLong("lastPhishFull", v).apply()

    var lastUrlhaus: Long
        get() = p.getLong("lastUrlhaus", 0)
        set(v) = p.edit().putLong("lastUrlhaus", v).apply()

    /** Riassunto degli elenchi di link (es. "392000 domini e 60000 link malevoli"). */
    var linkInfo: String
        get() = p.getString("linkInfo", "") ?: ""
        set(v) = p.edit().putString("linkInfo", v).apply()

    private fun lines(s: String) = s.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }

    companion object {
        /**
         * Nomi di famiglie malware Android come compaiono nel campo "signature" di MalwareBazaar.
         * Se un nome non esiste, la richiesta restituisce semplicemente zero risultati.
         * L'elenco è modificabile nelle impostazioni.
         */
        val DEFAULT_FAMILIES: List<String> by lazy {
            // Elenco codificato in Base64: i nomi in chiaro dentro l'APK fanno scattare
            // falsi positivi in alcuni antivirus. L'elenco si vede e si modifica nelle impostazioni.
            String(java.util.Base64.getDecoder().decode(FAMILIES_B64)).lines()
        }

        private const val FAMILIES_B64 = "U3B5Tm90ZQpDcmF4c1JBVApTcHlNYXgKQWhNeXRoClJhZmVsCkFuYXRzYQpPY3RvCkhvb2sKRXJtYWMKQ2VyYmVydXMKSHlkcmEKQWxpZW4KQW51YmlzClNoYXJrQm90Clhlbm9tb3JwaApHb2RmYXRoZXIKTWVkdXNhClRlYUJvdApGbHVCb3QKVnVsdHVyCkJSQVRBCkNvcGVyCkpva2VyCklSQVRB"
    }
}
