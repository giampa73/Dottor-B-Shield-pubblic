package it.bbshield.antivirus.data

import android.content.Context
import it.bbshield.antivirus.engine.Indicators
import it.bbshield.antivirus.engine.yara.YaraEngine
import java.io.File

/**
 * Archivio locale dei file di regole YARA (cartella privata dell'app) e
 * cache del motore compilato, ricompilato solo quando le regole cambiano.
 */
class RuleStore(ctx: Context) {

    private val dir = File(ctx.applicationContext.filesDir, "yara").apply { mkdirs() }
    private val prefs = Prefs(ctx)

    fun files(): List<File> = dir.listFiles()?.filter { it.isFile }?.sortedBy { it.name } ?: emptyList()

    fun save(name: String, text: String) {
        val safe = name.replace(Regex("[^A-Za-z0-9._-]"), "_").take(100)
        val target = File(dir, safe)
        if (target.exists() && target.readText() == text) return // invariato: non si ricompila nulla
        val tmp = File(dir, "$safe.tmp")
        tmp.writeText(text)
        tmp.renameTo(File(dir, safe))
        invalidate()
    }

    /** Elimina i file che non sono più tra le fonti configurate. */
    fun retainOnly(names: Set<String>) {
        val stale = files().filter { it.name !in names }
        if (stale.isEmpty()) return
        stale.forEach { it.delete() }
        invalidate()
    }

    /** Indicatori di app spia (file ioc.yaml di Echap), tenuti a parte dalle regole. */
    private val indicatorFile = File(File(dir.parentFile, "indicatori").apply { mkdirs() }, "ioc.yaml")

    fun saveIndicators(yaml: String) {
        if (indicatorFile.isFile && indicatorFile.readText() == yaml) return
        val tmp = File(indicatorFile.path + ".tmp")
        tmp.writeText(yaml)
        tmp.renameTo(indicatorFile)
        invalidate()
    }

    fun indicators(): Indicators? = synchronized(lock) {
        if (!indicatorFile.isFile) return null
        cachedIndicators ?: Indicators.parse(indicatorFile.readText()).also { cachedIndicators = it }
    }

    /** Regole da compilare: i file scaricati più le regole generate dai server noti delle app spia. */
    private fun sources(): List<Pair<String, String>> =
        files().map { it.name to it.readText() } + (indicators()?.let { listOf("indicatori.yar" to it.domainRules()) } ?: emptyList())

    fun has(name: String): Boolean = File(dir, name).isFile

    /** Identifica l'insieme di regole in uso: se cambia, le app vanno rianalizzate. */
    fun epoch(): String = synchronized(lock) {
        cachedEpoch ?: run {
            val crc = java.util.zip.CRC32()
            sources().forEach { crc.update(it.first.toByteArray()); crc.update(it.second.toByteArray()) }
            if (indicatorFile.isFile) crc.update(indicatorFile.readBytes())
            "m$ENGINE_EPOCH-${crc.value}"
        }.also { cachedEpoch = it }
    }

    /** Motore compilato; resta in memoria finché serve, ma il sistema può liberarlo se la memoria scarseggia. */
    fun engine(): YaraEngine = synchronized(lock) {
        cached?.get() ?: YaraEngine.compile(sources()).also {
            cached = java.lang.ref.SoftReference(it)
            prefs.ruleCount = it.ruleCount
        }
    }

    /** Il motore solo se è già pronto (non lo compila). */
    fun cachedEngine(): YaraEngine? = cached?.get()

    companion object {
        private val lock = Any()
        @Volatile private var cached: java.lang.ref.SoftReference<YaraEngine>? = null
        @Volatile private var cachedEpoch: String? = null
        @Volatile private var cachedIndicators: Indicators? = null

        /** Da aumentare quando cambia la logica del motore, per forzare una nuova analisi completa. */
        private const val ENGINE_EPOCH = 3

        /** Pacchetto "full" di YARA Forge: raccolta curata di regole pubbliche, pubblicata ogni settimana. */
        const val FORGE_URL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-full.zip"
        const val FORGE_FILE = "yara-forge-android.yar"

        /** Indicatori di app spia dell'associazione Echap. */
        const val INDICATORS_URL = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml"

        fun invalidate() = synchronized(lock) { cached = null; cachedEpoch = null; cachedIndicators = null }
    }
}
