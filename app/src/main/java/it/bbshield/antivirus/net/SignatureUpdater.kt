package it.bbshield.antivirus.net

import it.bbshield.antivirus.data.DiagLog
import android.content.Context
import it.bbshield.antivirus.data.HashRecord
import it.bbshield.antivirus.data.Prefs
import it.bbshield.antivirus.data.RuleStore
import it.bbshield.antivirus.data.SignatureDb
import it.bbshield.antivirus.engine.HashListParser
import it.bbshield.antivirus.engine.Indicators
import it.bbshield.antivirus.engine.yara.YaraForge
import it.bbshield.antivirus.engine.yara.YaraParser
import java.util.concurrent.TimeUnit

/** Scarica e aggiorna tutte le firme: hash da MalwareBazaar, liste hash extra, regole YARA. */
object SignatureUpdater {

    data class Result(
        val newHashes: Int,
        val totalHashes: Long,
        val ruleFiles: Int,
        val rulesLoaded: Int,
        val errors: List<String>,
        val indicators: Int = 0,
        val links: Int = 0,
    ) {
        fun summary(): String = buildString {
            append("+$newHashes hash (totale $totalHashes), $rulesLoaded regole, $indicators indicatori di app spia, $links link e domini malevoli")
            if (errors.isNotEmpty()) append(". Problemi: ").append(errors.take(3).joinToString("; "))
        }
    }

    private val running = java.util.concurrent.atomic.AtomicBoolean(false)

    fun isRunning() = running.get()

    fun run(ctx: Context, progress: (String) -> Unit = {}): Result {
        if (!running.compareAndSet(false, true)) {
            return Result(0, SignatureDb.get(ctx).hashCount(), 0, 0, listOf("aggiornamento già in corso"))
        }
        try {
            return doRun(ctx, progress)
        } finally {
            running.set(false)
        }
    }

    private fun doRun(ctx: Context, progress: (String) -> Unit): Result {
        val prefs = Prefs(ctx)
        val db = SignatureDb.get(ctx)
        val store = RuleStore(ctx)
        val errors = ArrayList<String>()
        var added = 0
        DiagLog.log("firme", "Aggiornamento avviato")

        // 1) MalwareBazaar
        if (prefs.authKey.isBlank()) {
            errors += "MalwareBazaar saltato: inserisci la Auth-Key nelle impostazioni"
        } else {
            val mb = MalwareBazaarClient(prefs.authKey)
            try {
                progress("MalwareBazaar: ultimi APK malevoli…")
                added += db.insertHashes(mb.recentApks())
                val weekAgo = System.currentTimeMillis() - TimeUnit.DAYS.toMillis(7)
                if (prefs.lastFamilySync < weekAgo) {
                    val fams = prefs.families
                    fams.forEachIndexed { i, fam ->
                        progress("MalwareBazaar: famiglia $fam (${i + 1}/${fams.size})")
                        try {
                            added += db.insertHashes(mb.family(fam))
                        } catch (e: MalwareBazaarClient.AuthError) {
                            throw e
                        } catch (e: Exception) {
                            errors += "$fam: ${e.message}"
                        }
                        Thread.sleep(300) // rispetto del "fair use" dell'API
                    }
                    prefs.lastFamilySync = System.currentTimeMillis()
                }
            } catch (e: Exception) {
                errors += "MalwareBazaar: ${e.message}"
            }
        }

        // 2) Liste di hash aggiuntive (testo o formato ClamAV .hsb/.hdb)
        for (url in prefs.extraHashUrls) {
            try {
                progress("Lista hash: ${url.substringAfterLast('/')}")
                val source = url.substringAfterLast('/').ifEmpty { url }
                val entries = HashListParser.parse(Http.get(url))
                added += db.insertHashes(entries.map { HashRecord(it.hash, it.type, it.name ?: "Malware ($source)", source) })
            } catch (e: Exception) {
                errors += "${url.substringAfterLast('/')}: ${e.message}"
            }
        }

        // 3) Regole YARA Forge: il pacchetto esce una volta a settimana, quindi si riscarica solo ogni 7 giorni.
        val names = HashSet<String>()
        val weekAgoRules = System.currentTimeMillis() - TimeUnit.DAYS.toMillis(7)
        if (prefs.useDefaultRules) {
            names += RuleStore.FORGE_FILE
            if (!store.has(RuleStore.FORGE_FILE) || prefs.lastForgeSync < weekAgoRules) {
                try {
                    progress("Regole YARA Forge…")
                    // Il pacchetto (decine di MB di regole, quasi tutte per Windows) si legge mentre si scarica,
                    // una regola alla volta: in memoria restano solo quelle per Android.
                    val sel = YaraForge.Selector()
                    java.util.zip.ZipInputStream(java.io.BufferedInputStream(Http.resumableStream(RuleStore.FORGE_URL), 1 shl 16)).use { zip ->
                        while (true) {
                            val e = zip.nextEntry ?: break
                            if (!e.name.endsWith(".yar")) continue
                            // Il lettore non va chiuso: chiuderebbe l'intero ZIP.
                            val r = zip.bufferedReader(Charsets.UTF_8)
                            while (true) sel.line(r.readLine() ?: break)
                        }
                    }
                    val android = sel.result()
                    if (android.isBlank()) throw IllegalStateException("nessuna regola Android nel pacchetto")
                    store.save(RuleStore.FORGE_FILE, android)
                    prefs.lastForgeSync = System.currentTimeMillis()
                    DiagLog.log("firme", "YARA Forge scaricato: ${android.length / 1024} KB di regole Android")
                } catch (e: Exception) {
                    errors += "YARA Forge: ${e.message}"
                }
            }
        }
        for (url in prefs.extraRuleUrls) {
            val name = fileNameFor(url)
            names += name
            try {
                progress("Regole aggiuntive: $name")
                val text = Http.get(url, 8 * 1024 * 1024)
                val parsed = YaraParser(text).parse()
                if (parsed.rules.isEmpty() && parsed.skipped.isEmpty()) throw IllegalStateException("nessuna regola nel file")
                store.save(name, text)
            } catch (e: Exception) {
                if (errors.size < 20) errors += "$name: ${e.message}" // si tiene la copia precedente, se esiste
            }
        }
        store.retainOnly(names) // toglie anche le vecchie regole Yara-Rules delle versioni precedenti

        // 4) Indicatori di app spia (file piccolo: a ogni aggiornamento)
        try {
            progress("Indicatori di app spia…")
            val yaml = Http.get(RuleStore.INDICATORS_URL, 8 * 1024 * 1024)
            if (Indicators.parse(yaml).packages.size < 50) throw IllegalStateException("file degli indicatori non valido")
            store.saveIndicators(yaml)
        } catch (e: Exception) {
            errors += "Indicatori: ${e.message}"
        }
        // 5) Link e domini malevoli (protezione dai link truffa)
        val links = try {
            LinkListUpdater.run(ctx, errors, progress)
        } catch (e: Exception) {
            errors += "Elenchi dei link: ${e.message}"; 0
        }

        val engine = store.engine()
        if (engine.ruleCount > 0) {
            val n = db.removeYaraThreatsNotIn(engine.ruleNames - prefs.disabledRules)
            if (n > 0) DiagLog.log("scan", "Tolte $n segnalazioni di regole non più attive")
        }

        val ind = store.indicators()
        val result = Result(added, db.hashCount(), store.files().size, engine.ruleCount, errors, (ind?.packages?.size ?: 0) + (ind?.certificates?.size ?: 0), links)
        prefs.lastUpdate = System.currentTimeMillis()
        prefs.lastUpdateResult = result.summary()
        DiagLog.log("firme", result.summary())
        errors.forEach { DiagLog.log("firme", "Problema: $it") }
        return result
    }

    private fun fileNameFor(url: String): String {
        val last = url.substringAfterLast('/').substringBefore('?')
        return if (last.endsWith(".yar") || last.endsWith(".yara")) last else "$last.yar"
    }
}
