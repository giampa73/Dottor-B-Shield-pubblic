package it.bbshield.antivirus.net

import android.content.Context
import it.bbshield.antivirus.data.DiagLog
import it.bbshield.antivirus.data.HashRecord
import it.bbshield.antivirus.data.Prefs
import it.bbshield.antivirus.data.SignatureDb
import java.io.FilterInputStream
import java.io.InputStream
import java.text.DateFormat
import java.util.Date
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Importa lo storico degli APK malevoli da MalwareBazaar: l'aggiornamento normale prende solo
 * gli ultimi 1.000 e alcune famiglie, mentre l'archivio completo contiene tutti i campioni
 * raccolti negli anni. Download grande, da fare una volta su Wi-Fi; poi bastano gli
 * aggiornamenti quotidiani. Il file è letto mentre si scarica, senza salvarlo.
 */
object BazaarImporter {

    /**
     * Da ottobre 2026 abuse.ch distribuisce le esportazioni solo con la Auth-Key dentro l'indirizzo:
     * https://mb-api.abuse.ch/v2/files/exports/<chiave>/<file>. Il nome del file dell'archivio completo
     * è indicato solo a chi ha fatto l'accesso al sito, quindi si provano i nomi più probabili e si
     * lascia la possibilità di incollare l'indirizzo esatto nelle impostazioni.
     */
    private const val BASE = "https://mb-api.abuse.ch/v2/files/exports/"
    private val CANDIDATES = listOf("full.csv.zip", "full.csv", "full.zip", "full.csv.gz")
    private val running = AtomicBoolean(false)

    /** Indirizzi da provare, con un'etichetta che non contiene la chiave (per registro e messaggi). */
    private fun targets(prefs: Prefs): List<Pair<String, String>> {
        val key = prefs.authKey
        val out = ArrayList<Pair<String, String>>()
        val custom = prefs.bazaarArchiveUrl
        if (custom.startsWith("https://")) {
            out += "indirizzo delle impostazioni" to custom.replace("YOUR-AUTH-KEY-HERE", key).replace("<AUTH-KEY>", key)
        }
        CANDIDATES.forEach { out += it to "$BASE$key/$it" }
        return out
    }

    /** Apre il primo indirizzo che risponde; restituisce (etichetta, stream). */
    private fun open(prefs: Prefs): Pair<String, InputStream> {
        if (prefs.authKey.isBlank()) throw IllegalStateException("manca la Auth-Key di abuse.ch")
        val failures = ArrayList<String>()
        for ((label, url) in targets(prefs)) {
            try {
                return label to Http.resumableStream(url)
            } catch (e: Http.HttpError) {
                failures += "$label → HTTP ${e.code}"
            }
        }
        throw IllegalStateException(
            "nessun indirizzo ha risposto (${failures.joinToString(", ")}). Accedi a bazaar.abuse.ch/export, " +
                "copia il link del \"Full data dump\" in formato CSV e incollalo nel campo qui sotto"
        )
    }

    /** Per il test di connessione: quale indirizzo risponde e come inizia il file. */
    fun probe(ctx: Context): String {
        val (label, stream) = open(Prefs(ctx))
        val head = ByteArray(80)
        val n = stream.use { it.read(head) }
        val start = String(head, 0, maxOf(n, 0), Charsets.ISO_8859_1).filter { it.code in 32..126 }.take(50)
        return "risponde $label; inizio del file: $start"
    }

    fun run(ctx: Context, progress: (String) -> Unit): String {
        if (!running.compareAndSet(false, true)) return "Importazione già in corso."
        return try {
            doRun(ctx.applicationContext, progress)
        } catch (e: Throwable) {
            DiagLog.log("archivio", "Errore: ${e.javaClass.simpleName}: ${e.message}")
            val why = if (e is java.io.IOException && e !is Http.HttpError)
                "la connessione si è interrotta più volte (${e.message ?: e.javaClass.simpleName}). Riprova con un Wi-Fi stabile: gli hash già importati restano"
            else e.message ?: e.javaClass.simpleName
            "Archivio MalwareBazaar non importato: $why. Gli hash già presenti restano validi."
        } finally {
            running.set(false)
        }
    }

    private fun doRun(ctx: Context, progress: (String) -> Unit): String {
        val prefs = Prefs(ctx)
        val db = SignatureDb.get(ctx)
        progress("Collegamento…")
        val (label, source) = open(prefs)
        DiagLog.log("archivio", "Avvio: risponde $label")
        var mb = 0L
        var added = 0
        var found = 0L
        val batch = ArrayList<HashRecord>(5000)
        val stats = Counting(source) { mb = it; progress("Scaricati $mb MB · $found APK trovati") }.use { input ->
            BazaarArchive.read(input) { sha, signature ->
                found++
                batch += HashRecord(sha, "sha256", signature?.let { "Android/$it" } ?: "Android/Malware", "MalwareBazaar")
                if (batch.size == 5000) { added += db.insertHashes(batch); batch.clear() }
            }
        }
        added += db.insertHashes(batch)
        if (stats.samples == 0L) throw IllegalStateException("il file ricevuto ($label) non contiene campioni: formato inatteso")
        val info = "${stats.apks} APK su ${stats.samples} campioni, importato il " +
            DateFormat.getDateInstance(DateFormat.SHORT).format(Date())
        prefs.bazaarArchive = info
        DiagLog.log("archivio", "Completato: $info, $added hash nuovi, $mb MB scaricati, ${stats.badLines} righe non lette")
        return "Archivio MalwareBazaar importato: ${stats.apks} APK malevoli noti, di cui $added nuovi (totale hash ${db.hashCount()})."
    }

    /** Conta i byte letti e avvisa a ogni megabyte. */
    private class Counting(src: InputStream, private val onMb: (Long) -> Unit) : FilterInputStream(src) {
        private var total = 0L
        private var lastMb = 0L
        private fun add(n: Int) {
            if (n <= 0) return
            total += n
            val mb = total shr 20
            if (mb != lastMb) { lastMb = mb; onMb(mb) }
        }
        override fun read(): Int = super.read().also { if (it >= 0) add(1) }
        override fun read(b: ByteArray, off: Int, len: Int): Int = super.read(b, off, len).also { add(it) }
    }
}
