package it.bbshield.antivirus.net

import android.content.Context
import android.net.ConnectivityManager
import it.bbshield.antivirus.data.DiagLog
import it.bbshield.antivirus.data.LinkStore
import it.bbshield.antivirus.data.Prefs
import it.bbshield.antivirus.engine.links.DomainListBuilder
import it.bbshield.antivirus.engine.links.HashSetFile
import it.bbshield.antivirus.engine.links.UrlListBuilder
import java.io.BufferedInputStream
import java.io.InputStream
import java.util.concurrent.TimeUnit
import java.util.zip.ZipInputStream

/**
 * Aggiorna gli elenchi di link e domini malevoli. Gli elenchi grandi si scaricano solo
 * su una rete senza limiti di traffico (Wi-Fi); quelli piccoli a ogni aggiornamento.
 */
object LinkListUpdater {

    /** Feed comunitario di OpenPhish (uso non commerciale), copia ufficiale su GitHub aggiornata ogni 12 ore. */
    const val OPENPHISH_URL = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
    /** URLhaus di abuse.ch: link che distribuiscono malware. Richiede la Auth-Key nell'indirizzo. */
    fun urlhausUrl(key: String) = "https://urlhaus-api.abuse.ch/v2/files/exports/$key/recent.csv"

    private val FULL_EVERY = TimeUnit.DAYS.toMillis(3)
    private val URLHAUS_EVERY = TimeUnit.HOURS.toMillis(20)

    /** Restituisce quanti domini e link malevoli sono disponibili dopo l'aggiornamento. */
    fun run(ctx: Context, errors: MutableList<String>, progress: (String) -> Unit): Int {
        val prefs = Prefs(ctx)
        val store = LinkStore(ctx)
        val now = System.currentTimeMillis()
        val metered = ctx.getSystemService(ConnectivityManager::class.java)?.isActiveNetworkMetered ?: true

        // 1) Elenco completo dei domini di phishing: ogni 3 giorni, solo su Wi-Fi.
        val full = store.file(LinkStore.PHISHDB)
        if (!full.isFile || now - prefs.lastPhishFull > FULL_EVERY) {
            if (metered) {
                if (!full.isFile) errors += "Elenco dei domini di phishing (circa 11 MB): verrà scaricato alla prossima connessione Wi-Fi"
            } else {
                try {
                    progress("Domini di phishing (circa 11 MB)…")
                    val r = PhishingDatabase.open(PhishingDatabase.ACTIVE).bufferedReader(Charsets.UTF_8).use { DomainListBuilder.build(it, full) }
                    if (r.kept < 10_000) throw IllegalStateException("elenco troppo corto (${r.kept} domini)")
                    store.file(LinkStore.PHISHDB_NEW).delete() // i nuovi arrivi sono già compresi
                    prefs.lastPhishFull = now
                    DiagLog.log("link", "Domini di phishing: ${r.kept} (escluse ${r.removedPlatforms} piattaforme condivise, ${r.removedProtected} domini protetti)")
                } catch (e: Exception) {
                    errors += "Domini di phishing: ${e.message}"
                }
            }
        }
        // 2) Nuovi domini del giorno: si accumulano fino al prossimo elenco completo.
        try {
            val newFile = store.file(LinkStore.PHISHDB_NEW)
            PhishingDatabase.open(PhishingDatabase.NEW_TODAY).bufferedReader(Charsets.UTF_8).use {
                DomainListBuilder.build(it, newFile, HashSetFile.readAll(newFile))
            }
        } catch (e: Exception) {
            errors += "Nuovi domini di phishing: ${e.message}"
        }
        // 3) OpenPhish: file piccolo, a ogni aggiornamento.
        try {
            progress("Link di phishing (OpenPhish)…")
            val text = Http.get(OPENPHISH_URL, 8 * 1024 * 1024)
            val r = UrlListBuilder.build(text.reader().buffered(), store.file(LinkStore.OPENPHISH_URLS), store.file(LinkStore.OPENPHISH_HOSTS), csv = false)
            if (r.urls == 0) throw IllegalStateException("elenco vuoto")
        } catch (e: Exception) {
            errors += "OpenPhish: ${e.message}"
        }
        // 4) URLhaus: circa 16 MB, una volta al giorno, solo su Wi-Fi e con la Auth-Key.
        val uh = store.file(LinkStore.URLHAUS_URLS)
        if (prefs.authKey.isNotBlank() && !metered && (!uh.isFile || now - prefs.lastUrlhaus > URLHAUS_EVERY)) {
            try {
                progress("Link che scaricano malware (URLhaus)…")
                val r = openMaybeZipped(Http.resumableStream(urlhausUrl(prefs.authKey))).bufferedReader(Charsets.UTF_8).use {
                    UrlListBuilder.build(it, uh, null, csv = true)
                }
                if (r.urls == 0) throw IllegalStateException("il file ricevuto non contiene link")
                prefs.lastUrlhaus = now
                DiagLog.log("link", "URLhaus: ${r.urls} link")
            } catch (e: Exception) {
                // Il messaggio di errore non contiene l'indirizzo, quindi nemmeno la chiave.
                errors += "URLhaus: ${e.message}"
            }
        }
        LinkStore.invalidate()
        val c = store.checker()
        prefs.linkInfo = "${c.domainCount} domini e ${c.urlCount} link malevoli"
        return c.domainCount + c.urlCount
    }

    private fun openMaybeZipped(src: InputStream): InputStream {
        val b = BufferedInputStream(src, 1 shl 16)
        b.mark(4)
        val zipped = b.read() == 'P'.code && b.read() == 'K'.code
        b.reset()
        return if (zipped) ZipInputStream(b).also { it.nextEntry } else b
    }
}
