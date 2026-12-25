package it.bbshield.antivirus.engine.links

import it.bbshield.antivirus.net.BazaarArchive
import java.io.BufferedReader
import java.io.File

/**
 * Costruisce l'insieme dei link malevoli completi da un elenco (un link per riga, come OpenPhish)
 * o da un CSV con una colonna "url" (come URLhaus). Si confronta il link intero, non il sito:
 * molti link malevoli stanno su siti legittimi violati, che non vanno bloccati per intero.
 *
 * Eccezione: sulle piattaforme dove ogni sottodominio appartiene a una sola persona
 * (es. qualcosa.pages.dev, qualcosa.netlify.app) il sottodominio intero è del truffatore,
 * quindi viene salvato anche come sito in [hostsOut].
 */
object UrlListBuilder {

    class Result(val urls: Int, val hosts: Int)

    /** Piattaforme in cui ogni sottodominio è un sito a sé, di un solo proprietario. */
    val SINGLE_OWNER_PLATFORMS = setOf(
        "pages.dev", "workers.dev", "r2.dev", "web.app", "firebaseapp.com", "vercel.app", "netlify.app", "github.io",
        "gitlab.io", "glitch.me", "herokuapp.com", "webflow.io", "weebly.com", "weeblysite.com", "wixsite.com",
        "000webhostapp.com", "godaddysites.com", "square.site", "blogspot.com", "duckdns.org", "ngrok-free.app",
        "azurewebsites.net", "appspot.com", "framer.app", "replit.app", "surge.sh", "onrender.com",
    )

    fun build(reader: BufferedReader, urlsOut: File, hostsOut: File?, csv: Boolean): Result {
        val urls = LongList(1 shl 12)
        val hosts = LongList(256)
        var urlColumn = 2 // URLhaus: id, dateadded, url, ...
        while (true) {
            val line = reader.readLine() ?: break
            if (line.isBlank()) continue
            val raw = if (csv) {
                if (line.startsWith("#")) {
                    if ("url" in line) BazaarArchive.split(line.trimStart('#', ' ')).indexOf("url").takeIf { it >= 0 }?.let { urlColumn = it }
                    continue
                }
                BazaarArchive.split(line).getOrNull(urlColumn) ?: continue
            } else {
                if (line.startsWith("#")) continue
                line.trim()
            }
            val norm = LinkTools.normalize(raw) ?: continue
            urls.add(LinkTools.fnv64(norm))
            if ('?' in norm) urls.add(LinkTools.fnv64(norm.substringBefore('?').trimEnd('/')))
            if (hostsOut != null) {
                val host = LinkTools.host(raw) ?: continue
                val parent = host.substringAfter('.', "")
                if (parent in SINGLE_OWNER_PLATFORMS && host.count { it == '.' } == parent.count { it == '.' } + 1) {
                    hosts.add(LinkTools.fnv64(host.removePrefix("www.")))
                }
            }
        }
        HashSetFile.write(urlsOut, urls.data, urls.size)
        if (hostsOut != null) HashSetFile.write(hostsOut, hosts.data, hosts.size)
        return Result(urls.size, hosts.size)
    }
}
