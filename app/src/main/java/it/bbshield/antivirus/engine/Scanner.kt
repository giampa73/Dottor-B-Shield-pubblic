package it.bbshield.antivirus.engine

/** Esegue tutti i motori registrati (hash, regole, indicatori, punteggio di rischio) su un soggetto. */
class Scanner(val engines: List<ScanEngine>) {

    fun scan(subject: ScanSubject): List<Detection> = engines.flatMap { engine ->
        try {
            engine.scan(subject)
        } catch (e: OutOfMemoryError) {
            emptyList()
        } catch (e: Exception) {
            emptyList()
        }
    }
}
