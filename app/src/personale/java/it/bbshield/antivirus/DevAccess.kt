package it.bbshield.antivirus

/**
 * Accesso riservato alla Diagnostica.
 *
 * DEV_CODE è l'impronta (PBKDF2, non reversibile) della password dello sviluppatore.
 *  - Vuoto: chi apre la Diagnostica per primo sceglie la password (uso personale).
 *  - Valorizzato: vale solo quella password, non se ne può creare o cambiare un'altra,
 *    e l'ingresso alla Diagnostica non è visibile (7 tocchi sul numero di versione).
 *    È la copia personale dello sviluppatore.
 * Il codice si ottiene dalla Diagnostica stessa ("Codice sviluppatore"): la password
 * non esce mai dal dispositivo. Usare una password lunga: l'impronta è dentro l'APK.
 *
 * Il codice può contenere due impronte separate da '|': password e codice di recupero.
 * Il codice di recupero viene generato quando si sceglie la password (solo nelle versioni non
 * riservate) e lo sviluppatore se lo invia per email: serve se la password viene dimenticata.
 */
object DevAccess {
    const val DEV_CODE = "v2:300000:1be30b80f4bb85c1f464d5df39358881:20a7c6fbf4b177506b659c6792872260b1691a3149bce3baf11af0c489a5e1a1|v2:300000:d3d8963706a5ad510515a5ec223ee1a5:f248f3144ea4abbcd114258e3c7ff25e49ba7016dffe2abd42b704457e81c4ff"
    val LOCKED: Boolean = DEV_CODE.isNotEmpty()

    /** Versione personale: la Diagnostica esiste (vedi la variante "pubblica" in app/src/pubblica). */
    const val PUBLIC_BUILD = false
}
