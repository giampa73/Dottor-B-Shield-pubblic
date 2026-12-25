package it.bbshield.antivirus

/**
 * Versione da distribuire (Play Store e chiunque altro): la Diagnostica non ha nessun ingresso
 * e la sua schermata si chiude subito. Non contiene impronte di password.
 */
object DevAccess {
    const val DEV_CODE = ""
    val LOCKED: Boolean = false
    const val PUBLIC_BUILD = true
}
