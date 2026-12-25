package it.bbshield.antivirus.update

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import com.google.android.play.core.appupdate.AppUpdateManagerFactory
import com.google.android.play.core.appupdate.AppUpdateOptions
import com.google.android.play.core.install.model.AppUpdateType
import com.google.android.play.core.install.model.UpdateAvailability

/**
 * Versione per Google Play: gli aggiornamenti arrivano solo dal Play Store (regola di Google).
 * Il pulsante usa il sistema ufficiale di aggiornamento dall'interno dell'app.
 */
object AppUpdater {

    private const val REQ_UPDATE = 4711

    fun check(act: Activity) {
        val manager = AppUpdateManagerFactory.create(act)
        manager.appUpdateInfo
            .addOnSuccessListener { info ->
                if (act.isFinishing) return@addOnSuccessListener
                val available = info.updateAvailability() == UpdateAvailability.UPDATE_AVAILABLE ||
                    info.updateAvailability() == UpdateAvailability.DEVELOPER_TRIGGERED_UPDATE_IN_PROGRESS
                if (available && info.isUpdateTypeAllowed(AppUpdateType.IMMEDIATE)) {
                    manager.startUpdateFlowForResult(info, act, AppUpdateOptions.newBuilder(AppUpdateType.IMMEDIATE).build(), REQ_UPDATE)
                } else if (available) {
                    openStore(act)
                } else {
                    message(act, "Hai già la versione più recente di Dottor B Shield.")
                }
            }
            .addOnFailureListener {
                // Succede se l'app non è stata installata dal Play Store: si apre la sua pagina.
                if (!act.isFinishing) openStore(act)
            }
    }

    private fun openStore(act: Activity) {
        val pkg = act.packageName
        try {
            act.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("market://details?id=$pkg")))
        } catch (e: Exception) {
            try { act.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://play.google.com/store/apps/details?id=$pkg"))) } catch (_: Exception) { }
        }
    }

    private fun message(act: Activity, m: String) {
        AlertDialog.Builder(act).setTitle("Aggiornamenti").setMessage(m).setPositiveButton("OK", null).show()
    }
}
