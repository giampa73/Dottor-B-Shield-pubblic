package it.bbshield.antivirus.service

import it.bbshield.antivirus.data.DiagLog
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import it.bbshield.antivirus.data.Prefs
import it.bbshield.antivirus.net.SignatureUpdater
import it.bbshield.antivirus.scan.ScanManager
import java.util.concurrent.TimeUnit

/** Pianificazione dei lavori periodici con JobScheduler (API di sistema, sopravvive ai riavvii). */
object Jobs {

    private const val ID_UPDATE = 100
    private const val ID_NEW_APPS = 101

    /** Programma (o riprogramma, se i parametri sono cambiati) un lavoro periodico. */
    private fun ensure(ctx: Context, id: Int, service: Class<*>, intervalMs: Long, network: Boolean) {
        val js = ctx.getSystemService(JobScheduler::class.java)
        val cur = js.getPendingJob(id)
        if (cur != null && cur.intervalMillis == intervalMs && cur.isRequireBatteryNotLow) return
        val b = JobInfo.Builder(id, ComponentName(ctx, service))
            .setPeriodic(intervalMs)
            .setRequiresBatteryNotLow(true) // mai a batteria quasi scarica
            .setPersisted(true)
        if (network) b.setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
        js.schedule(b.build())
    }

    // Ogni lavoro è programmato separatamente: un errore su uno non blocca l'altro.
    fun schedule(ctx: Context) =
        ensure(ctx, ID_UPDATE, UpdateJobService::class.java, TimeUnit.HOURS.toMillis(24), network = true)

    /** Controllo di riserva delle nuove app (la protezione in tempo reale le vede subito). */
    fun scheduleNewApps(ctx: Context) =
        ensure(ctx, ID_NEW_APPS, NewAppsJobService::class.java, TimeUnit.MINUTES.toMillis(30), network = false)
}

/** Aggiornamento automatico giornaliero delle firme. */
class UpdateJobService : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        Thread {
            DiagLog.log("job", "Aggiornamento automatico avviato")
            val r = try { SignatureUpdater.run(this) } catch (e: Exception) { null }
            jobFinished(params, r == null)
        }.start()
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean = true
}

/**
 * Controllo delle nuove installazioni senza servizio in primo piano:
 * PackageManager.getChangedPackages() restituisce le app installate o aggiornate
 * dall'ultimo controllo.
 */
class NewAppsJobService : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        Thread {
            try { checkChangedPackages(this) } catch (e: Exception) {}
            jobFinished(params, false)
        }.start()
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean = false

    companion object {
        fun checkChangedPackages(ctx: Context) {
            val prefs = Prefs(ctx)
            val pm = ctx.packageManager
            val last = prefs.packageSequence
            val changed = pm.getChangedPackages(maxOf(last, 0))
            if (changed == null) {
                if (last < 0) prefs.packageSequence = 0
                return
            }
            if (last < 0) {
                // Primo avvio: si memorizza il punto di partenza senza analizzare tutto.
                prefs.packageSequence = changed.sequenceNumber
                return
            }
            val scans = ScanManager(ctx)
            DiagLog.log("job", "App cambiate dall'ultimo controllo: ${changed.packageNames}")
            for (pkg in changed.packageNames) {
                if (pkg == ctx.packageName) continue
                scans.scanPackage(pkg)?.let { Notifier.threat(ctx, it) }
            }
            prefs.packageSequence = changed.sequenceNumber
        }
    }
}
