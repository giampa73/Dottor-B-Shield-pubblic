package it.bbshield.antivirus

import android.app.Application
import android.os.Build
import android.util.Log
import it.bbshield.antivirus.data.DiagLog
import it.bbshield.antivirus.service.Jobs
import it.bbshield.antivirus.service.Notifier
import java.io.File

class BBShieldApp : Application() {
    override fun onCreate() {
        super.onCreate()
        DiagLog.init(this)
        installCrashLog()
        // Nulla di ciò che segue deve poter impedire l'avvio dell'app.
        try { Notifier.createChannels(this) } catch (e: Throwable) { saveCrash(e, fatal = false) }
        try { Jobs.scheduleNewApps(this) } catch (e: Throwable) { saveCrash(e, fatal = false) }
        try { Jobs.schedule(this) } catch (e: Throwable) { saveCrash(e, fatal = false) }
    }

    /** Se l'app si chiude per un errore, lo salva: al prossimo avvio viene mostrato a schermo. */
    private fun installCrashLog() {
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { t, e ->
            saveCrash(e, fatal = true)
            previous?.uncaughtException(t, e)
        }
    }

    fun saveCrash(e: Throwable, fatal: Boolean) {
        try {
            val version = try { packageManager.getPackageInfo(packageName, 0).versionName } catch (x: Exception) { "?" }
            val trace = Log.getStackTraceString(e)
            DiagLog.log(if (fatal) "CRASH" else "errore", trace)
            // Solo le chiusure vere mostrano la schermata d'errore; gli altri errori vanno in un registro.
            val target = if (fatal) crashFile(this) else File(filesDir, "errori.txt")
            target.writeText(
                (if (fatal) "Chiusura per errore" else "Errore non bloccante") + "\n" +
                    "Dottor B Shield $version · Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})\n" +
                    "${Build.MANUFACTURER} ${Build.MODEL}\n\n" + trace
            )
        } catch (x: Throwable) {
        }
    }

    companion object {
        fun crashFile(app: Application): File = File(app.filesDir, "crash.txt")
    }
}
