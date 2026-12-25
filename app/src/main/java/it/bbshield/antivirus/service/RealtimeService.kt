package it.bbshield.antivirus.service

import it.bbshield.antivirus.data.DiagLog
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.FileObserver
import android.os.IBinder
import it.bbshield.antivirus.data.Prefs
import it.bbshield.antivirus.scan.ScanManager
import java.io.File
import java.util.concurrent.Executors

/**
 * Protezione in tempo reale: servizio in primo piano (con notifica fissa) che
 *  - analizza ogni app appena installata o aggiornata;
 *  - analizza i file appena scaricati nella cartella Download (se c'è l'accesso ai file).
 * Senza questo servizio, le nuove installazioni vengono comunque controllate
 * ogni 15 minuti circa da NewAppsJobService.
 */
class RealtimeService : Service() {

    private val executor = Executors.newSingleThreadExecutor()
    private var observer: FileObserver? = null
    private lateinit var scans: ScanManager

    private val packageReceiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context, intent: Intent) {
            val pkg = intent.data?.schemeSpecificPart ?: return
            if (pkg == packageName) return
            executor.execute {
                val f = scans.scanPackage(pkg)
                f?.let { Notifier.threat(this@RealtimeService, it) }
                val name = try { packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString() } catch (e: Exception) { pkg }
                Notifier.realtimeChecked(this@RealtimeService, name, f != null)
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        scans = ScanManager(this)
        running = true
        DiagLog.log("realtime", "Servizio avviato")
        val n = Notifier.realtime(this)
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(Notifier.ID_REALTIME, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(Notifier.ID_REALTIME, n)
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addDataScheme("package")
        }
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(packageReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(packageReceiver, filter)
        }
        startDownloadWatcher()
    }

    @Suppress("DEPRECATION")
    private fun startDownloadWatcher() {
        if (!scans.hasFileAccess()) return
        val dir = scans.downloadDir()
        if (!dir.isDirectory) return
        val mask = FileObserver.CLOSE_WRITE or FileObserver.MOVED_TO
        val obs = object : FileObserver(dir.path, mask) {
            override fun onEvent(event: Int, path: String?) {
                if (path == null) return
                val f = File(dir, path)
                executor.execute {
                    Thread.sleep(1500) // lascia finire eventuali scritture del browser
                    if (f.isFile) {
                        val r = scans.scanFile(f)
                        r?.let { Notifier.threat(this@RealtimeService, it) }
                        Notifier.realtimeChecked(this@RealtimeService, f.name, r != null)
                    }
                }
            }
        }
        obs.startWatching()
        observer = obs
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!Prefs(this).realtime) { stopSelf(); return START_NOT_STICKY }
        return START_STICKY
    }

    override fun onDestroy() {
        running = false
        DiagLog.log("realtime", "Servizio fermato")
        observer?.stopWatching()
        try { unregisterReceiver(packageReceiver) } catch (e: Exception) {}
        executor.shutdown()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        @Volatile var running = false

        fun sync(ctx: Context) {
            val i = Intent(ctx, RealtimeService::class.java)
            if (Prefs(ctx).realtime) {
                try { ctx.startForegroundService(i) } catch (e: Exception) {}
            } else {
                ctx.stopService(i)
            }
        }
    }
}
