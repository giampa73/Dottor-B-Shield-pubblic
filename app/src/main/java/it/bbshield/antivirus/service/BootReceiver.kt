package it.bbshield.antivirus.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** Dopo il riavvio (o l'aggiornamento di Dottor B Shield) riattiva lavori periodici e protezione. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        when (intent.action) {
            Intent.ACTION_BOOT_COMPLETED, Intent.ACTION_MY_PACKAGE_REPLACED -> {
                try { Jobs.scheduleNewApps(ctx) } catch (e: Exception) {}
                try { Jobs.schedule(ctx) } catch (e: Exception) {}
                RealtimeService.sync(ctx)
            }
        }
    }
}
