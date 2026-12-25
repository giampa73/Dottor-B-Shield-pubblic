package it.bbshield.antivirus.update

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdaterVersionTest {
    @Test fun versionComparison() {
        assertTrue(AppUpdater.newer("v1.27", "1.26"))
        assertTrue(AppUpdater.newer("1.10", "1.9"))
        assertTrue(AppUpdater.newer("2.0", "1.99"))
        assertFalse(AppUpdater.newer("1.26", "1.26"))
        assertFalse(AppUpdater.newer("v1.9", "1.10"))
    }
}
