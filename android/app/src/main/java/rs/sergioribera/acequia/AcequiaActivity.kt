package rs.sergioribera.acequia

import android.os.Process
import dev.istmo.runtime.IstmoGameActivity

/**
 * The app's activity: istmo's [IstmoGameActivity], ending its process when
 * it is destroyed for good.
 *
 * winit never returns from its event loop, and GameActivity's `onDestroy`
 * waits for the Rust main loop to end, so in a process something else
 * keeps alive the main thread blocks for good (an ANR). The tunnel runs in
 * its own `:tunnel` process, so this one hosts no service and nothing is
 * lost by ending it before the teardown; a configuration change keeps it.
 *
 * istmo's runtime does the same (`ExitOnDestroy`) from its next published
 * version on; this class can go then.
 */
class AcequiaActivity : IstmoGameActivity() {
    override fun onDestroy() {
        if (!isChangingConfigurations) {
            Process.killProcess(Process.myPid())
        }
        super.onDestroy()
    }
}
