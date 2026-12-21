package rs.sergioribera.acequia

import android.os.Bundle
import android.os.Process
import android.view.View
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsAnimationCompat
import androidx.core.view.WindowInsetsCompat
import dev.istmo.runtime.IstmoGameActivity
import dev.istmo.runtime.IstmoRuntime

/**
 * The app's activity: istmo's [IstmoGameActivity], ending its process when
 * it is destroyed for good, and publishing the window's insets.
 *
 * winit never returns from its event loop, and GameActivity's `onDestroy`
 * waits for the Rust main loop to end, so in a process something else
 * keeps alive the main thread blocks for good (an ANR). The tunnel runs in
 * its own `:tunnel` process, so this one hosts no service and nothing is
 * lost by ending it before the teardown; a configuration change keeps it.
 *
 * Insets (system bars, keyboard, cutout) go to istmo's `istmo.safe_area`
 * stream in dp, with every frame of the keyboard's animation.
 *
 * istmo's runtime does both (`ExitOnDestroy`, `IstmoSafeArea`) from its
 * next published version on; this class can go then.
 */
class AcequiaActivity : IstmoGameActivity() {
    /** Inset animations running: their frames are published instead. */
    private var animating = 0

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // The surface view's insets listener is GameActivity's own.
        (mSurfaceView?.parent as? View)?.let { parent ->
            ViewCompat.setWindowInsetsAnimationCallback(
                parent,
                object : WindowInsetsAnimationCompat.Callback(DISPATCH_MODE_CONTINUE_ON_SUBTREE) {
                    override fun onPrepare(animation: WindowInsetsAnimationCompat) {
                        animating += 1
                    }

                    override fun onProgress(
                        insets: WindowInsetsCompat,
                        running: MutableList<WindowInsetsAnimationCompat>,
                    ): WindowInsetsCompat {
                        publish(insets)
                        return insets
                    }

                    override fun onEnd(animation: WindowInsetsAnimationCompat) {
                        animating = (animating - 1).coerceAtLeast(0)
                        ViewCompat.getRootWindowInsets(parent)?.let { publish(it) }
                    }
                },
            )
        }
    }

    override fun onApplyWindowInsets(v: View, insets: WindowInsetsCompat): WindowInsetsCompat {
        if (animating == 0) publish(insets)
        return super.onApplyWindowInsets(v, insets)
    }

    private fun publish(insets: WindowInsetsCompat) {
        val density = resources.displayMetrics.density
        val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
        val ime = insets.getInsets(WindowInsetsCompat.Type.ime())
        val cutout = insets.getInsets(WindowInsetsCompat.Type.displayCutout())
        IstmoRuntime.publishSafeArea(
            bars.top / density, bars.right / density, bars.bottom / density, bars.left / density,
            ime.top / density, ime.right / density, ime.bottom / density, ime.left / density,
            cutout.top / density, cutout.right / density, cutout.bottom / density, cutout.left / density,
        )
    }

    override fun onDestroy() {
        if (!isChangingConfigurations) {
            Process.killProcess(Process.myPid())
        }
        super.onDestroy()
    }
}
