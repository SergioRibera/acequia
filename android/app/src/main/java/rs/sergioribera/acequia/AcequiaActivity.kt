package rs.sergioribera.acequia

import android.os.Bundle
import android.os.Process
import android.view.View
import android.view.inputmethod.EditorInfo
import java.nio.ByteBuffer
import java.nio.ByteOrder
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsAnimationCompat
import androidx.core.view.WindowInsetsCompat
import com.google.androidgamesdk.gametextinput.State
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
 * Text from the on-screen keyboard reaches the interface as edits: winit
 * only maps key events on Android and drops GameActivity's text input
 * state, so every change of that state is published on the
 * `acequia.soft_keyboard` early queue as the characters removed from its
 * end and the text added there (`SoftKeyboard` in the Rust shell turns them
 * into Backspace presses and typed text). The editor action ("Done", "Go")
 * is published as a line break.
 *
 * istmo's runtime does the first two (`ExitOnDestroy`, `IstmoSafeArea`)
 * from its next published version on; this class can go then.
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

    /** The keyboard's text as last published. */
    private var typed = ""

    override fun stateChanged(newState: State, dismissed: Boolean) {
        // Not forwarded to GameActivity's native side: winit drops it there.
        val now = newState.text ?: ""
        var common = 0
        val shorter = minOf(typed.length, now.length)
        while (common < shorter && typed[common] == now[common]) common += 1
        // Never split a surrogate pair.
        if (common > 0 && Character.isHighSurrogate(now.getOrElse(common - 1) { ' ' })) common -= 1
        val removed = typed.codePointCount(common, typed.length)
        val added = now.substring(common)
        typed = now
        publishEdit(removed, added)
    }

    override fun onEditorAction(action: Int) {
        if (action != EditorInfo.IME_ACTION_NONE) publishEdit(0, "\n")
    }

    override fun onSoftwareKeyboardVisibilityChanged(visible: Boolean) {
        super.onSoftwareKeyboardVisibilityChanged(visible)
        if (!visible) {
            // Each time the keyboard opens it starts from an empty text.
            typed = ""
            setTextInputState(State("", 0, 0, -1, -1))
        }
    }

    private fun publishEdit(removed: Int, added: String) {
        if (removed == 0 && added.isEmpty()) return
        val text = added.toByteArray(Charsets.UTF_8)
        val payload = ByteBuffer.allocate(4 + text.size)
            .order(ByteOrder.LITTLE_ENDIAN)
            .putInt(removed)
            .put(text)
            .array()
        IstmoRuntime.publishEarlyQueue(SOFT_KEYBOARD_CHANNEL, SOFT_KEYBOARD_CAPACITY, payload)
    }

    override fun onDestroy() {
        if (!isChangingConfigurations) {
            Process.killProcess(Process.myPid())
        }
        super.onDestroy()
    }

    private companion object {
        const val SOFT_KEYBOARD_CHANNEL = "acequia.soft_keyboard"
        const val SOFT_KEYBOARD_CAPACITY = 256
    }
}
