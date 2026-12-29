package org.kysecurity.drive

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.kysecurity.drive.core.DeviceKey

/**
 * Runs [SignInFlow] for the hosted service outside any screen: the app may be recreated behind the
 * browser. The main screen shows [working] and takes each [Outcome] once.
 */
internal object HostedSignIn {
    sealed interface Outcome {
        /** Open [url] in a browser that [Browsers] lists. */
        class Page(val url: String) : Outcome
        class Done(val first: Boolean) : Outcome
        class Failed(val error: Throwable) : Outcome
    }

    /** This app's client ID at the identity server. */
    private const val CLIENT = "kydrive"
    private const val CALLBACK = "/auth/android/callback"

    private val running = MutableStateFlow(false)
    val working: StateFlow<Boolean> = running.asStateFlow()

    private val pending = MutableStateFlow<Outcome?>(null)
    val outcome: StateFlow<Outcome?> = pending.asStateFlow()

    fun take(): Outcome? = pending.value.also { pending.value = null }

    fun start(context: Context) = run(context) { Outcome.Page(it.start()) }

    /** [link] came from outside: any app can send one, and one that isn't the answer changes nothing. */
    fun land(context: Context, link: String) {
        val first = lazy { SessionStore(context).load() == null }
        run(context) { flow ->
            first.value
            try {
                if (!flow.finish(link)) return@run null
                outageClock(context.applicationContext).answered()
                Outcome.Done(first.value)
            } finally {
                // Also when only the vault identity is missing: the link itself is there and is checked every hour.
                AccessCheckJob.keep(context.applicationContext)
            }
        }
    }

    /** Drops what is waiting to be shown. A sign-in that still runs finds its keys gone and stores nothing. */
    fun reset() {
        pending.value = null
    }

    private fun run(context: Context, step: (SignInFlow) -> Outcome?) {
        val app = context.applicationContext
        val flow = flow(app) ?: return
        if (!running.compareAndSet(expect = false, update = true)) return
        Work.launch {
            val outcome = runCatching { step(flow) }.getOrElse { Outcome.Failed(it) }
            running.value = false
            if (outcome != null) pending.value = outcome
        }
    }

    /** Null in a build without a hosted service. */
    private fun flow(app: Context): SignInFlow? {
        val origin = BuildConfig.HOSTED_SERVER.ifEmpty { return null }
        val keys = object : SigningKeys {
            override fun create(): Pair<String, DeviceKey> = DeviceSigningKey.create().let { it.alias to it }
            override fun load(alias: String): DeviceKey? = DeviceSigningKey.load(alias)
        }
        return SignInFlow(
            origin,
            SignInTrust(BuildConfig.IDENTITY_ORIGIN, CLIENT, origin + CALLBACK),
            browserSignIns ?: return null,
            SessionStore(app),
            keys,
            { deviceName(app) },
            { phoneTime(app) },
        ) { token, key, pins -> driveApi(origin, token, key, pins) }
    }
}
