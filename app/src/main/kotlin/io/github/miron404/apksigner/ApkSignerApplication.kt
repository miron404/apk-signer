package io.github.miron404.apksigner

import android.app.Application
import android.content.Context
import io.github.miron404.apksigner.core.AppSettings
import io.github.miron404.apksigner.core.ApksigCertificates
import io.github.miron404.apksigner.core.Bc
import io.github.miron404.apksigner.core.MasterKey
import io.github.miron404.apksigner.core.SystemAuthenticator
import io.github.miron404.apksigner.core.Vault
import java.io.File

/** Hand-rolled service locator; the graph is small enough that a DI framework would be noise. */
class AppContainer(context: Context) {
    val settings = AppSettings(context)
    val authenticator = SystemAuthenticator()
    val masterKey = MasterKey(authenticator)
    val vault = Vault(File(context.filesDir, "vault"), masterKey, settings)
}

class ApkSignerApplication : Application() {

    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        // Android's built-in "BC" provider is a stripped subset; swap in the full build before any
        // crypto runs so PKCS#12 writing and certificate building resolve to it.
        Bc.install()
        ApksigCertificates.install()
        container = AppContainer(this)
        // A process death can interrupt cleanup of private APKs staged by the file pickers.
        cacheDir.listFiles()?.filter {
            (it.isFile && it.name.startsWith("certificate-") && it.extension == "apk") ||
                (it.isDirectory && (it.name.startsWith("bulk-") || it.name.startsWith("signing-")))
        }?.forEach { it.deleteRecursively() }
        // Finish any rekey that a previous run was interrupted mid-way through.
        runCatching { container.vault.repair() }
    }
}

val Context.container: AppContainer
    get() = (applicationContext as ApkSignerApplication).container
