package io.github.miron404.apksigner.ui

import android.os.Build
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toBitmap
import io.github.miron404.apksigner.core.IdentityMeta
import io.github.miron404.apksigner.core.InstalledApplication
import io.github.miron404.apksigner.core.SigningProfiles

internal const val SHARING_WARNING =
    "Sharing this pair increases the impact of a key compromise and can make these apps trust one another for " +
        "signature-level permissions. Shared UID apps require separate review. Keep each source key and an encrypted backup."

internal const val HYBRID_COMPATIBILITY =
    "Android 17+ verifies both signatures. Android 16 and earlier verify only the classical fallback."

@Composable
internal fun ApplicationDetails(app: InstalledApplication, status: String? = null, showHistory: Boolean = false) {
    val image = remember(app.icon) { app.icon?.let { runCatching { it.toBitmap(48, 48).asImageBitmap() }.getOrNull() } }
    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        image?.let { Image(it, contentDescription = null, modifier = Modifier.size(36.dp)) }
        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(app.label, style = MaterialTheme.typography.titleSmall)
            Text(app.packageName, style = MaterialTheme.typography.bodySmall)
            Text("${app.versionName ?: "Version"} · ${app.versionCode}", style = MaterialTheme.typography.bodySmall)
            app.certificates?.current.orEmpty().forEach {
                LabeledValue("Current certificate SHA-256", it, monospace = true)
            }
            if (showHistory) app.certificates?.history.orEmpty()
                .filterNot { it in app.certificates?.current.orEmpty() }.forEach {
                    LabeledValue("Historical certificate SHA-256", it, monospace = true)
                }
            status?.let { Text(it, style = MaterialTheme.typography.labelMedium) }
        }
    }
}

@Composable
internal fun SharedIdentitySummary(
    owner: IdentityMeta,
    identities: List<IdentityMeta>,
    installed: List<InstalledApplication>,
    showProfiles: Boolean = false,
) {
    val profiles = identities.filter { it.hybridOwnerId == owner.id }
    val packages = profiles.flatMap { it.packages }.toSet()
    val completed = installed.count { app ->
        app.packageName in packages && profiles.any {
            app.packageName in it.packages &&
                SigningProfiles.status(app, it, Build.VERSION.SDK_INT) ==
                io.github.miron404.apksigner.core.MigrationStatus.Completed
        }
    }
    KeyValueRow("Identity", owner.label)
    KeyValueRow("Classical", "${owner.algorithm} ${owner.keySize}")
    KeyValueRow("Post-quantum", owner.migration?.postQuantum?.algorithm.orEmpty())
    LabeledValue("Classical certificate SHA-256", owner.fingerprintSha256, monospace = true)
    owner.migration?.postQuantum?.let { LabeledValue("ML-DSA certificate SHA-256", it.fingerprint, monospace = true) }
    KeyValueRow("Signing profiles", profiles.size.toString())
    KeyValueRow("Known applications", packages.size.toString())
    KeyValueRow("Confirmed installed", "$completed of ${packages.size}")
    if (showProfiles) profiles.forEach { profile ->
        Text(profile.label, style = MaterialTheme.typography.titleSmall)
        profile.migration?.history?.dropLast(1)?.forEach {
            val sourceLabel = identities.firstOrNull { identity -> identity.fingerprintSha256 == it.fingerprint }?.label
            LabeledValue(sourceLabel ?: "Source signing certificate", it.fingerprint, monospace = true)
        }
        profile.packages.sorted().forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
    }
    Text(HYBRID_COMPATIBILITY)
    if (owner.sharedUidScope == null) Text(SHARING_WARNING)
}
