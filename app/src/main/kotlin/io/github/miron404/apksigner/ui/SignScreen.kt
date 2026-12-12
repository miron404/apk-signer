package io.github.miron404.apksigner.ui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun SignScreen(vaultModel: VaultViewModel, signModel: SignViewModel, onBack: () -> Unit) {
    val vault by vaultModel.state.collectAsStateWithLifecycle()
    val state by signModel.state.collectAsStateWithLifecycle()
    val snackbar = remember { SnackbarHostState() }
    MessageEffect(state.message, state.error, snackbar, signModel::consumeMessage)

    val pickApk = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let(signModel::loadApk)
    }
    val saveApk = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/vnd.android.package-archive")
    ) { uri: Uri? -> uri?.let(signModel::saveSignedApk) }
    val saveIdsig = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri: Uri? -> uri?.let(signModel::saveIdsig) }

    LaunchedEffect(vault.incomingApk, state.busy) {
        if (state.busy != null) return@LaunchedEffect
        vault.incomingApk?.let { uri ->
            signModel.loadApk(uri)
            vaultModel.consumeIncomingApk()
        }
    }

    val selected = vault.identities.firstOrNull { it.id == state.selectedIdentityId }
    val busy = state.busy != null
    var confirmSigning by remember { mutableStateOf(false) }
    if (confirmSigning && selected != null) {
        val self = state.selfUpdate
        ConfirmDialog(
            title = when {
                self -> "Sign APK Signer's update?"
                selected.sharedUidScope != null -> "Sign a shared UID update?"
                else -> "Sign with a rotated identity?"
            },
            body = if (self) {
                "Keep a verified encrypted backup before proceeding. APK Signer checks the installed certificate, " +
                    "version code, and the output's update lineage for this device. Install the result as an update." +
                    if (selected.migration?.postQuantum != null) " A dedicated hybrid pair limits the impact of compromise." else ""
            } else if (selected.sharedUidScope != null) {
                "The update targets ${selected.packages.singleOrNull()} and keeps signature-permission trust " +
                    "for its original certificate. Confirm the APK's provenance and keep verified backups of the " +
                    "vault and app data. Install the result as an update and check that management still works."
            } else {
                if (state.evidence?.report?.unsigned == true) {
                    "This APK is unsigned. A package name or saved profile does not prove where it came from. " +
                        "Confirm the APK's provenance before using the selected signing history."
                } else {
                    "The APK will use the selected lineage. Check the original certificate and supported Android versions " +
                        "before distributing the update."
                }
            },
            confirmLabel = if (self) "Backed up · sign update" else "Sign update",
            onConfirm = {
                confirmSigning = false
                signModel.sign(selected, selfUpdateConfirmed = self, migrationConfirmed = true)
            },
            onDismiss = { confirmSigning = false },
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Sign an APK") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
        // Pinned rather than placed in the scrolling content: Scaffold stacks the snackbar above
        // the bottom bar, so transient feedback can never sit on top of the primary action.
        bottomBar = {
            if (state.signedReady && !busy) {
                Surface(tonalElevation = 3.dp) {
                    Column(
                        Modifier
                            .fillMaxWidth()
                            .navigationBarsPadding()
                            .padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Button(
                            onClick = { saveApk.launch(state.suggestedName) },
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text("Save signed APK") }
                        if (state.idsigReady) {
                            OutlinedButton(
                                onClick = { saveIdsig.launch(state.suggestedName + ".idsig") },
                                modifier = Modifier.fillMaxWidth(),
                            ) { Text("Save .idsig (v4)") }
                        }
                    }
                }
            }
        },
    ) { padding ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            if (busy) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
                Text(state.busy.orEmpty(), style = MaterialTheme.typography.labelMedium)
            }

            SectionCard("Input") {
                OutlinedButton(
                    // Ask for everything rather than for APK media types. Whether a document
                    // provider reports an .apk as application/vnd.android.package-archive or falls
                    // back to application/octet-stream depends on which provider serves the
                    // listing, so a media-type filter hides real APKs in some folders. The file is
                    // parsed after selection anyway, which is a stricter check than its extension.
                    enabled = !busy,
                    onClick = { pickApk.launch(arrayOf("*/*")) },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(state.sourceName ?: "Choose an APK") }

                Text(
                    "You can also open an APK with this app, or share one to it, from a file manager.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                state.apkInfo?.let { info ->
                    KeyValueRow("Package", info.packageName ?: "unknown")
                    KeyValueRow("Version code", info.versionCode.toString())
                    KeyValueRow("Min SDK", info.minSdkVersion.toString())
                    if (info.debuggable) {
                        Text(
                            "This APK is marked debuggable.",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                }
            }

            SectionCard("Signing profile") {
                FilterChip(selected = state.automatic, enabled = !busy, onClick = { signModel.setAutomatic(!state.automatic) },
                    label = { Text("Automatically select signing profile") })
                if (state.automatic && state.apkInfo != null) {
                    Text(when {
                        state.evidence?.report?.unsigned == true ->
                            "Unsigned APK. Saved package associations are not cryptographic evidence."
                        state.evidence?.certificates == null -> "Unable to verify the APK certificate"
                        state.candidateIds.isEmpty() -> "No matching signing profile. Turn off automatic selection to choose explicitly."
                        state.candidateIds.size > 1 -> "Several profiles match. Select the signing history to use."
                        else -> "Certificate verified · matching signing profile"
                    })
                }
                if (vault.identities.isEmpty()) {
                    Text(
                        "Create a signing identity first.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                vault.identities.filter { !state.automatic || it.id in state.candidateIds }.forEach { identity ->
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(
                            enabled = !busy,
                            selected = identity.id == state.selectedIdentityId,
                            onClick = { signModel.selectIdentity(identity.id) },
                        )
                        Column {
                            Text(identity.label, style = MaterialTheme.typography.bodyLarge)
                            Text(
                                "${identity.algorithm} ${identity.keySize} · " +
                                    identity.fingerprintSha256.take(29),
                                style = MaterialTheme.typography.labelSmall
                                    .copy(fontFamily = FontFamily.Monospace),
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            identity.migration?.let { profile ->
                                Text("Source SHA-256 ${profile.fallbackFingerprint}", style = MaterialTheme.typography.labelSmall)
                                profile.postQuantum?.let { Text(HYBRID_COMPATIBILITY, style = MaterialTheme.typography.bodySmall) }
                            }
                        }
                    }
                }
            }

            SectionCard("Signature schemes") {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    SchemeChip("v1 (JAR)", state.schemes.v1) {
                        signModel.setSchemes(state.schemes.copy(v1 = it))
                    }
                    SchemeChip("v2", state.schemes.v2) {
                        signModel.setSchemes(state.schemes.copy(v2 = it))
                    }
                    if (selected?.migration == null) {
                        SchemeChip("v3", state.schemes.v3) {
                            signModel.setSchemes(state.schemes.copy(v3 = it))
                        }
                    } else {
                        SchemeChip("v3 / v3.1", selected = true, enabled = false) {}
                    }
                    val canUseV4 = selected?.migration?.postQuantum == null
                    SchemeChip("v4", state.schemes.v4 && canUseV4, enabled = canUseV4) {
                        signModel.setSchemes(state.schemes.copy(v4 = it))
                    }
                }
                Row(
                    Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Re-align entries", style = MaterialTheme.typography.bodyMedium)
                        Text(
                            "Equivalent to zipalign; keeps uncompressed libraries page aligned.",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(checked = state.realign, onCheckedChange = signModel::setRealign)
                }
                selected?.migration?.let { profile ->
                    Text(if (profile.postQuantum != null) {
                        "API 37 and later use v3.2 with ${profile.postQuantum.algorithm}. Earlier Android releases use classical signatures."
                    } else {
                        "API 33 and later use the rotated classical key. Earlier releases use the original key."
                    })
                }
                if (state.schemes.v4 && selected?.migration?.postQuantum == null) {
                    Text(
                        "v4 writes a separate .idsig file that must travel with the APK.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            Button(
                enabled = !busy && selected != null && state.apkInfo != null,
                onClick = {
                    selected?.let {
                        if (state.selfUpdate || it.migration != null) confirmSigning = true
                        else signModel.sign(it)
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Sign") }

            OutlinedButton(
                enabled = !busy && state.apkInfo != null,
                onClick = { signModel.verifyInput() },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Verify input APK") }

            state.report?.let { report ->
                SectionCard(
                    when {
                        state.signedReady -> "Signed and verified"
                        report.verified -> "Input APK verified"
                        else -> "Verification failed"
                    }
                ) {
                    KeyValueRow(
                        "Schemes",
                        listOfNotNull(
                            "v1".takeIf { report.v1 },
                            "v2".takeIf { report.v2 },
                            "v3.0".takeIf { report.v3 },
                            "v3.1".takeIf { report.v31 },
                            "v3.2".takeIf { report.v32 },
                            "v4".takeIf { report.v4 },
                        ).joinToString(", ").ifEmpty { "none" },
                    )
                    if (report.v32) Text("Both hybrid signers verified on the reported Android API range.")
                    report.schemeSigners.forEach { entry ->
                        val range = entry.minSdk?.let { min ->
                            val max = entry.maxSdk?.takeIf { it != Int.MAX_VALUE }?.toString() ?: "latest"
                            val preview = if (entry.targetsDevelopmentRelease) " (API $min preview)" else ""
                            val productionMin = if (entry.targetsDevelopmentRelease) min + 1 else min
                            " · API $productionMin–$max$preview"
                        }.orEmpty()
                        LabeledValue(entry.scheme + range, entry.signer?.fingerprintSha256 ?: "Unavailable", monospace = true)
                        entry.errors.forEach {
                            Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                        }
                        entry.warnings.forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
                    }
                    report.errors.forEach {
                        Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    }
                    report.warnings.take(10).forEach {
                        Text(
                            it,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SchemeChip(label: String, selected: Boolean, enabled: Boolean = true, onChange: (Boolean) -> Unit) {
    FilterChip(selected = selected, enabled = enabled, onClick = { onChange(!selected) }, label = { Text(label) })
}
