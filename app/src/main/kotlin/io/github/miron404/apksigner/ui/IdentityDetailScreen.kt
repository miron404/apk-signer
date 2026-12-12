package io.github.miron404.apksigner.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.TextButton
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import android.net.Uri
import io.github.miron404.apksigner.core.IdentityMeta
import io.github.miron404.apksigner.core.KeyAlgorithm
import io.github.miron404.apksigner.core.SigningMigration

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun IdentityDetailScreen(
    model: VaultViewModel,
    identityId: String,
    onBack: () -> Unit,
    onRotated: (String) -> Unit,
) {
    val state by model.state.collectAsStateWithLifecycle()
    val snackbar = remember { SnackbarHostState() }
    MessageEffect(state.message, state.error, snackbar, model::consumeMessage)

    val identity = state.identities.firstOrNull { it.id == identityId }
    var confirmDelete by remember { mutableStateOf(false) }
    var renaming by remember { mutableStateOf(false) }
    var rotating by remember { mutableStateOf(false) }
    var lineageSource by remember { mutableStateOf<Uri?>(null) }
    var lineageRoot by remember { mutableStateOf("") }
    var exportTarget by remember { mutableStateOf<Uri?>(null) }

    val createDocument = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/x-pkcs12")
    ) { uri -> exportTarget = uri }

    if (identity == null) {
        LaunchedBack(onBack)
        return
    }

    val profile = identity.migration
    val hybrid = profile?.postQuantum
    val isSelfUpdate = state.installedFingerprint == identity.fingerprintSha256 ||
        identity.label.equals("selfupdate", ignoreCase = true)
    val importDocument = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) {
        lineageSource = it
        lineageRoot = ""
    }
    val exportClassicalLineage = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { target -> target?.let { model.exportLineage(identity, it, postQuantum = false) } }
    val exportPqLineage = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { target -> target?.let { model.exportLineage(identity, it, postQuantum = true) } }

    if (rotating) {
        RotationDialog(identity, isSelfUpdate, onDismiss = { rotating = false }) { algorithm, pq, fingerprint, compatibility ->
            rotating = false
            model.rotateIdentity(identity, algorithm, pq, fingerprint, isSelfUpdate, compatibility, onRotated)
        }
    }
    lineageSource?.let { source ->
        AlertDialog(
            onDismissRequest = { lineageSource = null },
            title = { Text("Attach signing lineage") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("The lineage must start with the original certificate and end with this key. " +
                        "Import the original identity into the vault first. Check the original fingerprint " +
                        "against an independently verified copy of the app.")
                    OutlinedTextField(lineageRoot, { lineageRoot = it }, label = { Text("Original SHA-256 fingerprint") })
                }
            },
            confirmButton = {
                TextButton(enabled = lineageRoot.isNotBlank(), onClick = {
                    lineageSource = null
                    model.importLineage(identity, source, lineageRoot)
                }) { Text("Attach") }
            },
            dismissButton = { TextButton(onClick = { lineageSource = null }) { Text("Cancel") } },
        )
    }

    exportTarget?.let { target ->
        PassphraseDialog(
            title = "Protect the exported keystore",
            body = "The .p12 file is encrypted with PBKDF2-HMAC-SHA256 and AES-256. Anyone with " +
                "this file and the passphrase can sign as ${identity.label}.",
            confirmLabel = "Export",
            requireConfirmation = true,
            onConfirm = { passphrase ->
                exportTarget = null
                model.exportKeystore(identity, target, passphrase)
            },
            onDismiss = { exportTarget = null },
        )
    }

    if (renaming) {
        RenameDialog(
            currentLabel = identity.label,
            currentAlias = identity.alias,
            onConfirm = { label, alias ->
                renaming = false
                model.renameIdentity(identity, label, alias)
            },
            onDismiss = { renaming = false },
        )
    }

    if (confirmDelete) {
        ConfirmDialog(
            title = "Delete ${identity.label}?",
            body = "Deleting this identity removes its private keys from this vault. Updates that still " +
                "use this certificate, including updates for older Android versions, may become impossible. " +
                "Keep a verified encrypted backup before deleting.",
            confirmLabel = "Delete",
            onConfirm = {
                confirmDelete = false
                model.deleteIdentity(identity)
                onBack()
            },
            onDismiss = { confirmDelete = false },
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(identity.label) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                actions = {
                    IconButton(onClick = { renaming = true }) {
                        Icon(Icons.Default.Edit, contentDescription = "Rename")
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            if (state.busy != null) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
                Text(state.busy.orEmpty(), style = MaterialTheme.typography.labelMedium)
            }

            SectionCard("Certificate") {
                KeyValueRow("Subject", identity.dn.rfc2253())
                KeyValueRow("Alias", identity.alias)
                KeyValueRow("Key", "${identity.algorithm} ${identity.keySize}")
                KeyValueRow("Signature", identity.signatureAlgorithm)
                KeyValueRow("Serial", identity.serialNumberHex)
                KeyValueRow("Created", formatDate(identity.createdAt))
                KeyValueRow("Valid from", formatDate(identity.notBefore))
                KeyValueRow("Valid until", formatDate(identity.notAfter))
            }

            SectionCard("SHA-256 fingerprint") {
                LabeledValue("Certificate digest", identity.fingerprintSha256, monospace = true)
            }

            SectionCard("Key rotation / signing migration") {
                KeyValueRow("Schemes", when {
                    hybrid != null -> "v1, v2, v3.0, v3.1, v3.2"
                    profile != null -> "v1, v2, v3.0, v3.1, v4"
                    else -> "v1, v2, v3.0, v4"
                })
                KeyValueRow("Protection", if (hybrid == null) "Classical" else "Classical + ${hybrid.algorithm} on API 37+")
                profile?.let {
                    KeyValueRow("Rotation starts at", "Android API ${it.minimumSdk}")
                    it.history.forEachIndexed { index, cert ->
                        LabeledValue(
                            "Generation ${index + 1} · ${cert.algorithm} ${cert.keySize}",
                            cert.fingerprint, monospace = true,
                        )
                        KeyValueRow("Valid until", formatDate(cert.notAfter))
                        KeyValueRow("Capabilities", buildList {
                            if (cert.installedData) add("installed data")
                            if (cert.permission) add("signature permissions")
                            if (cert.sharedUid) add("shared UID")
                            if (cert.auth) add("auth")
                            if (cert.rollback) add("rollback")
                        }.joinToString())
                    }
                    hybrid?.let { cert ->
                        LabeledValue(cert.algorithm, cert.fingerprint, monospace = true)
                        KeyValueRow("Valid until", formatDate(cert.notAfter))
                    }
                    OutlinedButton(enabled = state.busy == null, onClick = {
                        exportClassicalLineage.launch("${identity.alias}-classical.lineage")
                    }) { Text("Export classical lineage") }
                    if (hybrid != null) {
                        OutlinedButton(enabled = state.busy == null, onClick = {
                            exportPqLineage.launch("${identity.alias}-pqc.lineage")
                        }) { Text("Export ML-DSA lineage") }
                    }
                }
                if (hybrid == null) {
                    Button(enabled = state.busy == null, onClick = { rotating = true }) { Text("Rotate signing key") }
                } else {
                    Text("Use an encrypted vault backup to export or restore the complete hybrid identity.")
                }
                if (profile == null) {
                    OutlinedButton(enabled = state.busy == null, onClick = {
                        importDocument.launch(arrayOf("*/*"))
                    }) { Text("Import classical lineage") }
                }
            }

            if (hybrid == null) SectionCard("Export") {
                Text(
                    "A PKCS#12 export is portable but only as strong as the passphrase you choose. " +
                        "Prefer the encrypted vault backup in Settings for moving to a new device.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedButton(
                    enabled = state.busy == null,
                    onClick = { createDocument.launch("${identity.alias}.p12") },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Export as PKCS#12") }
            }

            Button(
                enabled = state.busy == null,
                onClick = { confirmDelete = true },
                modifier = Modifier.fillMaxWidth(),
                colors = androidx.compose.material3.ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.errorContainer,
                    contentColor = MaterialTheme.colorScheme.onErrorContainer,
                ),
            ) { Text("Delete identity") }

            Text(
                identity.certificatePem,
                style = MaterialTheme.typography.labelSmall.copy(
                    fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                ),
                color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.8f),
            )
        }
    }
}

@Composable
private fun RotationDialog(
    identity: IdentityMeta,
    selfUpdate: Boolean,
    onDismiss: () -> Unit,
    onConfirm: (KeyAlgorithm, KeyAlgorithm?, String, Boolean) -> Unit,
) {
    var algorithm by remember { mutableStateOf(KeyAlgorithm.RSA_4096) }
    var hybrid by remember { mutableStateOf(false) }
    var pq by remember { mutableStateOf(KeyAlgorithm.ML_DSA_65) }
    var compatibility by remember { mutableStateOf(false) }
    var backedUp by remember { mutableStateOf(false) }
    var fingerprint by remember { mutableStateOf(if (selfUpdate) identity.fingerprintSha256 else "") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (selfUpdate) "Migrate APK Signer's installed signing key" else "Rotate signing key") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Export an encrypted vault backup in Settings before migration. Keep the original key for " +
                    "older devices. Check shared UID and signature-level permissions before distributing updates.")
                if (selfUpdate) {
                    LabeledValue("Selected SHA-256 fingerprint", identity.fingerprintSha256, monospace = true)
                    Text("APK Signer will check this fingerprint against its installed signing certificate.")
                } else {
                    OutlinedTextField(fingerprint, { fingerprint = it },
                        label = { Text("Installed certificate SHA-256") })
                }
                AlgorithmPicker(algorithm, KeyAlgorithm.classical) { algorithm = it }
                androidx.compose.material3.FilterChip(selected = hybrid, onClick = { hybrid = !hybrid },
                    label = { Text("Hybrid Post-Quantum") })
                if (hybrid) AlgorithmPicker(pq, KeyAlgorithm.hybridParameters, "Post-quantum parameter set") { pq = it }
                Text(if (hybrid) "Hybrid verification starts at API 37." else "Classical rotation starts at API 33.")
                if (identity.migration == null) {
                    androidx.compose.material3.FilterChip(selected = compatibility, onClick = { compatibility = !compatibility },
                        label = { Text("Shared UID / permissions compatibility") })
                    if (compatibility) Text("Grants shared UID and signature-permission capabilities to the old certificate. " +
                        "Only enable for apps that require them (such as Island/Insular). The old key retains additional trust; rollback stays disabled. " +
                        "Do not reuse this lineage for unrelated apps.")
                }
                Checkbox(checked = backedUp, onCheckedChange = { backedUp = it })
                Text("I have a verified backup")
            }
        },
        confirmButton = {
            TextButton(
                enabled = backedUp && SigningMigration.matchesFingerprint(fingerprint, identity.fingerprintSha256),
                onClick = { onConfirm(algorithm, pq.takeIf { hybrid }, fingerprint, compatibility) },
            ) { Text("Create successor") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

@Composable
private fun LaunchedBack(onBack: () -> Unit) {
    androidx.compose.runtime.LaunchedEffect(Unit) { onBack() }
}
