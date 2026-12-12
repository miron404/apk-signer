package io.github.miron404.apksigner.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import android.os.Build
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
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
import androidx.compose.material3.FilterChip
import androidx.compose.material3.RadioButton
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import android.net.Uri
import io.github.miron404.apksigner.core.ApkCertificateEvidence
import io.github.miron404.apksigner.core.IdentityMeta
import io.github.miron404.apksigner.core.RotationEvidence
import io.github.miron404.apksigner.core.SharedUidMigration
import io.github.miron404.apksigner.core.SigningProfiles
import kotlinx.coroutines.CancellationException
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

    LaunchedEffect(identityId) { model.scanInstalled() }
    if (rotating) {
        RotationDialog(identity, isSelfUpdate, model, state, onDismiss = { rotating = false }) {
                algorithm, pq, owner, evidence, sharing ->
            rotating = false
            model.rotateIdentity(identity, algorithm, pq, owner, evidence, isSelfUpdate, sharing, onRotated)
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

            if (hybrid != null && identity.keyOwnerId == null) {
                SectionCard(if (identity.sharedUidScope == null) "Shared hybrid identity" else "Dedicated shared UID profile") {
                    identity.sharedUidScope?.let { KeyValueRow("Shared UID", it) }
                    SharedIdentitySummary(identity, state.identities, state.installedApps.orEmpty(), showProfiles = true)
                }
            }
            SectionCard("Installed applications using this key") {
                OutlinedButton(onClick = { model.scanInstalled() }, enabled = !state.scanning) { Text("Refresh applications") }
                if (state.scanning) Text("Detecting certificate...")
                state.scanError?.let { Text("Application not visible · $it") }
                val apps = state.installedApps.orEmpty().mapNotNull { app ->
                    SigningProfiles.status(app, identity, Build.VERSION.SDK_INT)?.let { app to it }
                }
                if (apps.isEmpty() && !state.scanning) Text("No matching applications are visible in this Android profile.")
                val known = identity.packages - state.installedApps.orEmpty().map { it.packageName }.toSet()
                known.sorted().forEach { Text("$it · Application not visible") }
                apps.forEach { (app, status) ->
                    val applicationFingerprint = app.certificates?.singleCurrent
                    val signer = state.identities.firstOrNull { it.fingerprintSha256 == applicationFingerprint }
                    val pq = state.identities.firstNotNullOfOrNull {
                        it.migration?.postQuantum?.takeIf { cert -> cert.fingerprint == applicationFingerprint }
                    }
                    ApplicationDetails(app, status.label, showHistory = true)
                    KeyValueRow("Signing algorithm", pq?.algorithm ?: signer?.let { "${it.algorithm} ${it.keySize}" }
                        ?: app.certificates?.algorithms?.get(applicationFingerprint) ?: "Unknown")
                }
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
                    Button(enabled = state.busy == null, onClick = { rotating = true; model.scanInstalled() }) { Text("Rotate signing key") }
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
    model: VaultViewModel,
    state: VaultUiState,
    onDismiss: () -> Unit,
    onConfirm: (KeyAlgorithm, KeyAlgorithm?, IdentityMeta?, RotationEvidence, Boolean) -> Unit,
) {
    val ownPackage = androidx.compose.ui.platform.LocalContext.current.packageName
    var algorithm by remember { mutableStateOf(KeyAlgorithm.RSA_4096) }
    var hybrid by remember { mutableStateOf(false) }
    var pq by remember { mutableStateOf(KeyAlgorithm.ML_DSA_87) }
    var existing by remember { mutableStateOf(false) }
    var ownerId by remember { mutableStateOf<String?>(null) }
    var backedUp by remember { mutableStateOf(false) }
    var shared by remember { mutableStateOf(false) }
    var approvedSharedUidApp by remember { mutableStateOf<String?>(null) }
    var selfConfirmed by remember { mutableStateOf(false) }
    var mode by remember { mutableStateOf("Select installed application") }
    var fingerprint by remember { mutableStateOf("") }
    var selectedPackage by remember { mutableStateOf<String?>(null) }
    var showAllApps by remember { mutableStateOf(false) }
    var apkUri by remember { mutableStateOf<Uri?>(null) }
    var archive by remember { mutableStateOf<ApkCertificateEvidence?>(null) }
    var reading by remember { mutableStateOf(false) }
    var apkError by remember { mutableStateOf<String?>(null) }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri -> apkUri = uri }
    val owners = state.identities.filter { candidate ->
        candidate.hybridOwnerId == candidate.id && candidate.sharedUidScope == null && (selfUpdate || state.identities.none {
            it.hybridOwnerId == candidate.id &&
                SigningProfiles.isSelfUpdateIdentity(it, state.identities, ownPackage, state.installedFingerprint)
        })
    }
    val owner = owners.firstOrNull { it.id == ownerId }
    val apps = state.installedApps.orEmpty().filter { app ->
        if (selfUpdate) app.packageName == ownPackage else app.packageName != ownPackage &&
            (identity.fingerprintSha256 in app.certificates?.current.orEmpty() ||
                identity.fingerprintSha256 in app.certificates?.history.orEmpty())
    }
    val selectable = if (showAllApps && !selfUpdate) state.installedApps.orEmpty().filter {
        it.packageName != ownPackage
    } else apps
    val matches = apps.filter { app ->
        app.certificates?.matchesSource(identity) == true && !app.requiresSplits &&
            (app.sharedUserId == null || (!selfUpdate && SharedUidMigration.canRotate(app, identity, Build.VERSION.SDK_INT)))
    }
    LaunchedEffect(matches) {
        if (selectedPackage == null) selectedPackage = matches.singleOrNull()?.packageName
    }
    LaunchedEffect(apkUri) {
        archive = null
        apkError = null
        val uri = apkUri ?: return@LaunchedEffect
        reading = true
        try {
            archive = model.readApkCertificate(uri)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            apkError = error.message ?: "Unable to verify"
        } finally {
            reading = false
        }
    }
    val app = selectable.firstOrNull { it.packageName == selectedPackage }
    val sharedUidApp = app?.takeIf { mode == "Select installed application" && it.sharedUserId != null && it in matches }
    val reuse = existing && sharedUidApp == null
    val hybridMode = hybrid || sharedUidApp != null
    val apk = archive
    val proof = when (mode) {
        "Select installed application" -> matches.firstOrNull { it.packageName == selectedPackage }
            ?.takeIf { it.sharedUserId == null || approvedSharedUidApp == it.packageName }
            ?.let { RotationEvidence.Installed(it, sharedUidConfirmed = it.sharedUserId != null) }
        "Extract from APK" -> if (apk != null && SigningProfiles.matchesSource(apk, identity) &&
            !apk.info.requiresSplits && apk.info.sharedUserId == null
        ) RotationEvidence.Archive(requireNotNull(apkUri), apk) else null
        else -> RotationEvidence.Manual(fingerprint).takeIf {
            SigningMigration.matchesFingerprint(fingerprint, identity.fingerprintSha256)
        }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (selfUpdate) "Migrate APK Signer's installed signing key" else "Rotate signing key") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Export and verify an encrypted backup in Settings. Keep the original signing key for older Android versions.")
                if (!selfUpdate) listOf("Select installed application", "Extract from APK", "Enter manually").forEach { label ->
                    FilterChip(selected = mode == label, onClick = { mode = label }, label = { Text(label) })
                }
                when (mode) {
                    "Select installed application" -> {
                        if (state.scanning) Text("Detecting certificate...")
                        if (apps.isEmpty() && !state.scanning) Text("Application not visible")
                        if (!selfUpdate && state.installedApps.orEmpty().size > apps.size) {
                            FilterChip(selected = showAllApps, onClick = { showAllApps = !showAllApps },
                                label = { Text("Show all visible applications") })
                        }
                        LazyColumn(Modifier.heightIn(max = 240.dp)) {
                            items(selectable, key = { it.packageName }) { candidate ->
                                Row {
                                    RadioButton(selected = candidate.packageName == selectedPackage,
                                        onClick = { selectedPackage = candidate.packageName; approvedSharedUidApp = null })
                                    ApplicationDetails(candidate, when {
                                        candidate in matches && candidate.sharedUserId != null ->
                                            "Certificate matches identity · shared UID review"
                                        candidate in matches -> "Certificate matches identity"
                                        candidate.certificates?.singleCurrent == null -> "Unable to verify a single current signer"
                                        candidate.certificates.singleCurrent == identity.fingerprintSha256 ->
                                            "Unsupported migration or different signing history"
                                        identity.fingerprintSha256 in candidate.certificates.history -> "Historical certificate only"
                                        else -> "Certificate mismatch"
                                    })
                                }
                            }
                        }
                        app?.certificates?.singleCurrent?.let {
                            LabeledValue("Installed certificate SHA-256", it, monospace = true)
                        }
                    }
                    "Extract from APK" -> {
                        OutlinedButton(onClick = { picker.launch(arrayOf("*/*")) }) { Text("Choose APK") }
                        if (reading) Text("Detecting certificate...")
                        apkError?.let { Text(it) }
                        apk?.let {
                            Text(if (it.report.verified) "Certificate verified" else "Unable to verify APK signature")
                            it.certificates?.current.orEmpty().forEach { fp ->
                                LabeledValue("APK certificate SHA-256", fp, monospace = true)
                            }
                            Text(when {
                                proof != null -> "Certificate matches identity"
                                it.certificates?.singleCurrent == null -> "A single current signer is required"
                                it.certificates.singleCurrent != identity.fingerprintSha256 &&
                                    identity.fingerprintSha256 in it.certificates.history -> "Historical certificate only"
                                else -> "Certificate mismatch or unsupported signing history"
                            })
                        }
                    }
                    else -> {
                        Text("Manual entry cannot verify the installed app. Compare the current certificate with a trusted source.")
                        OutlinedTextField(fingerprint, { fingerprint = it }, label = { Text("Installed certificate SHA-256") })
                    }
                }
                FilterChip(selected = !reuse, onClick = { existing = false }, label = { Text("Create new successor") })
                FilterChip(selected = reuse, enabled = owners.isNotEmpty() && sharedUidApp == null, onClick = { existing = true },
                    label = { Text("Rotate to existing hybrid identity") })
                if (reuse) {
                    owners.forEach { item ->
                        Row {
                            RadioButton(selected = ownerId == item.id, onClick = { ownerId = item.id; shared = false })
                            Text(item.label)
                        }
                    }
                    owner?.let { SharedIdentitySummary(it, state.identities, state.installedApps.orEmpty()) }
                    Row {
                        Checkbox(checked = shared, onCheckedChange = { shared = it })
                        Text("I accept the shared signing key and trust implications")
                    }
                } else {
                    AlgorithmPicker(algorithm, KeyAlgorithm.classical) { algorithm = it }
                    FilterChip(selected = hybridMode, enabled = sharedUidApp == null, onClick = { hybrid = !hybrid },
                        label = { Text("Hybrid Post-Quantum") })
                    if (hybridMode) AlgorithmPicker(pq, KeyAlgorithm.hybridParameters, "Post-quantum parameter set") { pq = it }
                    Text(if (hybridMode) HYBRID_COMPATIBILITY else "Classical rotation starts at API 33.")
                }
                if (sharedUidApp != null) {
                    KeyValueRow("Shared UID", requireNotNull(sharedUidApp.sharedUserId))
                    Text("This profile is reserved for ${sharedUidApp.packageName}. Review the UID in every profile " +
                        "where the app is installed. This scan covers the current Android profile.")
                    Text("The original certificate retains signature-permission trust. Verify a backup of the app's data " +
                        "and rehearse the update before changing a work-profile manager.")
                    Row {
                        Checkbox(checked = approvedSharedUidApp == sharedUidApp.packageName,
                            onCheckedChange = { checked ->
                                approvedSharedUidApp = sharedUidApp.packageName.takeIf { checked }
                            })
                        Text("I reviewed the shared UID and its permission trust")
                    }
                }
                if (selfUpdate) {
                    Text("Use a dedicated hybrid pair for APK Signer. If you share it, a compromise can authorize updates " +
                        "for APK Signer and the other apps using the pair.")
                    Row {
                        Checkbox(checked = selfConfirmed, onCheckedChange = { selfConfirmed = it })
                        Text("I separately confirm APK Signer's signing migration")
                    }
                }
                Row {
                    Checkbox(checked = backedUp, onCheckedChange = { backedUp = it })
                    Text("I have a verified encrypted backup")
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = backedUp && proof != null && (!reuse || owner != null && shared) &&
                    (!selfUpdate || selfConfirmed) && !reading,
                onClick = { onConfirm(algorithm, pq.takeIf { hybridMode && !reuse },
                    owner.takeIf { reuse }, requireNotNull(proof), reuse && shared) },
            ) { Text(if (reuse) "Create signing profile" else "Create successor") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

@Composable
private fun LaunchedBack(onBack: () -> Unit) {
    androidx.compose.runtime.LaunchedEffect(Unit) { onBack() }
}
