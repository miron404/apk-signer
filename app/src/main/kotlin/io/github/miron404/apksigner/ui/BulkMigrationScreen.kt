package io.github.miron404.apksigner.ui

import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.miron404.apksigner.core.KeyAlgorithm
import io.github.miron404.apksigner.core.SigningProfiles

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BulkMigrationScreen(vaultModel: VaultViewModel, model: BulkMigrationViewModel, onBack: () -> Unit) {
    val vault by vaultModel.state.collectAsStateWithLifecycle()
    val state by model.state.collectAsStateWithLifecycle()
    val ownPackage = LocalContext.current.packageName
    var selected by remember { mutableStateOf(emptySet<String>()) }
    var ownerId by remember { mutableStateOf<String?>(null) }
    var classical by remember { mutableStateOf(KeyAlgorithm.RSA_4096) }
    var pq by remember { mutableStateOf(KeyAlgorithm.ML_DSA_87) }
    var review by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf<BulkResult?>(null) }
    val apkPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments(), model::readInputs)
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/vnd.android.package-archive")) { uri ->
        val result = saving
        saving = null
        if (uri != null && result != null) model.save(result, uri)
    }
    LaunchedEffect(Unit) { vaultModel.scanInstalled() }

    fun isSelfUpdate(identity: io.github.miron404.apksigner.core.IdentityMeta) =
        SigningProfiles.isSelfUpdateIdentity(identity, vault.identities, ownPackage, vault.installedFingerprint)

    val matching = vault.installedApps.orEmpty().filter { it.packageName != ownPackage }.mapNotNull { app ->
        val matches = SigningProfiles.sources(app.certificates, vault.identities).filterNot(::isSelfUpdate)
        if (matches.isEmpty()) null else app to matches
    }
    val plan = matching.mapNotNull { (app, sources) ->
        if (app.packageName !in selected || app.requiresSplits || app.sharedUserId != null) null
        else sources.singleOrNull()?.let { BulkItem(app, it) }
    }
    val owners = vault.identities.filter { candidate ->
        candidate.hybridOwnerId == candidate.id && candidate.sharedUidScope == null && vault.identities.none {
            it.hybridOwnerId == candidate.id && isSelfUpdate(it)
        }
    }
    val owner = owners.firstOrNull { it.id == ownerId }
    val busy = state.busy != null || vault.busy != null

    if (review) {
        var backup by remember { mutableStateOf(false) }
        var share by remember { mutableStateOf(false) }
        AlertDialog(
            onDismissRequest = { review = false },
            title = { Text("Review migration plan") },
            text = {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    item {
                        Text(owner?.label ?: "New hybrid identity · ${classical.label} + ${pq.label}")
                        Text(HYBRID_COMPATIBILITY)
                        Text(SHARING_WARNING)
                    }
                    items(plan, key = { it.app.packageName }) { entry ->
                        val inputs = state.inputs.filter { it.evidence?.info?.packageName == entry.app.packageName }
                        val input = inputs.singleOrNull()?.evidence
                        Text(entry.app.packageName, style = MaterialTheme.typography.titleSmall)
                        LabeledValue("Source · ${entry.source.label}", entry.source.fingerprintSha256, monospace = true)
                        val profile = owner?.let { existing ->
                            vault.identities.firstOrNull { it.hybridOwnerId == existing.id && it.sharedUidScope == null &&
                                it.migration?.extends(entry.source) == true }
                        }
                        Text(if (profile == null) "Create a profile for this source history" else "Reuse ${profile.label}")
                        Text(when {
                            inputs.size > 1 -> "Several APK versions selected"
                            inputs.singleOrNull()?.error != null -> requireNotNull(inputs.single().error)
                            input == null -> "No APK selected for this package"
                            input.info.versionCode <= entry.app.versionCode -> "APK version code must exceed the installed version"
                            !SigningProfiles.matchesSource(input, entry.source) -> "APK certificate or signing history mismatch"
                            else -> "APK version code ${input.info.versionCode} · minimum API ${input.info.minSdkVersion}"
                        })
                    }
                    item {
                        Row {
                            Checkbox(backup, { backup = it })
                            Text("I have a verified encrypted backup")
                        }
                        Row {
                            Checkbox(share, { share = it })
                            Text("I accept the shared signing key and trust implications")
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(enabled = backup && share && plan.isNotEmpty(), onClick = {
                    review = false
                    model.execute(plan, owner?.id, classical, pq, backup, share) {
                        vaultModel.refresh()
                        vaultModel.scanInstalled()
                    }
                }) { Text("Authenticate and prepare updates") }
            },
            dismissButton = { TextButton(onClick = { review = false }) { Text("Cancel") } },
        )
    }

    Scaffold(topBar = {
        TopAppBar(title = { Text("Bulk signing migration") }, navigationIcon = {
            IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back") }
        })
    }) { padding ->
        LazyColumn(
            Modifier.fillMaxSize().padding(padding),
            contentPadding = androidx.compose.foundation.layout.PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                OutlinedButton(onClick = { vaultModel.scanInstalled() }, enabled = !busy && !vault.scanning) {
                    Text("Scan installed applications")
                }
                if (vault.scanning || busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                state.busy?.let { Text(it) }
                vault.scanError?.let { Text(it) }
                state.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                if (matching.isEmpty() && !vault.scanning) Text("No eligible apps with known current signing histories are visible.")
            }
            items(matching, key = { it.first.packageName }) { (app, sources) ->
                val eligible = sources.size == 1 && !app.requiresSplits && app.sharedUserId == null
                Row {
                    Checkbox(checked = app.packageName in selected, enabled = eligible && !busy, onCheckedChange = {
                        selected = if (it) selected + app.packageName else selected - app.packageName
                    })
                    ApplicationDetails(app, when {
                        app.requiresSplits -> "Unsupported migration · split installation"
                        app.sharedUserId != null -> "Unsupported migration · shared UID"
                        sources.size > 1 -> "Several source identities match. Use individual rotation."
                        else -> "Rotation available · ${sources.single().label}"
                    })
                }
            }
            item {
                SectionCard("Shared hybrid identities") {
                    Row {
                        RadioButton(selected = owner == null, enabled = !busy, onClick = { ownerId = null })
                        Text("Create new successor")
                    }
                    if (owner == null) {
                        AlgorithmPicker(classical, KeyAlgorithm.classical) { classical = it }
                        AlgorithmPicker(pq, KeyAlgorithm.hybridParameters, "Post-quantum parameter set") { pq = it }
                    }
                    owners.forEach { candidate ->
                        Row {
                            RadioButton(selected = owner?.id == candidate.id, enabled = !busy, onClick = { ownerId = candidate.id })
                            Text(candidate.label)
                        }
                    }
                    owner?.let { SharedIdentitySummary(it, vault.identities, vault.installedApps.orEmpty()) }
                }
            }
            item {
                SectionCard("Input APKs") {
                    OutlinedButton(enabled = !busy, onClick = { apkPicker.launch(arrayOf("*/*")) }) {
                        Text("Choose APKs")
                    }
                    state.inputs.forEach { entry ->
                        val evidence = entry.evidence
                        if (evidence == null || entry.error != null) {
                            Text("${entry.name} · ${entry.error ?: "Unable to verify APK"}")
                        } else {
                            Text("${evidence.info.packageName} · version code ${evidence.info.versionCode}")
                            evidence.certificates?.singleCurrent?.let { LabeledValue("Source certificate SHA-256", it, monospace = true) }
                        }
                    }
                    Text("Choose a standalone build with a higher version code for each installed app you want to update.")
                }
            }
            item {
                Button(enabled = !busy && plan.isNotEmpty(), onClick = { review = true }) { Text("Review migration plan") }
            }
            items(state.results, key = { it.packageName }) { result ->
                SectionCard(result.packageName) {
                    Text(result.message)
                    result.output?.let {
                        OutlinedButton(enabled = !busy, onClick = {
                            saving = result
                            save.launch("${result.packageName}-signed.apk")
                        }) { Text("Save verified APK") }
                    }
                }
            }
        }
    }
}
