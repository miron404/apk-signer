package io.github.miron404.apksigner.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.miron404.apksigner.core.DEFAULT_VALIDITY_YEARS
import io.github.miron404.apksigner.core.DistinguishedName
import io.github.miron404.apksigner.core.KeyAlgorithm
import io.github.miron404.apksigner.core.NewIdentityRequest
import io.github.miron404.apksigner.core.UNKNOWN

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CreateIdentityScreen(model: VaultViewModel, onDone: () -> Unit) {
    val state by model.state.collectAsStateWithLifecycle()
    val snackbar = remember { SnackbarHostState() }
    MessageEffect(state.message, state.error, snackbar, model::consumeMessage)

    var label by remember { mutableStateOf("") }
    var alias by remember { mutableStateOf("") }
    var commonName by remember { mutableStateOf("") }
    var organizationalUnit by remember { mutableStateOf("") }
    var organization by remember { mutableStateOf("") }
    var locality by remember { mutableStateOf("") }
    var stateOrProvince by remember { mutableStateOf("") }
    var country by remember { mutableStateOf("") }
    var validity by remember { mutableStateOf("") }
    var algorithm by remember { mutableStateOf(KeyAlgorithm.DEFAULT) }
    var mode by remember { mutableStateOf(IdentityMode.MODERN) }
    var pq by remember { mutableStateOf(KeyAlgorithm.ML_DSA_65) }
    var confirmHybrid by remember { mutableStateOf<NewIdentityRequest?>(null) }

    confirmHybrid?.let { request ->
        ConfirmDialog(
            title = "Create hybrid signing identity?",
            body = "Creates a classical fallback key and two new hybrid keys. On Android 16 and earlier, " +
                "APKs use the classical fallback. Back up both identities before using them for an app.",
            confirmLabel = "Create hybrid keys",
            onConfirm = {
                confirmHybrid = null
                model.createIdentity(request, pq, onDone)
            },
            onDismiss = { confirmHybrid = null },
        )
    }

    LaunchedEffect(Unit) { model.prepareForKeyGeneration() }

    val busy = state.busy != null

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("New identity") },
                navigationIcon = {
                    IconButton(onClick = onDone) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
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
            if (busy) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
                Text(state.busy.orEmpty(), style = MaterialTheme.typography.labelMedium)
            }

            SectionCard("Identity") {
                Field("Name in this app", label, { label = it }, "Shown in the list")
                Field("Keystore alias", alias, { alias = it }, "Defaults to $UNKNOWN")
            }

            SectionCard("Certificate subject") {
                Text(
                    "Blank name fields use \"$UNKNOWN\". A blank country is omitted.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Field("Common name (CN)", commonName, { commonName = it }, "Person or app name")
                Field("Organisational unit (OU)", organizationalUnit, { organizationalUnit = it }, "Team")
                Field("Organisation (O)", organization, { organization = it }, "Company")
                Field("Locality (L)", locality, { locality = it }, "City")
                Field("State or province (ST)", stateOrProvince, { stateOrProvince = it }, "Region")
                Field(
                    label = "Country code (C)",
                    value = country,
                    onChange = { country = it.uppercase().take(2) },
                    hint = "Two letters, e.g. NL",
                )
            }

            SectionCard("Key and validity") {
                IdentityMode.entries.forEach { option ->
                    FilterChip(
                        selected = option == mode,
                        onClick = {
                            mode = option
                            algorithm = if (option == IdentityMode.COMPATIBILITY) KeyAlgorithm.RSA_2048 else KeyAlgorithm.DEFAULT
                        },
                        label = { Text(option.label) },
                    )
                }
                AlgorithmPicker(algorithm, KeyAlgorithm.classical) { algorithm = it }
                if (mode == IdentityMode.HYBRID) {
                    AlgorithmPicker(pq, KeyAlgorithm.hybridParameters, "Post-quantum parameter set") { pq = it }
                    Text("Hybrid APK signatures apply on Android 17 and later.")
                }
                OutlinedTextField(
                    value = validity,
                    onValueChange = { input -> validity = input.filter { it.isDigit() }.take(3) },
                    label = { Text("Validity in years") },
                    placeholder = { Text(DEFAULT_VALIDITY_YEARS.toString()) },
                    supportingText = { Text("Blank means $DEFAULT_VALIDITY_YEARS years") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Number,
                        imeAction = ImeAction.Done,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )
            }

            Button(
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
                onClick = {
                    val request = NewIdentityRequest(
                        label = label.trim(),
                        alias = alias.trim(),
                        dn = DistinguishedName(
                            commonName = commonName,
                            organizationalUnit = organizationalUnit,
                            organization = organization,
                            locality = locality,
                            state = stateOrProvince,
                            country = country,
                        ),
                        validityYears = validity.toIntOrNull()?.coerceIn(1, 100)
                            ?: DEFAULT_VALIDITY_YEARS,
                        algorithm = algorithm,
                    )
                    if (mode == IdentityMode.HYBRID) confirmHybrid = request
                    else model.createIdentity(request, null, onDone)
                },
            ) { Text("Generate key pair") }

            Text(
                "The keystore password is generated from the system CSPRNG and never shown: it is " +
                    "sealed with the hardware master key and only unsealed while signing.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun Field(label: String, value: String, onChange: (String) -> Unit, hint: String) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        placeholder = { Text(hint) },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun AlgorithmPicker(
    selected: KeyAlgorithm,
    options: List<KeyAlgorithm>,
    label: String = "Key algorithm",
    onSelect: (KeyAlgorithm) -> Unit,
) {
    var expanded by remember { mutableStateOf(false) }
    ExposedDropdownMenuBox(expanded = expanded, onExpandedChange = { expanded = it }) {
        OutlinedTextField(
            value = selected.label,
            onValueChange = {},
            readOnly = true,
            label = { Text(label) },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = expanded) },
            modifier = Modifier
                .fillMaxWidth()
                .menuAnchor(androidx.compose.material3.MenuAnchorType.PrimaryNotEditable),
        )
        ExposedDropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            options.forEach { option ->
                DropdownMenuItem(
                    text = { Text(option.label) },
                    onClick = {
                        onSelect(option)
                        expanded = false
                    },
                )
            }
        }
    }
}


private enum class IdentityMode(val label: String) {
    COMPATIBILITY("Legacy / Compatibility"),
    MODERN("Modern Classical"),
    HYBRID("Hybrid Post-Quantum"),
}
