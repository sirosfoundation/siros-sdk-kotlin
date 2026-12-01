// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.sample

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.siros.sdk.sample.WalletViewModel.PresentationGate

/**
 * The §14.2 completion gate (verifier-core #136's contract, the SDK's
 * `onPresentationResponseCode` relay): a gated presentation's answer
 * carried a one-time code, and the code must reach the STARTING browser
 * out-of-band. A QR-scanned presentation's starting browser is on
 * ANOTHER device — the wallet's own open collects nothing (the flow
 * cookie is there, not here) — so the sheet shows the code as text and
 * the completion URL as a QR for the other screen to scan. The open
 * button stays for the same-device case (an in-app started flow whose
 * browser sits on this phone).
 */
@Composable
fun ResponseCodeDialog(
    gate: PresentationGate,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.response_code_title)) },
        text = {
            androidx.compose.foundation.layout.Column {
                Text(
                    text = stringResource(R.string.response_code_explainer),
                    style = MaterialTheme.typography.bodyMedium,
                )
                Text(
                    text = gate.code,
                    style = MaterialTheme.typography.headlineSmall,
                    modifier = Modifier.fillMaxWidth(),
                )
                // The QR of the completion URL — the code rides its query,
                // so scanning it on the starting device collects the gate.
                gate.redirectUri?.let { uri ->
                    Text(
                        text = stringResource(R.string.response_code_scan_hint),
                        style = MaterialTheme.typography.bodySmall,
                    )
                    val qrBitmap = remember(uri) { QrCodeGenerator.generate(uri) }
                    Image(
                        bitmap = qrBitmap.asImageBitmap(),
                        contentDescription = stringResource(R.string.response_code_qr_description),
                        modifier = Modifier
                            .widthIn(max = 320.dp)
                            .fillMaxWidth(),
                    )
                }
            }
        },
        confirmButton = {
            gate.redirectUri?.let { uri ->
                TextButton(onClick = {
                    // The same-device case: this phone IS the starting
                    // browser's device, so the open collects the gate.
                    val intent = Intent(Intent.ACTION_VIEW, Uri.parse(uri))
                    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    context.startActivity(intent)
                    onDismiss()
                }) {
                    Text(stringResource(R.string.response_code_open))
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.response_code_done))
            }
        },
    )
}
