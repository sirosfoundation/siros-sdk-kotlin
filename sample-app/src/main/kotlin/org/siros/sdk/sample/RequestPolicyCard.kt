package org.siros.sdk.sample

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.siros.sdk.wallet.NonDisclosureMode
import org.siros.sdk.wallet.SignedRequestRule
import org.siros.sdk.wallet.WalletPolicyOptions
import org.siros.sdk.wallet.dcapi.ExpectedOriginsMode

/**
 * The wallet's request policy as settings. A thin view over
 * [WalletPolicyOptions]: every decision lives in the SDK, this only edits the
 * data and hands it back. Applied when the wallet is next created.
 *
 * The ZKP-prover settings this card once held (circuit_zk, the fake prover,
 * the proof system, the verifier-id types) went with the pre-core proof
 * stack's retirement: the Rust wallet core owns the ZKP capability.
 */
@Composable
fun RequestPolicyCard(
    policy: WalletPolicyOptions,
    onChange: ((WalletPolicyOptions) -> Unit)?,
    modifier: Modifier = Modifier,
) {
    val enabled = onChange != null
    fun update(new: WalletPolicyOptions) = onChange?.invoke(new)
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
    ) {
        Column(modifier = Modifier.fillMaxWidth().padding(20.dp)) {
            Text(
                stringResource(R.string.settings_policy_title),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                stringResource(R.string.settings_policy_description),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(12.dp))

            PolicyChoice(
                title = R.string.settings_policy_non_disclosure,
                options = NonDisclosureMode.entries,
                selected = policy.nonDisclosure,
                label = { if (it == NonDisclosureMode.DEFAULT) R.string.settings_policy_non_disclosure_default else R.string.settings_policy_non_disclosure_none },
                enabled = enabled,
            ) { update(policy.copy(nonDisclosure = it)) }

            PolicyChoice(
                title = R.string.settings_policy_expected_origins,
                options = ExpectedOriginsMode.entries,
                selected = policy.expectedOrigins,
                label = {
                    when (it) {
                        ExpectedOriginsMode.OFF -> R.string.settings_policy_origins_off
                        ExpectedOriginsMode.IF_PRESENT -> R.string.settings_policy_origins_if_present
                        ExpectedOriginsMode.REQUIRED -> R.string.settings_policy_origins_required
                    }
                },
                enabled = enabled,
            ) { update(policy.copy(expectedOrigins = it)) }

            PolicyChoice(
                title = R.string.settings_policy_signed_request,
                options = SignedRequestRule.entries,
                selected = policy.signedRequest,
                label = { if (it == SignedRequestRule.CIRCUIT_ZK_ONLY) R.string.settings_policy_signed_circuit_zk_only else R.string.settings_policy_signed_always },
                enabled = enabled,
            ) { update(policy.copy(signedRequest = it)) }

            Spacer(Modifier.height(8.dp))
            Text(
                stringResource(R.string.settings_policy_applies_next),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun <T> PolicyChoice(
    title: Int,
    options: List<T>,
    selected: T,
    label: (T) -> Int,
    enabled: Boolean,
    onSelect: (T) -> Unit,
) {
    Text(stringResource(title), style = MaterialTheme.typography.bodyLarge, modifier = Modifier.padding(top = 8.dp))
    Column(Modifier.selectableGroup()) {
        for (option in options) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .selectable(selected = option == selected, onClick = { onSelect(option) }, role = Role.RadioButton, enabled = enabled)
                    .padding(vertical = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioButton(selected = option == selected, onClick = null, enabled = enabled)
                Spacer(Modifier.width(8.dp))
                Text(stringResource(label(option)), style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}
