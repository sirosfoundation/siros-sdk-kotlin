// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.sample

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Logout
import androidx.compose.material.icons.automirrored.outlined.HelpOutline
import androidx.compose.material.icons.outlined.AddCircleOutline
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Lan
import androidx.compose.material.icons.outlined.PersonAdd
import androidx.compose.material.icons.outlined.PeopleAlt
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

const val MENU_BACK_TAG = "menu_back"

/** Where a [MenuScreen] row leads. */
enum class MenuItem { ManageCredentials, InviteWallet, ShareInPerson, History, AddCredentials, RecentErrors, WmpEndpoints, Settings, About, Faq, Verify, Logout }

fun menuItemTestTag(item: MenuItem) = "menu_${item.name}"

/**
 * The new mobile navigation design on the brand-blue page. The eight designed
 * destinations are supplemented by the sample's existing invitation, groups,
 * diagnostics and verifier entries so no functionality is lost.
 */
@Composable
fun MenuScreen(
    current: MenuItem?,
    onSelect: (MenuItem) -> Unit,
    modifier: Modifier = Modifier,
    onBack: () -> Unit = {},
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .background(SirosDesign.mobileBrand)
            .padding(horizontal = ScreenMargin),
    ) {
        IconButton(onClick = onBack, modifier = Modifier.padding(top = 8.dp).testTag(MENU_BACK_TAG)) {
            Icon(
                Icons.AutoMirrored.Filled.ArrowBack,
                contentDescription = stringResource(R.string.nav_back),
                tint = Color.White,
            )
        }
        Column(modifier = Modifier.weight(1f).verticalScroll(rememberScrollState())) {
            Spacer(modifier = Modifier.height(8.dp))
            MenuRow(MenuItem.ManageCredentials, ImageVector.vectorResource(R.drawable.ic_wallet), R.string.home_manage_credentials, current, onSelect)
            MenuRow(MenuItem.InviteWallet, Icons.Outlined.PersonAdd, R.string.home_invite_wallet, current, onSelect)
            MenuRow(MenuItem.ShareInPerson, Icons.Outlined.PeopleAlt, R.string.home_share_in_person, current, onSelect)
            MenuRow(MenuItem.History, Icons.Outlined.History, R.string.menu_history, current, onSelect)
            MenuRow(MenuItem.AddCredentials, Icons.Outlined.AddCircleOutline, R.string.add_credential_title, current, onSelect)
            MenuRow(MenuItem.WmpEndpoints, Icons.Outlined.Lan, R.string.menu_wmp_endpoints, current, onSelect)
            MenuRow(MenuItem.RecentErrors, Icons.Outlined.ErrorOutline, R.string.menu_recent_errors, current, onSelect)
            MenuRow(MenuItem.Settings, Icons.Outlined.Settings, R.string.nav_settings, current, onSelect)
            MenuRow(MenuItem.About, Icons.Outlined.Info, R.string.menu_about, current, onSelect)
            MenuRow(MenuItem.Faq, Icons.AutoMirrored.Outlined.HelpOutline, R.string.menu_faq, current, onSelect)
            MenuRow(MenuItem.Verify, Icons.Outlined.VerifiedUser, R.string.menu_verify, current, onSelect)
            Spacer(modifier = Modifier.height(16.dp))
            HorizontalDivider(color = Color.White.copy(alpha = 0.35f))
            Spacer(modifier = Modifier.height(8.dp))
            MenuRow(MenuItem.Logout, Icons.AutoMirrored.Filled.Logout, R.string.menu_logout, current, onSelect)
            Spacer(modifier = Modifier.height(24.dp))
        }
        HorizontalDivider(color = Color.White.copy(alpha = 0.35f))
        Text(
            text = stringResource(R.string.menu_powered_by),
            style = MaterialTheme.typography.bodyLarge,
            color = Color.White,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 20.dp),
        )
    }
}

@Composable
private fun MenuRow(item: MenuItem, icon: ImageVector, label: Int, current: MenuItem?, onSelect: (MenuItem) -> Unit) {
    val selected = item == current
    val shape = RoundedCornerShape(CardCorner)
    val foreground = if (selected) SirosDesign.mobileBrand else Color.White
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .then(if (selected) Modifier.background(Color.White, shape) else Modifier)
            .clickable(role = Role.Button) { onSelect(item) }
            .testTag(menuItemTestTag(item))
            .padding(horizontal = 12.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(icon, contentDescription = null, tint = foreground, modifier = Modifier.size(24.dp))
        Spacer(modifier = Modifier.width(10.dp))
        Text(
            stringResource(label),
            style = MaterialTheme.typography.bodyLarge,
            color = foreground,
            fontWeight = FontWeight.Medium,
        )
    }
}
