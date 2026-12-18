// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.sample

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.outlined.AddCircleOutline
import androidx.compose.material.icons.outlined.Badge
import androidx.compose.material.icons.outlined.PeopleAlt
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp

const val HOME_ATTENTION_TAG = "home_attention"
const val HOME_MANAGE_TAG = "home_manage_credentials"
const val HOME_SHARE_TAG = "home_share_in_person"

/**
 * The new mobile landing design: a brand-blue page with a white "Hello",
 * an amber attention banner, two white action cards and the dismissible Add
 * Credentials row. The callbacks retain the existing wallet flows.
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun HomeScreen(
    displayName: String?,
    attentionCount: Int,
    onShowAttention: () -> Unit,
    /** A full, local greeting override, edited by long-pressing the greeting. */
    greetingOverride: String? = null,
    onEditGreeting: () -> Unit = {},
    onManageCredentials: () -> Unit,
    onShareInPerson: () -> Unit,
    showAddCredentials: Boolean,
    onAddCredentials: () -> Unit,
    onDismissAddCredentials: () -> Unit,
    modifier: Modifier = Modifier,
    showPhotoIdOnboarding: Boolean = false,
    onStartPhotoIdOnboarding: () -> Unit = {},
) {
    val brand = SirosDesign.mobileBrand
    Column(
        modifier = modifier
            .fillMaxSize()
            .background(brand)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = ScreenMargin)
            .padding(top = 28.dp, bottom = 32.dp),
    ) {
        Text(
            text = greetingOverride?.takeIf { it.isNotBlank() } ?: stringResource(R.string.home_welcome_back),
            style = MaterialTheme.typography.headlineMedium,
            fontWeight = FontWeight.Bold,
            color = Color.White,
            modifier = Modifier
                .combinedClickable(
                    role = androidx.compose.ui.semantics.Role.Button,
                    onClick = {},
                    onLongClick = onEditGreeting,
                )
                .padding(vertical = 4.dp),
        )
        if (attentionCount > 0) {
            Spacer(modifier = Modifier.height(24.dp))
            AttentionBanner(count = attentionCount, onClick = onShowAttention)
        }
        Spacer(modifier = Modifier.height(28.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            HomeTile(
                icon = ImageVector.vectorResource(R.drawable.ic_wallet),
                label = stringResource(R.string.home_manage_credentials),
                onClick = onManageCredentials,
                modifier = Modifier.weight(1f).testTag(HOME_MANAGE_TAG),
            )
            HomeTile(
                icon = Icons.Outlined.PeopleAlt,
                label = stringResource(R.string.home_share_in_person),
                onClick = onShareInPerson,
                modifier = Modifier.weight(1f).testTag(HOME_SHARE_TAG),
            )
        }
        Spacer(modifier = Modifier.height(28.dp))
        Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
            if (showPhotoIdOnboarding) {
                HomePromptCard(
                    icon = Icons.Outlined.Badge,
                    title = stringResource(R.string.home_photo_id_onboarding_title),
                    text = stringResource(R.string.home_photo_id_onboarding_description),
                    action = stringResource(R.string.home_prompt_begin),
                    onAction = onStartPhotoIdOnboarding,
                    onDismiss = null,
                )
            }
            if (showAddCredentials) {
                AddCredentialsPrompt(onAction = onAddCredentials, onDismiss = onDismissAddCredentials)
            }
        }
    }
}

@Composable
private fun AttentionBanner(count: Int, onClick: () -> Unit) {
    OutlinedCard(
        modifier = Modifier.fillMaxWidth().testTag(HOME_ATTENTION_TAG),
        onClick = onClick,
        container = SirosDesign.attentionSurface,
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                Icons.Outlined.WarningAmber,
                contentDescription = null,
                tint = SirosDesign.attentionInk,
                modifier = Modifier.size(32.dp),
            )
            Spacer(modifier = Modifier.width(12.dp))
            Text(
                text = if (count == 1) {
                    stringResource(R.string.home_attention_one)
                } else {
                    stringResource(R.string.home_attention_other, count)
                },
                style = MaterialTheme.typography.titleSmall,
                color = SirosDesign.attentionInk,
                modifier = Modifier.weight(1f),
            )
            Icon(
                Icons.AutoMirrored.Filled.KeyboardArrowRight,
                contentDescription = null,
                tint = SirosDesign.attentionInk,
                modifier = Modifier.size(28.dp),
            )
        }
    }
}

@Composable
private fun HomeTile(icon: ImageVector, label: String, onClick: () -> Unit, modifier: Modifier = Modifier) {
    OutlinedCard(modifier = modifier.heightIn(min = 172.dp), onClick = onClick, container = Color.White) {
        Column(
            modifier = Modifier.fillMaxWidth().heightIn(min = 140.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            Icon(icon, contentDescription = null, tint = SirosDesign.mobileBrand, modifier = Modifier.size(56.dp))
            Spacer(modifier = Modifier.height(16.dp))
            Text(
                label,
                style = MaterialTheme.typography.bodyLarge,
                color = SirosDesign.attentionInk,
                fontWeight = FontWeight.Medium,
                textAlign = TextAlign.Center,
            )
        }
    }
}

/** The design's single-line secondary action, with a separate dismiss button. */
@Composable
private fun AddCredentialsPrompt(onAction: () -> Unit, onDismiss: () -> Unit) {
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        onClick = onAction,
        container = Color.White,
        contentPadding = PaddingValues(start = 16.dp, top = 8.dp, end = 8.dp, bottom = 8.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                Icons.Outlined.AddCircleOutline,
                contentDescription = null,
                tint = SirosDesign.mobileBrand,
                modifier = Modifier.size(32.dp),
            )
            Spacer(modifier = Modifier.width(12.dp))
            Text(
                text = stringResource(R.string.home_prompt_get_started),
                style = MaterialTheme.typography.bodyLarge,
                color = SirosDesign.attentionInk,
                fontWeight = FontWeight.Medium,
                modifier = Modifier.weight(1f),
            )
            IconButton(onClick = onDismiss, modifier = Modifier.size(40.dp)) {
                Icon(
                    Icons.Filled.Close,
                    contentDescription = stringResource(R.string.home_prompt_dismiss),
                    tint = SirosDesign.attentionInk,
                )
            }
        }
    }
}

/** Photo ID keeps its richer onboarding prompt alongside the new landing actions. */
@Composable
private fun HomePromptCard(
    icon: ImageVector,
    title: String,
    text: String,
    action: String,
    onAction: () -> Unit,
    onDismiss: (() -> Unit)?,
) {
    OutlinedCard(modifier = Modifier.fillMaxWidth(), onClick = onAction, container = Color.White, contentPadding = PaddingValues(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(56.dp)
                    .background(MaterialTheme.colorScheme.surfaceContainer, RoundedCornerShape(8.dp)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(icon, contentDescription = null, tint = SirosDesign.mobileBrand, modifier = Modifier.size(36.dp))
            }
            Spacer(modifier = Modifier.width(16.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.titleSmall)
                Text(text, style = MaterialTheme.typography.bodyMedium)
                Text(
                    action,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                    textDecoration = TextDecoration.Underline,
                    modifier = Modifier.clickable(onClick = onAction),
                )
            }
            if (onDismiss != null) {
                IconButton(onClick = onDismiss, modifier = Modifier.align(Alignment.Top).size(36.dp)) {
                    Icon(Icons.Filled.Close, contentDescription = stringResource(R.string.home_prompt_dismiss))
                }
            }
        }
    }
}
