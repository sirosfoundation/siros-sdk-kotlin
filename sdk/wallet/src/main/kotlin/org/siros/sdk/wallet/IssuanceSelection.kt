package org.siros.sdk.wallet

/**
 * Validate an offer-consent answer without trusting the UI or host callback. The result preserves
 * the issuer's order, never the callback's; an empty, duplicated, unknown, or policy-overbroad
 * answer is refused rather than silently broadened or narrowed (#402).
 */
internal fun validatedIssuanceSelection(
    offeredIds: List<String>,
    answer: List<String>?,
    policy: IssuanceSelectionPolicy,
): List<String> {
    require(offeredIds.isNotEmpty() && offeredIds.distinct().size == offeredIds.size) {
        "The offer's configuration ids are invalid"
    }
    val chosen = answer.orEmpty()
    require(chosen.isNotEmpty()) { "The multi-credential offer was declined" }
    require(chosen.distinct().size == chosen.size) { "The consent answer repeats a configuration" }
    require(chosen.all { it in offeredIds }) { "The consent answer names a configuration the offer did not contain" }
    val selected = offeredIds.filter { it in chosen }
    if (policy == IssuanceSelectionPolicy.ISSUE_ALL) {
        require(selected == offeredIds) { "IssueAll consent must accept every offered configuration" }
    }
    return selected
}
