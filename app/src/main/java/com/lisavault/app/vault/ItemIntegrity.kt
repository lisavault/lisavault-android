package com.lisavault.app.vault

import com.lisavault.app.crypto.ItemSeal

/**
 * Copy and rollback detection for v2 items — a rule-for-rule port of the web's
 * `lib/vault/item-integrity.ts` (same cases in `ItemIntegrityTest`). Pure.
 *
 *   COPIED       two rows carry the same sealed item id
 *   ROLLED_BACK  a revision lower than this device has already accepted
 *
 * A flagged item is shown with a warning, never hidden, and never lowers what this device
 * remembers — a bad answer must not become the new baseline.
 */
object ItemIntegrity {

    enum class Issue { COPIED, ROLLED_BACK }

    data class Row(val rowId: String, val seal: ItemSeal.Seal?)
    data class Result(val issues: Map<String, Issue>, val seen: Map<String, Long>)

    fun check(rows: List<Row>, seen: Map<String, Long>): Result {
        val issues = mutableMapOf<String, Issue>()
        val rowsById = rows.mapNotNull { r -> r.seal?.let { it.id to r.rowId } }.groupBy({ it.first }, { it.second })
        val next = seen.toMutableMap()
        for (row in rows) {
            val seal = row.seal ?: continue
            if ((rowsById[seal.id]?.size ?: 0) > 1) { issues[row.rowId] = Issue.COPIED; continue }
            val before = seen[seal.id]
            if (before != null && seal.revision < before) { issues[row.rowId] = Issue.ROLLED_BACK; continue }
            next[seal.id] = maxOf(before ?: 0L, seal.revision)
        }
        return Result(issues, next)
    }

    /** Same words as the web. */
    fun message(issue: Issue): String = when (issue) {
        Issue.COPIED -> "This item appears more than once in your vault, which should never happen. Treat its contents with care and contact support."
        Issue.ROLLED_BACK -> "This is an older version of the item than this device has seen before. A newer change may be missing — check it before relying on it, and contact support."
    }
}
