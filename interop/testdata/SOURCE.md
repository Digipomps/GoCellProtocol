`v1/` is an exact copy of Digipomps/CellProtocol `fixtures/interop/v1` at
37f1d37f2440d3972916f443998c3e87e5f2aa45 (branch `claude/cellbase-group-entity`):
the `group.*` cases of the group entity, and the 23 `org.*` cases regenerated
with the rule ids `roles` and `governance` (decision 4, CellProtocol 4d2e732).
Do not edit here: regenerate in CellProtocol and copy again, so Go is always
measured against Swift.

`membership/` holds the membership cases from CellProtocol main at 32673b3
(PR #120) and the party `carol` they need. That commit is not an ancestor of
37f1d37, and its cases were generated with the old rule ids (`roller`,
`styring`); `group_membership_test.go` compares the Go output with them under
that rename only. Replace them with the regenerated cases once CellProtocol
holds both the membership work and decision 4.
