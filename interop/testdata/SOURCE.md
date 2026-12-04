`v1/` is an exact copy of Digipomps/CellProtocol `fixtures/interop/v1` at
6f515ca (branch `claude/cellbase-group-entity`, iteration 6, I6-1..I6-4):
216 files, `diff -r` against CellProtocol is empty. It holds the group entity
(`group.*`), the organization and membership cases (`org.*`, with the party
`carol`), the policy validation cases (`org.policy-validate.*`), the summary
texts (`group.summary-text.*`), the membership cell contract
(`group.membership-contract.json`) and the shipped labels
(`group-labels.v1.json`, also embedded as `interop/group-labels.v1.json`; a
test holds the two byte-identical).

Role, rule and template ids are ids that mean nothing (`GroupIdentifier`);
no rule-id renaming is applied anywhere. Do not edit here: regenerate in
CellProtocol and copy again, so Go is always measured against Swift.
