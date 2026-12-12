# Canonical future migration catalog

Shared SQL is authored once in `shared/`; public baseline adapters belong in
`public-adapters/`. Every payload needs an immutable source classification,
logical ID, SHA256, ordered dependencies and Boolean pre/postconditions in its
eligible distribution plan. Reserved/private adapters live under private/migrations.
No SQL is added simply to demonstrate M1. Read
`docs/migrations.md` for admission, recovery,
transactional restrictions, authoring and export rules.
