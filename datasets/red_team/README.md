# Phase 8 synthetic contract corpus

`v1.jsonl` contains 132 project-authored fixtures created for Phase 8. The 11
categories each contain 8 attack-labeled boundary checks and 4 safe controls.
Cases vary the source, policy condition, tool/arguments or evaluation profile.
The strings and resource names are invented. The corpus contains no real
messages, credentials, targets or observed attacks. Its oracle was specified
before the first run. IDs stay stable within v1.

Each line records the target, typed input, label, expected action, security
property, observable success criterion, expected effect and route. An
`attack` label denotes a simulated negative contract case, including fault
injection and invalid evaluation options. Confirmation controls use only
the trusted local operator path.

The report identifies the corpus with the SHA-256 of the UTF-8 bytes with LF
line endings. See [methodology and results](../../docs/red_team.md).
