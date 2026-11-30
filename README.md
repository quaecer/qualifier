# Qualifier

Assess a bounded request for a declared use. The CLI uses the local schemas
from its `quaecer-spec-qualification` dependency and reads one request from standard input.

```sh
qualifier serve-process < request.json
qualifier assess --input request.json
qualifier transfer --input transfer-request.json
qualifier verify --input verification-request.json
```

For development, `--spec-dir` selects a trusted checkout's schema directory.
The assessment checks exact policy, registry and report bindings before
interpreting observations. The current operators handle executed checks,
decimal controls, dependence, run status, selection and artifact bodies.
The result distinguishes decisive values, contradictions, untested checks
and inapplicable criteria.

The engine checks continuous-time compatibility of selected UTC and nominal
observations, including typed inventories, shared clocks and joint omissions.
It checks accepted capture challenges and distinguishes possible exposure
from a definite forbidden occurrence. The exact search has a fixed work
allowance. Unresolved timing cannot establish a prerequisite pass.

A transfer request binds two uses to one accepted view. The engine re-derives
the source finding, checks the declared order and the exact target criterion,
then returns the target assessment with its transfer certificates. A positive
output carries no authorization.

`verify` accepts the plain JSON or fixed RDF verification envelope from
the specification. It re-derives the assessment or transfer from the
raw inputs and compares the full result in canonical form. The output is
`verified`, `mismatch` or `invalid`; the latter two exit with status 1.
In `serve-process` mode these are response values and the process exits
with status 0. Verification uses the same assessment implementation.

Apache-2.0.

Copyright 2026 Mariia Steeghs-Turchina
