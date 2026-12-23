# Schemas used by the tests

The export tests validate chennai's SARIF and CycloneDX output against these files, which are
unchanged copies of the official schemas, downloaded on 2026-12-23. They are not part of the
built program.

`sarif-schema-2.1.0.json` is the SARIF 2.1.0 schema from
https://github.com/oasis-tcs/sarif-spec (`sarif-2.1/schema/sarif-schema-2.1.0.json`). It is part of
an OASIS Standard, copyright OASIS Open, and is distributed under the OASIS IPR Policy
(https://www.oasis-open.org/policies-guidelines/ipr), which allows copies that keep the notice.

`bom-1.6.schema.json`, `spdx.schema.json` and `jsf-0.82.schema.json` are from
https://github.com/CycloneDX/specification (`schema/`), copyright OWASP Foundation, under the
Apache License 2.0.
