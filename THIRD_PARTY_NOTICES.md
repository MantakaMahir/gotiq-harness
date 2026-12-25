# Third-party notices

Gotiq is licensed under Apache-2.0 (see [LICENSE](LICENSE)). The files below
contain material adapted from other open source projects. That material stays
under its original licence.

## Strix

- Project: <https://github.com/usestrix/strix>
- Licence: Apache License 2.0. The full text is in [LICENSE](LICENSE).

| File in this repository | Adapted from | Changes |
|---|---|---|
| `src/gotiq/bounding.py` | `strix/tools/output_store.py` | Head and tail trimming helpers, with a different result type, limits and notice |
| `src/gotiq/providers.py` | `strix/config/tool_call_arguments.py` | Strict JSON check, malformed-argument message and history repair, rewritten for plain dictionaries |
| `src/gotiq/data/skills/fix-verification/SKILL.md` | `strix/skills/analysis/fix_verification.md` | Shortened, reworded and tied to Gotiq's retest gate |

## ARTEX

- Project: <https://github.com/BaaRai/ARTEX>
- Licence: GNU Affero General Public License v3.0. The full text is in
  [licenses/AGPL-3.0.txt](licenses/AGPL-3.0.txt).

| File in this repository | Adapted from | Changes |
|---|---|---|
| `src/gotiq/probe.py` | `agent/probe_tools.go`, `traffic/probe_compare.go` | Translated from Go to Python in December 2026, with Gotiq's own request sender, limits and redaction |

`src/gotiq/probe.py` is covered by the AGPL-3.0, not by Gotiq's Apache-2.0
licence.

## Ideas without shared code

Other projects shaped the design without their code being used. They are listed
under "Influences" in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#influences).
