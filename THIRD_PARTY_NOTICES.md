# Third-party notices

Kaiken is licensed under Apache-2.0 (see [LICENSE](LICENSE)). The files below
contain material adapted from other open source projects. That material stays
under its original licence.

## Strix

- Project: <https://github.com/usestrix/strix>
- Licence: Apache License 2.0. The full text is in [LICENSE](LICENSE).

| File in this repository | Adapted from | Changes |
|---|---|---|
| `src/kaiken/bounding.py` | `strix/tools/output_store.py` | Head and tail trimming helpers, with a different result type, limits and notice |
| `src/kaiken/providers.py` | `strix/config/tool_call_arguments.py` | Strict JSON check, malformed-argument message and history repair, rewritten for plain dictionaries |
| `src/kaiken/data/skills/fix-verification/SKILL.md` | `strix/skills/analysis/fix_verification.md` | Shortened, reworded and tied to Kaiken's retest gate |

## Ideas without shared code

Other projects shaped the design without their code being used. They are listed
under "Influences" in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#influences).
