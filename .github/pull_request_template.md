## Summary

<!-- Briefly describe the change and any linked issue/task. -->

## Checklist

- [ ] No real secrets, tokens, or private Drive data added to code, docs, or tests
- [ ] All unit/integration/fuzz tests pass (`python3 -m unittest`, `test_validate.sh`, `test_pull.sh`, `test_deliver.sh`)
- [ ] Path protection lists stay synchronized across `src/guardrails_lib/constants.py`, `src/validate.sh`, and `src/deliver.sh`
- [ ] Documentation (`README.md`, `SECURITY.md`, `docs/ERROR_CODES.md`) updated if inputs, outputs, or boundaries changed
- [ ] If preparing a release lock commit, `action.yml` and `src/` have zero diff against `<FROZEN_SHA>`
