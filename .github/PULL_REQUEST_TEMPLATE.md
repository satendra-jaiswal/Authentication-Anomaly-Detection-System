## Description

Brief description of what this PR changes and why.

Closes #<!-- issue number -->

## Type of Change

- [ ] 🐛 Bug fix
- [ ] ✨ New feature / detector
- [ ] 📚 Documentation
- [ ] ♻️ Refactor
- [ ] 🧪 Tests only

## MITRE ATT&CK

If this adds or modifies a detector, which technique does it cover?
- Technique ID: e.g., T1110.003
- Technique Name: e.g., Password Spraying

## Checklist

- [ ] Tests pass locally (`python -m pytest tests/ -v`)
- [ ] New detector has ≥ 3 tests (positive, false-positive, edge case)
- [ ] Type hints and docstrings are present
- [ ] No hardcoded thresholds (all values in config.yaml)
- [ ] `CHANGELOG.md` updated
- [ ] `README.md` detection table updated (if new detector added)
