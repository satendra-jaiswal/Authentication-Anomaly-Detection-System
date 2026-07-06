# Contributing to Auth Anomaly Detector

Thank you for your interest in contributing! This project is designed to be both
a functional security tool and a learning resource. We welcome contributions that
improve detection quality, documentation, code clarity, and educational value.

---

## 🚀 Getting Started

```bash
# 1. Fork the repository on GitHub

# 2. Clone your fork
git clone https://github.com/<your-username>/auth-anomaly-detector.git
cd auth-anomaly-detector

# 3. Create a virtual environment
python -m venv venv
venv\Scripts\activate        # Windows
source venv/bin/activate     # macOS/Linux

# 4. Install dependencies
pip install -r requirements.txt

# 5. Generate test data and run the pipeline
python data/generate_logs.py
python main.py

# 6. Run the test suite (all should pass)
python -m pytest tests/ -v
```

---

## 🌿 Branch Strategy

| Branch | Purpose |
|--------|---------|
| `main` | Stable, released code |
| `develop` | Integration branch for new features |
| `feature/<name>` | Individual feature branches |
| `fix/<name>` | Bug fix branches |
| `docs/<name>` | Documentation-only changes |

**Always branch from `develop`, not `main`.**

```bash
git checkout develop
git pull origin develop
git checkout -b feature/my-new-detector
```

---

## 📝 Commit Message Format

Follow the [Conventional Commits](https://www.conventionalcommits.org/) standard:

```
<type>(<scope>): <short description>

[optional body: what & why, not how]
[optional footer: breaking changes, issue refs]
```

**Types:**
- `feat` — new feature or detector
- `fix` — bug fix
- `docs` — documentation only
- `test` — adding or fixing tests
- `refactor` — code change that neither fixes a bug nor adds a feature
- `chore` — build process, dependency updates

**Examples:**
```
feat(detector): add password spraying detector (T1110.003)
fix(off_hours): handle cross-midnight time windows correctly
docs(readme): add dashboard screenshot and setup instructions
test(mfa_bypass): add test coverage for fatigue pattern
```

---

## 🔍 Adding a New Detector

1. Create `detectors/<detector_name>.py` with a `detect_<name>(df, ...)` function
2. Export it from `detectors/__init__.py`
3. Add its config to `config.yaml` under `detectors:` and `risk_weights:`
4. Add its MITRE mapping to `mitre_mapping.json`
5. Wire it up in `main.py` → `run_detectors()`
6. Add the username schema to `engine/alert_generator.py` → `_DETECTOR_USERNAME_SCHEMA`
7. Write tests in `tests/test_<detector_name>.py`
8. Update `README.md` detection table

---

## ✅ Code Standards

- Python 3.10+
- Type hints on all function signatures
- Docstrings on all public functions and modules
- Comments explaining **why**, not just what
- PEP 8 style (use `ruff` for auto-formatting)
- No hardcoded thresholds — all values must come from `config.yaml`

---

## 🧪 Testing Requirements

All pull requests must:
- Pass all existing tests (`pytest tests/ -v`)
- Include at least **3 tests** for each new detector:
  1. Positive detection test (should flag)
  2. False positive test (should NOT flag)
  3. Edge case (empty input, missing column, etc.)

---

## 📋 Pull Request Checklist

Before submitting a PR:
- [ ] Tests pass locally
- [ ] New code has type hints and docstrings
- [ ] No hardcoded values (use config.yaml)
- [ ] `CHANGELOG.md` updated
- [ ] PR description explains the change and why it's needed

---

## 💬 Questions?

Open a [GitHub Discussion](https://github.com/satendra-jaiswal/auth-anomaly-detector/discussions)
or tag `@satendra-jaiswal` in an issue. We're beginner-friendly and happy to help!
