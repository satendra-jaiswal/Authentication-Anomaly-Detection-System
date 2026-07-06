# =============================================================================
# Makefile — Auth Anomaly Detector
#
# Usage:
#   make help          Show this help message
#   make install       Install all dependencies
#   make run           Run the full detection pipeline
#   make dashboard     Launch the Streamlit dashboard
#   make test          Run the test suite
#   make coverage      Run tests with coverage report
#   make lint          Lint the codebase with ruff
#   make generate      Regenerate synthetic log data
#   make clean         Remove generated files
#   make docker-build  Build the Docker image
#   make docker-run    Run via Docker Compose
# =============================================================================

.PHONY: help install run dashboard test coverage lint generate clean \
        docker-build docker-run

# ── Defaults ──────────────────────────────────────────────────────────────────
PYTHON  = python
PIP     = pip
PYTEST  = python -m pytest
RUFF    = python -m ruff

# ── Help ──────────────────────────────────────────────────────────────────────
help:
	@echo ""
	@echo "  Auth Anomaly Detector — Available Commands"
	@echo "  ─────────────────────────────────────────"
	@echo "  make install       Install all dependencies"
	@echo "  make generate      Regenerate synthetic auth logs"
	@echo "  make run           Run the full 11-detector pipeline"
	@echo "  make dashboard     Launch the Streamlit SOC dashboard"
	@echo "  make test          Run all tests"
	@echo "  make coverage      Run tests + show coverage report"
	@echo "  make lint          Lint code with ruff"
	@echo "  make clean         Remove generated files (alerts.json, __pycache__)"
	@echo "  make docker-build  Build Docker image"
	@echo "  make docker-run    Run the pipeline in Docker"
	@echo ""

# ── Setup ─────────────────────────────────────────────────────────────────────
install:
	$(PIP) install -r requirements.txt
	@echo "✅ Dependencies installed."

# ── Pipeline ──────────────────────────────────────────────────────────────────
generate:
	$(PYTHON) data/generate_logs.py

run: generate
	$(PYTHON) main.py

dashboard:
	streamlit run dashboard/app.py

# ── Testing ───────────────────────────────────────────────────────────────────
test:
	$(PYTEST) tests/ -v

coverage:
	$(PYTEST) tests/ --cov=. --cov-report=term-missing --cov-report=html
	@echo "📊 HTML report: htmlcov/index.html"

# ── Code Quality ──────────────────────────────────────────────────────────────
lint:
	$(RUFF) check . --fix

# ── Cleanup ───────────────────────────────────────────────────────────────────
clean:
	@rm -f alerts.json
	@find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	@find . -type d -name ".pytest_cache" -exec rm -rf {} + 2>/dev/null || true
	@find . -type d -name "htmlcov" -exec rm -rf {} + 2>/dev/null || true
	@find . -name "*.pyc" -delete 2>/dev/null || true
	@echo "🧹 Cleaned."

# ── Docker ────────────────────────────────────────────────────────────────────
docker-build:
	docker build -t auth-anomaly-detector:latest .

docker-run:
	docker-compose up --build
