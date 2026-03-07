# Contributing to depwatch

Thanks for your interest in contributing!

## Development Setup

```bash
git clone https://github.com/nicolas/depwatch.git
cd depwatch
python -m venv .venv
source .venv/bin/activate
pip install -e .
pip install pytest respx pytest-asyncio ruff
```

## Running Tests

```bash
pytest tests/ -v
```

## Linting

```bash
ruff check src/ tests/
ruff format src/ tests/
```

## Submitting Changes

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-change`)
3. Make your changes and add tests
4. Ensure all tests pass and ruff is clean
5. Commit with a descriptive message
6. Open a pull request

## Reporting Issues

Open an issue on GitHub with:
- What you expected to happen
- What actually happened
- Steps to reproduce
- Your Python version and OS
