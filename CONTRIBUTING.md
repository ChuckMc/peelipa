# Contributing to dumptool

Thanks for your interest in contributing! Here's how to get started.

## Quick Start

```bash
# Clone & install
git clone https://github.com/ChuckMc/peelipa.git
cd peelipa
./install.sh

# Run tests
pytest tests/ -v

# Lint
ruff check dumptool.py
```

## Development

### Code Style

- Follow PEP 8
- Type annotations on all function signatures
- Use `ruff` for linting
- Keep functions small (<50 lines)
- Prefer immutable data patterns

### Project Structure

```
peelipa.py           # Main CLI tool
tests/
└── test_peelipa.py  # Pytest test suite
bin/
└── class-dump        # Bundled class-dump binary
install.sh            # One-click install
```

### Testing

Write tests for any new functionality:

```bash
# Run all tests
pytest tests/ -v

# With coverage
pytest tests/ --cov=dumptool --cov-report=term-missing
```

### Adding Features

1. Open an issue first to discuss the feature
2. Add tests before implementation (TDD)
3. Ensure all tests pass
4. Update the README if adding CLI flags

## Pull Request Process

1. Fork the repo
2. Create a feature branch (`git checkout -b feat/amazing-feature`)
3. Commit your changes (`git commit -m 'feat: add amazing feature'`)
4. Push to the branch (`git push origin feat/amazing-feature`)
5. Open a Pull Request

### PR Checklist

- [ ] Tests pass (`pytest tests/ -v`)
- [ ] Ruff lint clean (`ruff check dumptool.py`)
- [ ] New CLI flags documented in README
- [ ] CHANGELOG.md updated

## Feature Ideas

Looking for ways to contribute? Try these:

| Idea | Difficulty | Area |
|------|-----------|------|
| Swift header stub generation | Medium | Feature |
| Embedded framework dump | Hard | Feature |
| Hopper/Ghidra integration | Medium | Integration |
| Web UI for browsing headers | Hard | UI |
| Homebrew formula | Easy | Packaging |
| `pip install dumptool` (PyPI) | Medium | Distribution |

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
