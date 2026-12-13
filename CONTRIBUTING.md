# Contributing to libkeepass

Thanks for considering contributing to libkeepass! This document describes how to build the project, the code style we follow, and what to keep in mind when opening issues or pull requests.

## Contents

- [Getting Started](#getting-started)
  - [Language Standard](#language-standard)
  - [Prerequisites](#prerequisites)
  - [Building and Testing](#building-and-testing)
  - [Before You Submit](#before-you-submit)
- [Code Style](#code-style)
  - [Checking Formatting](#checking-formatting)
  - [Static Analysis](#static-analysis)
- [Documentation](#documentation)
- [Opening an Issue](#opening-an-issue)
- [Submitting a Pull Request](#submitting-a-pull-request)
- [License and Legal](#license-and-legal)

## Getting Started

The project is a C++17 library using [CMake](https://cmake.org/) and [Conan](https://conan.io/) for dependency management. The public API lives in `src/include/libkeepass/`.

### Language Standard

The project requires **C++17** as its minimum and officially supported language
standard. Dropping the earlier C++11 baseline (which had been used only as a
declared minimum while CI and the documentation already built with C++17) makes
`std::optional`, `std::string_view`, structured bindings and `if constexpr`
available throughout the public API and the parser. The CMake targets enforce
this via `target_compile_features(... cxx_std_17)`.

### Prerequisites

- A C++17 compatible compiler (GCC 10+, Clang 12+, MSVC 19.20+)
- CMake >= 3.16
- Conan 2 (`pip install "conan>=2"`)

### Building and Testing

Dependencies (OpenSSL, zlib, pugixml, Argon2, Google Test) are fetched and built automatically by the Conan provider during configuration:

```sh
conan profile detect --force

# Configure (Conan dependencies are provisioned automatically)
cmake -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_STANDARD=17

# Build
cmake --build build -j $(nproc)

# Run the unit tests
ctest --test-dir build --output-on-failure
```

> **Note:** On macOS with Homebrew OpenSSL installed, a locally found `/usr/local/include` may shadow the Conan OpenSSL headers and break the `-Werror -Wold-style-cast` build. In that case configure with `-DCMAKE_OSX_SYSROOT="$(xcrun --show-sdk-path)"`.

The `kpx` command line tool is built from `cli/` and the tests from `test/`; a full build also verifies that the library links correctly in both.

Unified quality profile (global runner, detects this repository):

```sh
python3 ~/.config/opencode/skills/quality-gates/scripts/quality-check.py fast|standard|full
```

### Before You Submit

1. The whole test suite must pass: `ctest --test-dir build --output-on-failure`.
2. The formatting and static analysis checks must pass locally (see below).
3. New public API must be documented (see [Documentation](#documentation)).

## Code Style

We use two tools to keep the code consistent, both enforced by the CI workflow `.github/workflows/lint.yml`:

| Tool | Config | Purpose |
|------|--------|---------|
| `clang-format` | `.clang-format` | Formatting (2-space indent, LLVM style base, 100 column limit) |
| `clang-tidy` | `.clang-tidy` | Static analysis (`bugprone-*`, `performance-*`, `modernize-*`, `readability-*`) |

### Checking Formatting

```sh
clang-format --dry-run --Werror $(git ls-files '*.cc' '*.hh')
```

To apply the formatting to changed files instead:

```sh
clang-format -i <changed files>
```

### Static Analysis

`: run-clang-tidy` needs the compile commands, so configure the build first. Use the same toolchain version as CI (see `.github/workflows/lint.yml` for the pinned versions):

```sh
cmake -B build-lint -DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_STANDARD=17
run-clang-tidy -p build-lint -extra-arg=-Wno-unknown-warning-option src cli test
```

> The `-extra-arg` option is only needed when the compile database was
> generated for GCC (it prevents clang from erroring on GCC-only warning
> flags); clang-generated databases do not require it.

> `clang-format` and `clang-tidy` from the current LLVM releases (e.g. `22.1.8`) can be installed through Homebrew (`llvm`), a Linux package manager, or as Python packages (`pip install "clang-format==22.1.8" "clang-tidy==22.1.8"`).

## Documentation

- The public API in `src/include/libkeepass/*.hh` is documented with Doxygen comments (`///` or `/** */`) and a hosted version is published to GitHub Pages on every push to `main`.
- User-facing changes go into `CHANGELOG.md` following the [Keep a Changelog](https://keepachangelog.com/) format. Add a `[Unreleased]` entry or a new section depending on where the `[Unreleased]` link of the previous section points.

## Opening an Issue

Use GitHub Issues to report bugs or request features. Before opening one, search the existing issues to avoid duplicates. The repository provides templates that guide you through the information we need:

- **Bug reports:** `.github/ISSUE_TEMPLATE/bug_report.md` — please include the libkeepass version or commit you are using, the `kpx` command line (or API snippet) that reproduces the problem, and the expected vs. actual behaviour.
- **Feature requests:** `.github/ISSUE_TEMPLATE/feature_request.md` — please describe the problem or workflow you want to enable, plus the behaviour you would expect from a solution.

For security vulnerabilities, do **not** open a public issue; follow the instructions in [SECURITY.md](SECURITY.md) instead.

## Submitting a Pull Request

1. [Fork](https://github.com/dkruempe/libkeepass/fork) the repository and create a feature branch from `master`.
2. Make focused, self-contained changes. Keep commits small with descriptive messages in the style of the existing history (e.g. `Fix off-by-one in KDBX header parsing`).
3. Run the tests and the checks described in [Before You Submit](#before-you-submit).
4. Open the pull request against `master` using the template in `.github/PULL_REQUEST_TEMPLATE.md` and summarize your changes; reference the issue it fixes, if any.
5. The CI workflows (build on Linux/macOS/Windows, lint, and docs) must pass.

## License and Legal

libkeepass is licensed under the [GNU General Public License v3](LICENSE). Your contributions are accepted under the same license. Keep the existing copyright and license headers at the top of modified files; if you add significantly new files, copy the header and adjust the copyright line accordingly.

---

Thank you for contributing! If anything in this guide is unclear, feel free to ask in your issue or pull request.