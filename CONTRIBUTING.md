# Contributing

This project follows the [umpty handbook](https://github.com/umpty/handbook). Read `process.md` there before the first change.

```sh
make check
```

runs the lint, tests and audit of CI. `make fmt` formats. A change is ready when `make check` passes.

```sh
make kernel
```

compares the answers with the kernel, in a container that is removed afterwards. Run it after every change to a rule or a fix. `KERNEL_ARGUMENTS="--trees 1000 --seed 7"` makes other trees. A difference is printed with the seed that makes it again.

## Requirements

- Rust through [rustup](https://rustup.rs); the toolchain is pinned in `rust-toolchain.toml`
- make
- Docker, for `make kernel`
- `make setup` installs the remaining tools

## Deviations

- There is no Windows build. Windows has other rules for everything this tool explains, and the program does not compile on other platforms than Linux and macOS.
