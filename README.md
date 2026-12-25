<img src=".github/logo.svg" width="72" height="72" alt="">

# pathwhy

Explains why a user or process can or cannot read, write, execute, create or delete a path.

Not released yet.

## Install and update

Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/umpty/install/main/install.sh | sh -s -- pathwhy
```

Windows:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/umpty/install/main/install.ps1))) -Name pathwhy
```

Run the same command again to update. With Homebrew: `brew install umpty/tap/pathwhy` and `brew upgrade`.

## Usage

```sh
pathwhy
```

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
