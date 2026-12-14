# certview

A read-only X.509 certificate viewer for the terminal.

```sh
certview server.crt
certview --tui server.crt
```

## Install

On Linux and macOS:

```sh
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/cemremengu/certview/releases/latest/download/certview-installer.sh | sh
```

On Windows (PowerShell):

```powershell
powershell -ExecutionPolicy Bypass -c "irm https://github.com/cemremengu/certview/releases/latest/download/certview-installer.ps1 | iex"
```

The installers put `certview` in `~/.local/bin` (`%USERPROFILE%\.local\bin` on Windows) and add it to your `PATH` if needed; no Rust toolchain or admin rights required. You can also download an archive for your platform from the [latest release](https://github.com/cemremengu/certview/releases/latest):

| Platform | File |
| --- | --- |
| Linux x86-64 | `certview-x86_64-unknown-linux-gnu.tar.xz` |
| Linux ARM64 | `certview-aarch64-unknown-linux-gnu.tar.xz` |
| macOS Intel | `certview-x86_64-apple-darwin.tar.xz` |
| macOS Apple silicon | `certview-aarch64-apple-darwin.tar.xz` |
| Windows x64 | `certview-x86_64-pc-windows-msvc.zip` |

Or build from source with Rust 1.88 or later:

```sh
cargo install --locked --git https://github.com/cemremengu/certview
```

## Usage

| Command | What it shows |
| --- | --- |
| `certview server.crt` | Summary, names, usage, fingerprints and trust path |
| `certview --details server.crt` | Every field and extension |
| `certview --chain fullchain.pem` | Certificate path and whether it is trusted |
| `certview --expiry server.crt` | Validity dates and time left |
| `certview --json server.crt` | JSON output |
| `certview --tui server.crt` | Interactive viewer |
| `certview example.com:443` | Certificates from a live TLS server |
| `cat chain.pem \| certview` | Read from stdin |

PEM and DER files are both supported. Run `certview --help` for all options.

In the interactive viewer, use Tab or the arrow keys to switch views, ↑ and ↓ to scroll, n and p to change certificate, and q to quit.

## Development

```sh
cargo build --release
cargo test --release
python3 tests/smoke.py target/release/certview
```

Releases are built with [dist](https://github.com/axodotdev/cargo-dist). Its settings are in `dist-workspace.toml`, and `.github/workflows/release.yml` is generated from them. After changing the settings, run `dist generate` (or `dist init` to upgrade dist), and do not edit the workflow by hand.

To release, set the version in `Cargo.toml` and push a matching tag, such as `v0.1.0`. GitHub Actions builds the archives and installers and publishes the release. Run `dist plan` to preview what a release will contain.
