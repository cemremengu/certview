# certview

A read-only X.509 certificate viewer for the terminal.

```sh
certview server.crt
certview --tui server.crt
```

## Install

Download the binary for your platform from the [latest release](https://github.com/cemremengu/certview/releases/latest):

| Platform | File |
| --- | --- |
| Linux x86-64 | `certview-linux-x86_64` |
| Linux ARM64 | `certview-linux-arm64` |
| macOS Intel | `certview-macos-x86_64` |
| macOS Apple silicon | `certview-macos-arm64` |
| Windows x64 | `certview-windows-x86_64.exe` |

Rename it to `certview` (`certview.exe` on Windows) and put it on your PATH. On Linux and macOS, also run `chmod +x certview`.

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

To release, set the version in `Cargo.toml` and push a matching tag, such as `v0.1.0`. GitHub Actions builds the binaries and publishes the release.
