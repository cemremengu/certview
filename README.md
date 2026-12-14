# certview

Inspect an X.509 certificate in one command. Open the interactive viewer to switch between **General**, **Details** and **Certification Path**.

```sh
certview server.crt
certview --tui server.crt
```

## Try the included example

Extract the complete ZIP first. Run these commands from the folder containing this README. The demo certificate is self-signed. Its trust warning is expected.

### Windows x64

Run the portable executable directly from PowerShell.

```powershell
.\dist\certview-windows-x86_64.exe --tui .\examples\server.crt
```

To install for your account, run the PowerShell script under your normal execution policy.

```powershell
.\certview-installer.ps1
& "$env:LOCALAPPDATA\certview\bin\certview.exe" .\examples\server.crt
```

You can add the printed directory to your user PATH. The provided executable is unsigned. Use Windows Terminal for best results.

### Linux x86-64 and WSL

```sh
sh certview-installer.sh
export PATH="$HOME/.local/bin:$PATH"
certview examples/server.crt
certview --tui examples/server.crt
```

The prebuilt Linux binary requires glibc 2.38 or later. For older systems, build from source with Cargo. The installer verifies the SHA-256 checksum, checks the executable and installs it under `~/.local/bin`. It runs without sudo. Set `CERTVIEW_INSTALL_DIR` to an absolute path for a different destination. Neither installer edits your shell profile, PATH or certificate store. To uninstall, remove the installed executable.

### macOS and other supported builds

The ZIP includes prebuilt x86-64 Windows and Linux binaries. On macOS or ARM Linux the same shell script builds locally when a matching binary is absent. Install a recent stable Rust toolchain, a C compiler, make and Perl first. On macOS use the Xcode command line tools. The first source build downloads dependencies from crates.io. On Windows a source build requires the Visual Studio C++ build tools and Perl.

## Commands

| Command | Output |
| --- | --- |
| `certview server.crt` | Summary, subject, issuer, alternative names, usage, fingerprints and path |
| `certview --details server.cer` | Summary and full OpenSSL field and extension decoding |
| `certview --chain fullchain.pem` | Path built for the first certificate, with verification result |
| `certview --ca-file root.pem --chain fullchain.pem` | Verify with explicit trust roots for this run only |
| `certview --expiry server.crt` | Validity window and approximate time remaining |
| `certview --verbose server.crt` | Full details, raw extension values and public certificate PEM |
| `certview --json server.crt` | Structured output with UTC timestamps, remaining seconds and trust result |
| `certview --json --verbose server.crt` | Include decoded text, extension hex and PEM in JSON |
| `certview --no-color server.crt` | Plain text, also automatic when redirected or NO_COLOR is set |
| `cat chain.pem \| certview` | Read a PEM bundle or a single DER certificate from stdin |
| `certview example.com:443` | Inspect the certificates presented during a TLS handshake |
| `certview --tui server.crt` | Open the keyboard-driven viewer in a terminal |

PEM and DER are detected by content. A PEM bundle should start with the certificate you want to verify, followed by any intermediate certificates. Extra certificates are shown in input order. The single trust result always belongs to the first certificate. Local input is limited to 16 MiB and 256 certificates. Private key blocks are ignored. No PFX, CSR, PKCS#7 or private key import is supported.

### Keyboard controls

| Keys | Action |
| --- | --- |
| Tab, Shift+Tab, ←, → | Switch views |
| ↑, ↓, j, k, Page Up, Page Down, Home, End | Scroll |
| n, p | Next or previous input certificate |
| q, Esc, Ctrl+C | Exit and restore the terminal |

## What the status means

**Validity** reports the time window according to the computer clock. It turns yellow with less than 30 days left. **Trust** reports OpenSSL path verification using locally available roots loaded through rustls-native-certs. Environment variables such as SSL_CERT_FILE can affect those roots. An explicit `--ca-file` replaces them for one invocation. Supplying a root inside the inspected bundle never makes it trusted by itself.

File inspection runs offline. It does not retrieve intermediates, check revocation, consult Certificate Transparency logs or test a hostname. Missing issuers can leave a partial path. The result can differ from the Windows Certificate Viewer or a browser.

Only use an explicit `host:port` or `[IPv6]:port` for a live TLS service. The initial handshake collects the chain even when it is expired or untrusted. No application data is sent. A separate check verifies the chain, TLS server purpose and hostname or IP address. An existing local file takes precedence.

**Exit status** is 0 for successful inspection, including an expired or untrusted certificate, and 1 for input, connection or usage errors. For scripts, check `trust.verified` and the relevant certificate fields in JSON. Treat the input and output as potentially sensitive.

## Build and test

```sh
cargo build --release --locked
cargo test --release --locked
python3 tests/smoke.py target/release/certview
```

The default build compiles OpenSSL into the executable. Developers with system OpenSSL headers can pass `--no-default-features`. The end-to-end suite uses Python 3 and the OpenSSL CLI to create a temporary CA and a loopback TLS server. It also drives a pseudo-terminal on Linux. With matching binaries and checksums in dist, run `sh tests/install.sh` to test installation and corruption handling.

## Publishing the one-line installers

The included GitHub Actions workflow tests on pushes to main and builds release assets for Linux, macOS and Windows. To publish in your own repository, push a version tag matching Cargo.toml, such as `v0.1.0`. The workflow inserts the repository and version into the installers before uploading them to that release. The following templates work **only after** a release exists. Replace OWNER and REPO.

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/OWNER/REPO/releases/latest/download/certview-installer.sh | sh
```

```powershell
irm https://github.com/OWNER/REPO/releases/latest/download/certview-installer.ps1 | iex
```

Use installers only from a trusted publisher. The checksum files detect corruption. They come from the same release as the binaries. The installers are available for review before running.

Third-party license notices are collected in THIRD-PARTY-NOTICES.txt.
