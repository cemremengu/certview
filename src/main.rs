mod input;
mod model;
mod ui;
use model::{Certificate, Report};
use std::{
    env,
    io::{self, IsTerminal, Write},
    process::ExitCode,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const HELP: &str = concat!(
    "certview ",
    env!("CARGO_PKG_VERSION"),
    "   Read-only X.509 certificate viewer

Usage    certview [options] <file | host:port | ->
         cat chain.pem | certview

  -d, --details      Decode all fields and extensions
  -c, --chain        Show the path built for the first certificate
  -e, --expiry       Only show validity and remaining time
  -v, --verbose      Include full details, raw extensions and public PEM
  -j, --json         Emit structured JSON, combine with --details or --verbose
  -t, --tui          Browse General, Details and Certification Path tabs
      --ca-file FILE Use these PEM or DER roots instead of native trust roots
      --no-color     Disable terminal colors (also respects NO_COLOR)
  -h, --help         Print this help
  -V, --version      Print version

Local files are inspected offline. Put the leaf first in a PEM chain.
Only an explicit host:port connects to a server and checks its hostname.
Exit 0 means inspection succeeded. Check trust.verified in JSON for trust."
);

#[derive(Default, PartialEq, Copy, Clone)]
enum Mode {
    #[default]
    Summary,
    Chain,
    Expiry,
    Interactive,
}
#[derive(Default)]
struct Args {
    source: Option<String>,
    ca: Option<String>,
    mode: Mode,
    details: bool,
    verbose: bool,
    json: bool,
    plain: bool,
}
impl Args {
    fn parse() -> Result<Option<Self>> {
        let mut opt = Self::default();
        let mut args = env::args().skip(1);
        let mut literal = false;
        while let Some(arg) = args.next() {
            if !literal {
                match arg.as_str() {
                    "--" => {
                        literal = true;
                        continue;
                    }
                    "-h" | "--help" => {
                        println!("{HELP}");
                        return Ok(None);
                    }
                    "-V" | "--version" => {
                        println!("certview {}", env!("CARGO_PKG_VERSION"));
                        return Ok(None);
                    }
                    "--ca-file" => {
                        opt.ca = Some(args.next().ok_or("--ca-file requires a path")?);
                        continue;
                    }
                    "--no-color" => {
                        opt.plain = true;
                        continue;
                    }
                    "-d" | "--details" => {
                        opt.details = true;
                        continue;
                    }
                    "-v" | "--verbose" => {
                        opt.verbose = true;
                        continue;
                    }
                    "-j" | "--json" => {
                        opt.json = true;
                        continue;
                    }
                    "-e" | "--expiry" | "-c" | "--chain" | "-t" | "--tui" => {
                        if opt.mode != Mode::Summary {
                            return Err("choose only one of --chain, --expiry or --tui".into());
                        }
                        opt.mode = match arg.as_str() {
                            "-e" | "--expiry" => Mode::Expiry,
                            "-c" | "--chain" => Mode::Chain,
                            _ => Mode::Interactive,
                        };
                        continue;
                    }
                    x if x.starts_with('-') && x != "-" => {
                        return Err(format!("unknown option {x} (see --help)").into());
                    }
                    _ => {}
                }
            }
            if opt.source.replace(arg).is_some() {
                return Err("provide one file, PEM bundle or host:port".into());
            }
        }
        if opt.mode != Mode::Summary && (opt.json || opt.details || opt.verbose) {
            return Err(
                "use --json, --details and --verbose separately from --chain, --expiry or --tui"
                    .into(),
            );
        }
        if opt.source.is_none() {
            if io::stdin().is_terminal() {
                println!("{HELP}");
                return Ok(None);
            }
            opt.source = Some("-".into());
        }
        if opt.mode == Mode::Interactive
            && (opt.source.as_deref() == Some("-")
                || !io::stdout().is_terminal()
                || !io::stdin().is_terminal())
        {
            return Err("--tui needs an interactive terminal and a file or host:port".into());
        }
        Ok(Some(opt))
    }
}
fn run() -> Result<()> {
    let Some(opt) = Args::parse()? else {
        return Ok(());
    };
    let source = opt.source.unwrap();
    let (xs, host) = input::load(&source)?;
    let now = x509_parser::time::ASN1Time::now().timestamp();
    let certificates = xs
        .iter()
        .map(|x| {
            Certificate::parse(
                x,
                now,
                opt.details || opt.mode == Mode::Interactive,
                opt.verbose,
            )
        })
        .collect::<Result<_>>()?;
    let trust = input::verify(&xs, opt.ca.as_deref(), host)?;
    let report = Report {
        source,
        certificates,
        trust,
    };
    let color = !opt.plain
        && io::stdout().is_terminal()
        && env::var_os("NO_COLOR").is_none()
        && env::var("TERM").as_deref() != Ok("dumb");
    if opt.json {
        writeln!(
            io::stdout().lock(),
            "{}",
            serde_json::to_string_pretty(&report)?
        )?;
    } else if opt.mode == Mode::Interactive {
        ui::browse(&report, color)?;
    } else {
        ui::print(&report, opt.mode, color)?;
    }
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e)
            if e.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe) =>
        {
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("certview: {}", ui::safe(&e.to_string()));
            ExitCode::from(1)
        }
    }
}
