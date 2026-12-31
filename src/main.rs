mod bignum;
mod chain;
mod dnssec;
mod json;
mod net;
mod p256;
mod resolve;
mod rsa;
mod sha256;
mod story;
mod wire;

use std::io::IsTerminal;
use std::process::ExitCode;
use std::time::Duration;

const HELP: &str = "\
dnsstory: resolve a name from the root down and tell the story of every hop

usage: dnsstory NAME [TYPE] [--dnssec] [--json] [--timeout MS] [--no-color]

TYPE is A (default), AAAA, NS, MX, TXT, CNAME, SOA, ... or TYPE<number>.
Exit codes: 0 answer, 1 no such name or type, 2 usage, 3 lookup failed,
4 DNSSEC says the answer is bogus.

dnsstory asks the root servers itself, so it needs to reach UDP port 53 on the
internet; it never asks your own resolver.

  --dnssec       also check the chain of trust, from the root key to the answer
  --json         print the trace as JSON instead of the story
  --timeout MS   how long to wait for each server (default 2000)
  --no-color     plain text (also NO_COLOR, or when piped)
  -h, --help     this help
  -V, --version  the version
";

#[derive(Debug)]
struct Args {
    name: wire::Name,
    qtype: u16,
    timeout: Duration,
    color: bool,
    json: bool,
    dnssec: bool,
}

fn parse(args: impl IntoIterator<Item = String>) -> Result<Option<Args>, String> {
    let mut positional = vec![];
    let mut timeout = Duration::from_millis(2000);
    let mut color = true;
    let mut json = false;
    let mut dnssec = false;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{HELP}");
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("dnsstory {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--no-color" => color = false,
            "--json" => json = true,
            "--dnssec" => dnssec = true,
            "--timeout" => {
                let ms: u64 = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|&ms| ms > 0)
                    .ok_or("--timeout needs a number of milliseconds")?;
                timeout = Duration::from_millis(ms);
            }
            flag if flag.starts_with('-') => return Err(format!("unknown option {flag} (try --help)")),
            _ => positional.push(a),
        }
    }
    let (name, qtype) = match positional.as_slice() {
        [name] => (name, "A"),
        [name, qtype] => (name, qtype.as_str()),
        [] => return Err("which name? usage: dnsstory NAME [TYPE]".into()),
        _ => return Err("too many arguments: dnsstory NAME [TYPE]".into()),
    };
    let qtype = wire::type_from_name(qtype).ok_or_else(|| format!("unknown record type {qtype}"))?;
    Ok(Some(Args {
        name: wire::Name::parse(name)?,
        qtype,
        timeout,
        color,
        json,
        dnssec,
    }))
}

fn main() -> ExitCode {
    let args = match parse(std::env::args().skip(1)) {
        Ok(Some(a)) => a,
        Ok(None) => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("dnsstory: {e}");
            return ExitCode::from(2);
        }
    };
    let mut network = net::Network { timeout: args.timeout };
    let trace = resolve::resolve_with(&mut network, &args.name, args.qtype, args.dnssec);
    let color =
        args.color && std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());
    let chain = args.dnssec.then(|| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as u32);
        let root = std::net::IpAddr::V4(resolve::ROOT_HINTS[0].1.into());
        chain::validate(&trace, &mut network, &dnssec::ROOT_ANCHOR, root, now)
    });
    if args.json {
        println!("{}", json::trace(&trace));
    } else {
        let style = story::Style { color };
        print!("{}", story::tell(&trace, &style));
        if let Some(c) = &chain {
            print!("{}", story::tell_chain(c, &style));
        }
    }
    if matches!(
        chain,
        Some(chain::Chain {
            verdict: chain::Verdict::Bogus(_),
            ..
        })
    ) {
        return ExitCode::from(4);
    }
    match trace.outcome {
        resolve::Outcome::Answer(_) => ExitCode::SUCCESS,
        resolve::Outcome::NxDomain | resolve::Outcome::NoData => ExitCode::from(1),
        resolve::Outcome::Failed(_) => ExitCode::from(3),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str]) -> Result<Option<Args>, String> {
        parse(args.iter().map(|s| s.to_string()))
    }

    #[test]
    fn arguments() {
        let a = run(&["Example.com", "mx", "--timeout", "500"]).unwrap().unwrap();
        assert_eq!(
            (a.name.to_string(), a.qtype, a.timeout.as_millis()),
            ("example.com.".into(), wire::MX, 500)
        );
        assert_eq!(run(&["example.com"]).unwrap().unwrap().qtype, wire::A);
        assert!(run(&["example.com", "--json"]).unwrap().unwrap().json);
        assert!(run(&[]).unwrap_err().contains("which name"));
        assert!(run(&["x", "BOGUS"]).unwrap_err().contains("unknown record type"));
        assert!(run(&["x", "--timeout", "0"]).is_err());
        assert!(run(&["x", "--nope"]).unwrap_err().contains("--nope"));
    }
}
