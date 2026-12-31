//! Turns a trace into the story of the lookup, one numbered step per query.

use std::fmt::Write;
use std::time::Duration;

use crate::resolve::{Event, Outcome, Reply, Trace};
use crate::wire::{self, Name, Record};

pub struct Style {
    pub color: bool,
}

impl Style {
    fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }
    fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }
    fn good(&self, s: &str) -> String {
        self.paint("32", s)
    }
    fn bad(&self, s: &str) -> String {
        self.paint("31", s)
    }
}

pub fn tell(t: &Trace, style: &Style) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {}\n",
        style.bold(&t.qname.to_string()),
        wire::type_name(t.qtype)
    );
    let mut step = 0;
    for event in &t.events {
        match event {
            Event::Query {
                depth,
                zone,
                server,
                qname,
                qtype,
                took,
                reply,
                ..
            } => {
                step += 1;
                let pad = indent(*depth);
                let asks_other = *qname != t.qname || *qtype != t.qtype;
                let about = if asks_other {
                    format!(" about {qname} {}", wire::type_name(*qtype))
                } else {
                    String::new()
                };
                let _ = writeln!(
                    out,
                    "{pad}{} ask {} {}{about}  {}",
                    style.bold(&format!("{step:>2}")),
                    short(&server.name),
                    style.dim(&format!("({}, for {zone})", server.ip)),
                    style.dim(&ms(*took)),
                );
                for line in explain(reply, zone, qname, *qtype, style) {
                    let _ = writeln!(out, "{pad}   {line}");
                }
            }
            Event::FindServer { depth, ns } => {
                let _ = writeln!(
                    out,
                    "{}   {}",
                    indent(*depth),
                    style.dim(&format!(
                        "detour: nobody gave {}'s address, so look it up first",
                        short(ns)
                    ))
                );
            }
            Event::Restart {
                depth, target, from, ..
            } => {
                let how = if from.labels().is_empty() {
                    format!("start again at the root, this time for {target}")
                } else {
                    format!("start again for {target}, from the {from} servers already known")
                };
                let _ = writeln!(out, "{}   {}", indent(*depth), style.dim(&how));
            }
        }
    }
    out.push('\n');
    let _ = writeln!(out, "{}", summary(t, style));
    out
}

fn explain(reply: &Reply, zone: &Name, qname: &Name, qtype: u16, style: &Style) -> Vec<String> {
    match reply {
        Reply::Referral {
            zone: child,
            servers,
            glue,
        } => {
            let names: Vec<String> = servers.iter().map(short).collect();
            let mut lines = vec![format!("→ {child} is handled by {}", list(&names, 3))];
            let with_address = servers.iter().filter(|s| glue.iter().any(|g| &g.name == *s)).count();
            lines.push(style.dim(&match with_address {
                0 => format!("  no addresses included: those servers live outside {zone}"),
                n if n == servers.len() => "  addresses included (glue), so no detour needed".to_string(),
                n => format!("  addresses included for {n} of {}", servers.len()),
            }));
            lines
        }
        Reply::Answer { records, authoritative } => {
            let mut lines: Vec<String> = records
                .iter()
                .map(|r| style.good(&format!("✓ {}", record(r))))
                .collect();
            if !authoritative {
                lines.push(style.bad(&format!(
                    "  ! not authoritative: a real server for {zone} wouldn't answer this from a cache"
                )));
            }
            lines
        }
        Reply::Cname { target, records } => {
            let mut lines: Vec<String> = records.iter().map(|r| format!("↪ {}", record(r))).collect();
            lines.push(format!("  {qname} is an alias for {target}"));
            lines
        }
        Reply::NxDomain => vec![style.bad(&format!("✗ {qname} does not exist (NXDOMAIN)"))],
        Reply::NoData => vec![style.bad(&format!(
            "✗ {qname} exists, but has no {} records",
            wire::type_name(qtype)
        ))],
        Reply::Failed(why) => vec![style.bad(&format!("✗ {why}, trying the next server"))],
    }
}

fn summary(t: &Trace, style: &Style) -> String {
    let queries = t.events.iter().filter(|e| matches!(e, Event::Query { .. })).count();
    let mut servers: Vec<&Name> = t
        .events
        .iter()
        .filter_map(|e| match e {
            Event::Query { server, .. } => Some(&server.name),
            _ => None,
        })
        .collect();
    servers.sort();
    servers.dedup();
    let detours = t
        .events
        .iter()
        .filter(|e| matches!(e, Event::FindServer { .. }))
        .count();
    let mut s = match &t.outcome {
        Outcome::Answer(records) => {
            let finals: Vec<String> = records
                .iter()
                .map(|r| {
                    record(r)
                        .split_once(' ')
                        .map_or(String::new(), |(_, rest)| rest.to_string())
                })
                .collect();
            // The steps above list every record; the summary keeps to the first two.
            let shown = match finals.len() {
                0..=2 => finals.join(", "),
                n => format!("{}, {} and {} more", finals[0], finals[1], n - 2),
            };
            style.good(&format!("answer: {shown}"))
        }
        Outcome::NxDomain => style.bad(&format!("{} does not exist", t.qname)),
        Outcome::NoData => style.bad(&format!("{} has no {} records", t.qname, wire::type_name(t.qtype))),
        Outcome::Failed(why) => style.bad(&format!("failed: {why}")),
    };
    // dnsstory never asks for recursion, so an authoritative server always sets AA on its
    // answers. A non-authoritative one came from something in the middle.
    let intercepted = t.events.iter().any(|e| {
        matches!(
            e,
            Event::Query {
                reply: Reply::Answer {
                    authoritative: false,
                    ..
                },
                ..
            }
        )
    });
    if intercepted {
        let _ = write!(
            s,
            "\n{}",
            style.bad("warning: something on this network answered for the real servers (DNS interception), so this isn't the real path")
        );
    }
    let plural = |n: usize, word: &str| {
        if n == 1 {
            format!("1 {word}")
        } else {
            format!("{n} {word}s")
        }
    };
    let _ = write!(
        s,
        "\n{}",
        style.dim(&format!(
            "{} to {} in {}{}",
            plural(queries, "query").replace("querys", "queries"),
            plural(servers.len(), "server"),
            ms(t.took),
            match detours {
                0 => String::new(),
                n => format!(", {} to find a name server's address", plural(n, "detour")),
            }
        ))
    );
    s
}

/// The record without its owner name repeated when it's obvious: "A 93.184.215.14 (1h)".
fn record(r: &Record) -> String {
    let full = r.to_string();
    // Record's Display is "name ttl TYPE data"; reorder to "name TYPE data (ttl)".
    let mut parts = full.splitn(4, ' ');
    let (name, _ttl, rtype, data) = (
        parts.next().unwrap_or(""),
        parts.next(),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
    );
    format!("{name} {rtype} {data} ({})", ttl(r.ttl))
}

fn ttl(secs: u32) -> String {
    match secs {
        s if s >= 86_400 && s % 86_400 == 0 => format!("{}d", s / 86_400),
        s if s >= 3600 && s % 3600 == 0 => format!("{}h", s / 3600),
        s if s >= 60 && s % 60 == 0 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}

fn ms(d: Duration) -> String {
    format!("{} ms", d.as_millis())
}

fn short(n: &Name) -> String {
    n.to_string().trim_end_matches('.').to_string()
}

fn list(items: &[String], show: usize) -> String {
    match items.len() {
        0 => "nobody".into(),
        n if n <= show => items.join(", "),
        n => format!("{} and {} more", items[..show].join(", "), n - show),
    }
}

/// Each detour level is drawn as a bar so nested lookups read as asides.
fn indent(depth: usize) -> String {
    "   │".repeat(depth)
}

/// The chain of trust, one line per check, then the verdict.
pub fn tell_chain(c: &crate::chain::Chain, style: &Style) -> String {
    use crate::chain::{Check, Verdict};
    use crate::dnssec::algorithm_name;
    let mut out = format!("\n{}\n", style.bold("DNSSEC, from the root key down"));
    for check in &c.checks {
        let line = match check {
            Check::Anchor { tag } => {
                let name = if *tag == 38696 { " (KSK-2024)" } else { "" };
                style.dim(&format!("  start from root key {tag}{name}, built into dnsstory"))
            }
            Check::Keys {
                zone,
                count,
                signed_by,
                algorithm,
            } => style.good(&format!(
                "  ✓ {zone} has {count} {}, signed by key {signed_by} ({})",
                if *count == 1 { "key" } else { "keys" },
                algorithm_name(*algorithm)
            )),
            Check::Vouched {
                child,
                parent,
                key,
                signed_by,
            } => style.good(&format!(
                "  ✓ {parent} vouches for {child} key {key} (a DS record, signed by key {signed_by})"
            )),
            Check::Unsigned { child, parent } => style.bad(&format!(
                "  ! {child} isn't signed: {parent} published no DS for it (the proof of that isn't checked yet)"
            )),
            Check::Answer {
                name,
                rtype,
                signed_by,
                algorithm,
            } => style.good(&format!(
                "  ✓ {name} {} is signed by key {signed_by} ({})",
                wire::type_name(*rtype),
                algorithm_name(*algorithm)
            )),
            Check::Problem { what, why } => style.bad(&format!("  ✗ {what}: {why}")),
        };
        out.push_str(&line);
        out.push('\n');
    }
    let verdict = match &c.verdict {
        Verdict::Secure => style.good("secure: every hop checked, from the root key to the answer"),
        Verdict::Insecure(zone) => style.bad(&format!(
            "insecure: {zone} and everything below it are unsigned, so the answer can't be checked"
        )),
        Verdict::Bogus(why) => style.bad(&format!(
            "bogus: {why}. A validating resolver would refuse this answer."
        )),
    };
    out.push_str(&verdict);
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolve::fake::*;
    use crate::resolve::resolve;

    fn story(name: &str, qtype: u16) -> String {
        let mut net = internet();
        let mut t = resolve(&mut net, &n(name), qtype);
        // Real timings vary; pin them so the text is stable.
        t.took = Duration::from_millis(42);
        for e in &mut t.events {
            if let Event::Query { took, .. } = e {
                *took = Duration::from_millis(7);
            }
        }
        tell(&t, &Style { color: false })
    }

    #[test]
    fn the_whole_story_of_a_glueless_lookup() {
        let s = story("www.example.com", wire::A);
        let expected = "\
www.example.com. A

 1 ask a.root-servers.net (198.41.0.4, for .)  7 ms
   → com. is handled by a.gtld-servers.net
     addresses included (glue), so no detour needed
 2 ask a.gtld-servers.net (192.5.6.30, for com.)  7 ms
   → example.com. is handled by ns1.hosting.net, ns2.hosting.net
     no addresses included: those servers live outside com.
   detour: nobody gave ns1.hosting.net's address, so look it up first
   │ 3 ask a.root-servers.net (198.41.0.4, for .) about ns1.hosting.net. A  7 ms
   │   → net. is handled by a.gtld-servers.net
   │     addresses included (glue), so no detour needed
   │ 4 ask a.gtld-servers.net (192.5.6.30, for net.) about ns1.hosting.net. A  7 ms
   │   → hosting.net. is handled by ns1.hosting.net
   │     addresses included (glue), so no detour needed
   │ 5 ask ns1.hosting.net (203.0.113.53, for hosting.net.) about ns1.hosting.net. A  7 ms
   │   ✓ ns1.hosting.net. A 203.0.113.53 (1h)
 6 ask ns1.hosting.net (203.0.113.53, for example.com.)  7 ms
   ✓ www.example.com. A 93.184.215.14 (1h)

answer: A 93.184.215.14 (1h)
6 queries to 3 servers in 42 ms, 1 detour to find a name server's address
";
        assert_eq!(s, expected, "\n{s}");
    }

    #[test]
    fn aliases_missing_names_and_colour() {
        let s = story("blog.example.com", wire::A);
        assert!(s.contains("↪ blog.example.com. CNAME www.example.com. (1h)"), "{s}");
        assert!(
            s.contains("start again for www.example.com., from the example.com. servers already known"),
            "{s}"
        );
        assert!(
            s.contains("answer: CNAME www.example.com. (1h), A 93.184.215.14 (1h)"),
            "{s}"
        );
        assert!(story("nope.example.com", wire::A).contains("✗ nope.example.com. does not exist (NXDOMAIN)"));
        assert!(story("www.example.com", wire::AAAA).contains("has no AAAA records"));
        let mut net = internet();
        let t = resolve(&mut net, &n("www.example.com"), wire::A);
        let coloured = tell(&t, &Style { color: true });
        assert!(coloured.contains("\x1b[32m✓"));
    }

    #[test]
    fn an_intercepted_lookup_says_so() {
        // What a network that hijacks port 53 does: "the root" answers straight away, without AA.
        let mut net = FakeNet::default();
        net.zone(".", &[[198, 41, 0, 4]], vec![a("www.example.com", [192, 0, 2, 9])]);
        let mut t = resolve(&mut net, &n("www.example.com"), wire::A);
        if let Some(Event::Query {
            reply: Reply::Answer { authoritative, .. },
            ..
        }) = t.events.first_mut()
        {
            *authoritative = false;
        }
        let s = tell(&t, &Style { color: false });
        assert!(
            s.contains("! not authoritative: a real server for . wouldn't answer this from a cache"),
            "{s}"
        );
        assert!(
            s.contains("warning: something on this network answered for the real servers"),
            "{s}"
        );
        assert!(!story("www.example.com", wire::A).contains("warning"));
    }

    #[test]
    fn a_long_answer_is_cut_short_in_the_summary() {
        let mut net = internet();
        let mx: Vec<Record> = (1..=5)
            .map(|i| rec("example.com", wire::MX, wire::RData::Mx(i, n("mx.example.com"))))
            .collect();
        net.zones[4].records.retain(|r| r.rtype != wire::MX);
        net.zones[4].records.extend(mx);
        let t = resolve(&mut net, &n("example.com"), wire::MX);
        let s = tell(&t, &Style { color: false });
        assert!(
            s.contains("answer: MX 1 mx.example.com. (1h), MX 2 mx.example.com. (1h) and 3 more"),
            "{s}"
        );
    }

    #[test]
    fn small_helpers() {
        assert_eq!(ttl(86_400), "1d");
        assert_eq!(ttl(300), "5m");
        assert_eq!(ttl(61), "61s");
        let names: Vec<String> = (1..=5).map(|i| format!("s{i}")).collect();
        assert_eq!(list(&names, 3), "s1, s2, s3 and 2 more");
    }
}
