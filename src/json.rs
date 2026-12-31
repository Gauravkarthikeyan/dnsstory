//! The trace as JSON, for scripts: one object per event, in the order they happened.

use std::fmt::Write;

use crate::resolve::{Event, Outcome, Reply, Trace};
use crate::wire::{self, Record};

pub fn trace(t: &Trace) -> String {
    let events: Vec<String> = t.events.iter().map(event).collect();
    format!(
        "{{\"name\":{},\"type\":{},\"outcome\":{},\"took_ms\":{},\"events\":[{}]}}",
        string(&t.qname.to_string()),
        string(&wire::type_name(t.qtype)),
        outcome(&t.outcome),
        t.took.as_millis(),
        events.join(",")
    )
}

fn event(e: &Event) -> String {
    match e {
        Event::Query {
            depth,
            zone,
            server,
            qname,
            qtype,
            took,
            reply,
            ..
        } => format!(
            "{{\"event\":\"query\",\"depth\":{depth},\"zone\":{},\"server\":{},\"ip\":{},\"name\":{},\"type\":{},\"ms\":{},\"reply\":{}}}",
            string(&zone.to_string()),
            string(&server.name.to_string()),
            string(&server.ip.to_string()),
            string(&qname.to_string()),
            string(&wire::type_name(*qtype)),
            took.as_millis(),
            reply_json(reply)
        ),
        Event::FindServer { depth, ns } => {
            format!(
                "{{\"event\":\"find_server\",\"depth\":{depth},\"server\":{}}}",
                string(&ns.to_string())
            )
        }
        Event::Restart {
            depth,
            alias,
            target,
            from,
        } => format!(
            "{{\"event\":\"restart\",\"depth\":{depth},\"alias\":{},\"target\":{},\"from\":{}}}",
            string(&alias.to_string()),
            string(&target.to_string()),
            string(&from.to_string())
        ),
    }
}

fn reply_json(r: &Reply) -> String {
    match r {
        Reply::Answer { records, authoritative } => {
            format!(
                "{{\"kind\":\"answer\",\"authoritative\":{authoritative},\"records\":{}}}",
                records_json(records)
            )
        }
        Reply::Cname { target, records } => format!(
            "{{\"kind\":\"cname\",\"target\":{},\"records\":{}}}",
            string(&target.to_string()),
            records_json(records)
        ),
        Reply::Referral { zone, servers, glue } => {
            let servers: Vec<String> = servers.iter().map(|s| string(&s.to_string())).collect();
            let glue: Vec<String> = glue
                .iter()
                .map(|g| {
                    format!(
                        "{{\"server\":{},\"ip\":{}}}",
                        string(&g.name.to_string()),
                        string(&g.ip.to_string())
                    )
                })
                .collect();
            format!(
                "{{\"kind\":\"referral\",\"zone\":{},\"servers\":[{}],\"glue\":[{}]}}",
                string(&zone.to_string()),
                servers.join(","),
                glue.join(",")
            )
        }
        Reply::NxDomain => "{\"kind\":\"nxdomain\"}".into(),
        Reply::NoData => "{\"kind\":\"nodata\"}".into(),
        Reply::Failed(why) => format!("{{\"kind\":\"failed\",\"error\":{}}}", string(why)),
    }
}

fn outcome(o: &Outcome) -> String {
    match o {
        Outcome::Answer(records) => format!("{{\"kind\":\"answer\",\"records\":{}}}", records_json(records)),
        Outcome::NxDomain => "{\"kind\":\"nxdomain\"}".into(),
        Outcome::NoData => "{\"kind\":\"nodata\"}".into(),
        Outcome::Failed(why) => format!("{{\"kind\":\"failed\",\"error\":{}}}", string(why)),
    }
}

fn records_json(records: &[Record]) -> String {
    let items: Vec<String> = records
        .iter()
        .map(|r| {
            // Record's Display is "name ttl TYPE data"; the data is everything after the type.
            let shown = r.to_string();
            let data = shown.splitn(4, ' ').nth(3).unwrap_or("");
            format!(
                "{{\"name\":{},\"type\":{},\"ttl\":{},\"data\":{}}}",
                string(&r.name.to_string()),
                string(&wire::type_name(r.rtype)),
                r.ttl,
                string(data)
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

fn string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolve::fake::*;
    use crate::resolve::resolve;

    #[test]
    fn a_glueless_lookup_as_json() {
        let mut net = internet();
        let j = trace(&resolve(&mut net, &n("www.example.com"), wire::A));
        assert!(
            j.starts_with("{\"name\":\"www.example.com.\",\"type\":\"A\",\"outcome\":{\"kind\":\"answer\""),
            "{j}"
        );
        assert!(
            j.contains("{\"event\":\"find_server\",\"depth\":0,\"server\":\"ns1.hosting.net.\"}"),
            "{j}"
        );
        assert!(j.contains("\"reply\":{\"kind\":\"referral\",\"zone\":\"com.\",\"servers\":[\"a.gtld-servers.net.\"],\"glue\":[{\"server\":\"a.gtld-servers.net.\",\"ip\":\"192.5.6.30\"}]}"), "{j}");
        assert!(
            j.contains("{\"name\":\"www.example.com.\",\"type\":\"A\",\"ttl\":3600,\"data\":\"93.184.215.14\"}"),
            "{j}"
        );
        assert_eq!(j.matches('{').count(), j.matches('}').count());
        assert_eq!(j.matches("\"event\":\"query\"").count(), 6);
    }

    #[test]
    fn txt_data_is_escaped() {
        assert_eq!(string("say \"hi\"\n\u{1}"), "\"say \\\"hi\\\"\\n\\u0001\"");
    }
}
