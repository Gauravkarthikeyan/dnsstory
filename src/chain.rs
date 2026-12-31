//! The DNSSEC chain of trust for a finished lookup: from the root key, down every
//! delegation the walk followed, to the signature on the answer.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::dnssec::{Dnskey, Ds, Rrsig, algorithm_name};
use crate::net::Transport;
use crate::resolve::{Event, Reply, Trace};
use crate::wire::{self, Message, Name, RData, Record};

#[derive(Clone, Debug, PartialEq)]
pub enum Check {
    Anchor {
        tag: u16,
    },
    /// A zone's DNSKEY set checked out, signed by one of its keys that the parent vouched for.
    Keys {
        zone: Name,
        count: usize,
        signed_by: u16,
        algorithm: u8,
    },
    /// The parent signed a DS record pointing at the child's key.
    Vouched {
        child: Name,
        parent: Name,
        key: u16,
        signed_by: u16,
    },
    /// The referral carried no DS: the child isn't signed (proof of absence not checked yet).
    Unsigned {
        child: Name,
        parent: Name,
    },
    Answer {
        name: Name,
        rtype: u16,
        signed_by: u16,
        algorithm: u8,
    },
    Problem {
        what: String,
        why: String,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub enum Verdict {
    Secure,
    Insecure(Name),
    Bogus(String),
}

pub struct Chain {
    pub checks: Vec<Check>,
    pub verdict: Verdict,
}

#[derive(Clone, Debug)]
enum Stop {
    Insecure(Name),
    Bogus(String),
}

pub fn validate(trace: &Trace, net: &mut dyn Transport, anchor: &Ds, root_ip: IpAddr, now: u32) -> Chain {
    let mut referrals: HashMap<Name, (Name, Vec<Record>)> = HashMap::new();
    let mut servers: HashMap<Name, IpAddr> = HashMap::new();
    let mut answers = vec![];
    for e in &trace.events {
        let Event::Query {
            depth,
            zone,
            server,
            reply,
            proof,
            ..
        } = e
        else {
            continue;
        };
        if !matches!(reply, Reply::Failed(_)) {
            servers.entry(zone.clone()).or_insert(server.ip);
        }
        match reply {
            Reply::Referral { zone: child, .. } => {
                referrals
                    .entry(child.clone())
                    .or_insert_with(|| (zone.clone(), proof.clone()));
            }
            Reply::Answer { records, .. } | Reply::Cname { records, .. } if *depth == 0 => {
                answers.push((zone.clone(), records.clone(), proof.clone()));
            }
            _ => {}
        }
    }
    servers.entry(Name::root()).or_insert(root_ip);
    let mut v = Validator {
        net,
        anchor,
        now,
        referrals,
        servers,
        keys: HashMap::new(),
        checks: vec![],
    };
    let mut stop = None;
    if answers.is_empty() {
        stop = Some(Stop::Bogus("there's no answer to check".into()));
    }
    for (zone, records, proof) in answers {
        if let Err(s) = v.check_answer(&zone, &records, &proof) {
            stop = stop.or(Some(s));
        }
    }
    let verdict = match stop {
        None => Verdict::Secure,
        Some(Stop::Insecure(z)) => Verdict::Insecure(z),
        Some(Stop::Bogus(why)) => Verdict::Bogus(why),
    };
    Chain {
        checks: v.checks,
        verdict,
    }
}

struct Validator<'a> {
    net: &'a mut dyn Transport,
    anchor: &'a Ds,
    now: u32,
    referrals: HashMap<Name, (Name, Vec<Record>)>,
    servers: HashMap<Name, IpAddr>,
    keys: HashMap<Name, Result<Vec<Dnskey>, Stop>>,
    checks: Vec<Check>,
}

impl Validator<'_> {
    fn problem(&mut self, what: impl Into<String>, why: impl Into<String>) -> Stop {
        let (what, why) = (what.into(), why.into());
        self.checks.push(Check::Problem {
            what: what.clone(),
            why: why.clone(),
        });
        Stop::Bogus(format!("{what}: {why}"))
    }

    fn check_answer(&mut self, zone: &Name, records: &[Record], proof: &[Record]) -> Result<(), Stop> {
        let keys = self.trusted_keys(zone)?;
        let mut sets: Vec<(Name, u16)> = records.iter().map(|r| (r.name.clone(), r.rtype)).collect();
        sets.dedup();
        for (name, rtype) in sets {
            let set: Vec<&Record> = records.iter().filter(|r| r.name == name && r.rtype == rtype).collect();
            let what = format!("{name} {}", wire::type_name(rtype));
            let sigs: Vec<Rrsig> = signatures(proof, &name, rtype)
                .into_iter()
                .filter(|s| &s.signer == zone)
                .collect();
            match verify_any(&sigs, &keys, &name, &set, self.now) {
                Ok((tag, algorithm)) => self.checks.push(Check::Answer {
                    name,
                    rtype,
                    signed_by: tag,
                    algorithm,
                }),
                Err(why) => return Err(self.problem(what, why)),
            }
        }
        Ok(())
    }

    fn trusted_keys(&mut self, zone: &Name) -> Result<Vec<Dnskey>, Stop> {
        if let Some(known) = self.keys.get(zone) {
            return known.clone();
        }
        let result = self.establish(zone);
        self.keys.insert(zone.clone(), result.clone());
        result
    }

    fn establish(&mut self, zone: &Name) -> Result<Vec<Dnskey>, Stop> {
        let vouched: Vec<Ds> = if zone.labels().is_empty() {
            self.checks.push(Check::Anchor {
                tag: self.anchor.key_tag,
            });
            vec![self.anchor.clone()]
        } else {
            let Some((parent, proof)) = self.referrals.get(zone).cloned() else {
                return Err(self.problem(format!("{zone}"), "the walk never saw its delegation"));
            };
            let parent_keys = self.trusted_keys(&parent)?;
            let ds_records: Vec<&Record> = proof
                .iter()
                .filter(|r| r.rtype == wire::DS && &r.name == zone)
                .collect();
            if ds_records.is_empty() {
                self.checks.push(Check::Unsigned {
                    child: zone.clone(),
                    parent,
                });
                return Err(Stop::Insecure(zone.clone()));
            }
            let sigs: Vec<Rrsig> = signatures(&proof, zone, wire::DS)
                .into_iter()
                .filter(|s| s.signer == parent)
                .collect();
            let signed_by = match verify_any(&sigs, &parent_keys, zone, &ds_records, self.now) {
                Ok((tag, _)) => tag,
                Err(why) => return Err(self.problem(format!("{zone} DS at {parent}"), why)),
            };
            let parsed: Vec<Ds> = ds_records
                .iter()
                .filter_map(|r| raw(r).and_then(|b| Ds::parse(b).ok()))
                .collect();
            if parsed.is_empty() {
                return Err(self.problem(format!("{zone} DS"), "only digest types other than SHA-256"));
            }
            for ds in &parsed {
                self.checks.push(Check::Vouched {
                    child: zone.clone(),
                    parent: parent.clone(),
                    key: ds.key_tag,
                    signed_by,
                });
            }
            parsed
        };
        let ip = self.servers.get(zone).copied();
        let Some(ip) = ip else {
            return Err(self.problem(format!("{zone} DNSKEY"), "no server for it in the trace"));
        };
        let (key_records, proof) = match self.fetch_keys(zone, ip) {
            Ok(r) => r,
            Err(why) => return Err(self.problem(format!("{zone} DNSKEY"), why)),
        };
        let keys: Vec<Dnskey> = key_records
            .iter()
            .filter_map(|r| raw(r).and_then(|b| Dnskey::parse(b).ok()))
            .collect();
        let entry: Vec<Dnskey> = keys
            .iter()
            .filter(|k| vouched.iter().any(|ds| k.matches(zone, ds) == Ok(true)))
            .cloned()
            .collect();
        if entry.is_empty() {
            return Err(self.problem(
                format!("{zone} DNSKEY"),
                "none of its keys matches the DS its parent published",
            ));
        }
        let refs: Vec<&Record> = key_records.iter().collect();
        let sigs = signatures(&proof, zone, wire::DNSKEY);
        match verify_any(&sigs, &entry, zone, &refs, self.now) {
            Ok((tag, algorithm)) => {
                self.checks.push(Check::Keys {
                    zone: zone.clone(),
                    count: keys.len(),
                    signed_by: tag,
                    algorithm,
                });
                Ok(keys)
            }
            Err(why) => Err(self.problem(format!("{zone} DNSKEY"), why)),
        }
    }

    fn fetch_keys(&mut self, zone: &Name, ip: IpAddr) -> Result<(Vec<Record>, Vec<Record>), String> {
        let query = Message::query_dnssec(0x4b45, zone, wire::DNSKEY, true);
        let msg = Message::decode(&self.net.exchange(ip, &query.encode())?)?;
        if msg.id != query.id {
            return Err("reply has the wrong ID".into());
        }
        let keys = msg
            .answers
            .iter()
            .filter(|r| r.rtype == wire::DNSKEY && &r.name == zone)
            .cloned()
            .collect();
        let sigs = msg.answers.iter().filter(|r| r.rtype == wire::RRSIG).cloned().collect();
        Ok((keys, sigs))
    }
}

fn raw(r: &Record) -> Option<&[u8]> {
    match &r.data {
        RData::Other(b) => Some(b),
        _ => None,
    }
}

fn signatures(proof: &[Record], owner: &Name, rtype: u16) -> Vec<Rrsig> {
    proof
        .iter()
        .filter(|r| r.rtype == wire::RRSIG && &r.name == owner)
        .filter_map(|r| raw(r).and_then(|b| Rrsig::parse(b).ok()))
        .filter(|s| s.type_covered == rtype)
        .collect()
}

/// The first signature that verifies with one of `keys`, as (key tag, algorithm).
fn verify_any(sigs: &[Rrsig], keys: &[Dnskey], owner: &Name, set: &[&Record], now: u32) -> Result<(u16, u8), String> {
    if sigs.is_empty() {
        return Err("no signature came with it".into());
    }
    let mut last = String::from("no key matches its signatures");
    for sig in sigs {
        for key in keys.iter().filter(|k| k.key_tag() == sig.key_tag) {
            match sig.verify(key, owner, set, now) {
                Ok(()) => return Ok((sig.key_tag, sig.algorithm)),
                Err(e) => last = format!("{e} (key {}, {})", sig.key_tag, algorithm_name(sig.algorithm)),
            }
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bignum::{limbs, modexp, to_bytes};
    use crate::resolve::fake::*;
    use crate::resolve::resolve_with;
    use crate::rsa::SHA256_DIGEST_INFO;
    use crate::sha256::sha256;

    // A 512-bit test-only RSA key (Python, Miller-Rabin, seed 2026). Never use it for anything real.
    const N: &str = "e3d1db54ab95c265eed773f1277bfaf95697538d7f96d56220c764a23a8690406e70e6a36e71742cc00f1a1926e951619bf11162b1d492d8984d227c8fa29039";
    const D: &str = "8837e89f1de173d523146c5cdb310485a5c2e1d08f638ebf17be616ba6f6e2b4a2c30530255a37ed14dbed4feb5b03a59b07547b0bf28923a31f1e49ef902289";
    const NOW: u32 = 1_800_000_000;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn key_rdata() -> Vec<u8> {
        let mut k = vec![1, 1, 3, 8, 3, 1, 0, 1];
        k.extend(unhex(N));
        k
    }

    fn tag() -> u16 {
        Dnskey::parse(&key_rdata()).unwrap().key_tag()
    }

    fn dnskey(zone: &str) -> Record {
        rec(zone, wire::DNSKEY, RData::Other(key_rdata()))
    }

    fn ds_rdata(zone: &str) -> Vec<u8> {
        let mut data = n(zone).to_wire();
        data.extend(key_rdata());
        let mut ds = tag().to_be_bytes().to_vec();
        ds.extend([8, 2]);
        ds.extend(sha256(&data));
        ds
    }

    fn ds(zone: &str) -> Record {
        rec(zone, wire::DS, RData::Other(ds_rdata(zone)))
    }

    /// An RRSIG over `set` by the test key, as `signer` would publish it.
    fn sign(set: &[Record], signer: &str) -> Record {
        let owner = set[0].name.clone();
        let mut rdata = set[0].rtype.to_be_bytes().to_vec();
        rdata.extend([8, owner.labels().len() as u8]);
        for v in [3600u32, 2_000_000_000, 1_700_000_000] {
            rdata.extend(v.to_be_bytes());
        }
        rdata.extend(tag().to_be_bytes());
        rdata.extend(n(signer).to_wire());
        let unsigned = Rrsig::parse(&[rdata.clone(), vec![0; 64]].concat()).unwrap();
        let refs: Vec<&Record> = set.iter().collect();
        let mut em = vec![0x00, 0x01];
        em.resize(64 - SHA256_DIGEST_INFO.len() - 32 - 1, 0xff);
        em.push(0);
        em.extend(SHA256_DIGEST_INFO);
        em.extend(sha256(&unsigned.signed_data(&owner, &refs)));
        rdata.extend(to_bytes(&modexp(&limbs(&em), &unhex(D), &limbs(&unhex(N))), 64));
        Record {
            name: owner,
            rtype: wire::RRSIG,
            ttl: 3600,
            data: RData::Other(rdata),
        }
    }

    /// The fake internet with ., com and example.com signed; net and hosting.net stay unsigned.
    fn signed_internet() -> FakeNet {
        let mut net = internet();
        let www = vec![a("www.example.com", [93, 184, 215, 14])];
        for (i, zone, child) in [
            (0, ".", Some("com")),
            (1, "com", Some("example.com")),
            (4, "example.com", None),
        ] {
            let key = dnskey(zone);
            net.zones[i].records.push(sign(std::slice::from_ref(&key), zone));
            net.zones[i].records.push(key);
            if let Some(child) = child {
                let d = ds(child);
                net.zones[i].records.push(sign(std::slice::from_ref(&d), zone));
                net.zones[i].records.push(d);
            }
        }
        net.zones[4].records.push(sign(&www, "example.com"));
        net
    }

    fn anchor() -> Ds {
        Ds::parse(&ds_rdata(".")).unwrap()
    }

    fn check(net: &mut FakeNet, anchor: &Ds) -> Chain {
        let t = resolve_with(net, &n("www.example.com"), wire::A, true);
        validate(&t, net, anchor, "198.41.0.4".parse().unwrap(), NOW)
    }

    #[test]
    fn a_fully_signed_path_is_secure() {
        let mut net = signed_internet();
        let c = check(&mut net, &anchor());
        assert_eq!(c.verdict, Verdict::Secure, "{:#?}", c.checks);
        let kinds: Vec<String> = c
            .checks
            .iter()
            .map(|c| match c {
                Check::Anchor { .. } => "anchor".into(),
                Check::Keys { zone, .. } => format!("keys {zone}"),
                Check::Vouched { child, parent, .. } => format!("ds {child} by {parent}"),
                Check::Answer { name, .. } => format!("answer {name}"),
                other => format!("{other:?}"),
            })
            .collect();
        assert_eq!(
            kinds,
            [
                "anchor",
                "keys .",
                "ds com. by .",
                "keys com.",
                "ds example.com. by com.",
                "keys example.com.",
                "answer www.example.com."
            ]
        );
    }

    #[test]
    fn the_chain_reads_as_a_story() {
        let mut net = signed_internet();
        let s = crate::story::tell_chain(&check(&mut net, &anchor()), &crate::story::Style { color: false });
        let t = tag();
        assert!(
            s.contains(&format!("  start from root key {t}, built into dnsstory")),
            "{s}"
        );
        assert!(
            s.contains(&format!(
                "  ✓ com. vouches for example.com. key {t} (a DS record, signed by key {t})"
            )),
            "{s}"
        );
        assert!(
            s.contains(&format!("  ✓ www.example.com. A is signed by key {t} (RSA/SHA-256)")),
            "{s}"
        );
        assert!(
            s.ends_with("secure: every hop checked, from the root key to the answer\n"),
            "{s}"
        );
    }

    #[test]
    fn a_changed_answer_is_bogus() {
        let mut net = signed_internet();
        for r in &mut net.zones[4].records {
            if r.rtype == wire::A && r.name == n("www.example.com") {
                r.data = RData::A([6, 6, 6, 6].into());
            }
        }
        let c = check(&mut net, &anchor());
        assert!(
            matches!(&c.verdict, Verdict::Bogus(why) if why.contains("signature doesn't match")),
            "{:?}",
            c.verdict
        );
    }

    #[test]
    fn a_delegation_without_ds_is_insecure() {
        let mut net = signed_internet();
        net.zones[1]
            .records
            .retain(|r| r.rtype != wire::DS && !covers(r, wire::DS));
        let c = check(&mut net, &anchor());
        assert_eq!(c.verdict, Verdict::Insecure(n("example.com")));
        assert!(c.checks.contains(&Check::Unsigned {
            child: n("example.com"),
            parent: n("com")
        }));
    }

    #[test]
    fn the_wrong_trust_anchor_fails_at_the_root() {
        let mut net = signed_internet();
        let c = check(&mut net, &crate::dnssec::ROOT_ANCHOR);
        assert!(
            matches!(&c.verdict, Verdict::Bogus(why) if why.starts_with(". DNSKEY")),
            "{:?}",
            c.verdict
        );
    }
}
