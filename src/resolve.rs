//! Iterative resolution, the way a recursive resolver does it: start at a root server,
//! follow referrals down the tree, and write down every step.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use crate::net::Transport;
use crate::wire::{self, Message, Name, RData, Record};

/// Enough to stop a referral loop or a glueless-delegation spiral, far more than a
/// healthy lookup needs (usually 3 to 10).
const MAX_QUERIES: usize = 60;
const MAX_DEPTH: usize = 6;
const MAX_CNAMES: usize = 8;

/// The root servers' IPv4 addresses (IANA root hints; b.root moved in November 2023).
pub const ROOT_HINTS: [(&str, [u8; 4]); 13] = [
    ("a.root-servers.net", [198, 41, 0, 4]),
    ("b.root-servers.net", [170, 247, 170, 2]),
    ("c.root-servers.net", [192, 33, 4, 12]),
    ("d.root-servers.net", [199, 7, 91, 13]),
    ("e.root-servers.net", [192, 203, 230, 10]),
    ("f.root-servers.net", [192, 5, 5, 241]),
    ("g.root-servers.net", [192, 112, 36, 4]),
    ("h.root-servers.net", [198, 97, 190, 53]),
    ("i.root-servers.net", [192, 36, 148, 17]),
    ("j.root-servers.net", [192, 58, 128, 30]),
    ("k.root-servers.net", [193, 0, 14, 129]),
    ("l.root-servers.net", [199, 7, 83, 42]),
    ("m.root-servers.net", [202, 12, 27, 33]),
];

#[derive(Clone, Debug, PartialEq)]
pub struct Server {
    pub name: Name,
    pub ip: IpAddr,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Reply {
    Answer {
        records: Vec<Record>,
        authoritative: bool,
    },
    /// The name is an alias; `records` is the chain the server gave, ending at `target`.
    Cname {
        target: Name,
        records: Vec<Record>,
    },
    /// "Not me, ask them": `zone` is delegated to `servers`, with `glue` addresses for
    /// the ones that could be given.
    Referral {
        zone: Name,
        servers: Vec<Name>,
        glue: Vec<Server>,
    },
    NxDomain,
    NoData,
    Failed(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Query {
        depth: usize,
        zone: Name,
        server: Server,
        qname: Name,
        qtype: u16,
        took: Duration,
        reply: Reply,
        /// DS and RRSIG records that came with the reply, kept for DNSSEC validation.
        proof: Vec<Record>,
    },
    /// A name server came without glue; finding its address is a lookup of its own.
    FindServer { depth: usize, ns: Name },
    /// Following a CNAME: the walk starts again for the target, from the closest zone
    /// whose servers are already known (the root if none).
    Restart {
        depth: usize,
        alias: Name,
        target: Name,
        from: Name,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    Answer(Vec<Record>),
    NxDomain,
    NoData,
    Failed(String),
}

pub struct Trace {
    pub qname: Name,
    pub qtype: u16,
    pub events: Vec<Event>,
    pub outcome: Outcome,
    pub took: Duration,
}

#[cfg(test)]
pub fn resolve(net: &mut dyn Transport, qname: &Name, qtype: u16) -> Trace {
    resolve_with(net, qname, qtype, false)
}

/// With `dnssec`, every query sets the DO bit, so servers send their signatures along.
pub fn resolve_with(net: &mut dyn Transport, qname: &Name, qtype: u16, dnssec: bool) -> Trace {
    let started = Instant::now();
    let mut r = Resolver {
        net,
        dnssec,
        events: vec![],
        queries: 0,
        next_id: 0x5d5d,
        addresses: HashMap::new(),
        finding: HashSet::new(),
        zones: HashMap::new(),
    };
    let outcome = r.lookup(qname, qtype, 0);
    Trace {
        qname: qname.clone(),
        qtype,
        events: r.events,
        outcome,
        took: started.elapsed(),
    }
}

struct Resolver<'a> {
    net: &'a mut dyn Transport,
    dnssec: bool,
    events: Vec<Event>,
    queries: usize,
    next_id: u16,
    /// Name server addresses already found, so each glueless server is looked up once.
    addresses: HashMap<Name, Vec<IpAddr>>,
    /// Name servers whose address is being looked up right now, to catch cycles.
    finding: HashSet<Name>,
    /// Every delegation seen so far, so a later walk can skip the levels above it.
    zones: HashMap<Name, Vec<Delegate>>,
}

#[derive(Clone)]
struct Delegate {
    name: Name,
    ips: Vec<IpAddr>,
}

fn roots() -> Vec<Delegate> {
    ROOT_HINTS
        .iter()
        .map(|(n, ip)| Delegate {
            name: Name::parse(n).unwrap(),
            ips: vec![IpAddr::V4(Ipv4Addr::from(*ip))],
        })
        .collect()
}

impl Resolver<'_> {
    /// The deepest zone above `name` whose servers are already known.
    fn closest(&self, name: &Name) -> (Name, Vec<Delegate>) {
        self.zones
            .iter()
            .filter(|(zone, _)| name.is_within(zone))
            .max_by_key(|(zone, _)| zone.labels().len())
            .map_or_else(|| (Name::root(), roots()), |(z, s)| (z.clone(), s.clone()))
    }

    fn lookup(&mut self, qname: &Name, qtype: u16, depth: usize) -> Outcome {
        if depth > MAX_DEPTH {
            return Outcome::Failed(format!("gave up: more than {MAX_DEPTH} nested lookups"));
        }
        let mut name = qname.clone();
        let mut chain: Vec<Record> = vec![];
        let (mut zone, mut servers) = self.closest(&name);
        loop {
            let Some(reply) = self.ask_zone(&zone, &servers, &name, qtype, depth) else {
                return Outcome::Failed(format!("no server for {zone} gave a usable answer"));
            };
            match reply {
                Reply::Answer { records, .. } => {
                    chain.extend(records);
                    return Outcome::Answer(chain);
                }
                Reply::Cname { target, records } => {
                    chain.extend(records);
                    if chain.iter().filter(|r| r.rtype == wire::CNAME).count() > MAX_CNAMES {
                        return Outcome::Failed(format!("gave up: more than {MAX_CNAMES} CNAMEs in a row"));
                    }
                    (zone, servers) = self.closest(&target);
                    self.events.push(Event::Restart {
                        depth,
                        alias: name.clone(),
                        target: target.clone(),
                        from: zone.clone(),
                    });
                    name = target;
                }
                Reply::Referral {
                    zone: child,
                    servers: names,
                    glue,
                } => {
                    servers = names
                        .into_iter()
                        .map(|n| {
                            let ips = glue.iter().filter(|g| g.name == n).map(|g| g.ip).collect();
                            Delegate { name: n, ips }
                        })
                        .collect();
                    // Servers that came with an address first: each one without is a detour.
                    servers.sort_by_key(|d| d.ips.is_empty());
                    self.zones.insert(child.clone(), servers.clone());
                    zone = child;
                }
                Reply::NxDomain => return Outcome::NxDomain,
                Reply::NoData => {
                    return if chain.is_empty() {
                        Outcome::NoData
                    } else {
                        Outcome::Answer(chain)
                    };
                }
                Reply::Failed(_) => unreachable!("ask_zone only returns usable replies"),
            }
        }
    }

    /// Asks the zone's servers in order until one gives a usable reply.
    fn ask_zone(&mut self, zone: &Name, servers: &[Delegate], qname: &Name, qtype: u16, depth: usize) -> Option<Reply> {
        for d in servers {
            let ips = if d.ips.is_empty() {
                self.address_of(&d.name, depth)
            } else {
                d.ips.clone()
            };
            // IPv4 only for now: plenty of networks still can't reach IPv6.
            for ip in ips.into_iter().filter(IpAddr::is_ipv4).take(2) {
                if self.queries >= MAX_QUERIES {
                    return None;
                }
                let server = Server {
                    name: d.name.clone(),
                    ip,
                };
                let reply = self.ask(zone, server, qname, qtype, depth);
                if !matches!(reply, Reply::Failed(_)) {
                    return Some(reply);
                }
            }
        }
        None
    }

    fn address_of(&mut self, ns: &Name, depth: usize) -> Vec<IpAddr> {
        if let Some(ips) = self.addresses.get(ns) {
            return ips.clone();
        }
        if !self.finding.insert(ns.clone()) {
            return vec![];
        }
        self.events.push(Event::FindServer { depth, ns: ns.clone() });
        let ips: Vec<IpAddr> = match self.lookup(ns, wire::A, depth + 1) {
            Outcome::Answer(records) => records
                .iter()
                .filter_map(|r| match r.data {
                    RData::A(ip) => Some(IpAddr::V4(ip)),
                    _ => None,
                })
                .collect(),
            _ => vec![],
        };
        self.finding.remove(ns);
        self.addresses.insert(ns.clone(), ips.clone());
        ips
    }

    fn ask(&mut self, zone: &Name, server: Server, qname: &Name, qtype: u16, depth: usize) -> Reply {
        self.queries += 1;
        self.next_id = self.next_id.wrapping_mul(25173).wrapping_add(13849);
        let query = Message::query_dnssec(self.next_id, qname, qtype, self.dnssec);
        let started = Instant::now();
        let mut proof = vec![];
        let reply = match self.net.exchange(server.ip, &query.encode()) {
            Ok(bytes) => match Message::decode(&bytes) {
                Ok(msg) if msg.id != query.id => Reply::Failed("reply has the wrong ID".into()),
                Ok(msg) => {
                    proof = msg
                        .answers
                        .iter()
                        .chain(&msg.authority)
                        .filter(|r| r.rtype == wire::DS || r.rtype == wire::RRSIG)
                        .cloned()
                        .collect();
                    classify(&msg, zone, qname, qtype)
                }
                Err(e) => Reply::Failed(format!("unreadable reply: {e}")),
            },
            Err(e) => Reply::Failed(e),
        };
        let took = started.elapsed();
        self.events.push(Event::Query {
            depth,
            zone: zone.clone(),
            server,
            qname: qname.clone(),
            qtype,
            took,
            reply: reply.clone(),
            proof,
        });
        reply
    }
}

/// What a server's reply means for a resolver that asked `zone`'s server about `qname`.
pub fn classify(msg: &Message, zone: &Name, qname: &Name, qtype: u16) -> Reply {
    match msg.rcode {
        wire::NOERROR => {}
        wire::NXDOMAIN => return Reply::NxDomain,
        r => return Reply::Failed(format!("server said {}", wire::rcode_name(r))),
    }
    let mut chain = vec![];
    let mut name = qname.clone();
    // Walk any CNAME chain the server included, as far as it goes.
    for _ in 0..=MAX_CNAMES {
        let direct: Vec<Record> = msg
            .answers
            .iter()
            .filter(|r| r.name == name && r.rtype == qtype)
            .cloned()
            .collect();
        if !direct.is_empty() {
            chain.extend(direct);
            return Reply::Answer {
                records: chain,
                authoritative: msg.authoritative,
            };
        }
        let alias = msg.answers.iter().find(|r| r.name == name && r.rtype == wire::CNAME);
        match alias {
            Some(
                r @ Record {
                    data: RData::Cname(target),
                    ..
                },
            ) => {
                chain.push(r.clone());
                name = target.clone();
            }
            _ => break,
        }
    }
    if !chain.is_empty() {
        return Reply::Cname {
            target: name,
            records: chain,
        };
    }
    let delegation: Vec<&Record> = msg.authority.iter().filter(|r| r.rtype == wire::NS).collect();
    if let Some(first) = delegation.first() {
        let child = first.name.clone();
        if child != *zone && child.is_within(zone) && qname.is_within(&child) {
            let servers: Vec<Name> = delegation
                .iter()
                .filter(|r| r.name == child)
                .filter_map(|r| match &r.data {
                    RData::Ns(n) => Some(n.clone()),
                    _ => None,
                })
                .collect();
            // Glue is only believed inside the zone of the server that sent it.
            let glue = msg
                .additional
                .iter()
                .filter(|r| servers.contains(&r.name) && r.name.is_within(zone))
                .filter_map(|r| match r.data {
                    RData::A(ip) => Some(Server {
                        name: r.name.clone(),
                        ip: IpAddr::V4(ip),
                    }),
                    RData::Aaaa(ip) => Some(Server {
                        name: r.name.clone(),
                        ip: IpAddr::V6(ip),
                    }),
                    _ => None,
                })
                .collect();
            return Reply::Referral {
                zone: child,
                servers,
                glue,
            };
        }
        if !msg.authoritative {
            return Reply::Failed(format!("lame: referred to {child}, which isn't below {zone}"));
        }
    }
    if msg.authoritative {
        return Reply::NoData;
    }
    Reply::Failed("neither an answer nor a referral".into())
}

#[cfg(test)]
pub mod fake {
    //! A tiny in-memory DNS: zones of records, servers that host zones, and answers
    //! built the way an authoritative server builds them.

    use super::*;

    pub struct Zone {
        pub origin: Name,
        pub records: Vec<Record>,
    }

    #[derive(Default)]
    pub struct FakeNet {
        pub zones: Vec<Zone>,
        /// Which zones each address serves.
        pub hosts: HashMap<IpAddr, Vec<Name>>,
        pub asked: Vec<(IpAddr, Name, u16)>,
    }

    pub fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    pub fn rec(name: &str, rtype: u16, data: RData) -> Record {
        Record {
            name: n(name),
            rtype,
            ttl: 3600,
            data,
        }
    }

    pub fn a(name: &str, ip: [u8; 4]) -> Record {
        rec(name, wire::A, RData::A(Ipv4Addr::from(ip)))
    }

    /// An RRSIG record (raw, as the decoder keeps it) that covers `rtype`.
    pub fn covers(r: &Record, rtype: u16) -> bool {
        matches!(&r.data, RData::Other(b) if r.rtype == wire::RRSIG && b.len() >= 2 && u16::from_be_bytes([b[0], b[1]]) == rtype)
    }

    pub fn ns(zone: &str, host: &str) -> Record {
        rec(zone, wire::NS, RData::Ns(n(host)))
    }

    impl FakeNet {
        pub fn zone(&mut self, origin: &str, served_by: &[[u8; 4]], records: Vec<Record>) {
            for ip in served_by {
                self.hosts
                    .entry(IpAddr::V4(Ipv4Addr::from(*ip)))
                    .or_default()
                    .push(n(origin));
            }
            self.zones.push(Zone {
                origin: n(origin),
                records,
            });
        }

        fn answer(&self, server: IpAddr, q: &Message) -> Message {
            let (qname, qtype) = q.question.clone().unwrap();
            let mut reply = Message {
                id: q.id,
                response: true,
                question: q.question.clone(),
                ..Default::default()
            };
            let served = self.hosts.get(&server).cloned().unwrap_or_default();
            let Some(zone) = self
                .zones
                .iter()
                .filter(|z| served.contains(&z.origin) && qname.is_within(&z.origin))
                .max_by_key(|z| z.origin.labels().len())
            else {
                reply.rcode = wire::REFUSED;
                return reply;
            };
            // A delegation below the zone apex that covers the name: refer.
            let cut = zone
                .records
                .iter()
                .filter(|r| r.rtype == wire::NS && r.name != zone.origin && qname.is_within(&r.name))
                .map(|r| r.name.clone())
                .max_by_key(|c| c.labels().len());
            if let Some(cut) = cut {
                reply.authority = zone
                    .records
                    .iter()
                    .filter(|r| r.rtype == wire::NS && r.name == cut)
                    .cloned()
                    .collect();
                let signed_cut = zone
                    .records
                    .iter()
                    .filter(|r| r.name == cut && (r.rtype == wire::DS || covers(r, wire::DS)));
                let ds: Vec<Record> = signed_cut.cloned().collect();
                for r in &reply.authority {
                    if let RData::Ns(host) = &r.data {
                        reply.additional.extend(
                            zone.records
                                .iter()
                                .filter(|g| &g.name == host && g.rtype == wire::A)
                                .cloned(),
                        );
                    }
                }
                reply.authority.extend(ds);
                return reply;
            }
            reply.authoritative = true;
            let here: Vec<&Record> = zone.records.iter().filter(|r| r.name == qname).collect();
            let exact: Vec<Record> = here.iter().filter(|r| r.rtype == qtype).map(|r| (*r).clone()).collect();
            if !exact.is_empty() {
                reply.answers = exact;
            } else if let Some(c) = here.iter().find(|r| r.rtype == wire::CNAME) {
                reply.answers.push((*c).clone());
            } else if here.is_empty() {
                reply.rcode = wire::NXDOMAIN;
            }
            // Signed zones send the signatures that cover what they answered.
            let answered: Vec<u16> = reply.answers.iter().map(|r| r.rtype).collect();
            reply.answers.extend(
                here.iter()
                    .filter(|r| answered.iter().any(|&t| covers(r, t)))
                    .map(|r| (*r).clone()),
            );
            reply
        }
    }

    impl Transport for FakeNet {
        fn exchange(&mut self, server: IpAddr, query: &[u8]) -> Result<Vec<u8>, String> {
            let q = Message::decode(query)?;
            let (name, qtype) = q.question.clone().unwrap();
            self.asked.push((server, name, qtype));
            if !self.hosts.contains_key(&server) {
                return Err("no reply within 2000 ms".into());
            }
            Ok(self.answer(server, &q).encode())
        }
    }

    /// The root (on a.root's address), `com` and `net` with glue, `example.com` whose
    /// name servers live in `net` (so they need a lookup of their own), and an alias.
    pub fn internet() -> FakeNet {
        let mut net = FakeNet::default();
        net.zone(
            ".",
            &[[198, 41, 0, 4]],
            vec![
                ns("com", "a.gtld-servers.net"),
                ns("net", "a.gtld-servers.net"),
                a("a.gtld-servers.net", [192, 5, 6, 30]),
            ],
        );
        let gtld = [[192, 5, 6, 30]];
        net.zone(
            "com",
            &gtld,
            vec![
                ns("example.com", "ns1.hosting.net"),
                ns("example.com", "ns2.hosting.net"),
            ],
        );
        net.zone(
            "net",
            &gtld,
            vec![
                ns("hosting.net", "ns1.hosting.net"),
                a("ns1.hosting.net", [203, 0, 113, 53]),
            ],
        );
        net.zone(
            "hosting.net",
            &[[203, 0, 113, 53]],
            vec![
                ns("hosting.net", "ns1.hosting.net"),
                a("ns1.hosting.net", [203, 0, 113, 53]),
                a("ns2.hosting.net", [203, 0, 113, 54]),
            ],
        );
        net.zone(
            "example.com",
            &[[203, 0, 113, 53]],
            vec![
                ns("example.com", "ns1.hosting.net"),
                a("www.example.com", [93, 184, 215, 14]),
                rec("blog.example.com", wire::CNAME, RData::Cname(n("www.example.com"))),
                rec("example.com", wire::MX, RData::Mx(10, n("mail.example.com"))),
            ],
        );
        net
    }
}

#[cfg(test)]
mod tests {
    use super::fake::*;
    use super::*;

    fn kinds(t: &Trace) -> Vec<String> {
        t.events
            .iter()
            .map(|e| match e {
                Event::Query {
                    depth, server, reply, ..
                } => {
                    let what = match reply {
                        Reply::Referral { zone, .. } => format!("referral {zone}"),
                        Reply::Answer { .. } => "answer".into(),
                        Reply::Cname { target, .. } => format!("cname {target}"),
                        Reply::NxDomain => "nxdomain".into(),
                        Reply::NoData => "nodata".into(),
                        Reply::Failed(e) => format!("failed {e}"),
                    };
                    format!("{depth} {} {what}", server.name)
                }
                Event::FindServer { depth, ns } => format!("{depth} find {ns}"),
                Event::Restart {
                    depth, target, from, ..
                } => format!("{depth} restart {target} from {from}"),
            })
            .collect()
    }

    #[test]
    fn walks_from_the_root_and_looks_up_glueless_name_servers() {
        let mut net = internet();
        let t = resolve(&mut net, &n("www.example.com"), wire::A);
        assert_eq!(
            kinds(&t),
            [
                "0 a.root-servers.net. referral com.",
                "0 a.gtld-servers.net. referral example.com.",
                "0 find ns1.hosting.net.",
                "1 a.root-servers.net. referral net.",
                "1 a.gtld-servers.net. referral hosting.net.",
                "1 ns1.hosting.net. answer",
                "0 ns1.hosting.net. answer",
            ]
        );
        assert_eq!(
            t.outcome,
            Outcome::Answer(vec![a("www.example.com", [93, 184, 215, 14])])
        );
    }

    #[test]
    fn follows_a_cname_from_the_top() {
        let mut net = internet();
        let t = resolve(&mut net, &n("blog.example.com"), wire::A);
        let Outcome::Answer(records) = &t.outcome else {
            panic!("{:?}", t.outcome)
        };
        assert_eq!(
            records.iter().map(|r| wire::type_name(r.rtype)).collect::<Vec<_>>(),
            ["CNAME", "A"]
        );
        assert!(kinds(&t).contains(&"0 restart www.example.com. from example.com.".to_string()));
        // ns1.hosting.net's address was found once and reused for the second walk.
        assert_eq!(kinds(&t).iter().filter(|k| k.contains("find")).count(), 1);
    }

    #[test]
    fn missing_names_and_missing_types() {
        let mut net = internet();
        assert_eq!(
            resolve(&mut net, &n("nope.example.com"), wire::A).outcome,
            Outcome::NxDomain
        );
        assert_eq!(
            resolve(&mut net, &n("www.example.com"), wire::AAAA).outcome,
            Outcome::NoData
        );
        let mx = resolve(&mut net, &n("example.com"), wire::MX);
        assert!(matches!(mx.outcome, Outcome::Answer(ref r) if r[0].rtype == wire::MX));
    }

    #[test]
    fn after_a_cname_the_walk_starts_from_the_closest_known_zone() {
        let mut net = internet();
        let t = resolve(&mut net, &n("blog.example.com"), wire::A);
        let k = kinds(&t);
        let after: Vec<&String> = k.iter().skip_while(|e| !e.contains("restart")).collect();
        assert_eq!(
            after,
            [
                "0 restart www.example.com. from example.com.",
                "0 ns1.hosting.net. answer"
            ]
        );
    }

    #[test]
    fn servers_that_came_with_an_address_are_tried_first() {
        let mut net = internet();
        // com lists a glueless server first and one inside example.com (with glue) second.
        net.zones[1].records = vec![
            ns("example.com", "ns1.hosting.net"),
            ns("example.com", "ns.example.com"),
            a("ns.example.com", [203, 0, 113, 53]),
        ];
        let t = resolve(&mut net, &n("www.example.com"), wire::A);
        assert!(!kinds(&t).iter().any(|k| k.contains("find")), "{:?}", kinds(&t));
        assert_eq!(t.events.len(), 3);
    }

    #[test]
    fn a_dead_server_is_skipped() {
        let mut net = internet();
        // Nothing answers on ns2.hosting.net's address; list it first so it gets tried.
        net.zones[1].records.reverse();
        let t = resolve(&mut net, &n("www.example.com"), wire::A);
        assert!(matches!(t.outcome, Outcome::Answer(_)));
        assert!(
            kinds(&t)
                .iter()
                .any(|k| k.starts_with("0 ns2.hosting.net. failed no reply"))
        );
    }

    #[test]
    fn a_delegation_that_needs_itself_fails_instead_of_looping() {
        let mut net = internet();
        // example.com's only server is inside example.com, and com gives no glue.
        net.zones[1].records = vec![ns("example.com", "ns.example.com")];
        let t = resolve(&mut net, &n("www.example.com"), wire::A);
        assert!(matches!(t.outcome, Outcome::Failed(_)), "{:?}", t.outcome);
        assert!(net.asked.len() < 10, "{} queries", net.asked.len());
    }

    #[test]
    fn glue_is_only_believed_inside_the_senders_zone() {
        let referral = |host: &str, ip: [u8; 4]| Message {
            response: true,
            authority: vec![ns("example.com", host)],
            additional: vec![a(host, ip)],
            ..Default::default()
        };
        let glue_from = |zone: &str, msg: &Message| match classify(msg, &n(zone), &n("www.example.com"), wire::A) {
            Reply::Referral { glue, .. } => glue.len(),
            other => panic!("{other:?}"),
        };
        // com vouching for a server inside com: fine.
        assert_eq!(glue_from("com", &referral("ns.example.com", [192, 0, 2, 1])), 1);
        // com "vouching" for an address in org: a cache-poisoning classic, ignored.
        assert_eq!(glue_from("com", &referral("ns.evil.org", [192, 0, 2, 66])), 0);
        // The root may vouch for anything.
        assert_eq!(glue_from(".", &referral("ns.evil.org", [192, 0, 2, 66])), 1);
        // A referral back up the tree is lame.
        let up = classify(
            &referral("ns.example.com", [192, 0, 2, 1]),
            &n("example.com"),
            &n("www.example.com"),
            wire::A,
        );
        assert!(matches!(up, Reply::Failed(ref e) if e.starts_with("lame")), "{up:?}");
    }
}
