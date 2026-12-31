//! The DNS wire format (RFC 1035), just enough of it to follow a lookup: names with
//! compression, the header, questions and the record types a resolver meets on the way.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const A: u16 = 1;
pub const NS: u16 = 2;
pub const CNAME: u16 = 5;
pub const SOA: u16 = 6;
pub const MX: u16 = 15;
pub const TXT: u16 = 16;
pub const AAAA: u16 = 28;
pub const OPT: u16 = 41;
pub const DS: u16 = 43;
pub const RRSIG: u16 = 46;
pub const NSEC: u16 = 47;
pub const DNSKEY: u16 = 48;

const TYPES: [(u16, &str); 12] = [
    (A, "A"),
    (NS, "NS"),
    (CNAME, "CNAME"),
    (SOA, "SOA"),
    (MX, "MX"),
    (TXT, "TXT"),
    (AAAA, "AAAA"),
    (OPT, "OPT"),
    (DS, "DS"),
    (RRSIG, "RRSIG"),
    (NSEC, "NSEC"),
    (DNSKEY, "DNSKEY"),
];

pub fn type_name(t: u16) -> String {
    TYPES
        .iter()
        .find(|(n, _)| *n == t)
        .map_or_else(|| format!("TYPE{t}"), |(_, s)| s.to_string())
}

pub fn type_from_name(s: &str) -> Option<u16> {
    let upper = s.to_ascii_uppercase();
    TYPES
        .iter()
        .find(|(_, n)| *n == upper)
        .map(|(t, _)| *t)
        .or_else(|| upper.strip_prefix("TYPE")?.parse().ok())
}

pub const NOERROR: u8 = 0;
pub const NXDOMAIN: u8 = 3;
#[cfg(test)]
pub const REFUSED: u8 = 5;

pub fn rcode_name(r: u8) -> String {
    match r {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        r => format!("RCODE{r}"),
    }
}

/// A domain name as lowercase labels, root last-implied: `www.example.com.` is
/// `["www", "example", "com"]` and the root is `[]`. DNS compares names case-insensitively.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Name(Vec<String>);

impl Name {
    pub fn root() -> Self {
        Name(vec![])
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim().trim_end_matches('.');
        if s.is_empty() {
            return Ok(Self::root());
        }
        let labels: Vec<String> = s.split('.').map(|l| l.to_ascii_lowercase()).collect();
        if let Some(bad) = labels.iter().find(|l| l.is_empty() || l.len() > 63) {
            return Err(format!(
                "`{s}` has a label that is empty or longer than 63 bytes: `{bad}`"
            ));
        }
        let name = Name(labels);
        if name.wire_len() > 255 {
            return Err(format!("`{s}` is longer than the 255 bytes DNS allows"));
        }
        Ok(name)
    }

    pub fn labels(&self) -> &[String] {
        &self.0
    }

    /// True for the name itself and every name below it.
    pub fn is_within(&self, zone: &Name) -> bool {
        self.0.len() >= zone.0.len() && self.0[self.0.len() - zone.0.len()..] == zone.0[..]
    }

    /// Uncompressed wire form, lowercase: the canonical form DNSSEC hashes and signs.
    pub fn to_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.wire_len());
        write_name(&mut out, self);
        out
    }

    /// Reads a name that must not use compression, returning it and the bytes it took.
    pub fn from_wire_uncompressed(buf: &[u8]) -> Result<(Self, usize), String> {
        let mut labels = Vec::new();
        let mut pos = 0;
        loop {
            let len = *buf.get(pos).ok_or("name runs past the end")? as usize;
            if len == 0 {
                return Ok((Name(labels), pos + 1));
            }
            if len > 63 {
                return Err(format!("label length {len:#x} where an uncompressed name was required"));
            }
            let label = buf.get(pos + 1..pos + 1 + len).ok_or("label runs past the end")?;
            labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
            pos += 1 + len;
            if pos > 255 {
                return Err("name longer than 255 bytes".into());
            }
        }
    }

    fn wire_len(&self) -> usize {
        self.0.iter().map(|l| l.len() + 1).sum::<usize>() + 1
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.0.is_empty() {
            return f.write_str(".");
        }
        for l in &self.0 {
            write!(f, "{l}.")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ns(Name),
    Cname(Name),
    Soa {
        mname: Name,
        rname: Name,
        serial: u32,
        /// Refresh, retry and expire: kept so the record re-encodes byte for byte.
        timers: [u32; 3],
        minimum: u32,
    },
    Mx(u16, Name),
    Txt(Vec<String>),
    /// Anything else, DNSSEC records included for now, kept as raw bytes.
    Other(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    pub rtype: u16,
    pub ttl: u32,
    pub data: RData,
}

impl fmt::Display for Record {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} {} {} ", self.name, self.ttl, type_name(self.rtype))?;
        match &self.data {
            RData::A(ip) => write!(f, "{ip}"),
            RData::Aaaa(ip) => write!(f, "{ip}"),
            RData::Ns(n) | RData::Cname(n) => write!(f, "{n}"),
            RData::Soa {
                mname,
                rname,
                serial,
                minimum,
                ..
            } => {
                write!(f, "{mname} {rname} serial {serial} negative-ttl {minimum}")
            }
            RData::Mx(pref, n) => write!(f, "{pref} {n}"),
            RData::Txt(parts) => {
                let quoted: Vec<String> = parts.iter().map(|p| format!("{p:?}")).collect();
                f.write_str(&quoted.join(" "))
            }
            RData::Other(raw) => write!(f, "({} bytes)", raw.len()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Message {
    pub id: u16,
    pub response: bool,
    pub authoritative: bool,
    pub truncated: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub rcode: u8,
    pub question: Option<(Name, u16)>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

impl Message {
    /// A non-recursive query, the kind a resolver sends to authoritative servers, with an
    /// EDNS OPT record offering 1232-byte UDP answers (the DNS Flag Day 2020 size).
    pub fn query(id: u16, name: &Name, qtype: u16) -> Self {
        Message {
            id,
            question: Some((name.clone(), qtype)),
            additional: vec![Record {
                name: Name::root(),
                rtype: OPT,
                ttl: 0,
                data: RData::Other(vec![]),
            }],
            ..Default::default()
        }
    }

    /// The same query, with the DO bit set in EDNS when `dnssec` asks for signatures.
    pub fn query_dnssec(id: u16, name: &Name, qtype: u16, dnssec: bool) -> Self {
        let mut q = Self::query(id, name, qtype);
        if dnssec {
            // The OPT record's TTL field carries the extended flags; DO is its top bit.
            q.additional[0].ttl = 0x8000;
        }
        q
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend(self.id.to_be_bytes());
        let flags: u16 = (u16::from(self.response) << 15)
            | (u16::from(self.authoritative) << 10)
            | (u16::from(self.truncated) << 9)
            | (u16::from(self.recursion_desired) << 8)
            | (u16::from(self.recursion_available) << 7)
            | u16::from(self.rcode & 0xf);
        out.extend(flags.to_be_bytes());
        let counts = [
            usize::from(self.question.is_some()),
            self.answers.len(),
            self.authority.len(),
            self.additional.len(),
        ];
        for c in counts {
            out.extend((c as u16).to_be_bytes());
        }
        if let Some((name, qtype)) = &self.question {
            write_name(&mut out, name);
            out.extend(qtype.to_be_bytes());
            out.extend(1u16.to_be_bytes());
        }
        for r in self.answers.iter().chain(&self.authority).chain(&self.additional) {
            write_record(&mut out, r);
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, String> {
        let mut r = Reader { buf, pos: 0 };
        let id = r.u16()?;
        let flags = r.u16()?;
        let (qd, an, ns, ar) = (r.u16()?, r.u16()?, r.u16()?, r.u16()?);
        let mut question = None;
        for _ in 0..qd {
            let name = r.name()?;
            let qtype = r.u16()?;
            r.u16()?;
            question.get_or_insert((name, qtype));
        }
        let mut section = |n: u16| (0..n).map(|_| r.record()).collect::<Result<Vec<_>, _>>();
        let answers = section(an)?;
        let authority = section(ns)?;
        let additional = section(ar)?;
        Ok(Message {
            id,
            response: flags & 0x8000 != 0,
            authoritative: flags & 0x0400 != 0,
            truncated: flags & 0x0200 != 0,
            recursion_desired: flags & 0x0100 != 0,
            recursion_available: flags & 0x0080 != 0,
            rcode: (flags & 0xf) as u8,
            question,
            answers,
            authority,
            additional,
        })
    }
}

fn write_name(out: &mut Vec<u8>, name: &Name) {
    for l in name.labels() {
        out.push(l.len() as u8);
        out.extend(l.as_bytes());
    }
    out.push(0);
}

fn write_record(out: &mut Vec<u8>, r: &Record) {
    write_name(out, &r.name);
    out.extend(r.rtype.to_be_bytes());
    // OPT carries the UDP payload size in the class field.
    let class: u16 = if r.rtype == OPT { 1232 } else { 1 };
    out.extend(class.to_be_bytes());
    out.extend(r.ttl.to_be_bytes());
    let data = rdata_bytes(&r.data);
    out.extend((data.len() as u16).to_be_bytes());
    out.extend(data);
}

/// Record data in canonical form (RFC 4034 section 6.2): names uncompressed and lowercase,
/// which is how the decoder already holds them.
pub fn rdata_bytes(rdata: &RData) -> Vec<u8> {
    let mut data = Vec::new();
    match rdata {
        RData::A(ip) => data.extend(ip.octets()),
        RData::Aaaa(ip) => data.extend(ip.octets()),
        RData::Ns(n) | RData::Cname(n) => write_name(&mut data, n),
        RData::Soa {
            mname,
            rname,
            serial,
            timers,
            minimum,
        } => {
            write_name(&mut data, mname);
            write_name(&mut data, rname);
            data.extend(serial.to_be_bytes());
            for v in timers.iter().chain([minimum]) {
                data.extend(v.to_be_bytes());
            }
        }
        RData::Mx(pref, n) => {
            data.extend(pref.to_be_bytes());
            write_name(&mut data, n);
        }
        RData::Txt(parts) => {
            for p in parts {
                data.push(p.len().min(255) as u8);
                data.extend(&p.as_bytes()[..p.len().min(255)]);
            }
        }
        RData::Other(raw) => data.extend(raw),
    }
    data
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.buf.len());
        let end = end.ok_or_else(|| format!("message ends early (wanted {n} bytes at offset {})", self.pos))?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, String> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Reads a name, following compression pointers. A pointer must point strictly
    /// backwards, which rules out loops without counting jumps.
    fn name(&mut self) -> Result<Name, String> {
        let mut labels = Vec::new();
        let mut pos = self.pos;
        let mut resume = None;
        let mut total = 0;
        loop {
            let len = *self.buf.get(pos).ok_or("name runs past the end of the message")? as usize;
            match len & 0xc0 {
                0xc0 => {
                    let low = *self.buf.get(pos + 1).ok_or("compression pointer cut short")? as usize;
                    let target = ((len & 0x3f) << 8) | low;
                    if target >= pos {
                        return Err(format!("compression pointer at {pos} points forward to {target}"));
                    }
                    resume.get_or_insert(pos + 2);
                    pos = target;
                }
                0x00 if len == 0 => {
                    self.pos = resume.unwrap_or(pos + 1);
                    return Ok(Name(labels));
                }
                0x00 => {
                    let label = self.buf.get(pos + 1..pos + 1 + len).ok_or("label runs past the end")?;
                    total += len + 1;
                    if total > 255 {
                        return Err("name longer than 255 bytes".into());
                    }
                    labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
                    pos += 1 + len;
                }
                _ => return Err(format!("unknown label type {len:#x} at {pos}")),
            }
        }
    }

    fn record(&mut self) -> Result<Record, String> {
        let name = self.name()?;
        let rtype = self.u16()?;
        self.u16()?;
        let ttl = self.u32()?;
        let len = self.u16()? as usize;
        let start = self.pos;
        let data = match rtype {
            A if len == 4 => {
                let b = self.take(4)?;
                RData::A(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
            }
            AAAA if len == 16 => {
                let b: [u8; 16] = self.take(16)?.try_into().unwrap();
                RData::Aaaa(Ipv6Addr::from(b))
            }
            NS => RData::Ns(self.name()?),
            CNAME => RData::Cname(self.name()?),
            SOA => {
                let mname = self.name()?;
                let rname = self.name()?;
                let serial = self.u32()?;
                let timers = [self.u32()?, self.u32()?, self.u32()?];
                RData::Soa {
                    mname,
                    rname,
                    serial,
                    timers,
                    minimum: self.u32()?,
                }
            }
            MX => {
                let pref = self.u16()?;
                RData::Mx(pref, self.name()?)
            }
            TXT => {
                let mut parts = Vec::new();
                while self.pos < start + len {
                    let n = self.u8()? as usize;
                    parts.push(self.take(n)?.to_vec());
                }
                // Text that isn't UTF-8 stays raw, so it still re-encodes exactly.
                match parts
                    .iter()
                    .map(|p| String::from_utf8(p.clone()))
                    .collect::<Result<Vec<_>, _>>()
                {
                    Ok(text) => RData::Txt(text),
                    Err(_) => RData::Other(self.buf[start..start + len].to_vec()),
                }
            }
            _ => RData::Other(self.take(len)?.to_vec()),
        };
        if self.pos != start + len {
            return Err(format!(
                "{} record data is {} bytes, not the {len} it claims",
                type_name(rtype),
                self.pos - start
            ));
        }
        Ok(Record { name, rtype, ttl, data })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    #[test]
    fn names_compare_case_insensitively_and_know_their_zones() {
        assert_eq!(name("WWW.Example.COM."), name("www.example.com"));
        assert_eq!(name(".").to_string(), ".");
        assert_eq!(name("example.com").to_string(), "example.com.");
        assert!(name("www.example.com").is_within(&name("com")));
        assert!(name("com").is_within(&Name::root()));
        assert!(!name("example.net").is_within(&name("com")));
        assert!(!name("notcom").is_within(&name("com")));
        assert!(Name::parse(&"a".repeat(64)).is_err());
        assert!(Name::parse("a..b").is_err());
    }

    #[test]
    fn a_query_round_trips() {
        let q = Message::query(0xbeef, &name("example.com"), AAAA);
        let wire = q.encode();
        assert_eq!(&wire[..4], &[0xbe, 0xef, 0x00, 0x00], "id, then flags with RD off");
        assert_eq!(Message::decode(&wire).unwrap(), q);
    }

    #[test]
    fn every_record_type_round_trips() {
        let records = vec![
            Record {
                name: name("a.example"),
                rtype: A,
                ttl: 60,
                data: RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            },
            Record {
                name: name("a.example"),
                rtype: AAAA,
                ttl: 60,
                data: RData::Aaaa("2001:db8::1".parse().unwrap()),
            },
            Record {
                name: name("example"),
                rtype: NS,
                ttl: 60,
                data: RData::Ns(name("ns.example")),
            },
            Record {
                name: name("w.example"),
                rtype: CNAME,
                ttl: 60,
                data: RData::Cname(name("a.example")),
            },
            Record {
                name: name("example"),
                rtype: SOA,
                ttl: 60,
                data: RData::Soa {
                    mname: name("ns.example"),
                    rname: name("me.example"),
                    serial: 7,
                    timers: [7200, 3600, 1_209_600],
                    minimum: 300,
                },
            },
            Record {
                name: name("example"),
                rtype: MX,
                ttl: 60,
                data: RData::Mx(10, name("mail.example")),
            },
            Record {
                name: name("example"),
                rtype: TXT,
                ttl: 60,
                data: RData::Txt(vec!["v=spf1 -all".into(), "".into()]),
            },
            Record {
                name: name("example"),
                rtype: DS,
                ttl: 60,
                data: RData::Other(vec![1, 2, 3]),
            },
        ];
        let m = Message {
            id: 1,
            response: true,
            authoritative: true,
            rcode: NOERROR,
            answers: records,
            ..Default::default()
        };
        assert_eq!(Message::decode(&m.encode()).unwrap(), m);
    }

    #[test]
    fn compressed_names_are_followed() {
        // One question, "example.com." at offset 12, and one answer whose owner is a
        // pointer to it and whose CNAME target is "www" plus the same pointer.
        let mut wire = vec![0, 1, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0];
        wire.extend(b"\x07example\x03com\x00\x00\x01\x00\x01");
        wire.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6]);
        wire.extend(b"\x03www\xc0\x0c");
        let m = Message::decode(&wire).unwrap();
        assert_eq!(m.question, Some((name("example.com"), A)));
        assert_eq!(m.answers[0].name, name("example.com"));
        assert_eq!(m.answers[0].data, RData::Cname(name("www.example.com")));
    }

    #[test]
    fn hostile_messages_are_errors_not_hangs() {
        let mut header = vec![0, 1, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        let mut looping = header.clone();
        looping.extend([0xc0, 12]); // points at itself
        assert!(Message::decode(&looping).unwrap_err().contains("points forward"));
        header.extend(b"\x05abc");
        assert!(Message::decode(&header).is_err());
        assert!(Message::decode(&[0, 1, 2]).is_err());
    }

    #[test]
    fn type_names_both_ways() {
        assert_eq!(type_name(AAAA), "AAAA");
        assert_eq!(type_name(65), "TYPE65");
        assert_eq!(type_from_name("aaaa"), Some(AAAA));
        assert_eq!(type_from_name("TYPE65"), Some(65));
        assert_eq!(type_from_name("nope"), None);
    }
}
