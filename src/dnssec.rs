//! DNSSEC records (RFC 4034) and the checks that need no signature maths: key tags and
//! DS digests. Signatures come next.

use crate::p256;
use crate::rsa;
use crate::sha256::sha256;
use crate::wire::{self, Name, Record};

/// The root's key-signing key since 11 October 2026 (KSK-2024), as a DS digest. From
/// https://data.iana.org/root-anchors/root-anchors.xml; KSK-2017 (20326) no longer signs.
pub const ROOT_ANCHOR: Ds = Ds {
    key_tag: 38696,
    algorithm: 8,
    digest_type: 2,
    digest: Digest(*b"\x68\x3d\x2d\x0a\xcb\x8c\x9b\x71\x2a\x19\x48\xb2\x7f\x74\x12\x19\x29\x8d\x0a\x45\x0d\x61\x2c\x48\x3a\xf4\x44\xa4\xc0\xfb\x2b\x16"),
};

/// A SHA-256 DS digest. Other digest types are parsed but can't be checked yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Digest(pub [u8; 32]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dnskey {
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: u8,
    pub public_key: Vec<u8>,
    /// The record data as received: key tags and DS digests are computed over it.
    rdata: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ds {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rrsig {
    pub type_covered: u16,
    pub algorithm: u8,
    pub labels: u8,
    pub original_ttl: u32,
    pub expiration: u32,
    pub inception: u32,
    pub key_tag: u16,
    pub signer: Name,
    pub signature: Vec<u8>,
    /// The first 18 bytes of the record data: everything the signature covers before the signer.
    fixed: [u8; 18],
}

impl Dnskey {
    pub fn parse(rdata: &[u8]) -> Result<Self, String> {
        if rdata.len() < 5 {
            return Err("DNSKEY record too short".into());
        }
        Ok(Dnskey {
            flags: u16::from_be_bytes([rdata[0], rdata[1]]),
            protocol: rdata[2],
            algorithm: rdata[3],
            public_key: rdata[4..].to_vec(),
            rdata: rdata.to_vec(),
        })
    }

    /// Flag bit 15 (value 1): a secure entry point, usually the key-signing key.
    #[cfg(test)]
    pub fn is_sep(&self) -> bool {
        self.flags & 1 != 0
    }

    /// The 16-bit tag that RRSIG and DS records use to point at this key (RFC 4034 App. B).
    pub fn key_tag(&self) -> u16 {
        let mut acc: u32 = 0;
        for (i, b) in self.rdata.iter().enumerate() {
            acc += if i % 2 == 0 { u32::from(*b) << 8 } else { u32::from(*b) };
        }
        acc += acc >> 16;
        (acc & 0xffff) as u16
    }

    /// Whether `ds`, published by the parent zone, vouches for this key at `owner`.
    pub fn matches(&self, owner: &Name, ds: &Ds) -> Result<bool, String> {
        if ds.digest_type != 2 {
            return Err(format!(
                "DS digest type {} isn't supported (only SHA-256)",
                ds.digest_type
            ));
        }
        let mut data = owner.to_wire();
        data.extend(&self.rdata);
        Ok(ds.key_tag == self.key_tag() && ds.algorithm == self.algorithm && sha256(&data) == ds.digest.0)
    }
}

impl Ds {
    /// Only SHA-256 digests (type 2) can be represented; anything else is an error to report.
    pub fn parse(rdata: &[u8]) -> Result<Self, String> {
        if rdata.len() < 4 {
            return Err("DS record too short".into());
        }
        let digest_type = rdata[3];
        let digest: [u8; 32] = match (digest_type, rdata[4..].try_into()) {
            (2, Ok(d)) => d,
            (2, Err(_)) => return Err(format!("SHA-256 DS digest is {} bytes, not 32", rdata.len() - 4)),
            (t, _) => return Err(format!("DS digest type {t} isn't supported (only SHA-256)")),
        };
        Ok(Ds {
            key_tag: u16::from_be_bytes([rdata[0], rdata[1]]),
            algorithm: rdata[2],
            digest_type,
            digest: Digest(digest),
        })
    }
}

impl Rrsig {
    pub fn parse(rdata: &[u8]) -> Result<Self, String> {
        if rdata.len() < 19 {
            return Err("RRSIG record too short".into());
        }
        let u32_at = |i: usize| u32::from_be_bytes([rdata[i], rdata[i + 1], rdata[i + 2], rdata[i + 3]]);
        // The signer's name is never compressed (RFC 4034 section 3.1.7).
        let (signer, used) = Name::from_wire_uncompressed(&rdata[18..])?;
        Ok(Rrsig {
            type_covered: u16::from_be_bytes([rdata[0], rdata[1]]),
            algorithm: rdata[2],
            labels: rdata[3],
            original_ttl: u32_at(4),
            expiration: u32_at(8),
            inception: u32_at(12),
            key_tag: u16::from_be_bytes([rdata[16], rdata[17]]),
            signer,
            signature: rdata[18 + used..].to_vec(),
            fixed: rdata[..18].try_into().unwrap(),
        })
    }

    /// The bytes this signature signs (RFC 4034 section 3.1.8.1): its own fields with the
    /// signer in canonical form, then every record of the set in canonical form and order.
    pub fn signed_data(&self, owner: &Name, rrset: &[&Record]) -> Vec<u8> {
        let mut data = self.fixed.to_vec();
        data.extend(self.signer.to_wire());
        // A wildcard answer is signed as the wildcard: keep the last `labels` labels, add "*".
        let mut owner_wire = owner.to_wire();
        let labels = owner.labels();
        if usize::from(self.labels) < labels.len() {
            let kept = &labels[labels.len() - usize::from(self.labels)..];
            owner_wire = Name::parse(&format!("*.{}", kept.join("."))).map_or(owner_wire, |n| n.to_wire());
        }
        let mut rdatas: Vec<Vec<u8>> = rrset.iter().map(|r| wire::rdata_bytes(&r.data)).collect();
        rdatas.sort();
        rdatas.dedup();
        for rdata in rdatas {
            data.extend(&owner_wire);
            data.extend(self.type_covered.to_be_bytes());
            data.extend(1u16.to_be_bytes());
            data.extend(self.original_ttl.to_be_bytes());
            data.extend((rdata.len() as u16).to_be_bytes());
            data.extend(rdata);
        }
        data
    }

    /// Checks this signature over `rrset` (the records at `owner` of the covered type) with
    /// `key`, at Unix time `now`.
    pub fn verify(&self, key: &Dnskey, owner: &Name, rrset: &[&Record], now: u32) -> Result<(), String> {
        if key.key_tag() != self.key_tag || key.algorithm != self.algorithm {
            return Err(format!(
                "signed by key {}, not this one ({})",
                self.key_tag,
                key.key_tag()
            ));
        }
        if now < self.inception {
            return Err("signature isn't valid yet".into());
        }
        if now > self.expiration {
            return Err("signature has expired".into());
        }
        let data = self.signed_data(owner, rrset);
        let ok = match self.algorithm {
            8 => rsa::PublicKey::from_dnskey(&key.public_key)?.verify_sha256(&data, &self.signature),
            13 => p256::verify(&key.public_key, &sha256(&data), &self.signature)?,
            a => return Err(format!("{} isn't supported yet", algorithm_name(a))),
        };
        if ok {
            Ok(())
        } else {
            Err("signature doesn't match".into())
        }
    }
}

pub fn algorithm_name(a: u8) -> String {
    match a {
        5 => "RSA/SHA-1".into(),
        7 => "RSA/SHA-1 (NSEC3)".into(),
        8 => "RSA/SHA-256".into(),
        10 => "RSA/SHA-512".into(),
        13 => "ECDSA P-256/SHA-256".into(),
        14 => "ECDSA P-384/SHA-384".into(),
        15 => "Ed25519".into(),
        16 => "Ed448".into(),
        a => format!("algorithm {a}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base64(s: &str) -> Vec<u8> {
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = Vec::new();
        let (mut acc, mut bits) = (0u32, 0);
        for c in s.bytes().filter(|&c| c != b'=') {
            acc = (acc << 6) | alphabet.iter().position(|&a| a == c).unwrap() as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        out
    }

    /// KSK-2024's DNSKEY record data, rebuilt from IANA's root-anchors.xml (flags 257,
    /// protocol 3, algorithm 8, and the published public key).
    fn ksk_2024() -> Dnskey {
        let mut rdata = vec![1, 1, 3, 8];
        rdata.extend(base64(
            "AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc=",
        ));
        Dnskey::parse(&rdata).unwrap()
    }

    #[test]
    fn the_root_key_matches_the_published_anchor() {
        let key = ksk_2024();
        assert!(key.is_sep());
        assert_eq!(key.key_tag(), 38696);
        assert_eq!(key.matches(&Name::root(), &ROOT_ANCHOR), Ok(true));
    }

    #[test]
    fn a_changed_key_or_owner_no_longer_matches() {
        let mut key = ksk_2024();
        let last = key.rdata.len() - 1;
        key.rdata[last] ^= 1;
        assert_eq!(key.matches(&Name::root(), &ROOT_ANCHOR), Ok(false));
        assert_eq!(
            ksk_2024().matches(&Name::parse("com").unwrap(), &ROOT_ANCHOR),
            Ok(false)
        );
        let sha1 = Ds {
            digest_type: 1,
            ..ROOT_ANCHOR
        };
        assert!(ksk_2024().matches(&Name::root(), &sha1).is_err());
    }

    fn rrsig(fields: (u16, u8, u8, u32, u32, u32, u16), signer: &str, signature: &str) -> Rrsig {
        let (covered, alg, labels, ttl, exp, inc, tag) = fields;
        let mut rdata = covered.to_be_bytes().to_vec();
        rdata.extend([alg, labels]);
        for v in [ttl, exp, inc] {
            rdata.extend(v.to_be_bytes());
        }
        rdata.extend(tag.to_be_bytes());
        rdata.extend(Name::parse(signer).unwrap().to_wire());
        rdata.extend(base64(signature));
        Rrsig::parse(&rdata).unwrap()
    }

    #[test]
    fn rfc_5702_rsa_sha256_example() {
        let mut key = vec![1, 0, 3, 8];
        key.extend(base64(
            "AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk=",
        ));
        let key = Dnskey::parse(&key).unwrap();
        assert_eq!(key.key_tag(), 9033);
        let sig = rrsig(
            (wire::A, 8, 3, 3600, 1_893_456_000, 946_684_800, 9033),
            "example.net",
            "kRCOH6u7l0QGy9qpC9l1sLncJcOKFLJ7GhiUOibu4teYp5VE9RncriShZNz85mwlMgNEacFYK/lPtPiVYP4bwg==",
        );
        let owner = Name::parse("www.example.net").unwrap();
        let a = Record {
            name: owner.clone(),
            rtype: wire::A,
            ttl: 3600,
            data: wire::RData::A([192, 0, 2, 91].into()),
        };
        let now = 1_767_000_000;
        assert_eq!(sig.verify(&key, &owner, &[&a], now), Ok(()));
        let forged = Record {
            data: wire::RData::A([192, 0, 2, 92].into()),
            ..a.clone()
        };
        assert_eq!(
            sig.verify(&key, &owner, &[&forged], now),
            Err("signature doesn't match".into())
        );
        assert!(
            sig.verify(&key, &owner, &[&a], 1_900_000_000)
                .unwrap_err()
                .contains("expired")
        );
    }

    #[test]
    fn rfc_6605_ecdsa_p256_example() {
        let mut key = vec![1, 1, 3, 13];
        key.extend(base64(
            "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==",
        ));
        let key = Dnskey::parse(&key).unwrap();
        assert_eq!(key.key_tag(), 55648);
        let zone = Name::parse("example.net").unwrap();
        let mut ds = vec![0xd9, 0x60, 13, 2];
        ds.extend((0..32).map(|i| {
            u8::from_str_radix(
                &"b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17"[2 * i..2 * i + 2],
                16,
            )
            .unwrap()
        }));
        assert_eq!(key.matches(&zone, &Ds::parse(&ds).unwrap()), Ok(true));
        let sig = rrsig(
            (wire::A, 13, 3, 3600, 1_284_026_679, 1_281_607_479, 55648),
            "example.net",
            "qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==",
        );
        let owner = Name::parse("www.example.net").unwrap();
        let a = Record {
            name: owner.clone(),
            rtype: wire::A,
            ttl: 3600,
            data: wire::RData::A([192, 0, 2, 1].into()),
        };
        let then = 1_282_000_000;
        assert_eq!(sig.verify(&key, &owner, &[&a], then), Ok(()));
        let forged = Record {
            data: wire::RData::A([192, 0, 2, 2].into()),
            ..a.clone()
        };
        assert_eq!(
            sig.verify(&key, &owner, &[&forged], then),
            Err("signature doesn't match".into())
        );
        let mut bent = sig.clone();
        bent.signature[10] ^= 0x40;
        assert!(bent.verify(&key, &owner, &[&a], then).is_err());
    }

    #[test]
    fn cloudflares_real_key_set_verifies() {
        // cloudflare.com's DNSKEY RRset and RRSIG (ECDSA P-256), fetched over DoH on 30 Dec 2026.
        let msg = wire::Message::decode(include_bytes!("../testdata/cloudflare-dnskey.bin")).unwrap();
        let owner = Name::parse("cloudflare.com").unwrap();
        let keys: Vec<&Record> = msg.answers.iter().filter(|r| r.rtype == wire::DNSKEY).collect();
        let raw = |r: &Record| match &r.data {
            wire::RData::Other(raw) => raw.clone(),
            other => panic!("{other:?}"),
        };
        let parsed: Vec<Dnskey> = keys.iter().map(|r| Dnskey::parse(&raw(r)).unwrap()).collect();
        assert!(
            parsed.iter().all(|k| k.algorithm == 13),
            "cloudflare.com signs with ECDSA P-256"
        );
        let sig = msg
            .answers
            .iter()
            .filter(|r| r.rtype == wire::RRSIG)
            .map(|r| Rrsig::parse(&raw(r)).unwrap())
            .next()
            .unwrap();
        let key = parsed
            .iter()
            .find(|k| k.key_tag() == sig.key_tag)
            .expect("the signing key is in the set");
        assert_eq!(sig.verify(key, &owner, &keys, sig.inception + 1), Ok(()));
    }

    #[test]
    fn the_real_root_key_set_verifies_under_ksk_2024() {
        // The root's DNSKEY RRset and its RRSIG, fetched over DNS-over-HTTPS on 29 Dec 2026.
        let msg = wire::Message::decode(include_bytes!("../testdata/root-dnskey.bin")).unwrap();
        let keys: Vec<&Record> = msg.answers.iter().filter(|r| r.rtype == wire::DNSKEY).collect();
        let parsed: Vec<Dnskey> = keys
            .iter()
            .map(|r| match &r.data {
                wire::RData::Other(raw) => Dnskey::parse(raw).unwrap(),
                other => panic!("{other:?}"),
            })
            .collect();
        let ksk = parsed
            .iter()
            .find(|k| k.key_tag() == ROOT_ANCHOR.key_tag)
            .expect("KSK-2024 is published");
        assert_eq!(ksk.matches(&Name::root(), &ROOT_ANCHOR), Ok(true));
        let sigs: Vec<Rrsig> = msg
            .answers
            .iter()
            .filter(|r| r.rtype == wire::RRSIG)
            .filter_map(|r| match &r.data {
                wire::RData::Other(raw) => Rrsig::parse(raw).ok(),
                _ => None,
            })
            .filter(|s| s.type_covered == wire::DNSKEY)
            .collect();
        let sig = sigs.iter().find(|s| s.key_tag == 38696).expect("an RRSIG by KSK-2024");
        let now = sig.inception + 1;
        assert_eq!(sig.verify(ksk, &Name::root(), &keys, now), Ok(()));
        // Any other key fails, even one that's in the same set.
        for other in parsed.iter().filter(|k| k.key_tag() != 38696) {
            assert!(sig.verify(other, &Name::root(), &keys, now).is_err());
        }
    }

    #[test]
    fn ds_and_rrsig_parse() {
        let mut ds = vec![0x97, 0x28, 8, 2];
        ds.extend(ROOT_ANCHOR.digest.0);
        assert_eq!(Ds::parse(&ds), Ok(ROOT_ANCHOR));
        assert!(Ds::parse(&[0, 1, 8, 1, 0xaa]).unwrap_err().contains("type 1"));

        let mut sig = vec![0, 48, 8, 0, 0, 2, 0xa3, 0, 0x6a, 0, 0, 0, 0x69, 0, 0, 0, 0x97, 0x28, 0];
        sig.extend([0xde, 0xad]);
        let r = Rrsig::parse(&sig).unwrap();
        assert_eq!(
            (r.type_covered, r.algorithm, r.labels, r.original_ttl),
            (48, 8, 0, 172_800)
        );
        assert_eq!(
            (r.key_tag, r.signer.clone(), r.signature),
            (38696, Name::root(), vec![0xde, 0xad])
        );
        assert_eq!(algorithm_name(13), "ECDSA P-256/SHA-256");
    }
}
