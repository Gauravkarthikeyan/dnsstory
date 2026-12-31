//! RSA signature verification (PKCS#1 v1.5 with SHA-256), as DNSSEC algorithm 8 uses it.
//! Verification only touches public values, so plain variable-time arithmetic is fine.

use crate::bignum::{less_than, limbs, modexp, to_bytes};
use crate::sha256::sha256;

/// DER prefix of the DigestInfo for SHA-256 (RFC 8017 section 9.2, note 1).
pub const SHA256_DIGEST_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
];

pub struct PublicKey {
    exponent: Vec<u8>,
    modulus: Vec<u8>,
}

impl PublicKey {
    /// A DNSKEY's public key field for RSA algorithms (RFC 3110 section 2): exponent length
    /// (one byte, or zero then two bytes), the exponent, then the modulus.
    pub fn from_dnskey(key: &[u8]) -> Result<Self, String> {
        let (len, rest) = match key {
            [0, hi, lo, rest @ ..] => ((usize::from(*hi) << 8) | usize::from(*lo), rest),
            [n, rest @ ..] if *n != 0 => (usize::from(*n), rest),
            _ => return Err("RSA key too short".into()),
        };
        if rest.len() <= len {
            return Err("RSA key has no modulus".into());
        }
        let (exponent, modulus) = rest.split_at(len);
        let modulus = strip_zeros(modulus);
        if modulus.len() < 64 || modulus.last().is_none_or(|b| b & 1 == 0) {
            return Err("RSA modulus is shorter than 512 bits or even".into());
        }
        Ok(PublicKey {
            exponent: strip_zeros(exponent).to_vec(),
            modulus: modulus.to_vec(),
        })
    }

    #[cfg(test)]
    pub fn bits(&self) -> usize {
        self.modulus.len() * 8 - self.modulus[0].leading_zeros() as usize
    }

    /// True when `signature` is this key's RSA/SHA-256 signature over `message`.
    pub fn verify_sha256(&self, message: &[u8], signature: &[u8]) -> bool {
        let k = self.modulus.len();
        if signature.len() != k {
            return false;
        }
        let n = limbs(&self.modulus);
        let s = limbs(signature);
        if !less_than(&s, &n) {
            return false;
        }
        let em = to_bytes(&modexp(&s, &self.exponent, &n), k);
        let mut expected = vec![0x00, 0x01];
        expected.resize(k - SHA256_DIGEST_INFO.len() - 32 - 1, 0xff);
        expected.push(0x00);
        expected.extend(SHA256_DIGEST_INFO);
        expected.extend(sha256(message));
        expected.len() == k && em == expected
    }
}

fn strip_zeros(b: &[u8]) -> &[u8] {
    let first = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    &b[first..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_parsing() {
        let mut short = vec![3, 1, 0, 1];
        short.extend([0xff; 63]);
        assert!(PublicKey::from_dnskey(&short).is_err(), "504-bit modulus");
        let mut ok = vec![3, 1, 0, 1];
        ok.extend([0xff; 64]);
        assert_eq!(PublicKey::from_dnskey(&ok).unwrap().bits(), 512);
        let mut long_exp = vec![0, 0, 3, 1, 0, 1];
        long_exp.extend([0xff; 64]);
        assert_eq!(PublicKey::from_dnskey(&long_exp).unwrap().exponent, [1, 0, 1]);
    }
}
