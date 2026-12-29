//! RSA signature verification (PKCS#1 v1.5 with SHA-256), as DNSSEC algorithm 8 uses it.
//! Verification only touches public values, so plain variable-time arithmetic is fine.
//!
//! Numbers are little-endian u32 limbs. Exponentiation uses Montgomery multiplication, so
//! there's no long division anywhere; RSA moduli are always odd, which Montgomery needs.

use crate::sha256::sha256;

/// DER prefix of the DigestInfo for SHA-256 (RFC 8017 section 9.2, note 1).
const SHA256_DIGEST_INFO: [u8; 19] = [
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

fn limbs(be: &[u8]) -> Vec<u32> {
    let mut out: Vec<u32> = be
        .rchunks(4)
        .map(|c| c.iter().fold(0u32, |acc, &b| (acc << 8) | u32::from(b)))
        .collect();
    while out.last() == Some(&0) {
        out.pop();
    }
    out
}

fn to_bytes(x: &[u32], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for (i, limb) in x.iter().enumerate() {
        for j in 0..4 {
            let pos = i * 4 + j;
            if pos < len {
                out[len - 1 - pos] = (limb >> (8 * j)) as u8;
            }
        }
    }
    out
}

fn less_than(a: &[u32], b: &[u32]) -> bool {
    let (la, lb) = (a.len(), b.len());
    if la != lb {
        return la < lb;
    }
    for i in (0..la).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// base^exp mod n, for odd n and base < n.
fn modexp(base: &[u32], exp: &[u8], n: &[u32]) -> Vec<u32> {
    let m = Montgomery::new(n);
    let x = m.to_mont(base);
    let mut acc = m.to_mont(&[1]);
    for byte in exp {
        for bit in (0..8).rev() {
            acc = m.mul(&acc, &acc);
            if byte >> bit & 1 == 1 {
                acc = m.mul(&acc, &x);
            }
        }
    }
    m.mul(&acc, &[1])
}

struct Montgomery<'a> {
    n: &'a [u32],
    /// -n^-1 mod 2^32.
    n_inv: u32,
    /// R^2 mod n, with R = 2^(32 * limbs).
    r2: Vec<u32>,
}

impl<'a> Montgomery<'a> {
    fn new(n: &'a [u32]) -> Self {
        // Newton's iteration doubles the correct low bits each round: 1, 2, 4, ..., 32.
        let mut inv: u32 = 1;
        for _ in 0..5 {
            inv = inv.wrapping_mul(2u32.wrapping_sub(n[0].wrapping_mul(inv)));
        }
        // R^2 mod n by doubling 1 a total of 2 * 32 * limbs times, reducing as we go.
        let mut r2 = vec![0u32; n.len()];
        r2[0] = 1;
        for _ in 0..64 * n.len() {
            let carry = shl1(&mut r2);
            if carry || !less_than_padded(&r2, n) {
                sub_in_place(&mut r2, n);
            }
        }
        Montgomery {
            n,
            n_inv: inv.wrapping_neg(),
            r2,
        }
    }

    fn to_mont(&self, x: &[u32]) -> Vec<u32> {
        self.mul(x, &self.r2)
    }

    /// a * b * R^-1 mod n (CIOS, Koç et al. 1996).
    // Indexes t, a, b and n at shifted positions, as in the paper; iterators would hide that.
    #[allow(clippy::needless_range_loop)]
    fn mul(&self, a: &[u32], b: &[u32]) -> Vec<u32> {
        let s = self.n.len();
        let mut t = vec![0u32; s + 2];
        for i in 0..s {
            let ai = u64::from(*a.get(i).unwrap_or(&0));
            let mut carry = 0u64;
            for j in 0..s {
                let v = u64::from(t[j]) + ai * u64::from(*b.get(j).unwrap_or(&0)) + carry;
                t[j] = v as u32;
                carry = v >> 32;
            }
            let v = u64::from(t[s]) + carry;
            t[s] = v as u32;
            t[s + 1] = (v >> 32) as u32;

            let m = u64::from(t[0].wrapping_mul(self.n_inv));
            let mut carry = (u64::from(t[0]) + m * u64::from(self.n[0])) >> 32;
            for j in 1..s {
                let v = u64::from(t[j]) + m * u64::from(self.n[j]) + carry;
                t[j - 1] = v as u32;
                carry = v >> 32;
            }
            let v = u64::from(t[s]) + carry;
            t[s - 1] = v as u32;
            t[s] = t[s + 1] + (v >> 32) as u32;
        }
        let mut out = t[..s].to_vec();
        if t[s] != 0 || !less_than_padded(&out, self.n) {
            sub_in_place(&mut out, self.n);
        }
        out
    }
}

/// Compares numbers of the same limb count.
fn less_than_padded(a: &[u32], b: &[u32]) -> bool {
    for i in (0..a.len()).rev() {
        let bi = *b.get(i).unwrap_or(&0);
        if a[i] != bi {
            return a[i] < bi;
        }
    }
    false
}

fn shl1(x: &mut [u32]) -> bool {
    let mut carry = 0;
    for limb in x.iter_mut() {
        let next = *limb >> 31;
        *limb = (*limb << 1) | carry;
        carry = next;
    }
    carry == 1
}

/// x -= n, wrapping: callers only subtract when x >= n, or when x overflowed past R.
fn sub_in_place(x: &mut [u32], n: &[u32]) {
    let mut borrow = 0i64;
    for (i, limb) in x.iter_mut().enumerate() {
        let v = i64::from(*limb) - i64::from(*n.get(i).unwrap_or(&0)) - borrow;
        *limb = v as u32;
        borrow = i64::from(v < 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modexp_on_small_numbers() {
        // 4^13 mod 497 = 445, and 7^560 mod 561 = 1 (561 is a Carmichael number).
        assert_eq!(modexp(&[4], &[13], &[497]), vec![445]);
        assert_eq!(modexp(&[7], &[0x02, 0x30], &[561]), vec![1]);
        // Two limbs: (2^40 + 5)^3 mod (2^61 - 1), checked with Python's pow().
        let n = limbs(&(2u64.pow(61) - 1).to_be_bytes());
        let b = limbs(&(2u64.pow(40) + 5).to_be_bytes());
        let r = modexp(&b, &[3], &n);
        assert_eq!(to_bytes(&r, 8), 576_543_215_683_371_133u64.to_be_bytes());
    }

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
