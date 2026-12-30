//! ECDSA verification on NIST P-256 with SHA-256 (DNSSEC algorithm 13, RFC 6605).
//! Points use Jacobian coordinates with every value in Montgomery form mod p, so the only
//! inversion is the one that turns the final point back into an x coordinate.

use crate::bignum::{Montgomery, less_than_padded, limbs};

const P: [u8; 32] = hex32("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
const N: [u8; 32] = hex32("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
const B: [u8; 32] = hex32("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b");
const GX: [u8; 32] = hex32("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296");
const GY: [u8; 32] = hex32("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");

const fn hex32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        _ => c - b'a' + 10,
    }
}

/// A 256-bit big-endian value as exactly 8 limbs.
fn fixed(be: &[u8]) -> Vec<u32> {
    let mut v = limbs(be);
    v.resize(8, 0);
    v
}

/// The exponent m - 2, for inverting by Fermat's little theorem (m is prime and odd).
fn minus_two(m: &[u8; 32]) -> [u8; 32] {
    let mut out = *m;
    let mut sub = 2u16;
    for byte in out.iter_mut().rev() {
        let v = u16::from(*byte).wrapping_sub(sub);
        *byte = v as u8;
        sub = u16::from(v > 0xff);
    }
    out
}

fn is_zero(x: &[u32]) -> bool {
    x.iter().all(|&l| l == 0)
}

#[derive(Clone, Debug, PartialEq)]
struct Point {
    x: Vec<u32>,
    y: Vec<u32>,
    /// Zero for the point at infinity.
    z: Vec<u32>,
}

struct Curve<'a> {
    f: Montgomery<'a>,
    one: Vec<u32>,
    b: Vec<u32>,
}

impl Curve<'_> {
    fn infinity(&self) -> Point {
        Point {
            x: self.one.clone(),
            y: self.one.clone(),
            z: vec![0; 8],
        }
    }

    fn affine(&self, x: &[u8], y: &[u8]) -> Point {
        Point {
            x: self.f.to_mont(&fixed(x)),
            y: self.f.to_mont(&fixed(y)),
            z: self.one.clone(),
        }
    }

    /// y^2 = x^3 - 3x + b, for a point given in affine Montgomery form.
    fn on_curve(&self, p: &Point) -> bool {
        let f = &self.f;
        let x3 = f.mul(&f.mul(&p.x, &p.x), &p.x);
        let three_x = f.add(&f.add(&p.x, &p.x), &p.x);
        let rhs = f.add(&f.sub(&x3, &three_x), &self.b);
        f.mul(&p.y, &p.y) == rhs
    }

    /// dbl-2001-b from the Explicit-Formulas Database, which uses a = -3.
    fn double(&self, p: &Point) -> Point {
        if is_zero(&p.z) || is_zero(&p.y) {
            return self.infinity();
        }
        let f = &self.f;
        let delta = f.mul(&p.z, &p.z);
        let gamma = f.mul(&p.y, &p.y);
        let beta = f.mul(&p.x, &gamma);
        let t = f.mul(&f.sub(&p.x, &delta), &f.add(&p.x, &delta));
        let alpha = f.add(&f.add(&t, &t), &t);
        let beta4 = f.add(&f.add(&beta, &beta), &f.add(&beta, &beta));
        let x3 = f.sub(&f.mul(&alpha, &alpha), &f.add(&beta4, &beta4));
        let yz = f.add(&p.y, &p.z);
        let z3 = f.sub(&f.sub(&f.mul(&yz, &yz), &gamma), &delta);
        let gamma2 = f.mul(&gamma, &gamma);
        let gamma4 = f.add(&f.add(&gamma2, &gamma2), &f.add(&gamma2, &gamma2));
        let gamma8 = f.add(&gamma4, &gamma4);
        let y3 = f.sub(&f.mul(&alpha, &f.sub(&beta4, &x3)), &gamma8);
        Point { x: x3, y: y3, z: z3 }
    }

    /// add-2007-bl, falling back to doubling when both points are the same.
    fn add(&self, p: &Point, q: &Point) -> Point {
        if is_zero(&p.z) {
            return q.clone();
        }
        if is_zero(&q.z) {
            return p.clone();
        }
        let f = &self.f;
        let z1z1 = f.mul(&p.z, &p.z);
        let z2z2 = f.mul(&q.z, &q.z);
        let u1 = f.mul(&p.x, &z2z2);
        let u2 = f.mul(&q.x, &z1z1);
        let s1 = f.mul(&f.mul(&p.y, &q.z), &z2z2);
        let s2 = f.mul(&f.mul(&q.y, &p.z), &z1z1);
        let h = f.sub(&u2, &u1);
        let r = f.sub(&s2, &s1);
        if is_zero(&h) {
            return if is_zero(&r) { self.double(p) } else { self.infinity() };
        }
        let h2 = f.add(&h, &h);
        let i = f.mul(&h2, &h2);
        let j = f.mul(&h, &i);
        let r = f.add(&r, &r);
        let v = f.mul(&u1, &i);
        let x3 = f.sub(&f.sub(&f.mul(&r, &r), &j), &f.add(&v, &v));
        let s1j = f.mul(&s1, &j);
        let y3 = f.sub(&f.mul(&r, &f.sub(&v, &x3)), &f.add(&s1j, &s1j));
        let zz = f.add(&p.z, &q.z);
        let z3 = f.mul(&f.sub(&f.sub(&f.mul(&zz, &zz), &z1z1), &z2z2), &h);
        Point { x: x3, y: y3, z: z3 }
    }

    fn mul(&self, k: &[u8], p: &Point) -> Point {
        let mut acc = self.infinity();
        for byte in k {
            for bit in (0..8).rev() {
                acc = self.double(&acc);
                if byte >> bit & 1 == 1 {
                    acc = self.add(&acc, p);
                }
            }
        }
        acc
    }

    /// The affine x coordinate as a plain (non-Montgomery) number.
    fn x_of(&self, p: &Point) -> Vec<u32> {
        let zinv = self.f.pow(&p.z, &minus_two(&P));
        let zinv2 = self.f.mul(&zinv, &zinv);
        self.f.out_of_mont(&self.f.mul(&p.x, &zinv2))
    }
}

fn be32(x: &[u32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, limb) in x.iter().take(8).enumerate() {
        out[28 - 4 * i..32 - 4 * i].copy_from_slice(&limb.to_be_bytes());
    }
    out
}

/// Checks an ECDSA P-256 signature (r || s, 64 bytes) over a SHA-256 `hash`, with a DNSSEC
/// public key (x || y, 64 bytes; RFC 6605 section 4).
pub fn verify(public_key: &[u8], hash: &[u8; 32], signature: &[u8]) -> Result<bool, String> {
    if public_key.len() != 64 {
        return Err(format!("P-256 key is {} bytes, not 64", public_key.len()));
    }
    if signature.len() != 64 {
        return Ok(false);
    }
    let (p, n) = (fixed(&P), fixed(&N));
    let f = Montgomery::new(&p);
    let curve = Curve {
        one: f.to_mont(&[1]),
        b: f.to_mont(&fixed(&B)),
        f,
    };
    let (qx, qy) = public_key.split_at(32);
    if !less_than_padded(&fixed(qx), &p) || !less_than_padded(&fixed(qy), &p) {
        return Err("P-256 key coordinates are out of range".into());
    }
    let q = curve.affine(qx, qy);
    if !curve.on_curve(&q) {
        return Err("P-256 key isn't a point on the curve".into());
    }
    let (r, s) = (fixed(&signature[..32]), fixed(&signature[32..]));
    if is_zero(&r) || is_zero(&s) || !less_than_padded(&r, &n) || !less_than_padded(&s, &n) {
        return Ok(false);
    }
    let fn_ = Montgomery::new(&n);
    // The hash is below 2^256 < 2n, so one subtraction reduces it mod n.
    let mut e = fixed(hash);
    if !less_than_padded(&e, &n) {
        e = fn_.sub(&e, &n);
    }
    let w = fn_.pow(&fn_.to_mont(&s), &minus_two(&N));
    let u1 = fn_.out_of_mont(&fn_.mul(&fn_.to_mont(&e), &w));
    let u2 = fn_.out_of_mont(&fn_.mul(&fn_.to_mont(&r), &w));
    let g = curve.affine(&GX, &GY);
    let point = curve.add(&curve.mul(&be32(&u1), &g), &curve.mul(&be32(&u2), &q));
    if is_zero(&point.z) {
        return Ok(false);
    }
    let mut x = curve.x_of(&point);
    if !less_than_padded(&x, &n) {
        x = fn_.sub(&x, &n);
    }
    Ok(x == r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn curve<'a>(p: &'a [u32]) -> Curve<'a> {
        let f = Montgomery::new(p);
        Curve {
            one: f.to_mont(&[1]),
            b: f.to_mont(&fixed(&B)),
            f,
        }
    }

    #[test]
    fn the_constants_agree_with_each_other() {
        let p = fixed(&P);
        let c = curve(&p);
        let g = c.affine(&GX, &GY);
        assert!(c.on_curve(&g));
        // n is the order of G: n * G is the point at infinity, (n - 1) * G is not.
        assert!(is_zero(&c.mul(&N, &g).z));
        let mut n_minus_1 = N;
        n_minus_1[31] -= 1;
        assert!(!is_zero(&c.mul(&n_minus_1, &g).z));
    }

    #[test]
    fn doubling_and_adding_agree() {
        let p = fixed(&P);
        let c = curve(&p);
        let g = c.affine(&GX, &GY);
        let three_by_adding = c.add(&c.add(&g, &g), &g);
        let mut three = [0u8; 32];
        three[31] = 3;
        let three_by_mul = c.mul(&three, &g);
        assert_eq!(c.x_of(&three_by_adding), c.x_of(&three_by_mul));
        // 2G's x coordinate, from SEC 2 test data for P-256.
        assert_eq!(
            be32(&c.x_of(&c.double(&g))),
            hex32("7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978")
        );
    }

    #[test]
    fn helpers() {
        assert_eq!(minus_two(&[0u8; 32])[0], 0xff);
        let mut x = [0u8; 32];
        x[31] = 0x51;
        assert_eq!(minus_two(&x)[31], 0x4f);
    }
}
