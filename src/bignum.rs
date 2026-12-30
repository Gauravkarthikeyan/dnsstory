//! Just enough big-number arithmetic for signature verification: little-endian u32
//! limbs and Montgomery multiplication, so there's no long division anywhere. Every
//! modulus used here (RSA moduli, the P-256 prime and group order) is odd, which
//! Montgomery needs. Only public values pass through, so variable time is fine.

pub fn limbs(be: &[u8]) -> Vec<u32> {
    let mut out: Vec<u32> = be
        .rchunks(4)
        .map(|c| c.iter().fold(0u32, |acc, &b| (acc << 8) | u32::from(b)))
        .collect();
    while out.last() == Some(&0) {
        out.pop();
    }
    out
}

pub fn to_bytes(x: &[u32], len: usize) -> Vec<u8> {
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

pub fn less_than(a: &[u32], b: &[u32]) -> bool {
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
pub fn modexp(base: &[u32], exp: &[u8], n: &[u32]) -> Vec<u32> {
    let m = Montgomery::new(n);
    m.out_of_mont(&m.pow(&m.to_mont(base), exp))
}

pub struct Montgomery<'a> {
    n: &'a [u32],
    /// -n^-1 mod 2^32.
    n_inv: u32,
    /// R^2 mod n, with R = 2^(32 * limbs).
    r2: Vec<u32>,
}

impl<'a> Montgomery<'a> {
    pub fn new(n: &'a [u32]) -> Self {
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

    pub fn to_mont(&self, x: &[u32]) -> Vec<u32> {
        self.mul(x, &self.r2)
    }

    pub fn out_of_mont(&self, x: &[u32]) -> Vec<u32> {
        self.mul(x, &[1])
    }

    /// x^exp in Montgomery form, for x already in Montgomery form.
    pub fn pow(&self, x: &[u32], exp: &[u8]) -> Vec<u32> {
        let mut acc = self.to_mont(&[1]);
        for byte in exp {
            for bit in (0..8).rev() {
                acc = self.mul(&acc, &acc);
                if byte >> bit & 1 == 1 {
                    acc = self.mul(&acc, x);
                }
            }
        }
        acc
    }

    /// (a + b) mod n, for a, b < n of n's limb count.
    pub fn add(&self, a: &[u32], b: &[u32]) -> Vec<u32> {
        let mut out = vec![0u32; self.n.len()];
        let mut carry = 0u64;
        for (i, o) in out.iter_mut().enumerate() {
            let v = u64::from(a[i]) + u64::from(b[i]) + carry;
            *o = v as u32;
            carry = v >> 32;
        }
        if carry != 0 || !less_than_padded(&out, self.n) {
            sub_in_place(&mut out, self.n);
        }
        out
    }

    /// (a - b) mod n, for a, b < n of n's limb count.
    pub fn sub(&self, a: &[u32], b: &[u32]) -> Vec<u32> {
        let mut out = a.to_vec();
        if less_than_padded(a, b) {
            let mut carry = 0u64;
            for (i, o) in out.iter_mut().enumerate() {
                let v = u64::from(*o) + u64::from(self.n[i]) + carry;
                *o = v as u32;
                carry = v >> 32;
            }
        }
        sub_in_place(&mut out, b);
        out
    }

    /// a * b * R^-1 mod n (CIOS, Koç et al. 1996).
    // Indexes t, a, b and n at shifted positions, as in the paper; iterators would hide that.
    #[allow(clippy::needless_range_loop)]
    pub fn mul(&self, a: &[u32], b: &[u32]) -> Vec<u32> {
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
pub fn less_than_padded(a: &[u32], b: &[u32]) -> bool {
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
    fn modular_add_and_sub_wrap() {
        let n = [97u32];
        let m = Montgomery::new(&n);
        assert_eq!(m.add(&[90], &[10]), vec![3]);
        assert_eq!(m.sub(&[3], &[10]), vec![90]);
        assert_eq!(m.sub(&[10], &[3]), vec![7]);
        // 3^-1 mod 97 = 65, by Fermat: 3^(97-2).
        assert_eq!(m.out_of_mont(&m.pow(&m.to_mont(&[3]), &[95])), vec![65]);
    }
}
