# dnsstory

`dig` tells you the answer. dnsstory tells you how it got there.

It's a DNS resolver I wrote from scratch in Rust, with no dependencies. It starts at a root
server, follows every referral down the tree, and narrates each hop: who it asked, what came
back, whether the servers' addresses came along, and the detours it had to take when they didn't.

```text
$ dnsstory www.wikipedia.org
www.wikipedia.org. A

 1 ask a.root-servers.net (198.41.0.4, for .)  16 ms
   → org. is handled by v0n3.pir-ns.org, v0n0.pir-ns.org, v2n1.pir-ns.org and 3 more
     addresses included (glue), so no detour needed
 2 ask v0n3.pir-ns.org (199.19.57.1, for org.)  86 ms
   → wikipedia.org. is handled by ns1.wikimedia.org, ns2.wikimedia.org, ns0.wikimedia.org
     addresses included (glue), so no detour needed
 3 ask ns1.wikimedia.org (208.80.153.231, for wikipedia.org.)  18 ms
   ↪ www.wikipedia.org. CNAME dyna.wikimedia.org. (1d)
     www.wikipedia.org. is an alias for dyna.wikimedia.org.
   start again for dyna.wikimedia.org., from the org. servers already known
 4 ask v0n3.pir-ns.org (199.19.57.1, for org.) about dyna.wikimedia.org. A  110 ms
   → wikimedia.org. is handled by ns0.wikimedia.org, ns2.wikimedia.org, ns1.wikimedia.org
     addresses included (glue), so no detour needed
 5 ask ns0.wikimedia.org (208.80.154.238, for wikimedia.org.) about dyna.wikimedia.org. A  29 ms
   ✓ dyna.wikimedia.org. A 208.80.153.224 (3m)

answer: CNAME dyna.wikimedia.org. (1d), A 208.80.153.224 (3m)
5 queries to 4 servers in 261 ms
```

<sub>A real run on a GitHub Actions runner, 27 Dec 2026 (the `Live lookups` workflow).</sub>

Things you can read off that trace: Wikipedia's `www` is an alias, the `org` servers were
already known so the second walk skipped the root, and the slowest hop by far was the `org`
TLD server (86 and 110 ms). The final answer has a 3-minute TTL, the alias a 1-day one.

## Try it

```sh
cargo install --git https://github.com/Gauravkarthikeyan/dnsstory
dnsstory github.com
dnsstory gmail.com MX
dnsstory cloudflare.com AAAA --timeout 1000
dnsstory --json www.wikipedia.org   # the whole trace, for scripts
dnsstory --dnssec isc.org           # and check the chain of trust
```

Needs Rust 1.85 or newer. It also needs to reach UDP port 53 on the internet, because it talks to the root servers itself
and never asks your own resolver. Exit codes: 0 answer, 1 no such name or type, 2 usage,
3 resolution failed, 4 DNSSEC says the answer is bogus.

## When the servers don't come with addresses

A referral names the next servers, and the parent zone can only hand over their addresses
(glue) if those servers live inside it. `com` can't vouch for an address in `net`, so a
domain hosted on name servers in another TLD costs a whole extra lookup. dnsstory draws that
detour as an aside. This one is from the test suite's small fake internet, where
`example.com` is hosted on `ns1.hosting.net`:

```text
 2 ask a.gtld-servers.net (192.5.6.30, for com.)  7 ms
   → example.com. is handled by ns1.hosting.net, ns2.hosting.net
     no addresses included: those servers live outside com.
   detour: nobody gave ns1.hosting.net's address, so look it up first
   │ 3 ask a.root-servers.net (198.41.0.4, for .) about ns1.hosting.net. A  7 ms
   │   → net. is handled by a.gtld-servers.net
   │ ...
   │ 5 ask ns1.hosting.net (203.0.113.53, for hosting.net.) about ns1.hosting.net. A  7 ms
   │   ✓ ns1.hosting.net. A 203.0.113.53 (1h)
 6 ask ns1.hosting.net (203.0.113.53, for example.com.)  7 ms
   ✓ www.example.com. A 93.184.215.14 (1h)
```

## The chain of trust (`--dnssec`)

With `--dnssec`, dnsstory checks the answer the way a validating resolver does, and tells that
story too: start from the root's key, check each zone's keys against the DS record its parent
signed, and finally the signature on the answer. The signature maths (SHA-256, RSA and ECDSA
P-256) is written from scratch as well.

```text
$ dnsstory --dnssec cloudflare.com
...
DNSSEC, from the root key down
  start from root key 38696 (KSK-2024), built into dnsstory
  ✓ . has 4 keys, signed by key 38696 (RSA/SHA-256)
  ✓ . vouches for com. key 19718 (a DS record, signed by key 8763)
  ✓ com. has 2 keys, signed by key 19718 (ECDSA P-256/SHA-256)
  ✓ com. vouches for cloudflare.com. key 2371 (a DS record, signed by key 65344)
  ✓ cloudflare.com. has 2 keys, signed by key 2371 (ECDSA P-256/SHA-256)
  ✓ cloudflare.com. A is signed by key 34505 (ECDSA P-256/SHA-256)
secure: every hop checked, from the root key to the answer
```

Note `com.`: its keys are ECDSA P-256 while the root's are RSA, so even an ordinary `.com`
chain needs both algorithms. And here's the zone that exists to be broken:

```text
$ dnsstory --dnssec dnssec-failed.org
...
DNSSEC, from the root key down
  start from root key 38696 (KSK-2024), built into dnsstory
  ✓ . has 4 keys, signed by key 38696 (RSA/SHA-256)
  ✓ . vouches for org. key 725 (a DS record, signed by key 8763)
  ✓ org. has 4 keys, signed by key 725 (RSA/SHA-256)
  ✓ org. vouches for dnssec-failed.org. key 42069 (a DS record, signed by key 11859)
  ✗ dnssec-failed.org. DNSKEY: none of its keys matches the DS its parent published
bogus: dnssec-failed.org. DNSKEY: none of its keys matches the DS its parent published. A validating resolver would refuse this answer.
```

<sub>Both from the `Live lookups` workflow on a GitHub runner, 31 Dec 2026. `dnssec-failed.org`
exits with code 4.</sub>

## How it works

```text
  NAME TYPE
     │
     ▼
  resolve ──── closest known zone (root hints at first)
     │              │
     │         ask a server ──► net::Network ──► UDP :53 (TCP if truncated)
     │              │
     │         classify reply: answer │ CNAME │ referral │ NXDOMAIN │ no data │ lame
     │              │
     │         referral? remember the zone, glue first, detour for glueless servers
     ▼
  Trace (every query, timing, reply) ──► story ──► the text above
```

- `wire.rs` encodes queries and decodes replies by hand: names with compression pointers,
  A, AAAA, NS, CNAME, SOA, MX and TXT. Everything else is kept as raw bytes for now.
- `resolve.rs` is the walk. It never sets the recursion-desired bit, so every server has to
  either answer from its own zone or refer onwards.
- `story.rs` turns the trace into text. It's pure, so the exact wording is tested.
- `chain.rs` is the DNSSEC pass, on top of `dnssec.rs` (records, key tags, canonical signed
  data), `sha256.rs`, `rsa.rs`, `p256.rs` and `bignum.rs` (Montgomery multiplication). Its tests
  sign the fake internet with a test-only RSA key, and real key sets from the root and
  cloudflare.com (fetched over DNS-over-HTTPS) sit in `testdata/`.

## Decisions I made on purpose

- **Glue is only believed inside the sender's zone.** If a `com` server hands over an
  address for a host in `org`, dnsstory ignores it. That's the bailiwick rule, and the reason
  is cache poisoning: a server should only be trusted about names it's responsible for.
- **Compression pointers must point backwards.** A reply can't make the decoder loop, and
  there's no jump counter to tune.
- **Interception gets called out.** Since dnsstory asks without recursion, a real
  authoritative server always sets the AA flag on its answers. An answer without it came from
  something in the middle, so the story says the path isn't the real one. I found this the
  first time I ran it: the network I was on answered every query to a.root-servers.net itself.
- **Hard limits instead of hoping:** at most 60 queries, 6 nested lookups and 8 CNAMEs, and a
  name server that needs itself to be found is caught instead of looping.
- **Tests run against a fake internet**, an in-memory set of zones that answers in real wire
  format, so CI doesn't depend on the network. A separate manual workflow resolves real names
  from a GitHub runner.

## Limitations

- **IPv4 only** for reaching servers (AAAA records are looked up fine). Plenty of networks
  still can't reach IPv6, so this was the safe first choice.
- **DNSSEC covers RSA/SHA-256 and ECDSA P-256 only** (algorithms 8 and 13), which covers the
  root, most TLDs and most signed zones. Anything else is reported as unsupported, never as
  valid. DS digests must be SHA-256.
- **An unsigned delegation is taken at its word.** A referral without a DS is reported as
  insecure, but the NSEC/NSEC3 proof that the DS really doesn't exist isn't checked yet, and
  neither are signed denials (NXDOMAIN, no data).
- **Servers are tried in the order they're listed**, not by measured speed the way a real
  resolver would pick them.
- It needs outbound UDP 53. Some corporate and cloud networks block or intercept it; in the
  second case dnsstory will at least tell you.

## Roadmap

- [x] Wire format, iterative resolution, CNAMEs, glueless delegations, lame servers
- [x] The story, with detours and interception warnings
- [x] DNSSEC: validate the chain of trust from the root key down, and tell that story too
- [ ] DNSSEC: check NSEC/NSEC3 proofs for unsigned delegations and denials
- [x] `--json` for the trace
- [ ] IPv6 transport
- [ ] A timing waterfall: which hop made the lookup slow

## License

MIT
