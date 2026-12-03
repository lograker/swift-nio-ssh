# LogRaker fork of swift-nio-ssh

Upstream: https://github.com/apple/swift-nio-ssh
Forked from tag `0.15.0`, revision `3ec281496f28a3b6581afd946b759e2642f5cd8d`.

Rebase history: originally cut from `0.13.0`
(`1a915a324afefd4031e396e81a0e210178621be8`), moved to `0.15.0` on
2026-08-24.

## Why

Upstream is "modern primitives only" and has no RSA support, and no
extension point to add one: `NIOSSHPrivateKey.backingKey` is a closed
internal enum. Re-verified at 0.15.0 - still no RSA code anywhere in
`Sources/`. If upstream ever adds it, this fork can be deleted and the
project can go back to a stock dependency.

LogRaker needs RSA because AWS EC2 hands out PKCS#1 RSA `.pem` key
pairs, and every instance created before ED25519 support (2021) can
only be reached with one.

## What we changed

Every edit is marked with a `LOGRAKER FORK:` comment so the diff
against upstream stays greppable:

    grep -rn "LOGRAKER FORK" Sources/ Tests/ Package.swift

- `Package.swift` - depend on `CryptoExtras` for `_RSA.Signing`.
- `Sources/NIOSSH/Keys And Signatures/NIOSSHPrivateKey.swift`
- `Sources/NIOSSH/Keys And Signatures/NIOSSHPublicKey.swift`
- `Sources/NIOSSH/Keys And Signatures/NIOSSHSignature.swift`
- `Sources/NIOSSH/Keys And Signatures/NIOSSHCertifiedPublicKey.swift` -
  rejects RSA-backed certificates. We do not support them: no RSA
  certificate prefix is registered on the read path, so one could be
  written and never read back. `keyPrefix` gains an `.rsa` case purely so
  it stays exhaustive.
- `Sources/NIOSSH/SSHMessages.swift`
- `Sources/NIOSSH/User Authentication/UserAuthSignablePayload.swift`
- `Tests/NIOSSHTests/HostKeyTests.swift` - upstream used `ssh-rsa` as its
  example of an *unrecognized* algorithm. This fork recognizes it, so that
  case moves to `ssh-dss` and a new test covers a truncated RSA key
  reporting incomplete rather than unknown.

Plus one new file, `Tests/NIOSSHTests/LograkerRSATests.swift`.

Second change, for jump hosts (2026-11-16): a refused channel open
(`SSH_MSG_CHANNEL_OPEN_FAILURE`) now carries its RFC 4254 reason code
as data, `NIOSSHError.channelOpenFailureReasonCode`, so LogRaker can
tell a jump host that forbids forwarding from one that cannot reach the
target without parsing error text. Upstream keeps the code only in the
private diagnostics string.

- `Sources/NIOSSH/NIOSSHError.swift`
- `Tests/NIOSSHTests/ChildChannelMultiplexerTests.swift` - one assertion
  in `testPromiseCompletionDelaysUntilResponseOnFailure`.

Third change, transport compression (2026-11-19): the fork offers
`zlib@openssh.com` when the configuration asks for it
(`SSHClientConfiguration.compressionEnabled`, and the server's, both
false by default, as upstream behaves). Upstream offers only `none` and
never reads the compression lists. LogRaker turns it on from Settings:
logs compress many times over, which matters on slow and metered links.

- `Sources/NIOSSH/TransportProtection/SSHCompression.swift` (new) - the
  algorithm names, and one zlib stream per direction that lasts the
  connection, each packet ended with a partial flush. Inflating stops past
  256 KiB per packet (OpenSSH's `PACKET_MAX_SIZE`) or the connection's
  packet limit if larger, so a peer can't make one packet fill memory.
- `Sources/NIOSSH/Key Exchange/SSHKeyExchangeStateMachine.swift` - offers
  the list, negotiates it per direction (the first name on the client's
  list the server also has, RFC 4253 section 7.1), and says which one the
  keys about to take effect bring.
- `Sources/NIOSSH/Connection State Machine/Operations/AcceptsKeyExchangeMessages.swift`
  and `.../SendsKeyExchangeMessages.swift` - hand that to the parser and
  serializer with the keys.
- `Sources/NIOSSH/SSHPacketParser.swift` - inflates a packet after
  decrypting it, once compression has started.
- `Sources/NIOSSH/SSHPacketSerializer.swift` - compresses a message before
  padding and encrypting it, once compression has started; the framing is
  split out as `finishSSHPacket` so both paths share it.
- `Sources/NIOSSH/Connection State Machine/SSHConnectionStateMachine.swift` -
  starts both directions right after `SSH_MSG_USERAUTH_SUCCESS`, received
  (client) or sent (server): the "delayed" in OpenSSH's name, so nothing
  from an unauthenticated peer is ever inflated. Every set of keys after
  that starts a fresh stream in its direction, as OpenSSH does at each
  rekey (`ssh_set_newkeys` in its `packet.c`).
- `Sources/NIOSSH/SSHClientConfiguration.swift`,
  `Sources/NIOSSH/SSHServerConfiguration.swift`, `Sources/NIOSSH/Role.swift` -
  the switch.

Plus `Tests/NIOSSHTests/LograkerCompressionTests.swift`: a compressed
connection carries data intact and smaller, a server without compression
falls back to `none`, it is off by default, it survives rekeys both ways,
the stream carries on across packets, an oversized inflate is refused, and
new keys start a fresh stream both ways (checked against an end built by
hand the way OpenSSH's works, since two ends of this library agree either
way). Checked against OpenSSH 8.9 too: 1,000 lines read back byte for byte
as the server's file holds them.

Fixed 2026-12-03: until then a rekey kept the running stream, so the first
rekey after login broke the connection to any OpenSSH server with an
error from zlib. Checked since against OpenSSH 10.5 with `Compression yes`
and `RekeyLimit 1M`: 10.9 MB of text and random bytes read back intact
across 71 rekeys.

zlib comes from the platform (`import zlib`, under `canImport(zlib)`);
where it is missing, only `none` is ever offered.

Fourth change, post-quantum key exchange (2026-12-03): the fork offers
`mlkem768x25519-sha256` (RFC 10042), OpenSSH's default since 10.0, ahead
of everything else. It runs ML-KEM-768 and X25519 together, so a session
recorded today stays private as long as either one holds. Upstream offers
only classical ECDH. ML-KEM comes from swift-crypto's `MLKEM768`: CryptoKit
from macOS, iOS, tvOS, watchOS and visionOS 26, BoringSSL on Linux. Below
26, or against a server without the hybrid (OpenSSH before 9.9), the
classical curves follow, with P-521 moved ahead of P-256 (upstream:
P-384, P-256, P-521, X25519).

- `Sources/NIOSSH/Key Exchange/MLKEM768X25519KeyExchange.swift` (new) - the
  exchange. It rides the ECDH messages (numbers 30 and 31, one string each
  way), so `SSHMessages.swift` is untouched. Lengths are checked exactly
  (1216 bytes in, 1120 back), an all-zero X25519 secret is refused, and so
  is an ML-KEM key CryptoKit won't encapsulate to (it checks the key's
  coefficients in `encapsulate()`, not when reading the key).
- `Sources/NIOSSH/Key Exchange/EllipticCurveKeyExchange.swift` - the
  RFC 4253 section 7.2 key derivation (letters A to F) moved into
  `SSHSessionKeyDerivation`, now generic over the hash, with the same
  output, so both exchanges share it; the protocol's `init` throws, because
  creating an ML-KEM key can.
- `Sources/NIOSSH/Key Exchange/SSHKeyExchangeStateMachine.swift` - the
  offered list (the hybrid first, under `#available`), `try` where an
  exchanger is made, and `_testOnly_negotiatedKeyExchangeAlgorithm`.

Plus `Tests/NIOSSHTests/LograkerMLKEMTests.swift`: the offer order, both
ends agree with and without a previous session, two state machines pick
the hybrid and fall back to P-384 without it, a wrong signature, wrong
initial bytes or a tampered ciphertext all fail the signature check, and
wrong lengths, an out-of-range ML-KEM key and all-zero X25519 keys are
refused.

**The trap:** the shared secret K enters the exchange hash and the key
derivation as an SSH *string*, where every ECDH method uses an mpint.
Both ends of these tests are this library, so they agree either way; only
a real server tells. Checked against OpenSSH 10.5 (`/usr/sbin/sshd` on
macOS 27) with `KexAlgorithms mlkem768x25519-sha256` alone: it logs
`kex: algorithm: mlkem768x25519-sha256`, 8 MB read back intact across 58
rekeys (`RekeyLimit 1M`, every one on the hybrid), and 10.9 MB across 71
with `zlib@openssh.com` on as well. With `KexAlgorithms
ecdh-sha2-nistp384` the same client falls back to it. The other way round,
OpenSSH 10.5's `ssh` against the `NIOSSHServer` example sent 3 MB intact
across 25 hybrid key exchanges. Re-run these checks after any rebase that
touches key exchange.

Building needs Xcode 26 or later (the 26 SDKs), the first with
`MLKEM768` in CryptoKit; older Xcode versions fail to compile the fork.

Not offered: `sntrup761x25519-sha512` (added in OpenSSH 8.5, its default
from 9.0 to 9.9; no Swift implementation), so servers from 8.5 to 9.8 stay
on P-384; and `mlkem768nistp256-sha256` (not in a stock `sshd`'s list).

Each of the twenty modified files also carries a `MODIFIED in the LogRaker
fork` notice in its header block, below upstream's copyright and SPDX
lines, which is what Apache 2.0 section 4(b) asks for. The new files say
`ADDED in the LogRaker fork` instead.

## The signature-algorithm-name split

Upstream writes the publickey userauth algorithm-name field as
`key.keyPrefix`, because for ed25519 and the ECDSA curves the key
prefix and the signature algorithm name are the same string.

RSA is the one case where they differ. The public-key blob is still
tagged `ssh-rsa`, but the algorithm name must be `rsa-sha2-256` or
`rsa-sha2-512`: OpenSSH 8.8 (2021) disabled the SHA-1 `ssh-rsa`
signature algorithm by default, so offering that name is rejected
outright by any current server.

So the fork introduces `signatureAlgorithmName` alongside `keyPrefix`
and uses it in the two places that write the algorithm-name field.
Those two places MUST agree byte for byte - one is the wire message,
the other is the payload the signature is computed over, and a
mismatch shows up only as a server-side signature rejection.

We always offer `rsa-sha2-512`. nio-ssh does not parse
`SSH_MSG_EXT_INFO` / `server-sig-algs`, so there is nothing to
negotiate against; `rsa-sha2-512` has been accepted since OpenSSH 7.2
(2016), which covers anything LogRaker will realistically meet.

## Security fixes: none outstanding

**CVE-2026-43798 / GHSA-998x-vgvp-xwpc** (critical) was backported by
hand while this fork sat on 0.13.0. It is upstream as of 0.14.1, so
the rebase onto 0.15.0 dropped the backport - the fix now comes from
upstream, along with its regression test
(`Tests/NIOSSHTests/NIOSSHSignatureTests.swift`). Nothing here carries
a hand-applied security patch any more.

## Staying on top of upstream security fixes

Vendoring opts out of every automatic signal: a local SwiftPM package
never reports a new version, so nothing will tell you. Check
deliberately:

    gh api repos/apple/swift-nio-ssh/security-advisories \
      --jq '.[] | "\(.severity) \(.ghsa_id) \(.summary)"'

Advisories also cover the wider SwiftNIO family; swift-nio-ssh's own
`SECURITY.md` defers to `apple/swift-nio`.

Nothing pushes this at you. Dependabot on the fork watches our own
dependencies (swift-nio, swift-crypto, swift-atomics), NOT upstream
swift-nio-ssh. For a nudge when upstream ships a release, watch
apple/swift-nio-ssh in the GitHub UI: Watch > Custom > Releases. The
REST API cannot set a releases-only watch, only all-activity.

## Rebasing onto a newer upstream

The fork is published at https://github.com/lograker/swift-nio-ssh, on
branch `rsa-client-auth`, with `upstream` already wired to
apple/swift-nio-ssh. So this is ordinary git now, not a manual re-apply:

1. In a clone of the fork: `git fetch upstream --tags`.
2. `git rebase <new tag>` onto `rsa-client-auth`. Every hunk is marked
   `LOGRAKER FORK:`, so conflicts are easy to spot.
3. `swift test` in the clone.
4. Tag `<upstream version>-rsa.<n>` and push branch and tag.
5. Copy the tree back over `vendor/swift-nio-ssh/` here, excluding
   `.git`, `.build` and `.swiftpm`.
6. Rebuild LogRaker and run its SSH paths.

**Step 5 is the one that matters.** LogRaker builds from THIS vendored
copy, not from GitHub, so an upstream fix does not reach the app until
the tree is copied back.

**Watch the README names when copying.** The published repo has our
readme as `README.md` and upstream's as `README-upstream.md`. This
vendored tree has upstream's as `README.md` and ours as
`README-FORK.md`. A blind rsync in either direction clobbers one of
them.
