//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
// ADDED in the LogRaker fork of swift-nio-ssh: the post-quantum hybrid key
// exchange `mlkem768x25519-sha256`. Not in upstream. See FORK.md.
//
//===----------------------------------------------------------------------===//

import Crypto
import NIOCore
import NIOFoundationCompat

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

// LOGRAKER FORK: `mlkem768x25519-sha256`, RFC 10042, as OpenSSH has
// implemented it since 9.9 (its default key exchange since 10.0).
//
// It runs ML-KEM-768 (FIPS 203) and X25519 side by side and hashes both
// secrets together, so the session stays private as long as either holds.
// The messages are the ECDH ones (numbers 30 and 31, one string each way),
// so `KeyExchangeECDHInitMessage` and `KeyExchangeECDHReplyMessage` carry
// it unchanged:
//
// - the client sends C_INIT = its ML-KEM-768 encapsulation key || its X25519
//   public key;
// - the server replies S_REPLY = the ML-KEM ciphertext || its X25519 public
//   key, with its host key and the signature over H;
// - K = SHA-256(K_PQ || K_CL), the ML-KEM secret first, K_CL being the raw
//   32-byte X25519 output.
//
// The one trap: K goes into the exchange hash and into the key derivation
// as an SSH *string*, not as an mpint like every ECDH method. Getting that
// wrong passes every test that has both ends in this library and fails only
// against a real server.

/// The post-quantum hybrid key exchange `mlkem768x25519-sha256`.
@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
struct MLKEM768X25519KeyExchange: EllipticCurveKeyExchangeProtocol {
    static let algorithmName: Substring = "mlkem768x25519-sha256"

    /// FIPS 203: an ML-KEM-768 encapsulation key is 1184 bytes.
    static let mlkemEncapsulationKeyLength = 1184
    /// FIPS 203: an ML-KEM-768 ciphertext is 1088 bytes.
    static let mlkemCiphertextLength = 1088
    /// RFC 7748: an X25519 public key is 32 bytes.
    static let x25519PublicKeyLength = 32

    /// The client's half: 1216 bytes.
    static let clientInitLength = mlkemEncapsulationKeyLength + x25519PublicKeyLength
    /// The server's half: 1120 bytes.
    static let serverReplyLength = mlkemCiphertextLength + x25519PublicKeyLength

    static var keyExchangeAlgorithmNames: [Substring] { [Self.algorithmName] }

    private let ourRole: SSHConnectionRole
    private let previousSessionIdentifier: ByteBuffer?
    private let x25519Key: Curve25519.KeyAgreement.PrivateKey
    /// Only the client makes an ML-KEM key pair; the server encapsulates to it.
    private let mlkemKey: MLKEM768.PrivateKey?

    init(ourRole: SSHConnectionRole, previousSessionIdentifier: ByteBuffer?) throws {
        self.ourRole = ourRole
        self.previousSessionIdentifier = previousSessionIdentifier
        self.x25519Key = Curve25519.KeyAgreement.PrivateKey()
        self.mlkemKey = try ourRole.isClient ? MLKEM768.PrivateKey() : nil
    }

    func initiateKeyExchangeClientSide(allocator: ByteBufferAllocator) -> SSHMessage.KeyExchangeECDHInitMessage {
        precondition(self.ourRole.isClient, "Only clients may initiate the client side key exchange!")
        return .init(publicKey: self.clientInit(allocator: allocator))
    }

    mutating func completeKeyExchangeServerSide(
        clientKeyExchangeMessage message: SSHMessage.KeyExchangeECDHInitMessage,
        serverHostKey: NIOSSHPrivateKey,
        initialExchangeBytes: inout ByteBuffer,
        allocator: ByteBufferAllocator,
        expectedKeySizes: ExpectedKeySizes
    ) throws -> (KeyExchangeResult, SSHMessage.KeyExchangeECDHReplyMessage) {
        precondition(self.ourRole.isServer, "Only servers may receive a client key exchange packet!")

        let clientInit = message.publicKey
        guard clientInit.readableBytes == Self.clientInitLength else {
            throw Self.violation("C_INIT is \(clientInit.readableBytes) bytes, expected \(Self.clientInitLength)")
        }
        var reader = clientInit
        let theirMLKEMBytes = reader.readSlice(length: Self.mlkemEncapsulationKeyLength)!
        let theirX25519Bytes = reader.readSlice(length: Self.x25519PublicKeyLength)!

        // CryptoKit accepts an encapsulation key with an out-of-range
        // coefficient when it reads one and refuses it in `encapsulate()`
        // (FIPS 203 section 7.2), so either failing fails the exchange.
        let encapsulation: KEM.EncapsulationResult
        do {
            let theirMLKEMKey = try MLKEM768.PublicKey(rawRepresentation: theirMLKEMBytes.readableBytesView)
            encapsulation = try theirMLKEMKey.encapsulate()
        } catch {
            throw Self.violation("invalid ML-KEM-768 encapsulation key")
        }
        let classicalSecret = try self.x25519Secret(theirPublicKeyBytes: theirX25519Bytes)

        var serverReply = allocator.buffer(capacity: Self.serverReplyLength)
        serverReply.writeContiguousBytes(encapsulation.encapsulated)
        serverReply.writeContiguousBytes(self.x25519Key.publicKey.rawRepresentation)

        let (result, exchangeHash) = self.finalizeKeyExchange(
            postQuantumSecret: encapsulation.sharedSecret,
            classicalSecret: classicalSecret,
            clientInit: clientInit,
            serverReply: serverReply,
            serverHostKey: serverHostKey.publicKey,
            initialExchangeBytes: &initialExchangeBytes,
            allocator: allocator,
            expectedKeySizes: expectedKeySizes
        )

        let exchangeHashSignature = try serverHostKey.sign(digest: exchangeHash)
        let responseMessage = SSHMessage.KeyExchangeECDHReplyMessage(
            hostKey: serverHostKey.publicKey,
            publicKey: serverReply,
            signature: exchangeHashSignature
        )
        return (result, responseMessage)
    }

    mutating func receiveServerKeyExchangePayload(
        serverKeyExchangeMessage message: SSHMessage.KeyExchangeECDHReplyMessage,
        initialExchangeBytes: inout ByteBuffer,
        allocator: ByteBufferAllocator,
        expectedKeySizes: ExpectedKeySizes
    ) throws -> KeyExchangeResult {
        precondition(self.ourRole.isClient, "Only clients may receive a server key exchange packet!")

        let serverReply = message.publicKey
        guard serverReply.readableBytes == Self.serverReplyLength else {
            throw Self.violation("S_REPLY is \(serverReply.readableBytes) bytes, expected \(Self.serverReplyLength)")
        }
        var reader = serverReply
        let ciphertext = reader.readSlice(length: Self.mlkemCiphertextLength)!
        let theirX25519Bytes = reader.readSlice(length: Self.x25519PublicKeyLength)!

        // A ciphertext of the right length always decapsulates: a tampered one
        // yields a different secret (FIPS 203 implicit rejection), which then
        // fails the host key signature check below.
        let postQuantumSecret: SymmetricKey
        do {
            postQuantumSecret = try self.mlkemKey!.decapsulate(ciphertext.readableBytesView)
        } catch {
            throw Self.violation("ML-KEM-768 decapsulation failed")
        }
        let classicalSecret = try self.x25519Secret(theirPublicKeyBytes: theirX25519Bytes)

        let (result, exchangeHash) = self.finalizeKeyExchange(
            postQuantumSecret: postQuantumSecret,
            classicalSecret: classicalSecret,
            clientInit: self.clientInit(allocator: allocator),
            serverReply: serverReply,
            serverHostKey: message.hostKey,
            initialExchangeBytes: &initialExchangeBytes,
            allocator: allocator,
            expectedKeySizes: expectedKeySizes
        )

        guard message.hostKey.isValidSignature(message.signature, for: exchangeHash) else {
            throw NIOSSHError.invalidExchangeHashSignature
        }
        return result
    }
}

@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
extension MLKEM768X25519KeyExchange {
    /// C_INIT as the client sends it. Rebuilt the same way when the
    /// exchange hash needs it: both keys encode deterministically.
    private func clientInit(allocator: ByteBufferAllocator) -> ByteBuffer {
        var buffer = allocator.buffer(capacity: Self.clientInitLength)
        buffer.writeContiguousBytes(self.mlkemKey!.publicKey.rawRepresentation)
        buffer.writeContiguousBytes(self.x25519Key.publicKey.rawRepresentation)
        return buffer
    }

    /// K_CL: the X25519 secret, refused when all zero (RFC 8731 section 3).
    /// CryptoKit already throws on a low-order point; swift-crypto on Linux
    /// doesn't, and `generatedSharedSecret(with:)` checks for both.
    private func x25519Secret(theirPublicKeyBytes: ByteBuffer) throws -> SharedSecret {
        let theirKey = try Curve25519.KeyAgreement.PublicKey(buffer: theirPublicKeyBytes)
        return try self.x25519Key.generatedSharedSecret(with: theirKey)
    }

    /// H and the session keys. K never goes into a `ByteBuffer`: the hashers
    /// read it straight from CryptoKit's own storage.
    private func finalizeKeyExchange(
        postQuantumSecret: SymmetricKey,
        classicalSecret: SharedSecret,
        clientInit: ByteBuffer,
        serverReply: ByteBuffer,
        serverHostKey: NIOSSHPublicKey,
        initialExchangeBytes: inout ByteBuffer,
        allocator: ByteBufferAllocator,
        expectedKeySizes: ExpectedKeySizes
    ) -> (KeyExchangeResult, SHA256.Digest) {
        // K = SHA-256(K_PQ || K_CL), RFC 10042 section 2.4.
        var secretHasher = SHA256()
        postQuantumSecret.withUnsafeBytes { secretHasher.update(bufferPointer: $0) }
        classicalSecret.withUnsafeBytes { secretHasher.update(bufferPointer: $0) }
        let sharedSecret = secretHasher.finalize()

        // H = SHA-256(V_C || V_S || I_C || I_S || K_S || C_INIT || S_REPLY || K),
        // each an SSH string, RFC 10042 section 2.5. The state machine has
        // written V_C to I_S already.
        initialExchangeBytes.writeCompositeSSHString {
            $0.writeSSHHostKey(serverHostKey)
        }
        _ = initialExchangeBytes.writeSSHString(clientInit.readableBytesView)
        _ = initialExchangeBytes.writeSSHString(serverReply.readableBytesView)

        var exchangeHasher = SHA256()
        exchangeHasher.update(data: initialExchangeBytes.readableBytesView)
        exchangeHasher.updateAsSSHString(sharedSecret)
        let exchangeHash = exchangeHasher.finalize()

        let sessionID: ByteBuffer
        if let previousSessionIdentifier = self.previousSessionIdentifier {
            sessionID = previousSessionIdentifier
        } else {
            var hashBytes = allocator.buffer(capacity: SHA256.Digest.byteCount)
            hashBytes.writeContiguousBytes(exchangeHash)
            sessionID = hashBytes
        }

        // RFC 4253 section 7.2 with K as a string: HASH(K || H || letter || session_id).
        var baseHasher = SHA256()
        baseHasher.updateAsSSHString(sharedSecret)
        exchangeHash.withUnsafeBytes { baseHasher.update(bufferPointer: $0) }
        let keys = SSHSessionKeyDerivation.keys(
            role: self.ourRole,
            baseHasher: baseHasher,
            sessionID: sessionID,
            expectedKeySizes: expectedKeySizes
        )

        return (KeyExchangeResult(sessionID: sessionID, keys: keys), exchangeHash)
    }

    private static func violation(_ reason: String) -> NIOSSHError {
        NIOSSHError.protocolViolation(protocolName: String(Self.algorithmName), violation: reason)
    }
}

extension SHA256 {
    /// Hashes a digest as an SSH string: a 4-byte big-endian length, then the
    /// bytes. Not an mpint, so no leading-zero stripping or sign byte.
    fileprivate mutating func updateAsSSHString(_ digest: SHA256.Digest) {
        withUnsafeBytes(of: UInt32(SHA256.Digest.byteCount).bigEndian) { self.update(bufferPointer: $0) }
        digest.withUnsafeBytes { self.update(bufferPointer: $0) }
    }
}
