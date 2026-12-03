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
// ADDED in the LogRaker fork of swift-nio-ssh: tests for the post-quantum
// hybrid key exchange `mlkem768x25519-sha256`. See FORK.md.
//
// LOGRAKER FORK: the whole file.
//
//===----------------------------------------------------------------------===//

import Crypto
import NIOCore
import NIOEmbedded
import XCTest

@testable import NIOSSH

/// Both ends here are this library, so these tests prove the two sides agree
/// and that bad input is refused. Whether the bytes match what OpenSSH
/// computes is only shown by connecting to a real `sshd` (see FORK.md).
final class LograkerMLKEMTests: XCTestCase {
    private static let skipReason = "ML-KEM needs macOS 26 or later"
    private static let hybridName: Substring = "mlkem768x25519-sha256"

    // MARK: Offer and negotiation

    func testHybridIsOfferedFirstThenTheStrongerCurves() throws {
        guard #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
            throw XCTSkip(Self.skipReason)
        }
        XCTAssertEqual(
            SSHKeyExchangeStateMachine.supportedKeyExchangeAlgorithms,
            [
                "mlkem768x25519-sha256",
                "ecdh-sha2-nistp384",
                "ecdh-sha2-nistp521",
                "ecdh-sha2-nistp256",
                "curve25519-sha256",
                "curve25519-sha256@libssh.org",
            ]
        )
    }

    func testStateMachinesNegotiateTheHybrid() throws {
        guard #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
            throw XCTSkip(Self.skipReason)
        }
        let negotiated = try self.handshake(peersOfferHybrid: true)
        XCTAssertEqual(negotiated.client, Self.hybridName)
        XCTAssertEqual(negotiated.server, Self.hybridName)
    }

    func testStateMachinesFallBackToP384WithoutTheHybrid() throws {
        let negotiated = try self.handshake(peersOfferHybrid: false)
        XCTAssertEqual(negotiated.client, "ecdh-sha2-nistp384")
        XCTAssertEqual(negotiated.server, "ecdh-sha2-nistp384")
    }

    // MARK: The exchange itself

    func testMessagesHaveTheRFCSizes() throws {
        guard #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
            throw XCTSkip(Self.skipReason)
        }
        var server = try MLKEM768X25519KeyExchange(ourRole: .server(hostKeys: [.init(ed25519Key: .init())]), previousSessionIdentifier: nil)
        let client = try MLKEM768X25519KeyExchange(ourRole: .client, previousSessionIdentifier: nil)
        var initialExchangeBytes = ByteBufferAllocator().buffer(capacity: 1024)

        let clientMessage = client.initiateKeyExchangeClientSide(allocator: ByteBufferAllocator())
        XCTAssertEqual(clientMessage.publicKey.readableBytes, 1216)

        let (_, serverResponse) = try server.completeKeyExchangeServerSide(
            clientKeyExchangeMessage: clientMessage,
            serverHostKey: NIOSSHPrivateKey(ed25519Key: .init()),
            initialExchangeBytes: &initialExchangeBytes,
            allocator: ByteBufferAllocator(),
            expectedKeySizes: AES256GCMOpenSSHTransportProtection.keySizes
        )
        XCTAssertEqual(serverResponse.publicKey.readableBytes, 1120)
    }

    func testBothSidesAgreeWithoutPreviousSession() throws {
        guard #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
            throw XCTSkip(Self.skipReason)
        }
        try self.assertAgreement(previousSessionIdentifier: nil, keySizes: AES128GCMOpenSSHTransportProtection.keySizes)
        try self.assertAgreement(previousSessionIdentifier: nil, keySizes: AES256GCMOpenSSHTransportProtection.keySizes)
    }

    func testBothSidesAgreeWithPreviousSession() throws {
        guard #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
            throw XCTSkip(Self.skipReason)
        }
        var previousSessionIdentifier = ByteBufferAllocator().buffer(capacity: 256)
        previousSessionIdentifier.writeBytes(0...255)
        try self.assertAgreement(
            previousSessionIdentifier: previousSessionIdentifier,
            keySizes: AES256GCMOpenSSHTransportProtection.keySizes
        )
    }

    func testDisagreeingOnInitialExchangeBytesFails() throws {
        guard #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
            throw XCTSkip(Self.skipReason)
        }
        var serverBytes = ByteBufferAllocator().buffer(capacity: 1024)
        var clientBytes = serverBytes
        serverBytes.writeBytes(0..<128)
        clientBytes.writeBytes(1..<129)

        var exchange = try Exchange()
        let serverResponse = try exchange.serverReply(initialExchangeBytes: &serverBytes)
        XCTAssertThrowsError(try exchange.clientFinish(serverResponse, initialExchangeBytes: &clientBytes)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .invalidExchangeHashSignature)
        }
    }

    func testWeValidateTheExchangeHash() throws {
        guard #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
            throw XCTSkip(Self.skipReason)
        }
        var exchange = try Exchange()
        var serverResponse = try exchange.serverReply()
        serverResponse.signature = try exchange.serverHostKey.sign(digest: SHA256.hash(data: [1, 2, 3, 4, 5]))
        XCTAssertThrowsError(try exchange.clientFinish(serverResponse)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .invalidExchangeHashSignature)
        }
    }

    func testTamperedCiphertextFailsTheSignatureCheck() throws {
        guard #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
            throw XCTSkip(Self.skipReason)
        }
        // ML-KEM's implicit rejection: a flipped bit still decapsulates, to a
        // different secret, so the exchange hash and its signature disagree.
        var exchange = try Exchange()
        var serverResponse = try exchange.serverReply()
        let firstByte = serverResponse.publicKey.getInteger(at: serverResponse.publicKey.readerIndex, as: UInt8.self)!
        serverResponse.publicKey.setInteger(firstByte ^ 0x01, at: serverResponse.publicKey.readerIndex)
        XCTAssertThrowsError(try exchange.clientFinish(serverResponse)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .invalidExchangeHashSignature)
        }
    }

    // MARK: Refusing bad input

    func testServerRefusesClientInitOfTheWrongLength() throws {
        guard #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
            throw XCTSkip(Self.skipReason)
        }
        for length in [1215, 1217, 0] {
            var exchange = try Exchange()
            exchange.clientMessage.publicKey = Self.buffer(resizing: exchange.clientMessage.publicKey, to: length)
            XCTAssertThrowsError(try exchange.serverReply(), "length \(length)") { error in
                XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
            }
        }
    }

    func testClientRefusesServerReplyOfTheWrongLength() throws {
        guard #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
            throw XCTSkip(Self.skipReason)
        }
        for length in [1119, 1121, 0] {
            var exchange = try Exchange()
            var serverResponse = try exchange.serverReply()
            serverResponse.publicKey = Self.buffer(resizing: serverResponse.publicKey, to: length)
            XCTAssertThrowsError(try exchange.clientFinish(serverResponse), "length \(length)") { error in
                XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
            }
        }
    }

    func testServerRefusesAnOutOfRangeMLKEMKey() throws {
        guard #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
            throw XCTSkip(Self.skipReason)
        }
        // The first coefficient is the low 12 bits of the first two bytes
        // (FIPS 203 ByteEncode12). 0xFFF = 4095 is above q = 3329.
        var exchange = try Exchange()
        let start = exchange.clientMessage.publicKey.readerIndex
        let second = exchange.clientMessage.publicKey.getInteger(at: start + 1, as: UInt8.self)!
        exchange.clientMessage.publicKey.setInteger(UInt8(0xFF), at: start)
        exchange.clientMessage.publicKey.setInteger(second | 0x0F, at: start + 1)
        XCTAssertThrowsError(try exchange.serverReply()) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }

    func testServerRefusesAnAllZeroX25519Key() throws {
        guard #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
            throw XCTSkip(Self.skipReason)
        }
        var exchange = try Exchange()
        exchange.clientMessage.publicKey = Self.zeroingLast32Bytes(of: exchange.clientMessage.publicKey)
        XCTAssertThrowsError(try exchange.serverReply())
    }

    func testClientRefusesAnAllZeroX25519Key() throws {
        guard #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
            throw XCTSkip(Self.skipReason)
        }
        var exchange = try Exchange()
        var serverResponse = try exchange.serverReply()
        serverResponse.publicKey = Self.zeroingLast32Bytes(of: serverResponse.publicKey)
        XCTAssertThrowsError(try exchange.clientFinish(serverResponse))
    }
}

// MARK: Helpers

extension LograkerMLKEMTests {
    /// One client and one server hybrid exchanger, plus the client's opening message.
    @available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
    fileprivate struct Exchange {
        var server: MLKEM768X25519KeyExchange
        var client: MLKEM768X25519KeyExchange
        var clientMessage: SSHMessage.KeyExchangeECDHInitMessage
        let serverHostKey = NIOSSHPrivateKey(ed25519Key: .init())
        let keySizes = AES256GCMOpenSSHTransportProtection.keySizes

        init(previousSessionIdentifier: ByteBuffer? = nil) throws {
            self.server = try MLKEM768X25519KeyExchange(
                ourRole: .server(hostKeys: [.init(ed25519Key: .init())]),
                previousSessionIdentifier: previousSessionIdentifier
            )
            self.client = try MLKEM768X25519KeyExchange(
                ourRole: .client,
                previousSessionIdentifier: previousSessionIdentifier
            )
            self.clientMessage = self.client.initiateKeyExchangeClientSide(allocator: ByteBufferAllocator())
        }

        mutating func serverReply() throws -> SSHMessage.KeyExchangeECDHReplyMessage {
            var bytes = ByteBufferAllocator().buffer(capacity: 1024)
            return try self.serverReply(initialExchangeBytes: &bytes)
        }

        mutating func serverReply(initialExchangeBytes: inout ByteBuffer) throws -> SSHMessage.KeyExchangeECDHReplyMessage {
            try self.serverResult(initialExchangeBytes: &initialExchangeBytes).1
        }

        mutating func serverResult(
            initialExchangeBytes: inout ByteBuffer
        ) throws -> (KeyExchangeResult, SSHMessage.KeyExchangeECDHReplyMessage) {
            try self.server.completeKeyExchangeServerSide(
                clientKeyExchangeMessage: self.clientMessage,
                serverHostKey: self.serverHostKey,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: self.keySizes
            )
        }

        mutating func clientFinish(_ reply: SSHMessage.KeyExchangeECDHReplyMessage) throws -> KeyExchangeResult {
            var bytes = ByteBufferAllocator().buffer(capacity: 1024)
            return try self.clientFinish(reply, initialExchangeBytes: &bytes)
        }

        mutating func clientFinish(
            _ reply: SSHMessage.KeyExchangeECDHReplyMessage,
            initialExchangeBytes: inout ByteBuffer
        ) throws -> KeyExchangeResult {
            try self.client.receiveServerKeyExchangePayload(
                serverKeyExchangeMessage: reply,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: self.keySizes
            )
        }
    }

    @available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
    fileprivate func assertAgreement(previousSessionIdentifier: ByteBuffer?, keySizes: ExpectedKeySizes) throws {
        var server = try MLKEM768X25519KeyExchange(
            ourRole: .server(hostKeys: [.init(ed25519Key: .init())]),
            previousSessionIdentifier: previousSessionIdentifier
        )
        var client = try MLKEM768X25519KeyExchange(ourRole: .client, previousSessionIdentifier: previousSessionIdentifier)
        let serverHostKey = NIOSSHPrivateKey(ed25519Key: .init())
        var initialExchangeBytes = ByteBufferAllocator().buffer(capacity: 1024)
        initialExchangeBytes.writeBytes(0..<64)
        var clientInitialExchangeBytes = initialExchangeBytes

        let clientMessage = client.initiateKeyExchangeClientSide(allocator: ByteBufferAllocator())
        let (serverKeys, serverResponse) = try server.completeKeyExchangeServerSide(
            clientKeyExchangeMessage: clientMessage,
            serverHostKey: serverHostKey,
            initialExchangeBytes: &initialExchangeBytes,
            allocator: ByteBufferAllocator(),
            expectedKeySizes: keySizes
        )
        let clientKeys = try client.receiveServerKeyExchangePayload(
            serverKeyExchangeMessage: serverResponse,
            initialExchangeBytes: &clientInitialExchangeBytes,
            allocator: ByteBufferAllocator(),
            expectedKeySizes: keySizes
        )

        XCTAssertEqual(serverKeys.sessionID, clientKeys.sessionID)
        if let previousSessionIdentifier {
            XCTAssertEqual(clientKeys.sessionID, previousSessionIdentifier)
        } else {
            XCTAssertEqual(clientKeys.sessionID.readableBytes, SHA256.Digest.byteCount)
        }
        XCTAssertEqual(serverKeys.keys.initialInboundIV, clientKeys.keys.initialOutboundIV)
        XCTAssertEqual(serverKeys.keys.initialOutboundIV, clientKeys.keys.initialInboundIV)
        XCTAssertEqual(serverKeys.keys.inboundEncryptionKey, clientKeys.keys.outboundEncryptionKey)
        XCTAssertEqual(serverKeys.keys.outboundEncryptionKey, clientKeys.keys.inboundEncryptionKey)
        XCTAssertEqual(serverKeys.keys.inboundMACKey, clientKeys.keys.outboundMACKey)
        XCTAssertEqual(serverKeys.keys.outboundMACKey, clientKeys.keys.inboundMACKey)
        XCTAssertEqual(clientKeys.keys.initialOutboundIV.count, keySizes.ivSize)
        XCTAssertEqual(clientKeys.keys.outboundEncryptionKey.bitCount, keySizes.encryptionKeySize * 8)
        // The two directions must not share keys.
        XCTAssertNotEqual(clientKeys.keys.inboundEncryptionKey, clientKeys.keys.outboundEncryptionKey)
    }

    /// A full key exchange between two state machines. With
    /// `peersOfferHybrid` false both KEXINITs leave the hybrid out, as a peer
    /// without ML-KEM would.
    fileprivate func handshake(peersOfferHybrid: Bool) throws -> (client: Substring?, server: Substring?) {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var client = SSHKeyExchangeStateMachine(
            allocator: allocator,
            loop: loop,
            role: .client(.init(userAuthDelegate: ExplodingAuthDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())),
            remoteVersion: Constants.version,
            protectionSchemes: [AES256GCMOpenSSHTransportProtection.self],
            previousSessionIdentifier: nil
        )
        var server = SSHKeyExchangeStateMachine(
            allocator: allocator,
            loop: loop,
            role: .server(hostKeys: [.init(ed25519Key: .init())]),
            remoteVersion: Constants.version,
            protectionSchemes: [AES256GCMOpenSSHTransportProtection.self],
            previousSessionIdentifier: nil
        )

        var serverMessage = server.createKeyExchangeMessage()
        var clientMessage = client.createKeyExchangeMessage()
        if !peersOfferHybrid {
            serverMessage.keyExchangeAlgorithms.removeAll { $0 == Self.hybridName }
            clientMessage.keyExchangeAlgorithms.removeAll { $0 == Self.hybridName }
        }
        server.send(keyExchange: serverMessage)
        client.send(keyExchange: clientMessage)

        XCTAssertNil(try server.handle(keyExchange: clientMessage))
        guard case .some(.keyExchangeInit(let kexInit)) = try client.handle(keyExchange: serverMessage)?.first else {
            XCTFail("the client sent no key exchange init")
            return (nil, nil)
        }
        client.send(keyExchangeInit: kexInit)

        guard case .some(.keyExchangeReply(let kexReply)) = try server.handle(keyExchangeInit: kexInit)?.first else {
            XCTFail("the server sent no key exchange reply")
            return (nil, nil)
        }
        try server.send(keyExchangeReply: kexReply)
        let serverOutbound = server.sendNewKeys()
        let negotiated = (client._testOnly_negotiatedKeyExchangeAlgorithm, server._testOnly_negotiatedKeyExchangeAlgorithm)

        guard case .some(.newKeys) = try client.handle(keyExchangeReply: kexReply).wait()?.first else {
            XCTFail("the client sent no new keys")
            return (nil, nil)
        }
        let clientInbound = try client.handleNewKeys()
        _ = client.sendNewKeys()
        let serverInbound = try server.handleNewKeys()

        // The keys each side derived work with the other side's.
        try Self.assertRoundTrip(from: clientInbound, to: serverInbound)
        try Self.assertRoundTrip(from: serverOutbound, to: clientInbound)
        return negotiated
    }

    private static func assertRoundTrip(from sender: NIOSSHTransportProtection, to receiver: NIOSSHTransportProtection) throws {
        let message = SSHMessage.channelRequest(.init(recipientChannel: 1, type: .exec("uname"), wantReply: false))
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHPacket(message: message, lengthEncrypted: sender.lengthEncrypted, blockSize: sender.cipherBlockSize)
        try sender.encryptPacket(&buffer, sequenceNumber: 0)
        try receiver.decryptFirstBlock(&buffer)
        var messageBuffer = try receiver.decryptAndVerifyRemainingPacket(&buffer, sequenceNumber: 0)
        XCTAssertEqual(try messageBuffer.readSSHMessage(), message)
    }

    private static func buffer(resizing original: ByteBuffer, to length: Int) -> ByteBuffer {
        var bytes = Array(original.readableBytesView.prefix(length))
        bytes.append(contentsOf: [UInt8](repeating: 0x42, count: max(0, length - bytes.count)))
        return ByteBuffer(bytes: bytes)
    }

    private static func zeroingLast32Bytes(of original: ByteBuffer) -> ByteBuffer {
        var bytes = Array(original.readableBytesView)
        bytes.replaceSubrange((bytes.count - 32)..., with: [UInt8](repeating: 0, count: 32))
        return ByteBuffer(bytes: bytes)
    }
}

extension SSHConnectionRole {
    fileprivate static func server(hostKeys: [NIOSSHPrivateKey]) -> SSHConnectionRole {
        .server(SSHServerConfiguration(hostKeys: hostKeys, userAuthDelegate: DenyAllServerAuthDelegate()))
    }

    fileprivate static var client: SSHConnectionRole {
        .client(SSHClientConfiguration(userAuthDelegate: ExplodingAuthDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate()))
    }
}
