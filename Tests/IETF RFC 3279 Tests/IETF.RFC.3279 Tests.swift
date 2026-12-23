import ISO_8824_1
import ISO_8825_1
import Testing

@testable import IETF_RFC_3279

enum `IETF.RFC.3279 Tests` {}

extension `IETF.RFC.3279 Tests` {
    @Suite struct `Ecdsa-Sig-Value` {}
}

func octets(_ hex: String) -> [UInt8] {
    var result: [UInt8] = []
    var index = hex.startIndex
    while index < hex.endIndex {
        let next = hex.index(index, offsetBy: 2)
        if let octet = UInt8(hex[index..<next], radix: 16) { result.append(octet) }
        index = next
    }
    return result
}

func der(_ value: IETF.RFC.`3279`.`Ecdsa-Sig-Value`) throws(ISO.`8824`.`1`.Error) -> [UInt8] {
    var serializer = ISO.`8825`.`1`.DER.Serializer()
    try serializer.serialize(value)
    return serializer.serializedBytes
}

let paddedSignature = octets(
    "3046022100a48bd16f373cca5c3f7fa9579451b53464714bff6a62c430c48f0838e1031854"
        + "022100f216abcaed4c4bd3840bf87d758b6ac3af636876f08a8c56e18ab0f6baa1072b"
)

let plainSignature = octets(
    "30440220106e1a77602c4445dfc1113e7cddbd68aad322ad2b236d446d75572ce6235190"
        + "0220114a2fd4e200b3238e908f00cfbf273f6d50b4cb7c0cf8a20395877989fd2546"
)

extension `IETF.RFC.3279 Tests`.`Ecdsa-Sig-Value` {
    @Test
    func `A P-256 signature with high-bit r and s reads as 32-octet magnitudes`() throws {
        let value = try IETF.RFC.`3279`.`Ecdsa-Sig-Value`(derEncoded: paddedSignature)
        #expect(value.r == octets("a48bd16f373cca5c3f7fa9579451b53464714bff6a62c430c48f0838e1031854"))
        #expect(value.s == octets("f216abcaed4c4bd3840bf87d758b6ac3af636876f08a8c56e18ab0f6baa1072b"))
        #expect(try der(value) == paddedSignature)
    }

    @Test
    func `A P-256 signature without padding reads and writes back`() throws {
        let value = try IETF.RFC.`3279`.`Ecdsa-Sig-Value`(derEncoded: plainSignature)
        #expect(value.r == octets("106e1a77602c4445dfc1113e7cddbd68aad322ad2b236d446d75572ce6235190"))
        #expect(value.s.count == 32)
        #expect(try der(value) == plainSignature)
    }

    @Test
    func `A short integer keeps its significant octets`() throws {
        let value = try IETF.RFC.`3279`.`Ecdsa-Sig-Value`(r: [0x00, 0x00, 0x01], s: [0x80])
        #expect(value.r == [0x01])
        #expect(value.s == [0x80])
        #expect(try der(value) == [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x80])
    }

    @Test
    func `A negative integer is refused`() {
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try IETF.RFC.`3279`.`Ecdsa-Sig-Value`(derEncoded: [0x30, 0x06, 0x02, 0x01, 0x81, 0x02, 0x01, 0x01])
        }
    }

    @Test
    func `A zero integer is refused`() {
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try IETF.RFC.`3279`.`Ecdsa-Sig-Value`(derEncoded: [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01])
        }
    }

    @Test
    func `A non-minimal integer is refused`() {
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try IETF.RFC.`3279`.`Ecdsa-Sig-Value`(derEncoded: [0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01])
        }
    }

    @Test
    func `A third integer is refused`() {
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try IETF.RFC.`3279`.`Ecdsa-Sig-Value`(
                derEncoded: [0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]
            )
        }
    }
}
