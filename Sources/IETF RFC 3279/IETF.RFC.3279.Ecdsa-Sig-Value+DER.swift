public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`3279`.`Ecdsa-Sig-Value` {
    static func magnitude(_ octets: some Swift.Sequence<UInt8>) throws(ISO.`8824`.`1`.Error) -> [UInt8] {
        let significant = Array(octets.drop { $0 == 0 })
        guard !significant.isEmpty else {
            throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "An ECDSA r or s is a positive integer; got zero")
        }
        return significant
    }

    static func content(_ magnitude: [UInt8]) -> ArraySlice<UInt8> {
        guard let first = magnitude.first, first & 0x80 != 0 else { return ArraySlice(magnitude) }
        return ArraySlice([0] + magnitude)
    }
}

extension IETF.RFC.`3279`.`Ecdsa-Sig-Value`: ISO.`8825`.`1`.DER.ImplicitlyTaggable {
    public static var defaultIdentifier: ISO.`8824`.`1`.Identifier {
        .sequence
    }

    public init(derEncoded node: ISO.`8825`.`1`.Node, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        self = try ISO.`8825`.`1`.DER.sequence(node, identifier: identifier) { (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) -> Self in
            let r = try ArraySlice<UInt8>(derEncoded: &nodes)
            let s = try ArraySlice<UInt8>(derEncoded: &nodes)
            return try Self(r: r, s: s)
        }
    }

    public func serialize(into coder: inout ISO.`8825`.`1`.DER.Serializer, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        try coder.appendConstructedNode(identifier: identifier) { (coder: inout ISO.`8825`.`1`.DER.Serializer) throws(ISO.`8824`.`1`.Error) in
            try coder.serialize(Self.content(self.r))
            try coder.serialize(Self.content(self.s))
        }
    }
}
