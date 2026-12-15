public import ISO_8824

extension IETF.RFC.`3279` {
    @frozen public struct `Ecdsa-Sig-Value`: Hashable, Sendable {
        public let r: [UInt8]

        public let s: [UInt8]

        public init(r: some Swift.Sequence<UInt8>, s: some Swift.Sequence<UInt8>) throws(ISO.`8824`.Error) {
            self.r = try Self.magnitude(r)
            self.s = try Self.magnitude(s)
        }
    }
}
