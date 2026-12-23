#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import IETF_RFC_3279
    import ISO_8824_1
    import ISO_8825_1
    import Testing

    extension Allocations {
        static let signature: [UInt8] = [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x80]
        static let node: ISO.`8825`.`1`.Node = {
            do throws(ISO.`8824`.`1`.Error) {
                return try ISO.`8825`.`1`.DER.parse(Self.signature)
            } catch {
                preconditionFailure("the signature is valid DER")
            }
        }()
        static let r: [UInt8] = [0x01]
        static let s: [UInt8] = [0x80]
        static let value: IETF.RFC.`3279`.`Ecdsa-Sig-Value` = {
            do throws(ISO.`8824`.`1`.Error) {
                return try IETF.RFC.`3279`.`Ecdsa-Sig-Value`(r: Self.r, s: Self.s)
            } catch {
                preconditionFailure("the integers are positive")
            }
        }()

        @Test
        func `Ecdsa-Sig-Value.init(r:s:) copies two magnitudes of two allocations each`() {
            Self.record("IETF.RFC.`3279`.`Ecdsa-Sig-Value`.init(r:s:)", expected: 4) {
                do throws(ISO.`8824`.`1`.Error) {
                    Benchmark.consume(try IETF.RFC.`3279`.`Ecdsa-Sig-Value`(r: Self.r, s: Self.s))
                } catch {}
            }
        }

        @Test
        func `Ecdsa-Sig-Value.init(derEncoded:withIdentifier:) reads two integers`() {
            Self.record("IETF.RFC.`3279`.`Ecdsa-Sig-Value`.init(derEncoded:withIdentifier:)", expected: 2) {
                do throws(ISO.`8824`.`1`.Error) {
                    Benchmark.consume(
                        try IETF.RFC.`3279`.`Ecdsa-Sig-Value`(derEncoded: Self.node, withIdentifier: .sequence)
                    )
                } catch {}
            }
        }

        @Test
        func `Ecdsa-Sig-Value.serialize(into:withIdentifier:) writes one sequence`() {
            Self.record("IETF.RFC.`3279`.`Ecdsa-Sig-Value`.serialize(into:withIdentifier:)", expected: 3) {
                var serializer = ISO.`8825`.`1`.DER.Serializer()
                do throws(ISO.`8824`.`1`.Error) {
                    try Self.value.serialize(into: &serializer, withIdentifier: .sequence)
                } catch {}
                Benchmark.consume(serializer.serializedBytes.count)
            }
        }
    }
#endif
