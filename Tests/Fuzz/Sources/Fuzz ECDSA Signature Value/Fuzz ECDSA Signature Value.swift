import IETF_RFC_3279
import ISO_8824_1
import ISO_8825_1

/// Reads an ECDSA-Sig-Value. What was read is written back byte for byte, so no signature has a second encoding.
@c(LLVMFuzzerTestOneInput)
public func fuzz(_ data: UnsafePointer<UInt8>?, _ size: Int) -> CInt {
    // SAFETY: libFuzzer gives `size` bytes at `data`, alive for this call.
    let bytes = unsafe [UInt8](UnsafeBufferPointer(start: data, count: size))

    let value: IETF.RFC.`3279`.`Ecdsa-Sig-Value`
    do throws(ISO.`8824`.`1`.Error) {
        value = try IETF.RFC.`3279`.`Ecdsa-Sig-Value`(derEncoded: bytes)
    } catch {
        return 0
    }

    var serializer = ISO.`8825`.`1`.DER.Serializer()
    do throws(ISO.`8824`.`1`.Error) {
        try serializer.serialize(value)
    } catch {
        preconditionFailure("a value that was read is not written: \(error)")
    }
    precondition(serializer.serializedBytes == bytes, "bytes that were read are not the DER of what they say")
    return 0
}
