import CommonCrypto
import CryptoKit
import Foundation

/// scrypt (RFC 7914). Not provided by CryptoKit or CommonCrypto.
enum Scrypt {
    static func derive(password: Data, salt: Data, logN: Int, r: Int = 8, p: Int = 1, length: Int) -> Data {
        let blockLen = 128 * r
        var b = pbkdf2(password, salt, p * blockLen)
        let n = 1 << logN, words = 32 * r
        let v = UnsafeMutablePointer<UInt32>.allocate(capacity: n * words)
        let x = UnsafeMutablePointer<UInt32>.allocate(capacity: words)
        let y = UnsafeMutablePointer<UInt32>.allocate(capacity: words)
        defer {
            memset_s(v, n * words * 4, 0, n * words * 4)
            v.deallocate(); x.deallocate(); y.deallocate()
        }
        b.withUnsafeMutableBytes { raw in
            for i in 0..<p {
                let block = raw.baseAddress! + i * blockLen   // little-endian host, as on every Mac
                memcpy(x, block, blockLen)
                for j in 0..<n {
                    memcpy(v + j * words, x, blockLen)
                    blockMix(x, y, r)
                }
                for _ in 0..<n {
                    let j = Int(x[(2 * r - 1) * 16]) & (n - 1)
                    let vj = v + j * words
                    for k in 0..<words { x[k] ^= vj[k] }
                    blockMix(x, y, r)
                }
                memcpy(block, x, blockLen)
            }
        }
        return pbkdf2(password, b, length)
    }

    private static func pbkdf2(_ password: Data, _ salt: Data, _ length: Int) -> Data {
        var out = Data(count: length)
        let pw = [UInt8](password).map { CChar(bitPattern: $0) } + [0]
        let s = [UInt8](salt)
        let status = out.withUnsafeMutableBytes {
            CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), pw, password.count, s, s.count,
                                 CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), 1,
                                 $0.bindMemory(to: UInt8.self).baseAddress!, length)
        }
        precondition(status == kCCSuccess)
        return out
    }

    @inline(__always) private static func rotl(_ a: UInt32, _ n: UInt32) -> UInt32 { (a << n) | (a >> (32 - n)) }

    private static func blockMix(_ b: UnsafeMutablePointer<UInt32>, _ y: UnsafeMutablePointer<UInt32>, _ r: Int) {
        withUnsafeTemporaryAllocation(of: UInt32.self, capacity: 32) { tmp in
            let t = tmp.baseAddress!, z = t + 16
            memcpy(t, b + (2 * r - 1) * 16, 64)
            for i in 0..<(2 * r) {
                for k in 0..<16 { t[k] ^= b[i * 16 + k] }
                memcpy(z, t, 64)
                for _ in 0..<4 {
                    @inline(__always) func q(_ a: Int, _ b: Int, _ c: Int, _ d: Int) {
                        z[b] ^= rotl(z[a] &+ z[d], 7)
                        z[c] ^= rotl(z[b] &+ z[a], 9)
                        z[d] ^= rotl(z[c] &+ z[b], 13)
                        z[a] ^= rotl(z[d] &+ z[c], 18)
                    }
                    q(0, 4, 8, 12); q(5, 9, 13, 1); q(10, 14, 2, 6); q(15, 3, 7, 11)
                    q(0, 1, 2, 3); q(5, 6, 7, 4); q(10, 11, 8, 9); q(15, 12, 13, 14)
                }
                for k in 0..<16 { t[k] = t[k] &+ z[k] }
                memcpy(y + ((i & 1) * r + i / 2) * 16, t, 64)
            }
            memcpy(b, y, 128 * r)
        }
    }
}

/// The passphrase mode of the age v1 file format (https://age-encryption.org/v1).
public enum Age {
    static let intro = "age-encryption.org/v1"
    static let chunk = 64 * 1024

    public static func encrypt(_ plain: Data, passphrase: String, logN: Int = 18) throws -> Data {
        let fileKey = SymmetricKey(size: .bits128)
        let salt = randomBytes(16)
        let wrapped = try ChaChaPoly.seal(fileKey.bytes, using: kek(passphrase, salt, logN), nonce: zeroNonce)
        let head = "\(intro)\n-> scrypt \(b64(salt)) \(logN)\n\(b64(wrapped.ciphertext + wrapped.tag))\n---"
        let mac = Data(HMAC<SHA256>.authenticationCode(for: Data(head.utf8), using: headerKey(fileKey)))
        var out = Data("\(head) \(b64(mac))\n".utf8)
        let nonce = randomBytes(16)
        out += nonce
        let key = payloadKey(fileKey, nonce)
        let bytes = [UInt8](plain)
        var offset = 0, counter: UInt64 = 0
        repeat {
            let end = min(offset + chunk, bytes.count)
            let box = try ChaChaPoly.seal(bytes[offset..<end], using: key,
                                          nonce: streamNonce(counter, last: end == bytes.count))
            out += box.ciphertext + box.tag
            offset = end
            counter += 1
        } while offset < bytes.count
        return out
    }

    public static func decrypt(_ file: Data, passphrase: String) throws -> Data {
        let bad = VaultError("Not a passphrase-encrypted age file.")
        let bytes = [UInt8](file)
        var lines: [String] = [], pos = 0
        while lines.count < 4 {
            guard let nl = bytes[pos...].prefix(200).firstIndex(of: 10),
                  let line = String(bytes: bytes[pos..<nl], encoding: .utf8) else { throw bad }
            lines.append(line)
            pos = nl + 1
        }
        let stanza = lines[1].split(separator: " ")
        guard lines[0] == intro, stanza.count == 4, stanza[0] == "->", stanza[1] == "scrypt",
              let salt = unb64(String(stanza[2])), salt.count == 16,
              let logN = Int(stanza[3]), (1...22).contains(logN),
              let body = unb64(lines[2]), body.count == 32,
              lines[3].hasPrefix("--- "), let mac = unb64(String(lines[3].dropFirst(4))),
              bytes.count >= pos + 16 + 16 else { throw bad }
        guard let box = try? ChaChaPoly.SealedBox(nonce: zeroNonce, ciphertext: body.prefix(16), tag: body.suffix(16)),
              let fk = try? ChaChaPoly.open(box, using: kek(passphrase, salt, logN))
        else { throw VaultError("Wrong passphrase.") }
        let fileKey = SymmetricKey(data: fk)
        let head = lines[0...2].joined(separator: "\n") + "\n---"
        guard HMAC<SHA256>.isValidAuthenticationCode(mac, authenticating: Data(head.utf8), using: headerKey(fileKey))
        else { throw VaultError("The file header was altered.") }

        let key = payloadKey(fileKey, Data(bytes[pos..<pos + 16]))
        pos += 16
        var out = Data(), counter: UInt64 = 0
        while true {
            let end = min(pos + chunk + 16, bytes.count)
            let last = end == bytes.count
            guard end - pos >= 16, !(end - pos == 16 && counter > 0),
                  let box = try? ChaChaPoly.SealedBox(nonce: streamNonce(counter, last: last),
                                                      ciphertext: bytes[pos..<end - 16], tag: bytes[end - 16..<end]),
                  let part = try? ChaChaPoly.open(box, using: key)
            else { throw VaultError("The file is damaged or incomplete.") }
            out += part
            if last { return out }
            pos = end
            counter += 1
        }
    }

    /// 125 bits, in groups that are easy to read aloud.
    public static func generatePassphrase() -> String {
        let alphabet = Array("0123456789abcdefghjkmnpqrstvwxyz")
        let chars = randomBytes(25).map { alphabet[Int($0 & 31)] }
        return stride(from: 0, to: 25, by: 5).map { String(chars[$0..<$0 + 5]) }.joined(separator: "-")
    }

    private static var zeroNonce: ChaChaPoly.Nonce { try! .init(data: Data(count: 12)) }
    private static func kek(_ pass: String, _ salt: Data, _ logN: Int) -> SymmetricKey {
        SymmetricKey(data: Scrypt.derive(password: Data(pass.utf8), salt: Data("\(intro)/scrypt".utf8) + salt,
                                         logN: logN, length: 32))
    }
    private static func headerKey(_ k: SymmetricKey) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: k, info: Data("header".utf8), outputByteCount: 32)
    }
    private static func payloadKey(_ k: SymmetricKey, _ nonce: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: k, salt: nonce, info: Data("payload".utf8), outputByteCount: 32)
    }
    private static func streamNonce(_ counter: UInt64, last: Bool) throws -> ChaChaPoly.Nonce {
        var n = Data(count: 3)
        withUnsafeBytes(of: counter.bigEndian) { n += $0 }
        n.append(last ? 1 : 0)
        return try .init(data: n)
    }
    private static func b64(_ d: Data) -> String { d.base64EncodedString().replacingOccurrences(of: "=", with: "") }
    private static func unb64(_ s: String) -> Data? {
        guard !s.contains("="),
              let d = Data(base64Encoded: s + String(repeating: "=", count: (4 - s.count % 4) % 4)),
              b64(d) == s else { return nil }
        return d
    }
}
