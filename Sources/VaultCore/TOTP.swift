import CryptoKit
import Foundation

/// RFC 6238, with the parameters every authenticator app supports: SHA-1, 6 digits, 30 seconds.
public enum TOTP {
    public static func step(_ date: Date) -> Int { Int(date.timeIntervalSince1970) / 30 }

    public static func code(seed: Data, step: Int) -> String {
        let msg = withUnsafeBytes(of: UInt64(step).bigEndian) { Data($0) }
        let mac = Array(HMAC<Insecure.SHA1>.authenticationCode(for: msg, using: SymmetricKey(data: seed)))
        let o = Int(mac[19] & 0xf)
        let n = (UInt32(mac[o] & 0x7f) << 24) | (UInt32(mac[o + 1]) << 16) | (UInt32(mac[o + 2]) << 8) | UInt32(mac[o + 3])
        return String(format: "%06d", n % 1_000_000)
    }

    /// Returns the matching step, allowing one step of clock drift, or nil.
    /// Steps at or before `after` are never accepted, so a code works once.
    static func match(_ code: String, seed: Data, now: Date, after: Int) -> Int? {
        let s = step(now)
        return [s, s - 1, s + 1].first { $0 > after && self.code(seed: seed, step: $0) == code }
    }

    public static func base32(_ d: Data) -> String {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var out = "", acc = 0, bits = 0
        for b in d {
            acc = (acc << 8 | Int(b)) & 0xffff
            bits += 8
            while bits >= 5 {
                bits -= 5
                out.append(alphabet[(acc >> bits) & 31])
            }
        }
        if bits > 0 { out.append(alphabet[(acc << (5 - bits)) & 31]) }
        return out
    }

    public static func uri(seed: Data) -> String {
        "otpauth://totp/AI%20Vault:remote?secret=\(base32(seed))&issuer=AI%20Vault&algorithm=SHA1&digits=6&period=30"
    }
}
