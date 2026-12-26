import Foundation

/// Replaces secret values, and common encodings of them, in a byte stream.
/// Best effort: a program can always transform a value in a way this does not recognise.
public final class Scrubber {
    private let patterns: [(bytes: [UInt8], label: [UInt8])]
    private let first: [Bool]
    private var pending: [UInt8] = []

    public init(_ secrets: [(name: String, value: Data)]) {
        var seen = Set<[UInt8]>()
        var all: [([UInt8], [UInt8])] = []
        for s in secrets {
            for v in Self.variants([UInt8](s.value)) where seen.insert(v).inserted {
                all.append((v, Array("[redacted:\(s.name)]".utf8)))
            }
        }
        patterns = all.sorted { $0.0.count > $1.0.count }.map { (bytes: $0.0, label: $0.1) }
        var f = [Bool](repeating: false, count: 256)
        for p in patterns { f[Int(p.bytes[0])] = true }
        first = f
    }

    static func variants(_ raw: [UInt8]) -> [[UInt8]] {
        guard !raw.isEmpty else { return [] }
        var bases = [raw]
        if let s = String(bytes: raw, encoding: .utf8) {
            let trimmed = s.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty { bases.append(Array(trimmed.utf8)) }
            // Multi-line values such as PEM keys are often printed with other line endings or indentation.
            for line in s.split(whereSeparator: \.isNewline) {
                let l = line.trimmingCharacters(in: .whitespaces)
                if l.utf8.count >= 12, !l.hasPrefix("-----") { bases.append(Array(l.utf8)) }
            }
        }
        var out = bases
        for b in bases where b.count >= 6 {
            let d = Data(b)
            let hex = b.map { String(format: "%02x", $0) }.joined()
            out.append(Array(hex.utf8))
            out.append(Array(hex.uppercased().utf8))
            // Base64 of the value at each of the three alignments it can have inside a longer
            // string (for example "user:secret" in a Basic auth header), minus the edge characters
            // that depend on neighbouring bytes.
            for offset in 0..<3 {
                let enc = Array((Data(count: offset) + d).base64EncodedString().utf8)
                let start = offset == 0 ? 0 : offset + 1
                let end = (offset + b.count) * 8 / 6
                guard end - start >= 6 else { continue }
                let core = Array(enc[start..<end])
                out.append(core)
                out.append(core.map { $0 == 43 ? 45 : $0 == 47 ? 95 : $0 })   // URL-safe alphabet
            }
            if let s = String(bytes: b, encoding: .utf8) {
                let unreserved = CharacterSet(charactersIn:
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
                if let u = s.addingPercentEncoding(withAllowedCharacters: unreserved) {
                    out.append(Array(u.utf8))
                    out.append(Array(u.replacingOccurrences(of: "%20", with: "+").utf8))
                }
                for opts in [JSONSerialization.WritingOptions.fragmentsAllowed, [.fragmentsAllowed, .withoutEscapingSlashes]] {
                    if let j = try? JSONSerialization.data(withJSONObject: s, options: opts) {
                        out.append(Array(j.dropFirst().dropLast()))
                    }
                }
            }
        }
        return out
    }

    public func feed(_ data: Data) -> Data { process([UInt8](data), final: false) }
    public func finish() -> Data { process([], final: true) }

    /// Emits everything that cannot be the start of a secret and holds back the rest.
    private func process(_ new: [UInt8], final: Bool) -> Data {
        let buf = pending + new
        pending = []
        var out: [UInt8] = []
        out.reserveCapacity(buf.count)
        var i = 0
        scan: while i < buf.count {
            if first[Int(buf[i])] {
                let left = buf.count - i
                for p in patterns {
                    if p.bytes.count > left {
                        if !final, buf[i...].elementsEqual(p.bytes[..<left]) {
                            pending = Array(buf[i...])
                            break scan
                        }
                    } else if buf[i..<i + p.bytes.count].elementsEqual(p.bytes) {
                        out += p.label
                        i += p.bytes.count
                        continue scan
                    }
                }
            }
            out.append(buf[i])
            i += 1
        }
        return Data(out)
    }
}
