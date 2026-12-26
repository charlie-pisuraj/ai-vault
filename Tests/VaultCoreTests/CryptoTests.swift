import CryptoKit
import XCTest
@testable import VaultCore

final class CryptoTests: XCTestCase {
    func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

    func testScryptRFC7914() {
        XCTAssertEqual(hex(Scrypt.derive(password: Data(), salt: Data(), logN: 4, r: 1, p: 1, length: 64)),
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906")
        XCTAssertEqual(hex(Scrypt.derive(password: Data("password".utf8), salt: Data("NaCl".utf8), logN: 10, r: 8, p: 16, length: 64)),
            "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640")
    }

    func testTOTPRFC6238() {
        let seed = Data("12345678901234567890".utf8)
        for (t, c) in [(59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (2000000000, "279037")] {
            XCTAssertEqual(TOTP.code(seed: seed, step: t / 30), c)
        }
        XCTAssertEqual(TOTP.base32(seed), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
    }

    func testAgeRoundTripAcrossChunkBoundaries() throws {
        for n in [0, 1, 65535, 65536, 65537, 131072, 200_000] {
            let d = Data((0..<n).map { UInt8(truncatingIfNeeded: $0 &* 31) })
            let f = try Age.encrypt(d, passphrase: "pw", logN: 4)
            XCTAssertEqual(try Age.decrypt(f, passphrase: "pw"), d, "size \(n)")
        }
    }

    func testAgeRejectsWrongPassphraseAndDamage() throws {
        let f = try Age.encrypt(Data(count: 70_000), passphrase: "pw", logN: 4)
        XCTAssertThrowsError(try Age.decrypt(f, passphrase: "other"))
        XCTAssertThrowsError(try Age.decrypt(f.dropLast(20), passphrase: "pw"))
        XCTAssertThrowsError(try Age.decrypt(f.dropLast(70_000 - 65536 + 16), passphrase: "pw"), "dropped final chunk")
        for i in stride(from: 0, to: f.count, by: 997) {
            var g = f
            g[i] ^= 1
            XCTAssertThrowsError(try Age.decrypt(g, passphrase: "pw"), "byte \(i)")
        }
        XCTAssertThrowsError(try Age.decrypt(Data("hello".utf8), passphrase: "pw"))
        XCTAssertThrowsError(try Age.decrypt(Data(), passphrase: "pw"))
    }

    /// Decrypts our file with a separate implementation built on Node's own scrypt, HKDF and ChaCha20.
    func testAgeFileOpensInIndependentImplementation() throws {
        let node = "/opt/homebrew/bin/node"
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: node))
        let script = """
        const c=require('crypto');const f=require('fs').readFileSync(0);const pass='pw-node';
        let p=0;const L=[];for(let i=0;i<4;i++){const n=f.indexOf(10,p);L.push(f.subarray(p,n).toString());p=n+1}
        const [,,salt,logn]=L[1].split(' ');const N=2**+logn;
        const open=(k,n,b)=>{const d=c.createDecipheriv('chacha20-poly1305',k,n,{authTagLength:16});d.setAuthTag(b.subarray(-16));return Buffer.concat([d.update(b.subarray(0,-16)),d.final()])};
        const kek=c.scryptSync(pass,Buffer.concat([Buffer.from('age-encryption.org/v1/scrypt'),Buffer.from(salt,'base64')]),32,{N,r:8,p:1,maxmem:2**30});
        const fk=open(kek,Buffer.alloc(12),Buffer.from(L[2],'base64'));
        const hk=(s,i)=>Buffer.from(c.hkdfSync('sha256',fk,s,i,32));
        const mac=c.createHmac('sha256',hk('','header')).update(L.slice(0,3).join('\\n')+'\\n---').digest('base64').replace(/=/g,'');
        if('--- '+mac!==L[3])throw 'mac';
        const pk=hk(f.subarray(p,p+16),'payload');p+=16;const out=[];
        for(let i=0;p<f.length;i++){const e=Math.min(p+65552,f.length);const n=Buffer.alloc(12);n.writeUInt32BE(i,7);n[11]=e===f.length?1:0;out.push(open(pk,n,f.subarray(p,e)));p=e}
        process.stdout.write(c.createHash('sha256').update(Buffer.concat(out)).digest('hex'));
        """
        let plain = Data((0..<150_000).map { UInt8(truncatingIfNeeded: $0 / 7) })
        let file = try Age.encrypt(plain, passphrase: "pw-node", logN: 12)
        var out = Data()
        let r = try Runner.run(Launch(executable: node, args: ["-e", script], cwd: "/", env: [:], stdin: file, timeout: 30),
                               secrets: []) { _, d in out += d }
        XCTAssertEqual(r.code, 0, String(decoding: out, as: UTF8.self))
        XCTAssertEqual(String(decoding: out, as: UTF8.self), hex(Data(SHA256.hash(data: plain))))
    }

    /// The real chip: wrapping to it works without a prompt, and it refuses to unwrap without one.
    func testSecureEnclaveKeyRefusesWithoutUser() throws {
        try XCTSkipUnless(SecureEnclave.isAvailable)
        let key = try EnclaveKey.generate()
        let again = try EnclaveKey.open(key.blob)
        XCTAssertEqual(key.publicKey.rawRepresentation, again.publicKey.rawRepresentation)
        let w = try wrapKey(SymmetricKey(size: .bits256), to: key.publicKey, info: Data())
        let ctx = LAContextNoUI()
        let raw = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: key.blob, authenticationContext: ctx)
        XCTAssertThrowsError(try unwrapKey(w, with: raw, info: Data()))
    }
}

import LocalAuthentication
func LAContextNoUI() -> LAContext {
    let c = LAContext()
    c.interactionNotAllowed = true
    return c
}

final class ScrubberTests: XCTestCase {
    func scrub(_ text: Data, _ secrets: [(String, String)], chunk: Int) -> String {
        let s = Scrubber(secrets.map { (name: $0.0, value: Data($0.1.utf8)) })
        var out = Data()
        var i = 0
        while i < text.count {
            out += s.feed(text.subdata(in: i..<min(i + chunk, text.count)))
            i += chunk
        }
        out += s.finish()
        return String(decoding: out, as: UTF8.self)
    }

    func testEncodingsAtEveryChunkSize() {
        let v = fakeStripe, d = Data(v.utf8)
        let hex = d.map { String(format: "%02x", $0) }.joined()
        let forms = [
            v, d.base64EncodedString(), hex, hex.uppercased(),
            d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_"),
            v.addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(.init(charactersIn: "-._~")))!,
            Data("user:\(v)".utf8).base64EncodedString(), Data("ab:\(v)@host".utf8).base64EncodedString(),
            Data("x\(v)yz".utf8).base64EncodedString(),
        ]
        for f in forms {
            for c in [1, 2, 7, 64, 10_000] {
                let out = scrub(Data("before \(f) after".utf8), [("s", v)], chunk: c)
                XCTAssertTrue(out.contains("[redacted:s]"), "\(f) chunk \(c): \(out)")
                XCTAssertTrue(out.hasPrefix("before ") && out.hasSuffix(" after"), out)
                // Nothing survives except the encoding of the neighbouring text ("user:", "ab:", "@host").
                let harmless = ["dXNlcjp", "YWI6", "QGhvc3Q=", "[redacted:s]"]
                let n = 6
                let chars = Array(f)
                for i in 0...(chars.count - n) {
                    let piece = String(chars[i..<i + n])
                    if !harmless.contains(where: { $0.contains(piece) }) { XCTAssertFalse(out.contains(piece), "\(piece) leaked in \(out)") }
                }
            }
        }
    }

    func testOnePrefixOfAnotherAndMultiline() {
        for c in 1...12 {
            XCTAssertEqual(scrub(Data("abc12345XYZ!".utf8), [("a", "abc12345"), ("b", "abc12345XYZ")], chunk: c), "[redacted:b]!")
        }
        let pem = "-----BEGIN KEY-----\nMIIfakefakefakefake1234\nQUFBQUFBQUFBQUFBQUFB\n-----END KEY-----\n"
        let out = scrub(Data("  MIIfakefakefakefake1234\r\n  QUFBQUFBQUFBQUFBQUFB\r\n".utf8), [("k", pem)], chunk: 5)
        XCTAssertFalse(out.contains("fake") || out.contains("QUFB"), out)
    }

    func testLeavesOtherTextAlone() {
        let t = "sk_test_OTHER and sk_te"
        XCTAssertEqual(scrub(Data(t.utf8), [("s", fakeStripe)], chunk: 3), t)
    }
}
