import Foundation

public struct RunResult: Equatable {
    public var exitCode: Int32
    public var stdout: String
    public var stderr: String
    public var timedOut: Bool
    public var truncated: Bool
}

struct Launch {
    var executable: String
    var args: [String]
    var cwd: String
    var env: [String: String]
    var stdin: Data?
    var inheritStdin = false
    var timeout: TimeInterval?
}

enum Runner {
    /// A fixed, small environment: nothing the caller set can change how the command behaves.
    static func baseEnvironment() -> [String: String] {
        let mine = ProcessInfo.processInfo.environment
        var env = ["PATH": CommandPolicy.searchPath.joined(separator: ":"), "HOME": NSHomeDirectory(),
                   "USER": NSUserName(), "LOGNAME": NSUserName(), "TMPDIR": NSTemporaryDirectory()]
        for k in ["LANG", "LC_ALL", "TERM"] { env[k] = mine[k] }
        return env
    }

    /// Runs the command directly (no shell) and passes scrubbed output to `sink`.
    static func run(_ l: Launch, secrets: [(name: String, value: Data)],
                    sink: @escaping (_ isError: Bool, Data) -> Void) throws -> (code: Int32, timedOut: Bool) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: l.executable)
        p.arguments = l.args
        p.currentDirectoryURL = URL(fileURLWithPath: l.cwd)
        p.environment = l.env
        let outPipe = Pipe(), errPipe = Pipe(), inPipe = Pipe()
        p.standardOutput = outPipe
        p.standardError = errPipe
        if l.stdin != nil { p.standardInput = inPipe } else if !l.inheritStdin { p.standardInput = FileHandle.nullDevice }

        let exited = DispatchSemaphore(value: 0)
        p.terminationHandler = { _ in exited.signal() }
        try p.run()

        if let data = l.stdin {
            let h = inPipe.fileHandleForWriting
            _ = fcntl(h.fileDescriptor, F_SETNOSIGPIPE, 1)
            DispatchQueue.global().async {
                try? h.write(contentsOf: data)
                try? h.close()
            }
        }

        let readers = DispatchGroup()
        let lock = NSLock()
        var stopped = false
        for (pipe, isError) in [(outPipe, false), (errPipe, true)] {
            let scrubber = Scrubber(secrets)
            readers.enter()
            Thread.detachNewThread {
                func emit(_ d: Data) {
                    lock.lock()
                    if !stopped, !d.isEmpty { sink(isError, d) }
                    lock.unlock()
                }
                let fd = pipe.fileHandleForReading.fileDescriptor
                var buf = [UInt8](repeating: 0, count: 65536)
                while true {
                    let n = read(fd, &buf, buf.count)
                    if n > 0 { emit(scrubber.feed(Data(buf[0..<n]))) } else if n == 0 || errno != EINTR { break }
                }
                emit(scrubber.finish())
                readers.leave()
            }
        }

        var timedOut = false
        if let t = l.timeout {
            if exited.wait(timeout: .now() + t) == .timedOut {
                timedOut = true
                p.terminate()
                if exited.wait(timeout: .now() + 3) == .timedOut {
                    kill(p.processIdentifier, SIGKILL)
                    exited.wait()
                }
            }
        } else { exited.wait() }
        // A background grandchild may keep the pipes open; do not wait for it indefinitely.
        _ = readers.wait(timeout: .now() + 2)
        lock.lock()
        stopped = true
        lock.unlock()
        return (p.terminationReason == .uncaughtSignal ? 128 + p.terminationStatus : p.terminationStatus, timedOut)
    }
}
