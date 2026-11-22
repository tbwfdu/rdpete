import Foundation
import os

/// Logging to the unified log, a rotating file, and (optionally) stderr.
public enum Log {
    public enum Level: Int, Comparable {
        case debug = 0, info, warning, error
        public static func < (a: Level, b: Level) -> Bool { a.rawValue < b.rawValue }
        var tag: String { ["DEBUG", "INFO", "WARN", "ERROR"][rawValue] }
    }

    private static let logger = Logger(subsystem: "com.rdpete.server", category: "rdp")
    private static let lock = NSLock()
    private static var fileHandle: FileHandle?
    private static let formatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"
        return f
    }()

    nonisolated(unsafe) public static var minimumLevel: Level = .info
    nonisolated(unsafe) public static var echoToStderr = false
    /// Recent lines for the in-app log viewer.
    nonisolated(unsafe) public private(set) static var recent: [String] = []

    public static var logFileURL: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/RDPete/rdpete.log")
    }

    public static func configureFile(_ url: URL? = nil) {
        let url = url ?? logFileURL
        lock.lock(); defer { lock.unlock() }
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        if let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
           let size = attrs[.size] as? Int, size > 10 * 1024 * 1024 {
            let old = url.deletingPathExtension().appendingPathExtension("1.log")
            try? FileManager.default.removeItem(at: old)
            try? FileManager.default.moveItem(at: url, to: old)
        }
        if !FileManager.default.fileExists(atPath: url.path) {
            FileManager.default.createFile(atPath: url.path, contents: nil)
        }
        fileHandle = try? FileHandle(forWritingTo: url)
        fileHandle?.seekToEndOfFile()
    }

    public static func debug(_ msg: @autoclosure () -> String) { write(.debug, msg) }
    public static func info(_ msg: @autoclosure () -> String) { write(.info, msg) }
    public static func warning(_ msg: @autoclosure () -> String) { write(.warning, msg) }
    public static func error(_ msg: @autoclosure () -> String) { write(.error, msg) }

    private static func write(_ level: Level, _ msg: () -> String) {
        guard level >= minimumLevel else { return }
        let text = msg()
        switch level {
        case .debug: logger.debug("\(text, privacy: .public)")
        case .info: logger.info("\(text, privacy: .public)")
        case .warning: logger.warning("\(text, privacy: .public)")
        case .error: logger.error("\(text, privacy: .public)")
        }
        lock.lock()
        let line = "\(formatter.string(from: Date())) [\(level.tag)] \(text)"
        recent.append(line)
        if recent.count > 500 { recent.removeFirst(recent.count - 500) }
        if let fh = fileHandle { fh.write(Data((line + "\n").utf8)) }
        if echoToStderr { FileHandle.standardError.write(Data((line + "\n").utf8)) }
        lock.unlock()
    }
}
