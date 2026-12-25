import Foundation

enum ServerAction: Equatable, Sendable {
    case start, stop, restart

    var title: String {
        switch self {
        case .start: "Start Server"
        case .stop: "Stop Server"
        case .restart: "Restart Server"
        }
    }

    var progress: String {
        switch self {
        case .start: "Starting Remora Host…"
        case .stop: "Stopping Remora Host…"
        case .restart: "Restarting Remora Host…"
        }
    }
}

struct CommandOutput: Sendable {
    let status: Int32
    let text: String

    static func run(_ executable: String, _ arguments: [String]) -> Self {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        let output = Pipe()
        process.standardOutput = output
        process.standardError = output
        do {
            try process.run()
        } catch {
            return Self(status: -1, text: error.localizedDescription)
        }
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return Self(
            status: process.terminationReason == .exit ? process.terminationStatus : -1,
            text: String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        )
    }
}

struct HostServices: Equatable, Sendable {
    private struct Job: Decodable {
        let label: String
        let program: String?
        let arguments: [String]

        enum CodingKeys: String, CodingKey {
            case label = "Label"
            case program = "Program"
            case arguments = "ProgramArguments"
        }

        var isRemoraHost: Bool {
            guard let executable = program ?? arguments.first,
                  URL(fileURLWithPath: executable).lastPathComponent == "remora-host",
                  arguments.dropFirst().first == "run" else { return false }
            return label.range(of: #"^[A-Za-z0-9._-]+$"#, options: .regularExpression) != nil
        }
    }

    private let plists: [String: URL]
    // A key without a live PID is still loaded and can be started or unloaded.
    private let loaded: [String: Bool]

    var isConfigured: Bool { !plists.isEmpty }
    var canStart: Bool { plists.keys.contains { loaded[$0] != true } }
    var canStop: Bool { !loaded.isEmpty }
    var canRestart: Bool { loaded.values.contains(true) }

    static func read(from directory: URL = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/LaunchAgents", isDirectory: true)) -> Self {
        let files = (try? FileManager.default.contentsOfDirectory(
            at: directory, includingPropertiesForKeys: nil, options: [.skipsHiddenFiles]
        )) ?? []
        var plists: [String: URL] = [:]
        let decoder = PropertyListDecoder()
        for file in files.sorted(by: { $0.path < $1.path }) where file.pathExtension == "plist" {
            if let data = try? Data(contentsOf: file),
               let job = try? decoder.decode(Job.self, from: data), job.isRemoraHost {
                plists[job.label] = file
            }
        }
        guard !plists.isEmpty else { return Self(plists: [:], loaded: [:]) }

        let list = CommandOutput.run("/bin/launchctl", ["list"])
        var loaded: [String: Bool] = [:]
        if list.status == 0 {
            for line in list.text.split(separator: "\n") {
                let fields = line.split(separator: "\t")
                if fields.count == 3, plists[String(fields[2])] != nil {
                    loaded[String(fields[2])] = Int(fields[0]) != nil
                }
            }
        }
        return Self(plists: plists, loaded: loaded)
    }

    func perform(_ action: ServerAction) -> [String] {
        let domain = "gui/\(getuid())"
        return plists.keys.sorted().compactMap { label in
            guard let plist = plists[label] else { return nil }
            let target = "\(domain)/\(label)"
            let isLoaded = CommandOutput.run("/bin/launchctl", ["print", target]).status == 0
            if action == .stop {
                guard isLoaded else { return nil }
                let result = CommandOutput.run("/bin/launchctl", ["bootout", target])
                return failure(label, result)
            }
            if !isLoaded {
                let result = CommandOutput.run("/bin/launchctl", ["bootstrap", domain, plist.path])
                if let error = failure(label, result) { return error }
            }
            let arguments = action == .restart && isLoaded ? ["kickstart", "-k", target] : ["kickstart", target]
            return failure(label, CommandOutput.run("/bin/launchctl", arguments))
        }
    }

    private func failure(_ label: String, _ result: CommandOutput) -> String? {
        guard result.status != 0 else { return nil }
        let detail = result.text.isEmpty ? "launchctl exited with status \(result.status)" : result.text
        return "\(label)\n\(detail)"
    }
}
