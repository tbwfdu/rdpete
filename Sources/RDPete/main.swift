import Foundation
import AppKit
import RDPServer

// Entry point: GUI menu-bar app by default, headless server with --headless,
// and one-shot utility commands (see --help).

let cli = CommandLineOptions.parse(CommandLine.arguments)

if cli.showHelp {
    print(CommandLineOptions.help)
    exit(0)
}

if let code = cli.runUtility() {
    exit(code)
}

if cli.headless {
    HeadlessRunner(options: cli).run()
} else {
    let app = NSApplication.shared
    let delegate = AppDelegate(options: cli)
    app.delegate = delegate
    app.setActivationPolicy(.accessory)
    app.run()
}
