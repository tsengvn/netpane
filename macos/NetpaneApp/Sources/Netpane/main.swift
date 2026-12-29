import AppKit
import Foundation
import NetpaneCore
import SwiftUI

// Explicit `main.swift` (NO `@main` on `App` struct) per Amy P0-4:
// Parses headless `watchdog --journal <path> [--mock-state-file <path>]` and
// `--ui-verify-screenshots <out_dir>` BEFORE initializing SwiftUI GUI lifecycle!
let args = CommandLine.arguments

if args.count >= 2 && args[1] == "watchdog" {
    var journalPath: String?
    var mockStateFile: String?
    var i = 2
    while i < args.count {
        if args[i] == "--journal", i + 1 < args.count {
            journalPath = args[i + 1]
            i += 2
        } else if args[i] == "--mock-state-file", i + 1 < args.count {
            mockStateFile = args[i + 1]
            i += 2
        } else {
            i += 1
        }
    }
    guard let jPath = journalPath, !jPath.isEmpty else {
        fputs("netpane watchdog: missing --journal <path>\n", stderr)
        exit(2)
    }
    let code = NetpaneEngineClient.runWatchdog(journalPath: jPath, mockStateFile: mockStateFile)
    exit(code)
}

#if DEBUG || NETPANE_UI_VERIFY
if let idx = args.firstIndex(of: "--ui-verify-screenshots"), idx + 1 < args.count {
    let outDir = args[idx + 1]
    MainActor.assumeIsolated {
        let code = UIVerifyRenderer.run(outputDir: outDir)
        exit(code)
    }
} else {
    NetpaneApp.main()
}
#else
NetpaneApp.main()
#endif
