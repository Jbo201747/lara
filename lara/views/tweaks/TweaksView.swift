//
//  TweaksView.swift
//  lara
//
//  Created by lunginspector on 5/3/26.
//

import SwiftUI
import UIKit

// Holds the background-time request for the UAT run. A class, so the closures below share
// one object instead of a captured var.
private final class UatBackgroundTask {
    var id: UIBackgroundTaskIdentifier = .invalid
}

struct TweaksView: View {
    @AppStorage("logsdisplaymode") private var selectedlogsdisplaymode: logsdisplaymode = .toolbar
    @ObservedObject var mgr: laramgr
    @State private var uatLive: String = ""
    @State private var uatTimer: Timer? = nil
    
    var body: some View {
        NavigationStack {
            List {
                Section(header: HeaderLabel(text: "SpringBoard", icon: "house")) {
                    NavigationLink("RemoteCall Customizer", destination: RemoteView(mgr: mgr))
                        .disabled(!mgr.rcready)
                    NavigationLink("Liquid Glass", destination: LiquidGlassView())
                        .disabled(!mgr.vfsready)
                    NavigationLink("SpringBoard Customizer", destination: SpringBoardView(mgr: mgr))
                        .disabled(!mgr.vfsready)
                }
                
                Section(header: HeaderLabel(text: "Lock Screen", icon: "lock")) {
                    NavigationLink("Passcode Theme", destination: PasscodeView(mgr: mgr))
                        .disabled(!mgr.sbxready)
                }
                
                Section(header: HeaderLabel(text: "Apps", icon: "app")) {
                    NavigationLink("Card Overwrite", destination: CardView())
                        .disabled(!mgr.vfsready)
                    NavigationLink("App Decrypt", destination: DecryptView())
                        .disabled(!mgr.sbxready)
                    NavigationLink("3 App Bypass", destination: AppsView())
                        .disabled(!mgr.sbxready)
                    NavigationLink("Unblacklist", destination: WhitelistView())
                        .disabled(!mgr.sbxready)
                    NavigationLink("JIT Enabler", destination: JitView())
                        .disabled(!mgr.sbxready)
                }
                
                Section(header: HeaderLabel(text: "User Interface", icon: "eye")) {
                    NavigationLink("dirtyZero", destination: dirtyZeroView())
                        .disabled(!mgr.vfsready)
                    NavigationLink("Show Hidden Icons", destination: ShowHiddenIconsView(mgr: mgr))
                        .disabled(!mgr.sbxready && !mgr.vfsready)
                    NavigationLink("MobileGestalt", destination: GestaltView(mgr: mgr))
                        .disabled(!mgr.sbxready)
                    NavigationLink("Font Overwrite", destination: FontPicker(mgr: mgr))
                        .disabled(!mgr.vfsready)
                    NavigationLink("SystemColor Patcher", destination: SystemColor(mgr: mgr))
                        .disabled(!mgr.sbxready || !mgr.vfsready)
                }
                
                Section(header: HeaderLabel(text: "System", icon: "gear")) {
                    NavigationLink("VarClean", destination: VarCleanView())
                        .disabled(!mgr.sbxready)
                    NavigationLink("Custom Overwrite", destination: CustomView(mgr: mgr))
                        .disabled(!mgr.vfsready)
                    Button("Code-sign test (Route 1)") {
                        let rc = route1_codesign_test()
                        globallogger.log("(route1) status \(rc): \(String(cString: route1_last_result()))")
                    }
                    .disabled(!mgr.sbxready)
                    Button("GPU/UAT probe (AGX)") {
                        // The run goes off the main thread. The screen polls uat_progress() once a
                        // second, so it shows the start line and then each thread's numbers.
                        uatLive = "starting..."
                        startUatLive()
                        UIApplication.shared.isIdleTimerDisabled = true
                        let task = UatBackgroundTask()
                        task.id = UIApplication.shared.beginBackgroundTask(withName: "lara-uat") {
                            globallogger.log("(uat) background time ran out; iOS will suspend the app")
                        }
                        globallogger.log("(uat) background time requested, remaining \(UIApplication.shared.backgroundTimeRemaining)")
                        DispatchQueue.global(qos: .userInitiated).async {
                            let rc = gpu_uat_probe(120)
                            DispatchQueue.main.async {
                                uatLive = String(cString: gpu_uat_progress())
                                globallogger.log("(gpu) status \(rc): \(String(cString: gpu_uat_last_summary()))")
                                if task.id != .invalid {
                                    UIApplication.shared.endBackgroundTask(task.id)
                                    task.id = .invalid
                                }
                                UIApplication.shared.isIdleTimerDisabled = false
                                stopUatLive()
                            }
                        }
                    }
                    if !uatLive.isEmpty {
                        Text(uatLive)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                    }
                    Button("UAT dump") {
                        DispatchQueue.global(qos: .userInitiated).async {
                            let rc = uat_dump()
                            DispatchQueue.main.async {
                                globallogger.log("(uat) dump status \(rc): \(String(cString: uat_last_result()))")
                            }
                        }
                    }
                    .disabled(!mgr.sbxready)
                    NavigationLink("OTA Updates", destination: OTAView(mgr: mgr))
                    NavigationLink("Screen Time", destination: ScreenTimeView(mgr: mgr))
                }
                
                Section(header: HeaderLabel(text: "Broken", icon: "exclamationmark.triangle.fill")) {
                    NavigationLink("DarkBoard", destination: DarkBoardView())
                        .disabled(true)
                }
                
                NavigationLink("Extra Tools", destination: ToolsView())
            }
            .disabled(!mgr.dsready)
            .navigationTitle("Tweaks")
            .toolbar {
                if selectedlogsdisplaymode == .toolbar {
                    Button(action: {
                        mgr.showLogs.toggle()
                    }) {
                        Image(systemName: "terminal")
                    }
                }
            }
        }
    }

    private func startUatLive() {
        uatTimer?.invalidate()
        uatTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { _ in
            let text = String(cString: gpu_uat_progress())
            if !text.isEmpty { uatLive = text }
        }
    }

    private func stopUatLive() {
        uatTimer?.invalidate()
        uatTimer = nil
    }
}
