import SwiftUI
import AppKit
import UserNotifications

@MainActor
final class MonitorAppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, UNUserNotificationCenterDelegate {
    private var statusItem: NSStatusItem?
    private var panelWindow: NSWindow?
    private let vm = MonitorViewModel()

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        NSApp.applicationIconImage = AppIconLoader.image
        configureNotificationCenter()
        setupStatusBarItem()
        setupPanelWindow()

        vm.onStatusBarUpdate = { [weak self] health, countryCode, alertText in
            self?.updateStatusItemAppearance(health: health, countryCode: countryCode, alertText: alertText)
        }

        vm.onSystemAlerts = { [weak self] alerts in
            self?.deliverImmediateAlerts(alerts)
        }

        if !CommandLine.arguments.contains("--background") {
            showPanelWindow()
        }
        vm.startSentinel()
        vm.refreshAll(reason: "启动初检")
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showPanelWindow()
        return true
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    // MARK: - macOS 系统横幅通知与即时提示音（不抢占当前输入窗口焦点）

    private func configureNotificationCenter() {
        guard Bundle.main.bundleIdentifier != nil else { return }
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    private func deliverImmediateAlerts(_ alerts: [SystemAlertEvent]) {
        guard !alerts.isEmpty else { return }

        let hasCritical = alerts.contains { $0.severity == .critical }
        let soundName = NSSound.Name(hasCritical ? "Basso" : "Glass")
        NSSound(named: soundName)?.play()

        guard Bundle.main.bundleIdentifier != nil else { return }
        let center = UNUserNotificationCenter.current()
        for alert in alerts {
            let content = UNMutableNotificationContent()
            content.title = alert.title
            content.body = alert.body
            content.sound = (alert.severity == .critical) ? .defaultCritical : .default
            content.interruptionLevel = (alert.severity == .critical) ? .timeSensitive : .active

            let req = UNNotificationRequest(
                identifier: "cli-monitor.\(alert.key).\(Int(Date().timeIntervalSince1970))",
                content: content,
                trigger: nil
            )
            center.add(req)
        }
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .list, .sound])
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        Task { @MainActor in
            self.showPanelWindow()
        }
        completionHandler()
    }

    // MARK: - 顶部菜单栏图标与醒目红/黄字告警指示

    private func setupStatusBarItem() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = item.button {
            button.target = self
            button.action = #selector(handleStatusBarClick(_:))
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
            button.imagePosition = .imageLeading
        }
        statusItem = item
        updateStatusItemAppearance(health: .checking, countryCode: "", alertText: nil)
    }

    private func updateStatusItemAppearance(health: OverallHealth, countryCode: String, alertText: String?) {
        guard let button = statusItem?.button else { return }
        button.image = MenuBarIconRenderer.makeStatusImage(health: health)
        button.toolTip = vm.tr(
            "CCMonitor (Left-click: Dashboard, Right-click: Quick Menu)",
            "CCMonitor（左键打开面板，右键快捷操作）"
        )
        panelWindow?.title = "CCMonitor"

        if health == .cliBlocked {
            button.imagePosition = .imageLeading
            button.attributedTitle = NSAttributedString(
                string: vm.tr(" CLI Blocked", " 断网保护"),
                attributes: [
                    .font: NSFont.systemFont(ofSize: 12, weight: .semibold),
                    .foregroundColor: NSColor.systemOrange,
                ]
            )
        } else if let alertText, !alertText.isEmpty {
            button.imagePosition = .imageLeading
            let textColor: NSColor = (health == .danger) ? .systemRed : .systemOrange
            button.attributedTitle = NSAttributedString(
                string: " \(alertText)",
                attributes: [
                    .font: NSFont.systemFont(ofSize: 12, weight: .bold),
                    .foregroundColor: textColor,
                ]
            )
        } else {
            button.title = ""
            button.attributedTitle = NSAttributedString(string: "")
            button.imagePosition = .imageOnly
        }
    }

    @objc private func handleStatusBarClick(_ sender: NSStatusBarButton) {
        let event = NSApp.currentEvent
        if event?.type == .rightMouseUp || (event?.modifierFlags.contains(.control) == true) {
            presentContextMenu()
            return
        }
        togglePanelWindow()
    }

    private func presentContextMenu() {
        guard let item = statusItem else { return }
        let menu = NSMenu()

        let openItem = NSMenuItem(
            title: vm.tr("Open Dashboard", "打开面板"),
            action: #selector(menuOpenPanel),
            keyEquivalent: ""
        )
        openItem.target = self
        menu.addItem(openItem)

        let refreshItem = NSMenuItem(
            title: vm.tr("Re-check", "重新检测"),
            action: #selector(menuRefreshAll),
            keyEquivalent: "r"
        )
        refreshItem.target = self
        menu.addItem(refreshItem)

        let sentinelLabel = vm.tr("Sentinel", "实时哨兵")
        let sentinelBadge = vm.sentinelEnabled ? vm.tr("On", "开启") : vm.tr("Off", "关闭")
        let sentinelItem = NSMenuItem(
            title: "\(sentinelLabel) \(sentinelBadge)",
            action: #selector(menuToggleSentinel),
            keyEquivalent: ""
        )
        sentinelItem.attributedTitle = MenuBarIconRenderer.makeSentinelMenuAttributedTitle(
            label: sentinelLabel,
            badgeText: sentinelBadge,
            isOn: vm.sentinelEnabled
        )
        sentinelItem.target = self
        menu.addItem(sentinelItem)

        let blocked = vm.netblock.applied || vm.netblock.blockedInFile
        let netTitle = blocked
            ? vm.tr("Restore Terminal Claude CLI Network", "恢复终端 Claude CLI 联网")
            : vm.tr("Cut Terminal Claude CLI Network", "切断终端 Claude CLI 联网")
        let netItem = NSMenuItem(title: netTitle, action: #selector(menuToggleNetblock), keyEquivalent: "")
        netItem.target = self
        menu.addItem(netItem)

        menu.addItem(.separator())

        let langTitle = (vm.language == .en)
            ? "English → 切换简体中文"
            : "简体中文 → Switch to English"
        let langItem = NSMenuItem(title: langTitle, action: #selector(menuToggleLanguage), keyEquivalent: "")
        langItem.target = self
        menu.addItem(langItem)

        menu.addItem(.separator())

        let quitItem = NSMenuItem(
            title: vm.tr("Quit CCMonitor", "退出 CCMonitor"),
            action: #selector(menuQuitApp),
            keyEquivalent: "q"
        )
        quitItem.target = self
        menu.addItem(quitItem)

        item.menu = menu
        item.button?.performClick(nil)
        item.menu = nil
    }

    @objc private func menuOpenPanel() { showPanelWindow() }
    @objc private func menuRefreshAll() { showPanelWindow(); vm.refreshAll(reason: "菜单栏刷新") }
    @objc private func menuToggleSentinel() { vm.sentinelEnabled.toggle() }
    @objc private func menuToggleNetblock() { vm.toggleNetblock() }
    @objc private func menuToggleLanguage() { vm.language = (vm.language == .en) ? .zh : .en }
    @objc private func menuQuitApp() { NSApp.terminate(nil) }

    // MARK: - 独立透底液态玻璃软件面板窗口

    private func setupPanelWindow() {
        let contentView = MonitorPanelView(vm: vm)
        let hostingView = NSHostingView(rootView: contentView)

        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1040, height: 810),
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        window.title = "CCMonitor"
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.isOpaque = false
        window.backgroundColor = .clear
        window.hasShadow = true
        window.isMovableByWindowBackground = false
        window.minSize = NSSize(width: 960, height: 680)
        window.contentView = hostingView
        window.delegate = self
        window.isReleasedWhenClosed = false
        window.center()

        panelWindow = window
    }

    func togglePanelWindow() {
        guard let win = panelWindow else {
            setupPanelWindow()
            showPanelWindow()
            return
        }
        if win.isVisible && win.isKeyWindow && NSApp.isActive {
            win.orderOut(nil)
        } else {
            showPanelWindow()
        }
    }

    func showPanelWindow() {
        if panelWindow == nil {
            setupPanelWindow()
        }
        guard let win = panelWindow else { return }
        NSApp.activate(ignoringOtherApps: true)
        win.makeKeyAndOrderFront(nil)
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        sender.orderOut(nil)
        return false
    }
}

@main
struct ClaudeCodeMonitorMain {
    @MainActor private static var retainedDelegate: MonitorAppDelegate?

    static func main() {
        MainActor.assumeIsolated {
            let app = NSApplication.shared
            let delegate = MonitorAppDelegate()
            retainedDelegate = delegate
            app.delegate = delegate
            app.run()
        }
    }
}
