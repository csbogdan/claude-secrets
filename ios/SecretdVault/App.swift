import SwiftUI

@main
struct SecretdVaultApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate

    var body: some Scene {
        WindowGroup { RootView().environment(Vault.shared) }
    }
}

final class AppDelegate: NSObject, UIApplicationDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        // Curly quotes and long dashes would silently change a password or a .env value. SwiftUI has no
        // switch for them, so they are turned off on the native field as editing starts.
        for name in [UITextField.textDidBeginEditingNotification, UITextView.textDidBeginEditingNotification] {
            NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { note in
                if let f = note.object as? UITextField { f.smartQuotesType = .no; f.smartDashesType = .no; f.smartInsertDeleteType = .no; f.reloadInputViews() }
                if let v = note.object as? UITextView { v.smartQuotesType = .no; v.smartDashesType = .no; v.smartInsertDeleteType = .no; v.reloadInputViews() }
            }
        }
        return true
    }

    func application(_ application: UIApplication, configurationForConnecting session: UISceneSession, options: UIScene.ConnectionOptions) -> UISceneConfiguration {
        let c = UISceneConfiguration(name: nil, sessionRole: session.role)
        c.delegateClass = SceneDelegate.self
        return c
    }
}

/// Owns a window above everything else, sheets and alerts included. It is the lock screen, and it hides
/// the app from the app switcher, so it has to appear synchronously when the scene stops being active.
final class SceneDelegate: NSObject, UIWindowSceneDelegate {
    private var cover: UIWindow?
    private weak var scene: UIWindowScene?

    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options: UIScene.ConnectionOptions) {
        guard let scene = scene as? UIWindowScene else { return }
        self.scene = scene
        let w = UIWindow(windowScene: scene)
        w.windowLevel = .alert + 1
        w.rootViewController = UIHostingController(rootView: CoverView().environment(Vault.shared))
        w.accessibilityViewIsModal = true
        cover = w
        Vault.shared.coverChanged = { [weak self] in self?.update() }
        update()
    }

    func sceneWillResignActive(_ scene: UIScene) { Vault.shared.inactive = true }
    func sceneDidBecomeActive(_ scene: UIScene) { Vault.shared.becameActive() }
    func sceneDidEnterBackground(_ scene: UIScene) { Vault.shared.enteredBackground() }
    func sceneWillEnterForeground(_ scene: UIScene) { Vault.shared.enteringForeground() }

    private func update() {
        guard let cover else { return }
        let locked = Vault.shared.phase == .locked, on = locked || Vault.shared.inactive
        for w in scene?.windows ?? [] where w !== cover {
            w.accessibilityElementsHidden = locked
            if locked { w.endEditing(true) }
        }
        if on {
            cover.layer.removeAllAnimations()
            cover.alpha = 1
            cover.isHidden = false
            cover.isUserInteractionEnabled = true
        } else if !cover.isHidden {
            cover.isUserInteractionEnabled = false
            UIView.animate(withDuration: UIAccessibility.isReduceMotionEnabled ? 0 : 0.25) { cover.alpha = 0 } completion: { _ in
                if Vault.shared.phase != .locked, !Vault.shared.inactive { cover.isHidden = true }
            }
        }
    }
}

struct CoverView: View {
    @Environment(Vault.self) private var vault

    var body: some View {
        ZStack {
            Color(.systemGroupedBackground).ignoresSafeArea()
            VStack(spacing: 14) {
                Image(systemName: vault.phase == .locked ? "faceid" : "lock.fill").font(.system(size: 60, weight: .light)).foregroundStyle(.tint)
                    .accessibilityHidden(true)
                if vault.phase == .locked {
                    Text(vault.lockMessage.isEmpty ? "Vault is locked" : vault.lockMessage)
                        .font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center)
                    Button("Unlock") { Task { await vault.unlock() } }
                        .buttonStyle(.borderedProminent).controlSize(.large)
                        .disabled(vault.unlocking)
                        .accessibilityIdentifier("lock.unlock")
                }
            }
            .padding(32)
        }
    }
}

struct RootView: View {
    @Environment(Vault.self) private var vault

    var body: some View {
        @Bindable var vault = vault
        ZStack(alignment: .bottom) {
            Color(.systemGroupedBackground).ignoresSafeArea()
            if vault.phase == .setup {
                SetupView()
            } else if vault.everOpened {
                NavigationStack(path: $vault.path) {
                    VaultList().navigationDestination(for: Route.self) { route in
                        switch route {
                        case .secret(let n): DetailView(name: n)
                        case .versions(let n): VersionsView(name: n)
                        case .version(let n, let v): DetailView(name: n, version: v)
                        }
                    }
                }
                .sheet(item: $vault.sheet) { s in
                    Group {
                        switch s {
                        case .add(let type): FormView(type: type)
                        case .edit(let name): FormView(editing: name)
                        case .settings: SettingsView()
                        }
                    }
                    .modifier(AsksPassword(here: true))
                }
                .modifier(AsksPassword(here: vault.sheet == nil))
            }
            ToastView()
        }
    }
}

// MARK: - Toast

struct ToastView: View {
    @Environment(Vault.self) private var vault
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ZStack {
            if let t = vault.toast {
                HStack(spacing: 11) {
                    Image(systemName: t.symbol).font(.title3).foregroundStyle(.tint)
                    VStack(alignment: .leading) {
                        Text(t.title).font(.callout.weight(.semibold)).lineLimit(2)
                        if !t.detail.isEmpty { Text(t.detail).font(.footnote).foregroundStyle(.secondary).lineLimit(3) }
                    }
                }
                .padding(.vertical, 10).padding(.leading, 15).padding(.trailing, 20)
                .background(.regularMaterial, in: .rect(cornerRadius: 26))
                .shadow(color: .black.opacity(0.2), radius: 14, y: 6)
                .padding(.horizontal, 20).padding(.bottom, 12)
                .transition(reduceMotion ? .opacity : .move(edge: .bottom).combined(with: .opacity))
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("toast")
                .allowsHitTesting(false)
                .task(id: t.id) {
                    guard (try? await Task.sleep(for: .seconds(2.4))) != nil else { return }
                    if vault.toast?.id == t.id { vault.toast = nil }
                }
            }
        }
        .animation(.snappy(duration: 0.3), value: vault.toast)
    }
}

// MARK: - Setup, password, settings

/// Text entry for addresses, names and values: what is typed is what is stored.
extension View {
    func verbatim(_ keyboard: UIKeyboardType = .default) -> some View {
        autocorrectionDisabled().textInputAutocapitalization(.never).keyboardType(keyboard)
    }
}

struct ErrorText: View {
    let text: String
    var body: some View {
        if !text.isEmpty {
            Label(text, systemImage: "exclamationmark.triangle.fill").font(.footnote).foregroundStyle(Color.warn)
                .accessibilityIdentifier("error")
        }
    }
}

struct SetupView: View {
    @Environment(Vault.self) private var vault
    @State private var server = ""
    @State private var password = ""
    @State private var error = ""
    @State private var busy = false
    @FocusState private var focus: Int?

    var body: some View {
        NavigationStack {
            Form {
                if !vault.setupReason.isEmpty { Section { Text(vault.setupReason).foregroundStyle(.secondary) } }
                Section {
                    TextField("Server address", text: $server, prompt: Text(ServerURL.placeholder))
                        .verbatim(.URL).textContentType(.URL).submitLabel(.next).focused($focus, equals: 0)
                        .onSubmit { focus = 1 }
                        .accessibilityIdentifier("setup.server")
                } header: { Text("Server") } footer: { Text("The address of your vault server. https is assumed.") }
                Section {
                    SecureField("Vault password", text: $password, prompt: Text("Required"))
                        .verbatim(.asciiCapable).submitLabel(.go).focused($focus, equals: 1)
                        .onSubmit(connect)
                        .accessibilityIdentifier("setup.password")
                } header: { Text("Vault Password") } footer: {
                    Text("You type it once. It is kept in this iPhone’s Keychain, behind Face ID or your passcode, and is never synced.")
                }
                Section {
                    Button(action: connect) {
                        HStack { Spacer(); if busy { ProgressView() } else { Text("Connect").bold() }; Spacer() }
                    }
                    .disabled(busy || server.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || password.isEmpty)
                    .accessibilityIdentifier("setup.connect")
                } footer: { ErrorText(text: error) }
            }
            .navigationTitle("Vault")
            .scrollDismissesKeyboard(.interactively)
        }
        .onAppear { if server.isEmpty { server = vault.server?.absoluteString ?? "" } }
    }

    private func connect() {
        guard !busy else { return }
        busy = true
        error = ""
        Task {
            do { try await vault.setUp(server, password) } catch is CancellationError {} catch { self.error = error.localizedDescription }
            busy = false
        }
    }
}

struct AsksPassword: ViewModifier {
    let here: Bool
    @Environment(Vault.self) private var vault

    func body(content: Content) -> some View {
        content.sheet(isPresented: Binding(get: { here && vault.askPassword }, set: { if !$0 { vault.askPassword = false } })) { PasswordView() }
    }
}

struct PasswordView: View {
    @Environment(Vault.self) private var vault
    @State private var password = ""
    @State private var error = ""
    @State private var busy = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    SecureField("Vault password", text: $password, prompt: Text("Required")).verbatim(.asciiCapable).submitLabel(.go).onSubmit(save)
                        .accessibilityIdentifier("password.field")
                } header: {
                    Text("\(vault.server.map(ServerURL.name) ?? "The server") did not accept the saved password. It was probably changed there. Enter the current one.")
                        .textCase(nil).font(.subheadline)
                } footer: {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("The saved password is kept until the server accepts a new one.")
                        ErrorText(text: error)
                    }
                }
            }
            .navigationTitle("Vault Password").navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { vault.askPassword = false }.accessibilityIdentifier("password.cancel") }
                ToolbarItem(placement: .confirmationAction) {
                    if busy { ProgressView() } else { Button("Save", action: save).disabled(password.isEmpty).accessibilityIdentifier("password.save") }
                }
            }
            .interactiveDismissDisabled(busy)
        }
    }

    private func save() {
        guard !busy, !password.isEmpty else { return }
        busy = true
        error = ""
        Task {
            do { try await vault.replacePassword(password) } catch is CancellationError {} catch { self.error = error.localizedDescription }
            busy = false
        }
    }
}

struct SettingsView: View {
    @Environment(Vault.self) private var vault
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section("Server") {
                    NavigationLink { ServerView() } label: { Text(vault.server.map(ServerURL.name) ?? "Not set").lineLimit(2) }
                        .accessibilityIdentifier("settings.server")
                }
                Section {
                    Toggle("Require Face ID", isOn: Binding(get: { vault.faceID }, set: vault.setFaceID)).accessibilityIdentifier("settings.faceid")
                } footer: {
                    Text(vault.faceID && !vault.isProtected
                        ? "This iPhone has no passcode, so the vault opens without asking. Set one to protect it."
                        : vault.faceID ? "Face ID or your passcode opens the vault. It locks after a minute in the background."
                        : "The vault opens without asking. Anyone holding this iPhone unlocked can read it.")
                }
                Section { LabeledContent("Version", value: "\(info("CFBundleShortVersionString")) (\(info("CFBundleVersion")))") }
            }
            .navigationTitle("Settings").navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() }.accessibilityIdentifier("settings.done") } }
        }
    }

    private func info(_ key: String) -> String { Bundle.main.object(forInfoDictionaryKey: key) as? String ?? "" }
}

struct ServerView: View {
    @Environment(Vault.self) private var vault
    @Environment(\.dismiss) private var dismiss
    @State private var address = ""
    @State private var password = ""
    @State private var error = ""
    @State private var busy = false
    @State private var confirm: URL?

    var body: some View {
        Form {
            Section {
                TextField("Server address", text: $address, prompt: Text(ServerURL.placeholder)).verbatim(.URL).textContentType(.URL)
                    .accessibilityIdentifier("server.address")
            } header: { Text("Address") } footer: { Text("The current server stays in use until the new one has accepted the password.") }
            Section {
                SecureField("Vault password", text: $password, prompt: Text("Same as now")).verbatim(.asciiCapable)
                    .accessibilityIdentifier("server.password")
            } header: { Text("Password There") } footer: { ErrorText(text: error) }
        }
        .navigationTitle("Server").navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                if busy { ProgressView() } else {
                    Button("Save", action: check).disabled(address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty).accessibilityIdentifier("server.save")
                }
            }
        }
        .alert("Send the vault password to \(confirm.map(ServerURL.name) ?? "")?", isPresented: Binding(get: { confirm != nil }, set: { if !$0 { confirm = nil } }), presenting: confirm) { url in
            Button("Cancel", role: .cancel) {}.accessibilityIdentifier("server.confirm.cancel")
            Button("Send") { change(url) }.accessibilityIdentifier("server.confirm.send")
        } message: { url in
            Text("\(url.absoluteString) is a different server. The password has to be sent there to check it.")
        }
        .onAppear { if address.isEmpty { address = vault.server?.absoluteString ?? "" } }
        .interactiveDismissDisabled(busy)
    }

    /// Looks at the address without any credential first.
    private func check() {
        guard !busy else { return }
        error = ""
        let url: URL
        do { url = try ServerURL.parse(address) } catch { self.error = error.localizedDescription; return }
        if url == vault.server { dismiss(); return }
        busy = true
        Task {
            do { try await API.probe(url); confirm = url } catch is CancellationError {} catch { self.error = error.localizedDescription }
            busy = false
        }
    }

    private func change(_ url: URL) {
        guard !busy else { return }
        busy = true
        Task {
            do {
                try await vault.changeServer(url, password)
                vault.sheet = nil
                vault.say("Server changed", ServerURL.name(url))
            } catch APIError.unauthorized {
                error = "\(ServerURL.name(url)) did not accept the password. \(vault.server.map(ServerURL.name) ?? "The current server") stays in use."
            } catch { self.error = error.localizedDescription }
            busy = false
        }
    }
}

// MARK: - Shared bits

extension Color {
    init(light: UInt32, dark: UInt32) {
        func c(_ v: UInt32) -> UIColor { UIColor(red: CGFloat(v >> 16 & 255) / 255, green: CGFloat(v >> 8 & 255) / 255, blue: CGFloat(v & 255) / 255, alpha: 1) }
        self.init(uiColor: UIColor { $0.userInterfaceStyle == .dark ? c(dark) : c(light) })
    }

    static let warn = Color(light: 0xa84300, dark: 0xffa14f)
    static let danger = Color(light: 0xd0021b, dark: 0xff6961)
    static let swipeBlue = Color(light: 0x0062cc, dark: 0x0062cc)
    static let swipeRed = Color(light: 0xd0021b, dark: 0xd0021b)
}

struct Tile: View {
    let kind: Kind
    var size: CGFloat = 31

    var body: some View {
        Image(systemName: kind.symbol)
            .font(.system(size: size * 0.5, weight: .medium)).foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(Color(light: kind.color, dark: kind.color), in: .rect(cornerRadius: size * 0.26))
            .accessibilityHidden(true)
    }
}

extension View {
    /// Asks before deleting. Production is named, because there is no undo.
    func deleteAlert(_ target: Binding<Meta?>, then: @escaping () -> Void = {}) -> some View {
        alert("Delete “\(target.wrappedValue?.name ?? "")”?", isPresented: Binding(get: { target.wrappedValue != nil }, set: { if !$0 { target.wrappedValue = nil } }), presenting: target.wrappedValue) { m in
            Button("Cancel", role: .cancel) {}.accessibilityIdentifier("delete.cancel")
            Button("Delete", role: .destructive) { then(); Task { await Vault.shared.delete(m.name) } }.accessibilityIdentifier("delete.confirm")
        } message: { m in
            Text((m.production ? "This is a production secret. " : "") + "It will be removed from your server and from every client.")
        }
    }
}
