import Foundation
import LocalAuthentication
import Observation
import Security
import UIKit
import UniformTypeIdentifiers

// MARK: - HTTP

enum APIError: LocalizedError, Equatable {
    case unreachable(String), unauthorized, vaultLocked, http(Int, String), appLocked

    var errorDescription: String? {
        switch self {
        case .unreachable(let why): return why
        case .unauthorized: return "Wrong password. The server did not accept it."
        case .vaultLocked: return "The vault is locked on the server. Unlock it there, then try again."
        case .http(_, let message): return message
        case .appLocked: return "The app is locked."
        }
    }
}

enum API {
    private final class NoRedirects: NSObject, URLSessionTaskDelegate {
        // A redirect could carry the password to another host, so none is ever followed.
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
            completionHandler(nil)
        }
    }

    private static let session: URLSession = {
        let c = URLSessionConfiguration.ephemeral
        c.urlCache = nil
        c.requestCachePolicy = .reloadIgnoringLocalCacheData
        c.httpCookieStorage = nil
        c.httpShouldSetCookies = false
        c.httpCookieAcceptPolicy = .never
        c.urlCredentialStorage = nil
        c.timeoutIntervalForRequest = 10
        c.timeoutIntervalForResource = 20
        c.waitsForConnectivity = false
        return URLSession(configuration: c, delegate: NoRedirects(), delegateQueue: nil)
    }()

    /// Printable ASCII only: anything else does not survive an HTTP header unchanged.
    static func usable(_ password: String) -> Bool {
        !password.isEmpty && password.utf8.allSatisfy { (0x20...0x7e).contains($0) } && password.first != " " && password.last != " "
    }

    static func send(_ server: URL, _ password: String?, _ method: String, _ path: String,
                     _ query: [(String, String)] = [], body: String? = nil) async throws -> Data {
        var r = URLRequest(url: ServerURL.endpoint(server, path, query))
        r.httpMethod = method
        r.setValue("iphone", forHTTPHeaderField: "x-secretd-caller")
        r.setValue("application/json", forHTTPHeaderField: "Accept")
        if let password { r.setValue("Bearer " + password, forHTTPHeaderField: "Authorization") }
        if let body {
            r.httpBody = Data(body.utf8)
            r.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        let data: Data, response: URLResponse
        do { (data, response) = try await session.data(for: r) } catch let e as URLError {
            switch e.code {
            case .cancelled: throw CancellationError()
            case .notConnectedToInternet: throw APIError.unreachable("This iPhone is offline.")
            case .cannotFindHost, .dnsLookupFailed: throw APIError.unreachable("No server has that name. Check the address and that Tailscale is on.")
            case .cannotConnectToHost: throw APIError.unreachable("Nothing answers at the server’s address. Check that Tailscale is on and the server is running.")
            case .timedOut: throw APIError.unreachable("The server did not answer in time. Check that Tailscale is on.")
            case .networkConnectionLost: throw APIError.unreachable("The server closed the connection without an answer.")
            case .cannotParseResponse, .badServerResponse: throw APIError.http(0, "What answers at that address is not a vault server.")
            case .secureConnectionFailed, .serverCertificateUntrusted, .serverCertificateHasBadDate, .serverCertificateHasUnknownRoot, .serverCertificateNotYetValid:
                throw APIError.unreachable("No secure connection to the server. Check the address and that Tailscale is on.")
            default: throw APIError.unreachable("Can’t reach the server. Check that Tailscale is on.")
            }
        }
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        switch status {
        case 200..<300: return data
        case 300..<400: throw APIError.http(status, "The server tried to redirect the app. Nothing was sent there.")
        case 401: throw APIError.unauthorized
        case 423: throw APIError.vaultLocked
        case 502, 503, 504: throw APIError.unreachable("The server answers, but the vault service behind it does not.")
        default:
            struct Body: Decodable { let error: String }
            throw APIError.http(status, (try? JSONDecoder().decode(Body.self, from: data))?.error ?? "The server answered with an error (\(status)).")
        }
    }

    /// Asks the address, without any credential, whether a vault answers there.
    static func probe(_ server: URL) async throws {
        let data: Data
        do { data = try await send(server, nil, "GET", "/api/health") } catch APIError.http {
            throw Problem(text: "\(ServerURL.name(server)) answers, but it is not a vault server.")
        }
        guard let h = try? JSONDecoder().decode(Health.self, from: data), h.ok else {
            throw Problem(text: "\(ServerURL.name(server)) answers, but it is not a vault server.")
        }
        if h.locked { throw APIError.vaultLocked }
    }

    static func list(_ server: URL, _ password: String) async throws -> [Meta] {
        try JSONDecoder().decode(MetaList.self, from: await send(server, password, "GET", "/api/secrets")).items
    }
}

// MARK: - Keychain

enum Keychain {
    enum Outcome { case ok(String), cancelled, missing, failed(OSStatus) }

    private static let base: [CFString: Any] = [
        kSecClass: kSecClassGenericPassword, kSecAttrService: "org.cimpeanu.secrets.vault", kSecAttrSynchronizable: false,
    ]

    static var hasPasscode: Bool {
        var e: NSError?
        return LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: &e) || e?.code != LAError.passcodeNotSet.rawValue
    }

    static func isProtected(_ account: String) -> Bool { account.hasPrefix("face-") }

    /// Adds a new item and returns its account name. The caller switches to it before removing the
    /// old one, so there is no moment without a stored password.
    static func add(_ password: String, protected: Bool) throws -> String {
        let guarded = protected && hasPasscode
        let account = (guarded ? "face-" : "plain-") + UUID().uuidString
        var q = base
        q[kSecAttrAccount] = account
        q[kSecValueData] = Data(password.utf8)
        if guarded {
            guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .userPresence, nil) else {
                throw Problem(text: "The Keychain refused Face ID protection.")
            }
            q[kSecAttrAccessControl] = acl
        } else {
            q[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }
        let status = SecItemAdd(q as CFDictionary, nil)
        guard status == errSecSuccess else { throw Problem(text: "The password could not be stored in the Keychain (\(status)).") }
        return account
    }

    static func remove(_ account: String) {
        SecItemDelete(base.merging([kSecAttrAccount: account]) { $1 } as CFDictionary)
    }

    /// Items an earlier install of the app left behind.
    static func removeAll() { SecItemDelete(base as CFDictionary) }

    /// Blocks while Face ID is on screen, so call it off the main thread for protected items.
    static func load(_ account: String) -> Outcome {
        let context = LAContext()
        context.localizedReason = "Open your vault"
        var out: CFTypeRef?
        let q = base.merging([kSecAttrAccount: account, kSecReturnData: true, kSecUseAuthenticationContext: context]) { $1 }
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        switch status {
        case errSecSuccess:
            guard let d = out as? Data, let s = String(data: d, encoding: .utf8) else { return .failed(errSecDecode) }
            return .ok(s)
        case errSecUserCanceled: return .cancelled
        case errSecItemNotFound: return .missing
        default: return .failed(status)
        }
    }
}

// MARK: - Metadata cache

/// The list without any value: complete file protection, never in a backup.
enum Cache {
    private static let dir = URL.applicationSupportDirectory.appending(path: "Vault", directoryHint: .isDirectory)
    private static let file = dir.appending(path: "list.json")

    static func load() -> [Meta] {
        (try? JSONDecoder().decode([Meta].self, from: Data(contentsOf: file))) ?? []
    }

    static func save(_ items: [Meta]) {
        guard let data = try? JSONEncoder().encode(items) else { return }
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.protectionKey: FileProtectionType.complete])
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            var d = dir
            try d.setResourceValues(values)
            try data.write(to: file, options: [.atomic, .completeFileProtection])
        } catch { clear() }
    }

    static func clear() { try? FileManager.default.removeItem(at: file) }
}

// MARK: - App state

enum Route: Hashable { case secret(String), versions(String), version(String, Int) }

enum Sheet: Identifiable, Hashable {
    case add(String), edit(String), settings
    var id: Self { self }
}

enum Filter: Hashable { case all, codes, type(String) }

struct Toast: Equatable { let id = UUID(); let title: String, detail: String, symbol: String }

struct Code: Equatable {
    let text: String
    let deadline: Date
    var spaced: String { let h = text.count / 2; return text.prefix(h) + " " + text.dropFirst(h) }
    func left(_ now: Date) -> Int { max(0, Int(deadline.timeIntervalSince(now).rounded(.up))) }
}

@MainActor @Observable
final class Vault {
    static let shared = Vault()

    enum Phase { case setup, locked, open }
    enum Trouble: Equatable { case unreachable(String), vaultLocked, rejected, failed(String) }

    private(set) var phase = Phase.setup { didSet { coverChanged?() } }
    /// The app is not in front: the cover hides it from the app switcher.
    var inactive = false { didSet { coverChanged?() } }
    @ObservationIgnored var coverChanged: (() -> Void)?

    private(set) var items: [Meta] = []
    private(set) var schema: [String: [FieldSpec]] = [:]
    private(set) var trouble: Trouble?
    private(set) var loading = false
    /// Goes up whenever values have to leave memory. Screens watch it and drop what they hold.
    private(set) var generation = 0
    /// Goes up after a write, so an open detail screen reads again.
    private(set) var changes = 0
    private(set) var setupReason = ""
    private(set) var lockMessage = ""
    private(set) var unlocking = false
    var everOpened = false

    var askPassword = false
    var toast: Toast?
    var path: [Route] = []
    var sheet: Sheet?
    var query = ""
    var filter = Filter.all
    var showHidden = false

    /// One-time codes for the list. nil value: this login has none.
    private(set) var codes: [String: Code?] = [:]

    private(set) var server: URL?
    private(set) var faceID: Bool
    private var account: String?
    @ObservationIgnored private var password: String?
    @ObservationIgnored private var leftAt: ContinuousClock.Instant?
    @ObservationIgnored private var promptWhenActive = false

    var isProtected: Bool { account.map(Keychain.isProtected) ?? false }

    private init() {
        let d = UserDefaults.standard
        server = d.string(forKey: "server").flatMap { try? ServerURL.parse($0) }
        faceID = d.object(forKey: "faceID") as? Bool ?? true
        account = d.string(forKey: "account")
        guard let account, server != nil else { return }
        phase = .locked
        if Keychain.isProtected(account) { promptWhenActive = true } else { finishUnlock(Keychain.load(account)) }
    }

    // MARK: Lock and unlock

    func becameActive() {
        inactive = false
        if phase == .locked, promptWhenActive { promptWhenActive = false; Task { await unlock() } }
    }

    func enteredBackground() { leftAt = .now }

    func enteringForeground() {
        let away = leftAt.map { ContinuousClock.now - $0 } ?? .zero
        leftAt = nil
        if away >= .seconds(60) { lock() }
        if phase == .locked { promptWhenActive = true } else if phase == .open { Task { await refresh() } }
    }

    func lock() {
        guard phase == .open else { return }
        generation += 1
        codes = [:]
        askPassword = false
        // With Face ID off there is nothing to ask for, so only the values go.
        if isProtected { password = nil; lockMessage = ""; phase = .locked; promptWhenActive = true }
    }

    func unlock() async {
        guard phase == .locked, !unlocking, let account else { return }
        unlocking = true
        lockMessage = ""
        let outcome = await Task.detached { Keychain.load(account) }.value
        unlocking = false
        finishUnlock(outcome)
    }

    private func finishUnlock(_ outcome: Keychain.Outcome) {
        switch outcome {
        case .ok(let p):
            password = p
            promptWhenActive = false
            if items.isEmpty { items = Cache.load() }
            everOpened = true
            phase = .open
            // The password was stored without Face ID because the phone had no passcode then.
            if faceID, !isProtected, Keychain.hasPasscode { try? store(p) }
            Task { await refresh() }
        case .cancelled: break
        case .missing:
            setupReason = "The vault password is no longer stored on this iPhone. Enter it once more."
            everOpened = false
            phase = .setup
        case .failed(let status): lockMessage = "The Keychain did not release the password (\(status))."
        }
    }

    /// Writes the new item first and drops the old one only after switching to it.
    private func store(_ p: String) throws {
        let old = account
        let new = try Keychain.add(p, protected: faceID)
        account = new
        UserDefaults.standard.set(new, forKey: "account")
        if let old { Keychain.remove(old) }
    }

    func setFaceID(_ on: Bool) {
        guard let password, on != faceID else { return }
        faceID = on
        do {
            try store(password)
            UserDefaults.standard.set(on, forKey: "faceID")
        } catch {
            faceID = !on
            say("Not changed", error.localizedDescription, "exclamationmark.triangle")
        }
    }

    // MARK: Server and password

    /// First launch. Nothing is stored until the server has accepted the password.
    func setUp(_ address: String, _ typed: String) async throws {
        let url = try ServerURL.parse(address)
        try checkTyped(typed)
        try await API.probe(url)
        let list = try await API.list(url, typed)
        if account == nil { Keychain.removeAll() }
        try store(typed)
        adopt(url, list)
        password = typed
        setupReason = ""
        everOpened = true
        phase = .open
        Task { await loadSchema() }
    }

    /// The server rejected the stored password. It stays stored until a new one has been accepted.
    func replacePassword(_ typed: String) async throws {
        guard let server else { return }
        try checkTyped(typed)
        _ = try await API.list(server, typed)
        try store(typed)
        if phase == .open { password = typed }
        trouble = nil
        askPassword = false
        await refresh()
    }

    /// Verifies the new server before the working one is replaced. The caller has already asked the owner
    /// to confirm sending the password to this host. `typed` empty means the stored password.
    func changeServer(_ url: URL, _ typed: String) async throws {
        guard phase == .open, let current = password else { throw APIError.appLocked }
        let p = typed.isEmpty ? current : typed
        if !typed.isEmpty { try checkTyped(typed) }
        let gen = generation
        let list = try await API.list(url, p)
        guard phase == .open, gen == generation else { throw APIError.appLocked }
        if p != current { try store(p); password = p }
        Cache.clear()
        path = []
        query = ""
        filter = .all
        schema = [:]
        codes = [:]
        generation += 1
        adopt(url, list)
        await loadSchema()
    }

    private func adopt(_ url: URL, _ list: [Meta]) {
        server = url
        UserDefaults.standard.set(url.absoluteString, forKey: "server")
        trouble = nil
        setItems(list)
    }

    private func checkTyped(_ p: String) throws {
        if p.isEmpty { throw Problem(text: "Enter the vault password.") }
        if !API.usable(p) { throw Problem(text: "Wrong password. It starts or ends with a space, or has a character that cannot be sent to the server.") }
    }

    // MARK: Requests

    private func call(_ method: String, _ path: String, _ query: [(String, String)] = [], body: String? = nil) async throws -> Data {
        guard phase == .open, let password, let server else { throw APIError.appLocked }
        let gen = generation
        do {
            let data = try await API.send(server, password, method, path, query, body: body)
            // An answer that arrives after a lock is dropped. Writes are reported either way: they happened.
            if method == "GET", gen != generation { throw CancellationError() }
            trouble = nil
            return data
        } catch let e as APIError {
            guard gen == generation else { throw e }
            switch e {
            case .unreachable(let why): trouble = .unreachable(why)
            case .vaultLocked: trouble = .vaultLocked
            case .unauthorized:
                if trouble != .rejected { askPassword = true }
                trouble = .rejected
            default: break
            }
            throw e
        }
    }

    private func decode<T: Decodable>(_ type: T.Type, _ data: Data) throws -> T {
        guard let v = try? JSONDecoder().decode(T.self, from: data) else { throw Problem(text: "The server sent an answer this app does not understand.") }
        return v
    }

    private func setItems(_ list: [Meta]) {
        items = list.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        Cache.save(items)
    }

    func refresh() async {
        loading = true
        defer { loading = false }
        var seen = -1
        do {
            // A list read before a write must not bring back what the write changed.
            while seen != changes {
                seen = changes
                let list = try decode(MetaList.self, try await call("GET", "/api/secrets")).items
                if seen == changes { setItems(list) }
            }
        } catch is CancellationError {} catch APIError.appLocked {} catch {
            // An answer that is no list at all, such as a web page, is trouble too.
            if trouble == nil { trouble = .failed(error.localizedDescription) }
        }
        if schema.isEmpty, trouble == nil { await loadSchema() }
    }

    func loadSchema() async {
        if let data = try? await call("GET", "/api/schema"), let s = try? decode(Schema.self, data) { schema = s.types }
    }

    /// Form fields of a type. Throws rather than offering a form that would be missing fields.
    func fields(_ type: String) async throws -> [FieldSpec] {
        if schema.isEmpty { schema = try decode(Schema.self, try await call("GET", "/api/schema")).types }
        return schema[type] ?? []
    }

    func read(_ name: String, version: Int? = nil) async throws -> Record {
        let data = try await call("GET", "/api/secret", [("name", name)] + (version.map { [("version", String($0))] } ?? []))
        guard let r = try? Record(data: data) else { throw Problem(text: "The server sent an answer this app does not understand.") }
        // The server also finds entries by alias. Never show or edit a different one.
        guard r.meta.name == name else { throw Vault.wrongEntry }
        return r
    }

    private static let wrongEntry = Problem(text: "The server answered about a different entry. Nothing was changed.")
    private static let gone = Problem(text: "It is no longer on the server.")

    /// The entry as the server has it now, by its exact name. Writes match aliases as well, and PUT echoes
    /// the name it was given, so this check before every write is what keeps it off another entry.
    func current(_ name: String) async throws -> Meta {
        let list = try decode(MetaList.self, try await call("GET", "/api/secrets")).items
        guard let m = list.first(where: { $0.name == name }) else { throw Vault.gone }
        return m
    }

    func versions(_ name: String) async throws -> [VersionInfo] {
        try decode(VersionList.self, try await call("GET", "/api/versions", [("name", name)])).items
    }

    func code(_ name: String) async throws -> Code {
        struct Body: Decodable { let code: String; let expires_in: Double }
        let b = try decode(Body.self, try await call("GET", "/api/totp", [("name", name)]))
        return Code(text: b.code, deadline: .now + b.expires_in)
    }

    /// Every write decodes its answer: a web page with status 200 is not a saved entry.
    private func write(_ method: String, _ path: String, _ name: String, _ query: [(String, String)] = [], body: String? = nil) async throws -> Written {
        let data = try await call(method, path, query, body: body)
        guard let w = try? JSONDecoder().decode(Written.self, from: data) else {
            throw Problem(text: "The server sent an answer this app does not understand, so it is not known whether this was saved.")
        }
        changed()
        guard w.name == name else { throw Problem(text: "The server changed “\(w.name)” instead of “\(name)”. Check both entries.") }
        return w
    }

    func create(_ name: String, _ body: String) async throws {
        _ = try await write("POST", "/api/secret", name, body: body)
    }

    func put(_ name: String, _ value: Payload) async throws -> Int {
        let w = try await write("PUT", "/api/secret", name, [("name", name)], body: jsonObject([("value", value.json)]))
        return w.version ?? 0
    }

    func patch(_ name: String, _ body: String) async throws {
        _ = try await write("PATCH", "/api/secret", name, [("name", name)], body: body)
    }

    func rollback(_ name: String, _ version: Int) async throws {
        _ = try await current(name)
        _ = try await write("POST", "/api/rollback", name, body: jsonObject([("name", JSON.string(name).encoded), ("version", String(version))]))
    }

    private func changed() {
        changes += 1
        Task { await refresh() }
    }

    // MARK: Actions with a toast

    func say(_ title: String, _ detail: String = "", _ symbol: String = "checkmark") {
        toast = Toast(title: title, detail: detail, symbol: symbol)
        AccessibilityNotification.Announcement(detail.isEmpty ? title : "\(title). \(detail)").post()
    }

    private func failed(_ title: String, _ error: Error) {
        guard !(error is CancellationError) else { return }
        UINotificationFeedbackGenerator().notificationOccurred(.error)
        say(title, error.localizedDescription, "exclamationmark.triangle")
    }

    func copy(_ label: String, _ text: String) {
        guard !text.isEmpty else { return say("Nothing to copy", "\(label) is empty", "exclamationmark.triangle") }
        UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: text]],
                                      options: [.localOnly: true, .expirationDate: Date.now.addingTimeInterval(60)])
        UINotificationFeedbackGenerator().notificationOccurred(.success)
        say("\(label) copied", "Clipboard clears in 60s")
    }

    /// What a row's Copy action takes. The value is read, copied and dropped.
    func copyPrimary(_ m: Meta) async {
        do {
            let r = try await read(m.name)
            if m.type == "env_bundle" {
                let n = r.payload.pairs.count
                return copy(".env file (\(n) \(n == 1 ? "key" : "keys"))", r.payload.envText)
            }
            if let k = m.kind.primary.first(where: { !(r.payload[$0]?.text ?? "").isEmpty }) { return copy(fieldLabel(m.type, k), r.payload[k]!.text) }
            if m.type == "login", r.payload["totp"] != nil { return await copyCode(m.name) }
            guard let first = r.payload.pairs.first(where: { !$0.value.text.isEmpty }) else { return copy(m.kind.primaryLabel, "") }
            copy(fieldLabel(m.type, first.key), first.value.text)
        } catch { failed("Not copied", error) }
    }

    func copyUserName(_ m: Meta) async {
        do { copy("User Name", try await read(m.name).payload["username"]?.text ?? "") } catch { failed("Not copied", error) }
    }

    func copyCode(_ name: String) async {
        do { copy("One-Time Code", try await code(name).text) } catch { failed("Not copied", error) }
    }

    func toggleHidden(_ name: String) async {
        do {
            // Tags are replaced as a whole, so start from what the server has now, not from the cache.
            let m = try await current(name)
            let tags = m.hidden ? m.tags.filter { $0 != "hidden" } : m.tags + ["hidden"]
            try await patch(name, jsonObject([("tags", JSON.array(tags.map(JSON.string)).encoded)]))
            say(m.hidden ? "Back in the list" : "Hidden", m.hidden || showHidden ? "" : "Show Hidden in the menu brings it back", m.hidden ? "eye" : "eye.slash")
        } catch { failed("Not changed", error) }
    }

    func delete(_ name: String) async {
        do {
            // Already gone is what was asked for. Sending DELETE anyway could match an alias of another entry.
            var left = true
            do { _ = try await current(name) } catch let p as Problem where p == Vault.gone { left = false }
            if left { _ = try await write("DELETE", "/api/secret", name, [("name", name)]) } else { changed() }
            items.removeAll { $0.name == name }
            if path.contains(where: { r in
                switch r { case .secret(let n), .versions(let n), .version(let n, _): return n == name }
            }) { path = [] }
            say("Deleted", name, "trash")
        } catch { failed("Not deleted", error) }
    }

    // MARK: The list

    var pool: [Meta] {
        items.filter { m in
            guard showHidden || !m.hidden else { return false }
            switch filter {
            case .all: return true
            case .type(let t): return m.type == t
            case .codes: return codes[m.name].flatMap { $0 } != nil
            }
        }
    }

    /// Logins that may have a code: the server's list does not say, so each is asked once.
    private var codeCandidates: [String] { items.filter { $0.type == "login" && (showHidden || !$0.hidden) }.map(\.name) }
    var codesKnown: Bool { codeCandidates.allSatisfy { codes[$0] != nil } }

    /// Keeps the codes of the One-Time Codes list current until cancelled.
    func runCodes() async {
        defer { codes = codes.filter { $0.value == nil } }
        while !Task.isCancelled {
            let due = codeCandidates.filter { n in
                guard let known = codes[n] else { return true }
                return known.map { $0.deadline <= .now } ?? false
            }
            await withTaskGroup(of: (String, Result<Code, Error>).self) { group in
                for n in due {
                    group.addTask { do { return (n, .success(try await self.code(n))) } catch { return (n, .failure(error)) } }
                }
                for await (n, r) in group {
                    switch r {
                    case .success(let c): codes[n] = .some(c)
                    case .failure(APIError.http(400, _)): codes[n] = .some(nil)
                    case .failure: break
                    }
                }
            }
            try? await Task.sleep(for: .seconds(due.allSatisfy { codes[$0] != nil } ? 1 : 5))
        }
    }
}
