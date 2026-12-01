import Network
import XCTest

/// Drives the app against a throwaway server (env SERVER, password in env PW) and checks every write
/// through the API, not on the screen. SHOTS names a folder on the Mac for screenshots.
final class FlowTests: XCTestCase {
    let app = XCUIApplication(bundleIdentifier: "org.cimpeanu.secrets")
    let env = ProcessInfo.processInfo.environment
    var server: String { env["SERVER"] ?? "http://127.0.0.1:7799" }
    var password: String { env["PW"] ?? "" }

    override func setUp() { continueAfterFailure = false }

    // MARK: Helpers

    func shot(_ name: String) {
        guard let dir = env["SHOTS"] else { return }
        try? XCUIScreen.main.screenshot().pngRepresentation.write(to: URL(fileURLWithPath: dir).appendingPathComponent(name + ".png"))
    }

    subscript(_ id: String) -> XCUIElement { app.descendants(matching: .any).matching(identifier: id).firstMatch }

    @discardableResult func wait(_ id: String, _ t: TimeInterval = 12, line: UInt = #line) -> XCUIElement {
        let e = self[id]
        XCTAssertTrue(e.waitForExistence(timeout: t), "no \(id)", line: line)
        return e
    }

    func tap(_ id: String, line: UInt = #line) { wait(id, line: line).tap() }

    func type(_ id: String, _ text: String, clear: Bool = false, line: UInt = #line) {
        let e = wait(id, line: line)
        if !e.isHittable { app.swipeUp() }
        e.tap()
        if clear, let old = e.value as? String, !old.isEmpty {
            e.coordinate(withNormalizedOffset: CGVector(dx: 0.98, dy: 0.9)).tap()
            e.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: old.count + 1))
        }
        e.typeText(text)
    }

    func toast(_ text: String, line: UInt = #line) {
        let e = app.descendants(matching: .any).matching(NSPredicate(format: "identifier == 'toast' AND label CONTAINS %@", text)).firstMatch
        XCTAssertTrue(e.waitForExistence(timeout: 12), "no toast \(text)", line: line)
    }

    func gone(_ id: String, line: UInt = #line) {
        XCTAssertTrue(self[id].waitForNonExistence(timeout: 12), "\(id) is still there", line: line)
    }

    func search(_ text: String) {
        let f = app.searchFields.firstMatch
        XCTAssertTrue(f.waitForExistence(timeout: 12))
        f.tap()
        if let old = f.value as? String, !old.isEmpty, old != "Search" { f.buttons.firstMatch.tap(); f.tap() }
        f.typeText(text)
    }

    func open(_ name: String, line: UInt = #line) {
        search(name)
        tap("row.\(name)", line: line)
        wait("detail.edit", line: line)
    }

    func api(_ method: String, _ path: String, _ query: [String: String] = [:], _ body: Any? = nil) -> [String: Any] {
        var c = URLComponents(string: server + path)!
        if !query.isEmpty { c.queryItems = query.map { URLQueryItem(name: $0.key, value: $0.value) } }
        var r = URLRequest(url: c.url!)
        r.httpMethod = method
        r.setValue("Bearer " + password, forHTTPHeaderField: "Authorization")
        if let body { r.httpBody = try! JSONSerialization.data(withJSONObject: body) }
        var out: [String: Any] = [:]
        let done = expectation(description: "api")
        URLSession.shared.dataTask(with: r) { d, _, _ in
            out = d.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? [:]
            done.fulfill()
        }.resume()
        wait(for: [done], timeout: 15)
        return out
    }

    func value(_ name: String) -> [String: Any] { api("GET", "/api/secret", ["name": name])["value"] as? [String: Any] ?? [:] }
    func version(_ name: String) -> Int { api("GET", "/api/secret", ["name": name])["current_version"] as? Int ?? -1 }
    func make(_ name: String, _ type: String, _ value: [String: Any], tags: [String] = []) {
        _ = api("DELETE", "/api/secret", ["name": name])
        _ = api("POST", "/api/secret", [:], ["name": name, "type": type, "value": value, "tags": tags, "env": "test", "description": "made by the UI test"])
    }

    // MARK: First launch

    func test01Setup() {
        app.launch()
        let field = wait("setup.server")
        XCTAssertTrue(["", "https://host.example:port"].contains(field.value as? String ?? ""), "the field has to be empty")
        XCTAssertEqual(field.placeholderValue, "https://host.example:port")
        XCTAssertFalse(wait("setup.connect").isEnabled)
        shot("01-setup")
        type("setup.server", "http://192.0.2.1:9")
        type("setup.password", "wrong")
        tap("setup.connect")
        XCTAssertTrue(wait("error").label.contains("https"))
        type("setup.server", "127.0.0.1:1", clear: true)
        tap("setup.connect")
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label CONTAINS 'Nothing answers'")).firstMatch.waitForExistence(timeout: 15))
        type("setup.server", server + "/ ", clear: true)
        tap("setup.connect")
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label CONTAINS 'Wrong password'")).firstMatch.waitForExistence(timeout: 15))
        shot("02-setup-wrong")
        wait("setup.password").tap()
        wait("setup.password").typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: 8) + password)
        tap("setup.connect")
        wait("list.add", 20)
        XCTAssertTrue(app.staticTexts["Vault"].exists)
        sleep(2)
        shot("03-list")
        XCTAssertFalse(app.buttons["Save Password"].exists || XCUIApplication(bundleIdentifier: "com.apple.springboard").buttons["Save Password"].exists)
    }

    func test02OpensWithoutAsking() {
        for _ in 0..<3 {
            app.launch()
            wait("list.add")
            XCTAssertFalse(self["setup.password"].exists)
        }
    }

    // MARK: List

    func test03Search() {
        app.launch()
        search("login-totp")
        wait("row.edge/login-totp")
        shot("04-search")
        search("quokka")
        wait("row.edge/quokka-visible")
        XCTAssertFalse(self["row.edge/hidden-one"].exists)
        search("zzzznothing")
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label CONTAINS 'No Results'")).firstMatch.waitForExistence(timeout: 5))
        shot("05-no-results")
    }

    func test04Hidden() {
        app.launch()
        tap("list.menu")
        shot("06-menu")
        tap("menu.hidden")
        toast("Hidden entries shown")
        search("quokka")
        wait("row.edge/hidden-one")
        shot("07-hidden-shown")
        app.terminate()
        app.launch()
        search("quokka")
        wait("row.edge/quokka-visible")
        XCTAssertFalse(self["row.edge/hidden-one"].exists, "Show Hidden has to reset at launch")
    }

    func test05FilterAndCodes() {
        app.launch()
        tap("list.menu")
        tap("filter.login")
        wait("filter.clear")
        shot("08-filter")
        tap("filter.clear")
        tap("list.menu")
        tap("filter.codes")
        wait("row.edge/login-totp", 20)
        wait("row.edge/login-totp-only")
        sleep(1)
        shot("09-codes")
    }

    func test06RowActions() {
        make("uitest/row", "api_key", ["value": "row value"], tags: ["a"])
        app.launch()
        search("uitest/row")
        let row = wait("row.uitest/row")
        row.swipeRight()
        if self["row.copy"].exists { tap("row.copy") }
        toast("Value copied")
        shot("10-swipe-copy")
        row.swipeLeft()
        tap("row.delete")
        wait("delete.cancel")
        shot("11-delete-alert")
        tap("delete.cancel")
        XCTAssertEqual(version("uitest/row"), 1)
        wait("row.uitest/row").press(forDuration: 1.2)
        wait("ctx.copy")
        shot("12-context")
        tap("ctx.hide")
        toast("Hidden")
        XCTAssertEqual(api("GET", "/api/secret", ["name": "uitest/row"])["tags"] as? [String], ["a", "hidden"])
        gone("row.uitest/row")
        _ = api("DELETE", "/api/secret", ["name": "uitest/row"])
    }

    // MARK: Detail

    func test07Detail() {
        app.launch()
        open("edge/login-totp")
        wait("field.password")
        wait("detail.code")
        let code = api("GET", "/api/totp", ["name": "edge/login-totp"])["code"] as? String ?? "?"
        XCTAssertTrue(wait("detail.code").label.contains(code.map(String.init).joined(separator: " ")), wait("detail.code").label)
        XCTAssertFalse(app.staticTexts["FAKE-login-pw"].exists)
        XCTAssertFalse(app.debugDescription.contains("FAKE-login-pw"), "masked value is in the accessibility tree")
        shot("13-detail")
        tap("field.password")
        toast("Password copied")
        XCTAssertTrue(app.debugDescription.contains("FAKE-login-pw"))
        shot("14-revealed")
        app.swipeUp()
        shot("15-detail-bottom")
    }

    func test08Decoys() {
        app.launch()
        for (name, want) in [("edge/case-pair", "FAKE-lower"), ("edge/Case-Pair", "FAKE-upper"), ("edge//double", "FAKE-double-slash"), ("edge/trailing/", "FAKE-trailing-slash"),
                             ("edge/dot/../dots", "FAKE-dotdot"), ("edge/v1", "FAKE-prefix-v1"), ("edge/alias-plus", "FAKE-alias-plus")] {
            open(name)
            tap("field.value.eye")
            XCTAssertTrue(app.staticTexts[want].exists || app.debugDescription.contains(want), name)
            app.navigationBars.buttons.firstMatch.tap()
            wait("list.add")
        }
    }

    func test09VersionsAndRestore() {
        make("uitest/versions", "api_key", ["value": "one"])
        _ = api("PUT", "/api/secret", ["name": "uitest/versions"], ["value": ["value": "two"]])
        app.launch()
        open("uitest/versions")
        app.swipeUp()
        tap("detail.versions")
        wait("version.2")
        shot("16-versions")
        tap("version.1")
        tap("field.value.eye")
        XCTAssertTrue(app.debugDescription.contains("one"))
        app.swipeUp()
        tap("version.restore")
        tap("version.restore.confirm")
        toast("Restored")
        XCTAssertEqual(value("uitest/versions")["value"] as? String, "one")
        XCTAssertEqual(version("uitest/versions"), 3)
        _ = api("DELETE", "/api/secret", ["name": "uitest/versions"])
    }

    func test10Stale() {
        app.launch()
        open("edge/oauth-expired")
        wait("detail.stale")
        shot("17-stale")
    }

    func test11EnvBundle() {
        app.launch()
        open("edge/env-40")
        tap("detail.copyenv")
        toast(".env file (40 keys) copied")
        shot("18-env")
    }

    // MARK: Add and edit

    func test12AddTwiceTappedOnce() {
        _ = api("DELETE", "/api/secret", ["name": "uitest/added"])
        app.launch()
        tap("list.add")
        shot("19-add-menu")
        tap("add.api_key")
        wait("form.name")
        XCTAssertFalse(wait("form.save").isEnabled)
        type("form.name", "uitest/added")
        let typed = "it's \"quoted\" -- x...  y"
        type("form.value", typed)
        shot("20-form")
        app.swipeUp()
        type("form.env", "prod")
        type("form.tags", "One, two")
        wait("form.save").doubleTap()
        gone("form.save")
        let all = (api("GET", "/api/secrets")["items"] as? [[String: Any]] ?? []).filter { ($0["name"] as? String)?.hasPrefix("uitest/added") == true }
        XCTAssertEqual(all.count, 1)
        XCTAssertEqual(value("uitest/added")["value"] as? String, typed, "what was typed is what is stored")
        XCTAssertEqual(all[0]["tags"] as? [String], ["one", "two"])
        XCTAssertEqual(all[0]["env"] as? String, "prod")
        XCTAssertEqual(version("uitest/added"), 1)
    }

    func test13EditMetadataOnly() {
        app.launch()
        open("uitest/added")
        shot("21-production")
        tap("detail.edit")
        wait("form.save")
        shot("22-edit-masked")
        app.swipeUp()
        type("form.service", "svc")
        tap("form.save")
        gone("form.save")
        let r = api("GET", "/api/secret", ["name": "uitest/added"])
        XCTAssertEqual(r["service"] as? String, "svc")
        XCTAssertEqual(r["current_version"] as? Int, 1, "metadata must not write a version")
        XCTAssertEqual(r["tags"] as? [String], ["one", "two"])
    }

    func test14EditOneField() {
        let full: [String: Any] = ["url": "postgres://u@h/d", "host": "h", "port": 5432, "user": "u", "password": "p -- \"q\"", "database": "d"]
        make("uitest/conn", "connection_string", full)
        app.launch()
        open("uitest/conn")
        tap("detail.edit")
        type("form.user", "2")
        wait("form.save").doubleTap()
        gone("form.save")
        var want = full
        want["user"] = "u2"
        XCTAssertEqual(value("uitest/conn") as NSDictionary, want as NSDictionary)
        XCTAssertEqual(version("uitest/conn"), 2)
        _ = api("DELETE", "/api/secret", ["name": "uitest/conn"])
    }

    func test15OddValuesSurviveRevealAndEdit() {
        let odd = ["MULTI": "a\r\nb\n\n\ttab ", "QUOTES": " lead \"x\" 'y' -- … ", "UNI": "e\u{301} 🦘👩‍👩‍👧", "ONE": "1"]
        make("uitest/odd", "env_bundle", odd)
        app.launch()
        open("uitest/odd")
        tap("detail.edit")
        for k in ["MULTI", "QUOTES", "UNI"] { tap("env.eye.\(k)") }
        tap("env.value.ONE")
        type("env.value.ONE", "2")
        shot("23-env-edit")
        tap("form.save")
        gone("form.save")
        var want = odd
        want["ONE"] = "12"
        XCTAssertEqual((value("uitest/odd") as? [String: String]).map { $0.mapValues { Array($0.utf8) } }, want.mapValues { Array($0.utf8) })
        _ = api("DELETE", "/api/secret", ["name": "uitest/odd"])
    }

    func test16DiscardGuardAndConflict() {
        make("uitest/conflict", "api_key", ["value": "mine"])
        app.launch()
        open("uitest/conflict")
        tap("detail.edit")
        tap("form.value")
        type("form.value", "X")
        tap("form.cancel")
        wait("form.discard")
        shot("24-discard")
        tap("form.keep")
        _ = api("PUT", "/api/secret", ["name": "uitest/conflict"], ["value": ["value": "theirs"]])
        tap("form.save")
        wait("conflict.cancel")
        shot("25-conflict")
        XCTAssertEqual(value("uitest/conflict")["value"] as? String, "theirs")
        tap("conflict.cancel")
        tap("form.cancel")
        tap("form.discard")
        gone("form.save")
        _ = api("DELETE", "/api/secret", ["name": "uitest/conflict"])
    }

    func test17Generator() {
        _ = api("DELETE", "/api/secret", ["name": "uitest/gen"])
        app.launch()
        tap("list.add")
        tap("add.login")
        type("form.name", "uitest/gen")
        type("form.username", "me")
        tap("form.generate")
        wait("form.length")
        shot("26-generator")
        tap("form.save")
        gone("form.save")
        XCTAssertEqual((value("uitest/gen")["password"] as? String)?.count, 24)
        XCTAssertNil(value("uitest/gen")["totp"], "blank optional fields are left out")
        _ = api("DELETE", "/api/secret", ["name": "uitest/gen"])
    }

    func test18DeleteFromDetail() {
        make("uitest/del", "api_key", ["value": "x"])
        app.launch()
        open("uitest/del")
        app.swipeUp()
        tap("detail.delete")
        tap("delete.confirm")
        toast("Deleted")
        wait("list.add")
        XCTAssertEqual(version("uitest/del"), -1)
        _ = api("DELETE", "/api/secret", ["name": "uitest/added"])
    }

    // MARK: Settings

    func test19ServerChangeAsksFirst() {
        app.launch()
        tap("list.menu")
        tap("menu.settings")
        wait("settings.faceid")
        shot("27-settings")
        tap("settings.server")
        // The same server under its other loopback name: another host as far as the app is concerned.
        let other = server.contains("127.0.0.1") ? server.replacingOccurrences(of: "127.0.0.1", with: "localhost") : server
        type("server.address", other, clear: true)
        tap("server.save")
        wait("server.confirm.cancel")
        shot("28-server-confirm")
        XCTAssertTrue(app.alerts.firstMatch.label.contains("localhost:"), app.alerts.firstMatch.label)
        tap("server.confirm.cancel")
        app.terminate()
        app.launch()
        tap("list.menu")
        tap("menu.settings")
        XCTAssertTrue(wait("settings.server").label.contains("127.0.0.1"), "nothing may change before the owner confirms")
    }

    func test20NoteKeepsItsBytes() {
        let odd = "a\r\nb  \n\n \u{1F998} e\u{301} \"q\" -- \n"
        make("uitest/note", "note", ["text": odd])
        app.launch()
        open("uitest/note")
        tap("detail.edit")
        tap("form.text")
        sleep(1)
        shot("29-note-edit")
        type("form.description", " more")
        tap("form.save")
        gone("form.save")
        XCTAssertEqual((value("uitest/note")["text"] as? String).map { Array($0.utf8) }, Array(odd.utf8))
        XCTAssertEqual(version("uitest/note"), 1, "the value was not edited, so no version may be written")
        _ = api("DELETE", "/api/secret", ["name": "uitest/note"])
    }

    // MARK: Server states, against a canned server inside this test with a made-up password

    func test30ServerStates() throws {
        let stub = try Stub()
        app.launch()
        if self["setup.server"].waitForExistence(timeout: 4) {
            type("setup.server", "127.0.0.1:\(stub.port)")
            type("setup.password", "stub-one")
            tap("setup.connect")
        } else {
            tap("list.menu"); tap("menu.settings"); tap("settings.server")
            type("server.address", "127.0.0.1:\(stub.port)", clear: true)
            type("server.password", "stub-one")
            tap("server.save"); tap("server.confirm.send")
        }
        wait("row.demo/one")
        shot("30-stub-list")

        stub.mode = .down
        app.launch()
        wait("banner.retry", 30); wait("row.demo/one")
        shot("31-offline")
        tap("row.demo/one")
        wait("detail.retry", 30)
        shot("32-offline-detail")
        XCTAssertFalse(self["setup.password"].exists || self["password.field"].exists)

        stub.mode = .status(423)
        app.launch()
        wait("banner.retry", 30)
        XCTAssertTrue(has("vault is locked on the server"))
        XCTAssertFalse(self["password.field"].exists, "423 says nothing about the password")
        shot("33-server-locked")

        for (mode, text) in [(Stub.Mode.status(500), "stub error"), (.html, "does not understand"), (.status(502), "service behind it")] {
            stub.mode = mode
            app.launch()
            wait("banner.retry", 30)
            XCTAssertTrue(has(text), text)
            wait("row.demo/one")
        }

        stub.mode = .ok
        stub.password = "stub-two"
        app.launch()
        wait("password.field", 30)
        shot("34-rejected")
        tap("password.cancel")
        wait("banner.password"); wait("row.demo/one")
        shot("35-rejected-banner")
        // The old password was not thrown away: once the server takes it again, nothing is asked.
        stub.password = "stub-one"
        app.launch()
        wait("list.add"); sleep(3)
        XCTAssertFalse(self["password.field"].exists || self["banner.password"].exists)

        stub.password = "stub-two"
        app.launch()
        type("password.field", "wrong"); tap("password.save")
        XCTAssertTrue(has("Wrong password"))
        type("password.field", String(repeating: XCUIKeyboardKey.delete.rawValue, count: 8) + "stub-two"); tap("password.save")
        gone("password.field")
        app.launch()
        wait("list.add"); sleep(3)
        XCTAssertFalse(self["password.field"].exists)

        // A save that gets no answer, or a web page, keeps what was typed and does not claim success.
        for mode in [Stub.Mode.down, .html] {
            stub.mode = .ok
            app.launch()
            tap("list.add"); tap("add.api_key")
            type("form.name", "demo/new"); type("form.value", "typed")
            stub.mode = mode
            tap("form.save")
            wait("error", 30)
            XCTAssertEqual(wait("form.name").value as? String, "demo/new")
            shot("36-save-failed")
        }
        XCTAssertTrue(stub.paths.allSatisfy { !$0.contains("stub-one") && !$0.contains("stub-two") }, "password in a URL")
        XCTAssertFalse(stub.credentialOnHealth, "the health check has to go out without the password")
    }

    private func has(_ text: String) -> Bool {
        app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", text)).firstMatch.waitForExistence(timeout: 15)
    }

    func testAppSwitcher() {
        app.launch()
        open("edge/login-totp")
        tap("field.password")
        sleep(1)
        let home = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        home.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.995)).press(forDuration: 0.05, thenDragTo: home.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)), withVelocity: 350, thenHoldForDuration: 1.2)
        sleep(1)
        shot("35-switcher")
        XCUIDevice.shared.press(.home)
    }

    func testRelock() {
        app.launch()
        open("edge/login-totp")
        tap("field.password")
        XCUIDevice.shared.press(.home)
        sleep(66)
        app.activate()
        sleep(3)
        shot("36-after-a-minute")
        print("RELOCK lock button:", self["lock.unlock"].exists, "value on screen:", app.debugDescription.contains("FAKE-login-pw"))
        XCTAssertFalse(app.debugDescription.contains("FAKE-login-pw"))
    }

    func testLooks() {
        let tag = env["TAG"] ?? "looks"
        app.launch()
        wait("list.add")
        search("edge/login")
        sleep(1)
        shot("40-\(tag)-list")
        open("edge/login-totp")
        wait("field.password")
        wait("detail.code")
        sleep(1)
        shot("41-\(tag)-detail")
        tap("detail.edit")
        wait("form.save")
        shot("42-\(tag)-edit")
        tap("form.cancel")
        gone("form.cancel")
        app.navigationBars.buttons.firstMatch.tap()
        tap("list.menu")
        tap("menu.settings")
        wait("settings.faceid")
        shot("43-\(tag)-settings")
    }
}

/// Answers like a vault with one invented entry, or misbehaves on request.
final class Stub: @unchecked Sendable {
    enum Mode { case ok, status(Int), html, down }
    private let listener: NWListener
    private let lock = NSLock()
    private var _mode = Mode.ok, _password = "stub-one", _paths: [String] = [], _leak = false
    var mode: Mode { get { lock.withLock { _mode } } set { lock.withLock { _mode = newValue } } }
    var password: String { get { lock.withLock { _password } } set { lock.withLock { _password = newValue } } }
    var paths: [String] { lock.withLock { _paths } }
    var credentialOnHealth: Bool { lock.withLock { _leak } }
    var port: UInt16 { listener.port!.rawValue }

    init() throws {
        let p = NWParameters.tcp
        p.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        listener = try NWListener(using: p)
        listener.newConnectionHandler = { [weak self] c in
            c.start(queue: .global())
            c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, _, _ in
                guard let self, let out = self.answer(String(decoding: data ?? Data(), as: UTF8.self)) else { return c.cancel() }
                c.send(content: Data(out.utf8), completion: .contentProcessed { _ in c.cancel() })
            }
        }
        let ready = DispatchSemaphore(value: 0)
        listener.stateUpdateHandler = { if case .ready = $0 { ready.signal() } }
        listener.start(queue: .global())
        _ = ready.wait(timeout: .now() + 5)
    }

    private func answer(_ request: String) -> String? {
        let path = request.split(separator: " ").dropFirst().first.map(String.init) ?? ""
        let auth = request.lowercased().contains("authorization:"), mode = mode
        lock.withLock { _paths.append(path); if path == "/api/health", auth { _leak = true } }
        func reply(_ status: Int, _ body: String, _ type: String = "application/json") -> String {
            "HTTP/1.1 \(status) X\r\nContent-Type: \(type)\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
        }
        switch mode {
        case .down: return nil
        case .status(let s): return reply(s, #"{"error":"stub error"}"#)
        case .html: return reply(200, "<html>Sign in</html>", "text/html")
        case .ok: break
        }
        if path == "/api/health" { return reply(200, #"{"ok":true,"locked":false}"#) }
        guard request.contains("Bearer \(password)\r\n") else { return reply(401, #"{"error":"unauthorised"}"#) }
        if path == "/api/secrets" { return reply(200, #"{"items":[{"name":"demo/one","type":"api_key","description":"Invented","tags":[],"aliases":[],"current_version":1}]}"#) }
        if path == "/api/schema" { return reply(200, #"{"types":{"api_key":[{"name":"value","required":true,"multiline":false,"numeric":false,"secret":true}]}}"#) }
        return reply(404, #"{"error":"not in the stub"}"#)
    }
}
