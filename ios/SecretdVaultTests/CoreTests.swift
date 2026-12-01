import Network
import XCTest
@testable import SecretdVault

final class CoreTests: XCTestCase {
    // MARK: Query encoding

    func testQueryEncodingIsStrict() {
        XCTAssertEqual(ServerURL.encode("a+b&c=d #?/%é"), "a%2Bb%26c%3Dd%20%23%3F%2F%25%C3%A9")
        XCTAssertEqual(ServerURL.encode("AZaz09-._~"), "AZaz09-._~")
        let u = ServerURL.endpoint(URL(string: "https://h.example:1")!, "/api/secret", [("name", "a+b"), ("version", "2")])
        XCTAssertEqual(u.absoluteString, "https://h.example:1/api/secret?name=a%2Bb&version=2")
        XCTAssertEqual(ServerURL.endpoint(URL(string: "https://h.example")!, "/api/secrets", []).absoluteString, "https://h.example/api/secrets")
    }

    // MARK: URL policy

    func testAcceptedAddresses() throws {
        for (typed, want) in [
            ("https://host.example:8443", "https://host.example:8443"), ("  https://host.example:8443/ \n", "https://host.example:8443"),
            ("host.example:8443", "https://host.example:8443"), ("host.example", "https://host.example"),
            ("HTTPS://HOST.example/ui/?password=x#y", "https://host.example"), ("http://localhost:7799", "http://localhost:7799"),
            ("http://127.0.0.1:7799/", "http://127.0.0.1:7799"), ("127.0.0.1:7799", "http://127.0.0.1:7799"), (" LOCALHOST:7799//\n", "http://localhost:7799"),
            ("localhost.evil.example", "https://localhost.evil.example"), ("127.0.0.1.evil.example", "https://127.0.0.1.evil.example"), ("https://[fd00::1]:8443", "https://[fd00::1]:8443"),
        ] { XCTAssertEqual(try ServerURL.parse(typed).absoluteString, want, typed) }
        XCTAssertEqual(ServerURL.name(try ServerURL.parse("host.example:8443")), "host.example:8443")
    }

    func testRejectedAddresses() {
        for bad in ["", "   ", "http://host.example", "http://localhost.evil.example", "http://127.0.0.1.evil.example", "http://localhost@evil.example",
                    "https://user:pw@host.example", "https://user@host.example", "ftp://localhost", "file:///etc/passwd", "https://", "https://host:0",
                    "https://host:70000", "host with space", "http://127.0.0.2:7799", "http://0.0.0.0", "http://127.1", "http://2130706433", "http://localtest.me", "http://mac.local", "127.0.0.1@evil.example", "javascript:alert(1)"] {
            XCTAssertThrowsError(try ServerURL.parse(bad), bad)
        }
    }

    func testPasswordsThatCannotTravelInAHeaderAreRefused() {
        XCTAssertTrue(API.usable("Aa1-+&%#= \"x"))
        for bad in ["", " a", "a ", "a\nb", "a\r\nX: y", "é", "\u{0}"] { XCTAssertFalse(API.usable(bad), bad.debugDescription) }
    }

    // MARK: Search

    private func meta(_ name: String, type: String = "note", description: String = "", service: String = "", env: String = "", tags: [String] = [], aliases: [String] = []) -> Meta {
        var m = Meta()
        m.name = name; m.type = type; m.description = description; m.service = service; m.env = env; m.tags = tags; m.aliases = aliases
        return m
    }

    func testSearchRanksNamesFirst() {
        let items = [
            meta("z/other", description: "acme acme acme", service: "acme", tags: ["acme"], aliases: ["acme"]), meta("work/myacmetoken"),
            meta("work/acme-token"), meta("acme/token"), meta("no/match"),
        ]
        XCTAssertEqual(Search.run(items, "ACME").map(\.name), ["acme/token", "work/acme-token", "work/myacmetoken", "z/other"])
    }

    func testOneNameMatchBeatsManyOtherMatches() {
        let a = meta("a/pay", description: "one two three"), b = meta("b/x", description: "", service: "pay", tags: ["one", "two", "three"])
        XCTAssertEqual(Search.run([b, a], "pay one two three").map(\.name), ["a/pay", "b/x"])
    }

    func testEveryWordHasToMatch() { XCTAssertTrue(Search.run([meta("acme/token")], "acme zzz").isEmpty) }

    func testEveryFieldIsSearched() {
        let m = meta("p/n", type: "api_key", description: "dddd", service: "ssss", env: "eeee", tags: ["tttt"], aliases: ["aaaa"])
        for q in ["dddd", "ssss", "eeee", "tttt", "aaaa", "api key"] { XCTAssertEqual(Search.run([m], q).count, 1, q) }
        XCTAssertTrue(Search.run([m], "(?=.*)[").isEmpty)
    }

    // MARK: Names

    func testNameParts() {
        XCTAssertEqual(meta("a/b/c").project, "a"); XCTAssertEqual(meta("a/b/c").rest, "b/c"); XCTAssertEqual(meta("a/b/c").leaf, "c")
        XCTAssertEqual(meta("solo").rest, "solo"); XCTAssertEqual(meta("solo").project, "solo")
        XCTAssertNotEqual(meta("a//b").rest, meta("a/b").rest)
        XCTAssertTrue(meta("x", env: "Production").production); XCTAssertFalse(meta("x", env: "preprod").production)
    }

    // MARK: Payload round trip

    /// Same layout as the server: JSON.stringify(record, null, 2).
    private func record(_ type: String, _ members: [(String, String)], extra: String = "") -> Record {
        let value = members.map { "    \(JSON.string($0.0).encoded): \($0.1)" }.joined(separator: ",\n")
        let text = """
        {
          "name": "p/n",
          "type": "\(type)",
          "description": "d",
          "service": "s",
          "env": "dev",
          "tags": [
            "One",
            "hidden"
          ],
          "url": "",
          "aliases": [],
          "current_version": 3,
          "created_at": 1,
          "updated_at": 2,
          "value": {
        \(value)
          },
          "version": 3,
          "stale": false
        }
        """
        return try! Record(data: Data(text.utf8))
    }

    func testOrderAndValuesSurvive() {
        let r = record("env_bundle", [("ZED", "\"1\""), ("ALPHA", "\"a\\nb\""), ("MID", "\"x = \\\"y\\\" 🦘\""), ("EMPTY", "\"\"")])
        XCTAssertEqual(r.payload.pairs.map(\.key), ["ZED", "ALPHA", "MID", "EMPTY"])
        let back = Draft(r, []).payload([])
        XCTAssertEqual(back, r.payload)
        XCTAssertTrue(back.json.hasPrefix("{\"ZED\":\"1\",\"ALPHA\":"))
    }

    private let login = [FieldSpec(name: "username", required: true, secret: false), FieldSpec(name: "password"), FieldSpec(name: "totp"), FieldSpec(name: "notes", multiline: true)]
    private let oauth = [FieldSpec(name: "access_token", required: true), FieldSpec(name: "expires_at", numeric: true, secret: false)]

    func testUnknownKeysAndTypesSurviveAnEdit() {
        let r = record("login", [("username", "\"u\""), ("password", "\"p\""), ("future", "{\"a\": [1, true, null]}"), ("count", "1.5")])
        var d = Draft(r, login)
        XCTAssertEqual(d.payload(login), r.payload)
        d.texts["password"] = "new"
        let p = d.payload(login)
        XCTAssertEqual(p["future"], r.payload["future"]); XCTAssertEqual(p["count"], .double(1.5)); XCTAssertEqual(p["password"], .string("new"))
        d.texts["username"] = ""
        XCTAssertNil(d.payload(login)["username"])
    }

    func testNumbersStayNumbers() {
        let r = record("oauth", [("access_token", "\"t\""), ("expires_at", "1700000000")])
        var d = Draft(r, oauth)
        XCTAssertEqual(d.payload(oauth), r.payload)
        d.texts["expires_at"] = "1800000000"
        XCTAssertEqual(d.payload(oauth)["expires_at"], .int(1800000000))
        d.texts["expires_at"] = "soon"
        XCTAssertNotNil(d.problem(oauth) { _ in false })
    }

    func testUntouchedOddValuesAreNotChanged() {
        // CRLF, trailing blanks and a combining accent: exactly what came is what goes back.
        let r = record("note", [("text", "\"a\\r\\nb  \\n\\n e\\u0301\"")])
        let f = [FieldSpec(name: "text", required: true, multiline: true)]
        XCTAssertEqual(Draft(r, f).payload(f), r.payload)
        var d = Draft(r, f)
        d.texts["text"] = "a\r\nb  \n\n \u{e9}"
        XCTAssertNotEqual(d.payload(f), r.payload, "another spelling of the same letter is a change")
    }

    func testPastedLineBreak() {
        let f = [FieldSpec(name: "value", required: true)], pem = [FieldSpec(name: "pem", required: true, multiline: true)]
        var d = Draft(type: "api_key")
        d.texts["value"] = "token\n"; XCTAssertEqual(d.payload(f)["value"], .string("token"))
        d.texts["value"] = "a\nb\n"; XCTAssertEqual(d.payload(f)["value"], .string("a\nb\n"))
        d.texts["pem"] = "k\n"; XCTAssertEqual(d.payload(pem)["pem"], .string("k\n"))
    }

    func testPatchHoldsOnlyWhatChanged() {
        let r = record("login", [("username", "\"u\""), ("password", "\"p\"")])
        var d = Draft(r, login)
        XCTAssertNil(d.patchBody(r.meta))
        d.env = "prod"
        XCTAssertEqual(d.patchBody(r.meta), #"{"env":"prod"}"#)
        d.env = "dev"; d.hidden = false
        XCTAssertEqual(d.patchBody(r.meta), #"{"tags":["one"]}"#)
    }

    func testCreateBody() throws {
        var d = Draft(type: "login")
        d.name = " p/x "; d.texts = ["username": "u", "password": "p\"+", "totp": ""]; d.tags = "B, a,b"; d.hidden = true
        let o = try JSONSerialization.jsonObject(with: Data(d.createBody(login).utf8)) as! [String: Any]
        XCTAssertEqual(o["name"] as? String, "p/x"); XCTAssertEqual(o["type"] as? String, "login")
        XCTAssertEqual(o["value"] as? [String: String], ["username": "u", "password": "p\"+"])
        XCTAssertEqual(o["tags"] as? [String], ["b", "a", "hidden"])
    }

    func testProblems() {
        func p(_ type: String, _ f: [FieldSpec], _ set: (inout Draft) -> Void) -> String? {
            var d = Draft(type: type); d.name = "p/n"; set(&d); return d.problem(f) { $0 == "p/taken" }
        }
        XCTAssertNil(p("login", login) { $0.texts = ["username": "u", "password": "p"] })
        XCTAssertNil(p("login", login) { $0.texts = ["username": "u", "totp": "x"] })
        XCTAssertNotNil(p("login", login) { $0.texts = ["username": "u"] })
        XCTAssertNotNil(p("login", login) { $0.texts = ["password": "p"] })
        for n in ["", "a b", "-a", "a//b", "a/", "é", "p/taken", String(repeating: "a", count: 129)] {
            XCTAssertNotNil(p("login", login) { $0.name = n; $0.texts = ["username": "u", "password": "p"] }, n)
        }
        XCTAssertNotNil(p("env_bundle", []) { _ in })
        XCTAssertNotNil(p("env_bundle", []) { $0.rows = [EnvRow(key: "A-B", text: "1")] })
        XCTAssertNotNil(p("env_bundle", []) { $0.rows = [EnvRow(key: "A", text: "1"), EnvRow(key: "A", text: "2")] })
        XCTAssertNil(p("env_bundle", []) { $0.rows = [EnvRow(key: "A", text: ""), EnvRow()] })
        // Metadata of an entry the form would reject stays editable.
        let odd = record("api_key", [("value", "\"\"")]), f = [FieldSpec(name: "value", required: true)]
        XCTAssertNil(Draft(odd, f).problem(f) { _ in false })
    }

    func testEnvText() {
        func line(_ v: String) -> String { Payload(pairs: [("K", .string(v))]).envText }
        XCTAssertEqual(line("plain-1./:@"), "K=plain-1./:@"); XCTAssertEqual(line("a b#c"), "K='a b#c'")
        XCTAssertEqual(line("$HOME \"q\" \\"), "K='$HOME \"q\" \\'")
        XCTAssertEqual(line("it's $5\n"), "K=\"it's \\$5\\n\""); XCTAssertEqual(line(""), "K=")
    }

    func testGenerator() {
        for symbols in [false, true] {
            let p = Generator.make(length: 24, symbols: symbols)
            XCTAssertEqual(p.count, 24)
            XCTAssertTrue(p.contains { Generator.lower.contains($0) } && p.contains { Generator.upper.contains($0) } && p.contains { Generator.digits.contains($0) })
            XCTAssertEqual(p.contains { Generator.symbols.contains($0) }, symbols)
            XCTAssertNotEqual(p, Generator.make(length: 24, symbols: symbols))
        }
    }

    // MARK: Requests

    /// The whole security point of `API.send`: a redirect is refused and the password stays with the first host.
    func testRedirectNeverReceivesThePassword() async throws {
        let target = try await Listener.start(reply: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
        let source = try await Listener.start(reply: "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:\(target.port)/stolen\r\nContent-Length: 0\r\n\r\n")
        let server = try ServerURL.parse("http://127.0.0.1:\(source.port)")
        do {
            _ = try await API.send(server, "pw+1", "GET", "/api/secret", [("name", "a+b")])
            XCTFail("a redirect was followed")
        } catch APIError.http(let status, _) { XCTAssertEqual(status, 302) }
        XCTAssertTrue(target.requests.isEmpty, "the second host was contacted")
        let request = try XCTUnwrap(source.requests.first)
        XCTAssertTrue(request.hasPrefix("GET /api/secret?name=a%2Bb HTTP/1.1\r\n"), request)
        XCTAssertTrue(request.contains("Authorization: Bearer pw+1\r\n"), request)
        XCTAssertTrue(request.lowercased().contains("x-secretd-caller: iphone\r\n"), request)
    }

    func testProbeSendsNoCredentialAndRejectsOtherServers() async throws {
        let other = try await Listener.start(reply: "HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n<html>hi</html>")
        do { try await API.probe(try ServerURL.parse("http://127.0.0.1:\(other.port)")); XCTFail("not a vault") } catch {}
        XCTAssertFalse(try XCTUnwrap(other.requests.first).lowercased().contains("authorization"))
        let locked = #"{"ok":true,"locked":true}"#
        let vault = try await Listener.start(reply: "HTTP/1.1 200 OK\r\nContent-Length: \(locked.utf8.count)\r\n\r\n\(locked)")
        do { try await API.probe(try ServerURL.parse("http://127.0.0.1:\(vault.port)")); XCTFail("locked") } catch { XCTAssertEqual(error as? APIError, .vaultLocked) }
    }

    func testStatusCodes() async throws {
        for (status, want) in [(401, APIError.unauthorized), (423, .vaultLocked), (400, .http(400, "why"))] {
            let body = #"{"error":"why"}"#
            let l = try await Listener.start(reply: "HTTP/1.1 \(status) X\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)")
            do { _ = try await API.send(try ServerURL.parse("http://127.0.0.1:\(l.port)"), "x", "GET", "/api/secrets"); XCTFail() } catch { XCTAssertEqual(error as? APIError, want) }
        }
    }
}

/// Answers every connection on a free local port with one canned reply.
private final class Listener: @unchecked Sendable {
    private let listener: NWListener
    private let lock = NSLock()
    private var seen: [String] = []
    var requests: [String] { lock.withLock { seen } }
    var port: UInt16 { listener.port!.rawValue }

    private init() throws { listener = try NWListener(using: .tcp, on: .any) }

    static func start(reply: String) async throws -> Listener {
        let l = try Listener()
        l.listener.newConnectionHandler = { c in
            c.start(queue: .global())
            c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, _, _ in
                l.lock.withLock { l.seen.append(String(decoding: data ?? Data(), as: UTF8.self)) }
                c.send(content: Data(reply.utf8), completion: .contentProcessed { _ in c.cancel() })
            }
        }
        await withCheckedContinuation { (k: CheckedContinuation<Void, Never>) in
            let once = NSLock()
            nonisolated(unsafe) var done = false
            l.listener.stateUpdateHandler = { s in if case .ready = s { once.withLock { if !done { done = true; k.resume() } } } }
            l.listener.start(queue: .global())
        }
        return l
    }
}
