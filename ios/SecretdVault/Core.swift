import Foundation

// Pure logic: no UI, no network, no storage. Everything here is covered by SecretdVaultTests.

// MARK: - JSON and payloads

enum JSON: Codable, Equatable {
    case string(String), int(Int), double(Double), bool(Bool), null, array([JSON]), object([String: JSON])

    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let v = try? c.decode(Bool.self) { self = .bool(v) }
        else if let v = try? c.decode(Int.self) { self = .int(v) }
        else if let v = try? c.decode(Double.self) { self = .double(v) }
        else if let v = try? c.decode(String.self) { self = .string(v) }
        else if let v = try? c.decode([JSON].self) { self = .array(v) }
        else { self = .object(try c.decode([String: JSON].self)) }
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .string(let v): try c.encode(v)
        case .int(let v): try c.encode(v)
        case .double(let v): try c.encode(v)
        case .bool(let v): try c.encode(v)
        case .null: try c.encodeNil()
        case .array(let v): try c.encode(v)
        case .object(let v): try c.encode(v)
        }
    }

    /// JSON text of this value.
    var encoded: String { (try? JSONEncoder().encode(self)).map { String(decoding: $0, as: UTF8.self) } ?? "null" }

    /// What a person reads, copies and edits.
    var text: String {
        switch self {
        case .string(let v): return v
        case .null: return ""
        default: return encoded
        }
    }
}

/// An object body with its members in the given order, values already encoded.
func jsonObject(_ members: [(String, String)]) -> String {
    "{" + members.map { JSON.string($0.0).encoded + ":" + $0.1 }.joined(separator: ",") + "}"
}

/// A secret's value. Order is kept, so a .env bundle comes back out the way it went in.
struct Payload: Equatable {
    var pairs: [(key: String, value: JSON)] = []

    subscript(key: String) -> JSON? { pairs.first { $0.key == key }?.value }
    var json: String { jsonObject(pairs.map { ($0.key, $0.value.encoded) }) }

    // Bytes, not String ==, which calls two different Unicode spellings of a password equal.
    static func == (a: Payload, b: Payload) -> Bool { Array(a.json.utf8) == Array(b.json.utf8) }

    mutating func set(_ key: String, _ value: JSON?) {
        let i = pairs.firstIndex { $0.key == key }
        switch (i, value) {
        case (let i?, let v?): pairs[i].value = v
        case (let i?, nil): pairs.remove(at: i)
        case (nil, let v?): pairs.append((key, v))
        case (nil, nil): break
        }
    }

    /// `pairs` as .env text. Plain when safe, single quotes when possible because every parser
    /// reads those literally, double quotes with escapes otherwise.
    var envText: String {
        pairs.map { key, value in
            let v = value.text
            if v.range(of: #"^[A-Za-z0-9_./:@%+,=~-]*$"#, options: .regularExpression) != nil { return "\(key)=\(v)" }
            if !v.contains("'"), !v.contains(where: \.isNewline) { return "\(key)='\(v)'" }
            var e = v
            for (from, to) in [("\\", "\\\\"), ("\"", "\\\""), ("$", "\\$"), ("`", "\\`"), ("\r", "\\r"), ("\n", "\\n")] {
                e = e.replacingOccurrences(of: from, with: to, options: .literal)
            }
            return "\(key)=\"\(e)\""
        }.joined(separator: "\n")
    }
}

// MARK: - Server shapes

struct Meta: Codable, Hashable, Identifiable {
    var name = "", type = "", description = "", service = "", env = "", url = ""
    var tags: [String] = [], aliases: [String] = []
    var version = 1, created = 0, updated = 0

    enum CodingKeys: String, CodingKey {
        case name, type, description, service, env, url, tags, aliases
        case version = "current_version", created = "created_at", updated = "updated_at"
    }

    init() {}
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        func s(_ k: CodingKeys) -> String { (try? c.decode(String.self, forKey: k)) ?? "" }
        func n(_ k: CodingKeys) -> Int { (try? c.decode(Int.self, forKey: k)) ?? 0 }
        name = try c.decode(String.self, forKey: .name)
        type = try c.decode(String.self, forKey: .type)
        description = s(.description); service = s(.service); env = s(.env); url = s(.url)
        tags = (try? c.decode([String].self, forKey: .tags)) ?? []
        aliases = (try? c.decode([String].self, forKey: .aliases)) ?? []
        version = n(.version); created = n(.created); updated = n(.updated)
    }

    var id: String { name }
    var project: String { name.split(separator: "/").first.map(String.init) ?? name }
    /// Everything after the project, untouched, so "a//b" and "a/b" never look the same.
    var rest: String { name.firstIndex(of: "/").map { String(name[name.index(after: $0)...]) }.flatMap { $0.isEmpty ? nil : $0 } ?? name }
    var leaf: String { name.split(separator: "/").last.map(String.init) ?? name }
    var hidden: Bool { tags.contains("hidden") }
    var production: Bool { env.lowercased().hasPrefix("prod") }
    var kind: Kind { Kind.of(type) }
}

struct MetaList: Decodable { let items: [Meta] }
struct Schema: Decodable { let types: [String: [FieldSpec]] }
struct FieldSpec: Codable, Hashable { var name: String; var required = false, multiline = false, numeric = false, secret = true }
struct VersionInfo: Decodable, Identifiable { let version: Int; let created_at: Int; let note: String; let current: Bool; var id: Int { version } }
struct VersionList: Decodable { let items: [VersionInfo] }
/// What writes answer with. The name is the entry that was touched, so it has to be the one asked for.
struct Written: Decodable { let name: String; let version: Int? }
struct Health: Decodable { let ok: Bool; let locked: Bool }

struct Record {
    var meta: Meta
    var payload: Payload
    var version: Int
    var stale: Bool

    init(data: Data) throws {
        struct Raw: Decodable { let value: [String: JSON]; let version: Int; let stale: Bool? }
        let raw = try JSONDecoder().decode(Raw.self, from: data)
        meta = try JSONDecoder().decode(Meta.self, from: data)
        version = raw.version
        stale = raw.stale ?? false
        // Foundation forgets member order. The server prints one member per line, and JSON text holds
        // no raw newline inside a string, so a key's position is where its line starts.
        // ponytail: relies on that layout; if it changes, keys fall back to alphabetical.
        let body = String(decoding: data, as: UTF8.self)
        let at = raw.value.mapValues { _ in 0 }.map { ($0.key, body.range(of: "\n    \(JSON.string($0.key).encoded): ", options: .literal)?.lowerBound ?? body.endIndex) }
        let order = at.sorted { $0.1 != $1.1 ? $0.1 < $1.1 : $0.0 < $1.0 }.map(\.0)
        payload = Payload(pairs: order.map { ($0, raw.value[$0]!) })
    }
}

// MARK: - Types and labels

struct Kind: Identifiable, Hashable {
    let id: String, label: String, plural: String, symbol: String
    let color: UInt32
    /// Fields the row's Copy action tries, best first.
    let primary: [String]

    static let all: [Kind] = [
        Kind(id: "api_key", label: "API Key", plural: "API Keys", symbol: "key.fill", color: 0xb25e00, primary: ["value"]),
        Kind(id: "login", label: "Login", plural: "Logins", symbol: "person.fill", color: 0x0a6fd6, primary: ["password"]),
        Kind(id: "env_bundle", label: "Env Bundle", plural: "Env Bundles", symbol: "curlybraces", color: 0x2b7d3c, primary: []),
        Kind(id: "key_file", label: "Key File", plural: "Key Files", symbol: "lock.fill", color: 0x5b5bd0, primary: ["pem"]),
        Kind(id: "connection_string", label: "Connection String", plural: "Connection Strings", symbol: "cylinder.split.1x2.fill", color: 0x0b7a86, primary: ["url"]),
        Kind(id: "note", label: "Note", plural: "Notes", symbol: "note.text", color: 0x8a6d00, primary: ["text"]),
        Kind(id: "oauth", label: "OAuth", plural: "OAuth", symbol: "link", color: 0x9b3fb5, primary: ["access_token"]),
        Kind(id: "card", label: "Card", plural: "Cards", symbol: "creditcard.fill", color: 0xb8324f, primary: ["number"]),
        Kind(id: "bank_account", label: "Bank Account", plural: "Bank Accounts", symbol: "building.columns.fill", color: 0x44607a, primary: ["iban", "account_number"]),
        Kind(id: "identity", label: "Identity", plural: "Identities", symbol: "person.text.rectangle.fill", color: 0x6b5848, primary: ["full_name", "email", "passport", "national_id"]),
    ]

    static func of(_ type: String) -> Kind {
        all.first { $0.id == type }
            ?? Kind(id: type, label: pretty(type), plural: pretty(type), symbol: "key.fill", color: 0x65656b, primary: [])
    }

    /// Name of what the row's Copy action takes.
    var primaryLabel: String { id == "env_bundle" ? ".env File" : primary.first.map { fieldLabel(id, $0) } ?? "Value" }
}

private let labels = [
    "username": "User Name", "totp": "One-Time Code Setup Key", "pem": "Private Key", "url": "URL", "client_id": "Client ID",
    "token_url": "Token URL", "expires_at": "Expires", "cvv": "CVV", "pin": "PIN", "iban": "IBAN", "bic": "BIC", "dob": "Date of Birth",
    "national_id": "National ID",
]

private func pretty(_ s: String) -> String { s.split(separator: "_").map { $0.prefix(1).uppercased() + $0.dropFirst() }.joined(separator: " ") }

func fieldLabel(_ type: String, _ key: String) -> String {
    if type == "env_bundle" { return key }
    if type == "login", key == "url" { return "Website" }
    return labels[key] ?? pretty(key)
}

// MARK: - URLs

struct Problem: LocalizedError, Equatable {
    let text: String
    var errorDescription: String? { text }
}

enum ServerURL {
    /// Shown in the empty field. No real address is compiled into the app: the server is the owner's setting.
    static let placeholder = "https://host.example:port"

    /// https anywhere, http only to this device (tests). Keeps scheme, host and port and drops the rest
    /// of a pasted address, so no part of it can carry or redirect a credential.
    static func parse(_ input: String) throws -> URL {
        var s = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty { throw Problem(text: "Enter the server address.") }
        // Only this device is ever reached without TLS, so only a loopback address may imply it.
        if !s.contains("://") { s = (s.range(of: #"^(localhost|127\.0\.0\.1)([:/]|$)"#, options: [.regularExpression, .caseInsensitive]) == nil ? "https://" : "http://") + s }
        let bad = Problem(text: "That is not a server address. It should look like \(placeholder).")
        guard !s.contains(where: \.isWhitespace), let c = URLComponents(string: s),
              let scheme = c.scheme?.lowercased(), let host = c.host, !host.isEmpty else { throw bad }
        guard c.user == nil, c.password == nil else { throw Problem(text: "Leave the user name and password out of the address.") }
        if let port = c.port, !(1...65535).contains(port) { throw bad }
        let local = ["localhost", "127.0.0.1"].contains(host.lowercased())
        guard scheme == "https" || (scheme == "http" && local) else {
            throw Problem(text: "The address has to start with https, so the password is never sent in the clear.")
        }
        var clean = URLComponents()
        clean.scheme = scheme; clean.host = host.lowercased(); clean.port = c.port
        guard let url = clean.url, url.host() != nil else { throw bad }
        return url
    }

    /// Host and port, for naming a server to the owner.
    static func name(_ url: URL) -> String { (url.host() ?? "") + (url.port.map { ":\($0)" } ?? "") }

    /// Only unreserved characters stay as they are. Foundation leaves "+" alone and the server reads it as a space.
    static func encode(_ s: String) -> String {
        s.addingPercentEncoding(withAllowedCharacters: CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"))!
    }

    static func endpoint(_ server: URL, _ path: String, _ query: [(String, String)]) -> URL {
        let q = query.map { encode($0.0) + "=" + encode($0.1) }.joined(separator: "&")
        return URL(string: server.absoluteString + path + (q.isEmpty ? "" : "?" + q))!
    }
}

// MARK: - Search

enum Search {
    static func words(_ q: String) -> [String] { q.lowercased().split(whereSeparator: \.isWhitespace).map(String.init) }

    /// nil means no match: every word has to match somewhere. One name match outweighs any number of others.
    static func score(_ m: Meta, _ words: [String]) -> Int? {
        let name = m.name.lowercased(), parts = name.split { "/-_.".contains($0) }
        let alias = m.aliases.joined(separator: " ").lowercased()
        let meta = ([m.service, m.env, m.kind.label] + m.tags).joined(separator: " ").lowercased()
        let text = m.description.lowercased()
        var total = 0
        for w in words {
            if name.hasPrefix(w) { total += 10000 }
            else if parts.contains(where: { $0.hasPrefix(w) }) { total += 6000 }
            else if name.contains(w) { total += 3500 }
            else if alias.contains(w) { total += 20 }
            else if meta.contains(w) { total += 15 }
            else if text.contains(w) { total += 5 }
            else { return nil }
        }
        return total
    }

    // ponytail: linear scan per keystroke; fine for thousands of entries.
    static func run(_ items: [Meta], _ query: String) -> [Meta] {
        let ws = words(query)
        return items.compactMap { m in score(m, ws).map { (m, $0) } }
            .sorted { a, b in
                if a.1 != b.1 { return a.1 > b.1 }
                if a.0.name.count != b.0.name.count { return a.0.name.count < b.0.name.count }
                return a.0.name < b.0.name
            }
            .map(\.0)
    }
}

// MARK: - Password generator

enum Generator {
    /// Same sets as the server's generator: no glyphs that look alike when read off a screen.
    static let lower = Array("abcdefghijkmnopqrstuvwxyz"), upper = Array("ABCDEFGHJKLMNPQRSTUVWXYZ")
    static let digits = Array("23456789"), symbols = Array("!@#$%^&*-_=+?")

    static func make(length: Int, symbols useSymbols: Bool) -> String {
        var rng = SystemRandomNumberGenerator()
        let groups = [lower, upper, digits] + (useSymbols ? [symbols] : [])
        var out = groups.map { $0.randomElement(using: &rng)! }
        let all = groups.flatMap { $0 }
        while out.count < length { out.append(all.randomElement(using: &rng)!) }
        out.shuffle(using: &rng)
        return String(out)
    }
}

// MARK: - Form draft

struct EnvRow: Identifiable, Equatable {
    let id = UUID()
    var key = "", text = ""
    /// What the server sent, kept so an untouched value goes back exactly as it was.
    var original: JSON?
}

struct Draft: Equatable {
    /// nil when adding.
    var base: Payload?
    var type = "api_key", name = "", description = "", service = "", env = "", url = "", tags = "", aliases = "", hidden = false
    var texts: [String: String] = [:]
    var rows: [EnvRow] = []

    init(type: String) { self.type = type; rows = [EnvRow()] }

    init(_ r: Record, _ fields: [FieldSpec]) {
        base = r.payload
        type = r.meta.type; name = r.meta.name; description = r.meta.description; service = r.meta.service; env = r.meta.env; url = r.meta.url
        tags = r.meta.tags.filter { $0 != "hidden" }.joined(separator: ", ")
        aliases = r.meta.aliases.joined(separator: ", ")
        hidden = r.meta.hidden
        for f in fields { texts[f.name] = r.payload[f.name]?.text ?? "" }
        rows = r.payload.pairs.map { EnvRow(key: $0.key, text: $0.value.text, original: $0.value) }
    }

    static func list(_ s: String) -> [String] {
        var seen = Set<String>()
        return s.split { $0 == "," || $0.isNewline }.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty && seen.insert($0).inserted }
    }

    var trimmedName: String { name.trimmingCharacters(in: .whitespacesAndNewlines) }
    var tagList: [String] { Draft.list(tags.lowercased()).filter { $0 != "hidden" } + (hidden ? ["hidden"] : []) }
    var aliasList: [String] { Draft.list(aliases) }
    private var usedRows: [EnvRow] { rows.filter { !$0.key.isEmpty || !$0.text.isEmpty } }

    /// A pasted token often brings its line break along. Drop it, unless the value really has several lines.
    private static func oneLine(_ s: String) -> String {
        var t = s
        while t.last?.isNewline == true { t.removeLast() }
        return t.contains(where: \.isNewline) ? s : t
    }

    /// The payload to send. Untouched fields and keys the form does not know stay exactly as the server sent them.
    func payload(_ fields: [FieldSpec]) -> Payload {
        if type == "env_bundle" {
            return Payload(pairs: usedRows.map { r in
                (r.key, r.original.flatMap { $0.text == r.text ? $0 : nil } ?? .string(Draft.oneLine(r.text)))
            })
        }
        var p = base ?? Payload()
        for f in fields {
            let text = texts[f.name] ?? "", was = p[f.name]?.text ?? ""
            if Array(text.utf8) == Array(was.utf8) { continue }
            let clean = f.multiline ? text : Draft.oneLine(text)
            if clean.isEmpty { p.set(f.name, nil) }
            else if f.numeric { p.set(f.name, Draft.number(clean) ?? .string(clean)) }
            else { p.set(f.name, .string(clean)) }
        }
        return p
    }

    private static func number(_ s: String) -> JSON? {
        let t = s.trimmingCharacters(in: .whitespaces)
        if let i = Int(t) { return .int(i) }
        if let d = Double(t), d.isFinite { return .double(d) }
        return nil
    }

    /// Why this cannot be saved yet, or nil.
    func problem(_ fields: [FieldSpec], taken: (String) -> Bool) -> String? {
        if base == nil {
            let n = trimmedName
            if n.isEmpty { return "Enter a name. The part before the first slash is the project." }
            if n.range(of: #"^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9._-]+)*$"#, options: .regularExpression) == nil || n.count > 128 {
                return "Use letters, digits, dots, dashes and underscores, with slashes between parts."
            }
            if taken(n) { return "A secret with this name already exists." }
        }
        // Metadata of an entry the form would reject (an empty value, say) can still be edited.
        if let base, base == payload(fields) { return nil }
        if type == "env_bundle" {
            if usedRows.isEmpty { return "Add at least one key." }
            if let bad = usedRows.first(where: { $0.key.range(of: "^[A-Za-z_][A-Za-z0-9_]*$", options: .regularExpression) == nil }) {
                return "“\(bad.key)” is not a valid variable name."
            }
            return Set(usedRows.map(\.key)).count < usedRows.count ? "Two keys have the same name." : nil
        }
        func filled(_ k: String) -> Bool { !(texts[k] ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        for f in fields {
            if f.required, !filled(f.name) { return "\(fieldLabel(type, f.name)) is required." }
            if f.numeric, filled(f.name), Draft.number(texts[f.name]!) == nil { return "\(fieldLabel(type, f.name)) has to be a number." }
        }
        if type == "login", !filled("password"), !filled("totp") { return "A login needs a password or a one-time code setup key." }
        if type == "bank_account", !filled("iban"), !filled("account_number") { return "A bank account needs an IBAN or an account number." }
        if type == "identity", !fields.contains(where: { filled($0.name) }) { return "An identity needs at least one field." }
        return nil
    }

    /// POST body.
    func createBody(_ fields: [FieldSpec]) -> String {
        jsonObject([("name", JSON.string(trimmedName).encoded), ("type", JSON.string(type).encoded), ("value", payload(fields).json)]
            + metaMembers(nil).map { ($0.0, $0.1.encoded) })
    }

    /// PATCH body holding only what changed, or nil when nothing did.
    func patchBody(_ m: Meta) -> String? {
        let changed = metaMembers(m)
        return changed.isEmpty ? nil : jsonObject(changed.map { ($0.0, $0.1.encoded) })
    }

    private func metaMembers(_ old: Meta?) -> [(String, JSON)] {
        var out: [(String, JSON)] = []
        for (k, new, was) in [("description", description, old?.description), ("service", service, old?.service), ("env", env, old?.env), ("url", url, old?.url)] {
            let v = new.trimmingCharacters(in: .whitespacesAndNewlines)
            if v != (was ?? "").trimmingCharacters(in: .whitespacesAndNewlines) { out.append((k, .string(v))) }
        }
        if Set(tagList) != Set((old?.tags ?? []).map { $0.lowercased() }) { out.append(("tags", .array(tagList.map(JSON.string)))) }
        if Set(aliasList) != Set(old?.aliases ?? []) { out.append(("aliases", .array(aliasList.map(JSON.string)))) }
        return out
    }
}
