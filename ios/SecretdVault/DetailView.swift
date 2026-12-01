import SwiftUI

struct DetailView: View {
    let name: String
    /// nil shows the current value, live code included. A number shows that older version.
    var version: Int?

    @Environment(Vault.self) private var vault
    @Environment(\.scenePhase) private var scenePhase
    @State private var record: Record?
    @State private var fields: [FieldSpec] = []
    @State private var revealed: Set<String> = []
    @State private var code: Code?
    @State private var error: String?
    @State private var scrolled = false
    @State private var deleting: Meta?
    @State private var restoring = false
    @State private var busy = false

    private struct Load: Hashable { let generation: Int, changes: Int, open: Bool, retry: Int }
    @State private var retry = 0

    private var meta: Meta? { record?.meta ?? vault.items.first { $0.name == name } }
    private var hasCode: Bool { version == nil && record?.meta.type == "login" && !(record?.payload["totp"]?.text ?? "").isEmpty }

    /// Keys in form order, then whatever the form does not know.
    private var keys: [String] {
        guard let record else { return [] }
        let present = record.payload.pairs.filter { !$0.value.text.isEmpty || record.payload.pairs.count == 1 }.map(\.key)
        let known = fields.map(\.name).filter(present.contains)
        return known + present.filter { !known.contains($0) }
    }

    private func isCode(_ key: String) -> Bool { key == "totp" && hasCode }
    private func secret(_ key: String) -> Bool { fields.first { $0.name == key }?.secret ?? true }
    private var secrets: [String] { keys.filter { secret($0) && !isCode($0) } }

    var body: some View {
        let m = meta
        List {
            if let m { head(m) }
            if record?.stale == true {
                Section {
                    Label("This token has expired, and the server could not refresh it.", systemImage: "exclamationmark.triangle.fill")
                        .font(.subheadline).foregroundStyle(Color.warn).accessibilityIdentifier("detail.stale")
                }
            }
            if let record, let m { values(record, m) } else { waiting }
            if let m { about(m) }
            if version == nil, let m, record != nil || vault.trouble == nil { actions(m) }
            if version != nil, record != nil { restore }
        }
        .listStyle(.insetGrouped)
        .listSectionSpacing(14)
        .onScrollGeometryChange(for: Bool.self) { $0.contentOffset.y + $0.contentInsets.top > 110 } action: { scrolled = $1 }
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .principal) {
                Text(version.map { "Version \($0)" } ?? m?.leaf ?? "").font(.headline).lineLimit(1)
                    .opacity(scrolled || version != nil ? 1 : 0).animation(.easeOut(duration: 0.15), value: scrolled)
            }
            if version == nil {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Edit") { vault.sheet = .edit(name) }.disabled(record == nil).accessibilityIdentifier("detail.edit")
                }
            }
        }
        .deleteAlert($deleting)
        .task(id: Load(generation: vault.generation, changes: vault.changes, open: vault.phase == .open, retry: retry)) { await load() }
        .task(id: hasCode) { await runCode() }
        .onChange(of: vault.generation) { drop() }
        .onChange(of: scenePhase) { if scenePhase == .background { revealed = [] } }
        .onDisappear(perform: drop)
    }

    private func drop() { record = nil; code = nil; revealed = []; error = nil }

    private func load() async {
        guard vault.phase == .open else { return }
        error = nil
        do {
            let r = try await vault.read(name, version: version)
            let f = (try? await vault.fields(r.meta.type)) ?? []
            guard !Task.isCancelled else { return }
            fields = f
            record = r
        } catch is CancellationError {} catch {
            record = nil
            self.error = error.localizedDescription
        }
    }

    private func runCode() async {
        guard hasCode else { code = nil; return }
        while !Task.isCancelled {
            do {
                let c = try await vault.code(name)
                guard !Task.isCancelled else { return }
                code = c
                try await Task.sleep(for: .seconds(max(0.5, c.deadline.timeIntervalSinceNow)))
            } catch is CancellationError { return } catch {
                code = nil
                try? await Task.sleep(for: .seconds(5))
            }
        }
    }

    private func head(_ m: Meta) -> some View {
        Section {
            VStack(spacing: 5) {
                Tile(kind: m.kind, size: 64).padding(.bottom, 5)
                Text(m.leaf).font(.title2.bold()).accessibilityAddTraits(.isHeader)
                Text(m.name).font(.footnote.monospaced()).foregroundStyle(.secondary)
            }
            .multilineTextAlignment(.center).frame(maxWidth: .infinity)
            .listRowBackground(Color.clear).listRowInsets(EdgeInsets(top: 0, leading: 12, bottom: 4, trailing: 12))
        }
    }

    @ViewBuilder private var waiting: some View {
        Section {
            if let error {
                VStack(alignment: .leading, spacing: 8) {
                    ErrorText(text: error)
                    Button("Try Again") { retry += 1 }.buttonStyle(.borderless).accessibilityIdentifier("detail.retry")
                }
            } else {
                HStack { Spacer(); ProgressView(); Spacer() }.frame(minHeight: 44)
            }
        }
    }

    @ViewBuilder private func values(_ record: Record, _ m: Meta) -> some View {
        let secrets = secrets
        Section {
            ForEach(keys, id: \.self) { k in
                if isCode(k) { codeRow } else { fieldRow(k, record, m) }
            }
            if keys.isEmpty { Text("No values").foregroundStyle(.secondary) }
        } footer: {
            if !keys.isEmpty { Text("Tap a field to \(secrets.isEmpty ? "copy" : "reveal and copy") it.") }
        }
        if m.type == "env_bundle" || secrets.count > 1 {
            Section {
                if m.type == "env_bundle" {
                    Button("Copy All as .env") {
                        let n = record.payload.pairs.count
                        vault.copy(".env file (\(n) \(n == 1 ? "key" : "keys"))", record.payload.envText)
                    }
                    .accessibilityIdentifier("detail.copyenv")
                }
                let all = secrets.allSatisfy(revealed.contains)
                Button(all ? "Hide All Values" : "Reveal All Values") { revealed = all ? [] : Set(secrets) }.accessibilityIdentifier("detail.revealall")
            }
        }
    }

    private func fieldRow(_ k: String, _ record: Record, _ m: Meta) -> some View {
        let label = fieldLabel(m.type, k), value = record.payload[k]?.text ?? "", secret = secret(k)
        let masked = secret && !revealed.contains(k)
        return HStack(spacing: 0) {
            Button {
                if masked { revealed.insert(k) }
                vault.copy(label, value)
            } label: {
                VStack(alignment: .leading, spacing: 2) {
                    Text(label).font(.subheadline).foregroundStyle(.secondary)
                    if masked { Text("••••••••••").tracking(2).foregroundStyle(.secondary) }
                    else { Text(shown(k, value)).font(secret ? .subheadline.monospaced() : .body).foregroundStyle(Color.primary) }
                }
                .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading).contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(masked ? "\(label), hidden" : "\(label), \(shown(k, value))")
            .accessibilityHint(masked ? "Reveals and copies it" : "Copies it")
            .accessibilityIdentifier("field.\(k)")
            if secret {
                icon(masked ? "eye" : "eye.slash", "\(masked ? "Reveal" : "Hide") \(label)", "field.\(k).eye") {
                    if masked { revealed.insert(k) } else { revealed.remove(k) }
                }
            }
            icon("doc.on.doc", "Copy \(label)", "field.\(k).copy") { vault.copy(label, value) }
        }
        .listRowInsets(EdgeInsets(top: 8, leading: 16, bottom: 8, trailing: 6))
    }

    private func shown(_ key: String, _ value: String) -> String {
        if value.isEmpty { return "Empty" }
        // Laying out a megabyte of text would freeze the screen. Copy always takes all of it.
        if value.utf8.count > 20_000 { return value.prefix(10_000) + "\n… (shortened on screen, copying takes all of it)" }
        if key == "expires_at", let t = Double(value) { return Date(timeIntervalSince1970: t).formatted(date: .abbreviated, time: .shortened) }
        return value
    }

    private func icon(_ symbol: String, _ label: String, _ id: String, _ action: @escaping () -> Void) -> some View {
        Button(action: action) { Image(systemName: symbol).frame(width: 44, height: 44).contentShape(.rect) }
            .buttonStyle(.borderless).accessibilityLabel(label).accessibilityIdentifier(id)
    }

    private var period: Double {
        let seed = record?.payload["totp"]?.text ?? ""
        return URLComponents(string: seed)?.queryItems?.first { $0.name == "period" }?.value.flatMap(Double.init) ?? 30
    }

    private var codeRow: some View {
        TimelineView(.periodic(from: .now, by: 0.5)) { t in
            let left = code?.left(t.date) ?? 0, live = left > 0, low = left <= 5
            HStack(spacing: 0) {
                Button { if let code, code.left(.now) > 0 { vault.copy("One-Time Code", code.text) } } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("One-Time Code").font(.subheadline).foregroundStyle(.secondary)
                        Text(live ? code?.spaced ?? "" : "––– –––").font(.title.monospaced().weight(.semibold)).minimumScaleFactor(0.5).lineLimit(1)
                            .foregroundStyle(live ? (low ? Color.warn : Color.primary) : Color.secondary)
                    }
                    .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading).contentShape(.rect)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("One-Time Code, \(live ? (code?.text ?? "").map(String.init).joined(separator: " ") : "loading")")
                .accessibilityValue(live ? "\(left) seconds left" : "")
                .accessibilityHint("Copies it")
                .accessibilityIdentifier("detail.code")
                ZStack {
                    Circle().stroke(Color(.systemFill), lineWidth: 3)
                    Circle().trim(from: 0, to: live ? min(1, (code?.deadline.timeIntervalSince(t.date) ?? 0) / period) : 0)
                        .stroke(low ? Color.warn : Color.accentColor, style: StrokeStyle(lineWidth: 3, lineCap: .round)).rotationEffect(.degrees(-90))
                    Text(live ? "\(left)" : "").font(.system(size: 11)).monospacedDigit().foregroundStyle(low ? Color.warn : Color.accentColor)
                }
                .frame(width: 26, height: 26).padding(.horizontal, 10).accessibilityHidden(true)
                icon("doc.on.doc", "Copy one-time code", "detail.code.copy") {
                    if let code, code.left(.now) > 0 { vault.copy("One-Time Code", code.text) }
                }
                .disabled(!live)
            }
        }
        .listRowInsets(EdgeInsets(top: 8, leading: 16, bottom: 8, trailing: 6))
    }

    @ViewBuilder private func about(_ m: Meta) -> some View {
        Section("About") {
            line("Kind", m.kind.label)
            if !m.description.isEmpty { line("Description", m.description) }
            if !m.service.isEmpty { line("Service", m.service) }
            if !m.env.isEmpty { line("Environment", m.env, m.production ? .warn : .primary) }
            if !m.url.isEmpty { line("URL", m.url) }
            if !m.aliases.isEmpty { line("Aliases", m.aliases.joined(separator: ", ")) }
            if !m.tags.isEmpty {
                VStack(alignment: .leading, spacing: 5) {
                    Text("Tags").font(.subheadline).foregroundStyle(.secondary)
                    Flow(spacing: 6) {
                        ForEach(m.tags, id: \.self) { t in
                            Text(t).font(.subheadline).padding(.horizontal, 9).padding(.vertical, 3).background(Color(.tertiarySystemFill), in: .rect(cornerRadius: 8))
                        }
                    }
                }
                .accessibilityElement(children: .combine)
            }
            line("Updated", stamp(m.updated))
            line("Created", stamp(m.created))
            if version == nil {
                NavigationLink(value: Route.versions(name)) { LabeledContent("Versions", value: "\(m.version)") }.accessibilityIdentifier("detail.versions")
            }
        }
    }

    private func stamp(_ t: Int) -> String { Date(timeIntervalSince1970: Double(t)).formatted(date: .abbreviated, time: .shortened) }

    private func line(_ label: String, _ value: String, _ color: Color = .primary) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.subheadline).foregroundStyle(.secondary)
            Text(value).foregroundStyle(color).fontWeight(color == .warn ? .semibold : .regular).textSelection(.enabled)
        }
        .accessibilityElement(children: .combine)
    }

    private func actions(_ m: Meta) -> some View {
        Section {
            Button(m.hidden ? "Show in List" : "Hide from List") {
                guard !busy else { return }
                busy = true
                Task { await vault.toggleHidden(name); busy = false }
            }
            .disabled(busy).accessibilityIdentifier("detail.hide")
            Button("Delete Secret") { deleting = m }.foregroundStyle(Color.danger).accessibilityIdentifier("detail.delete")
        }
    }

    private var restore: some View {
        Section {
            Button("Restore This Version") { restoring = true }.disabled(busy).accessibilityIdentifier("version.restore")
        } footer: { Text("Restoring saves this value again as the newest version. Nothing is lost.") }
        .confirmationDialog("Make version \(version ?? 0) the current value?", isPresented: $restoring, titleVisibility: .visible) {
            Button("Restore") {
                guard !busy, let version else { return }
                busy = true
                Task {
                    do {
                        try await vault.rollback(name, version)
                        vault.path = [.secret(name)]
                        vault.say("Restored", "Version \(version) is current again")
                    } catch { vault.say("Not restored", error.localizedDescription, "exclamationmark.triangle") }
                    busy = false
                }
            }
            .accessibilityIdentifier("version.restore.confirm")
        }
    }
}

struct VersionsView: View {
    let name: String
    @Environment(Vault.self) private var vault
    @State private var items: [VersionInfo] = []
    @State private var error: String?
    @State private var retry = 0

    var body: some View {
        List {
            if let error {
                VStack(alignment: .leading, spacing: 8) {
                    ErrorText(text: error)
                    Button("Try Again") { retry += 1 }.buttonStyle(.borderless).accessibilityIdentifier("versions.retry")
                }
            }
            ForEach(items) { v in
                NavigationLink(value: Route.version(name, v.version)) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Version \(v.version)\(v.current ? ", current" : "")").fontWeight(v.current ? .semibold : .regular)
                        Text([Date(timeIntervalSince1970: Double(v.created_at)).formatted(date: .abbreviated, time: .shortened), v.note].filter { !$0.isEmpty }.joined(separator: " · "))
                            .font(.subheadline).foregroundStyle(.secondary)
                    }
                }
                .accessibilityIdentifier("version.\(v.version)")
            }
        }
        .overlay { if items.isEmpty, error == nil { ProgressView() } }
        .navigationTitle("Versions").navigationBarTitleDisplayMode(.inline)
        .task(id: "\(vault.phase) \(vault.changes) \(retry)") {
            guard vault.phase == .open else { return }
            error = nil
            do { items = try await vault.versions(name) } catch is CancellationError {} catch { self.error = error.localizedDescription }
        }
    }
}

/// Left to right, wrapping.
struct Flow: Layout {
    let spacing: CGFloat

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        place(proposal.width ?? .infinity, subviews).size
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        for (v, f) in zip(subviews, place(bounds.width, subviews).frames) {
            v.place(at: CGPoint(x: bounds.minX + f.minX, y: bounds.minY + f.minY), proposal: ProposedViewSize(f.size))
        }
    }

    private func place(_ width: CGFloat, _ views: Subviews) -> (size: CGSize, frames: [CGRect]) {
        var x: CGFloat = 0, y: CGFloat = 0, row: CGFloat = 0, right: CGFloat = 0
        let frames = views.map { v -> CGRect in
            let s = v.sizeThatFits(ProposedViewSize(width: width, height: nil))
            if x > 0, x + s.width > width { x = 0; y += row + spacing; row = 0 }
            let f = CGRect(origin: CGPoint(x: x, y: y), size: s)
            x += s.width + spacing
            row = max(row, s.height)
            right = max(right, f.maxX)
            return f
        }
        return (CGSize(width: right, height: y + row), frames)
    }
}
