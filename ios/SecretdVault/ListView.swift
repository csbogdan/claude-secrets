import SwiftUI

struct VaultList: View {
    @Environment(Vault.self) private var vault
    @State private var deleting: Meta?

    private struct Group: Identifiable { let id: String; var rows: [Meta]; var letter: String? }

    private var groups: [Group] {
        var out: [Group] = []
        for m in vault.pool {
            if let i = out.firstIndex(where: { $0.id == m.project }) { out[i].rows.append(m) } else { out.append(Group(id: m.project, rows: [m])) }
        }
        out.sort { $0.id.localizedStandardCompare($1.id) == .orderedAscending }
        var seen = Set<String>()
        for i in out.indices {
            let l = out[i].id.prefix(1).uppercased()
            if seen.insert(l).inserted { out[i].letter = l }
        }
        return out
    }

    private var title: String {
        switch vault.filter {
        case .all: "Vault"
        case .codes: "One-Time Codes"
        case .type(let t): Kind.of(t).plural
        }
    }

    var body: some View {
        @Bindable var vault = vault
        let words = Search.words(vault.query)
        let hits = words.isEmpty ? [] : Search.run(vault.pool, vault.query)
        let groups = words.isEmpty ? groups : []
        let showIndex = groups.filter { $0.letter != nil }.count > 3

        ScrollViewReader { scroll in
            List {
                if vault.trouble != nil { Banner() }
                if vault.filter != .all, words.isEmpty { filterBar }
                if !words.isEmpty {
                    if !hits.isEmpty {
                        Section {
                            ForEach(hits) { row($0, words) }
                        } header: {
                            header("\(hits.count) \(hits.count == 1 ? "result" : "results")", nil)
                        }
                    }
                } else {
                    ForEach(groups) { g in
                        Section {
                            ForEach(g.rows) { row($0, []) }
                        } header: {
                            Menu {
                                ForEach(groups) { o in
                                    Button { withAnimation { scroll.scrollTo(o.rows[0].id, anchor: .top) } } label: {
                                        Text("\(o.id) (\(o.rows.count))")
                                        if o.id == g.id { Image(systemName: "checkmark") }
                                    }
                                    .accessibilityIdentifier("jump.to.\(o.id)")
                                }
                            } label: { header(g.id, g.rows.count) }
                            .accessibilityLabel("\(g.id), \(g.rows.count). Jump to another project")
                            .accessibilityIdentifier("jump.\(g.id)")
                        }
                        .sectionIndexLabel(g.letter.map { Text($0) })
                    }
                }
            }
            .listStyle(.insetGrouped)
            .listSectionSpacing(14)
            .listSectionIndexVisibility(showIndex ? .visible : .hidden)
            .overlay { empty(words, hits, groups) }
            .refreshable { await Task { await vault.refresh() }.value }
        }
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.large)
        .searchable(text: $vault.query, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search")
        .autocorrectionDisabled()
        .textInputAutocapitalization(.never)
        .onSubmit(of: .search) { if let first = hits.first { vault.path.append(.secret(first.name)) } }
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) { addMenu }
            ToolbarItem(placement: .topBarTrailing) { moreMenu }
        }
        .deleteAlert($deleting)
        .task(id: vault.filter == .codes && vault.phase == .open) {
            if vault.filter == .codes, vault.phase == .open { await vault.runCodes() }
        }
    }

    private func header(_ title: String, _ count: Int?) -> some View {
        HStack {
            Text(title).font(.subheadline.weight(.semibold))
            Spacer()
            if let count { Text("\(count)").font(.subheadline).monospacedDigit() }
        }
        // Color.secondary, because a Menu would tint the hierarchical .secondary.
        .foregroundStyle(Color.secondary).textCase(nil).frame(minHeight: 28).contentShape(.rect)
    }

    private var filterBar: some View {
        HStack {
            Text("\(vault.pool.count) of \(vault.items.filter { vault.showHidden || !$0.hidden }.count)").foregroundStyle(.secondary)
            Spacer()
            Button("Show All") { vault.filter = .all }.buttonStyle(.borderless).accessibilityIdentifier("filter.clear")
        }
        .font(.subheadline)
        .listRowBackground(Color.clear)
        .listRowInsets(EdgeInsets(top: 0, leading: 16, bottom: 0, trailing: 16))
    }

    @ViewBuilder private func empty(_ words: [String], _ hits: [Meta], _ groups: [Group]) -> some View {
        if !words.isEmpty {
            if hits.isEmpty { ContentUnavailableView.search(text: vault.query) }
        } else if groups.isEmpty {
            if vault.loading || (vault.filter == .codes && !vault.codesKnown && vault.trouble == nil) {
                ProgressView()
            } else if vault.filter != .all {
                ContentUnavailableView("Nothing Here", systemImage: "lock", description: Text("No entries of this kind."))
            } else if vault.trouble == nil {
                ContentUnavailableView("Nothing Here", systemImage: "lock", description: Text(vault.items.isEmpty ? "Add your first secret with the plus button." : "All entries are hidden. Turn on Show Hidden in the menu."))
            }
        }
    }

    @ViewBuilder private func row(_ m: Meta, _ words: [String]) -> some View {
        NavigationLink(value: Route.secret(m.name)) { RowView(meta: m, words: words) }
            .accessibilityElement(children: .combine)
            .accessibilityLabel(spoken(m))
            .accessibilityIdentifier("row.\(m.name)")
            .swipeActions(edge: .leading, allowsFullSwipe: true) {
                Button { Task { await vault.copyPrimary(m) } } label: { Label("Copy", systemImage: "doc.on.doc") }.tint(.swipeBlue)
                    .accessibilityIdentifier("row.copy")
            }
            .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                Button { deleting = m } label: { Label("Delete", systemImage: "trash") }.tint(.swipeRed)
                    .accessibilityIdentifier("row.delete")
            }
            .contextMenu { RowMenu(meta: m, deleting: $deleting) } preview: {
                HStack(spacing: 13) {
                    Tile(kind: m.kind)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(m.name).fontWeight(.semibold)
                        Text(m.description.isEmpty ? m.kind.label : m.description).font(.subheadline).foregroundStyle(.secondary).lineLimit(4)
                    }
                }
                .padding(14).frame(width: 340, alignment: .leading)
            }
    }

    private func spoken(_ m: Meta) -> String {
        [m.name, m.kind.label, m.description, m.production ? "production" : m.env, m.hidden ? "hidden" : ""].filter { !$0.isEmpty }.joined(separator: ", ")
    }

    private var addMenu: some View {
        Menu {
            ForEach(Kind.all) { k in
                Button { vault.sheet = .add(k.id) } label: { Label(k.label, systemImage: k.symbol) }.accessibilityIdentifier("add.\(k.id)")
            }
        } label: { Image(systemName: "plus") }
        .accessibilityLabel("New secret")
        .accessibilityIdentifier("list.add")
    }

    private var moreMenu: some View {
        Menu {
            let visible = vault.items.filter { vault.showHidden || !$0.hidden }
            // Dividers, because items inside a Section lose their identifiers.
            filterToggle("All", .all, visible.count, "filter.all")
            ForEach(types(visible), id: \.id) { k in
                filterToggle(k.plural, .type(k.id), visible.filter { $0.type == k.id }.count, "filter.\(k.id)")
            }
            filterToggle("One-Time Codes", .codes, nil, "filter.codes")
            Divider()
            Toggle(isOn: Binding(get: { vault.showHidden }, set: setHidden)) { Label("Show Hidden", systemImage: "eye") }
                .accessibilityIdentifier("menu.hidden")
            Divider()
            Button { vault.sheet = .settings } label: { Label("Settings", systemImage: "gearshape") }.accessibilityIdentifier("menu.settings")
        } label: { Image(systemName: "ellipsis") }
        .accessibilityLabel("Filter and options")
        .accessibilityIdentifier("list.menu")
    }

    private func types(_ items: [Meta]) -> [Kind] {
        let present = Set(items.map(\.type))
        return Kind.all.filter { present.contains($0.id) } + present.filter { t in !Kind.all.contains { $0.id == t } }.sorted().map(Kind.of)
    }

    private func filterToggle(_ title: String, _ f: Filter, _ count: Int?, _ id: String) -> some View {
        Toggle(isOn: Binding(get: { vault.filter == f }, set: { _ in vault.filter = f })) {
            // One line. As a subtitle the count doubles the height and pushes Settings off the screen.
            Text(count.map { "\(title) (\($0))" } ?? title)
        }
        .accessibilityIdentifier(id)
    }

    private func setHidden(_ on: Bool) {
        vault.showHidden = on
        let n = vault.items.filter(\.hidden).count
        vault.say(on ? "Hidden entries shown" : "Hidden entries out of the list", n == 0 ? "Nothing is hidden yet" : "\(n) \(n == 1 ? "entry" : "entries")", on ? "eye" : "eye.slash")
    }
}

private struct RowView: View {
    let meta: Meta
    let words: [String]
    @Environment(Vault.self) private var vault
    @Environment(\.dynamicTypeSize) private var type

    var body: some View {
        HStack(spacing: 13) {
            Tile(kind: meta.kind).opacity(meta.hidden ? 0.6 : 1)
            VStack(alignment: .leading, spacing: 1) {
                Text(marked(words.isEmpty ? meta.rest : meta.name)).lineLimit(type.isAccessibilitySize ? 3 : 1)
                Text((meta.hidden ? "Hidden · " : "") + (meta.description.isEmpty ? meta.kind.label : meta.description))
                    .font(.subheadline).foregroundStyle(.secondary).lineLimit(type.isAccessibilitySize ? 2 : 1)
                if type.isAccessibilitySize { trailing }
            }
            .opacity(meta.hidden ? 0.6 : 1)
            if !type.isAccessibilitySize { Spacer(minLength: 4); trailing }
        }
        .frame(minHeight: 44)
    }

    @ViewBuilder private var trailing: some View {
        if vault.filter == .codes, let code = vault.codes[meta.name].flatMap({ $0 }) {
            TimelineView(.periodic(from: .now, by: 1)) { t in
                Text(code.spaced).font(.subheadline.monospaced()).foregroundStyle(code.left(t.date) <= 5 ? Color.warn : Color.accentColor)
            }
        } else if !meta.env.isEmpty {
            Text(meta.env).font(.subheadline.weight(meta.production ? .semibold : .regular))
                .foregroundStyle(meta.production ? Color.warn : Color.secondary).lineLimit(1)
        }
    }

    private func marked(_ s: String) -> AttributedString {
        var a = AttributedString(s)
        for w in words {
            var from = a.startIndex
            while let r = a[from...].range(of: w, options: .caseInsensitive) {
                a[r].foregroundColor = .accentColor
                a[r].inlinePresentationIntent = .stronglyEmphasized
                from = r.upperBound
            }
        }
        return a
    }
}

private struct RowMenu: View {
    let meta: Meta
    @Binding var deleting: Meta?
    @Environment(Vault.self) private var vault

    var body: some View {
        Button { Task { await vault.copyPrimary(meta) } } label: { Label("Copy \(meta.kind.primaryLabel)", systemImage: "doc.on.doc") }
            .accessibilityIdentifier("ctx.copy")
        if meta.type == "login" {
            Button { Task { await vault.copyUserName(meta) } } label: { Label("Copy User Name", systemImage: "person") }
                .accessibilityIdentifier("ctx.username")
            // Only a login known to have no code leaves this out.
            if vault.codes[meta.name].map({ $0 != nil }) ?? true {
                Button { Task { await vault.copyCode(meta.name) } } label: { Label("Copy One-Time Code", systemImage: "clock") }
                    .accessibilityIdentifier("ctx.code")
            }
        }
        Button { vault.copy("Name", meta.name) } label: { Label("Copy Name", systemImage: "note.text") }
            .accessibilityIdentifier("ctx.name")
        Divider()
        Button { vault.sheet = .edit(meta.name) } label: { Label("Edit", systemImage: "pencil") }
            .accessibilityIdentifier("ctx.edit")
        Button { Task { await vault.toggleHidden(meta.name) } } label: { Label(meta.hidden ? "Unhide" : "Hide", systemImage: meta.hidden ? "eye" : "eye.slash") }
            .accessibilityIdentifier("ctx.hide")
        Divider()
        Button(role: .destructive) { deleting = meta } label: { Label("Delete", systemImage: "trash") }
            .accessibilityIdentifier("ctx.delete")
    }
}

private struct Banner: View {
    @Environment(Vault.self) private var vault

    var body: some View {
        Section {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                Image(systemName: symbol).foregroundStyle(Color.warn)
                VStack(alignment: .leading, spacing: 6) {
                    Text(text).font(.subheadline)
                    if vault.trouble == .rejected {
                        Button("Enter Password") { vault.askPassword = true }.buttonStyle(.borderless).accessibilityIdentifier("banner.password")
                    } else {
                        Button("Try Again") { Task { await vault.refresh() } }.buttonStyle(.borderless).disabled(vault.loading).accessibilityIdentifier("banner.retry")
                    }
                }
            }
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("banner")
        }
    }

    private var symbol: String {
        switch vault.trouble {
        case .vaultLocked: "lock.fill"
        case .rejected: "key.slash"
        default: "wifi.exclamationmark"
        }
    }

    private var text: String {
        let saved = vault.items.isEmpty ? "" : " Showing the saved list."
        switch vault.trouble {
        case .vaultLocked: return (APIError.vaultLocked.errorDescription ?? "") + saved
        case .rejected: return "The server did not accept the saved password." + saved
        case .unreachable(let why), .failed(let why): return why + saved
        case nil: return ""
        }
    }
}
