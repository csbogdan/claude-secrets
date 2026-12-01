import SwiftUI

struct FormView: View {
    /// nil when adding.
    private let editing: String?

    @Environment(Vault.self) private var vault
    @State private var draft: Draft
    @State private var clean: Draft
    @State private var base: Record?
    @State private var fields: [FieldSpec] = []
    @State private var ready = false
    /// Values on screen. Everything is shown while adding; editing starts masked.
    @State private var shown: Set<String> = []
    @State private var error = ""
    @State private var loadError: String?
    @State private var saving = false
    @State private var discarding = false
    @State private var conflict = false
    /// A create got no answer, so the entry may exist already.
    @State private var unsure = false
    @State private var deleting: Meta?
    @State private var retry = 0
    @State private var generated: String?
    @State private var length = 24.0
    @State private var symbols = false
    @FocusState private var focus: String?

    init(type: String) { editing = nil; _draft = State(initialValue: Draft(type: type)); _clean = State(initialValue: Draft(type: type)) }
    init(editing name: String) { editing = name; _draft = State(initialValue: Draft(type: "")); _clean = State(initialValue: Draft(type: "")) }

    private struct Load: Hashable { let type: String, retry: Int, open: Bool }
    private var kind: Kind { Kind.of(draft.type) }
    // The type and the blank row a new form starts with are not work to lose.
    private var dirty: Bool {
        guard ready || editing == nil else { return false }
        var a = draft, b = clean
        a.type = b.type
        if editing == nil { a.rows = a.rows.filter { !$0.key.isEmpty || !$0.text.isEmpty }; b.rows = [] }
        return a != b
    }
    private var problem: String? { draft.problem(fields) { n in !unsure && vault.items.contains { $0.name == n } } }

    var body: some View {
        NavigationStack {
            Form {
                if let loadError {
                    Section {
                        ErrorText(text: loadError)
                        Button("Try Again") { retry += 1 }.accessibilityIdentifier("form.retry")
                    }
                } else if !ready {
                    HStack { Spacer(); ProgressView(); Spacer() }
                } else {
                    nameSection
                    valueSection
                    details
                    if editing != nil {
                        Section { Button("Delete Secret") { deleting = base?.meta }.foregroundStyle(Color.danger).accessibilityIdentifier("form.delete") }
                    }
                }
            }
            .listSectionSpacing(14)
            .scrollDismissesKeyboard(.interactively)
            .navigationTitle(editing == nil ? "New Secret" : "Edit").navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { if dirty { discarding = true } else { close() } }.disabled(saving).accessibilityIdentifier("form.cancel")
                        .confirmationDialog("Discard your changes?", isPresented: $discarding, titleVisibility: .visible) {
                            Button("Discard Changes", role: .destructive, action: close).accessibilityIdentifier("form.discard")
                            Button("Keep Editing", role: .cancel) {}.accessibilityIdentifier("form.keep")
                        }
                }
                ToolbarItem(placement: .confirmationAction) {
                    if saving { ProgressView() } else {
                        Button(editing == nil ? "Add" : "Done") { save(overwrite: false) }.bold()
                            .disabled(!ready || problem != nil).accessibilityIdentifier("form.save")
                    }
                }
            }
            .alert("Changed elsewhere", isPresented: $conflict) {
                Button("Cancel", role: .cancel) {}.accessibilityIdentifier("conflict.cancel")
                Button("Overwrite", role: .destructive) { save(overwrite: true) }.accessibilityIdentifier("conflict.overwrite")
            } message: { Text("This entry was changed after you opened it. Saving now puts your changes on top. Earlier values stay under Versions.") }
            .deleteAlert($deleting, then: close)
        }
        .interactiveDismissDisabled(dirty || saving)
        .disabled(saving)
        .task(id: Load(type: draft.type, retry: retry, open: vault.phase == .open)) { await load() }
        // A lock drops what was read from the server, but never what the owner typed.
        .onChange(of: vault.generation) { if !dirty, !saving { close() } else { shown = []; focus = nil } }
    }

    private func close() { vault.sheet = nil }

    private func load() async {
        guard vault.phase == .open else { return }
        loadError = nil
        do {
            if let editing {
                guard base == nil else { return }
                let r = try await vault.read(editing), f = try await vault.fields(r.meta.type)
                guard !Task.isCancelled else { return }
                base = r
                fields = f
                draft = Draft(r, f)
                clean = draft
            } else {
                fields = try await vault.fields(draft.type)
            }
            let first = !ready
            ready = true
            if first, editing == nil { try? await Task.sleep(for: .milliseconds(350)); focus = "name" }
        } catch is CancellationError {} catch { loadError = error.localizedDescription }
    }

    // MARK: Sections

    private var nameSection: some View {
        Section {
            if editing != nil {
                labeled("Name") { Text(draft.name) }
            } else {
                Picker("Type", selection: $draft.type) { ForEach(Kind.all) { Text($0.label).tag($0.id) } }.accessibilityIdentifier("form.type")
                HStack(spacing: 0) {
                    labeled("Name") {
                        TextField("Name", text: $draft.name, prompt: Text("project/env/name")).font(.callout.monospaced()).verbatim(.asciiCapable)
                            .focused($focus, equals: "name").accessibilityIdentifier("form.name")
                    }
                    let projects = Set(vault.items.map(\.project)).sorted { $0.localizedStandardCompare($1) == .orderedAscending }
                    if !projects.isEmpty {
                        Menu {
                            ForEach(projects, id: \.self) { p in Button(p) { draft.name = p + "/" + (draft.name.split(separator: "/").last.map(String.init) ?? "") }.accessibilityIdentifier("form.project.\(p)") }
                        } label: { Image(systemName: "folder").frame(width: 44, height: 44) }
                        .accessibilityLabel("Choose a project").accessibilityIdentifier("form.projects")
                    }
                }
            }
        } footer: {
            VStack(alignment: .leading, spacing: 6) {
                if let problem { Text(problem).accessibilityIdentifier("form.problem") }
                ErrorText(text: error)
            }
        }
    }

    @ViewBuilder private var valueSection: some View {
        Section(kind.label) {
            if draft.type == "env_bundle" {
                ForEach($draft.rows) { $row in
                    HStack(spacing: 4) {
                        Button { draft.rows.removeAll { $0.id == row.id } } label: { Image(systemName: "minus.circle.fill").foregroundStyle(Color.danger).frame(width: 36, height: 44) }
                            .buttonStyle(.borderless).accessibilityLabel("Remove key \(row.key)").accessibilityIdentifier("env.remove.\(row.key)")
                        VStack(alignment: .leading, spacing: 4) {
                            TextField("Key", text: $row.key, prompt: Text("KEY")).font(.callout.monospaced()).verbatim(.asciiCapable)
                                .focused($focus, equals: "key-\(row.id)").accessibilityIdentifier("env.key")
                            value($row.text, "Value of \(row.key)", "val-\(row.id)", masked: masked("\(row.id)"), id: "env.value.\(row.key)", prompt: "Value") { shown.insert("\(row.id)") }
                        }
                        eye("\(row.id)", "value of \(row.key)", "env.eye.\(row.key)")
                    }
                }
                Button("Add Key") {
                    let row = EnvRow()
                    draft.rows.append(row)
                    shown.insert("\(row.id)")
                    focus = "key-\(row.id)"
                }
                .accessibilityIdentifier("env.add")
            } else {
                ForEach(fields, id: \.name) { f in field(f) }
            }
        }
    }

    @ViewBuilder private func field(_ f: FieldSpec) -> some View {
        let label = fieldLabel(draft.type, f.name)
        let text = Binding(get: { draft.texts[f.name] ?? "" }, set: { draft.texts[f.name] = $0 })
        HStack(spacing: 0) {
            labeled(label) {
                value(text, label, f.name, masked: f.secret && masked(f.name), id: "form.\(f.name)", prompt: f.required ? "Required" : "Optional",
                      multiline: f.multiline, numeric: f.numeric, mono: f.secret) { shown.insert(f.name) }
            }
            if f.secret { eye(f.name, label, "form.\(f.name).eye") }
        }
        if (draft.type == "login" && f.name == "password") || (draft.type == "api_key" && f.name == "value") {
            Button(draft.type == "login" ? "Generate Password" : "Generate Value") { generate(f.name) }.accessibilityIdentifier("form.generate")
            if generated == f.name {
                VStack(alignment: .leading) {
                    Text("\(Int(length)) characters").font(.subheadline).foregroundStyle(.secondary)
                    Slider(value: $length, in: 8...64, step: 1).accessibilityLabel("Length").accessibilityIdentifier("form.length")
                }
                Toggle("Symbols", isOn: $symbols).accessibilityIdentifier("form.symbols")
                    .onChange(of: symbols) { generate(f.name) }
                    .onChange(of: length) { generate(f.name) }
            }
        }
    }

    private func generate(_ key: String) {
        generated = key
        shown.insert(key)
        draft.texts[key] = Generator.make(length: Int(length), symbols: symbols)
    }

    private func masked(_ key: String) -> Bool { editing != nil && !shown.contains(key) }

    /// A masked value is not an input at all, so nothing can be typed over a value nobody sees.
    @ViewBuilder private func value(_ text: Binding<String>, _ label: String, _ focusKey: String, masked: Bool, id: String, prompt: String,
                                    multiline: Bool = false, numeric: Bool = false, mono: Bool = true, reveal: @escaping () -> Void) -> some View {
        if masked, !text.wrappedValue.isEmpty {
            Button { reveal(); focus = focusKey } label: {
                Text("••••••••••").tracking(2).foregroundStyle(.secondary).frame(maxWidth: .infinity, minHeight: 30, alignment: .leading).contentShape(.rect)
            }
            .buttonStyle(.borderless).accessibilityLabel("\(label), hidden. Reveal and edit").accessibilityIdentifier(id)
        } else if multiline {
            TextEditor(text: text).font(mono ? .callout.monospaced() : .body).verbatim().frame(minHeight: 110).scrollContentBackground(.hidden)
                .padding(.horizontal, -5).focused($focus, equals: focusKey).accessibilityLabel(label).accessibilityIdentifier(id)
        } else {
            // Vertical, so a pasted value keeps its line breaks. Return at the end means done, not a line break.
            TextField(label, text: text, prompt: Text(prompt), axis: .vertical).font(mono ? .callout.monospaced() : .body)
                .verbatim(numeric ? .numbersAndPunctuation : .default).focused($focus, equals: focusKey).accessibilityIdentifier(id)
                .onChange(of: text.wrappedValue) { old, new in
                    if new == old + "\n", focus == focusKey { text.wrappedValue = old; focus = nil }
                }
        }
    }

    private func eye(_ key: String, _ label: String, _ id: String) -> some View {
        Group {
            if editing != nil {
                Button { if shown.contains(key) { shown.remove(key) } else { shown.insert(key) } } label: {
                    Image(systemName: shown.contains(key) ? "eye.slash" : "eye").frame(width: 44, height: 44).contentShape(.rect)
                }
                .buttonStyle(.borderless).accessibilityLabel("\(shown.contains(key) ? "Hide" : "Show") \(label)").accessibilityIdentifier(id)
            }
        }
    }

    private var details: some View {
        Section("Details") {
            labeled("Description") { TextField("Description", text: $draft.description, prompt: Text("Optional"), axis: .vertical).lineLimit(1...6).accessibilityIdentifier("form.description") }
            labeled("Service") { TextField("Service", text: $draft.service, prompt: Text("Optional")).verbatim().accessibilityIdentifier("form.service") }
            labeled("Environment") { TextField("Environment", text: $draft.env, prompt: Text("prod, dev, test…")).verbatim().accessibilityIdentifier("form.env") }
            labeled("URL") { TextField("URL", text: $draft.url, prompt: Text("Optional")).verbatim(.URL).accessibilityIdentifier("form.metaurl") }
            labeled("Tags") { TextField("Tags", text: $draft.tags, prompt: Text("Separated by commas")).verbatim().accessibilityIdentifier("form.tags") }
            labeled("Aliases") { TextField("Aliases", text: $draft.aliases, prompt: Text("Separated by commas")).verbatim().accessibilityIdentifier("form.aliases") }
            Toggle("Hide from List", isOn: $draft.hidden).accessibilityIdentifier("form.hidden")
        }
    }

    private func labeled<V: View>(_ label: String, @ViewBuilder _ content: () -> V) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.subheadline).foregroundStyle(.secondary).accessibilityHidden(true)
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    // MARK: Saving

    /// `saving` is set before anything can suspend, so a second tap finds it set.
    private func save(overwrite: Bool) {
        guard !saving, ready, problem == nil else { return }
        saving = true
        error = ""
        focus = nil
        Task {
            do {
                if let base { try await update(base, overwrite) } else { try await create() }
            } catch APIError.appLocked {
                saving = false
                error = "The app locked before this was saved. Unlock it and save again."
                return
            } catch {
                saving = false
                if conflict { return }
                self.error = error is CancellationError ? "Saving was interrupted. Check the entry before you save again." : error.localizedDescription
                return
            }
            // `saving` stays set: the form is done and only waits to disappear.
            let name = editing ?? draft.trimmedName
            close()
            vault.say(editing == nil ? "Added" : "Saved", name)
        }
    }

    private func create() async throws {
        let name = draft.trimmedName
        if unsure, (try? await vault.current(name)) != nil {
            // The earlier attempt did reach the server. Only the same entry counts as saved.
            if try await vault.read(name).payload == draft.payload(fields) { return }
            unsure = false
            throw Problem(text: "A secret with this name already exists, with another value.")
        }
        do { try await vault.create(name, draft.createBody(fields)) } catch {
            if case .http(_, _)? = error as? APIError {} else { unsure = true }
            throw error
        }
    }

    private func update(_ original: Record, _ overwrite: Bool) async throws {
        let name = original.meta.name
        let payload = draft.payload(fields), patch = draft.patchBody(original.meta)
        var put = payload != original.payload
        if !put, patch == nil { return }
        let now = try await vault.current(name)
        if now.version != original.version {
            // Either someone else wrote, or our own write arrived although its answer did not.
            if put, try await vault.read(name).payload == payload { put = false }
            else if !overwrite { conflict = true; throw CancellationError() }
        }
        let was = original.meta
        if patch != nil, !overwrite, (now.description, now.service, now.env, now.url) != (was.description, was.service, was.env, was.url)
            || now.tags != was.tags || now.aliases != was.aliases {
            conflict = true
            throw CancellationError()
        }
        if put { base?.version = try await vault.put(name, payload) } else { base?.version = now.version }
        // Written. If the metadata below fails, saving again must not write the value twice.
        base?.payload = payload
        if let patch { try await vault.patch(name, patch) }
    }
}
