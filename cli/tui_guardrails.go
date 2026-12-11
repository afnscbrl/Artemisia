package cli

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/charmbracelet/bubbles/textinput"
)

// Guardrail groups shown in the tab.
const (
	guardGroupEgress  = "Egress & scope"
	guardGroupActions = "Actions"
	guardGroupFiles   = "Filesystem"
)

// guardRow is one editable line in the Guardrails tab. group drives the section
// headers; toggle marks a boolean row (Enter flips it), otherwise Enter opens the
// editor / add action named by key.
type guardRow struct {
	group  string
	key    string
	label  string
	value  string
	toggle bool
}

func (m *tuiModel) guardrailRows() []guardRow {
	p := m.app.policy
	if p == nil {
		return nil
	}
	upstream := ""
	if m.app.proxy != nil {
		upstream = m.app.proxy.Upstream()
	}
	return []guardRow{
		{group: guardGroupEgress, key: "scope", label: "authorized scope", value: scopeOnly(m.app.cfg)},
		{group: guardGroupEgress, key: "allow-egress", label: "egress allowlist", value: egressOnly(m.app.cfg)},
		{group: guardGroupEgress, key: "upstream", label: "egress proxy", value: orNone(upstream)},
		{group: guardGroupEgress, key: "offline", label: "offline", value: boolLabel(p.OfflineMode()), toggle: true},
		{group: guardGroupEgress, key: "strict-egress", label: "strict egress", value: boolLabel(p.StrictEgressMode()), toggle: true},
		{group: guardGroupEgress, key: "all-egress", label: "allow all-egress", value: boolLabel(p.AllEgressAllowed()), toggle: true},

		{group: guardGroupActions, key: "secrets", label: "allow secrets", value: boolLabel(p.SecretsAllowed()), toggle: true},
		{group: guardGroupActions, key: "install", label: "allow install", value: boolLabel(p.InstallAllowed()), toggle: true},
		{group: guardGroupActions, key: "allow-host", label: "allow host control", value: boolLabel(p.HostControlAllowed()), toggle: true},
		{group: guardGroupActions, key: "allow-network", label: "allow raw network", value: boolLabel(p.RawNetworkAllowed()), toggle: true},
		{group: guardGroupActions, key: "allow-exec", label: "allow inline code", value: boolLabel(p.InlineCodeAllowed()), toggle: true},

		{group: guardGroupFiles, key: "add-write", label: "+ add writable root", value: "(enter to add)"},
		{group: guardGroupFiles, key: "add-read", label: "+ add read root", value: "(enter to add)"},
	}
}

func scopeOnly(cfg Config) string {
	if len(cfg.Scope) == 0 {
		return "(loopback only)"
	}
	return strings.Join(cfg.Scope, ", ")
}

func egressOnly(cfg Config) string {
	if len(cfg.AllowEgress) == 0 {
		return "(none)"
	}
	return strings.Join(cfg.AllowEgress, ", ")
}

// editGuardrail applies the selected row: toggles booleans in place and opens a
// text editor for the scope and upstream proxy.
func (m *tuiModel) editGuardrail() {
	rows := m.guardrailRows()
	if len(rows) == 0 {
		return
	}
	if m.guardCursor < 0 {
		m.guardCursor = 0
	}
	if m.guardCursor >= len(rows) {
		m.guardCursor = len(rows) - 1
	}
	p := m.app.policy
	switch rows[m.guardCursor].key {
	case "offline":
		p.SetOffline(!p.OfflineMode())
		m.app.cfg.Offline = p.OfflineMode()
	case "strict-egress":
		p.SetStrictEgress(!p.StrictEgressMode())
		m.app.cfg.StrictEgress = p.StrictEgressMode()
	case "secrets":
		p.SetAllowSecrets(!p.SecretsAllowed())
		m.app.cfg.AllowSecrets = p.SecretsAllowed()
	case "install":
		p.SetAllowInstall(!p.InstallAllowed())
		m.app.cfg.AllowInstall = p.InstallAllowed()
	case "allow-host":
		p.SetAllowHostControl(!p.HostControlAllowed())
		m.app.cfg.AllowHostControl = p.HostControlAllowed()
	case "allow-network":
		p.SetAllowRawNetwork(!p.RawNetworkAllowed())
		m.app.cfg.AllowRawNetwork = p.RawNetworkAllowed()
	case "allow-exec":
		p.SetAllowInlineCode(!p.InlineCodeAllowed())
		m.app.cfg.AllowInlineCode = p.InlineCodeAllowed()
	case "all-egress":
		p.SetAllowAllEgress(!p.AllEgressAllowed())
		m.app.cfg.AllowAllEgress = p.AllEgressAllowed()
	case "upstream":
		initial := ""
		if m.app.proxy != nil {
			initial = m.app.proxy.Upstream()
		}
		m.openGuardEditor("Egress proxy (upstream)", "http(s)://host:port intercept proxy. Blank clears the chain.", initial, func(v string) {
			if m.app.proxy == nil {
				return
			}
			if err := m.app.proxy.SetUpstream(v); err != nil {
				m.appendActivity("guardrails: " + err.Error())
				return
			}
			m.app.cfg.Proxy = v
			m.appendActivity("guardrails: egress proxy -> " + orNone(v))
		})
		return
	case "scope":
		initial := strings.Join(m.app.cfg.Scope, ", ")
		m.openGuardEditor("Authorized scope", "Comma/space separated: host, *.host, IP/CIDR, URL, URL:port/path prefix, or !exclusion. Blank = loopback only.", initial, func(v string) {
			entries := splitScopeList(v)
			if err := p.SetEgress(entries, m.app.cfg.AllowEgress); err != nil {
				m.appendActivity("guardrails: " + err.Error())
				return
			}
			m.app.cfg.Scope = entries
			m.appendActivity("guardrails: scope -> " + scopeOnly(m.app.cfg))
		})
		return
	case "allow-egress":
		initial := strings.Join(m.app.cfg.AllowEgress, ", ")
		m.openGuardEditor("Egress allowlist", "Extra allowed targets (same forms as scope, including URL paths and !exclusions). Blank clears the extra list.", initial, func(v string) {
			entries := splitScopeList(v)
			if err := p.SetEgress(m.app.cfg.Scope, entries); err != nil {
				m.appendActivity("guardrails: " + err.Error())
				return
			}
			m.app.cfg.AllowEgress = entries
			m.appendActivity("guardrails: egress allowlist -> " + egressOnly(m.app.cfg))
		})
		return
	case "add-write":
		m.openGuardEditor("Add writable root", "Absolute path, or relative to the working directory. Tools can write under it immediately.", "", func(v string) {
			root, err := p.AddWriteRoot(v)
			if err != nil {
				m.appendActivity("guardrails: " + err.Error())
				return
			}
			m.appendActivity("guardrails: writable root added -> " + root)
		})
		return
	case "add-read":
		m.openGuardEditor("Add read root", "Absolute path, or relative to the working directory. Read/LS/Glob/Grep can use it immediately.", "", func(v string) {
			root, err := p.AddReadRoot(v)
			if err != nil {
				m.appendActivity("guardrails: " + err.Error())
				return
			}
			m.appendActivity("guardrails: read root added -> " + root)
		})
		return
	}
	updated := m.guardrailRows()
	value := ""
	if m.guardCursor < len(updated) {
		value = updated[m.guardCursor].value
	}
	m.appendActivity(fmt.Sprintf("guardrails: %s = %s", rows[m.guardCursor].label, value))
	m.refreshViewport()
}

func (m *tuiModel) openGuardEditor(title, hint, initial string, submit func(string)) {
	ti := textinput.New()
	ti.CharLimit = 4096
	ti.Width = maxInt(20, m.width-8)
	ti.SetValue(initial)
	ti.CursorEnd()
	ti.Focus()
	m.modal = &modalState{Kind: modalGuardEdit, Title: title, Body: hint, Editor: ti, OnSubmit: submit}
	m.refreshViewport()
}

func splitScopeList(s string) []string {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || unicode.IsSpace(r)
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

func boolLabel(v bool) string {
	if v {
		return "true"
	}
	return "false"
}
