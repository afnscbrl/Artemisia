package cli

import (
	"fmt"
	"sort"
	"strings"
)

func sortEndpoints(items []Endpoint) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Asset != items[j].Asset {
			return items[i].Asset < items[j].Asset
		}
		if items[i].Path != items[j].Path {
			return items[i].Path < items[j].Path
		}
		return items[i].Method < items[j].Method
	})
}

func sortInputs(items []Input) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Direction != items[j].Direction {
			return items[i].Direction < items[j].Direction
		}
		if items[i].Name != items[j].Name {
			return items[i].Name < items[j].Name
		}
		return items[i].Endpoint < items[j].Endpoint
	})
}

func (m *tuiModel) renderEndpoints() string {
	items := append([]Endpoint(nil), m.endpoints...)
	sortEndpoints(items)
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %s\n\n", stHeading.Render("Endpoints"), stMuted.Render(fmt.Sprintf("%d mapped", len(items))))
	if len(items) == 0 {
		return b.String() + stMuted.Render("No endpoints mapped yet. The agent records them with the RecordEndpoint tool.")
	}
	fmt.Fprintf(&b, "%-7s %-22s %-34s %-10s %-24s %s\n", "METHOD", "ASSET", "PATH", "AUTH", "PARAMS", "SOURCE")
	b.WriteString(stMuted.Render(strings.Repeat("─", maxInt(20, m.viewport.Width-2))) + "\n")
	for _, e := range items {
		source := e.File
		if e.Line > 0 {
			source = fmt.Sprintf("%s:%d", e.File, e.Line)
		}
		fmt.Fprintf(&b, "%-7s %-22s %-34s %-10s %-24s %s\n",
			truncate(strings.ToUpper(e.Method), 7),
			truncate(orNone(e.Asset), 22),
			truncate(e.Path, 34),
			truncate(orDefault(e.Auth, "unknown"), 10),
			truncate(strings.Join(e.Params, ","), 24),
			truncate(source, 40))
	}
	return b.String()
}

func (m *tuiModel) renderInputs() string {
	items := append([]Input(nil), m.inputs...)
	sortInputs(items)
	direct, indirect, triaged := 0, 0, 0
	for _, in := range items {
		if strings.EqualFold(in.Direction, "indirect") {
			indirect++
		} else {
			direct++
		}
		if inputTriaged(in) {
			triaged++
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %s\n\n", stHeading.Render("Inputs"),
		stMuted.Render(fmt.Sprintf("%d mapped · %d direct · %d indirect · %d triaged", len(items), direct, indirect, triaged)))
	if len(items) == 0 {
		return b.String() + stMuted.Render("No inputs mapped yet. The agent records them with the RecordInput tool.")
	}
	fmt.Fprintf(&b, "%-9s %-8s %-22s %-28s %-12s %-22s %s\n", "DIRECTION", "TYPE", "NAME", "ENDPOINT", "STATUS", "SOURCE", "SINK")
	b.WriteString(stMuted.Render(strings.Repeat("─", maxInt(20, m.viewport.Width-2))) + "\n")
	cursor := m.inputCursor
	if cursor >= len(items) {
		cursor = len(items) - 1
	}
	if cursor < 0 {
		cursor = 0
	}
	for i, in := range items {
		source := in.File
		if in.Line > 0 {
			source = fmt.Sprintf("%s:%d", in.File, in.Line)
		}
		line := fmt.Sprintf("%-9s %-8s %-22s %-28s %-12s %-22s %s",
			truncate(in.Direction, 9),
			truncate(orDefault(in.Type, "other"), 8),
			truncate(in.Name, 22),
			truncate(orNone(in.Endpoint), 28),
			truncate(orDefault(in.Status, "mapped"), 12),
			truncate(source, 22),
			truncate(orNone(in.Sink), 30))
		if i == cursor {
			b.WriteString(stAccent.Render("› ") + stAccent.Render(line) + "\n")
			continue
		}
		b.WriteString("  " + line + "\n")
	}
	b.WriteString("\n" + stMuted.Render("↑/↓: select · enter: view the input's source flow"))
	return b.String()
}

func (m *tuiModel) renderInputFlow(in *Input) string {
	if in == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %s\n", stHeading.Render(in.Name), stMuted.Render("["+in.Direction+" · "+orDefault(in.Type, "other")+" · status="+orDefault(in.Status, "mapped")+"]"))
	if in.Endpoint != "" {
		fmt.Fprintf(&b, "%s %s\n", stMuted.Render("endpoint:"), in.Endpoint)
	}
	fmt.Fprintf(&b, "%s %s\n", stMuted.Render("source:  "), location(in.File, in.Line))
	if in.Sink != "" || in.SinkFile != "" {
		sink := in.Sink
		if in.SinkFile != "" {
			if sink != "" {
				sink += " "
			}
			sink += "(" + location(in.SinkFile, in.SinkLine) + ")"
		}
		fmt.Fprintf(&b, "%s %s\n", stMuted.Render("sink:    "), sink)
	}
	if in.Description != "" {
		fmt.Fprintf(&b, "%s %s\n", stMuted.Render("about:   "), truncate(in.Description, maxInt(20, m.width-12)))
	}
	if in.Notes != "" {
		fmt.Fprintf(&b, "%s %s\n", stMuted.Render("notes:   "), truncate(in.Notes, maxInt(20, m.width-12)))
	}

	b.WriteString("\n" + stHeading.Render("Flow (source → sink)") + "\n")
	if len(in.Flow) == 0 {
		fmt.Fprintf(&b, "  1. %s  %s\n", location(in.File, in.Line), stMuted.Render("input enters"))
		if in.SinkFile != "" || in.Sink != "" {
			fmt.Fprintf(&b, "  2. %s  %s\n", location(in.SinkFile, in.SinkLine), orNone(in.Sink))
		}
		return b.String()
	}
	for i, step := range in.Flow {
		loc := location(step.File, step.Line)
		line := fmt.Sprintf("  %2d. %-32s", i+1, loc)
		if step.Function != "" {
			line += " " + step.Function
		}
		if step.Description != "" {
			line += " — " + step.Description
		}
		b.WriteString(truncate(line, maxInt(20, m.width-8)) + "\n")
	}
	return b.String()
}

func location(file string, line int) string {
	if strings.TrimSpace(file) == "" {
		return "?"
	}
	if line > 0 {
		return fmt.Sprintf("%s:%d", file, line)
	}
	return file
}
