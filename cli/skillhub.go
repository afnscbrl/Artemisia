package cli

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/afnscbrl/Norma/skill"
)

// skillHub wraps the loaded skill registry with usage tracking and support for
// operator-added ephemeral skills for the current session.
type skillHub struct {
	reg *skill.Registry

	mu        sync.Mutex
	ephemeral map[string]bool
	uses      map[string]int
	last      map[string]time.Time
}

func newSkillHub(reg *skill.Registry) *skillHub {
	h := &skillHub{
		reg:       reg,
		ephemeral: map[string]bool{},
		uses:      map[string]int{},
		last:      map[string]time.Time{},
	}
	if reg != nil {
		reg.OnInvoke = h.onInvoke
	}
	return h
}

func (h *skillHub) onInvoke(s skill.Skill) string {
	if h == nil {
		return ""
	}
	h.mu.Lock()
	h.uses[s.Name]++
	h.last[s.Name] = time.Now()
	h.mu.Unlock()
	return ""
}

func (h *skillHub) List() []skill.Skill {
	if h == nil || h.reg == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.reg.List()
}

// Names returns the registered skill names (sorted).
func (h *skillHub) Names() []string {
	if h == nil || h.reg == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	list := h.reg.List()
	out := make([]string, 0, len(list))
	for _, s := range list {
		if h.reg.Blocked(s.Name) {
			continue
		}
		out = append(out, s.Name)
	}
	sort.Strings(out)
	return out
}

// Hint renders the available skills as "- name: description" lines for the
// planner/worker prompts.
func (h *skillHub) Hint() string {
	if h == nil || h.reg == nil {
		return ""
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	var b strings.Builder
	shown := 0
	for _, s := range h.reg.List() {
		if h.reg.Blocked(s.Name) {
			continue
		}
		if shown >= maxReminderSkills {
			break
		}
		fmt.Fprintf(&b, "- %s: %s\n", s.Name, skillReminderDesc(s))
		shown++
	}
	return strings.TrimSpace(b.String())
}

// Blocked reports whether a skill is blocked for this session. The registry is
// shared by the live session, planner/worker sessions and their reminders.
func (h *skillHub) Blocked(name string) bool {
	if h == nil || h.reg == nil {
		return false
	}
	return h.reg.Blocked(name)
}

// BlockAllActive reports whether every skill is blocked.
func (h *skillHub) BlockAllActive() bool {
	if h == nil || h.reg == nil {
		return false
	}
	return h.reg.BlockAllActive()
}

// BlockAll blocks every skill for this session; UnblockAll clears the global
// and per-skill blocks.
func (h *skillHub) BlockAll() {
	if h != nil && h.reg != nil {
		h.reg.BlockAll()
	}
}

func (h *skillHub) UnblockAll() {
	if h != nil && h.reg != nil {
		h.reg.UnblockAll()
	}
}

func (h *skillHub) Block(name string) {
	if h != nil && h.reg != nil {
		h.reg.Block(name)
	}
}

func (h *skillHub) Unblock(name string) {
	if h != nil && h.reg != nil {
		h.reg.Unblock(name)
	}
}

// ToggleBlock flips one skill's blocked state and returns the new state.
func (h *skillHub) ToggleBlock(name string) bool {
	if h == nil || h.reg == nil || strings.TrimSpace(name) == "" {
		return false
	}
	if h.reg.BlockAllActive() {
		return true
	}
	if h.reg.Blocked(name) {
		h.reg.Unblock(name)
		return false
	}
	h.reg.Block(name)
	return true
}

// ToggleBlockAll flips the global block and returns the new state. Turning it
// off clears per-skill blocks as well.
func (h *skillHub) ToggleBlockAll() bool {
	if h == nil || h.reg == nil {
		return false
	}
	if h.reg.BlockAllActive() {
		h.reg.UnblockAll()
		return false
	}
	h.reg.BlockAll()
	return true
}

func (h *skillHub) IsEphemeral(name string) bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ephemeral[name]
}

// AddEphemeral registers a session-only skill. It becomes invokable immediately
// through the Skill tool; its name is surfaced in the per-turn reminder so the
// model discovers it even though the static skill listing was built at startup.
func (h *skillHub) AddEphemeral(name, description, instructions string) error {
	if h == nil || h.reg == nil {
		return fmt.Errorf("skills are unavailable")
	}
	name = strings.TrimSpace(name)
	description = strings.TrimSpace(description)
	instructions = strings.TrimSpace(instructions)
	if name == "" {
		return fmt.Errorf("skill name is required")
	}
	if strings.ContainsAny(name, " \t/\\") {
		return fmt.Errorf("skill name must not contain spaces or slashes")
	}
	if instructions == "" {
		return fmt.Errorf("skill instructions are required")
	}
	h.mu.Lock()
	h.reg.Add(skill.Skill{Name: name, Description: description, Instructions: instructions})
	h.ephemeral[name] = true
	h.mu.Unlock()
	return nil
}

type skillUse struct {
	Name  string
	Count int
	Last  time.Time
}

// Used returns the skills invoked in this session, most-used first.
func (h *skillHub) Used() []skillUse {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]skillUse, 0, len(h.uses))
	for name, n := range h.uses {
		out = append(out, skillUse{Name: name, Count: n, Last: h.last[name]})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func (h *skillHub) Uses(name string) int {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.uses[name]
}

const (
	maxReminderSkills    = 40
	maxReminderSkillDesc = 160
)

// Reminder lists the available skills (so the per-turn system reminder keeps them
// salient) plus any operator-added ephemeral skills. It is re-injected by the
// harness on every model call within a turn.
func (h *skillHub) Reminder() string {
	if h == nil || h.reg == nil {
		return ""
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	var b strings.Builder
	var loaded []skill.Skill
	for _, s := range h.reg.List() {
		if h.ephemeral[s.Name] || h.reg.Blocked(s.Name) {
			continue
		}
		loaded = append(loaded, s)
	}
	if len(loaded) > 0 {
		b.WriteString("## Available skills\n")
		b.WriteString("You MUST invoke the matching skill with the Skill tool before using any other tool when the task matches one.\n")
		for i, s := range loaded {
			if i >= maxReminderSkills {
				break
			}
			fmt.Fprintf(&b, "- %s: %s\n", s.Name, skillReminderDesc(s))
		}
	}

	if len(h.ephemeral) > 0 {
		names := make([]string, 0, len(h.ephemeral))
		for name := range h.ephemeral {
			if h.reg.Blocked(name) {
				continue
			}
			names = append(names, name)
		}
		sort.Strings(names)
		if len(names) > 0 {
			if b.Len() > 0 {
				b.WriteString("\n")
			}
			b.WriteString("## Ephemeral skills (operator-added this session)\n")
			for _, name := range names {
				desc := ""
				if s, ok := h.reg.Get(name); ok {
					desc = skillReminderDesc(s)
				}
				fmt.Fprintf(&b, "- %s: %s\n", name, desc)
			}
		}
	}

	if b.Len() == 0 {
		return ""
	}
	b.WriteString("\nUse the Skill tool with the exact name to load one.")
	return b.String()
}

// skillReminderDesc flattens and truncates a skill description for the per-turn
// reminder so a large registry cannot inflate the context.
func skillReminderDesc(s skill.Skill) string {
	desc := s.Description
	if strings.TrimSpace(desc) == "" {
		desc = s.WhenToUse
	}
	desc = strings.Join(strings.Fields(desc), " ")
	return truncate(desc, maxReminderSkillDesc)
}
