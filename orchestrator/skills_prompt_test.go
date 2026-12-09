package orchestrator

import (
	"strings"
	"testing"
)

func TestSkillsHintReachesPlannerAndWorker(t *testing.T) {
	o := newSteerOrch(t, &fakeProvider{})
	o.opts.SkillsHint = "- codeaudit: white-box source audit\n- rea: reverse engineering"
	o.opts.SkillNames = []string{"codeaudit", "rea"}

	if in := o.plannerInput(); !strings.Contains(in, "Available skills") || !strings.Contains(in, "codeaudit") {
		t.Fatalf("planner input missing the skills hint:\n%s", in)
	}

	ws := o.workerSystem(Intent{Summary: "invoke codeaudit on the repo"})
	if !strings.Contains(ws, "Skill tool") || !strings.Contains(ws, "codeaudit") || !strings.Contains(ws, "FIRST") {
		t.Fatalf("worker prompt did not require the matching skill:\n%s", ws)
	}

	ws2 := o.workerSystem(Intent{Summary: "probe the login endpoint"})
	if !strings.Contains(ws2, "If this intent matches one of these skills") {
		t.Fatalf("worker prompt missing the generic skill directive:\n%s", ws2)
	}

	// A short skill name must not match inside a longer word.
	if mentionsSkill("read the source", "rea") {
		t.Fatal(`"rea" matched inside "read"`)
	}
	if !mentionsSkill("use rea on the binary", "rea") || !mentionsSkill("Skill(api-security) first", "api-security") {
		t.Fatal("expected whole-word skill matches")
	}
	ws3 := o.workerSystem(Intent{Summary: "read the source"})
	if strings.Contains(ws3, `This intent references the "rea" skill`) {
		t.Fatalf("false-positive skill match:\n%s", ws3)
	}
}
