package intercept

import (
	"fmt"

	"github.com/Autumn-27/artex/program"
)

// MatchProgramTools refuses a Bash call that runs a tool the active programme
// profile forbids (forbid_tools), such as an automated scanner a programme
// bans. The walk is the one deny argv rules use: it sees through compound
// commands, wrappers (sudo, env, timeout, xargs …), sh -c and eval, and
// matches the program's basename, so /opt/bin/nuclei is nuclei. A word built
// at run time that may expand to a forbidden name asks a person instead.
//
// Documented limit, shared with argv rules: code another interpreter runs
// (python3 -c "os.system('nuclei')") and script files are not read.
func (i *Interceptor) MatchProgramTools(toolName string, input []byte) (Decision, bool) {
	prof := program.MustActive()
	if prof == nil || len(prof.ForbidTools) == 0 {
		return Decision{}, false
	}
	if inner, innerInput, ok := UnwrapExtraTool(toolName, input); ok {
		toolName, input = inner, innerInput
	}
	if toolName != "Bash" {
		return Decision{}, false
	}
	f, _, ok := parseBashCommand(input)
	if !ok {
		return Decision{}, false
	}
	possible := ""
	for _, tool := range prof.ForbidTools {
		switch argvCompoundMatchFile([]string{tool}, f) {
		case argvMatched:
			return Decision{
				Action:    "deny",
				RuleName:  "[built-in] programme forbids " + tool,
				HumanOnly: true,
				Message: fmt.Sprintf("Programme profile %q forbids running %s against its targets. "+
					"Do not retry it under another name or through another tool; test by hand instead.", prof.Name, tool),
			}, true
		case argvPossible:
			if possible == "" {
				possible = tool
			}
		}
	}
	if possible != "" {
		return Decision{
			Action:    "ask",
			RuleName:  "[built-in] programme forbids " + possible,
			HumanOnly: true,
			Message: fmt.Sprintf("Programme profile %q forbids %s, and this command builds a program name at run time that may be it. "+
				"A person must approve it.", prof.Name, possible),
		}, true
	}
	return Decision{}, false
}
