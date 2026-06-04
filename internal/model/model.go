package model

const ManagedRulePrefix = "[Forbidden]-"

type RuleInfo struct {
	Name            string
	ApplicationPath string
	Enabled         bool
	Direction       string
	Action          string
}

type ActionResult struct {
	Target  string
	Status  string
	Step    string
	Message string
}

type ScanOptions struct {
	Recursive bool
}
