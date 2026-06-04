package firewall

import "stopnet/internal/model"

type Service interface {
	BlockExecutable(path string) model.ActionResult
	BlockExecutables(paths []string) []model.ActionResult
	UnblockExecutable(path string) model.ActionResult
	UnblockByDirectory(dir string, recursive bool) []model.ActionResult
	ListManagedRules() ([]model.RuleInfo, error)
	RemoveRuleByName(name string) error
}

func NewService() Service {
	return &service{}
}

type service struct{}
