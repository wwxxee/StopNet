//go:build !windows

package firewall

import (
	"errors"

	"stopnet/internal/model"
)

func (s *service) BlockExecutable(path string) model.ActionResult {
	return model.ActionResult{Target: path, Status: "error", Message: "Windows only"}
}

func (s *service) BlockExecutables(paths []string) []model.ActionResult {
	results := make([]model.ActionResult, 0, len(paths))
	for _, path := range paths {
		results = append(results, s.BlockExecutable(path))
	}
	return results
}

func (s *service) UnblockExecutable(path string) model.ActionResult {
	return model.ActionResult{Target: path, Status: "error", Message: "Windows only"}
}

func (s *service) UnblockByDirectory(dir string, recursive bool) []model.ActionResult {
	return []model.ActionResult{{Target: dir, Status: "error", Message: "Windows only"}}
}

func (s *service) ListManagedRules() ([]model.RuleInfo, error) {
	return nil, errors.New("Windows only")
}

func (s *service) RemoveRuleByName(name string) error {
	return errors.New("Windows only")
}
