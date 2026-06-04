//go:build windows

package firewall

import (
	"fmt"
	"hash/crc32"
	"path/filepath"
	"strings"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"

	"stopnet/internal/elevate"
	"stopnet/internal/model"
	"stopnet/internal/scanner"
)

const (
	netFwActionBlock int32 = 0
	netFwRuleDirOut  int32 = 2
)

func (s *service) BlockExecutable(path string) model.ActionResult {
	if !elevate.IsAdministrator() {
		return failResult(path, "CheckAdministrator", fmt.Errorf("administrator privileges are required to add firewall rules"))
	}

	normalized, err := scanner.NormalizePath(path)
	if err != nil {
		return failResult(path, "NormalizePath", err)
	}
	if !scanner.IsExecutableFile(normalized) {
		return model.ActionResult{
			Target:  normalized,
			Status:  "skipped",
			Step:    "ValidateExecutable",
			Message: "path is not an .exe file",
		}
	}

	existingRules, err := s.ListManagedRules()
	if err != nil {
		return failResult(normalized, "ListManagedRules", err)
	}
	for _, rule := range existingRules {
		if strings.EqualFold(rule.ApplicationPath, normalized) {
			return model.ActionResult{
				Target:  normalized,
				Status:  "exists",
				Step:    "ListManagedRules",
				Message: "blocking rule already exists",
			}
		}
	}

	var ruleName string
	err = s.withRules(func(rules *ole.IDispatch) error {
		ruleDisp, builtRuleName, buildErr := s.buildRule(normalized, existingRules)
		if buildErr != nil {
			return buildErr
		}
		ruleName = builtRuleName
		defer ruleDisp.Release()

		if _, addErr := oleutil.CallMethod(rules, "Add", ruleDisp); addErr != nil {
			return stepError{
				Step: "Rules.Add",
				Err:  fmt.Errorf("rule=%q path=%q: %w", ruleName, normalized, addErr),
			}
		}
		return nil
	})
	if err != nil {
		return failResult(normalized, errorStep(err), err)
	}

	return model.ActionResult{
		Target:  normalized,
		Status:  "success",
		Step:    "block",
		Message: fmt.Sprintf("blocking rule created: %s", ruleName),
	}
}

func (s *service) BlockExecutables(paths []string) []model.ActionResult {
	results := make([]model.ActionResult, 0, len(paths))
	for _, path := range paths {
		results = append(results, s.BlockExecutable(path))
	}
	return results
}

func (s *service) UnblockExecutable(path string) model.ActionResult {
	if !elevate.IsAdministrator() {
		return failResult(path, "CheckAdministrator", fmt.Errorf("administrator privileges are required to remove firewall rules"))
	}

	normalized, err := scanner.NormalizePath(path)
	if err != nil {
		return failResult(path, "NormalizePath", err)
	}

	rule, err := s.findManagedRuleByPath(normalized)
	if err != nil {
		return failResult(normalized, "FindManagedRuleByPath", err)
	}
	if rule == nil {
		return model.ActionResult{
			Target:  normalized,
			Status:  "skipped",
			Step:    "FindManagedRuleByPath",
			Message: "no managed rule found",
		}
	}

	if err := s.RemoveRuleByName(rule.Name); err != nil {
		return failResult(normalized, "RemoveRuleByName", err)
	}
	return model.ActionResult{
		Target:  normalized,
		Status:  "success",
		Step:    "unblock",
		Message: "blocking rule removed",
	}
}

func (s *service) UnblockByDirectory(dir string, recursive bool) []model.ActionResult {
	if !elevate.IsAdministrator() {
		return []model.ActionResult{failResult(dir, "CheckAdministrator", fmt.Errorf("administrator privileges are required to remove firewall rules"))}
	}

	normalized, err := scanner.NormalizePath(dir)
	if err != nil {
		return []model.ActionResult{failResult(dir, "NormalizePath", err)}
	}

	info, err := s.ListManagedRules()
	if err != nil {
		return []model.ActionResult{failResult(normalized, "ListManagedRules", err)}
	}

	results := make([]model.ActionResult, 0)
	for _, rule := range info {
		if !scanner.IsWithinDirectory(rule.ApplicationPath, normalized) {
			continue
		}
		if !recursive {
			parent := filepath.Dir(rule.ApplicationPath)
			if !strings.EqualFold(filepath.Clean(parent), normalized) {
				continue
			}
		}
		if err := s.RemoveRuleByName(rule.Name); err != nil {
			results = append(results, failResult(rule.ApplicationPath, "RemoveRuleByName", err))
			continue
		}
		results = append(results, model.ActionResult{
			Target:  rule.ApplicationPath,
			Status:  "success",
			Step:    "unblock",
			Message: "blocking rule removed",
		})
	}

	if len(results) == 0 {
		results = append(results, model.ActionResult{
			Target:  normalized,
			Status:  "skipped",
			Step:    "ListManagedRules",
			Message: "no managed rules found in directory",
		})
	}

	return results
}

func (s *service) ListManagedRules() ([]model.RuleInfo, error) {
	if !elevate.IsAdministrator() {
		return nil, fmt.Errorf("administrator privileges are required to enumerate managed firewall rules")
	}

	var rulesInfo []model.RuleInfo
	err := s.withRules(func(rules *ole.IDispatch) error {
		return oleutil.ForEach(rules, func(itemVar *ole.VARIANT) error {
			defer itemVar.Clear()

			item := itemVar.ToIDispatch()
			if item == nil {
				return nil
			}
			defer item.Release()

			info, err := readRuleInfo(item)
			if err != nil {
				return stepError{Step: "ReadRuleInfo", Err: err}
			}
			if !isManagedOutboundBlockRule(info) {
				return nil
			}
			rulesInfo = append(rulesInfo, info)
			return nil
		})
	})

	return rulesInfo, err
}

func (s *service) RemoveRuleByName(name string) error {
	if !elevate.IsAdministrator() {
		return fmt.Errorf("administrator privileges are required to remove firewall rules")
	}

	return s.withRules(func(rules *ole.IDispatch) error {
		if _, err := oleutil.CallMethod(rules, "Remove", name); err != nil {
			return stepError{
				Step: "Rules.Remove",
				Err:  fmt.Errorf("rule=%q: %w", name, err),
			}
		}
		return nil
	})
}

func (s *service) findManagedRuleByPath(path string) (*model.RuleInfo, error) {
	rules, err := s.ListManagedRules()
	if err != nil {
		return nil, err
	}
	for _, rule := range rules {
		if strings.EqualFold(rule.ApplicationPath, path) {
			copyRule := rule
			return &copyRule, nil
		}
	}
	return nil, nil
}

func (s *service) buildRule(path string, existingRules []model.RuleInfo) (*ole.IDispatch, string, error) {
	ruleName, err := s.makeRuleName(path, existingRules)
	if err != nil {
		return nil, "", stepError{Step: "BuildRuleName", Err: err}
	}

	ruleObj, err := oleutil.CreateObject("HNetCfg.FWRule")
	if err != nil {
		return nil, ruleName, stepError{Step: "CreateObject(HNetCfg.FWRule)", Err: err}
	}
	defer ruleObj.Release()

	ruleDisp, err := ruleObj.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return nil, ruleName, stepError{Step: "QueryInterface(IDispatch)", Err: err}
	}

	if _, err = oleutil.PutProperty(ruleDisp, "Name", ruleName); err != nil {
		ruleDisp.Release()
		return nil, ruleName, stepError{Step: "PutProperty(Name)", Err: err}
	}
	if _, err = oleutil.PutProperty(ruleDisp, "ApplicationName", path); err != nil {
		ruleDisp.Release()
		return nil, ruleName, stepError{Step: "PutProperty(ApplicationName)", Err: err}
	}
	if _, err = oleutil.PutProperty(ruleDisp, "Action", netFwActionBlock); err != nil {
		ruleDisp.Release()
		return nil, ruleName, stepError{Step: "PutProperty(Action)", Err: err}
	}
	if _, err = oleutil.PutProperty(ruleDisp, "Direction", netFwRuleDirOut); err != nil {
		ruleDisp.Release()
		return nil, ruleName, stepError{Step: "PutProperty(Direction)", Err: err}
	}
	if _, err = oleutil.PutProperty(ruleDisp, "Enabled", true); err != nil {
		ruleDisp.Release()
		return nil, ruleName, stepError{Step: "PutProperty(Enabled)", Err: err}
	}

	return ruleDisp, ruleName, nil
}

func (s *service) makeRuleName(path string, rules []model.RuleInfo) (string, error) {
	baseName := managedRuleName(path)

	for _, rule := range rules {
		if strings.EqualFold(rule.ApplicationPath, path) {
			return rule.Name, nil
		}
		if strings.EqualFold(rule.Name, baseName) {
			return managedRuleNameWithSuffix(path), nil
		}
	}

	return baseName, nil
}

func (s *service) withRules(fn func(rules *ole.IDispatch) error) error {
	if err := ole.CoInitializeEx(0, ole.COINIT_APARTMENTTHREADED); err != nil {
		if oleErr, ok := err.(*ole.OleError); !ok || oleErr.Code() != 0x00000001 {
			return stepError{Step: "CoInitializeEx", Err: err}
		}
	}
	defer ole.CoUninitialize()

	policyObj, err := oleutil.CreateObject("HNetCfg.FwPolicy2")
	if err != nil {
		return stepError{Step: "CreateObject(HNetCfg.FwPolicy2)", Err: err}
	}
	defer policyObj.Release()

	policy, err := policyObj.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return stepError{Step: "QueryInterface(FwPolicy2)", Err: err}
	}
	defer policy.Release()

	rulesVar, err := oleutil.GetProperty(policy, "Rules")
	if err != nil {
		return stepError{Step: "GetProperty(Rules)", Err: err}
	}
	defer rulesVar.Clear()

	rules := rulesVar.ToIDispatch()
	if rules == nil {
		return stepError{Step: "GetProperty(Rules)", Err: fmt.Errorf("rules collection is nil")}
	}
	defer rules.Release()

	return fn(rules)
}

func readRuleInfo(item *ole.IDispatch) (model.RuleInfo, error) {
	name, err := getStringProperty(item, "Name")
	if err != nil {
		return model.RuleInfo{}, err
	}
	appPath, err := getStringProperty(item, "ApplicationName")
	if err != nil {
		return model.RuleInfo{}, err
	}
	enabled, err := getBoolProperty(item, "Enabled")
	if err != nil {
		return model.RuleInfo{}, err
	}
	direction, err := getIntProperty(item, "Direction")
	if err != nil {
		return model.RuleInfo{}, err
	}
	action, err := getIntProperty(item, "Action")
	if err != nil {
		return model.RuleInfo{}, err
	}

	return model.RuleInfo{
		Name:            name,
		ApplicationPath: appPath,
		Enabled:         enabled,
		Direction:       directionLabel(direction),
		Action:          actionLabel(action),
	}, nil
}

func getStringProperty(item *ole.IDispatch, name string) (string, error) {
	v, err := oleutil.GetProperty(item, name)
	if err != nil {
		return "", err
	}
	defer v.Clear()
	return strings.TrimSpace(fmt.Sprint(v.Value())), nil
}

func getBoolProperty(item *ole.IDispatch, name string) (bool, error) {
	v, err := oleutil.GetProperty(item, name)
	if err != nil {
		return false, err
	}
	defer v.Clear()
	switch value := v.Value().(type) {
	case bool:
		return value, nil
	default:
		return value != nil && strings.EqualFold(fmt.Sprint(value), "true"), nil
	}
}

func getIntProperty(item *ole.IDispatch, name string) (int32, error) {
	v, err := oleutil.GetProperty(item, name)
	if err != nil {
		return 0, err
	}
	defer v.Clear()
	return int32(v.Val), nil
}

func isManagedOutboundBlockRule(info model.RuleInfo) bool {
	return strings.HasPrefix(info.Name, model.ManagedRulePrefix) &&
		strings.EqualFold(info.Direction, "Outbound") &&
		strings.EqualFold(info.Action, "Block")
}

func managedRuleName(path string) string {
	return fmt.Sprintf("%s %s", model.ManagedRulePrefix, filepath.Base(path))
}

func managedRuleNameWithSuffix(path string) string {
	return fmt.Sprintf("%s %s #%08x", model.ManagedRulePrefix, filepath.Base(path), crc32.ChecksumIEEE([]byte(strings.ToLower(path))))
}

func directionLabel(direction int32) string {
	if direction == netFwRuleDirOut {
		return "Outbound"
	}
	return fmt.Sprintf("Unknown(%d)", direction)
}

func actionLabel(action int32) string {
	if action == netFwActionBlock {
		return "Block"
	}
	return fmt.Sprintf("Unknown(%d)", action)
}

type stepError struct {
	Step string
	Err  error
}

func (e stepError) Error() string {
	return fmt.Sprintf("%s: %v", e.Step, e.Err)
}

func (e stepError) Unwrap() error {
	return e.Err
}

func errorStep(err error) string {
	var stepErr stepError
	if ok := AsStepError(err, &stepErr); ok {
		return stepErr.Step
	}
	return "Unknown"
}

func AsStepError(err error, target *stepError) bool {
	for err != nil {
		candidate, ok := err.(stepError)
		if ok {
			*target = candidate
			return true
		}
		unwrapper, ok := err.(interface{ Unwrap() error })
		if !ok {
			break
		}
		err = unwrapper.Unwrap()
	}
	return false
}

func failResult(target, step string, err error) model.ActionResult {
	return model.ActionResult{
		Target:  target,
		Status:  "error",
		Step:    step,
		Message: err.Error(),
	}
}
