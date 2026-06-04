//go:build windows

package firewall

import (
	"errors"
	"testing"

	"stopnet/internal/model"
)

func TestManagedRuleName(t *testing.T) {
	got := managedRuleName(`C:\Tools\demo.exe`)
	want := `[Forbidden]- demo.exe`
	if got != want {
		t.Fatalf("managedRuleName() = %q, want %q", got, want)
	}
}

func TestManagedRuleNameWithSuffix(t *testing.T) {
	got := managedRuleNameWithSuffix(`C:\Tools\demo.exe`)
	if got == `[Forbidden]- demo.exe` {
		t.Fatal("managedRuleNameWithSuffix() should append a stable suffix")
	}
}

func TestIsManagedOutboundBlockRule(t *testing.T) {
	tests := []struct {
		name string
		rule model.RuleInfo
		want bool
	}{
		{
			name: "managed outbound block",
			rule: model.RuleInfo{
				Name:            `[Forbidden]- demo.exe`,
				ApplicationPath: `C:\Tools\demo.exe`,
				Enabled:         true,
				Direction:       "Outbound",
				Action:          "Block",
			},
			want: true,
		},
		{
			name: "wrong prefix",
			rule: model.RuleInfo{
				Name:      `OtherRule`,
				Direction: "Outbound",
				Action:    "Block",
			},
			want: false,
		},
		{
			name: "wrong direction",
			rule: model.RuleInfo{
				Name:      `[Forbidden]- demo.exe`,
				Direction: "Inbound",
				Action:    "Block",
			},
			want: false,
		},
		{
			name: "wrong action",
			rule: model.RuleInfo{
				Name:      `[Forbidden]- demo.exe`,
				Direction: "Outbound",
				Action:    "Allow",
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isManagedOutboundBlockRule(tt.rule); got != tt.want {
				t.Fatalf("isManagedOutboundBlockRule() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestDirectionAndActionLabel(t *testing.T) {
	if got := directionLabel(netFwRuleDirOut); got != "Outbound" {
		t.Fatalf("directionLabel() = %q, want %q", got, "Outbound")
	}
	if got := actionLabel(netFwActionBlock); got != "Block" {
		t.Fatalf("actionLabel() = %q, want %q", got, "Block")
	}
}

func TestErrorStep(t *testing.T) {
	err := stepError{Step: "Rules.Add", Err: errors.New("boom")}
	if got := errorStep(err); got != "Rules.Add" {
		t.Fatalf("errorStep() = %q, want %q", got, "Rules.Add")
	}
}
