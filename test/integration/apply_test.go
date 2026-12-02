package integration

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/NHAS/wag/commands"
	"github.com/NHAS/wag/internal/config"
	"github.com/NHAS/wag/internal/data"
	"github.com/NHAS/wag/pkg/control"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const webhookSecret = "0123456789abcdef0123456789abcdef"

func writeFile(t *testing.T, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	return path
}

func newKeyPair(t *testing.T) (private, public string) {
	t.Helper()

	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}

	return k.String(), k.PublicKey().String()
}

func runApply(t *testing.T, state map[string]any, extraArgs ...string) error {
	t.Helper()

	b, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}

	apply := commands.Apply()
	args := append([]string{"-file", writeFile(t, string(b)), "-socket", config.Values.Socket}, extraArgs...)
	if err := apply.FlagSet().Parse(args); err != nil {
		t.Fatal(err)
	}

	if err := apply.Check(); err != nil {
		return err
	}

	return apply.Run()
}

func devicesOf(t *testing.T, username string) []data.Device {
	t.Helper()

	devices, err := ctrl.ListDevice(username)
	if err != nil {
		t.Fatal(err)
	}

	return devices
}

func userExists(t *testing.T, username string) bool {
	t.Helper()

	users, err := ctrl.ListUsers("")
	if err != nil {
		t.Fatal(err)
	}

	return slices.ContainsFunc(users, func(u data.UserModel) bool { return u.Username == username })
}

func TestApplyCreatesDeclaredState(t *testing.T) {
	_, key := newKeyPair(t)

	state := map[string]any{
		"mode": "additive",
		"users": map[string]any{
			"apply_alice": map[string]any{"laptop": map[string]any{"publicKey": key}},
		},
		"groups": map[string]any{
			"group:apply_group": []string{"apply_alice"},
		},
		"policies": map[string]any{
			"apply_alice": map[string]any{"mfa": []string{"10.20.0.0/16"}, "public": []string{"10.30.0.1/32"}, "deny": []string{}},
		},
		"webadmins": map[string]any{
			"apply_admin": map[string]any{"initialPasswordFile": writeFile(t, "initial-password-123")},
		},
		"webhooks": map[string]any{
			"apply_hook": map[string]any{"action": "create_token", "authHeaderFile": writeFile(t, webhookSecret), "asUsername": "user"},
		},
	}

	if err := runApply(t, state); err != nil {
		t.Fatal("applying a new state should work: ", err)
	}

	if !userExists(t, "apply_alice") {
		t.Fatal("declared user should exist")
	}

	devices := devicesOf(t, "apply_alice")
	if len(devices) != 1 || devices[0].Publickey != key || devices[0].Tag != "laptop" {
		t.Fatalf("declared device should exist, got %+v", devices)
	}

	if devices[0].PresharedKey != "unset" {
		t.Fatalf("a device without a preshared key file should have no preshared key, got %q", devices[0].PresharedKey)
	}

	groups, err := ctrl.GetGroups()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(groups, func(g control.GroupData) bool {
		return g.Group == "group:apply_group" && slices.ContainsFunc(g.Members, func(m control.MemberInfo) bool { return m.Name == "apply_alice" })
	}) {
		t.Fatalf("declared group with its member should exist, got %+v", groups)
	}

	policies, err := ctrl.GetPolicies()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(policies, func(p control.PolicyData) bool {
		return p.Effects == "apply_alice" && slices.Equal(p.MfaRoutes, []string{"10.20.0.0/16"}) && slices.Equal(p.PublicRoutes, []string{"10.30.0.1/32"})
	}) {
		t.Fatalf("declared policy should exist, got %+v", policies)
	}

	admins, err := ctrl.ListAdminUsers("")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(admins, func(a data.AdminUserDTO) bool { return a.Username == "apply_admin" && a.Change }) {
		t.Fatalf("declared admin should exist and have to change the initial password, got %+v", admins)
	}

	webhooks, err := ctrl.GetWebhooks()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(webhooks, func(w data.WebhookGetResponseDTO) bool { return w.ID == "apply_hook" && w.Action == "create_token" }) {
		t.Fatalf("declared webhook should exist, got %+v", webhooks)
	}

	if err := runApply(t, state); err != nil {
		t.Fatal("applying the same state again should work: ", err)
	}

	again := devicesOf(t, "apply_alice")
	if len(again) != 1 || again[0].Address != devices[0].Address {
		t.Fatalf("applying the same state again should not recreate the device: before %+v after %+v", devices, again)
	}
}

func TestApplyReplacesDeviceWhoseKeyChanged(t *testing.T) {
	_, first := newKeyPair(t)
	_, second := newKeyPair(t)

	state := func(key string) map[string]any {
		return map[string]any{
			"mode":  "additive",
			"users": map[string]any{"apply_bob": map[string]any{"phone": map[string]any{"publicKey": key}}},
		}
	}

	if err := runApply(t, state(first)); err != nil {
		t.Fatal(err)
	}

	if err := runApply(t, state(second)); err != nil {
		t.Fatal(err)
	}

	devices := devicesOf(t, "apply_bob")
	if len(devices) != 1 || devices[0].Publickey != second {
		t.Fatalf("the device should have the new key and the old one should be gone, got %+v", devices)
	}
}

func TestApplyPresharedKeyFile(t *testing.T) {
	_, key := newKeyPair(t)

	first, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	second, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	state := func(psk wgtypes.Key) map[string]any {
		return map[string]any{
			"mode": "additive",
			"users": map[string]any{"apply_carol": map[string]any{"tablet": map[string]any{
				"publicKey":        key,
				"presharedKeyFile": writeFile(t, psk.String()+"\n"),
			}}},
		}
	}

	if err := runApply(t, state(first)); err != nil {
		t.Fatal(err)
	}

	devices := devicesOf(t, "apply_carol")
	if len(devices) != 1 || devices[0].PresharedKey != first.String() {
		t.Fatalf("the preshared key from the file should be stored, got %+v", devices)
	}

	if err := runApply(t, state(second)); err != nil {
		t.Fatal(err)
	}

	devices = devicesOf(t, "apply_carol")
	if len(devices) != 1 || devices[0].PresharedKey != second.String() {
		t.Fatalf("a changed preshared key should be applied, got %+v", devices)
	}
}

func TestApplyDryRunChangesNothing(t *testing.T) {
	state := map[string]any{
		"mode":  "additive",
		"users": map[string]any{"apply_dry_run_user": map[string]any{}},
	}

	if err := runApply(t, state, "-dry-run"); err != nil {
		t.Fatal(err)
	}

	if userExists(t, "apply_dry_run_user") {
		t.Fatal("a dry run should not create anything")
	}
}

func TestApplyAdditiveKeepsUndeclared(t *testing.T) {
	if _, err := ctrl.AddUser("apply_undeclared"); err != nil {
		t.Fatal(err)
	}

	state := map[string]any{
		"mode":  "additive",
		"users": map[string]any{"apply_declared": map[string]any{}},
	}

	if err := runApply(t, state); err != nil {
		t.Fatal(err)
	}

	if !userExists(t, "apply_undeclared") || !userExists(t, "apply_declared") {
		t.Fatal("additive mode should create what is declared and keep the rest")
	}
}

func TestApplyRefusesToDeleteEveryUser(t *testing.T) {
	if _, err := ctrl.AddUser("apply_must_survive"); err != nil {
		t.Fatal(err)
	}

	err := runApply(t, map[string]any{"mode": "authoritative", "users": map[string]any{}})
	if err == nil {
		t.Fatal("an authoritative state without any user should be refused")
	}

	if !userExists(t, "apply_must_survive") {
		t.Fatal("a refused apply should not delete anything")
	}
}

func TestApplyGeneralSettings(t *testing.T) {
	original, err := ctrl.GetGeneralSettings()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ctrl.SetGeneralSettings(original) })

	changed := original
	changed.HelpMail = "apply-test@example.com"

	if err := runApply(t, map[string]any{"generalSettings": changed}); err != nil {
		t.Fatal(err)
	}

	current, err := ctrl.GetGeneralSettings()
	if err != nil {
		t.Fatal(err)
	}

	if current.HelpMail != changed.HelpMail {
		t.Fatalf("help mail should be %q, was %q", changed.HelpMail, current.HelpMail)
	}
}

func TestApplyRejectsBadInput(t *testing.T) {
	if err := runApply(t, map[string]any{"mode": "sometimes"}); err == nil {
		t.Fatal("an unknown mode should be rejected")
	}

	if err := runApply(t, map[string]any{"not_a_section": true}); err == nil {
		t.Fatal("unknown fields should be rejected")
	}

	apply := commands.Apply()
	if err := apply.FlagSet().Parse([]string{"-socket", config.Values.Socket}); err != nil {
		t.Fatal(err)
	}
	if err := apply.Check(); err == nil {
		t.Fatal("a state file is required")
	}
}
