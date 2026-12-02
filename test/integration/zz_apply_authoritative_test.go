package integration

import "testing"

// Authoritative mode removes everything that is not declared, including what other tests created,
// so this file has to sort after the others.
func TestApplyAuthoritativeRemovesUndeclared(t *testing.T) {
	_, key := newKeyPair(t)

	if _, err := ctrl.AddUser("apply_victim"); err != nil {
		t.Fatal(err)
	}

	state := map[string]any{
		"mode":      "authoritative",
		"users":     map[string]any{"apply_keeper": map[string]any{"laptop": map[string]any{"publicKey": key}}},
		"groups":    map[string]any{"group:apply_kept": []string{"apply_keeper"}},
		"policies":  map[string]any{"apply_keeper": map[string]any{"public": []string{"10.40.0.1/32"}}},
		"webadmins": map[string]any{"apply_kept_admin": map[string]any{"initialPasswordFile": writeFile(t, "initial-password-123")}},
		"webhooks":  map[string]any{"apply_kept_hook": map[string]any{"action": "delete_user", "authHeaderFile": writeFile(t, webhookSecret), "asUsername": "user"}},
	}

	if err := runApply(t, state); err != nil {
		t.Fatal("authoritative apply should work: ", err)
	}

	users, err := ctrl.ListUsers("")
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[0].Username != "apply_keeper" {
		t.Fatalf("only the declared user should be left, got %+v", users)
	}

	devices, err := ctrl.ListDevice("")
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 1 || devices[0].Publickey != key {
		t.Fatalf("only the declared device should be left, got %+v", devices)
	}

	groups, err := ctrl.GetGroups()
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 || groups[0].Group != "group:apply_kept" {
		t.Fatalf("only the declared group should be left, got %+v", groups)
	}

	policies, err := ctrl.GetPolicies()
	if err != nil {
		t.Fatal(err)
	}
	if len(policies) != 1 || policies[0].Effects != "apply_keeper" {
		t.Fatalf("only the declared policy should be left, got %+v", policies)
	}

	admins, err := ctrl.ListAdminUsers("")
	if err != nil {
		t.Fatal(err)
	}
	if len(admins) != 1 || admins[0].Username != "apply_kept_admin" {
		t.Fatalf("only the declared admin should be left, got %+v", admins)
	}

	webhooks, err := ctrl.GetWebhooks()
	if err != nil {
		t.Fatal(err)
	}
	if len(webhooks) != 1 || webhooks[0].ID != "apply_kept_hook" {
		t.Fatalf("only the declared webhook should be left, got %+v", webhooks)
	}
}
