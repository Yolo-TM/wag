package commands

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/NHAS/wag/internal/data"
	"github.com/NHAS/wag/pkg/control"
	"github.com/NHAS/wag/pkg/control/wagctl"
	"github.com/NHAS/wag/pkg/safedecoder"
)

type desiredState struct {
	Mode string `json:"mode"`

	Users     map[string]map[string]desiredDevice `json:"users,omitempty"`
	Groups    map[string][]string                 `json:"groups,omitempty"`
	Policies  map[string]desiredPolicy            `json:"policies,omitempty"`
	Webadmins map[string]struct {
		InitialPasswordFile string `json:"initialPasswordFile"`
	} `json:"webadmins,omitempty"`

	Webservers map[string]desiredWebserver `json:"webservers,omitempty"`
	Acme       *desiredAcme                `json:"acme,omitempty"`
	Webhooks   map[string]desiredWebhook   `json:"webhooks,omitempty"`

	GeneralSettings *data.GeneralSettings `json:"generalSettings,omitempty"`
	LoginSettings   *struct {
		data.LoginSettings
		OidcClientSecretFile string `json:"oidcClientSecretFile,omitempty"`
	} `json:"loginSettings,omitempty"`
}

type desiredWebserver struct {
	ListenAddress   string `json:"listenAddress,omitempty"`
	Domain          string `json:"domain"`
	TLS             bool   `json:"tls"`
	CertificateFile string `json:"certificateFile,omitempty"`
	PrivateKeyFile  string `json:"privateKeyFile,omitempty"`
}

type desiredWebhook struct {
	Action         string `json:"action"`
	AuthHeaderFile string `json:"authHeaderFile"`
	AsUsername     string `json:"asUsername,omitempty"`
	AsDeviceTag    string `json:"asDeviceTag,omitempty"`
	AsToken        string `json:"asRegistrationToken,omitempty"`
	AsDeviceIP     string `json:"asDeviceIp,omitempty"`
}

type desiredAcme struct {
	Email               string `json:"email,omitempty"`
	CAProvider          string `json:"caProvider,omitempty"`
	CloudflareTokenFile string `json:"cloudflareTokenFile,omitempty"`
}

type desiredDevice struct {
	PublicKey        string `json:"publicKey"`
	IP               string `json:"ip,omitempty"`
	PresharedKeyFile string `json:"presharedKeyFile,omitempty"`

	psk string
}

type desiredPolicy struct {
	Mfa    []string `json:"mfa"`
	Public []string `json:"public"`
	Deny   []string `json:"deny"`
}

type apply struct {
	fs *flag.FlagSet

	socket, file string
	dryRun       bool
}

func Apply() *apply {
	gc := &apply{
		fs: flag.NewFlagSet("apply", flag.ContinueOnError),
	}

	gc.fs.StringVar(&gc.socket, "socket", control.DefaultWagSocket, "Wag control socket to act on")
	gc.fs.StringVar(&gc.file, "file", "", "JSON file describing the desired state")
	gc.fs.BoolVar(&gc.dryRun, "dry-run", false, "Only print what would change")

	return gc
}

func (g *apply) FlagSet() *flag.FlagSet { return g.fs }

func (g *apply) Name() string { return g.fs.Name() }

func (g *apply) PrintUsage() { g.fs.Usage() }

func (g *apply) Check() error {
	if g.file == "" {
		return errors.New("-file is required")
	}
	return nil
}

func (g *apply) Run() error {
	f, err := os.Open(g.file)
	if err != nil {
		return err
	}
	defer f.Close()

	var d desiredState
	if err := safedecoder.Decoder(f).Decode(&d); err != nil {
		return fmt.Errorf("could not parse %s: %w", g.file, err)
	}

	switch d.Mode {
	case "", "additive", "authoritative":
	default:
		return fmt.Errorf("unknown mode %q", d.Mode)
	}

	r := &reconciler{
		ctl:           wagctl.NewControlClient(g.socket),
		dryRun:        g.dryRun,
		authoritative: d.Mode == "authoritative",
	}

	return errors.Join(
		wrap("users", r.users(d)),
		wrap("groups", r.groups(d)),
		wrap("policies", r.policies(d)),
		wrap("devices", r.devices(d)),
		wrap("webadmins", r.webadmins(d)),
		wrap("settings", r.settings(d)),
		wrap("webservers", r.webservers(d)),
		wrap("acme", r.acme(d)),
		wrap("webhooks", r.webhooks(d)),
	)
}

func wrap(section string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", section, err)
}

type reconciler struct {
	ctl           *wagctl.CtrlClient
	dryRun        bool
	authoritative bool
}

func (r *reconciler) do(msg string, fn func() error) error {
	if r.dryRun {
		fmt.Println("(dry run)", msg)
		return nil
	}
	fmt.Println(msg)
	if err := fn(); err != nil {
		return fmt.Errorf("%s: %w", msg, err)
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func extra[V any](have map[string]V, want func(string) bool) []string {
	var out []string
	for k := range have {
		if !want(k) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func normalised(s []string) []string {
	out := slices.Clone(s)
	if out == nil {
		out = []string{}
	}
	sort.Strings(out)
	return out
}

func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func readSecret(path string) (string, error) {
	b, err := os.ReadFile(path)
	return strings.TrimRight(string(b), "\r\n"), err
}

func (r *reconciler) users(d desiredState) error {
	if d.Users == nil {
		return nil
	}

	existing, err := r.ctl.ListUsers("")
	if err != nil {
		return err
	}

	have := map[string]bool{}
	for _, u := range existing {
		have[u.Username] = true
	}

	if r.authoritative && len(d.Users) == 0 && len(have) > 0 {
		return errors.New("refusing to delete every user, declare at least one or use additive mode")
	}

	var errs []error
	for _, name := range sortedKeys(d.Users) {
		if !have[name] {
			errs = append(errs, r.do("create user "+name, func() error { _, err := r.ctl.AddUser(name); return err }))
		}
	}

	if r.authoritative {
		for _, name := range extra(have, func(n string) bool { _, ok := d.Users[n]; return ok }) {
			errs = append(errs, r.do("delete user "+name, func() error { return r.ctl.DeleteUser(name) }))
		}
	}

	return errors.Join(errs...)
}

func (r *reconciler) groups(d desiredState) error {
	if d.Groups == nil {
		return nil
	}

	existing, err := r.ctl.GetGroups()
	if err != nil {
		return err
	}

	have := map[string]map[string]bool{}
	for _, g := range existing {
		have[g.Group] = map[string]bool{}
		for _, m := range g.Members {
			if !m.SSO {
				have[g.Group][m.Name] = true
			}
		}
	}

	var errs []error
	for _, name := range sortedKeys(d.Groups) {
		if !strings.HasPrefix(name, "group:") {
			errs = append(errs, fmt.Errorf("group %q must start with 'group:'", name))
			continue
		}

		wanted := normalised(d.Groups[name])
		current, exists := have[name]
		if !exists {
			errs = append(errs, r.do("create group "+name, func() error {
				return r.ctl.AddGroup(control.GroupCreateData{Group: name, AddedMembers: wanted})
			}))
			continue
		}

		var added, removed []string
		for _, m := range wanted {
			if !current[m] {
				added = append(added, m)
			}
		}
		if r.authoritative {
			removed = extra(current, func(m string) bool { return slices.Contains(wanted, m) })
		}

		if len(added)+len(removed) > 0 {
			errs = append(errs, r.do("edit group "+name, func() error {
				return r.ctl.EditGroup(control.GroupEditData{
					GroupCreateData: control.GroupCreateData{Group: name, AddedMembers: added},
					RemovedMembers:  removed,
				})
			}))
		}
	}

	if r.authoritative {
		if gone := extra(have, func(g string) bool { _, ok := d.Groups[g]; return ok }); len(gone) > 0 {
			errs = append(errs, r.do(fmt.Sprintf("delete groups %v", gone), func() error { return r.ctl.RemoveGroup(gone) }))
		}
	}

	return errors.Join(errs...)
}

func (r *reconciler) policies(d desiredState) error {
	if d.Policies == nil {
		return nil
	}

	existing, err := r.ctl.GetPolicies()
	if err != nil {
		return err
	}

	have := map[string]control.PolicyData{}
	for _, p := range existing {
		p.PublicRoutes, p.MfaRoutes, p.DenyRoutes = normalised(p.PublicRoutes), normalised(p.MfaRoutes), normalised(p.DenyRoutes)
		have[p.Effects] = p
	}

	var errs []error
	for _, effects := range sortedKeys(d.Policies) {
		p := d.Policies[effects]
		wanted := control.PolicyData{
			Effects:      effects,
			PublicRoutes: normalised(p.Public),
			MfaRoutes:    normalised(p.Mfa),
			DenyRoutes:   normalised(p.Deny),
		}

		current, exists := have[effects]
		switch {
		case !exists:
			errs = append(errs, r.do("create policy "+effects, func() error { return r.ctl.AddPolicy(wanted) }))
		case !sameJSON(current, wanted):
			errs = append(errs, r.do("edit policy "+effects, func() error { return r.ctl.EditPolicies(wanted) }))
		}
	}

	if r.authoritative {
		if gone := extra(have, func(e string) bool { _, ok := d.Policies[e]; return ok }); len(gone) > 0 {
			errs = append(errs, r.do(fmt.Sprintf("delete policies %v", gone), func() error { return r.ctl.RemovePolicies(gone) }))
		}
	}

	return errors.Join(errs...)
}

func (r *reconciler) devices(d desiredState) error {
	if d.Users == nil {
		return nil
	}

	existing, err := r.ctl.ListDevice("")
	if err != nil {
		return err
	}

	type id struct{ user, tag string }

	have := map[id]data.Device{}
	for _, dev := range existing {
		have[id{dev.Username, dev.Tag}] = dev
	}

	wanted := map[id]desiredDevice{}
	for user, devices := range d.Users {
		for tag, dev := range devices {
			if dev.PublicKey == "" {
				return fmt.Errorf("device %s/%s has no publicKey", user, tag)
			}
			dev.psk = "unset"
			if dev.PresharedKeyFile != "" {
				var err error
				if dev.psk, err = readSecret(dev.PresharedKeyFile); err != nil {
					return fmt.Errorf("device %s/%s: %w", user, tag, err)
				}
			}
			wanted[id{user, tag}] = dev
		}
	}

	var errs []error
	for k, dev := range have {
		w, ok := wanted[k]
		if ok && dev.Publickey == w.PublicKey && dev.PresharedKey == w.psk && (w.IP == "" || dev.Address == w.IP) {
			continue
		}
		if !ok && !r.authoritative {
			continue
		}

		errs = append(errs, r.do(fmt.Sprintf("delete device %s/%s", k.user, k.tag), func() error { return r.ctl.DeleteDevice(dev.Address) }))
		delete(have, k)
	}

	for k, w := range wanted {
		if _, ok := have[k]; ok {
			continue
		}

		errs = append(errs, r.do(fmt.Sprintf("create device %s/%s", k.user, k.tag), func() error {
			return r.ctl.CreateDevice(control.CreateDeviceDTO{Username: k.user, Publickey: w.PublicKey, StaticIp: w.IP, Tag: k.tag, PresharedKey: w.psk})
		}))
	}

	return errors.Join(errs...)
}

func (r *reconciler) webadmins(d desiredState) error {
	if d.Webadmins == nil {
		return nil
	}

	existing, err := r.ctl.ListAdminUsers("")
	if err != nil {
		return err
	}

	have := map[string]data.AdminUserDTO{}
	for _, a := range existing {
		have[a.Username] = a
	}

	var errs []error
	for _, name := range sortedKeys(d.Webadmins) {
		if _, ok := have[name]; ok {
			continue
		}

		password, err := readSecret(d.Webadmins[name].InitialPasswordFile)
		if err != nil {
			errs = append(errs, fmt.Errorf("webadmin %s: %w", name, err))
			continue
		}

		errs = append(errs, r.do("create webadmin "+name, func() error { return r.ctl.AddAdminUser(name, password, true) }))
	}

	if r.authoritative {
		for _, name := range extra(have, func(n string) bool { _, ok := d.Webadmins[n]; return ok || !strings.EqualFold(have[n].Type, "local") }) {
			errs = append(errs, r.do("delete webadmin "+name, func() error { return r.ctl.DeleteAdminUser(name) }))
		}
	}

	return errors.Join(errs...)
}

func (r *reconciler) settings(d desiredState) error {
	var errs []error

	if d.GeneralSettings != nil {
		current, err := r.ctl.GetGeneralSettings()
		if err != nil {
			errs = append(errs, err)
		} else if !sameJSON(current, *d.GeneralSettings) {
			errs = append(errs, r.do("update general settings", func() error { return r.ctl.SetGeneralSettings(*d.GeneralSettings) }))
		}
	}

	if d.LoginSettings != nil {
		wanted := d.LoginSettings.LoginSettings
		if f := d.LoginSettings.OidcClientSecretFile; f != "" {
			secret, err := readSecret(f)
			if err != nil {
				return errors.Join(append(errs, err)...)
			}
			wanted.OidcDetails.ClientSecret = secret
		}

		current, err := r.ctl.GetLoginSettings()
		if err != nil {
			errs = append(errs, err)
		} else if !sameJSON(current, wanted) {
			errs = append(errs, r.do("update login settings", func() error { return r.ctl.SetLoginSettings(wanted) }))
		}
	}

	return errors.Join(errs...)
}

func (r *reconciler) webservers(d desiredState) error {
	var errs []error

	for _, name := range sortedKeys(d.Webservers) {
		w := d.Webservers[name]
		server := data.Webserver(name)

		wanted, err := r.ctl.GetSingleWebserverSettings(server)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		current := wanted

		if w.ListenAddress != "" {
			wanted.ListenAddress = w.ListenAddress
		}
		wanted.Domain, wanted.TLS = w.Domain, w.TLS
		wanted.StaticCerts, wanted.CertificatePEM, wanted.PrivateKeyPEM = false, "", ""

		if w.CertificateFile != "" {
			cert, err := os.ReadFile(w.CertificateFile)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", name, err))
				continue
			}
			key, err := os.ReadFile(w.PrivateKeyFile)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", name, err))
				continue
			}
			wanted.StaticCerts, wanted.CertificatePEM, wanted.PrivateKeyPEM = true, string(cert), string(key)
		}

		if !sameJSON(current, wanted) {
			errs = append(errs, r.do("update "+name+" webserver", func() error { return r.ctl.SetSingleWebserverSetting(server, wanted) }))
		}
	}

	return errors.Join(errs...)
}

func (r *reconciler) webhooks(d desiredState) error {
	if d.Webhooks == nil {
		return nil
	}

	existing, err := r.ctl.GetWebhooks()
	if err != nil {
		return err
	}

	have := map[string]data.Webhook{}
	for _, h := range existing {
		have[h.ID] = h.Webhook
	}

	var errs []error
	for _, id := range sortedKeys(d.Webhooks) {
		w := d.Webhooks[id]
		wanted := data.Webhook{
			ID:     id,
			Action: w.Action,
			JsonAttributeRoles: data.WebhookAttributeMapping{
				AsUsername:          w.AsUsername,
				AsDeviceTag:         w.AsDeviceTag,
				AsRegistrationToken: w.AsToken,
				AsDeviceIP:          w.AsDeviceIP,
			},
		}

		current, exists := have[id]
		if exists && sameJSON(current, wanted) {
			continue
		}

		header, err := readSecret(w.AuthHeaderFile)
		if err != nil {
			errs = append(errs, fmt.Errorf("webhook %s: %w", id, err))
			continue
		}

		if exists {
			errs = append(errs, r.do("delete webhook "+id, func() error { return r.ctl.DeleteWebhooks([]string{id}) }))
		}
		errs = append(errs, r.do("create webhook "+id, func() error {
			return r.ctl.CreateWebhook(data.WebhookCreateRequestDTO{Webhook: wanted, AuthHeader: header})
		}))
	}

	if r.authoritative {
		if gone := extra(have, func(id string) bool { _, ok := d.Webhooks[id]; return ok }); len(gone) > 0 {
			errs = append(errs, r.do(fmt.Sprintf("delete webhooks %v", gone), func() error { return r.ctl.DeleteWebhooks(gone) }))
		}
	}

	return errors.Join(errs...)
}

func (r *reconciler) acme(d desiredState) error {
	if d.Acme == nil {
		return nil
	}

	var errs []error

	if d.Acme.Email != "" {
		if current, err := r.ctl.GetAcmeEmail(); err != nil || current != d.Acme.Email {
			errs = append(errs, r.do("update acme email", func() error { return r.ctl.SetAcmeEmail(d.Acme.Email) }))
		}
	}

	if d.Acme.CAProvider != "" {
		if current, err := r.ctl.GetAcmeProvider(); err != nil || current != d.Acme.CAProvider {
			errs = append(errs, r.do("update acme provider", func() error { return r.ctl.SetAcmeProvider(d.Acme.CAProvider) }))
		}
	}

	if d.Acme.CloudflareTokenFile != "" {
		token, err := readSecret(d.Acme.CloudflareTokenFile)
		if err != nil {
			return errors.Join(append(errs, err)...)
		}
		if current, err := r.ctl.GetAcmeDNS01CloudflareToken(); err != nil || current.APIToken != token {
			errs = append(errs, r.do("update acme cloudflare token", func() error { return r.ctl.SetAcmeDNS01CloudflareToken(token) }))
		}
	}

	return errors.Join(errs...)
}
