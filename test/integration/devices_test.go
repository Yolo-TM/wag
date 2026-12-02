package integration

import (
	"slices"
	"testing"

	"github.com/NHAS/wag/internal/data"
	"github.com/NHAS/wag/pkg/control"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestAddDevice(t *testing.T) {

	const username = "test_made_user"
	user, err := ctrl.AddUser(username)
	if err != nil {
		t.Fatal(err)
	}

	k, _ := wgtypes.GenerateKey()
	err = ctrl.CreateDevice(control.CreateDeviceDTO{
		Username:  user.Username,
		Publickey: k.String(),
	})
	if err != nil {
		t.Fatal(err)
	}

	devices, err := ctrl.ListDevice("")
	if err != nil {
		t.Fatal(err)
	}

	if !slices.ContainsFunc(devices, func(d data.Device) bool {
		return d.Username == username && d.Publickey == k.String()
	}) {
		t.Fatal("device should be present in list of all devices")
	}

}

func TestAddDeviceWthoutUser(t *testing.T) {
	k, _ := wgtypes.GenerateKey()

	err := ctrl.CreateDevice(control.CreateDeviceDTO{
		Username:  "test_unmade_user",
		Publickey: k.String(),
	})
	if err == nil {
		t.Fatal("devices should not be unbound from users")
	}
}

func TestAddDevicePresharedKey(t *testing.T) {
	const username = "test_preshared_key_user"
	if _, err := ctrl.AddUser(username); err != nil {
		t.Fatal(err)
	}

	supplied, _ := wgtypes.GenerateKey()

	tests := []struct {
		name, presharedKey string
		check              func(t *testing.T, stored string)
	}{
		{"generated when empty", "", func(t *testing.T, stored string) {
			if _, err := wgtypes.ParseKey(stored); err != nil {
				t.Fatalf("an empty preshared key should be generated, got %q", stored)
			}
		}},
		{"none when unset", "unset", func(t *testing.T, stored string) {
			if stored != "unset" {
				t.Fatalf("preshared key should be %q, got %q", "unset", stored)
			}
		}},
		{"supplied key is kept", supplied.String(), func(t *testing.T, stored string) {
			if stored != supplied.String() {
				t.Fatalf("preshared key should be %q, got %q", supplied.String(), stored)
			}
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k, _ := wgtypes.GenerateKey()

			err := ctrl.CreateDevice(control.CreateDeviceDTO{
				Username:     username,
				Publickey:    k.String(),
				Tag:          tt.name,
				PresharedKey: tt.presharedKey,
			})
			if err != nil {
				t.Fatal(err)
			}

			devices, err := ctrl.ListDevice(username)
			if err != nil {
				t.Fatal(err)
			}

			i := slices.IndexFunc(devices, func(d data.Device) bool { return d.Publickey == k.String() })
			if i < 0 {
				t.Fatal("device should be present in the list of the user's devices")
			}

			tt.check(t, devices[i].PresharedKey)
		})
	}
}

func TestAddDeviceInvalidPresharedKey(t *testing.T) {
	const username = "test_invalid_preshared_key_user"
	if _, err := ctrl.AddUser(username); err != nil {
		t.Fatal(err)
	}

	k, _ := wgtypes.GenerateKey()

	err := ctrl.CreateDevice(control.CreateDeviceDTO{
		Username:     username,
		Publickey:    k.String(),
		PresharedKey: "not a key",
	})
	if err == nil {
		t.Fatal("a preshared key that is not a wireguard key should be rejected")
	}

	devices, err := ctrl.ListDevice(username)
	if err != nil {
		t.Fatal(err)
	}

	if len(devices) != 0 {
		t.Fatal("a rejected device should not be created")
	}
}
