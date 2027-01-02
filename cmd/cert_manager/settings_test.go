package main

import (
	"testing"

	"github.com/spf13/viper"
)

func TestSanitizeGeneralCertOptions(t *testing.T) {
	viper.Reset()
	defer viper.Reset()

	t.Run("clears invalid defaults", func(t *testing.T) {
		viper.Set("general_cert_options.country", "GERMANY")
		viper.Set("general_cert_options.email", "not-an-email")
		viper.Set("general_cert_options.validity_period", "invalid")

		sanitizeGeneralCertOptions()

		if got := viper.GetString("general_cert_options.country"); got != "" {
			t.Errorf("expected invalid country to be cleared, got %q", got)
		}
		if got := viper.GetString("general_cert_options.email"); got != "" {
			t.Errorf("expected invalid email to be cleared, got %q", got)
		}
		if got := viper.GetString("general_cert_options.validity_period"); got != "" {
			t.Errorf("expected invalid validity_period to be cleared, got %q", got)
		}
	})

	t.Run("preserves valid defaults", func(t *testing.T) {
		viper.Set("general_cert_options.country", "DE")
		viper.Set("general_cert_options.email", "admin@homelab.local")
		viper.Set("general_cert_options.validity_period", "10")

		sanitizeGeneralCertOptions()

		if got := viper.GetString("general_cert_options.country"); got != "DE" {
			t.Errorf("expected country DE to be preserved, got %q", got)
		}
		if got := viper.GetString("general_cert_options.email"); got != "admin@homelab.local" {
			t.Errorf("expected email to be preserved, got %q", got)
		}
		if got := viper.GetString("general_cert_options.validity_period"); got != "10" {
			t.Errorf("expected validity_period 10 to be preserved, got %q", got)
		}
	})
}
