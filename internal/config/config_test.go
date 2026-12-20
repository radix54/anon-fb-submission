package config

import "testing"

// envOf returns a getenv function backed by m.
func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadDefaults(t *testing.T) {
	c, err := load(envOf(map[string]string{"DB_USER": "submit_svc", "DB_PASSWORD_FILE": "/run/secrets/db_password"})) //nolint:gosec // a file path, not a password
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":8080" || c.DB.Host != "postgres" || c.DB.Name != "apocm" || c.DB.User != "submit_svc" ||
		c.KMFile != "/run/secrets/k_m" || c.SubmitMaxBytes != 64000 {
		t.Fatalf("config = %+v", c)
	}
}

func TestLoadOverrides(t *testing.T) {
	c, err := load(envOf(map[string]string{
		"ADDR": ":9000", "DB_HOST": "db", "DB_NAME": "x", "DB_USER": "u", "DB_PASSWORD_FILE": "/p", "K_M_FILE": "/k",
		"SUBMIT_MAX_BYTES": "100000",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":9000" || c.DB.Host != "db" || c.DB.Name != "x" || c.DB.User != "u" || c.DB.PasswordFile != "/p" ||
		c.KMFile != "/k" || c.SubmitMaxBytes != 100000 {
		t.Fatalf("config = %+v", c)
	}
}

func TestLoadRequires(t *testing.T) {
	if _, err := load(envOf(map[string]string{"DB_PASSWORD_FILE": "/p"})); err == nil {
		t.Error("missing DB_USER accepted")
	}
	if _, err := load(envOf(map[string]string{"DB_USER": "u"})); err == nil {
		t.Error("missing DB_PASSWORD_FILE accepted")
	}
}

// TestLoadBodyLimit checks the bounds of SUBMIT_MAX_BYTES: the submit size of
// a 10-member ring and of a 5000-member ring are the edges.
func TestLoadBodyLimit(t *testing.T) {
	for _, tc := range []struct {
		value string
		ok    bool
	}{
		{"5443", true}, {"5442", false}, {"218351", true}, {"218352", false},
		{"0", false}, {"-1", false}, {"64KB", false}, {"6.4e4", false},
	} {
		_, err := load(envOf(map[string]string{"DB_USER": "u", "DB_PASSWORD_FILE": "/p", "SUBMIT_MAX_BYTES": tc.value}))
		if (err == nil) != tc.ok {
			t.Errorf("SUBMIT_MAX_BYTES=%s: err = %v, want ok %v", tc.value, err, tc.ok)
		}
	}
}
