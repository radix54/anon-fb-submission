// Package config reads the service configuration from the environment.
// Secrets are never passed as values: only paths to Docker secret files.
package config

import (
	"errors"
	"os"

	"github.com/radix54/anon-fb-service/db"
)

// Config is the service configuration. It has no token settings: the route
// takes no credentials.
type Config struct {
	Addr   string    // listen address
	DB     db.Config // the database and the submit_svc role
	KMFile string    // k_M, 32 raw bytes; unwraps each round's k_eph (D11)
}

// Load reads the configuration from the process environment and checks that
// required values are set.
func Load() (Config, error) { return load(os.Getenv) }

// load reads the configuration through getenv; an empty value means unset.
func load(getenv func(string) string) (Config, error) {
	env := func(key, def string) string {
		if v := getenv(key); v != "" {
			return v
		}
		return def
	}
	c := Config{
		Addr: env("ADDR", ":8080"),
		DB: db.Config{
			Host:         env("DB_HOST", "postgres"),
			Name:         env("DB_NAME", "apocm"),
			User:         env("DB_USER", ""),
			PasswordFile: env("DB_PASSWORD_FILE", ""),
		},
		KMFile: env("K_M_FILE", "/run/secrets/k_m"),
	}
	if c.DB.User == "" {
		return Config{}, errors.New("config: DB_USER is required")
	}
	if c.DB.PasswordFile == "" {
		return Config{}, errors.New("config: DB_PASSWORD_FILE is required")
	}
	return c, nil
}
