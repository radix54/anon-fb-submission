// Package config reads the service configuration from the environment.
// Secrets are never passed as values: only paths to Docker secret files.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	protocol "github.com/radix54/anon-fb-protocol"
	"github.com/radix54/anon-fb-service/db"
)

// The ring sizes that bound SUBMIT_MAX_BYTES: round-service's floor for R_MIN
// and its ceiling for R_MAX. A smaller limit would refuse every legal round;
// a larger one only lets bigger bodies in.
const (
	MinRingSize = 10
	MaxRingSize = 5000
)

// Config is the service configuration. It has no token settings: the route
// takes no credentials.
type Config struct {
	Addr           string    // listen address
	DB             db.Config // the database and the submit_svc role
	KMFile         string    // k_M, 32 raw bytes; unwraps each round's k_eph (D11)
	SubmitMaxBytes int       // SUBMIT_MAX_BYTES, the largest body, the same as Caddy's max_size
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
	limit, err := strconv.Atoi(env("SUBMIT_MAX_BYTES", "64000"))
	low, high := protocol.SubmitRequestSize(MinRingSize), protocol.SubmitRequestSize(MaxRingSize)
	if err != nil || limit < low || limit > high {
		return Config{}, fmt.Errorf("config: SUBMIT_MAX_BYTES must be a whole number of bytes from %d (a ring of %d) "+
			"to %d (a ring of %d)", low, MinRingSize, high, MaxRingSize)
	}
	c.SubmitMaxBytes = limit
	return c, nil
}
