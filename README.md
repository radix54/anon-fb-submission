[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE.md)

# anon-fb-submission

Anonymous intake: verifies (c, sigma) without any credential, seals it under the round's k_eph (made by tally-worker when the round opened, D11) and stages it (SR8, SR9).

Part of the anonymous feedback system (anon-fb). See the architecture and
crypto protocol spec for the design; decision numbers (D1-D27) refer to it.

## Rules

- The route takes no token and no cookie. Never add request logging here:
  no IP, user agent or timestamp per request. The service logs nothing about a
  request, not even a failure, and net/http's error log is discarded.
- Exact size checks before parsing; bodies are capped with http.MaxBytesReader.
- It owns no schema and runs no migrations. tally-worker owns `submissions`
  and grants `submit_svc` only INSERT on `staging` and SELECT on `round_keys`;
  the rounds migration grants SELECT on `rounds.rounds`.

## API

`POST /api/submit/v1/rounds/{rid}/feedback` with `{c, sigma}`, described in
anon-fb-protocol's `api/openapi.yaml`. The checks run in the spec's order, and
nothing is stored unless all pass:

| Step | Check | Refusal |
| --- | --- | --- |
| 0 | `rid` is a canonical UUID; the body is strict JSON of at most `SUBMIT_MAX_BYTES` bytes, the same limit as Caddy's `max_size` | 400 `bad_request`, 413 `invalid_size` |
| 1 | The round is open: state `open` and `opens_at` ≤ now < `closes_at` by the database clock | 409 `round_not_open` |
| 2 | \|c\| = 3683 bytes and \|σ\| = 32(\|R\| + 2) | 400 `invalid_size` |
| 3 | The header names this version, suite, round and H(pk_E) | 400 `invalid_header` |
| 4 | σ verifies over R with the link scope of `rid`; the tag is thrown away | 400 `invalid_signature` |
| 5 | The round key k_eph is still there, and opens under k_M | 409 `round_not_open` |
| 6, 7 | The record c ‖ σ, sealed under k_eph with AAD `rid ‖ rec_id`, is staged with its keyed digest e | 409 `duplicate`, or 409 `round_not_open` if the round closed meanwhile |

The answer is 202 with the receipt d = SHA3-256("apocm/digest/v1" ‖ c ‖ σ).
`GET /healthz` answers 204.

A staged row has no time column and a random UUIDv4 `rec_id` (SR9). The
foreign key from `staging` to `round_keys` settles a submission that races the
close: tally-worker's lock on the key row waits for inserts in flight, and
every insert after the key is deleted fails.

## Layout

| Path | Contents |
| --- | --- |
| `cmd/anon-fb-submission` | Reads the configuration and k_M, serves the route |
| `internal/api` | The handler, over a small `Store` interface |
| `internal/store` | The PostgreSQL queries behind `Store` |
| `internal/config` | The environment variables below |

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `ADDR` | `:8080` | Listen address |
| `DB_HOST` | `postgres` | Database host (port 5432) |
| `DB_NAME` | `apocm` | Database name |
| `DB_USER` | required | The `submit_svc` role |
| `DB_PASSWORD_FILE` | required | Docker secret file with that role's password |
| `K_M_FILE` | `/run/secrets/k_m` | k_M, 32 raw bytes, shared with tally-worker only (D11) |
| `SUBMIT_MAX_BYTES` | `64000` | The largest request body; from 5443 to 218351 bytes |

`SUBMIT_MAX_BYTES` must be the value Caddy's `max_size` and round-service use:
the Compose file sets it once for all three. A submission over a ring of n
members is `protocol.SubmitRequestSize(n)` bytes, so 64000 fits rings of up to
1382 members. The service refuses to start with a limit below a 10-member ring
(the smallest legal round) or above a 5000-member ring (round-service's ceiling
for `R_MAX`). round-service refuses to start if the limit is too small for its
`R_MAX`.

## Development

```sh
make init       # once per clone: install Go tools, enable the commit-msg hook
make vet test   # vet and run the tests
make lint       # golangci-lint
make shellcheck # ShellCheck (native if installed, else Docker)
make fuzz       # run every fuzz target for FUZZTIME (default 30s)
```

## Authors
### Group: Deep Thought
- 267234 Marco Egidio Pusceddu (@MARCO5P)
- 267646 Lorenzo Radice (@ozneroL541)

## License
Copyright (C) 2026 Marco Egidio Pusceddu, Lorenzo Radice

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with this program. If not, see http://www.gnu.org/licenses/.
