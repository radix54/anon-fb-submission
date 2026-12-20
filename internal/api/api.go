// Package api serves submission-service's one route. It takes feedback
// without any credential: the ring signature is the only proof of eligibility
// (server steps 1 to 7). It logs nothing about a request, not even a failure:
// a log line's own time would date a submission (SR9).
package api

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"uuid"

	protocol "github.com/radix54/anon-fb-protocol"
	"github.com/radix54/anon-fb-service/httpx"
	"github.com/radix54/crypto-envelope/wrap"
	lrs "github.com/radix54/crypto-lrs"
	"github.com/radix54/crypto-lrs/lsag"
)

var (
	// ErrNotOpen means the round is unknown, not open by the database clock,
	// or closing: its round key is gone.
	ErrNotOpen = errors.New("api: round not open")
	// ErrDuplicate means the same (c, sigma) is staged already (SR8).
	ErrDuplicate = errors.New("api: already staged")
)

// OpenRound is what the handler needs of an open round.
type OpenRound struct {
	Ring             []byte // R in its lrs encoding
	EvaluatorKeyHash []byte // H(pk_E)
}

// RoundKey is a round's k_eph sealed under k_M with the AAD
// protocol.RoundKeyAAD(rid), its nonce kept apart (D11).
type RoundKey struct {
	Nonce   []byte
	Wrapped []byte
}

// Record is one staging row. It has no time and a random id (SR9). Blob is
// c || sigma sealed under k_eph with the AAD protocol.StagingAAD(rid, rec_id),
// and Digest the keyed digest e that finds a repeat (SR8).
type Record struct {
	RoundID  uuid.UUID
	RecordID uuid.UUID
	Digest   []byte
	Nonce    []byte
	Blob     []byte
}

// Store is the database side of the handler.
type Store interface {
	// OpenRound returns round rid if it is open now, or ErrNotOpen.
	OpenRound(ctx context.Context, rid uuid.UUID) (OpenRound, error)
	// RoundKey returns round rid's wrapped k_eph, or ErrNotOpen once
	// tally-worker has deleted it.
	RoundKey(ctx context.Context, rid uuid.UUID) (RoundKey, error)
	// Stage inserts rec. It returns ErrDuplicate if its digest is staged
	// already, and ErrNotOpen if the round key is gone.
	Stage(ctx context.Context, rec Record) error
}

// handler holds what the route needs. kM is k_M, wrap.KeySize bytes; limit
// is the largest request body, SUBMIT_MAX_BYTES, the same as Caddy's.
type handler struct {
	store Store
	kM    []byte
	limit int64
}

// Register adds the service's routes to mux. limit is the largest submit
// body in bytes.
func Register(mux *http.ServeMux, store Store, kM []byte, limit int) {
	h := &handler{store: store, kM: kM, limit: int64(limit)}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /api/submit/v1/rounds/{rid}/feedback", h.submit)
}

// submit checks one (c, sigma), seals it under the round's k_eph and stages
// it, then answers 202 with the receipt d. The order follows the spec: the
// cheap checks come before the signature, and nothing is stored unless
// every check passed.
func (h *handler) submit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rid, ok := httpx.ParseUUID(r.PathValue("rid"))
	if !ok {
		httpx.WriteError(w, http.StatusBadRequest, protocol.CodeBadRequest, "rid is not a UUID")
		return
	}
	var req protocol.SubmitRequest
	if err := httpx.DecodeJSON(w, r, h.limit, &req); err != nil {
		httpx.WriteDecodeError(w, err)
		return
	}
	// Step 1: the round is open.
	round, err := h.store.OpenRound(ctx, rid)
	if errors.Is(err, ErrNotOpen) {
		writeNotOpen(w)
		return
	}
	if err != nil {
		httpx.InternalError(w)
		return
	}
	ring, err := lrs.DecodeRing(round.Ring, lsag.PublicKeySize)
	if err != nil {
		httpx.InternalError(w)
		return
	}
	// Step 2: exact sizes, before any parsing.
	if len(req.Envelope) != protocol.EnvelopeSize || len(req.Signature) != (lsag.Scheme{}).SignatureSize(ring.Len()) {
		httpx.WriteError(w, http.StatusBadRequest, protocol.CodeInvalidSize, "c or sigma has the wrong size")
		return
	}
	// Step 3: the header names this round, its pk_E and a supported suite.
	env, err := protocol.ParseEnvelope(req.Envelope)
	if err != nil || env.Header.RoundID != rid || !bytes.Equal(env.Header.PKEHash[:], round.EvaluatorKeyHash) {
		httpx.WriteError(w, http.StatusBadRequest, protocol.CodeInvalidHeader, "the header does not match the round")
		return
	}
	// Step 4: the signature. Its link tag is thrown away here; only
	// tally-worker sees tags, and only in memory.
	scope := lrs.Scope(protocol.TagLink, rid[:])
	if _, err := (lsag.Scheme{}).Verify(protocol.SignedMessage(req.Envelope), ring, scope, req.Signature); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, protocol.CodeInvalidSig, "the signature does not verify")
		return
	}
	// Step 5: the round key.
	key, err := h.store.RoundKey(ctx, rid)
	if errors.Is(err, ErrNotOpen) {
		writeNotOpen(w)
		return
	}
	if err != nil {
		httpx.InternalError(w)
		return
	}
	kEph, err := wrap.Open(h.kM, bytes.Join([][]byte{key.Nonce, key.Wrapped}, nil), protocol.RoundKeyAAD(rid))
	if err != nil {
		httpx.InternalError(w)
		return
	}
	defer clear(kEph)
	rec, receipt, err := seal(kEph, rid, req.Envelope, req.Signature)
	if err != nil {
		httpx.InternalError(w)
		return
	}
	// Steps 6 and 7: the database refuses a repeat by its digest, and a
	// record for a round whose key tally-worker deleted meanwhile.
	if err := h.store.Stage(ctx, rec); err != nil {
		switch {
		case errors.Is(err, ErrDuplicate):
			httpx.WriteError(w, http.StatusConflict, protocol.CodeDuplicate, "this feedback is already staged")
		case errors.Is(err, ErrNotOpen):
			writeNotOpen(w)
		default:
			httpx.InternalError(w)
		}
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, protocol.SubmitResponse{Receipt: receipt[:]})
}

// seal builds the staging record of (c, sigma) under kEph (server steps 6 and
// 7) and returns it with the receipt d. The record id is a fresh random
// UUIDv4, never a v7, which would carry the time (SR9).
func seal(kEph []byte, rid uuid.UUID, c, sigma []byte) (Record, [protocol.HashSize]byte, error) {
	d := protocol.Receipt(c, sigma)
	e, err := protocol.StagingDigest(kEph, d)
	if err != nil {
		return Record{}, d, err
	}
	recID := uuid.NewV4()
	sealed, err := wrap.Seal(kEph, bytes.Join([][]byte{c, sigma}, nil), protocol.StagingAAD(rid, recID))
	if err != nil {
		return Record{}, d, err
	}
	rec := Record{
		RoundID:  rid,
		RecordID: recID,
		Digest:   e[:],
		Nonce:    sealed[:wrap.NonceSize],
		Blob:     sealed[wrap.NonceSize:],
	}
	return rec, d, nil
}

// writeNotOpen answers 409 round_not_open.
func writeNotOpen(w http.ResponseWriter) {
	httpx.WriteError(w, http.StatusConflict, protocol.CodeRoundNotOpen, "the round is not open")
}
