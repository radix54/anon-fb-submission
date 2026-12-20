package api

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"uuid"

	protocol "github.com/radix54/anon-fb-protocol"
	"github.com/radix54/crypto-envelope/wrap"
	lrs "github.com/radix54/crypto-lrs"
	"github.com/radix54/crypto-lrs/lsag"
)

// fakeStore keeps rounds, round keys and staged records in memory. Like the
// database, it refuses a repeated digest and a record whose round key is
// gone. err, if set, fails every call.
type fakeStore struct {
	open    map[uuid.UUID]OpenRound
	keys    map[uuid.UUID]RoundKey
	staged  []Record
	digests map[string]bool
	err     error
}

func (s *fakeStore) OpenRound(_ context.Context, rid uuid.UUID) (OpenRound, error) {
	if s.err != nil {
		return OpenRound{}, s.err
	}
	r, ok := s.open[rid]
	if !ok {
		return OpenRound{}, ErrNotOpen
	}
	return r, nil
}

func (s *fakeStore) RoundKey(_ context.Context, rid uuid.UUID) (RoundKey, error) {
	if s.err != nil {
		return RoundKey{}, s.err
	}
	k, ok := s.keys[rid]
	if !ok {
		return RoundKey{}, ErrNotOpen
	}
	return k, nil
}

func (s *fakeStore) Stage(_ context.Context, rec Record) error {
	if s.err != nil {
		return s.err
	}
	if _, ok := s.keys[rec.RoundID]; !ok {
		return ErrNotOpen // the foreign key on round_keys
	}
	if s.digests[string(rec.Digest)] {
		return ErrDuplicate
	}
	s.digests[string(rec.Digest)] = true
	s.staged = append(s.staged, rec)
	return nil
}

// testRound is an open round and the secrets the test plays with: every
// member's x_i, in ring order, and the round key.
type testRound struct {
	rid  uuid.UUID
	ring lrs.Ring
	sks  [][]byte
	pkE  []byte
	kEph []byte
}

// newRound returns an open round of n members.
func newRound(t testing.TB, n int) *testRound {
	t.Helper()
	bySK := map[string][]byte{}
	keys := make([][]byte, n)
	for i := range keys {
		pk, sk, err := lsag.Scheme{}.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keys[i], bySK[string(pk)] = pk, sk
	}
	ring, err := lrs.NewRing(keys, lsag.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}
	rd := &testRound{rid: uuid.NewV4(), ring: ring, kEph: randomBytes(t, protocol.RoundKeySize)}
	for i := range ring.Len() {
		rd.sks = append(rd.sks, bySK[string(ring.Key(i))])
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	rd.pkE = dk.EncapsulationKey().Bytes()
	return rd
}

// randomBytes returns n bytes from crypto/rand.
func randomBytes(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// header returns the header a Participant writes for the round.
func (rd *testRound) header() protocol.Header {
	return protocol.Header{Version: protocol.Version, Suite: protocol.SuiteV1, RoundID: rd.rid, PKEHash: protocol.PKEHash(rd.pkE)}
}

// envelope returns c with header h and random c0 and ct: the server cannot
// read them, so only their sizes matter here.
func envelope(t testing.TB, h protocol.Header) []byte {
	t.Helper()
	hdr, err := h.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Join([][]byte{hdr, randomBytes(t, protocol.KEMCiphertextSize), randomBytes(t, protocol.CiphertextSize)}, nil)
}

// sign returns member i's signature on c over ring, linked under the scope of
// round scopeRID.
func (rd *testRound) sign(t testing.TB, c []byte, ring lrs.Ring, i int, sk []byte, scopeRID uuid.UUID) []byte {
	t.Helper()
	sigma, err := lsag.Scheme{}.Sign(protocol.SignedMessage(c), ring, lrs.Scope(protocol.TagLink, scopeRID[:]), i, sk)
	if err != nil {
		t.Fatal(err)
	}
	return sigma
}

// valid returns a correct (c, sigma) from member i.
func (rd *testRound) valid(t testing.TB, i int) (c, sigma []byte) {
	t.Helper()
	c = envelope(t, rd.header())
	return c, rd.sign(t, c, rd.ring, i, rd.sks[i], rd.rid)
}

// body encodes a submission.
func body(t testing.TB, c, sigma []byte) []byte {
	t.Helper()
	b, err := json.Marshal(protocol.SubmitRequest{Envelope: c, Signature: sigma})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// testService is the service under test with one open round.
type testService struct {
	mux   *http.ServeMux
	store *fakeStore
	round *testRound
	kM    []byte
}

// newService serves rd, with its k_eph wrapped under a fresh k_M.
func newService(t testing.TB, rd *testRound) *testService {
	t.Helper()
	kM := randomBytes(t, wrap.KeySize)
	sealed, err := wrap.Seal(kM, rd.kEph, protocol.RoundKeyAAD(rd.rid))
	if err != nil {
		t.Fatal(err)
	}
	hash := protocol.PKEHash(rd.pkE)
	s := &testService{mux: http.NewServeMux(), round: rd, kM: kM, store: &fakeStore{
		open:    map[uuid.UUID]OpenRound{rd.rid: {Ring: rd.ring.Encode(), EvaluatorKeyHash: hash[:]}},
		keys:    map[uuid.UUID]RoundKey{rd.rid: {Nonce: sealed[:wrap.NonceSize], Wrapped: sealed[wrap.NonceSize:]}},
		digests: map[string]bool{},
	}}
	Register(s.mux, s.store, kM, testLimit)
	return s
}

// testLimit is the default SUBMIT_MAX_BYTES.
const testLimit = 64_000

// post submits b to round rid and returns the recorder.
func (s *testService) post(rid string, b []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/submit/v1/rounds/"+rid+"/feedback", bytes.NewReader(b))
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	return rec
}

// submit posts (c, sigma) to the service's round.
func (s *testService) submit(t testing.TB, c, sigma []byte) *httptest.ResponseRecorder {
	t.Helper()
	return s.post(s.round.rid.String(), body(t, c, sigma))
}

// wantError checks that rec is an APIError with status and code, and that
// nothing was staged.
func (s *testService) wantError(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d; body %s", rec.Code, status, rec.Body)
	}
	var e protocol.APIError
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Code != code {
		t.Fatalf("body %s, want code %q", rec.Body, code)
	}
	if len(s.store.staged) != 0 {
		t.Fatal("a refused submission was staged")
	}
}

func TestHealthz(t *testing.T) {
	s := newService(t, newRound(t, 5))
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestSubmitStagesASealedRecord(t *testing.T) {
	rd := newRound(t, 5)
	s := newService(t, rd)
	c, sigma := rd.valid(t, 2)
	rec := s.submit(t, c, sigma)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	var resp protocol.SubmitResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	d := protocol.Receipt(c, sigma)
	if !bytes.Equal(resp.Receipt, d[:]) {
		t.Fatal("the receipt is not d = SHA3-256(TagDigest || c || sigma)")
	}

	if len(s.store.staged) != 1 {
		t.Fatalf("%d records staged, want 1", len(s.store.staged))
	}
	got := s.store.staged[0]
	e, err := protocol.StagingDigest(rd.kEph, d)
	if err != nil {
		t.Fatal(err)
	}
	if got.RoundID != rd.rid || !bytes.Equal(got.Digest, e[:]) || len(got.Nonce) != wrap.NonceSize {
		t.Fatalf("record = %+v", got)
	}
	if got.RecordID[6]>>4 != 4 || got.RecordID[8]>>6 != 0b10 {
		t.Fatalf("rec_id %s is not a random version 4 UUID (SR9)", got.RecordID)
	}
	pt, err := wrap.Open(rd.kEph, bytes.Join([][]byte{got.Nonce, got.Blob}, nil), protocol.StagingAAD(rd.rid, got.RecordID))
	if err != nil {
		t.Fatalf("the record does not open under k_eph with AAD rid || rec_id: %v", err)
	}
	if !bytes.Equal(pt, bytes.Join([][]byte{c, sigma}, nil)) {
		t.Fatal("the record does not hold c || sigma")
	}
	if bytes.Contains(got.Blob, c[:64]) || bytes.Contains(got.Digest, d[:]) {
		t.Fatal("the record shares bytes with the published form (SR9)")
	}
}

func TestSubmitTwiceIsADuplicate(t *testing.T) {
	rd := newRound(t, 5)
	s := newService(t, rd)
	c, sigma := rd.valid(t, 0)
	if rec := s.submit(t, c, sigma); rec.Code != http.StatusAccepted {
		t.Fatalf("first: status = %d", rec.Code)
	}
	rec := s.submit(t, c, sigma)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), protocol.CodeDuplicate) {
		t.Fatalf("replay: status = %d, body %s (SR8)", rec.Code, rec.Body)
	}
	if len(s.store.staged) != 1 {
		t.Fatalf("%d records staged", len(s.store.staged))
	}
}

func TestSameMemberMaySubmitTwice(t *testing.T) {
	// tally-worker counts distinct signers, not records.
	rd := newRound(t, 5)
	s := newService(t, rd)
	for range 2 {
		c, sigma := rd.valid(t, 1)
		if rec := s.submit(t, c, sigma); rec.Code != http.StatusAccepted {
			t.Fatalf("status = %d", rec.Code)
		}
	}
	if len(s.store.staged) != 2 || s.store.staged[0].RecordID == s.store.staged[1].RecordID {
		t.Fatal("want two records with their own ids")
	}
}

func TestSubmitToARoundThatIsNotOpen(t *testing.T) {
	rd := newRound(t, 5)
	c, sigma := rd.valid(t, 0)

	s := newService(t, rd)
	s.wantError(t, s.post(uuid.NewV4().String(), body(t, c, sigma)), http.StatusConflict, protocol.CodeRoundNotOpen)

	s = newService(t, rd)
	delete(s.store.open, rd.rid) // closed, or not open yet
	s.wantError(t, s.submit(t, c, sigma), http.StatusConflict, protocol.CodeRoundNotOpen)

	s = newService(t, rd)
	delete(s.store.keys, rd.rid) // tally-worker is closing it
	s.wantError(t, s.submit(t, c, sigma), http.StatusConflict, protocol.CodeRoundNotOpen)
}

func TestSubmitRacingTheClose(t *testing.T) {
	// tally-worker deletes the round key between the read and the insert:
	// the database's foreign key refuses the record.
	rd := newRound(t, 5)
	s := newService(t, rd)
	s.mux = http.NewServeMux()
	Register(s.mux, closingStore{s.store}, s.kM, testLimit)
	c, sigma := rd.valid(t, 0)
	s.wantError(t, s.submit(t, c, sigma), http.StatusConflict, protocol.CodeRoundNotOpen)
}

// closingStore loses the round key right after handing it out, as when
// tally-worker closes the round between the read and the insert.
type closingStore struct{ *fakeStore }

func (s closingStore) RoundKey(ctx context.Context, rid uuid.UUID) (RoundKey, error) {
	k, err := s.fakeStore.RoundKey(ctx, rid)
	delete(s.keys, rid)
	return k, err
}

func TestSubmitRefusesBadRoundID(t *testing.T) {
	rd := newRound(t, 5)
	s := newService(t, rd)
	c, sigma := rd.valid(t, 0)
	for _, rid := range []string{"x", strings.ToUpper(rd.rid.String()), strings.ReplaceAll(rd.rid.String(), "-", "")} {
		s.wantError(t, s.post(rid, body(t, c, sigma)), http.StatusBadRequest, protocol.CodeBadRequest)
	}
}

func TestSubmitRefusesBadBody(t *testing.T) {
	rd := newRound(t, 5)
	s := newService(t, rd)
	c, sigma := rd.valid(t, 0)
	good := string(body(t, c, sigma))
	for _, tc := range []struct {
		name, body string
		status     int
		code       string
	}{
		{"not JSON", "{", http.StatusBadRequest, protocol.CodeBadRequest},
		{"unknown member", strings.Replace(good, "{", `{"sub":"alice",`, 1), http.StatusBadRequest, protocol.CodeBadRequest},
		{"not base64", `{"c":"!!","sigma":""}`, http.StatusBadRequest, protocol.CodeBadRequest},
		{"over 64,000 bytes", `{"c":"` + strings.Repeat("A", testLimit) + `"}`, http.StatusRequestEntityTooLarge, protocol.CodeInvalidSize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.wantError(t, s.post(rd.rid.String(), []byte(tc.body)), tc.status, tc.code)
		})
	}
}

// TestSubmitLargestRings checks the default limit against real submissions
// (PLAN 34): rings of R_MAX = 1000 and of 1382 members go through, and a ring
// of 1383 members no longer fits 64000 bytes.
func TestSubmitLargestRings(t *testing.T) {
	if testing.Short() {
		t.Skip("signs over rings of 1000 and more")
	}
	for _, tc := range []struct {
		n      int
		status int
	}{{1000, http.StatusAccepted}, {1382, http.StatusAccepted}, {1383, http.StatusRequestEntityTooLarge}} {
		s := newService(t, newRound(t, tc.n))
		c, sigma := s.round.valid(t, tc.n-1)
		if got := len(body(t, c, sigma)); got != protocol.SubmitRequestSize(tc.n) {
			t.Fatalf("ring of %d: body is %d bytes, SubmitRequestSize says %d", tc.n, got, protocol.SubmitRequestSize(tc.n))
		}
		if rec := s.submit(t, c, sigma); rec.Code != tc.status {
			t.Errorf("ring of %d: status = %d, want %d", tc.n, rec.Code, tc.status)
		}
	}
}

func TestSubmitRefusesWrongSizes(t *testing.T) {
	rd := newRound(t, 5)
	s := newService(t, rd)
	c, sigma := rd.valid(t, 0)

	// A ring of six that holds the five members and one outsider: a valid
	// signature, but for another ring size.
	outPK, _, err := lsag.Scheme{}.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keys := [][]byte{outPK}
	for i := range rd.ring.Len() {
		keys = append(keys, rd.ring.Key(i))
	}
	six, err := lrs.NewRing(keys, lsag.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}
	member := six.Index(rd.ring.Key(0))

	for _, tc := range []struct {
		name     string
		c, sigma []byte
	}{
		{"c one byte short", c[:len(c)-1], sigma},
		{"c one byte long", append(bytes.Clone(c), 0), sigma},
		{"sigma one member short", c, sigma[:len(sigma)-32]},
		{"sigma one member long", c, append(bytes.Clone(sigma), make([]byte, 32)...)},
		{"sigma for a ring of six", c, rd.sign(t, c, six, member, rd.sks[0], rd.rid)},
		{"empty", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.wantError(t, s.submit(t, tc.c, tc.sigma), http.StatusBadRequest, protocol.CodeInvalidSize)
		})
	}
}

func TestSubmitRefusesBadHeader(t *testing.T) {
	rd := newRound(t, 5)
	s := newService(t, rd)
	other := newRound(t, 5)
	for _, tc := range []struct {
		name   string
		change func(*protocol.Header)
	}{
		{"another round", func(h *protocol.Header) { h.RoundID = other.rid }},
		{"another pk_E", func(h *protocol.Header) { h.PKEHash = protocol.PKEHash(other.pkE) }},
		{"another version", func(h *protocol.Header) { h.Version = 2 }},
		{"another suite", func(h *protocol.Header) { h.Suite = 2 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := rd.header()
			tc.change(&h)
			c := envelope(t, h)
			s.wantError(t, s.submit(t, c, rd.sign(t, c, rd.ring, 0, rd.sks[0], rd.rid)), http.StatusBadRequest, protocol.CodeInvalidHeader)
		})
	}
}

func TestSubmitRefusesBadSignature(t *testing.T) {
	rd := newRound(t, 5)
	s := newService(t, rd)
	c, sigma := rd.valid(t, 0)

	// An outsider who swaps themself into a copy of the ring: same size,
	// another ring.
	outPK, outSK, err := lsag.Scheme{}.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keys := [][]byte{outPK}
	for i := 1; i < rd.ring.Len(); i++ {
		keys = append(keys, rd.ring.Key(i))
	}
	forged, err := lrs.NewRing(keys, lsag.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}

	flipped := bytes.Clone(sigma)
	flipped[len(flipped)/2] ^= 1
	otherC := envelope(t, rd.header())
	for _, tc := range []struct {
		name     string
		c, sigma []byte
	}{
		{"one bit flipped", c, flipped},
		{"signed for another c", otherC, sigma},
		{"linked under another round", c, rd.sign(t, c, rd.ring, 0, rd.sks[0], uuid.NewV4())},
		{"an outsider's ring", c, rd.sign(t, c, forged, forged.Index(outPK), outSK, rd.rid)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.wantError(t, s.submit(t, tc.c, tc.sigma), http.StatusBadRequest, protocol.CodeInvalidSig)
		})
	}
}

func TestSubmitWithTheWrongKM(t *testing.T) {
	// A k_M that does not open the round key is a server fault: nothing is
	// staged under a key tally-worker could not open.
	rd := newRound(t, 5)
	s := newService(t, rd)
	s.mux = http.NewServeMux()
	Register(s.mux, s.store, randomBytes(t, wrap.KeySize), testLimit)
	c, sigma := rd.valid(t, 0)
	if rec := s.submit(t, c, sigma); rec.Code != http.StatusInternalServerError || len(s.store.staged) != 0 {
		t.Fatalf("status = %d, %d staged", rec.Code, len(s.store.staged))
	}
}

func TestStoreFailures(t *testing.T) {
	rd := newRound(t, 5)
	c, sigma := rd.valid(t, 0)
	s := newService(t, rd)
	s.store.err = errors.New("database down")
	rec := s.submit(t, c, sigma)
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "database") {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body)
	}

	s = newService(t, rd)
	s.store.open[rd.rid] = OpenRound{Ring: []byte{0, 0, 0, 1}, EvaluatorKeyHash: s.store.open[rd.rid].EvaluatorKeyHash}
	if rec := s.submit(t, c, sigma); rec.Code != http.StatusInternalServerError {
		t.Fatalf("corrupt ring: status = %d", rec.Code)
	}
}

func TestSubmitLogsNothing(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(old)

	rd := newRound(t, 5)
	s := newService(t, rd)
	c, sigma := rd.valid(t, 0)
	s.submit(t, c, sigma)                     // accepted
	s.submit(t, c, sigma)                     // duplicate
	s.submit(t, c, sigma[:10])                // wrong size
	s.post("x", nil)                          // bad rid
	s.store.err = errors.New("database down") // server fault
	s.submit(t, c, sigma)
	if logs.Len() != 0 {
		t.Fatalf("the submission path logged: %s", logs.String())
	}
}

// FuzzSubmit posts arbitrary bodies to an open round. Whatever arrives, the
// answer is an acceptance or a documented refusal, never a server error, and
// only an acceptance stages a record.
func FuzzSubmit(f *testing.F) {
	rd := newRound(f, 3)
	c, sigma := rd.valid(f, 0)
	f.Add(body(f, c, sigma))
	f.Add(body(f, c[:100], sigma))
	f.Add(body(f, c, sigma[:len(sigma)-1]))
	f.Add([]byte(`{"c":"","sigma":""}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		s := newService(t, rd)
		rec := s.post(rd.rid.String(), b)
		switch rec.Code {
		case http.StatusAccepted:
			if len(s.store.staged) != 1 {
				t.Fatalf("accepted with %d records staged", len(s.store.staged))
			}
		case http.StatusBadRequest, http.StatusConflict, http.StatusRequestEntityTooLarge:
			if len(s.store.staged) != 0 {
				t.Fatal("a refused submission was staged")
			}
		default:
			t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
		}
	})
}
