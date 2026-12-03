package attest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"io"
	"reflect"
	"testing"

	"github.com/google/go-tpm/legacy/tpm2"
)

type quoteTestAK struct {
	priv *ecdsa.PrivateKey
	pub  *AKPublic
}

func newQuoteTestAK(t *testing.T) *quoteTestAK {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey() failed: %v", err)
	}
	return &quoteTestAK{
		priv: priv,
		pub: &AKPublic{
			Public: &priv.PublicKey,
			Hash:   crypto.SHA256,
		},
	}
}

type testPCRID struct {
	bank  HashAlg
	index int
}

type testLogEvent struct {
	index int
	typ   EventType
	data  []byte
	banks []HashAlg
}

type testLog struct {
	raw  []byte
	pcrs map[testPCRID][]byte
}

func buildTestLog(t *testing.T, banks []HashAlg, events []testLogEvent) *testLog {
	t.Helper()
	if len(banks) == 0 {
		t.Fatal("buildTestLog called with no banks")
	}

	pcrs := make(map[testPCRID][]byte)
	for _, bank := range banks {
		hash := mustCryptoHash(t, bank)
		for index := 0; index <= 23; index++ {
			value := make([]byte, hash.Size())
			if index >= 17 && index <= 22 {
				for i := range value {
					value[i] = 0xff
				}
			}
			pcrs[testPCRID{bank: bank, index: index}] = value
		}
	}

	for _, event := range events {
		for _, bank := range event.banks {
			digest := hashBytes(t, bank, event.data)
			prev := pcrs[testPCRID{bank: bank, index: event.index}]
			h := mustCryptoHash(t, bank).New()
			h.Write(prev)
			h.Write(digest)
			pcrs[testPCRID{bank: bank, index: event.index}] = h.Sum(nil)
		}
	}

	var spec bytes.Buffer
	spec.WriteString("Spec ID Event03\x00")
	writeLE(t, &spec, uint32(0)) // platform class
	spec.Write([]byte{0, 2, 0, 8})
	writeLE(t, &spec, uint32(len(banks)))
	for _, bank := range banks {
		writeLE(t, &spec, uint16(bank))
		writeLE(t, &spec, uint16(mustCryptoHash(t, bank).Size()))
	}
	spec.Write([]byte{0}) // vendor info size

	var out bytes.Buffer
	// The initial TPM 1.2-format event carries the crypto-agile Spec ID event.
	writeLE(t, &out, uint32(0))
	writeLE(t, &out, uint32(eventTypeNoAction))
	out.Write(make([]byte, 20))
	writeLE(t, &out, uint32(spec.Len()))
	out.Write(spec.Bytes())

	for _, event := range events {
		writeLE(t, &out, uint32(event.index))
		writeLE(t, &out, uint32(event.typ))
		writeLE(t, &out, uint32(len(event.banks)))
		for _, bank := range event.banks {
			writeLE(t, &out, uint16(bank))
			out.Write(hashBytes(t, bank, event.data))
		}
		writeLE(t, &out, uint32(len(event.data)))
		out.Write(event.data)
	}

	return &testLog{raw: out.Bytes(), pcrs: pcrs}
}

func (l *testLog) pcrSet(t *testing.T, ids ...testPCRID) []PCR {
	t.Helper()
	out := make([]PCR, 0, len(ids))
	for _, id := range ids {
		digest, ok := l.pcrs[id]
		if !ok {
			t.Fatalf("no PCR value for %v/%d", id.bank, id.index)
		}
		out = append(out, PCR{
			Index:     id.index,
			Digest:    append([]byte(nil), digest...),
			DigestAlg: mustCryptoHash(t, id.bank),
		})
	}
	return out
}

func (ak *quoteTestAK) signQuote(t *testing.T, challenge []byte, bank HashAlg, selected []int, pcrs map[testPCRID][]byte) Quote {
	t.Helper()
	hash := mustCryptoHash(t, bank)
	h := hash.New()
	for _, index := range selected {
		digest, ok := pcrs[testPCRID{bank: bank, index: index}]
		if !ok {
			t.Fatalf("cannot quote missing PCR %v/%d", bank, index)
		}
		h.Write(digest)
	}
	pcrDigest := h.Sum(nil)

	att, err := (tpm2.AttestationData{
		Magic:     0xff544347,
		Type:      tpm2.TagAttestQuote,
		ExtraData: challenge,
		AttestedQuoteInfo: &tpm2.QuoteInfo{
			PCRSelection: tpm2.PCRSelection{Hash: tpm2.Algorithm(bank), PCRs: selected},
			PCRDigest:    pcrDigest,
		},
	}).Encode()
	if err != nil {
		t.Fatalf("encoding quote attestation: %v", err)
	}

	digest := sha256.Sum256(att)
	r, s, err := ecdsa.Sign(rand.Reader, ak.priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign() failed: %v", err)
	}
	sig, err := (tpm2.Signature{
		Alg: tpm2.AlgECDSA,
		ECC: &tpm2.SignatureECC{
			HashAlg: tpm2.AlgSHA256,
			R:       r,
			S:       s,
		},
	}).Encode()
	if err != nil {
		t.Fatalf("encoding quote signature: %v", err)
	}
	return Quote{Quote: att, Signature: sig}
}

func TestVerifyPlatformStrictSuccess(t *testing.T) {
	ak := newQuoteTestAK(t)
	challenge := []byte("challenge-for-this-boot")
	log := buildTestLog(t, []HashAlg{HashSHA1, HashSHA256}, []testLogEvent{
		{index: 16, typ: 0x80000003, data: []byte("bootloader"), banks: []HashAlg{HashSHA1, HashSHA256}},
		{index: 23, typ: 0x80000003, data: []byte("kernel"), banks: []HashAlg{HashSHA1, HashSHA256}},
	})
	ids := []testPCRID{
		{bank: HashSHA1, index: 16},
		{bank: HashSHA1, index: 23},
		{bank: HashSHA256, index: 16},
		{bank: HashSHA256, index: 23},
	}
	pcrs := log.pcrSet(t, ids...)
	quotes := []Quote{
		ak.signQuote(t, challenge, HashSHA1, []int{16, 23}, log.pcrs),
		ak.signQuote(t, challenge, HashSHA256, []int{16, 23}, log.pcrs),
	}

	got, err := ak.pub.VerifyPlatform(quotes, pcrs, challenge, log.raw)
	if err != nil {
		t.Fatalf("VerifyPlatform() failed: %v", err)
	}

	wantFingerprint := fingerprintForTest(t, ak.priv.Public())
	challengeSum := sha256.Sum256(challenge)
	logSum := sha256.Sum256(log.raw)
	if !bytes.Equal(got.AKFingerprint, wantFingerprint) {
		t.Errorf("AKFingerprint = %x, want %x", got.AKFingerprint, wantFingerprint)
	}
	if !bytes.Equal(got.ChallengeDigest, challengeSum[:]) {
		t.Errorf("ChallengeDigest = %x, want %x", got.ChallengeDigest, challengeSum[:])
	}
	if !bytes.Equal(got.EventLogDigest, logSum[:]) {
		t.Errorf("EventLogDigest = %x, want %x", got.EventLogDigest, logSum[:])
	}
	if len(got.Workarounds) != 0 {
		t.Errorf("Workarounds = %v, want none", got.Workarounds)
	}
	if len(got.PCRs) != len(ids) {
		t.Fatalf("len(PCRs) = %d, want %d", len(got.PCRs), len(ids))
	}
	for i, id := range ids {
		verified := got.PCRs[i]
		if verified.Bank != id.bank || verified.Index != id.index {
			t.Errorf("PCRs[%d] identity = %v/%d, want %v/%d", i, verified.Bank, verified.Index, id.bank, id.index)
		}
		if !bytes.Equal(verified.Digest, log.pcrs[id]) {
			t.Errorf("PCRs[%d].Digest = %x, want %x", i, verified.Digest, log.pcrs[id])
		}
	}

	for _, pcr := range pcrs {
		if pcr.QuoteVerified() {
			t.Errorf("strict verification set QuoteVerified on PCR %d (%v)", pcr.Index, pcr.DigestAlg)
		}
	}

	// The result must not alias any caller-owned evidence.
	wantPCRs := cloneVerifiedPCRs(got.PCRs)
	pcrs[0].Digest[0] ^= 0xff
	quotes[0].Quote[0] ^= 0xff
	challenge[0] ^= 0xff
	log.raw[0] ^= 0xff
	if !reflect.DeepEqual(got.PCRs, wantPCRs) {
		t.Error("result PCRs changed after mutating input evidence")
	}
	if !bytes.Equal(got.ChallengeDigest, challengeSum[:]) {
		t.Error("result challenge digest changed after mutating the challenge")
	}
	if !bytes.Equal(got.EventLogDigest, logSum[:]) {
		t.Error("result log digest changed after mutating the event log")
	}
}

func TestVerifyPlatformStrictRejectsReusedVerificationState(t *testing.T) {
	ak := newQuoteTestAK(t)
	challenge := []byte("challenge-for-this-boot")
	log := buildTestLog(t, []HashAlg{HashSHA256}, []testLogEvent{
		{index: 16, typ: 0x80000003, data: []byte("bootloader"), banks: []HashAlg{HashSHA256}},
		{index: 23, typ: 0x80000003, data: []byte("kernel"), banks: []HashAlg{HashSHA256}},
	})
	pcrs := log.pcrSet(t,
		testPCRID{bank: HashSHA256, index: 16},
		testPCRID{bank: HashSHA256, index: 23},
	)
	fullQuote := ak.signQuote(t, challenge, HashSHA256, []int{16, 23}, log.pcrs)
	if err := ak.pub.VerifyAll([]Quote{fullQuote}, pcrs, challenge); err != nil {
		t.Fatalf("VerifyAll() failed: %v", err)
	}
	for _, pcr := range pcrs {
		if !pcr.QuoteVerified() {
			t.Fatalf("VerifyAll() did not set QuoteVerified on PCR %d", pcr.Index)
		}
	}

	// A later proof has a valid quote for PCR 16 only. The stale
	// QuoteVerified flags on PCR 23 must not contribute to the verdict.
	partialQuote := ak.signQuote(t, challenge, HashSHA256, []int{16}, log.pcrs)
	before := clonePCRs(pcrs)
	got, err := ak.pub.VerifyPlatform([]Quote{partialQuote}, pcrs, challenge, log.raw)
	if err == nil {
		t.Fatalf("VerifyPlatform() succeeded with stale verification state, got %+v", got)
	}
	if !reflect.DeepEqual(pcrs, before) {
		t.Error("VerifyPlatform() modified PCR inputs on failure")
	}

	newChallenge := []byte("challenge-for-the-next-boot")
	newPartialQuote := ak.signQuote(t, newChallenge, HashSHA256, []int{16}, log.pcrs)
	if got, err := ak.pub.VerifyPlatform([]Quote{newPartialQuote}, pcrs, newChallenge, log.raw); err == nil {
		t.Fatalf("VerifyPlatform() accepted a new challenge with a missing quote: %+v", got)
	}
	if !reflect.DeepEqual(pcrs, before) {
		t.Error("VerifyPlatform() modified PCR inputs on the second failed verification")
	}
}

func TestVerifyPlatformStrictRejectsBrokenQuote(t *testing.T) {
	ak := newQuoteTestAK(t)
	challenge := []byte("challenge-for-this-boot")
	log := buildTestLog(t, []HashAlg{HashSHA256}, []testLogEvent{
		{index: 16, typ: 0x80000003, data: []byte("bootloader"), banks: []HashAlg{HashSHA256}},
		{index: 23, typ: 0x80000003, data: []byte("kernel"), banks: []HashAlg{HashSHA256}},
	})
	pcrs := log.pcrSet(t,
		testPCRID{bank: HashSHA256, index: 16},
		testPCRID{bank: HashSHA256, index: 23},
	)
	quotes := []Quote{
		ak.signQuote(t, challenge, HashSHA256, []int{16}, log.pcrs),
		ak.signQuote(t, challenge, HashSHA256, []int{23}, log.pcrs),
	}
	if got, err := ak.pub.VerifyPlatform(quotes, pcrs, challenge, log.raw); err != nil {
		t.Fatalf("VerifyPlatform() rejected complementary same-bank quotes: %+v, %v", got, err)
	}
	quotes[1].Signature[len(quotes[1].Signature)-1] ^= 0xff

	beforePCRs := clonePCRs(pcrs)
	beforeQuotes := cloneQuotes(quotes)
	if got, err := ak.pub.VerifyPlatform(quotes, pcrs, challenge, log.raw); err == nil {
		t.Fatalf("VerifyPlatform() accepted a broken quote: %+v", got)
	}
	if !reflect.DeepEqual(pcrs, beforePCRs) {
		t.Error("VerifyPlatform() modified PCR inputs on failure")
	}
	if !reflect.DeepEqual(quotes, beforeQuotes) {
		t.Error("VerifyPlatform() modified quote inputs on failure")
	}

	// The first quote is valid but does not cover PCR 23 on its own.
	if got, err := ak.pub.VerifyPlatform(quotes[:1], pcrs, challenge, log.raw); err == nil {
		t.Fatalf("VerifyPlatform() accepted incomplete quote coverage: %+v", got)
	}
}

func TestVerifyPlatformStrictSameIndexTwoBanks(t *testing.T) {
	ak := newQuoteTestAK(t)
	challenge := []byte("challenge-for-this-boot")
	log := buildTestLog(t, []HashAlg{HashSHA1, HashSHA256}, []testLogEvent{
		{index: 16, typ: 0x80000003, data: []byte("bootloader"), banks: []HashAlg{HashSHA1, HashSHA256}},
	})
	pcrs := log.pcrSet(t,
		testPCRID{bank: HashSHA1, index: 16},
		testPCRID{bank: HashSHA256, index: 16},
	)
	quotes := []Quote{
		ak.signQuote(t, challenge, HashSHA1, []int{16}, log.pcrs),
		ak.signQuote(t, challenge, HashSHA256, []int{16}, log.pcrs),
	}

	got, err := ak.pub.VerifyPlatform(quotes, pcrs, challenge, log.raw)
	if err != nil {
		t.Fatalf("VerifyPlatform() failed: %v", err)
	}
	if len(got.PCRs) != 2 {
		t.Fatalf("len(PCRs) = %d, want 2", len(got.PCRs))
	}
	if got.PCRs[0].Index != 16 || got.PCRs[1].Index != 16 ||
		got.PCRs[0].Bank != HashSHA1 || got.PCRs[1].Bank != HashSHA256 {
		t.Errorf("verified identities = %+v, want SHA1/16 and SHA256/16", got.PCRs)
	}

	if got, err := ak.pub.VerifyPlatform(quotes[1:], pcrs, challenge, log.raw); err == nil {
		t.Fatalf("VerifyPlatform() accepted an uncovered SHA1 PCR: %+v", got)
	}

	sha256PCRs := log.pcrSet(t, testPCRID{bank: HashSHA256, index: 16})
	if got, err := ak.pub.VerifyPlatform(quotes[:1], sha256PCRs, challenge, log.raw); err == nil {
		t.Fatalf("VerifyPlatform() accepted a SHA1 quote for only a SHA256 PCR: %+v", got)
	}

	duplicatePCRs := log.pcrSet(t,
		testPCRID{bank: HashSHA256, index: 16},
		testPCRID{bank: HashSHA256, index: 16},
	)
	if got, err := ak.pub.VerifyPlatform(quotes[1:], duplicatePCRs, challenge, log.raw); err == nil {
		t.Fatalf("VerifyPlatform() accepted duplicate PCR identities: %+v", got)
	}
}

func TestVerifyPlatformStrictWrongChallenge(t *testing.T) {
	ak := newQuoteTestAK(t)
	challenge := []byte("challenge-for-this-boot")
	otherChallenge := []byte("challenge-for-another-boot")
	log := buildTestLog(t, []HashAlg{HashSHA256}, []testLogEvent{
		{index: 16, typ: 0x80000003, data: []byte("bootloader"), banks: []HashAlg{HashSHA256}},
	})
	pcrs := log.pcrSet(t, testPCRID{bank: HashSHA256, index: 16})
	quote := ak.signQuote(t, challenge, HashSHA256, []int{16}, log.pcrs)

	if got, err := ak.pub.VerifyPlatform([]Quote{quote}, pcrs, otherChallenge, log.raw); err == nil {
		t.Fatalf("VerifyPlatform() accepted a quote for another challenge: %+v", got)
	}
}

func TestVerifyPlatformStrictLogCoverage(t *testing.T) {
	ak := newQuoteTestAK(t)
	challenge := []byte("challenge-for-this-boot")
	log := buildTestLog(t, []HashAlg{HashSHA256}, []testLogEvent{
		{index: 16, typ: 0x80000003, data: []byte("bootloader"), banks: []HashAlg{HashSHA256}},
	})
	pcrs := log.pcrSet(t,
		testPCRID{bank: HashSHA256, index: 16},
		testPCRID{bank: HashSHA256, index: 23},
	)
	// PCR 23 has no measurements in the log and is not at its initial value.
	unexplained := sha256.Sum256([]byte("unexplained-pcr-23"))
	log.pcrs[testPCRID{bank: HashSHA256, index: 23}] = unexplained[:]
	pcrs[1].Digest = append([]byte(nil), unexplained[:]...)
	quote := ak.signQuote(t, challenge, HashSHA256, []int{16, 23}, log.pcrs)

	if got, err := ak.pub.VerifyPlatform([]Quote{quote}, pcrs, challenge, log.raw); err == nil {
		t.Fatalf("VerifyPlatform() accepted a PCR missing from the log: %+v", got)
	}

	// The same missing measurement is acceptable when the register still has
	// its PC Client initial value, which means it was never extended.
	log.pcrs[testPCRID{bank: HashSHA256, index: 23}] = make([]byte, sha256.Size)
	pcrs[1].Digest = make([]byte, sha256.Size)
	quote = ak.signQuote(t, challenge, HashSHA256, []int{16, 23}, log.pcrs)
	if got, err := ak.pub.VerifyPlatform([]Quote{quote}, pcrs, challenge, log.raw); err != nil {
		t.Fatalf("VerifyPlatform() rejected an initial PCR with no measurements: %+v, %v", got, err)
	}
}

func TestVerifyPlatformStrictDoesNotCrossFillBanks(t *testing.T) {
	ak := newQuoteTestAK(t)
	challenge := []byte("challenge-for-this-boot")
	// The event at PCR 16 only carries a SHA1 digest, not a SHA256 digest.
	log := buildTestLog(t, []HashAlg{HashSHA1, HashSHA256}, []testLogEvent{
		{index: 16, typ: 0x80000003, data: []byte("bootloader"), banks: []HashAlg{HashSHA1}},
	})
	sha256Value := sha256.Sum256([]byte("a-sha256-pcr-value-the-log-does-not-explain"))
	log.pcrs[testPCRID{bank: HashSHA256, index: 16}] = sha256Value[:]
	pcrs := log.pcrSet(t,
		testPCRID{bank: HashSHA1, index: 16},
		testPCRID{bank: HashSHA256, index: 16},
	)
	quotes := []Quote{
		ak.signQuote(t, challenge, HashSHA1, []int{16}, log.pcrs),
		ak.signQuote(t, challenge, HashSHA256, []int{16}, log.pcrs),
	}

	if got, err := ak.pub.VerifyPlatform(quotes, pcrs, challenge, log.raw); err == nil {
		t.Fatalf("VerifyPlatform() used a SHA1 log event to explain a SHA256 PCR: %+v", got)
	}
}

func TestVerifyPlatformStrictWorkarounds(t *testing.T) {
	ak := newQuoteTestAK(t)
	challenge := []byte("challenge-for-this-boot")
	log := buildTestLog(t, []HashAlg{HashSHA256}, []testLogEvent{
		{index: 10, typ: 0x80000003, data: []byte("unrelated-event"), banks: []HashAlg{HashSHA256}},
	})

	// PCR 5 reflects the two EBS events that are missing from the log. This
	// is exactly the case the EBS Invocation + Success workaround repairs.
	initial := make([]byte, sha256.Size)
	invocation := sha256.Sum256([]byte(ebsInvocation))
	success := sha256.Sum256([]byte(ebsSuccess))
	h := sha256.New()
	h.Write(initial)
	h.Write(invocation[:])
	afterInvocation := h.Sum(nil)
	h = sha256.New()
	h.Write(afterInvocation)
	h.Write(success[:])
	log.pcrs[testPCRID{bank: HashSHA256, index: 5}] = h.Sum(nil)

	pcrs := log.pcrSet(t, testPCRID{bank: HashSHA256, index: 5})
	quote := ak.signQuote(t, challenge, HashSHA256, []int{5}, log.pcrs)
	beforeLog := append([]byte(nil), log.raw...)

	if got, err := ak.pub.VerifyPlatform([]Quote{quote}, pcrs, challenge, log.raw); err == nil {
		t.Fatalf("VerifyPlatform() applied a workaround by default: %+v", got)
	}

	got, err := ak.pub.VerifyPlatform([]Quote{quote}, pcrs, challenge, log.raw, PlatformVerifyOptions{AllowEventLogWorkarounds: true})
	if err != nil {
		t.Fatalf("VerifyPlatform() with workarounds failed: %v", err)
	}
	if len(got.Workarounds) != 1 || got.Workarounds[0] != "EBS Invocation + Success" {
		t.Errorf("Workarounds = %v, want [EBS Invocation + Success]", got.Workarounds)
	}
	wantLogSum := sha256.Sum256(log.raw)
	if !bytes.Equal(got.EventLogDigest, wantLogSum[:]) {
		t.Errorf("EventLogDigest = %x, want the digest of the unmodified input %x", got.EventLogDigest, wantLogSum[:])
	}
	if !bytes.Equal(log.raw, beforeLog) {
		t.Error("VerifyPlatform() modified the input event log while applying a workaround")
	}
}

func TestVerifyPlatformStrictRejectsMalformedInputs(t *testing.T) {
	ak := newQuoteTestAK(t)
	challenge := []byte("challenge-for-this-boot")
	log := buildTestLog(t, []HashAlg{HashSHA256}, []testLogEvent{
		{index: 16, typ: 0x80000003, data: []byte("bootloader"), banks: []HashAlg{HashSHA256}},
	})
	pcrs := log.pcrSet(t, testPCRID{bank: HashSHA256, index: 16})
	quote := ak.signQuote(t, challenge, HashSHA256, []int{16}, log.pcrs)

	tests := []struct {
		name      string
		quotes    []Quote
		pcrs      []PCR
		challenge []byte
		eventLog  []byte
	}{
		{
			name:      "empty challenge",
			quotes:    []Quote{quote},
			pcrs:      pcrs,
			challenge: nil,
			eventLog:  log.raw,
		},
		{
			name:      "empty quotes",
			quotes:    nil,
			pcrs:      pcrs,
			challenge: challenge,
			eventLog:  log.raw,
		},
		{
			name:      "empty pcrs",
			quotes:    []Quote{quote},
			pcrs:      nil,
			challenge: challenge,
			eventLog:  log.raw,
		},
		{
			name:      "empty event log",
			quotes:    []Quote{quote},
			pcrs:      pcrs,
			challenge: challenge,
			eventLog:  nil,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ak.pub.VerifyPlatform(test.quotes, test.pcrs, test.challenge, test.eventLog)
			if err == nil {
				t.Fatalf("VerifyPlatform() succeeded, got %+v", got)
			}
		})
	}

	wrongSize := clonePCRs(pcrs)
	wrongSize[0].Digest = wrongSize[0].Digest[:sha256.Size-1]
	if got, err := ak.pub.VerifyPlatform([]Quote{quote}, wrongSize, challenge, log.raw); err == nil {
		t.Fatalf("VerifyPlatform() accepted a short PCR digest: %+v", got)
	}

	unknownAlg := clonePCRs(pcrs)
	unknownAlg[0].DigestAlg = crypto.Hash(0)
	if got, err := ak.pub.VerifyPlatform([]Quote{quote}, unknownAlg, challenge, log.raw); err == nil {
		t.Fatalf("VerifyPlatform() accepted an unknown digest algorithm: %+v", got)
	}

	emptySelection := ak.signQuote(t, challenge, HashSHA256, nil, log.pcrs)
	if got, err := ak.pub.VerifyPlatform([]Quote{emptySelection}, pcrs, challenge, log.raw); err == nil {
		t.Fatalf("VerifyPlatform() accepted a quote over no PCRs: %+v", got)
	}
}

func TestVerifyPlatformStrictInputsUnchangedOnSuccess(t *testing.T) {
	ak := newQuoteTestAK(t)
	challenge := []byte("challenge-for-this-boot")
	log := buildTestLog(t, []HashAlg{HashSHA256}, []testLogEvent{
		{index: 16, typ: 0x80000003, data: []byte("bootloader"), banks: []HashAlg{HashSHA256}},
	})
	pcrs := log.pcrSet(t, testPCRID{bank: HashSHA256, index: 16})
	quote := ak.signQuote(t, challenge, HashSHA256, []int{16}, log.pcrs)
	beforePCRs := clonePCRs(pcrs)
	beforeQuotes := cloneQuotes([]Quote{quote})
	beforeChallenge := append([]byte(nil), challenge...)
	beforeLog := append([]byte(nil), log.raw...)

	if _, err := ak.pub.VerifyPlatform([]Quote{quote}, pcrs, challenge, log.raw); err != nil {
		t.Fatalf("VerifyPlatform() failed: %v", err)
	}
	if !reflect.DeepEqual(pcrs, beforePCRs) {
		t.Error("VerifyPlatform() modified PCR inputs on success")
	}
	if !reflect.DeepEqual([]Quote{quote}, beforeQuotes) {
		t.Error("VerifyPlatform() modified quote inputs on success")
	}
	if !bytes.Equal(challenge, beforeChallenge) {
		t.Error("VerifyPlatform() modified the challenge on success")
	}
	if !bytes.Equal(log.raw, beforeLog) {
		t.Error("VerifyPlatform() modified the event log on success")
	}
}

func hashBytes(t *testing.T, bank HashAlg, data []byte) []byte {
	t.Helper()
	h := mustCryptoHash(t, bank).New()
	h.Write(data)
	return h.Sum(nil)
}

func mustCryptoHash(t *testing.T, bank HashAlg) crypto.Hash {
	t.Helper()
	hash, err := bank.cryptoHash()
	if err != nil {
		t.Fatalf("bank %v has no crypto hash: %v", bank, err)
	}
	return hash
}

func writeLE(t *testing.T, w io.Writer, value any) {
	t.Helper()
	if err := binary.Write(w, binary.LittleEndian, value); err != nil {
		t.Fatalf("binary.Write(%T) failed: %v", value, err)
	}
}

func fingerprintForTest(t *testing.T, pub crypto.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("x509.MarshalPKIXPublicKey() failed: %v", err)
	}
	sum := sha256.Sum256(der)
	return sum[:]
}

func clonePCRs(pcrs []PCR) []PCR {
	out := make([]PCR, len(pcrs))
	for i, pcr := range pcrs {
		out[i] = pcr
		out[i].Digest = append([]byte(nil), pcr.Digest...)
	}
	return out
}

func cloneQuotes(quotes []Quote) []Quote {
	out := make([]Quote, len(quotes))
	for i, quote := range quotes {
		out[i] = Quote{
			Quote:     append([]byte(nil), quote.Quote...),
			Signature: append([]byte(nil), quote.Signature...),
		}
	}
	return out
}

func cloneVerifiedPCRs(pcrs []VerifiedPCR) []VerifiedPCR {
	out := make([]VerifiedPCR, len(pcrs))
	for i, pcr := range pcrs {
		out[i] = pcr
		out[i].Digest = append([]byte(nil), pcr.Digest...)
	}
	return out
}
