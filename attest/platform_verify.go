package attest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	_ "crypto/sha512" // Register SHA-384 and SHA-512 for PCR banks.
	"crypto/x509"
	"errors"
	"fmt"
	"strings"

	"github.com/google/go-tpm/legacy/tpm2"
)

// PlatformVerifyOptions controls the strict platform verification performed by
// VerifyPlatform.
type PlatformVerifyOptions struct {
	// AllowEventLogWorkarounds permits VerifyPlatform to retry event log
	// replay with the library's known event log workarounds. The workaround
	// identifiers that were actually applied are reported in
	// PlatformVerification.Workarounds. The default is false.
	AllowEventLogWorkarounds bool
	// AllowWorkarounds is an alias for AllowEventLogWorkarounds.
	AllowWorkarounds bool
}

// StrictVerifyOptions is an alias for PlatformVerifyOptions.
type StrictVerifyOptions = PlatformVerifyOptions

// VerifyPlatformOptions is an alias for PlatformVerifyOptions.
type VerifyPlatformOptions = PlatformVerifyOptions

// PlatformVerifyOption configures a call to VerifyPlatform.
type PlatformVerifyOption interface {
	applyPlatformVerify(*platformVerifyConfig)
}

type platformVerifyConfig struct {
	allowEventLogWorkarounds bool
}

type platformVerifyOptionFunc func(*platformVerifyConfig)

func (f platformVerifyOptionFunc) applyPlatformVerify(c *platformVerifyConfig) {
	f(c)
}

func (o PlatformVerifyOptions) applyPlatformVerify(c *platformVerifyConfig) {
	c.allowEventLogWorkarounds = c.allowEventLogWorkarounds || o.AllowEventLogWorkarounds || o.AllowWorkarounds
}

// AllowEventLogWorkarounds returns an option that permits known event log
// workarounds to be applied. Applied workarounds are reported in the result.
func AllowEventLogWorkarounds() PlatformVerifyOption {
	return platformVerifyOptionFunc(func(c *platformVerifyConfig) {
		c.allowEventLogWorkarounds = true
	})
}

// VerifiedPCR is a PCR identity and digest that was bound by a verified quote
// and explained by the event log. Bank and Index together identify the
// register; the same index can exist independently in multiple banks.
type VerifiedPCR struct {
	// Bank is the PCR bank that was selected by the quote.
	Bank HashAlg
	// Index is the PCR index within Bank.
	Index int
	// Digest is a copy of the verified digest.
	Digest []byte
}

// PlatformVerification is the complete result of a successful strict
// verification. All byte slices are owned by the result and do not alias
// caller-provided inputs.
type PlatformVerification struct {
	// AKFingerprint is the SHA-256 digest of the AK public key's PKIX DER
	// encoding.
	AKFingerprint []byte
	// ChallengeDigest is the SHA-256 digest of the challenge supplied to
	// VerifyPlatform.
	ChallengeDigest []byte
	// EventLogDigest is the SHA-256 digest of the raw event log supplied to
	// VerifyPlatform. It identifies the evidence as received, including when
	// a workaround was applied during replay.
	EventLogDigest []byte
	// PCRs contains the verified PCR identities and their digests.
	PCRs []VerifiedPCR
	// Workarounds contains the identifiers of event log workarounds that were
	// actually applied. It is empty unless workarounds were allowed and
	// needed.
	Workarounds []string
}

// Aliases for callers that prefer these names.
type VerifiedPlatform = PlatformVerification
type StrictPlatformVerification = PlatformVerification
type PlatformVerifyResult = PlatformVerification
type PlatformVerificationResult = PlatformVerification

type pcrIdentity struct {
	bank  HashAlg
	index int
}

type verifiedPCRInput struct {
	id        pcrIdentity
	digest    []byte
	digestAlg crypto.Hash
}

// VerifyPlatform performs a strict, self-contained verification of one
// platform proof. It verifies every quote against the fixed AK public key and
// the supplied challenge, requires the union of quote selections to cover
// every supplied PCR identity, and requires the event log to explain every
// one of those identities.
//
// PCRs are identified by the pair (bank, index), not index alone. A PCR entry
// is rejected if its digest has the wrong length for its bank, or if the same
// (bank, index) pair appears more than once. Quotes may complement each other's
// coverage of the same bank, but every quote must still be a valid signature
// over the same challenge by the AK.
//
// The function does not inspect PCR.QuoteVerified, does not mutate any input,
// and returns a result only after all checks succeed. On failure the result is
// nil.
func (a *AKPublic) VerifyPlatform(quotes []Quote, pcrs []PCR, challenge, eventLog []byte, opts ...PlatformVerifyOption) (*PlatformVerification, error) {
	if a == nil {
		return nil, errors.New("nil AK public key")
	}
	if a.Public == nil {
		return nil, errors.New("AK public key is empty")
	}
	if a.Hash == 0 || !a.Hash.Available() {
		return nil, fmt.Errorf("unsupported AK signature hash %v", a.Hash)
	}
	if len(challenge) == 0 {
		return nil, errors.New("empty challenge")
	}
	if len(quotes) == 0 {
		return nil, errors.New("no quotes were provided")
	}
	if len(pcrs) == 0 {
		return nil, errors.New("no PCRs were provided")
	}

	cfg := platformVerifyConfig{}
	for _, opt := range opts {
		if opt != nil {
			opt.applyPlatformVerify(&cfg)
		}
	}

	// Copy all caller-owned evidence before doing any work. This keeps a
	// successful result independent of later changes to the input slices,
	// and guarantees that failure paths never modify the inputs.
	challengeCopy := append([]byte(nil), challenge...)
	eventLogCopy := append([]byte(nil), eventLog...)
	quoteCopies := make([]Quote, len(quotes))
	for i, quote := range quotes {
		quoteCopies[i] = Quote{
			Quote:     append([]byte(nil), quote.Quote...),
			Signature: append([]byte(nil), quote.Signature...),
		}
	}

	inputs, err := normalizePCRs(pcrs)
	if err != nil {
		return nil, err
	}

	challengeSum := sha256.Sum256(challengeCopy)
	logSum := sha256.Sum256(eventLogCopy)
	akFingerprint, err := fingerprintAK(a.Public)
	if err != nil {
		return nil, err
	}

	covered := make(map[pcrIdentity]struct{}, len(inputs))
	for i, quote := range quoteCopies {
		att, err := a.verifyQuoteSignature(quote)
		if err != nil {
			return nil, fmt.Errorf("quote %d: %v", i, err)
		}
		if !bytes.Equal([]byte(att.ExtraData), challengeCopy) {
			return nil, fmt.Errorf("quote %d: nonce = %#v, want %#v", i, []byte(att.ExtraData), challengeCopy)
		}
		if err := a.verifyQuotePCRs(att, inputs, covered); err != nil {
			return nil, fmt.Errorf("quote %d: %v", i, err)
		}
	}

	var uncovered []string
	for _, input := range inputs {
		if _, ok := covered[input.id]; !ok {
			uncovered = append(uncovered, formatPCRIdentity(input.id))
		}
	}
	if len(uncovered) > 0 {
		return nil, fmt.Errorf("PCRs not covered by any quote: %s", strings.Join(uncovered, ", "))
	}

	if len(eventLogCopy) == 0 {
		return nil, errors.New("empty event log")
	}
	el, err := ParseEventLog(eventLogCopy)
	if err != nil {
		return nil, fmt.Errorf("parse event log: %v", err)
	}

	var appliedWorkarounds []string
	if err := verifyEventLogForPCRs(el, inputs); err != nil {
		if !cfg.allowEventLogWorkarounds || len(el.rawEvents) == 0 {
			return nil, err
		}
		resolved := false
		for _, workaround := range eventlogWorkarounds {
			clone := el.clone()
			if applyErr := workaround.apply(clone); applyErr != nil {
				continue
			}
			if retryErr := verifyEventLogForPCRs(clone, inputs); retryErr == nil {
				appliedWorkarounds = append(appliedWorkarounds, workaround.id)
				resolved = true
				break
			}
		}
		if !resolved {
			return nil, err
		}
	}

	resultPCRs := make([]VerifiedPCR, 0, len(inputs))
	for _, input := range inputs {
		resultPCRs = append(resultPCRs, VerifiedPCR{
			Bank:   input.id.bank,
			Index:  input.id.index,
			Digest: append([]byte(nil), input.digest...),
		})
	}

	return &PlatformVerification{
		AKFingerprint:   append([]byte(nil), akFingerprint...),
		ChallengeDigest: append([]byte(nil), challengeSum[:]...),
		EventLogDigest:  append([]byte(nil), logSum[:]...),
		PCRs:            resultPCRs,
		Workarounds:     append([]string(nil), appliedWorkarounds...),
	}, nil
}

// VerifyPlatform is a package-level convenience wrapper for
// (*AKPublic).VerifyPlatform.
func VerifyPlatform(ak *AKPublic, quotes []Quote, pcrs []PCR, challenge, eventLog []byte, opts ...PlatformVerifyOption) (*PlatformVerification, error) {
	if ak == nil {
		return nil, errors.New("nil AK public key")
	}
	return ak.VerifyPlatform(quotes, pcrs, challenge, eventLog, opts...)
}

// VerifyStrict is an alias for VerifyPlatform.
func (a *AKPublic) VerifyStrict(quotes []Quote, pcrs []PCR, challenge, eventLog []byte, opts ...PlatformVerifyOption) (*PlatformVerification, error) {
	return a.VerifyPlatform(quotes, pcrs, challenge, eventLog, opts...)
}

// VerifyStrict is a package-level convenience wrapper for
// (*AKPublic).VerifyStrict.
func VerifyStrict(ak *AKPublic, quotes []Quote, pcrs []PCR, challenge, eventLog []byte, opts ...PlatformVerifyOption) (*PlatformVerification, error) {
	if ak == nil {
		return nil, errors.New("nil AK public key")
	}
	return ak.VerifyStrict(quotes, pcrs, challenge, eventLog, opts...)
}

// VerifyAllStrict is an alias for VerifyPlatform. Unlike VerifyAll, it does
// not use or update PCR.QuoteVerified.
func (a *AKPublic) VerifyAllStrict(quotes []Quote, pcrs []PCR, challenge, eventLog []byte, opts ...PlatformVerifyOption) (*PlatformVerification, error) {
	return a.VerifyPlatform(quotes, pcrs, challenge, eventLog, opts...)
}

// VerifyAllStrict is a package-level convenience wrapper for
// (*AKPublic).VerifyAllStrict.
func VerifyAllStrict(ak *AKPublic, quotes []Quote, pcrs []PCR, challenge, eventLog []byte, opts ...PlatformVerifyOption) (*PlatformVerification, error) {
	if ak == nil {
		return nil, errors.New("nil AK public key")
	}
	return ak.VerifyAllStrict(quotes, pcrs, challenge, eventLog, opts...)
}

// VerifyPlatformProof is an alias for VerifyPlatform.
func (a *AKPublic) VerifyPlatformProof(quotes []Quote, pcrs []PCR, challenge, eventLog []byte, opts ...PlatformVerifyOption) (*PlatformVerification, error) {
	return a.VerifyPlatform(quotes, pcrs, challenge, eventLog, opts...)
}

// VerifyPlatformProof is a package-level convenience wrapper for
// (*AKPublic).VerifyPlatformProof.
func VerifyPlatformProof(ak *AKPublic, quotes []Quote, pcrs []PCR, challenge, eventLog []byte, opts ...PlatformVerifyOption) (*PlatformVerification, error) {
	if ak == nil {
		return nil, errors.New("nil AK public key")
	}
	return ak.VerifyPlatformProof(quotes, pcrs, challenge, eventLog, opts...)
}

func normalizePCRs(pcrs []PCR) ([]verifiedPCRInput, error) {
	inputs := make([]verifiedPCRInput, 0, len(pcrs))
	seen := make(map[pcrIdentity]struct{}, len(pcrs))
	for _, pcr := range pcrs {
		if pcr.Index < 0 {
			return nil, fmt.Errorf("PCR index %d is negative", pcr.Index)
		}
		bank, err := FromCryptoHash(pcr.DigestAlg)
		if err != nil {
			return nil, fmt.Errorf("PCR %d: %v", pcr.Index, err)
		}
		if !pcr.DigestAlg.Available() {
			return nil, fmt.Errorf("PCR %d: digest algorithm %v is not available", pcr.Index, pcr.DigestAlg)
		}
		if got, want := len(pcr.Digest), pcr.DigestAlg.Size(); got != want {
			return nil, fmt.Errorf("PCR %d (%v) digest is %d bytes, want %d", pcr.Index, bank, got, want)
		}
		id := pcrIdentity{bank: bank, index: pcr.Index}
		if _, ok := seen[id]; ok {
			return nil, fmt.Errorf("duplicate entry for PCR %d (%v)", pcr.Index, bank)
		}
		seen[id] = struct{}{}
		inputs = append(inputs, verifiedPCRInput{
			id:        id,
			digest:    append([]byte(nil), pcr.Digest...),
			digestAlg: pcr.DigestAlg,
		})
	}
	return inputs, nil
}

func (a *AKPublic) verifyQuoteSignature(quote Quote) (*tpm2.AttestationData, error) {
	if len(quote.Quote) == 0 {
		return nil, errors.New("empty quote")
	}
	if len(quote.Signature) == 0 {
		return nil, errors.New("empty quote signature")
	}

	sig, err := tpm2.DecodeSignature(bytes.NewBuffer(quote.Signature))
	if err != nil {
		return nil, fmt.Errorf("parse quote signature: %v", err)
	}

	h := a.Hash.New()
	h.Write(quote.Quote)
	digest := h.Sum(nil)

	switch pub := a.Public.(type) {
	case *rsa.PublicKey:
		if sig.RSA == nil {
			return nil, errors.New("RSA public key provided for non-RSA signature")
		}
		if err := rsa.VerifyPKCS1v15(pub, a.Hash, digest, []byte(sig.RSA.Signature)); err != nil {
			return nil, fmt.Errorf("invalid quote signature: %v", err)
		}
	case *ecdsa.PublicKey:
		if sig.ECC == nil {
			return nil, errors.New("ECDSA public key provided for non-ECDSA signature")
		}
		if !ecdsa.Verify(pub, digest, sig.ECC.R, sig.ECC.S) {
			return nil, errors.New("invalid quote signature")
		}
	default:
		return nil, fmt.Errorf("unsupported public key type %T", pub)
	}

	att, err := tpm2.DecodeAttestationData(quote.Quote)
	if err != nil {
		return nil, fmt.Errorf("parse quote attestation: %v", err)
	}
	if att.Type != tpm2.TagAttestQuote {
		return nil, fmt.Errorf("attestation isn't a quote, tag of type 0x%x", att.Type)
	}
	if att.AttestedQuoteInfo == nil {
		return nil, errors.New("quote attestation is missing quote info")
	}
	return att, nil
}

func (a *AKPublic) verifyQuotePCRs(att *tpm2.AttestationData, pcrs []verifiedPCRInput, covered map[pcrIdentity]struct{}) error {
	bank, err := FromTPMAlg(att.AttestedQuoteInfo.PCRSelection.Hash)
	if err != nil {
		return fmt.Errorf("invalid PCR selection hash: %v", err)
	}
	hash, err := bank.cryptoHash()
	if err != nil {
		return fmt.Errorf("invalid PCR selection hash: %v", err)
	}

	selection := att.AttestedQuoteInfo.PCRSelection.PCRs
	if len(selection) == 0 {
		return errors.New("quote selected no PCRs")
	}

	byID := make(map[pcrIdentity]verifiedPCRInput, len(pcrs))
	for _, pcr := range pcrs {
		byID[pcr.id] = pcr
	}

	if got, want := len(att.AttestedQuoteInfo.PCRDigest), hash.Size(); got != want {
		return fmt.Errorf("quote PCR digest is %d bytes, want %d", got, want)
	}

	h := hash.New()
	seen := make(map[int]struct{}, len(selection))
	for _, index := range selection {
		if index < 0 {
			return fmt.Errorf("quote selected negative PCR index %d", index)
		}
		if _, ok := seen[index]; ok {
			return fmt.Errorf("quote selected PCR %d more than once", index)
		}
		seen[index] = struct{}{}
		id := pcrIdentity{bank: bank, index: index}
		pcr, ok := byID[id]
		if !ok {
			return fmt.Errorf("quote selected PCR %d (%v) which was not provided", index, bank)
		}
		h.Write(pcr.digest)
		covered[id] = struct{}{}
	}

	if !bytes.Equal(h.Sum(nil), att.AttestedQuoteInfo.PCRDigest) {
		return fmt.Errorf("quote digest didn't match PCRs provided for %v", bank)
	}
	return nil
}

// verifyEventLogForPCRs checks each PCR identity independently. A register
// with no events is accepted only when its digest is the PC Client initial
// value for that bank and index. A register in one bank cannot be explained
// by events that only carry another bank's digest.
func verifyEventLogForPCRs(el *EventLog, pcrs []verifiedPCRInput) error {
	locality := startupLocality(el.rawEvents)
	var unverified []string
	var unexplained []string

	for _, input := range pcrs {
		pcr := PCR{
			Index:     input.id.index,
			Digest:    input.digest,
			DigestAlg: input.digestAlg,
		}
		events, ok := replayPCR(el.rawEvents, pcr)
		if !ok {
			unverified = append(unverified, formatPCRIdentity(input.id))
			continue
		}
		if len(events) == 0 && !bytes.Equal(input.digest, initialPCRValue(pcr, locality)) {
			unexplained = append(unexplained, formatPCRIdentity(input.id))
		}
	}

	var problems []string
	if len(unverified) > 0 {
		problems = append(problems, "replay does not match: "+strings.Join(unverified, ", "))
	}
	if len(unexplained) > 0 {
		problems = append(problems, "no log measurements and not an initial register value: "+strings.Join(unexplained, ", "))
	}
	if len(problems) > 0 {
		return fmt.Errorf("event log does not explain verified PCRs: %s", strings.Join(problems, "; "))
	}
	return nil
}

func fingerprintAK(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal AK public key: %v", err)
	}
	sum := sha256.Sum256(der)
	return sum[:], nil
}

func formatPCRIdentity(id pcrIdentity) string {
	digestAlg, err := id.bank.cryptoHash()
	if err != nil {
		return fmt.Sprintf("%d (%v)", id.index, id.bank)
	}
	return fmt.Sprintf("%d (%v)", id.index, digestAlg)
}
