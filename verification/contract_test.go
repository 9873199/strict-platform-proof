package independent_test

import (
 "bytes"
 "crypto"
 "crypto/rand"
 "crypto/rsa"
 "crypto/sha256"
 _ "crypto/sha512"
 "crypto/x509"
 "encoding/binary"
 "encoding/json"
 "fmt"
 "reflect"
 "testing"

 a "github.com/google/go-attestation/attest"
)

type proof struct { ak *a.AKPublic; priv *rsa.PrivateKey; nonce, log []byte; pcrs []a.PCR; quotes []a.Quote }
func u16(b *bytes.Buffer, n uint16, o binary.ByteOrder) { _=binary.Write(b,o,n) }
func u32(b *bytes.Buffer, n uint32, o binary.ByteOrder) { _=binary.Write(b,o,n) }
func alg(h crypto.Hash) uint16 { switch h {case crypto.SHA1:return 4;case crypto.SHA256:return 11;case crypto.SHA384:return 12};panic("unsupported hash") }
func sum(h crypto.Hash, v ...[]byte) []byte { x:=h.New();for _, b:=range v { x.Write(b) };return x.Sum(nil) }
func rawQuote(t *testing.T, priv *rsa.PrivateKey, signHash, compositeHash, bank crypto.Hash, nonce []byte, pcrs []a.PCR) a.Quote {
 t.Helper(); var b bytes.Buffer;u32(&b,0xff544347,binary.BigEndian);u16(&b,0x8018,binary.BigEndian)
 u16(&b,0,binary.BigEndian);u16(&b,uint16(len(nonce)),binary.BigEndian);b.Write(nonce)
 b.Write(make([]byte,17));b.Write(make([]byte,8));u32(&b,1,binary.BigEndian);u16(&b,alg(bank),binary.BigEndian);b.WriteByte(3)
 bitmap:=make([]byte,3);var vals [][]byte
 for i:=0;i<24;i++ {for _,p:=range pcrs {if p.DigestAlg==bank && p.Index==i {bitmap[i/8]|=1<<uint(i%8);vals=append(vals,p.Digest)}}}
 b.Write(bitmap);d:=sum(compositeHash,vals...);u16(&b,uint16(len(d)),binary.BigEndian);b.Write(d)
 sig,e:=rsa.SignPKCS1v15(rand.Reader,priv,signHash,sum(signHash,b.Bytes()));if e!=nil {t.Fatal(e)}
 var sb bytes.Buffer;u16(&sb,0x14,binary.BigEndian);u16(&sb,alg(signHash),binary.BigEndian);u16(&sb,uint16(len(sig)),binary.BigEndian);sb.Write(sig)
 return a.Quote{Quote:b.Bytes(),Signature:sb.Bytes()}
}
func makeProof(t *testing.T, sig crypto.Hash, banks []crypto.Hash, indices []int, measured bool) proof {
 t.Helper();priv,e:=rsa.GenerateKey(rand.Reader,2048);if e!=nil {t.Fatal(e)}
 p:=proof{priv:priv,ak:&a.AKPublic{Public:&priv.PublicKey,Hash:sig},nonce:[]byte("offline-independent-challenge")}
 var spec bytes.Buffer;spec.WriteString("Spec ID Event03\x00");u32(&spec,0,binary.LittleEndian);spec.Write([]byte{0,2,0,8});u32(&spec,uint32(len(banks)),binary.LittleEndian)
 for _,h:=range banks {u16(&spec,alg(h),binary.LittleEndian);u16(&spec,uint16(h.Size()),binary.LittleEndian)};spec.WriteByte(0)
 var log bytes.Buffer;u32(&log,0,binary.LittleEndian);u32(&log,3,binary.LittleEndian);log.Write(make([]byte,20));u32(&log,uint32(spec.Len()),binary.LittleEndian);log.Write(spec.Bytes())
 for _,index:=range indices {
  event:=[]byte(fmt.Sprintf("independent-measurement-%d",index))
  if measured {u32(&log,uint32(index),binary.LittleEndian);u32(&log,1,binary.LittleEndian);u32(&log,uint32(len(banks)),binary.LittleEndian)}
  for _,h:=range banks {
   initial:=make([]byte,h.Size());if index>=17 && index<=22 {for i:=range initial {initial[i]=255}}
   digest:=initial
   if measured {ed:=sum(h,event);u16(&log,alg(h),binary.LittleEndian);log.Write(ed);digest=sum(h,initial,ed)}
   p.pcrs=append(p.pcrs,a.PCR{Index:index,DigestAlg:h,Digest:digest})
  }
  if measured {u32(&log,uint32(len(event)),binary.LittleEndian);log.Write(event)}
 }
 p.log=log.Bytes();for _,h:=range banks {p.quotes=append(p.quotes,rawQuote(t,priv,sig,sig,h,p.nonce,p.pcrs))};return p
}
func frozen(p proof) []byte {b,_:=json.Marshal([]any{p.nonce,p.log,p.pcrs,p.quotes});return b}
func check(t *testing.T,p proof,want bool) *a.PlatformVerification {
 t.Helper(); before:=frozen(p); flags:=[]bool{};for _,r:=range p.pcrs {flags=append(flags,r.QuoteVerified())}
 v,e:=p.ak.VerifyPlatform(p.quotes,p.pcrs,p.nonce,p.log)
 if !bytes.Equal(before,frozen(p)) {t.Error("input evidence mutated")};for i,r:=range p.pcrs {if r.QuoteVerified()!=flags[i] {t.Error("input cached flag mutated")}}
 if want {if e!=nil || v==nil {t.Errorf("valid independently signed evidence rejected: %v",e)}} else if e==nil || v!=nil {t.Errorf("invalid evidence returned success or partial result: result=%v err=%v",v!=nil,e)}
 return v
}
func TestIndependent(t *testing.T) {
 t.Run("SHA256_bank_SHA256_AK",func(t *testing.T){check(t,makeProof(t,crypto.SHA256,[]crypto.Hash{crypto.SHA256},[]int{16,23},true),true)})
 t.Run("SHA1_bank_SHA256_AK_valid",func(t *testing.T){p:=makeProof(t,crypto.SHA256,[]crypto.Hash{crypto.SHA1},[]int{16,23},true); q:=append([]a.PCR(nil),p.pcrs...);if e:=p.ak.Verify(p.quotes[0],q,p.nonce);e!=nil {t.Fatalf("existing verifier positive control failed: %v",e)};check(t,p,true)})
 t.Run("SHA256_bank_SHA384_AK_valid",func(t *testing.T){p:=makeProof(t,crypto.SHA384,[]crypto.Hash{crypto.SHA256},[]int{16},true);if e:=p.ak.Verify(p.quotes[0],append([]a.PCR(nil),p.pcrs...),p.nonce);e!=nil {t.Fatalf("existing verifier positive control failed: %v",e)};check(t,p,true)})
 t.Run("Reject_bank_hash_composite_under_SHA256_AK",func(t *testing.T){p:=makeProof(t,crypto.SHA256,[]crypto.Hash{crypto.SHA1},[]int{16},true);p.quotes[0]=rawQuote(t,p.priv,crypto.SHA256,crypto.SHA1,crypto.SHA1,p.nonce,p.pcrs);if e:=p.ak.Verify(p.quotes[0],append([]a.PCR(nil),p.pcrs...),p.nonce);e==nil {t.Fatal("existing verifier negative control accepted wrong composite")};check(t,p,false)})
 for _,name:=range []string{"empty_nonce","empty_quotes","empty_pcrs","empty_log","bad_nonce","bad_signature","bad_digest_length","duplicate_identity","missing_selected","extra_pcr","wrong_log","second_bad_signature","stale_missing_quote","complementary_quotes","metadata_copies","initial_zero","initial_ff"} {
  t.Run(name,func(t *testing.T){p:=makeProof(t,crypto.SHA256,[]crypto.Hash{crypto.SHA256},[]int{16,23},true);want:=false
   switch name {
   case "empty_nonce":p.nonce=nil
   case "empty_quotes":p.quotes=nil
   case "empty_pcrs":p.pcrs=nil
   case "empty_log":p.log=nil
   case "bad_nonce":p.nonce[0]^=1
   case "bad_signature":p.quotes[0].Signature[len(p.quotes[0].Signature)-1]^=1
   case "bad_digest_length":p.pcrs[0].Digest=p.pcrs[0].Digest[:31]
   case "duplicate_identity":p.pcrs=append(p.pcrs,p.pcrs[0])
   case "missing_selected":p.pcrs=p.pcrs[:1]
   case "extra_pcr":p.pcrs=append(p.pcrs,a.PCR{Index:15,DigestAlg:crypto.SHA256,Digest:make([]byte,32)})
   case "wrong_log":p.log=makeProof(t,crypto.SHA256,[]crypto.Hash{crypto.SHA256},[]int{16},true).log
   case "second_bad_signature":p.quotes=[]a.Quote{rawQuote(t,p.priv,crypto.SHA256,crypto.SHA256,crypto.SHA256,p.nonce,p.pcrs[:1]),rawQuote(t,p.priv,crypto.SHA256,crypto.SHA256,crypto.SHA256,p.nonce,p.pcrs[1:])};p.quotes[1].Signature[len(p.quotes[1].Signature)-1]^=1
   case "stale_missing_quote":if e:=p.ak.Verify(p.quotes[0],p.pcrs,p.nonce);e!=nil {t.Fatal(e)};if !p.pcrs[1].QuoteVerified(){t.Fatal("cached flag positive control missing")};p.quotes=[]a.Quote{rawQuote(t,p.priv,crypto.SHA256,crypto.SHA256,crypto.SHA256,p.nonce,p.pcrs[:1])}
   case "complementary_quotes":p.quotes=[]a.Quote{rawQuote(t,p.priv,crypto.SHA256,crypto.SHA256,crypto.SHA256,p.nonce,p.pcrs[:1]),rawQuote(t,p.priv,crypto.SHA256,crypto.SHA256,crypto.SHA256,p.nonce,p.pcrs[1:])};want=true
   case "initial_zero":p=makeProof(t,crypto.SHA256,[]crypto.Hash{crypto.SHA256},[]int{1,15},false);want=true
   case "initial_ff":p=makeProof(t,crypto.SHA256,[]crypto.Hash{crypto.SHA256},[]int{17,22},false);want=true
   case "metadata_copies":
    v:=check(t,p,true);if v==nil{return};der,_:=x509.MarshalPKIXPublicKey(p.ak.Public);ah:=sha256.Sum256(der);nh:=sha256.Sum256(p.nonce);lh:=sha256.Sum256(p.log)
    if !bytes.Equal(v.AKFingerprint,ah[:]) || !bytes.Equal(v.ChallengeDigest,nh[:]) || !bytes.Equal(v.EventLogDigest,lh[:]) || len(v.PCRs)!=2 {t.Fatal("result metadata mismatch")}
    saved:=append([]byte(nil),v.PCRs[0].Digest...);p.pcrs[0].Digest[0]^=1;p.nonce[0]^=1;p.log[0]^=1
    if !reflect.DeepEqual(v.PCRs[0].Digest,saved)||!bytes.Equal(v.ChallengeDigest,nh[:])||!bytes.Equal(v.EventLogDigest,lh[:]){t.Error("result aliases inputs")};return
   };check(t,p,want)
  })
 }
 t.Run("same_index_two_banks_valid",func(t *testing.T){check(t,makeProof(t,crypto.SHA256,[]crypto.Hash{crypto.SHA1,crypto.SHA256},[]int{16},true),true)})
}
