import hashlib,json,pathlib,subprocess,sys
B=pathlib.Path(__file__).resolve().parents[3]
S=B/'verification/12879/contract-r1/source'
M=json.loads((B/'runs/uid12879-20261203-first/frozen/source-manifest.json').read_text())
def unchanged():return all(hashlib.sha256((S/x['path']).read_bytes()).hexdigest()==x['sha256'] for x in M)
assert unchanged()
print('Signed TPM proofs: software RSA, offline',flush=True)
q=subprocess.run(['go','test','./independent','-count=1','-json'],cwd=S,capture_output=True,text=True)
E=[json.loads(x) for x in q.stdout.splitlines() if x.startswith('{')]
T={x['Test'].split('/',1)[1]:x['Action'] for x in E if x.get('Action') in ('pass','fail') and '/' in x.get('Test','')}
assert len(T)==22, (q.returncode,q.stderr)
print('Matching hashes / stale flags: '+T['SHA256_bank_SHA256_AK'].upper()+' / '+T['stale_missing_quote'].upper(),flush=True)
print('Bad signature / complementary quotes: '+T['second_bad_signature'].upper()+' / '+T['complementary_quotes'].upper(),flush=True)
print('Result metadata and copies: '+T['metadata_copies'].upper(),flush=True)
print('Cross-algorithm defects:',flush=True)
for key,label in [('SHA1_bank_SHA256_AK_valid','SHA1 bank / SHA256 AK: valid quote rejected'),('SHA256_bank_SHA384_AK_valid','SHA256 bank / SHA384 AK: valid quote rejected'),('Reject_bank_hash_composite_under_SHA256_AK','Wrong composite hash: accepted'),('same_index_two_banks_valid','Same index / two banks: valid proof rejected')]:
 assert T[key]=='fail';print(label,flush=True)
print('Independent checks: %d passed, %d failed'%(list(T.values()).count('pass'),list(T.values()).count('fail')),flush=True)
assert unchanged();print('Frozen product files unchanged: yes',flush=True)
sys.exit(q.returncode)
