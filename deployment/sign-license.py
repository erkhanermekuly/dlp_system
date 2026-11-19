"""Licence keys of University DLP (ТЗ 2.1, LC-05): the vendor signs a licence offline. Never put the private key on a server.

    python sign-license.py --key license-key.pem --generate-key
    python sign-license.py --key license-key.pem --licensee "Организация" --max-agents 500 --expires 2027-12-31 --output license.json

The public half (license-key.public.pem) is given to the installation as DLP_LICENSE_PUBLIC_KEY; license.json is
installed in the console («Устройства → Лицензия»). The signature covers the licence as canonical JSON (keys sorted,
no spaces, UTF-8), the form the server checks.
"""

import argparse, base64, json, uuid
from datetime import date
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

p = argparse.ArgumentParser()
p.add_argument("--generate-key", action="store_true")
p.add_argument("--key", required=True)
p.add_argument("--licensee")
p.add_argument("--max-agents", type=int)
p.add_argument("--expires", help="the last day the licence is valid, YYYY-MM-DD")
p.add_argument("--issued", default=date.today().isoformat())
p.add_argument("--output", default="license.json")
args = p.parse_args()
path = Path(args.key)
if args.generate_key:
    if path.exists():
        raise SystemExit("Key already exists; refusing to overwrite")
    key = ec.generate_private_key(ec.SECP256R1())
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    path.chmod(0o600)
    path.with_suffix(".public.pem").write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    print("Generated ECDSA P-256 keypair. Keep the private key offline; give the .public.pem to installations.")
else:
    if not args.licensee or not args.max_agents or not args.expires:
        raise SystemExit("--licensee, --max-agents and --expires are required")
    date.fromisoformat(args.expires), date.fromisoformat(args.issued)
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    license = {"id": str(uuid.uuid4()), "licensee": args.licensee, "max_agents": args.max_agents, "issued_at": args.issued, "expires_at": args.expires}
    encoded = json.dumps(license, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    signature = base64.b64encode(key.sign(encoded, ec.ECDSA(hashes.SHA256()))).decode()
    Path(args.output).write_text(json.dumps({"license": license, "signature": signature}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"Licence {license['id']} for {args.licensee}: {args.max_agents} agents until {args.expires} written to {args.output}.")
