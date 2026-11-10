"""Offline signing utility. Never put the private key on the application server."""

import argparse, base64, hashlib, json
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

p = argparse.ArgumentParser()
p.add_argument("--generate-key", action="store_true")
p.add_argument("--key", required=True)
p.add_argument("--package")
p.add_argument("--version")
p.add_argument("--endpoint-id", action="append", default=[])
p.add_argument("--group", default="")
p.add_argument("--allow-downgrade", action="store_true")
p.add_argument("--output", default="release-manifest.json")
args = p.parse_args()
path = Path(args.key)
if args.generate_key:
    if path.exists():
        raise SystemExit("Key already exists; refusing to overwrite")
    key = ec.generate_private_key(ec.SECP256R1())
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    path.chmod(0o600)
    path.with_suffix(".public.pem").write_bytes(
        key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    print("Generated ECDSA P-256 keypair. Keep private key offline and protect file ACL.")
else:
    if not args.package or not args.version:
        raise SystemExit("--package and --version required")
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    data = Path(args.package).read_bytes()
    manifest = {
        "version": args.version,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "platform": "win-x64",
        "endpoint_ids": args.endpoint_id,
        "group": args.group,
        "allow_downgrade": args.allow_downgrade,
    }
    encoded = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    Path(args.output).write_bytes(encoded)
    signature = key.sign(encoded, ec.ECDSA(hashes.SHA256()))
    Path(args.output + ".signature").write_text(base64.b64encode(signature).decode())
    print("Manifest and signature written; package must also be Authenticode signed for automatic installation.")
