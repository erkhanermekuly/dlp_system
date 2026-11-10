"""Create a reviewable source bundle with explicit allow-list and no runtime secrets."""

from pathlib import Path
import zipfile

root = Path(__file__).resolve().parents[1]
target = root / "output" / "university-dlp-0.5.0-source.zip"
target.parent.mkdir(exist_ok=True)
allowed_roots = ["backend", "frontend", "agent-windows", "docs", "deployment"]
excluded = {
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "test-results",
    "playwright-report",
    "bin",
    "obj",
    "publish",
    "tls",
}
with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
    for name in [
        "README.md",
        ".gitignore",
        ".gitattributes",
        ".dockerignore",
        ".env.example",
        "pyproject.toml",
        "alembic.ini",
        "compose.yaml",
        "start.cmd",
        "start.ps1",
        "stop.cmd",
        "stop.ps1",
    ]:
        archive.write(root / name, Path("university-dlp") / name)
    for directory in allowed_roots:
        for path in sorted((root / directory).rglob("*")):
            if path.is_file() and not any(part in excluded for part in path.relative_to(root).parts):
                archive.write(path, Path("university-dlp") / path.relative_to(root))
with zipfile.ZipFile(target) as archive:
    assert not any(
        "/data/" in f or f.endswith("local-admin.txt") or f.endswith("mfa.key") or f.endswith("/.env")
        for f in archive.namelist()
    )
print(f"Created {target.name}: {target.stat().st_size} bytes; no runtime data/secrets")
agent = root / "output" / "university-dlp-agent-0.3.0-win-x64.zip"
with zipfile.ZipFile(agent, "w", zipfile.ZIP_DEFLATED) as archive:
    for path in sorted((root / "agent-windows/publish").glob("*")):
        if path.is_file() and path.suffix.lower() in (".exe", ".ps1", ".json"):
            archive.write(path, Path("university-dlp-agent") / path.name)
    for name in ("install.ps1", "uninstall.ps1"):
        archive.write(root / "agent-windows" / name, Path("university-dlp-agent") / name)
    archive.write(root / "docs/installation.md", "university-dlp-agent/installation.md")
    archive.write(root / "docs/updates.md", "university-dlp-agent/updates.md")
    archive.writestr(
        "university-dlp-agent/BUILD-NOTICE.txt",
        "Development build: no university Authenticode certificate has been applied. Interactive laboratory use only until signed and accepted. Service installer rejects unsigned EXE. Read installation.md and supply -PackageDirectory pointing at this extracted directory. No enforcement or auto-update is enabled by default.",
    )
print(f"Created {agent.name}: {agent.stat().st_size} bytes; development agent, institution signing still required")
