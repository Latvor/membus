"""Create a private bootstrap grant or run the native CLI with an invite."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys


def bootstrap(directory, namespace):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}", namespace):
        raise ValueError("expected a literal namespace")
    directory.mkdir(mode=0o700)
    token = secrets.token_urlsafe(32)
    grant = {"namespace_pattern": namespace, "key_prefix": [], "permissions": ["Read", "Write"]}
    binding = {"token": token, "principal": {"id": "guest", "grants": [grant]}}
    # Only the mounted file must be readable by the unprivileged container UID.
    # Keep its parent private. Never replace an existing server configuration.
    config = directory / "auth.json"
    config.write_text(json.dumps({"mode": "Enforced", "tokens": [binding]}), encoding="utf-8")
    config.chmod(0o444)
    with (directory / "invite.json").open("x", encoding="utf-8") as out:
        json.dump({"namespace": namespace, "token": token}, out)
    (directory / "invite.json").chmod(0o600)
    print(f"Created auth.json and invite.json for {namespace}")


def use(path, port, command):
    invite = json.loads(path.read_text(encoding="utf-8"))
    if not (1 <= port <= 65535 and re.fullmatch(r"[A-Za-z0-9_-]{43}", invite["token"])):
        raise ValueError("invalid port or invite")
    # The recipient selects the local tunnel. An invite cannot redirect credentials.
    cli = ["membus-cli", "--origin", f"http://127.0.0.1:{port}"]
    env = dict(os.environ, MEMBUS_TOKEN=invite["token"])
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if command:
        data = b"" if command == ["health"] else sys.stdin.buffer.read()
        result = subprocess.run(cli + command, env=env, creationflags=flags,
                                input=data, stdout=subprocess.PIPE)
        sys.stdout.buffer.write(result.stdout)
        return result.returncode
    # Public health alone does not prove authorization. A typed point miss does.
    probe = {"point": {"namespace": invite["namespace"], "key": "welcome"}}
    check = subprocess.run(cli + ["get"], env=env, creationflags=flags,
                           input=json.dumps(probe), text=True, stdout=subprocess.PIPE)
    if check.returncode:
        sys.exit("Invite check failed. Verify the tunnel, namespace and server grant.")
    print(f"Connected to namespace {invite['namespace']}")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(required=True, dest="action")
    create = actions.add_parser("bootstrap", help="create a new private configuration directory")
    create.add_argument("directory", type=Path)
    create.add_argument("namespace")
    client = actions.add_parser("use", help="check access or pass a command to membus-cli")
    client.add_argument("invite", type=Path)
    client.add_argument("port", type=int)
    client.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.action == "bootstrap":
        bootstrap(args.directory, args.namespace)
    else:
        return use(args.invite, args.port, args.command)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, TypeError, KeyError) as error:
        sys.exit(f"Cannot process invite ({type(error).__name__}). Check paths and inputs.")
