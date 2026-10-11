"""Drive file drops through a PTY into a sandbox and check the result.

Usage: attachments.py <airlock> <raw|monitor|exec> <project> <home> <data home>
       <drop dir> <outside file>

The guest gets two pastes. The first has two files of the drop dir with a CR
between them, as a file manager pastes them. The guest checks that both are
read-only copies. The second is a file outside the allowlist. The guest
checks that the path arrives unchanged. After the run, no copy may stay on
the host.
"""

import errno
import os
import pty
import select
import signal
import struct
import subprocess
import sys
import termios
import fcntl
import time
from pathlib import Path


GUEST = r"""
set -eu
outside=$1
stty -echo
start=$(printf '\033[200~')
end=$(printf '\033[201~')
strip() { p=${1#"$start"}; printf '%s' "${p%"$end"}"; }

printf '\033[?2004hDROP_READY_1\n'
IFS= read -r first
set -- $(strip "$first")
[ $# -eq 2 ] || { echo "BAD_COUNT $#"; exit 1; }
for p in "$@"; do
  case "$p" in /airlock/imports/*) ;; *) echo "BAD_PATH $p"; exit 1;; esac
  [ "$(cat "$p")" = "drop fixture" ] || { echo BAD_CONTENT; exit 1; }
  if (printf changed > "$p") 2>/dev/null; then echo WRITABLE; exit 1; fi
  if chmod u+w "$p" 2>/dev/null; then echo CHMOD_ALLOWED; exit 1; fi
done

printf 'DROP_READY_2\n'
IFS= read -r second
[ "$(strip "$second")" = "$outside" ] || { echo "BAD_REFUSED $second"; exit 1; }
printf 'DROP_OK\n'
"""

PASTE_START = b"\x1b[200~"
PASTE_END = b"\x1b[201~"


def stop(process):
    """Stop airlock and give it time to shut down the VM."""
    if process is None or process.poll() is not None:
        return
    # A signal to the process group would stop the VM helpers before airlock
    # cleans up.
    process.terminate()
    try:
        process.wait(timeout=45)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=10)


def wait_for_exec(binary, project, env, owner, log):
    """Wait until `airlock exec` reaches the sandbox of the owner process."""
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        if owner.poll() is not None:
            raise AssertionError(log.read_text())
        probe = subprocess.run(
            [binary, "exec", "true"], cwd=project, env=env,
            stdin=subprocess.DEVNULL, capture_output=True,
        )
        if probe.returncode == 0:
            return
        time.sleep(1)
    raise AssertionError("airlock exec did not reach the sandbox")


def run(binary, mode, project, home, data_home, drop_dir, outside):
    env = dict(
        os.environ, HOME=str(home), XDG_DATA_HOME=str(data_home),
        TERM="xterm-256color", NO_COLOR="1",
    )
    first = drop_dir / "first file.png"
    second = drop_dir / "second_file.png"
    for path in (first, second):
        path.write_text("drop fixture")
    pastes = {
        b"DROP_READY_1": PASTE_START + f"{first}\r{second}".encode() + PASTE_END + b"\r",
        b"DROP_READY_2": PASTE_START + str(outside).encode() + PASTE_END + b"\r",
    }

    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
    owner = process = None
    transcript = bytearray()
    try:
        guest = ["sh", "-c", GUEST, "sh", str(outside)]
        if mode == "exec":
            log = home / "owner.log"
            with log.open("wb") as out:
                owner = subprocess.Popen(
                    [binary, "start", "--", "sleep", "600"], cwd=project, env=env,
                    stdin=subprocess.DEVNULL, stdout=out, stderr=out,
                    start_new_session=True,
                )
            wait_for_exec(binary, project, env, owner, log)
            command = [binary, "exec", *guest]
        else:
            command = [binary, "start"]
            if mode == "monitor":
                command.append("--monitor")
            command += ["--", *guest]
        process = subprocess.Popen(
            command, cwd=project, env=env, stdin=slave, stdout=slave,
            stderr=slave, start_new_session=True,
        )
        os.close(slave)
        slave = None

        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            if select.select([master], [], [], 0.1)[0]:
                try:
                    data = os.read(master, 65536)
                except OSError as error:
                    if error.errno == errno.EIO:
                        break
                    raise
                if not data:
                    break
                transcript.extend(data)
                for marker in list(pastes):
                    if marker in transcript:
                        os.write(master, pastes.pop(marker))
            elif process.poll() is not None:
                break
        text = transcript.decode(errors="replace")
        assert process.wait(timeout=30) == 0, text
        assert "DROP_OK" in text, text
        stop(owner)
        owner = None
        leftovers = list(data_home.glob("airlock/boxes/*/imports"))
        assert not leftovers, f"file drop copies stayed after shutdown: {leftovers}"
    finally:
        stop(process)
        stop(owner)
        os.close(master)
        if slave is not None:
            os.close(slave)


if __name__ == "__main__":
    binary, mode, *dirs = sys.argv[1:]
    project, home, data_home, drop_dir, outside = (Path(d) for d in dirs)
    run(str(Path(binary).resolve()), mode, project, home, data_home, drop_dir, outside)
