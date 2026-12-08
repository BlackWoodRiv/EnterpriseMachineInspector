"""Exercise the actual console entry point with and without a terminal on Linux."""
import json
import os
import pty
import select
import subprocess
import sys
import time


def test_menu(command):
    master, terminal = pty.openpty()
    application = subprocess.Popen(command, stdin=terminal, stdout=terminal, stderr=terminal)
    os.close(terminal)
    captured = bytearray()

    def expect(prompt):
        marker = prompt.encode()
        deadline = time.monotonic() + 10
        while marker not in captured:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([master], [], [], remaining)[0]:
                raise AssertionError(f"Missing prompt {prompt!r} in {captured.decode(errors='replace')!r}")
            captured.extend(os.read(master, 8192))
        del captured[:captured.index(marker) + len(marker)]

    def enter(value):
        os.write(master, (value + "\n").encode())

    try:
        expect("Select an option:")
        enter("3")
        expect("Profile (Enter for quick):")
        enter("network")
        expect("06  Network infrastructure")
        expect("Select an option:")
        enter("1")
        expect("Profile (Enter for quick):")
        enter("")
        expect("Start this local read-only scan?")
        enter("n")
        expect("Select an option:")
        enter("2")
        expect("Module IDs, separated")
        enter("99")
        expect("Enter module IDs from the list.")
        expect("Select an option:")
        enter("6")
        expect("Report directory (blank to cancel):")
        enter("")
        expect("Select an option:")
        enter("0")
        assert application.wait(timeout=10) == 0
    finally:
        if application.poll() is None:
            application.kill()
            application.wait()
        os.close(master)


def main():
    command = sys.argv[1:]
    if not command:
        raise SystemExit("Pass the dotnet executable and built emi.dll.")

    test_menu(command)
    redirected = subprocess.run(command, input="", capture_output=True, text=True, timeout=10)
    assert redirected.returncode == 0 and "emi menu" in redirected.stdout and "Select an option:" not in redirected.stdout
    forced = subprocess.run([*command, "menu"], input="", capture_output=True, text=True, timeout=10)
    assert forced.returncode == 2 and "requires an interactive console" in forced.stderr
    plan = subprocess.check_output([*command, "plan", "--profile", "network"], text=True, timeout=10)
    assert [entry["id"] for entry in json.loads(plan)] == ["06", "07", "10", "24", "27"]

    print("Interactive menu, confirmation, input validation, and redirected CLI behavior passed.")


if __name__ == "__main__":
    main()
