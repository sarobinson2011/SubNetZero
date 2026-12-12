"""Run a pinned SubNetOne package, including from a freshly extracted copy."""
from pathlib import Path
import os
import signal
import subprocess
import sys
import zipfile


def terminated(number, frame):
    raise KeyboardInterrupt(signal.Signals(number).name)


if __name__ == "__main__":
    try:
        candidate = Path(sys.argv[0]).resolve()
        if not candidate.is_file() or not zipfile.is_zipfile(candidate):
            # An extracted entry point re-enters its verified ZIP. No editable
            # neighbouring helper file participates in the exercise.
            if len(sys.argv) < 3 or sys.argv[1] != "--package":
                raise ValueError("Use --package /path/to/SubNetOne-rc3.zip with an extracted entry point")
            archive = Path(sys.argv[2]).resolve()
            if not zipfile.is_zipfile(archive):
                raise ValueError("Expected a SubNetOne ZIP")
            os.execv(sys.executable, [sys.executable, "-IB", str(archive), *sys.argv[3:]])
        import runner
        signal.signal(signal.SIGTERM, terminated)
        runner.main(candidate)
    except (Exception, KeyboardInterrupt) as error:
        raise SystemExit(f"STOPPED: {error or 'interrupted'}") from None
